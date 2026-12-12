import { Channel, invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { useSyncExternalStore } from "react";

export type Help = { kind: string; title: string; explain: string; fix: string | null; fix_label: string | null };
export type CmdError = { message: string; help: Help | null };

export const isCmdError = (e: unknown): e is CmdError =>
  typeof e === "object" && e !== null && "message" in e && "help" in e;

/** Turns anything thrown into a CmdError so the UI has one error shape. */
export const toCmdError = (e: unknown): CmdError => (isCmdError(e) ? e : { message: String(e), help: null });

/* ---------- tiny stores: a value, its subscribers, and a hook (no state library) ---------- */
export function store<T>(init: T) {
  let v = init;
  const subs = new Set<() => void>();
  const sub = (f: () => void) => { subs.add(f); return () => { subs.delete(f); }; };
  return {
    get: () => v,
    set: (n: T | ((p: T) => T)) => { v = typeof n === "function" ? (n as (p: T) => T)(v) : n; subs.forEach(f => f()); },
    /** With a selector the component only re-renders when what it picks changes. The selector must return a
     *  primitive or a value already in the store (not a new object or array each call). */
    use: <S = T>(sel?: (v: T) => S): S => useSyncExternalStore(sub, () => (sel ? sel(v) : v) as S),
  };
}

/* ---------- which page the window shows ---------- */
export type View = "welcome" | "home" | "scan" | "vault" | "updates" | "history" | "exclusions" | "settings";
export const view = store<View>("home");

/* ---------- settings, kept in localStorage like GIT Monkey's gg.* keys ---------- */
export type Engine = "auto" | "clamscan" | "clamd";
export type Theme = "system" | "dark" | "light";
/** `at` is "HH:MM" local time, `day` 0 = Sunday (weekly only), `last` when it last scanned or was changed (unix seconds). */
export type Schedule = { every: "off" | "day" | "week"; at: string; day: number; kind: "quick" | "deep"; last: number };
export type Settings = {
  engine: Engine;
  tools: Record<string, string>;
  excludes: string[];
  maxFileMb: number;
  archives: boolean;
  autoQuarantine: boolean;
  still: boolean;
  theme: Theme;
  /** closing the window leaves ClamPearl in the tray, so scheduled scans still run */
  tray: boolean;
  schedule: Schedule;
  /** download signatures once a day where no system service does it (unix seconds of the last try) */
  autoUpdate: boolean;
  lastAutoUpdate: number;
  /** the welcome wizard was finished or skipped */
  setupDone: boolean;
  /** potentially unwanted apps; Office macros and encrypted archives (clamscan only) */
  pua: boolean;
  strict: boolean;
  /** detections the user said are fine: that file with that signature, or the signature anywhere (path null) */
  allow: Allow[];
  /** extra signature sources, ids from update.rs SOURCES */
  sources: string[];
  /** every matching signature, not just the first */
  allmatch: boolean;
  /** file types left unopened (scan.rs SCAN_TYPES) and extensions skipped */
  skipTypes: string[];
  skipExt: string[];
  /** archive depth, files per archive, seconds per file; 0 = ClamAV's default */
  maxRecursion: number;
  maxFiles: number;
  maxScanTime: number;
  alertLimits: boolean;
  followLinks: boolean;
  crossFs: boolean;
  structured: boolean;
  lowImpact: boolean;
  /** scheduled scans wait while the laptop runs on battery */
  batterySkip: boolean;
  profiles: Profile[];
  /** quarantine clean-up: delete entries older than this many days / beyond this many MB, 0 = never */
  purgeDays: number;
  purgeMb: number;
  notify: boolean;
  /** check new files in Downloads as they arrive */
  shield: boolean;
  /** a USB drive is plugged in */
  usb: "ask" | "scan" | "off";
  /** last values written to freshclam.conf from Settings, to show them again */
  fresh: { checks: string; host: string; port: string; mirror: string };
  /** the clamd.conf lines last written by "Apply to daemon", to tell when Settings has changed since */
  daemonApplied: string;
};
export type Profile = { id: string; name: string; paths: string[]; schedule: Schedule };
export type Allow = { path: string | null; sig: string };
export const MAX_FILE_MB = 100;
const DEFAULTS: Settings = {
  engine: "auto", tools: {}, excludes: [], maxFileMb: MAX_FILE_MB, archives: true, autoQuarantine: false, still: false, theme: "system", tray: true,
  schedule: { every: "off", at: "12:00", day: 1, kind: "quick", last: 0 }, autoUpdate: true, lastAutoUpdate: 0, setupDone: false,
  pua: false, strict: false, allow: [], sources: [],
  allmatch: false, skipTypes: [], skipExt: [], maxRecursion: 0, maxFiles: 0, maxScanTime: 0, alertLimits: false, followLinks: false, crossFs: true,
  structured: false, lowImpact: false, batterySkip: true, profiles: [], purgeDays: 0, purgeMb: 0, notify: true, shield: false, usb: "ask",
  fresh: { checks: "", host: "", port: "", mirror: "" }, daemonApplied: "",
};
const saved = (() => { try { return JSON.parse(localStorage.getItem("cp.settings") ?? "{}"); } catch { return {}; } })();
// people who used ClamPearl before the welcome wizard existed have saved settings, so they don't get it
export const settings = store<Settings>({ ...DEFAULTS, setupDone: Object.keys(saved).length > 0, ...saved, maxFileMb: Number(saved.maxFileMb) > 0 ? Number(saved.maxFileMb) : MAX_FILE_MB });
export const setSetting = <K extends keyof Settings>(k: K, v: Settings[K]) => {
  settings.set(s => ({ ...s, [k]: v }));
  try { localStorage.setItem("cp.settings", JSON.stringify(settings.get())); } catch { /* storage blocked: lasts this session */ }
};

if (!settings.get().setupDone) view.set("welcome");

/* ---------- what's installed ---------- */
export type Version = { engine: string; db: number | null; db_date: string | null };
export type Env = {
  platform: string;
  tools: { name: string; path: string | null }[];
  version: Version | null;
  daemon: { socket: string | null; alive: boolean; version: string | null };
  freshclam_service: boolean;
  quick_targets: string[];
  mail_targets: string[];
};
export const env = store<Env | null>(null);
export const toolPath = (e: Env | null, name: string) => e?.tools.find(t => t.name === name)?.path ?? null;
export const detect = async () => env.set(await invoke<Env>("detect", { overrides: settings.get().tools }));

/* ---------- scans ---------- */
export type Line = { kind: "ok" | "threat" | "skip" | "error" | "note"; path: string; result: string };
export type Threat = { path: string; name: string };
type Progress = { phase: "loading" | "scanning"; scanned: number; errors: number; done: number; total: number | null; lines: Line[]; threats: Threat[] };
export type Summary = {
  kind: string; engine: string; targets: string[]; started: number; finished: number;
  scanned: number; errors: number; threats: Threat[]; outcome: "clean" | "threats" | "cancelled" | "failed"; message: string | null;
};
export type ScanKind = "quick" | "deep" | "custom" | "mail";
export type ScanState = {
  running: boolean;
  paused: boolean;
  kind: ScanKind | null;
  phase: Progress["phase"];
  scanned: number;
  errors: number;
  /** files reported on so far, of `total` */
  done: number;
  total: number | null;
  /** newest LOG_LINES, each with an id for React keys */
  lines: (Line & { id: number })[];
  /** threats the user hasn't dealt with yet, from this scan and earlier ones */
  open: Threat[];
  /** threats found by the current or last scan */
  found: number;
  summary: Summary | null;
  error: CmdError | null;
};
const LOG_LINES = 200;
const IDLE: ScanState = { running: false, paused: false, kind: null, phase: "loading", scanned: 0, errors: 0, done: 0, total: null, lines: [], open: [], found: 0, summary: null, error: null };
export const scan = store<ScanState>(IDLE);
export const history = store<Summary[]>([]);
let lineId = 0;
/** Paths dealt with (quarantined, deleted, ignored) since the current scan started, so its final list doesn't bring them back. */
const resolved = new Set<string>();

/** `open` plus the threats in `add` that aren't in it already and haven't been dealt with. */
export const mergeThreats = (open: Threat[], add: Threat[], done: ReadonlySet<string>) => {
  const seen = new Set(open.map(t => t.path));
  return [...open, ...add.filter(t => !seen.has(t.path) && !done.has(t.path) && seen.add(t.path))];
};

/** Percentage of the files done, below 100 until the scan has really ended; null while the total is unknown. */
export const scanPct = (s: Pick<ScanState, "done" | "total">) => s.total ? Math.min(0.99, s.done / Math.max(1, s.total)) : null;

const onProgress = (p: Progress) => scan.set(st => ({
  ...st, phase: p.phase, scanned: p.scanned, errors: p.errors, done: p.done, total: p.total,
  lines: p.lines.length ? [...st.lines, ...p.lines.map(l => ({ ...l, id: ++lineId }))].slice(-LOG_LINES) : st.lines,
  open: p.threats.length ? mergeThreats(st.open, p.threats, resolved) : st.open, found: st.found + p.threats.length,
}));
const progressChannel = () => { const c = new Channel<Progress>(); c.onmessage = onProgress; return c; };
// progress already listed each threat once; the summary only fills in any batch that arrived late
const finish = (summary: Summary) => scan.set(st => ({ ...st, running: false, paused: false, summary, open: mergeThreats(st.open, summary.threats, resolved), found: summary.threats.length, scanned: summary.scanned }));
const fail = (e: unknown) => scan.set(st => ({ ...st, running: false, paused: false, error: toCmdError(e) }));

export async function startScan(kind: ScanKind, paths: string[] = []) {
  if (scan.get().running) return;
  const s = settings.get();
  resolved.clear();
  scan.set(st => ({ ...IDLE, running: true, kind, open: st.open }));
  try {
    const summary = await invoke<Summary>("start_scan", {
      opts: { kind, paths, engine: s.engine, tools: s.tools, excludes: s.excludes, maxFileMb: s.maxFileMb, archives: s.archives, pua: s.pua, strict: s.strict, allow: s.allow,
        allmatch: s.allmatch, skipTypes: s.skipTypes, skipExt: s.skipExt, maxRecursion: s.maxRecursion || null, maxFiles: s.maxFiles || null,
        maxScantime: s.maxScanTime || null, alertLimits: s.alertLimits, followLinks: s.followLinks, crossFs: s.crossFs, structured: s.structured, lowImpact: s.lowImpact },
      onProgress: progressChannel(),
    });
    finish(summary);
    return summary;
  } catch (e) {
    // a scan this window lost track of (it reloaded, or the tray started one) is running: show that one instead
    if (!(await attachScan())) fail(e);
  } finally {
    loadHistory();
  }
}

/** The running scan, as the backend has it, when this window didn't start it itself. */
type Live = { kind: ScanKind; paused: boolean; phase: Progress["phase"]; scanned: number; errors: number; done: number; total: number | null; threats: Threat[] };
/** True while this window follows a scan it attached to; that one's end arrives as the `scan-finished` event. */
let attached = false;
/** Picks up a scan that's already running and opens its page. False when no scan is running. */
export async function attachScan() {
  const live = await invoke<Live | null>("attach_scan", { onProgress: progressChannel() }).catch(() => null);
  if (!live) return false;
  attached = true;
  scan.set(st => ({ ...IDLE, running: true, paused: live.paused, kind: live.kind, phase: live.phase, scanned: live.scanned, errors: live.errors, done: live.done, total: live.total,
    open: mergeThreats(st.open, live.threats, resolved), found: live.threats.length }));
  view.set("scan");
  return true;
}
/** Listens for the end of a scan this window attached to. Returns the unlisten promise. */
export const followScans = () => listen<{ summary: Summary | null; error: CmdError | null }>("scan-finished", e => {
  if (!attached) return; // started here: start_scan's own answer handles it
  attached = false;
  if (e.payload.summary) finish(e.payload.summary); else fail(e.payload.error);
  loadHistory();
});

export const cancelScan = () => invoke("cancel_scan");
export const pauseScan = async (on: boolean) => { const paused = await invoke<boolean>("pause_scan", { on }); scan.set(st => ({ ...st, paused })); };
export type FileQuery = { kept: boolean; counts: Record<string, number>; matches: number; rows: { kind: Line["kind"]; result: string; path: string }[] };
/** One kept scan's files: `kind` "" for all, `q` matched in the path. Only the newest 5 scans keep their list. */
export const scanFiles = (started: number, kind: string, q: string) => invoke<FileQuery>("scan_files", { started, kind, q });
export const loadHistory = async () => history.set(await invoke<Summary[]>("scan_history").catch(() => []));
const resolve = (t: Threat) => { resolved.add(t.path); scan.set(st => ({ ...st, open: st.open.filter(o => o.path !== t.path) })); };
export const ignoreThreat = resolve;
const sameAllow = (a: Allow, b: Allow) => a.path === b.path && a.sig === b.sig;
export const addAllow = (a: Allow) => { const l = settings.get().allow; if (!l.some(x => sameAllow(x, a))) setSetting("allow", [...l, a]); };
export const removeAllow = (a: Allow) => setSetting("allow", settings.get().allow.filter(x => !sameAllow(x, a)));
/** Never flag this file for this signature again. */
export const allowThreat = (t: Threat) => { addAllow({ path: t.path, sig: t.name }); resolve(t); };
export const deleteThreat = async (t: Threat) => { await invoke("delete_file", { path: t.path }); resolve(t); };

/* ---------- quarantine ---------- */
export type QEntry = { id: string; original: string; threat: string; at: number; size: number; mode: number | null };
export const vault = store<QEntry[]>([]);
export const loadVault = async () => vault.set(await invoke<QEntry[]>("quarantine_list"));
export async function quarantine(t: Threat) {
  await invoke("quarantine_add", { path: t.path, threat: t.name });
  resolve(t);
  await loadVault();
}
/** Quarantines each threat in turn, carrying on past ones that fail. */
export async function quarantineAll(list: Threat[]) {
  const failed: { t: Threat; e: CmdError }[] = [];
  for (const t of list) {
    try { await invoke("quarantine_add", { path: t.path, threat: t.name }); resolve(t); } catch (e) { failed.push({ t, e: toCmdError(e) }); }
  }
  await loadVault().catch(() => {});
  return { moved: list.length - failed.length, failed };
}
/** Restoring says it was a false alarm, so later scans leave that file alone (for that signature). */
/** Quarantined files the last rescan no longer flags (ids): probably false alarms. */
export const cleanNow = store<string[]>([]);
export const rescanVault = async () => { if (vault.get().length) cleanNow.set(await invoke<string[]>("quarantine_rescan", { tools: settings.get().tools })); return cleanNow.get(); };
export const exportEntry = (id: string, to: string) => invoke("quarantine_export", { id, to });
/** Settings' clean-up: entries past the age limit, then the oldest until the rest fit the size limit. */
export async function purgeVault() {
  const { purgeDays, purgeMb } = settings.get(), now = Date.now() / 1000;
  const old = [...vault.get()].sort((a, b) => a.at - b.at);
  let total = old.reduce((n, e) => n + e.size, 0);
  const gone = old.filter(e => {
    const drop = (purgeDays > 0 && now - e.at > purgeDays * 86400) || (purgeMb > 0 && total > purgeMb * 1048576);
    if (drop) total -= e.size;
    return drop;
  });
  for (const e of gone) await invoke("quarantine_delete", { id: e.id }).catch(() => {});
  if (gone.length) await loadVault();
  return gone.length;
}
export const restore = async (e: QEntry) => { await invoke("quarantine_restore", { id: e.id }); addAllow({ path: e.original, sig: e.threat }); await loadVault(); };
export const purge = async (id: string) => { await invoke("quarantine_delete", { id }); await loadVault(); };

/* ---------- signature updates ---------- */
export type UpdateRecord = { at: number; ok: boolean; db: number | null; message: string | null };
export type UpdateState = { running: boolean; lines: { id: number; text: string }[]; error: CmdError | null; last: UpdateRecord | null };
export const update = store<UpdateState>({ running: false, lines: [], error: null, last: null });
export const updates = store<UpdateRecord[]>([]);
export const loadUpdates = async () => updates.set(await invoke<UpdateRecord[]>("update_history").catch(() => []));
export async function runUpdate() {
  if (update.get().running) return;
  update.set({ running: true, lines: [], error: null, last: null });
  const onLines = new Channel<string[]>();
  onLines.onmessage = ls => update.set(u => ({ ...u, lines: [...u.lines, ...ls.map(text => ({ id: ++lineId, text }))].slice(-LOG_LINES) }));
  try {
    const last = await invoke<UpdateRecord>("update_db", { tools: settings.get().tools, sources: settings.get().sources, onLines });
    update.set(u => ({ ...u, running: false, last }));
  } catch (e) {
    update.set(u => ({ ...u, running: false, error: toCmdError(e) }));
  } finally {
    loadUpdates();
    detect().catch(() => {});
  }
}
export const cancelUpdate = () => invoke("cancel_update");

/* ---------- small helpers in tools.rs ---------- */
export type FileInfo = { sha256: string | null; size: number | null; modified: number | null; kind: string | null };
export const fileInfo = (path: string) => invoke<FileInfo>("file_info", { path });
export const sigLookup = (name: string) => invoke<string>("sig_lookup", { name, tools: settings.get().tools });
export const writeText = (path: string, text: string) => invoke("write_text", { path, text });
export const diagnostics = () => invoke<string>("diagnostics", { tools: settings.get().tools });
export const fetchUrl = (url: string) => invoke<string>("fetch_url", { url });
export const mounts = () => invoke<string[]>("mounts");
export const newDownloads = (since: number) => invoke<string[]>("new_downloads", { since });
export const checkFiles = (paths: string[]) => invoke<Threat[]>("check_files", { paths, tools: settings.get().tools, allow: settings.get().allow });
export const rules = store<string[]>([]);
export const loadRules = async () => rules.set(await invoke<string[]>("rules_list").catch(() => []));
export const addRule = async (path: string) => rules.set(await invoke<string[]>("rules_add", { path }));
export const removeRule = async (name: string) => rules.set(await invoke<string[]>("rules_remove", { name }));
export const clamdReload = () => invoke<string>("clamd_reload");
export const realtimeEvents = () => invoke<string[]>("realtime_events");
/** Threats found outside a scan (the download shield) go on the same list a scan's do. */
export const addOpen = (list: Threat[]) => scan.set(st => ({ ...st, open: mergeThreats(st.open, list, new Set()) }));

/** ClamAV names read Platform.Category.Name-ID-Revision ("Win.Trojan.Agent-12345-0"). Older names don't. */
const PLATFORMS: Record<string, string> = { Win: "Windows", Unix: "Linux and Unix", Osx: "macOS", Andr: "Android", Doc: "Office document", Xls: "Excel", Pdf: "PDF", Html: "Web page", Js: "JavaScript", Java: "Java", Email: "Email", Txt: "Text", Multios: "Any system", Php: "PHP", Img: "Image", Swf: "Flash", Rtf: "RTF document", Ios: "iOS", Vbs: "VBScript", Ps: "PowerShell", Py: "Python", Archive: "Archive", Asp: "ASP" };
export function decodeSig(name: string) {
  const parts = name.split(".");
  if (parts[0] === "PUA") return { platform: PLATFORMS[parts[1]] ?? parts[1] ?? null, category: `Potentially unwanted${parts[2] ? ` (${parts[2]})` : ""}`, family: parts.slice(3).join(".") || null };
  if (parts[0] === "Heuristics") return { platform: null, category: `Heuristic: ${parts.slice(1).join(" ")}`, family: null };
  if (parts.length < 3) return { platform: null, category: null, family: name };
  return { platform: PLATFORMS[parts[0]] ?? parts[0], category: parts[1], family: parts.slice(2).join(".").replace(/-\d+-\d+$/, "") };
}

/* ---------- scheduled scans and updates: checked every 30 s while ClamPearl runs, in the tray too ---------- */
/** The latest time the schedule called for a scan, at or before `now` (unix seconds); null when it's off. */
export function lastSlot(s: Schedule, now: Date): number | null {
  if (s.every === "off") return null;
  const [h, m] = s.at.split(":").map(Number);
  const d = new Date(now);
  d.setHours(h, m, 0, 0);
  if (s.every === "week") d.setDate(d.getDate() - ((d.getDay() - s.day + 7) % 7));
  if (d > now) d.setDate(d.getDate() - (s.every === "week" ? 7 : 1));
  return d.getTime() / 1000;
}
export function nextSlot(s: Schedule, now: Date): number | null {
  const t = lastSlot(s, now);
  if (t === null) return null;
  const d = new Date(t * 1000);
  d.setDate(d.getDate() + (s.every === "week" ? 7 : 1));
  return d.getTime() / 1000;
}
/** A slot passed since the last scheduled scan. One missed while ClamPearl wasn't running counts, so it catches up once. */
export const isDue = (s: Schedule, now: Date) => (lastSlot(s, now) ?? 0) > s.last;
/** Signatures are due a download when nothing else keeps them fresh and the last try was a day ago. Linux system
 *  databases need the admin password, which a background update can't ask for, so those are left to the system. */
export const updateDue = (st: Settings, e: Env | null, now: number) =>
  st.autoUpdate && !!e && !e.freshclam_service && e.platform !== "linux" && !!toolPath(e, "freshclam") && now - st.lastAutoUpdate >= 86400;
/** Changing the schedule starts it from now, so a time earlier today doesn't scan straight away. */
export const setSchedule = (p: Partial<Schedule>) => { setSetting("schedule", { ...settings.get().schedule, ...p, last: Date.now() / 1000 }); syncTimer(); };

/* ---------- desktop integration (Linux, src-tauri/src/desktop.rs) ---------- */
export type Desktop = { managers: string[]; menus: boolean; timers: boolean; timer: boolean };
export const desktop = store<Desktop | null>(null);
export const loadDesktop = async () => desktop.set(await invoke<Desktop>("desktop_status").catch(() => null));
export const setFileMenus = async (on: boolean) => desktop.set(await invoke<Desktop>("set_file_menus", { on }));
/** systemd OnCalendar for a schedule: "Mon *-*-* 09:30:00", or null when it's off. */
export const calendarOf = (s: Schedule) => s.every === "off" ? null
  : `${s.every === "week" ? ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][s.day] + " " : ""}*-*-* ${s.at}:00`;
export const saveProfiles = (l: Profile[]) => { setSetting("profiles", l); syncTimer(); };
/** Keeps the systemd user timer that wakes ClamPearl for scheduled scans in step with the schedule. Best effort: the
 *  in-app check still scans while ClamPearl runs. Never from a development build, whose program is in target/debug. */
export async function syncTimer() {
  const d = desktop.get();
  if (import.meta.env.DEV || !d?.timers) return;
  const st = settings.get();
  const calendars = [...new Set([st.schedule, ...st.profiles.map(p => p.schedule)].map(calendarOf).filter((c): c is string => !!c))];
  if (!calendars.length && !d.timer) return;
  desktop.set(await invoke<Desktop>("set_scan_timer", { calendars }).catch(() => d));
}
export async function runSchedule() {
  const st = settings.get(), now = Date.now() / 1000;
  if (scan.get().running || update.get().running) return; // busy: try again next tick
  const due = st.profiles.find(p => isDue(p.schedule, new Date()));
  if ((isDue(st.schedule, new Date()) || due) && st.batterySkip && await invoke<boolean>("on_battery").catch(() => false)) return; // waits for the charger
  if (isDue(st.schedule, new Date())) {
    setSetting("schedule", { ...st.schedule, last: now });
    startScan(st.schedule.kind);
  } else if (due) {
    setSetting("profiles", st.profiles.map(p => p.id === due.id ? { ...p, schedule: { ...p.schedule, last: now } } : p));
    startScan("custom", due.paths);
  } else if (updateDue(st, env.get(), now)) {
    setSetting("lastAutoUpdate", now);
    runUpdate();
  }
}

/* ---------- real-time protection (Linux: clamonacc) ---------- */
export type Realtime = { unit: string | null; state: string; conf: string | null; paths: string[]; moves: string | null; log: string | null; skipped: string[]; prevention: boolean };
export const realtime = store<Realtime | null>(null);
/** a switch is waiting on the admin password; kept here so it survives leaving the Settings page */
export const realtimeBusy = store(false);
export const loadRealtime = async () => realtime.set(await invoke<Realtime>("realtime_status").catch(() => null));
export async function setRealtime(on: boolean) {
  realtimeBusy.set(true);
  try { realtime.set(await invoke<Realtime>("set_realtime", { on })); } finally { realtimeBusy.set(false); }
}

/* ---------- first-run setup: the distro's ClamAV services and config files (src-tauri/src/system.rs) ---------- */
export type Part = { service: string | null; active: boolean; conf: string | null; changes: string[]; locked: boolean };
export type SetupInfo = {
  distro: string; init: "systemd" | "openrc" | "runit" | "unknown" | null; install: string | null; nixos: boolean; admin: boolean;
  mem_gb: number | null; selinux_off: boolean; tray: boolean | null; home: string | null; daemon_denied: boolean;
  updater: Part; daemon: Part; onaccess: Part;
};
export const setupInfo = store<SetupInfo | null>(null);
export const loadSetup = async () => setupInfo.set(await invoke<SetupInfo>("setup_status").catch(() => null));
export type FixPart = "updater" | "daemon" | "onaccess" | "onaccess_off" | "sources" | "freshclam_opts" | "onaccess_paths" | "prevention_on" | "prevention_off" | "conf_raw" | "daemon_restart" | "daemon_stop" | "daemon_opts";
export type Fixing = { part: FixPart | null; lines: { id: number; text: string }[]; error: CmdError | null; done: FixPart | null };
export const fixing = store<Fixing>({ part: null, lines: [], error: null, done: null });
/** Runs one setup fix (one admin password prompt). True when it worked. */
export async function runFix(part: FixPart, paths: string[] = [], skip: string[] = []) {
  if (fixing.get().part) return false;
  fixing.set({ part, lines: [], error: null, done: null });
  const onLines = new Channel<string[]>();
  onLines.onmessage = ls => fixing.set(f => ({ ...f, lines: [...f.lines, ...ls.map(text => ({ id: ++lineId, text }))].slice(-LOG_LINES) }));
  try {
    setupInfo.set(await invoke<SetupInfo>("setup_fix", { part, paths, skip, tools: settings.get().tools, onLines }));
    fixing.set(f => ({ ...f, part: null, done: part }));
    return true;
  } catch (e) {
    fixing.set(f => ({ ...f, part: null, error: toCmdError(e) }));
    return false;
  } finally {
    await detect().catch(() => {});
    loadRealtime(); loadUpdates();
  }
}
/** clamd loads every signature before it answers, which takes up to a minute or two. Resolves once it does (true),
 *  or false after `secs`, or when this session isn't allowed to reach it yet. */
export async function waitForDaemon(secs = 150) {
  for (let t = 0; t < secs; t += 2) {
    const e = await detect().then(() => env.get(), () => null);
    if (e?.daemon.alive) return true;
    if (t % 10 === 0) { await loadSetup(); if (setupInfo.get()?.daemon_denied) return false; }
    await new Promise(r => setTimeout(r, 2000));
  }
  return false;
}

/* ---------- daemon health ---------- */
export type Stats = { live: number; idle: number; max: number; queue: number; memMb: number | null };
/** clamd's STATS reply: `THREADS: live 1  idle 0 max 12 idle-timeout 30`, `QUEUE: 0 items`, `MEMSTATS: ... pools_used 1306.427M ...` */
export function parseStats(text: string): Stats | null {
  const th = /THREADS: live (\d+)\s+idle (\d+) max (\d+)/.exec(text);
  if (!th) return null;
  const q = /QUEUE: (\d+) items/.exec(text);
  const mem = /pools_used ([\d.]+)M/.exec(text);
  return { live: +th[1], idle: +th[2], max: +th[3], queue: q ? +q[1] : 0, memMb: mem ? Math.round(+mem[1]) : null };
}
export const clamdStats = async () => parseStats(await invoke<string>("clamd_stats"));

/* ---------- what the whole window glows like ---------- */
export type Mood = "idle" | "scanning" | "updating" | "safe" | "threat";
export function moodOf(open: number, running: boolean, updating: boolean, latest: Summary | null | undefined): Mood {
  if (open) return "threat";
  if (running) return "scanning";
  if (updating) return "updating";
  return latest && (latest.outcome === "clean" || latest.outcome === "threats") ? "safe" : "idle";
}
export function useMood(): Mood {
  const open = scan.use(s => s.open.length), running = scan.use(s => s.running), summary = scan.use(s => s.summary);
  const updating = update.use(u => u.running), last = history.use(h => h[0]);
  return moodOf(open, running, updating, summary ?? last);
}

/* ---------- formatting ---------- */
export function ago(secs: number, now = Date.now() / 1000): string {
  const d = Math.max(0, now - secs);
  if (d < 60) return "just now";
  if (d < 3600) return `${Math.floor(d / 60)} min ago`;
  if (d < 86400) return `${Math.floor(d / 3600)} h ago`;
  const days = Math.floor(d / 86400);
  return days === 1 ? "yesterday" : `${days} days ago`;
}
/** ClamAV's `Mon Oct 19 09:26:01 2026` (local time) as unix seconds, or null. Date.parse doesn't take this everywhere. */
export function parseDbDate(s: string | null): number | null {
  const m = /(\w{3})\s+(\d+) (\d\d):(\d\d):(\d\d) (\d{4})/.exec(s ?? "");
  const month = m ? "JanFebMarAprMayJunJulAugSepOctNovDec".indexOf(m[1]) / 3 : -1;
  if (!m || !Number.isInteger(month) || month < 0) return null;
  return new Date(+m[6], month, +m[2], +m[3], +m[4], +m[5]).getTime() / 1000;
}
export const fileName = (p: string) => p.split(/[\\/]/).filter(Boolean).pop() ?? p;
export const size = (b: number) => b < 1024 ? `${b} B` : b < 1048576 ? `${(b / 1024).toFixed(1)} KB` : `${(b / 1048576).toFixed(1)} MB`;

/** Drives plugged in while ClamPearl runs that the user hasn't said to scan or skip yet (Settings: USB drives "ask"). */
export const pendingDrives = store<string[]>([]);

/* ---------- the same scan options for daemon scans (clamd reads only clamd.conf) ---------- */
export const SCAN_TYPES: [string, string, string][] = [["mail", "ScanMail", "Email files"], ["pdf", "ScanPDF", "PDFs"], ["html", "ScanHTML", "Web pages"], ["ole2", "ScanOLE2", "Old Office files"],
  ["pe", "ScanPE", "Windows programs"], ["elf", "ScanELF", "Linux programs"], ["swf", "ScanSWF", "Flash"], ["xmldocs", "ScanXMLDOCS", "Office XML files"],
  ["hwp3", "ScanHWP3", "Hangul documents"], ["onenote", "ScanOneNote", "OneNote"], ["image", "ScanImage", "Images"]];
/** clamd.conf lines matching Settings ("Key" alone puts ClamAV's default back). */
export function daemonLines(s: Settings) {
  const yn = (b: boolean) => (b ? "yes" : "no");
  const n = (k: string, v: number, unit = "") => (v > 0 ? `${k} ${v}${unit}` : k);
  return [`DetectPUA ${yn(s.pua)}`, `AlertOLE2Macros ${yn(s.strict)}`, `AlertEncrypted ${yn(s.strict)}`, `StructuredDataDetection ${yn(s.structured)}`,
    `AlertExceedsMax ${yn(s.alertLimits)}`, n("MaxRecursion", s.maxRecursion), n("MaxFiles", s.maxFiles), n("MaxScanTime", s.maxScanTime * 1000),
    `MaxFileSize ${s.maxFileMb}M`, `MaxScanSize ${s.maxFileMb * 4}M`, `FollowDirectorySymlinks ${yn(s.followLinks)}`, `FollowFileSymlinks ${yn(s.followLinks)}`,
    `CrossFilesystems ${yn(s.crossFs)}`, `ScanArchive ${yn(s.archives)}`,
    ...SCAN_TYPES.map(([id, key]) => (s.skipTypes.includes(id) ? `${key} no` : key))];
}
export async function applyToDaemon() {
  const lines = daemonLines(settings.get());
  const ok = await runFix("daemon_opts", lines);
  if (ok) setSetting("daemonApplied", lines.join("\n"));
  return ok;
}
export const readConf = (which: "clamd" | "freshclam") => invoke<[string, string]>("read_conf", { which });
