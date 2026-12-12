import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { isPermissionGranted, requestPermission, sendNotification } from "@tauri-apps/plugin-notification";
import { relaunch } from "@tauri-apps/plugin-process";
import { check, type Update } from "@tauri-apps/plugin-updater";
import { enable, isEnabled } from "@tauri-apps/plugin-autostart";
import { addOpen, attachScan, checkFiles, followScans, detect, loadDesktop, loadHistory, loadRealtime, loadSetup, loadUpdates, mounts, newDownloads, pauseScan, pendingDrives, purgeVault, realtime, realtimeEvents,
  rescanVault, setRealtime, setupInfo, loadVault, runSchedule, runUpdate, scan, scanPct, settings, startScan, syncTimer, toCmdError, toolPath, env, update, useMood, vault, type Mood, type Theme, type Threat } from "./api";
import { Crash, Icon, ThreatPanel, Toasts, WindowControls, quarantineAndReport, toast, view, type View } from "./ui";
import History from "./views/History";
import Exclusions from "./views/Exclusions";
import logo from "./logo.svg";
import Dashboard from "./views/Dashboard";
import Scan from "./views/Scan";
import Quarantine from "./views/Quarantine";
import Updates from "./views/Updates";
import Settings from "./views/Settings";
import Welcome from "./views/Welcome";

/** sidebar widths, as in theme.css .app / .app.slim */
const SIDE_W = 220, SLIM_W = 64;

const NAV: { id: View; label: string; icon: string }[] = [
  { id: "home", label: "Dashboard", icon: "home" },
  { id: "scan", label: "Scan", icon: "scan" },
  { id: "vault", label: "Quarantine", icon: "vault" },
  { id: "updates", label: "Updates", icon: "update" },
  { id: "history", label: "History", icon: "chart" },
  { id: "exclusions", label: "Exclusions", icon: "filter" },
  { id: "settings", label: "Settings", icon: "gear" },
];

const STATUS: Record<Mood, string> = {
  idle: "Ready to scan",
  safe: "All clear",
  scanning: "Scanning…",
  updating: "Updating signatures…",
  threat: "Threats need attention",
};

const light = matchMedia("(prefers-color-scheme: light)");
/** Captured before the wizard marks setup done. */
const firstRun = !settings.get().setupDone;
export const applyTheme = (t: Theme) => { document.documentElement.dataset.theme = t === "system" ? (light.matches ? "light" : "dark") : t; };

/** Tells the user something finished when they've switched to another window meanwhile (or it's in the tray). */
async function notify(title: string, body: string) {
  if (document.hasFocus() || !settings.get().notify) return;
  try {
    if (await isPermissionGranted() || (await requestPermission()) === "granted") sendNotification({ title, body });
  } catch { /* notifications unavailable: the window already shows the result */ }
}

/** Sidebar button once a newer ClamPearl is on GitHub Releases: downloads it, installs it and restarts. */
function AppUpdate() {
  // both hooks on every render: `a.use() || b.use()` would skip the second while scanning, and React crashes on that
  const scanning = scan.use(s => s.running), updating = update.use(u => u.running);
  const busy = scanning || updating;
  const [u, setU] = useState<Update | null>(null);
  const [pct, setPct] = useState<number | null | undefined>(undefined); // undefined: idle, null: size unknown
  useEffect(() => {
    const look = () => check().then(setU, () => {}); // offline, or no release yet: the next look will do
    look();
    const t = setInterval(look, 6 * 3600_000);
    return () => clearInterval(t);
  }, []);
  if (!u) return null;
  async function install(u: Update) {
    let total = 0, got = 0;
    setPct(null);
    try {
      await u.downloadAndInstall(e => {
        if (e.event === "Started") total = e.data.contentLength ?? 0;
        else if (e.event === "Progress") { got += e.data.chunkLength; setPct(total ? got / total : null); }
      });
      await relaunch();
    } catch (e) { setPct(undefined); toast(toCmdError(e).message, true); }
  }
  return (
    <button className="btn sm primary" disabled={busy || pct !== undefined} title={busy ? "After this scan or update" : undefined} onClick={() => install(u)}>
      <Icon n="update" s={14} />{pct === undefined ? `Update to v${u.version}` : pct === null ? "Downloading…" : `Downloading ${Math.round(pct * 100)}%`}
    </button>
  );
}

/** Scans what the file manager's "Scan with ClamPearl" passed, now or once the current scan ends. */
function scanPaths(paths: string[]) {
  if (!paths.length) return;
  if (scan.get().running) return toast("A scan is already running. Try again once it's done.", true);
  view.set("scan");
  startScan("custom", paths);
}

/** While ClamPearl runs: new downloads checked (shield), new drives offered or scanned, clamonacc's catches told.
 *  ponytail: polling every few seconds, not inotify/udisks events; fine for a desktop, a watcher crate if it isn't. */
function useWatchers() {
  useEffect(() => {
    let since = Math.floor(Date.now() / 1000);
    const seen = new Set<string>();
    const shield = async () => {
      if (!settings.get().shield || !toolPath(env.get(), "clamscan")) { since = Math.floor(Date.now() / 1000); return; }
      const fresh = (await newDownloads(since - 15).catch((): string[] => [])).filter(p => !seen.has(p));
      if (!fresh.length) return;
      fresh.forEach(p => seen.add(p));
      since = Math.floor(Date.now() / 1000);
      const found = await checkFiles(fresh).catch((): Threat[] => []);
      if (!found.length) return;
      addOpen(found);
      toast(`${found.length === 1 ? found[0].path.split(/[\\/]/).pop() : `${found.length} downloads`} flagged: ${found[0].name}`, true);
      notify("A download is infected", `${found[0].name} in ${found[0].path}. Open ClamPearl to quarantine it.`);
      if (settings.get().autoQuarantine) quarantineAndReport(found);
    };
    let drives: string[] | null = null;
    const usb = async () => {
      const now: string[] = await mounts().catch(() => []);
      const added = drives ? now.filter(d => !drives!.includes(d)) : [];
      drives = now;
      pendingDrives.set(l => l.filter(d => now.includes(d)));
      const mode = settings.get().usb;
      for (const d of added) {
        if (mode === "off") continue;
        if (mode === "scan" && !scan.get().running) { view.set("scan"); startScan("custom", [d]); notify("Scanning a new drive", d); continue; }
        pendingDrives.set(l => [...l, d]);
        notify("A drive was plugged in", `Open ClamPearl to scan ${d}.`);
      }
    };
    let caught: string[] | null = null;
    const onaccess = async () => {
      if (realtime.get()?.state !== "active") return;
      const list = await realtimeEvents().catch(() => null);
      if (!list) return;
      const fresh = caught ? list.filter(l => !caught!.includes(l)) : [];
      caught = list;
      if (fresh.length) notify("Real-time protection caught a threat", fresh[fresh.length - 1].replace(/^.*?: /, ""));
    };
    const tick = () => { if (!scan.get().paused) shield(); usb(); };
    const t1 = setInterval(tick, 5000), t2 = setInterval(onaccess, 30_000);
    usb(); onaccess();
    return () => { clearInterval(t1); clearInterval(t2); };
  }, []);
}

/** Keeps the tray's status line, tooltip and Cancel item in step with the window. Renders nothing. */
function TraySync({ mood }: { mood: Mood }) {
  const running = scan.use(s => s.running);
  const pct = scan.use(s => scanPct(s));
  const open = scan.use(s => s.open.length);
  const paused = scan.use(s => s.paused);
  const status = mood === "threat" ? `${open} threat${open > 1 ? "s" : ""} need${open > 1 ? "" : "s"} attention`
    : mood === "scanning" && pct !== null ? `Scanning ${Math.floor(pct * 100)}%` : STATUS[mood];
  useEffect(() => { invoke("set_tray", { status: paused ? "Scan paused" : status, scanning: running, paused }).catch(() => {}); }, [status, running, paused]);
  return null;
}

/** Drop files or folders anywhere on the window to scan them. */
function useDropToScan() {
  const [over, setOver] = useState(false);
  useEffect(() => {
    const off = getCurrentWebview().onDragDropEvent(e => {
      const t = e.payload.type;
      if (t === "enter" || t === "over") setOver(!scan.get().running && !!toolPath(env.get(), "clamscan"));
      else if (t === "leave") setOver(false);
      else if (t === "drop") {
        setOver(false);
        if (scan.get().running) return toast("A scan is already running. Drop again once it's done.", true);
        if (!toolPath(env.get(), "clamscan")) return toast("ClamAV isn't installed, so there's nothing to scan with yet.", true);
        if (e.payload.paths.length) { view.set("scan"); startScan("custom", e.payload.paths); }
      }
    });
    return () => { off.then(f => f()); };
  }, []);
  return over;
}

export default function App() {
  const v = view.use();
  const mood = useMood();
  // sidebar collapsed to icons; a per-window convenience, so localStorage (may throw in private/locked-down webviews)
  const slideEnd = useRef(0);
  const [slim, setSlimState] = useState(() => { try { return localStorage.getItem("slim") === "1"; } catch { return false; } });
  const setSlim = (on: boolean) => {
    // The page is laid out once at its final width and held there while the sidebar slides, so cards move with the
    // sidebar edge instead of re-wrapping every frame, both ways. (View Transitions flickered in WebKitGTK.)
    const root = document.documentElement;
    const side = document.querySelector(".side"), page = document.querySelector(".view");
    if (side && page && !matchMedia("(prefers-reduced-motion: reduce)").matches && !root.hasAttribute("data-still")) {
      const delta = side.getBoundingClientRect().width - (on ? SLIM_W : SIDE_W);
      root.style.setProperty("--view-w", `${page.getBoundingClientRect().width + delta}px`);
      root.dataset.sliding = "";
      clearTimeout(slideEnd.current);
      slideEnd.current = window.setTimeout(() => delete root.dataset.sliding, 240);
    }
    setSlimState(on);
    try { localStorage.setItem("slim", on ? "1" : "0"); } catch { /* not remembered */ } };
  const openCount = scan.use(s => s.open.length);
  const running = scan.use(s => s.running);
  const summary = scan.use(s => s.summary);
  const scanError = scan.use(s => s.error);
  const updateError = update.use(u => u.error);
  const vaultCount = vault.use(q => q.length);
  const still = settings.use(s => s.still);
  const theme = settings.use(s => s.theme);
  const dropping = useDropToScan();
  useWatchers();

  useEffect(() => {
    detect().catch(e => toast(toCmdError(e).message, true));
    loadHistory(); loadUpdates(); loadRealtime();
    loadSetup().then(() => {
      // first run: start with the computer, in the tray, unless there's no tray to sit in. A development build's
      // program is in target/debug, which a login item must never point at. Turned off in the wizard or Settings.
      if (firstRun && !import.meta.env.DEV && setupInfo.get()?.tray !== false) isEnabled().then(on => on ? undefined : enable()).catch(() => {});
    });
    loadVault().then(purgeVault).catch(e => toast(toCmdError(e).message, true));
    const purging = setInterval(() => purgeVault().catch(() => {}), 6 * 3600_000);
    // the timer that starts ClamPearl for scheduled scans follows wherever the program is now (an AppImage moves)
    loadDesktop().then(syncTimer);
    invoke<string[]>("launch_paths").then(scanPaths, () => {});
    const fm = listen<string[]>("scan-paths", e => scanPaths(e.payload));
    // a scan still running from before a reload (or from the tray) gets its page back, live
    const following = followScans();
    attachScan();
    const t = setInterval(runSchedule, 30_000);
    const w = getCurrentWindow();
    // closing (the X, Alt+F4) only hides the window while the tray keeps ClamPearl running
    const closing = w.onCloseRequested(e => { if (settings.get().tray) { e.preventDefault(); w.hide(); } });
    let rtBack = 0;
    const tray = listen<string>("tray", e => {
      if (e.payload === "quick") startScan("quick");
      if (e.payload === "deep") startScan("deep");
      if (e.payload === "pause") pauseScan(!scan.get().paused).catch(() => {});
      if (e.payload === "update") runUpdate();
      if (e.payload === "vault") view.set("vault");
      if (e.payload === "rt_pause") {
        // two password prompts: off now, back on in an hour
        setRealtime(false).then(() => {
          toast("Real-time protection is off for an hour");
          clearTimeout(rtBack);
          rtBack = window.setTimeout(() => setRealtime(true).then(() => notify("Real-time protection is back on", "It was paused for an hour."), err => notify("Real-time protection is still off", toCmdError(err).message)), 3600_000);
        }, err => toast(toCmdError(err).message, true));
      }
    });
    return () => { clearInterval(t); clearInterval(purging); clearTimeout(rtBack); closing.then(f => f()); tray.then(f => f()); following.then(f => f()); fm.then(f => f()); };
  }, []);
  useLayoutEffect(() => {
    applyTheme(theme);
    const follow = () => applyTheme(theme);
    light.addEventListener("change", follow);
    return () => light.removeEventListener("change", follow);
  }, [theme]);
  useEffect(() => { document.documentElement.dataset.state = mood; }, [mood]);
  useEffect(() => { document.documentElement.toggleAttribute("data-still", still); }, [still]);

  // when a scan ends: auto-quarantine if that's on, and a notification if the window isn't being looked at
  const was = useRef(running);
  useEffect(() => {
    if (was.current && !running && summary) {
      const n = summary.threats.length;
      notify(n ? `ClamPearl found ${n} threat${n > 1 ? "s" : ""}` : "Scan finished", n ? "Open ClamPearl to quarantine or delete them." : `${summary.scanned.toLocaleString()} files, nothing found.`);
      if (n && settings.get().autoQuarantine) quarantineAndReport(scan.get().open);
    }
    was.current = running;
  }, [running, summary]);
  useEffect(() => { if (scanError) notify("The scan didn't work", scanError.help?.title ?? scanError.message); }, [scanError]);
  useEffect(() => { if (updateError) notify("Signatures didn't update", updateError.help?.title ?? updateError.message); }, [updateError]);
  // new signatures: anything in quarantine they no longer flag was probably a false alarm
  const lastUpdate = update.use(u => u.last);
  useEffect(() => {
    if (lastUpdate?.ok) rescanVault().then(ids => { if (ids.length) { toast(`${ids.length} quarantined file${ids.length === 1 ? " is" : "s are"} no longer flagged. See Quarantine.`); notify("Possible false alarms in quarantine", `${ids.length} file${ids.length === 1 ? "" : "s"} no longer flagged by the new signatures.`); } }, () => {});
  }, [lastUpdate]);

  return (
    <>
      <div className="aurora" aria-hidden><i /><i /></div>
      <TraySync mood={mood} />
      <div className={`app${v === "welcome" ? " solo" : slim ? " slim" : ""}`}>
        <header className="winbar" data-tauri-drag-region>
          <div className="brand"><img src={logo} alt="" />ClamPearl <small>for ClamAV</small></div>
          <div className="spacer" data-tauri-drag-region />
          <WindowControls />
        </header>
        {v !== "welcome" && <nav className="side">
          <button className="collapse" title={slim ? "Expand sidebar" : "Collapse sidebar"} aria-label={slim ? "Expand sidebar" : "Collapse sidebar"} aria-expanded={!slim} onClick={() => setSlim(!slim)}><Icon n="sidebar" s={15} /></button>
          {NAV.map(n => (
            <button key={n.id} className={`nav${v === n.id ? " on" : ""}`} title={slim ? n.label : undefined} aria-label={n.label} aria-current={v === n.id ? "page" : undefined} onClick={() => view.set(n.id)}>
              <Icon n={n.icon} /><span className="lbl">{n.label}</span>
              {n.id === "scan" && openCount > 0 && <span className="count">{openCount}</span>}
              {n.id === "vault" && vaultCount > 0 && <span className="count mute">{vaultCount}</span>}
            </button>
          ))}
          <div className="grow" />
          <Crash><AppUpdate /></Crash>
          <div className="status-pill" role="status" title={STATUS[mood]}><span className="dot" /><span className="lbl">{STATUS[mood]}</span></div>
        </nav>}
        <main className="main" key={v}>{/* new view starts at the top */}
          <div className="view">
            <Crash>{/* a crash in one page leaves the sidebar working; switching pages starts it fresh */}
              {v === "home" && <Dashboard mood={mood} />}
              {v === "scan" && <Scan />}
              {v === "vault" && <Quarantine />}
              {v === "updates" && <Updates />}
              {v === "history" && <History />}
              {v === "exclusions" && <Exclusions />}
              {v === "settings" && <Settings />}
              {v === "welcome" && <Welcome />}
            </Crash>
          </div>
        </main>
      </div>
      {dropping && <div className="drop" aria-hidden><div><Icon n="scan" s={40} /><b>Drop to scan</b><span>Files and folders are checked with ClamAV</span></div></div>}
      <Crash><ThreatPanel /></Crash>
      <Toasts />
    </>
  );
}
