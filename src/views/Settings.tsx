import { useEffect, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import { disable, enable, isEnabled } from "@tauri-apps/plugin-autostart";
import { MAX_FILE_MB, applyToDaemon, daemonLines, desktop, detect, diagnostics, env, fileName, fixing, loadRealtime, nextSlot, readConf, realtime, realtimeBusy, runFix, saveProfiles,
  setFileMenus, setRealtime, setSchedule, setSetting, settings, setupInfo, toCmdError, writeText, type Engine, type Profile, type Schedule, type Settings as S, type Theme } from "../api";
import { ErrorBanner, Icon, toast, view } from "../ui";

const err = (e: unknown) => toast(toCmdError(e).message, true);
const pick = async (title: string) => { const p = await open({ directory: true, multiple: true, title }); return p === null ? [] : Array.isArray(p) ? p : [p]; };

/** A number box that's checked when you leave it; empty or bad goes back to `fallback`. */
function Num({ value, set, min = 0, max, fallback = 0, label }: { value: number; set: (v: number) => void; min?: number; max: number; fallback?: number; label: string }) {
  const [text, setText] = useState(value ? String(value) : "");
  useEffect(() => setText(value ? String(value) : ""), [value]);
  const commit = () => {
    const n = Math.round(Number(text || NaN));
    const v = Number.isFinite(n) && n >= min ? Math.min(max, n) : fallback;
    set(v);
    setText(v ? String(v) : "");
  };
  return <input type="number" aria-label={label} placeholder="default" min={min} max={max} value={text} style={{ width: 90 }} onChange={ev => setText(ev.target.value)} onBlur={commit} onKeyDown={ev => ev.key === "Enter" && commit()} />;
}

const Toggle = ({ k, label, text }: { k: { [K in keyof S]: S[K] extends boolean ? K : never }[keyof S]; label: string; text: React.ReactNode }) => {
  const on = settings.use(s => s[k]) as boolean;
  return <div className="field"><label>{label}</label><small>{text}</small><div className="ctl"><Switch label={label} on={on} set={v => setSetting(k, v as never)} /></div></div>;
};

export function Switch({ on, set, label, disabled }: { on: boolean; set: (v: boolean) => void; label: string; disabled?: boolean }) {
  return <button className="switch" role="switch" aria-checked={on} aria-label={label} disabled={disabled} onClick={() => set(!on)} />;
}

/** "Start with your computer": a login item that starts ClamPearl in the tray. The OS keeps the setting, not us. */
export function Autostart() {
  const [on, setOn] = useState<boolean | null>(null);
  useEffect(() => { isEnabled().then(setOn, () => setOn(null)); }, []);
  const set = async (v: boolean) => {
    try { await (v ? enable() : disable()); setOn(await isEnabled()); } catch (e) { toast(toCmdError(e).message, true); }
  };
  return (
    <div className="field">
      <label>Start with your computer</label>
      <small>{import.meta.env.DEV ? "Not in development builds: the login item would point at target/debug."
        : "Opens ClamPearl in the tray when you log in, so scheduled scans and updates happen even if you never open it."}</small>
      <div className="ctl"><Switch label="Start with your computer" on={!!on} disabled={on === null || import.meta.env.DEV} set={set} /></div>
    </div>
  );
}

const TOOL_INFO: Record<string, string> = {
  clamscan: "Scans files on its own",
  clamdscan: "Hands scans to the clamd service",
  freshclam: "Downloads signatures",
  clamd: "The background scanning service",
};

const MaxFile = ({ value }: { value: number }) => <Num label="Largest file to scan, in MB" value={value} min={1} max={2000} fallback={MAX_FILE_MB} set={v => setSetting("maxFileMb", v)} />;

/** The detection options that go beyond ClamAV's defaults, and the file types and extensions to leave alone. */
function Detection() {
  const s = settings.use();
  return (
    <section className="card flat">
      <h3><Icon n="bug" s={14} />Detection</h3>
      <Toggle k="pua" label="Find potentially unwanted apps" text="Adware, cracking tools, remote-control tools and other software that isn't malware but often isn't wanted (PUA)." />
      <Toggle k="strict" label="Strict checks" text="Also flag Office files with macros and password-protected archives, which ClamAV can't look inside. Expect some false alarms." />
      <Toggle k="structured" label="Find card numbers and SSNs" text="Flag files holding credit card or US social security numbers, to find personal data left lying around." />
      <Toggle k="allmatch" label="Report every match" text="List every signature a file matches, not just the first. Slower." />
      <Toggle k="alertLimits" label="Flag what's too big to check" text="Files over the limits below are reported (Heuristics.Limits.Exceeded) instead of passing unchecked." />
      <div className="field"><label>Limits</label><small>Archive depth, files per archive and seconds per file. Empty: ClamAV's defaults (17, 10000, 120 s). Lower limits protect against archive bombs.</small>
        <div className="ctl">
          <Num label="Archive depth" value={s.maxRecursion} max={100} set={v => setSetting("maxRecursion", v)} />
          <Num label="Files per archive" value={s.maxFiles} max={1000000} set={v => setSetting("maxFiles", v)} />
          <Num label="Seconds per file" value={s.maxScanTime} max={3600} set={v => setSetting("maxScanTime", v)} />
        </div></div>
      <Toggle k="followLinks" label="Follow symbolic links" text="Scan what links point to, even outside the folders picked. Off: links are skipped, like ClamAV's default." />
      <Toggle k="crossFs" label="Scan other drives inside folders" text="Off: a scan stays on the drive it started on, skipping network shares and drives mounted inside the folders." />
      <div className="field"><label>Skipped folders, extensions and file types</label><small>Now on their own page, with allowed detections.</small>
        <div className="ctl"><button className="btn sm" onClick={() => view.set("exclusions")}>Open Exclusions</button></div></div>
      <DaemonSync />
    </section>
  );
}

/** clamd only reads clamd.conf, so daemon scans need the options above written there. */
export function DaemonSync() {
  const s = settings.use();
  const e = env.use();
  const info = setupInfo.use();
  const f = fixing.use();
  if (e?.platform !== "linux" || !info?.daemon.conf) return null;
  const synced = daemonLines(s).join("\n") === s.daemonApplied;
  return (
    <div className="field">
      <label>Daemon scans</label>
      <small>{synced ? <>clamd.conf matches these settings, so daemon scans use them too. Your own rules and the skipped extensions still only apply to standalone scans' file lists.</>
        : <span style={{ color: "var(--warn)" }}>Daemon scans (clamd) don't use these settings until they're written to <span className="mono">{info.daemon.conf}</span>. That asks for the admin password and restarts clamd. Standalone scans use them right away.</span>}</small>
      <div className="ctl"><button className="btn sm" disabled={!!f.part || synced} onClick={() => applyToDaemon().then(ok => ok ? toast("clamd now uses these settings") : err(fixing.get().error))}>Apply to daemon</button></div>
    </div>
  );
}

const DAYS_SHORT = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
/** Saved scans: a name, folders, and their own schedule. */
function Profiles() {
  const list = settings.use(s => s.profiles);
  const set = (id: string, p: Partial<Profile>) => saveProfiles(list.map(x => x.id === id ? { ...x, ...p } : x));
  const setSc = (x: Profile, p: Partial<Schedule>) => set(x.id, { schedule: { ...x.schedule, ...p, last: Date.now() / 1000 } });
  const add = async () => {
    const paths = await pick("Folders for this scan");
    if (paths.length) saveProfiles([...list, { id: Date.now().toString(36), name: paths.map(fileName).join(", ").slice(0, 40), paths, schedule: { every: "off", at: "12:00", day: 1, kind: "quick", last: 0 } }]);
  };
  return (
    <section className="card flat">
      <h3><Icon n="folder" s={14} />Saved scans<span className="grow" /><button className="btn sm" onClick={add}><Icon n="plus" s={14} />New…</button></h3>
      <p className="muted" style={{ marginTop: 0, fontSize: 13 }}>Folders you scan often, one click away on the Scan page, each with its own schedule if you like.</p>
      {list.length === 0 && <div className="muted" style={{ fontSize: 13 }}>None yet.</div>}
      {list.map(x => (
        <div className="field" key={x.id}>
          <label><input aria-label="Name" value={x.name} onChange={e => set(x.id, { name: e.target.value })} style={{ width: "100%", maxWidth: 260 }} /></label>
          <small className="mono" title={x.paths.join("\n")}>{x.paths.join(", ")}</small>
          <div className="ctl">
            <select aria-label="How often" value={x.schedule.every} onChange={e => setSc(x, { every: e.target.value as Schedule["every"] })}><option value="off">Not scheduled</option><option value="day">Daily</option><option value="week">Weekly</option></select>
            {x.schedule.every === "week" && <select aria-label="Day" value={x.schedule.day} onChange={e => setSc(x, { day: +e.target.value })}>{DAYS_SHORT.map((d, i) => <option key={d} value={i}>{d}</option>)}</select>}
            {x.schedule.every !== "off" && <input type="time" aria-label="Time" value={x.schedule.at} onChange={e => e.target.value && setSc(x, { at: e.target.value })} />}
            <button className="btn sm ghost" aria-label={`Delete ${x.name}`} onClick={() => saveProfiles(list.filter(y => y.id !== x.id))}><Icon n="trash" s={14} /></button>
          </div>
        </div>
      ))}
    </section>
  );
}

/** Things ClamPearl keeps an eye on while it runs, and the file manager's menu. */
function Watching() {
  const s = settings.use();
  const d = desktop.use();
  return (
    <section className="card flat">
      <h3><Icon n="scan" s={14} />Watching</h3>
      <Toggle k="shield" label="Check new downloads" text="Each file that lands in Downloads is checked as soon as it's finished, while ClamPearl runs (in the tray too). Uses the daemon when it's running, which is instant." />
      <div className="field"><label>USB drives</label><small>When a drive is plugged in while ClamPearl runs.</small>
        <div className="ctl"><div className="seg">
          {([["ask", "Ask"], ["scan", "Scan it"], ["off", "Do nothing"]] as const).map(([v, l]) => <button key={v} className={s.usb === v ? "on" : ""} onClick={() => setSetting("usb", v)}>{l}</button>)}
        </div></div></div>
      <Toggle k="notify" label="Notifications" text="Tell me when a scan ends, a threat turns up (downloads, real-time) or an update fails, while I'm in another window." />
      {!!d?.managers.length && <div className="field"><label>Scan from the file manager</label>
        <small>Adds "Scan with ClamPearl" to the right-click menu in {d.managers.join(", ")}.{import.meta.env.DEV && " Points at this development build."}</small>
        <div className="ctl"><Switch label="File manager menu" on={d.menus} set={v => setFileMenus(v).catch(err)} /></div></div>}
    </section>
  );
}

function Cleanup() {
  const s = settings.use();
  return (
    <section className="card flat">
      <h3><Icon n="vault" s={14} />Quarantine</h3>
      <Toggle k="autoQuarantine" label="Quarantine threats automatically" text="Move every threat into quarantine as soon as a scan ends, instead of asking." />
      <div className="field"><label>Delete after</label><small>Quarantined files older than this are deleted for good. Empty: kept until you delete them.</small>
        <div className="ctl"><Num label="Days" value={s.purgeDays} max={3650} set={v => setSetting("purgeDays", v)} /> days</div></div>
      <div className="field"><label>Size limit</label><small>When quarantine holds more than this, the oldest files go first.</small>
        <div className="ctl"><Num label="MB" value={s.purgeMb} max={100000} set={v => setSetting("purgeMb", v)} /> MB</div></div>
    </section>
  );
}

/** clamd's service, both config files as text, and a diagnostics file for bug reports. */
function Advanced() {
  const e = env.use();
  const info = setupInfo.use();
  const f = fixing.use();
  const [conf, setConf] = useState<{ which: "clamd" | "freshclam"; path: string; text: string; was: string } | null>(null);
  const linux = e?.platform === "linux";
  const edit = (which: "clamd" | "freshclam") => readConf(which).then(([path, text]) => setConf({ which, path, text, was: text }), err);
  const saveConf = async () => {
    if (!conf) return;
    if (await runFix("conf_raw", [conf.which, conf.text])) { toast(`${conf.path} saved`); setConf(null); detect().catch(() => {}); } else err(fixing.get().error);
  };
  const changed = conf ? conf.text.split("\n").filter((l, i) => l !== conf.was.split("\n")[i]).length : 0;
  const diag = async () => {
    const path = await save({ title: "Save diagnostics", defaultPath: "clampearl-diagnostics.txt", filters: [{ name: "Text", extensions: ["txt"] }] });
    if (path) writeText(path, await diagnostics()).then(() => toast("Diagnostics saved"), err);
  };
  const svc = (part: "daemon_restart" | "daemon_stop") => runFix(part).then(ok => { if (!ok) err(fixing.get().error); detect().catch(() => {}); });
  return (
    <section className="card flat">
      <h3><Icon n="gear" s={14} />Advanced</h3>
      {linux && info?.daemon.service && <div className="field"><label>Scanning service (clamd)</label>
        <small>{e?.daemon.alive ? "Running." : "Not running."} <span className="mono">{info.daemon.service}</span>. Starting and stopping it asks for the admin password.</small>
        <div className="ctl">
          <button className="btn sm" disabled={!!f.part} onClick={() => svc("daemon_restart")}>{e?.daemon.alive ? "Restart" : "Start"}</button>
          {e?.daemon.alive && <button className="btn sm ghost" disabled={!!f.part} onClick={() => svc("daemon_stop")}>Stop</button>}
        </div></div>}
      {linux && <div className="field"><label>Edit configuration</label>
        <small>ClamAV's own settings files, as text. Saving keeps the old one as .clampearl.bak and puts it back if the service won't start with the new one.</small>
        <div className="ctl">
          {info?.daemon.conf && <button className="btn sm" onClick={() => edit("clamd")}>clamd.conf</button>}
          {info?.updater.conf && <button className="btn sm" onClick={() => edit("freshclam")}>freshclam.conf</button>}
        </div></div>}
      {conf && <div style={{ marginBottom: 12 }}>
        <div className="kv" style={{ marginBottom: 6 }}><span className="mono">{conf.path}</span><b>{changed ? `${changed} line${changed === 1 ? "" : "s"} changed` : "no changes"}</b></div>
        <textarea className="conf-edit" spellCheck={false} aria-label={conf.path} value={conf.text} onChange={ev => setConf({ ...conf, text: ev.target.value })} />
        <div style={{ display: "flex", gap: 8, justifyContent: "flex-end", marginTop: 8 }}>
          <button className="btn sm ghost" onClick={() => setConf(null)}>Cancel</button>
          <button className="btn sm primary" disabled={!changed || !!f.part} onClick={saveConf}>Save</button>
        </div>
      </div>}
      <div className="field"><label>Diagnostics</label><small>Versions, ClamAV's configuration (clamconf) and the daemon's state in one text file, for a bug report.</small>
        <div className="ctl"><button className="btn sm" onClick={diag}><Icon n="save" s={14} />Save…</button></div></div>
    </section>
  );
}

const DAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

export function Scheduled() {
  const { schedule: sc, tray, batterySkip } = settings.use();
  const timer = desktop.use(d => d?.timer);
  const next = nextSlot(sc, new Date());
  return (
    <section className="card flat">
      <h3><Icon n="clock" s={14} />Scheduled scans</h3>
      <div className="field">
        <label>Scan automatically</label>
        <small>{next ? <>Next: <b>{new Date(next * 1000).toLocaleString(undefined, { weekday: "long", hour: "2-digit", minute: "2-digit" })}</b>. If ClamPearl isn't running then, it scans the next time it starts.</>
          : "ClamPearl can run a Quick or Deep Scan every day or week."}</small>
        <div className="ctl">
          <div className="seg">
            {([["off", "Off"], ["day", "Daily"], ["week", "Weekly"]] as [Schedule["every"], string][]).map(([v, l]) => (
              <button key={v} className={sc.every === v ? "on" : ""} onClick={() => setSchedule({ every: v })}>{l}</button>
            ))}
          </div>
        </div>
      </div>
      {sc.every !== "off" && <>
        <div className="field">
          <label>When</label>
          <small>{timer ? "Runs even when ClamPearl isn't open: a timer starts it in the tray at that time (and catches up after the computer was off)."
            : tray ? "Closing the window keeps ClamPearl in the tray, so scans still run." : "Turn on \"Keep running in the tray\" below so scans run while the window is closed."}</small>
          <div className="ctl">
            {sc.every === "week" && <select aria-label="Day" value={sc.day} onChange={e => setSchedule({ day: +e.target.value })}>{DAYS.map((d, i) => <option key={d} value={i}>{d}</option>)}</select>}
            <input type="time" aria-label="Time" value={sc.at} onChange={e => e.target.value && setSchedule({ at: e.target.value })} />
          </div>
        </div>
        <div className="field">
          <label>What</label>
          <small>{sc.kind === "deep" ? "Every drive. Can take an hour or more." : "Downloads, Desktop, Documents and the temp folder."}</small>
          <div className="ctl">
            <div className="seg">
              {(["quick", "deep"] as const).map(k => <button key={k} className={sc.kind === k ? "on" : ""} onClick={() => setSchedule({ kind: k })}>{k === "quick" ? "Quick Scan" : "Deep Scan"}</button>)}
            </div>
          </div>
        </div>
        <div className="field">
          <label>Not on battery</label>
          <small>A laptop running on battery waits for the charger before a scheduled scan starts.</small>
          <div className="ctl"><Switch label="Not on battery" on={batterySkip} set={v => setSetting("batterySkip", v)} /></div>
        </div>
      </>}
    </section>
  );
}

/** Linux only: clamonacc, run by the distro's systemd service. */
function RealTime() {
  const r = realtime.use();
  const busy = realtimeBusy.use();
  const info = setupInfo.use();
  const f = fixing.use();
  if (!r) return null;
  const setUp = () => runFix("onaccess", info?.home ? [info.home] : []).then(ok => { if (ok) loadRealtime(); else toast(fixing.get().error?.message ?? "Setup failed", true); });
  const on = r.state === "active" || r.state === "activating";
  const flip = () => setRealtime(!on).catch(e => toast(toCmdError(e).message, true));
  const paths = (inc: string[], exc: string[]) => runFix("onaccess_paths", inc, exc).then(ok => { if (ok) loadRealtime(); else err(fixing.get().error); });
  const prevent = (v: boolean) => runFix(v ? "prevention_on" : "prevention_off").then(ok => { if (ok) loadRealtime(); else err(fixing.get().error); });
  return (
    <section className="card flat">
      <h3><Icon n="vault" s={14} />Real-time protection</h3>
      <div className="field">
        <label>Scan files as they're opened</label>
        <small>
          {!r.unit ? "Needs clamonacc, which comes with ClamAV's daemon package (clamav-daemon on Debian and Ubuntu, clamd on Fedora)."
            : r.state === "failed" ? <span style={{ color: "var(--warn)" }}>clamonacc stopped with an error. See <span className="mono">journalctl -u {r.unit}</span>.</span>
            : r.paths.length ? <>Watching <span className="mono">{r.paths.join(", ")}</span>. Runs as a system service (<span className="mono">{r.unit}</span>) with clamd, so it asks for the admin password.</>
            : <>No folders are watched yet. <b>Set up</b> watches your home folder ({info?.home ?? "~"}) and changes <span className="mono">{r.conf ?? "clamd.conf"}</span> for you (the old file is kept as a .clampearl.bak).</>}
          {r.unit && <> {r.moves ? <>Files it catches are moved to <span className="mono">{r.moves}</span> by the service itself, so they won't show in Quarantine here and only an admin can restore them.</>
            : "Files it catches are only blocked and logged, not moved."}{r.log && <> Catches are logged to <span className="mono">{r.log}</span>.</>} ClamPearl isn't told about them.</>}
        </small>
        <div className="ctl">
          <button className="btn sm ghost" onClick={() => loadRealtime()}>Check again</button>
          {r.unit && !r.paths.length && <button className="btn sm" disabled={!!f.part || !info?.home} onClick={setUp}>Set up</button>}
          <button className="switch" role="switch" aria-checked={on} aria-label="Real-time protection" disabled={busy || !r.unit || (!on && !r.paths.length)} onClick={flip} />
        </div>
      </div>
      {r.unit && r.paths.length > 0 && <>
        <div className="field"><label>Block infected files</label>
          <small>Opening an infected file fails instead of only being logged (OnAccessPrevention). Very safe, but a false alarm then blocks a file until it's allowed.</small>
          <div className="ctl"><Switch label="Block infected files" on={r.prevention} disabled={!!f.part} set={prevent} /></div></div>
        <div className="field"><label>Watched folders</label>
          <small className="chips">{r.paths.map(p => <span className="chip" key={p}>{p}{r.paths.length > 1 && <button aria-label={`Stop watching ${p}`} disabled={!!f.part} onClick={() => paths(r.paths.filter(x => x !== p), r.skipped)}><Icon n="x" s={12} /></button>}</span>)}</small>
          <div className="ctl"><button className="btn sm" disabled={!!f.part} onClick={async () => { const add = await pick("Folders to watch"); if (add.length) paths([...new Set([...r.paths, ...add])], r.skipped); }}><Icon n="plus" s={14} />Add</button></div></div>
        <div className="field"><label>Skipped inside them</label>
          <small className="chips">{r.skipped.length ? r.skipped.map(p => <span className="chip" key={p}>{p}<button aria-label={`Watch ${p} again`} disabled={!!f.part} onClick={() => paths(r.paths, r.skipped.filter(x => x !== p))}><Icon n="x" s={12} /></button></span>) : "None. Busy folders like ~/.cache or a games library are good ones to skip."}</small>
          <div className="ctl"><button className="btn sm" disabled={!!f.part} onClick={async () => { const add = await pick("Folders real-time protection skips"); if (add.length) paths(r.paths, [...new Set([...r.skipped, ...add])]); }}><Icon n="plus" s={14} />Add</button></div></div>
      </>}
    </section>
  );
}

export default function Settings() {
  const s = settings.use();
  const e = env.use();
  const info = setupInfo.use();
  const f = fixing.use();
  const setTool = (name: string, path: string | null) => {
    const tools = { ...s.tools };
    if (path) tools[name] = path; else delete tools[name];
    setSetting("tools", tools);
    detect().catch(() => {});
  };
  const pickTool = async (name: string) => {
    const p = await open({ title: `Where is ${name}?`, multiple: false, directory: false });
    if (typeof p === "string") setTool(name, p);
  };
  return (
    <>
      {f.error && <ErrorBanner error={f.error} />}
      <div className="grid" style={{ gridTemplateColumns: "1fr" }}>
        <section className="card flat">
          <h3><Icon n="bolt" s={14} />Setup</h3>
          <div className="field">
            <label>Setup wizard</label>
            <small>Walks through installing ClamAV, signatures, the daemon, real-time protection and scheduled scans, and fixes the system's ClamAV configuration where it needs it.</small>
            <div className="ctl"><button className="btn sm" onClick={() => view.set("welcome")}>Run setup again</button></div>
          </div>
        </section>
        <section className="card flat">
          <h3><Icon n="cpu" s={14} />Scanning</h3>
          <div className="field">
            <label>Engine</label>
            <small>The daemon (clamd) keeps signatures loaded, so scans start instantly. Standalone loads them for each scan. Auto uses the daemon when it's running.</small>
            <div className="ctl">
              <div className="seg">
                {(["auto", "clamscan", "clamd"] as Engine[]).map(x => (
                  <button key={x} className={s.engine === x ? "on" : ""} onClick={() => setSetting("engine", x)}>{x === "auto" ? "Auto" : x === "clamd" ? "Daemon" : "Standalone"}</button>
                ))}
              </div>
            </div>
          </div>
          <div className="field">
            <label>Scan inside archives</label>
            <small>Look inside zip, rar, 7z and other archives. Slower, but finds threats hidden in downloads.</small>
            <div className="ctl"><Switch label="Scan inside archives" on={s.archives} set={v => setSetting("archives", v)} /></div>
          </div>
          <div className="field">
            <label>Largest file to scan</label>
            <small>Bigger files are skipped. ClamAV's own limit is 2000 MB. Standalone engine only.</small>
            <div className="ctl">
              <MaxFile value={s.maxFileMb} /> MB
            </div>
          </div>
          <Toggle k="lowImpact" label="Low impact" text="Scan at the lowest CPU and disk priority, so the computer stays responsive. Scans take longer. Standalone scans only; the daemon runs at its own priority." />
          <div className="field">
            <label>Exclusions</label>
            <small>{s.excludes.length + s.allow.length + s.skipExt.length ? `${s.excludes.length} skipped folder${s.excludes.length === 1 ? "" : "s"}, ${s.allow.length} allowed detection${s.allow.length === 1 ? "" : "s"}, ${s.skipExt.length} skipped extension${s.skipExt.length === 1 ? "" : "s"}.` : "Nothing is skipped or allowed."}</small>
            <div className="ctl"><button className="btn sm" onClick={() => view.set("exclusions")}>Manage</button></div>
          </div>
        </section>

        <Detection />
        <Scheduled />
        <Profiles />
        <Watching />
        <Cleanup />
        <section className="card flat">
          <h3><Icon n="db" s={14} />Signatures</h3>
          <div className="field">
            <label>Update signatures automatically</label>
            <small>{e?.freshclam_service ? "The system's freshclam service already does this, so ClamPearl leaves it to that."
              : e?.platform === "linux" ? `Updating the system's signatures needs the admin password, so on Linux the system's freshclam service does it${info?.updater.service ? ` (${info.updater.service}). Turn on asks for the password once.` : "; it isn't installed."}`
              : "Downloads new signatures once a day while ClamPearl runs, in the tray too."}</small>
            <div className="ctl">
              {e?.platform === "linux" && !e.freshclam_service && info?.updater.service
                ? <button className="btn sm" disabled={!!f.part} onClick={() => runFix("updater")}>Turn on</button>
                : <Switch label="Update signatures automatically" on={s.autoUpdate} disabled={!!e?.freshclam_service || e?.platform === "linux"} set={v => setSetting("autoUpdate", v)} />}
            </div>
          </div>
        </section>
        {e?.platform === "linux" && <RealTime />}

        <section className="card flat">
          <h3><Icon n="files" s={14} />ClamAV programs</h3>
          {e?.tools.map(t => (
            <div className="field" key={t.name}>
              <label className="mono" style={{ fontSize: 14 }}>{t.name}</label>
              <small>{TOOL_INFO[t.name]} · <span className="mono" style={{ color: t.path ? undefined : "var(--warn)" }}>{t.path ?? "not found"}</span></small>
              <div className="ctl">
                {s.tools[t.name] && <button className="btn sm ghost" onClick={() => setTool(t.name, null)}>Use default</button>}
                <button className="btn sm" onClick={() => pickTool(t.name)}>Choose…</button>
              </div>
            </div>
          ))}
          <div className="field">
            <label>clamd socket</label>
            <small className="mono">{e?.daemon.socket ?? "No clamd.conf found"} · {e?.daemon.alive ? `running (${e.daemon.version})` : "not running"}</small>
            <div className="ctl"><button className="btn sm" onClick={() => detect()}>Check again</button></div>
          </div>
        </section>

        <Advanced />
        <section className="card flat">
          <h3><Icon n="gear" s={14} />Appearance</h3>
          <div className="field">
            <label>Theme</label>
            <small>System follows your computer's light or dark mode.</small>
            <div className="ctl">
              <div className="seg">
                {(["system", "dark", "light"] as Theme[]).map(t => <button key={t} className={s.theme === t ? "on" : ""} onClick={() => setSetting("theme", t)}>{t[0].toUpperCase() + t.slice(1)}</button>)}
              </div>
            </div>
          </div>
          <Autostart />
          <div className="field">
            <label>Keep running in the tray</label>
            <small>Closing the window leaves ClamPearl in the system tray, so scheduled scans keep running. Quit from the tray icon's menu.</small>
            <div className="ctl"><Switch label="Keep running in the tray" on={s.tray} set={v => setSetting("tray", v)} /></div>
          </div>
          <div className="field">
            <label>Reduce motion</label>
            <small>Turn off the pulsing, sweeping and drifting animations.</small>
            <div className="ctl"><Switch label="Reduce motion" on={s.still} set={v => setSetting("still", v)} /></div>
          </div>
        </section>
      </div>
    </>
  );
}
