import { useEffect, useState, type ReactNode } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { openUrl } from "@tauri-apps/plugin-opener";
import {
  detect, env, fixing, loadRealtime, loadSetup, nextSlot, parseDbDate, realtime, runFix, runUpdate, setSchedule, setSetting, settings,
  setupInfo, startScan, toolPath, update, waitForDaemon, ago, type Part, type SetupInfo,
} from "../api";
import Pearl from "../Pearl";
import { ErrorBanner, INSTALL_URL, Icon, LogStream, installText, toast, view } from "../ui";
import { Autostart, Scheduled, Switch } from "./Settings";

type Step = "hello" | "clamav" | "signatures" | "engine" | "realtime" | "habits" | "done";
const LABEL: Record<Step, string> = { hello: "Welcome", clamav: "ClamAV", signatures: "Signatures", engine: "Engine", realtime: "Real-time", habits: "Routine", done: "Done" };

const finish = () => { setSetting("setupDone", true); view.set("home"); };
const busy = () => !!fixing.get().part || update.get().running;

/** The changes a fix makes, listed before the password is asked for. */
function Changes({ part, service, extra = [] }: { part: Part; service?: boolean; extra?: string[] }) {
  const items = [
    ...part.changes.map(c => <>{c} in <span className="mono">{part.conf}</span></>),
    ...extra.map(x => <>{x}</>),
    ...(service && part.service && !part.active ? [<>Turn on <span className="mono">{part.service}</span> so it starts with the computer</>] : []),
  ];
  if (!items.length) return null;
  return (
    <div className="changes">
      <small>ClamPearl will ask for the admin password once, then:</small>
      <ul>{items.map((x, i) => <li key={i}>{x}</li>)}</ul>
      {part.changes.length > 0 && <small>The old file is kept next to it as <span className="mono">{part.conf?.split("/").pop()}.clampearl.bak</span>.</small>}
    </div>
  );
}

/** Live output of the running fix or signature download, and what went wrong. */
function Progress({ waiting }: { waiting?: string }) {
  const f = fixing.use();
  const u = update.use();
  const src = f.part || f.lines.length || f.error ? f.lines : u.lines;
  const error = f.error ?? (f.part ? null : u.error);
  const lines = src.map(l => ({ id: l.id, kind: /error|fail|didn't/i.test(l.text) ? "error" as const : "note" as const, path: "", result: l.text }));
  return <>
    {error && <ErrorBanner error={error} />}
    {(lines.length > 0 || f.part || u.running) && <div className="wizard-log"><LogStream lines={lines} empty={f.part ? "Waiting for the password…" : "Contacting ClamAV's servers…"} /></div>}
    {waiting && <p className="muted" role="status"><span className="spin" />{waiting}</p>}
  </>;
}

function Copyable({ text }: { text: string }) {
  return (
    <div className="copyable">
      <pre className="selectable">{text}</pre>
      <button className="btn sm ghost" onClick={() => navigator.clipboard.writeText(text).then(() => toast("Copied"), () => {})}><Icon n="files" s={14} />Copy</button>
    </div>
  );
}

function Hello({ info }: { info: SetupInfo | null }) {
  return (
    <div className="wizard-hello">
      <Pearl mood="idle" size={190} />
      <div>
        <h1>Welcome to ClamPearl</h1>
        <p className="lead">Let's get ClamAV ready before your first scan: the engine, its virus signatures, the background service and when to scan. It takes a couple of minutes, and everything can be changed later in Settings.</p>
        {info && <p className="muted" style={{ marginTop: 12 }}>This computer: <b>{info.distro}</b>{info.init && info.init !== "unknown" ? <> · {info.init}</> : null}{info.mem_gb ? <> · {info.mem_gb} GB memory</> : null}</p>}
      </div>
    </div>
  );
}

function ClamAV({ info }: { info: SetupInfo | null }) {
  const e = env.use();
  const [checking, setChecking] = useState(false);
  const has = !!toolPath(e, "clamscan");
  const recheck = async () => { setChecking(true); await Promise.all([detect().catch(() => {}), loadSetup()]); setChecking(false); };
  const linux = e?.platform === "linux";
  return <>
    <h1>{has ? "ClamAV is installed" : "Install ClamAV"}</h1>
    <p className="lead">ClamPearl is a window onto ClamAV, the free open-source antivirus engine, which does the actual scanning.</p>
    {has ? (
      <div className="banner good"><Icon n="check" s={20} /><div className="grow">
        <b>ClamAV {e?.version?.engine ?? ""}</b>
        <p>{e?.tools.filter(t => t.path).map(t => t.name).join(", ")} found.
          {linux && info && !info.daemon.service && " The daemon (clamd) isn't installed, so scans will use the standalone engine unless you install it too."}</p>
      </div></div>
    ) : <>
      <p>{info?.nixos ? "On NixOS, ClamAV is part of the system configuration:" : "Install it with this command in a terminal, then check again:"}</p>
      <Copyable text={e ? installText(e.platform, info) : ""} />
      <div className="row">
        <button className="btn primary" disabled={checking} onClick={recheck}><Icon n="update" />{checking ? "Checking…" : "Check again"}</button>
        <button className="btn ghost" onClick={() => openUrl(INSTALL_URL)}>Installation guide</button>
      </div>
      <p className="muted">Installed somewhere unusual? Point to it in Settings → ClamAV programs.</p>
    </>}
    {has && linux && info && !info.daemon.service && info.install && <Copyable text={info.install} />}
  </>;
}

function Signatures({ info }: { info: SetupInfo | null }) {
  const e = env.use();
  const f = fixing.use();
  const updating = update.use(u => u.running);
  const autoUpdate = settings.use(s => s.autoUpdate);
  const v = e?.version;
  const date = parseDbDate(v?.db_date ?? null);
  const linux = e?.platform === "linux";
  // on Linux the system's freshclam.conf, once fixed, keeps signatures for clamd too; without one ClamPearl keeps its own
  const system = linux && !!info?.admin && !!info.updater.conf && !info.updater.locked;
  const serviceOff = system && !!info.updater.service && !info.updater.active;
  const go = () => system ? runFix("updater") : runUpdate();
  return <>
    <h1>Virus signatures</h1>
    <p className="lead">ClamAV recognises threats by their signatures. The first download is about 300 MB; after that only small daily updates.</p>
    {v?.db ? (
      <div className="banner good"><Icon n="check" s={20} /><div className="grow">
        <b>Signatures version {v.db}</b>
        <p>{date ? `Released ${ago(date)}.` : ""} {e?.freshclam_service ? "The system's freshclam service keeps them up to date." : ""}</p>
      </div></div>
    ) : <p>No signatures are downloaded yet, so nothing can be scanned.</p>}
    {system && (!v?.db || serviceOff) && <Changes part={info.updater} service extra={!v?.db ? ["Download the signatures (freshclam)"] : []} />}
    {(!v?.db || serviceOff) && (
      <div className="row">
        <button className="btn primary" disabled={!!f.part || updating || !toolPath(e, "freshclam")} onClick={go}>
          <Icon n="update" />{!v?.db ? "Download signatures" : "Keep them updated automatically"}
        </button>
      </div>
    )}
    {!linux && (
      <div className="field"><label>Update signatures automatically</label>
        <small>Once a day while ClamPearl runs, in the tray too.</small>
        <div className="ctl"><Switch label="Update signatures automatically" on={autoUpdate} set={x => setSetting("autoUpdate", x)} /></div>
      </div>
    )}
    {info?.updater.locked && <p className="muted">{info.nixos ? "NixOS manages freshclam: turn on services.clamav.updater in configuration.nix." : `ClamPearl can't read ${info.updater.conf}.`}</p>}
    <Progress />
  </>;
}

function Engine({ info }: { info: SetupInfo | null }) {
  const e = env.use();
  const engine = settings.use(s => s.engine);
  const f = fixing.use();
  const [waiting, setWaiting] = useState(false);
  const linux = e?.platform === "linux";
  const alive = !!e?.daemon.alive;
  const fast = engine !== "clamscan";
  const roomy = (info?.mem_gb ?? 0) >= 8;
  const d = info?.daemon;
  const setUp = async () => {
    if (!(await runFix("daemon"))) return;
    setWaiting(true);
    const ok = await waitForDaemon();
    setWaiting(false);
    if (!ok && !setupInfo.get()?.daemon_denied) toast("clamd hasn't answered yet. It may still be loading; check the Dashboard in a minute.", true);
  };
  const choice = (on: boolean, icon: string, title: string, text: string, rec: boolean, pick: () => void) => (
    <button className={`target${on ? " on" : ""}`} aria-pressed={on} onClick={pick}>
      <Icon n={icon} /><b>{title}{rec && <em className="rec">Recommended</em>}</b><span>{text}</span>
    </button>
  );
  return <>
    <h1>Scan engine</h1>
    <p className="lead">ClamAV can scan two ways. You can switch any time in Settings.</p>
    <div className="choices">
      {choice(fast, "bolt", "Fast: the daemon", "clamd keeps the signatures in memory, so scans start instantly. Uses about 1–1.5 GB of memory all the time.", linux && roomy, () => setSetting("engine", "auto"))}
      {choice(!fast, "cpu", "Light: standalone", "Nothing runs in the background. Each scan spends 20–60 seconds loading signatures first.", !linux || !roomy, () => setSetting("engine", "clamscan"))}
    </div>
    {fast && (alive ? (
      <div className="banner good"><Icon n="check" s={20} /><div className="grow"><b>clamd is running</b><p>{e?.daemon.version} on <span className="mono">{e?.daemon.socket}</span>. Scans go through it.</p></div></div>
    ) : !linux ? (
      <p className="muted">Start clamd yourself (it comes with ClamAV); ClamPearl uses it as soon as it answers, and the standalone engine until then.</p>
    ) : info?.daemon_denied ? (
      <div className="banner"><Icon n="alert" s={20} /><div className="grow"><b>Log out and back in once</b><p>clamd is running, and your account was added to the group allowed to use it. That takes effect at your next login; until then scans use the standalone engine.</p></div></div>
    ) : d && !d.service ? (
      <><p>The daemon isn't installed. Install it, then check again:</p>{info?.install && <Copyable text={info.install} />}
        <div className="row"><button className="btn" onClick={() => loadSetup()}><Icon n="update" />Check again</button></div></>
    ) : d?.locked ? (
      <p className="muted">{info?.nixos ? "NixOS manages clamd: turn on services.clamav.daemon in configuration.nix." : `ClamPearl can't read ${d.conf}.`}</p>
    ) : d && <>
      {!e?.version?.db && <p className="muted">clamd won't start without signatures: download them in the previous step first.</p>}
      <Changes part={d} extra={[...(info?.selinux_off ? ["Let SELinux allow ClamAV to scan files (antivirus_can_scan_system)"] : []), `${d.active ? "Restart" : "Start"} ${d.service} now and with the computer`]} />
      <div className="row"><button className="btn primary" disabled={!!f.part || waiting || !e?.version?.db || !info?.admin} onClick={setUp}><Icon n="bolt" />Set up the daemon</button></div>
      {!info?.admin && <p className="muted">pkexec (polkit) isn't installed, so ClamPearl can't ask for the admin password.</p>}
    </>)}
    <Progress waiting={waiting ? "Loading signatures into clamd. This takes up to a minute or two." : undefined} />
  </>;
}

function RealTime({ info }: { info: SetupInfo | null }) {
  const r = realtime.use();
  const e = env.use();
  const f = fixing.use();
  const [paths, setPaths] = useState<string[]>(() => r?.paths.length ? r.paths : info?.home ? [info.home] : []);
  const on = r?.state === "active" || r?.state === "activating";
  const add = async () => {
    const p = await open({ directory: true, multiple: true, title: "Folders to watch" });
    const more = p === null ? [] : Array.isArray(p) ? p : [p];
    setPaths(ps => [...new Set([...ps, ...more])]);
  };
  const turnOn = async () => { if (await runFix("onaccess", paths)) loadRealtime(); };
  return <>
    <h1>Real-time protection <span className="muted" style={{ fontSize: 15, fontWeight: 500 }}>optional</span></h1>
    <p className="lead">clamonacc scans files the moment they're opened, so a threat is caught before it runs, not at the next scan. Opening files gets a little slower.</p>
    {on ? (
      <div className="banner good"><Icon n="check" s={20} /><div className="grow"><b>Real-time protection is on</b><p>Watching <span className="mono">{r?.paths.join(", ")}</span>.</p>
        <button className="btn sm" disabled={!!f.part} onClick={() => runFix("onaccess_off").then(() => loadRealtime())}>Turn off</button></div></div>
    ) : !e?.daemon.alive ? (
      <p className="muted">It needs the daemon (clamd) running: set that up in the Engine step first, or skip this for now.</p>
    ) : <>
      <div className="field">
        <label>Folders to watch</label>
        <small>{paths.length ? paths.map(x => (
          <span key={x} className="mono" style={{ display: "inline-flex", alignItems: "center", gap: 4, marginRight: 10 }}>{x}
            <button className="btn ghost sm" style={{ height: 20, padding: "0 4px" }} aria-label={`Stop watching ${x}`} onClick={() => setPaths(paths.filter(y => y !== x))}><Icon n="x" s={12} /></button>
          </span>)) : "None yet"}</small>
        <div className="ctl"><button className="btn sm" onClick={add}><Icon n="plus" s={14} />Add folder</button></div>
      </div>
      {r?.moves && <div className="banner"><Icon n="alert" s={20} /><div className="grow">
        <b>Caught files go to an admin-only folder</b>
        <p>This system's clamonacc service moves every file it flags to <span className="mono">{r.moves}</span>. They won't show in ClamPearl's Quarantine, only an admin can restore them (sudo), and ClamPearl isn't told, so a flagged file just disappears. A false alarm on one of your own files would go there too.{r.log && <> What it caught is logged in <span className="mono">{r.log}</span>.</>}</p>
      </div></div>}
      {info && <Changes part={info.onaccess} extra={[...paths.filter(p => !r?.paths.includes(p) && !info.onaccess.changes.some(c => c.includes(p))).map(p => `Watch ${p}`), ...(r?.moves ? [`Create ${r.moves} (where it moves the threats it catches) if it's missing`] : []), `Start ${info.onaccess.service} now and with the computer`]} />}
      <div className="row"><button className="btn primary" disabled={!!f.part || !paths.length} onClick={turnOn}><Icon n="vault" />Turn on real-time protection</button></div>
    </>}
    <Progress />
  </>;
}

let suggested = false; // a weekly scan is suggested once; turning it off afterwards sticks

function Habits({ info }: { info: SetupInfo | null }) {
  const s = settings.use();
  const noTray = info?.tray === false;
  useEffect(() => {
    if (suggested) return;
    suggested = true;
    if (settings.get().schedule.every === "off") setSchedule({ every: "week" });
    if (noTray && settings.get().tray) setSetting("tray", false);
  }, [noTray]);
  return <>
    <h1>Keep protected</h1>
    <p className="lead">A regular scan catches what slipped in. ClamPearl suggests a weekly Quick Scan of the folders new files land in.</p>
    <Scheduled />
    <section className="card flat">
      <div className="field">
        <label>Keep running in the tray</label>
        <small>{noTray ? "This desktop has no system tray (GNOME needs the AppIndicator extension), so closing ClamPearl quits it and scheduled scans run only while it's open."
          : "Closing the window leaves ClamPearl in the tray, so scheduled scans still run."}</small>
        <div className="ctl"><Switch label="Keep running in the tray" on={s.tray} disabled={noTray && !s.tray} set={x => setSetting("tray", x)} /></div>
      </div>
      <Autostart />
      <div className="field">
        <label>Quarantine threats automatically</label>
        <small>Off is safer at first: a false alarm would be moved without asking. You can always quarantine from the results.</small>
        <div className="ctl"><Switch label="Quarantine automatically" on={s.autoQuarantine} set={x => setSetting("autoQuarantine", x)} /></div>
      </div>
    </section>
  </>;
}

function Done() {
  const e = env.use();
  const r = realtime.use();
  const s = settings.use();
  const next = nextSlot(s.schedule, new Date());
  const row = (ok: boolean | null, title: string, text: ReactNode) => (
    <div className="item" key={title} style={{ gridTemplateColumns: "auto 1fr" }}>
      <div className={`ico ${ok ? "ok" : ok === null ? "mute" : ""}`}><Icon n={ok ? "check" : ok === null ? "min" : "alert"} /></div>
      <div className="what"><b>{title}</b><span>{text}</span></div>
    </div>
  );
  const can = !!toolPath(e, "clamscan") && !!e?.version?.db;
  return <>
    <h1>{can ? "You're ready" : "Almost ready"}</h1>
    <p className="lead">{can ? "Here's how ClamPearl is set up. Start with a Quick Scan to see it work." : "A few things still need doing before ClamPearl can scan. Settings has each of them."}</p>
    <div className="list card flat">
      {row(!!toolPath(e, "clamscan"), "ClamAV", toolPath(e, "clamscan") ? `version ${e?.version?.engine ?? "?"}` : "not installed")}
      {row(!!e?.version?.db, "Signatures", e?.version?.db ? `version ${e.version.db}${e.freshclam_service ? ", updated by the system" : s.autoUpdate && e.platform !== "linux" ? ", updated daily" : ""}` : "not downloaded")}
      {row(s.engine === "clamscan" ? null : !!e?.daemon.alive, "Engine", s.engine === "clamscan" ? "standalone" : e?.daemon.alive ? "daemon (clamd) running" : "daemon not running yet: standalone until it is")}
      {e?.platform === "linux" && r?.unit && row(r.state === "active" ? true : null, "Real-time protection", r.state === "active" ? `watching ${r.paths.join(", ")}` : "off")}
      {row(next ? true : null, "Scheduled scans", next ? `next ${new Date(next * 1000).toLocaleString(undefined, { weekday: "long", hour: "2-digit", minute: "2-digit" })}` : "off")}
    </div>
    <div className="row">
      <button className="btn primary" disabled={!can} onClick={() => { finish(); startScan("quick"); }}><Icon n="bolt" />Run first Quick Scan</button>
      <button className="btn" onClick={finish}>Go to the dashboard</button>
    </div>
  </>;
}

export default function Welcome() {
  const e = env.use();
  const info = setupInfo.use();
  const r = realtime.use();
  const f = fixing.use();
  const updating = update.use(u => u.running);
  const [i, setI] = useState(0);
  useEffect(() => { loadSetup(); loadRealtime(); }, []);
  const linux = e?.platform === "linux";
  const steps: Step[] = ["hello", "clamav", "signatures", "engine", ...(linux && (info?.onaccess.service || r?.unit) ? ["realtime" as const] : []), "habits", "done"];
  const step = steps[Math.min(i, steps.length - 1)];
  const go = (to: number) => {
    if (busy()) return;
    if (!fixing.get().part) fixing.set({ part: null, lines: [], error: null, done: null });
    setI(Math.max(0, Math.min(steps.length - 1, to)));
  };
  const has = !!toolPath(e, "clamscan");
  const working = !!f.part || updating;
  const nextLabel = step === "hello" ? "Get started" : step === "clamav" && !has ? "Install first" : step === "signatures" && !e?.version?.db ? "Skip for now"
    : step === "realtime" && r?.state !== "active" ? "Skip" : "Next";
  return (
    <div className="wizard">
      <ol className="steps" aria-label="Setup steps">
        {steps.map((s, n) => <li key={s} className={n === i ? "on" : n < i ? "done" : ""} aria-current={n === i ? "step" : undefined}>{LABEL[s]}</li>)}
      </ol>
      <section className="wizard-body">
        {step === "hello" && <Hello info={info} />}
        {step === "clamav" && <ClamAV info={info} />}
        {step === "signatures" && <Signatures info={info} />}
        {step === "engine" && <Engine info={info} />}
        {step === "realtime" && <RealTime info={info} />}
        {step === "habits" && <Habits info={info} />}
        {step === "done" && <Done />}
      </section>
      {step !== "done" && (
        <div className="wizard-foot">
          <button className="btn ghost" disabled={working} onClick={finish}>Skip setup</button>
          <span className="grow" />
          {i > 0 && <button className="btn" disabled={working} onClick={() => go(i - 1)}>Back</button>}
          <button className="btn primary" disabled={working || (step === "clamav" && !has)} onClick={() => go(i + 1)} autoFocus>{nextLabel}</button>
        </div>
      )}
    </div>
  );
}
