import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getVersion } from "@tauri-apps/api/app";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { open } from "@tauri-apps/plugin-dialog";
import Pearl from "../Pearl";
import { Icon } from "../ui";
import logo from "../logo.svg";
import type { Mood } from "../api";

/** What setup-tauri/src/main.rs `detect` answers. */
type Found = { installed: boolean; version: string; path: string; all_users: boolean; default_user: string; default_all: string; os: "windows" | "macos" | "linux" };
type OnProgress = (pct: number, step: string) => void;

// In a plain browser (npm run dev, then /installer.html) or with ?mock, nothing is installed: the screens play out with
// made-up answers. ?installed shows the Update / Repair / Uninstall screen, ?fail makes it fail halfway, ?os=macos|linux.
const q = new URLSearchParams(location.search);
const mocked = q.has("mock") || !("__TAURI_INTERNALS__" in window);
const fake = (onProgress: OnProgress) => new Promise<void>((done, fail) => {
  let p = 0;
  const t = setInterval(() => {
    p += 4;
    onProgress(p, p < 20 ? "Unpacking…" : p < 90 ? "Copying files…" : "Adding shortcuts…");
    if (q.has("fail") && p >= 60) { clearInterval(t); fail("Couldn't write to the folder you picked. Try a different location."); }
    if (p >= 100) { clearInterval(t); done(); }
  }, 120);
});
/** Runs an install or uninstall, passing its progress along. */
const withProgress = async (onProgress: OnProgress, cmd: string, args: Record<string, unknown>) => {
  const off = await listen<[number, string]>("progress", e => onProgress(...e.payload));
  try { await invoke(cmd, args); } finally { off(); }
};
const api = mocked ? {
  version: async () => "1.0.0",
  detect: async (): Promise<Found> => {
    const os = (q.get("os") ?? "windows") as Found["os"];
    const user = { windows: "C:\\Users\\you\\AppData\\Local\\ClamPearl", macos: "", linux: "/home/you/.local/bin" }[os];
    return { installed: q.has("installed"), version: "0.0.9", path: user || "/Applications/ClamPearl.app", all_users: false,
      default_user: user, default_all: os === "windows" ? "C:\\Program Files\\ClamPearl" : user, os };
  },
  install: (onProgress: OnProgress) => fake(onProgress),
  uninstall: (onProgress: OnProgress) => fake(onProgress),
  launch: async () => {},
  close: () => {},
} : {
  version: getVersion,
  detect: () => invoke<Found>("detect"),
  install: (onProgress: OnProgress, dir: string, allUsers: boolean, desktop: boolean) => withProgress(onProgress, "install", { dir, allUsers, desktop }),
  uninstall: (onProgress: OnProgress, path: string) => withProgress(onProgress, "uninstall", { path }),
  launch: (path: string) => invoke("launch", { path }),
  close: () => getCurrentWindow().close(),
};

const WHERE = { windows: "your Start menu", macos: "Applications and Launchpad", linux: "your apps menu" };
type Screen = "welcome" | "installing" | "done" | "failed";
type Verb = "Install" | "Update" | "Repair" | "Uninstall";

export default function Setup() {
  const [found, setFound] = useState<Found | null>(null);
  const [version, setVersion] = useState("");
  const [screen, setScreen] = useState<Screen>("welcome");
  const [dir, setDir] = useState<string | null>(null); // null: the default folder for the picked mode
  const [everyone, setEveryone] = useState(false);
  const [desktop, setDesktop] = useState(true);
  const [openNow, setOpenNow] = useState(true);
  const [prog, setProg] = useState({ pct: 0, step: "" });
  const [err, setErr] = useState("");
  const [verb, setVerb] = useState<Verb>("Install");
  useEffect(() => {
    api.version().then(setVersion, () => {});
    api.detect().then(setFound, e => { setErr(String(e)); setScreen("failed"); });
  }, []);

  const win = found?.os === "windows", choose = win || found?.os === "linux"; // macOS always goes in Applications
  // || not ??: on macOS the defaults are empty strings
  const path = found?.installed ? found.path : dir ?? ((everyone ? found?.default_all : found?.default_user) || found?.path || "");
  const allUsers = found?.installed ? found.all_users : everyone;

  async function pick() {
    const d = await open({ directory: true, defaultPath: path }).catch(() => null);
    // a picked parent folder gets its own ClamPearl folder inside, the way most installers do it
    if (typeof d === "string") setDir(/[\\/]ClamPearl[\\/]?$/i.test(d) ? d : `${d.replace(/[\\/]$/, "")}${win ? "\\" : "/"}ClamPearl`);
  }

  async function run(what: Verb) {
    setVerb(what); setScreen("installing"); setErr(""); setProg({ pct: 0, step: "Starting…" });
    const onProgress: OnProgress = (pct, step) => setProg({ pct, step });
    try {
      await (what === "Uninstall" ? api.uninstall(onProgress, path) : api.install(onProgress, path, allUsers, desktop || (win && allUsers)));
      setScreen("done");
    } catch (e) { setErr(String(e)); setScreen("failed"); }
  }

  async function finish() {
    if (verb !== "Uninstall" && openNow) await api.launch(path).catch(() => {});
    api.close();
  }

  const mood: Mood = screen === "installing" ? (verb === "Uninstall" ? "updating" : "scanning") : screen === "failed" ? "threat"
    : screen === "done" && verb !== "Uninstall" ? "safe" : "idle";
  useEffect(() => { document.documentElement.dataset.state = mood; }, [mood]);
  const title = {
    welcome: found?.installed ? "ClamPearl is installed" : "Install ClamPearl",
    installing: { Install: "Installing…", Update: "Updating…", Repair: "Repairing…", Uninstall: "Uninstalling…" }[verb],
    done: verb === "Uninstall" ? "ClamPearl is gone" : verb === "Update" ? "All up to date!" : "ClamPearl is ready!",
    failed: "That didn't work",
  }[screen];

  return (
    <>
      <div className="aurora" aria-hidden><i /><i /></div>
      <div className="setup">
        <header className="winbar" data-tauri-drag-region>
          <div className="brand"><img src={logo} alt="" />ClamPearl Setup</div>
          <div className="spacer" data-tauri-drag-region />
          <div className="winctl">
            <button aria-label="Minimize" onClick={() => getCurrentWindow().minimize()}><Icon n="min" s={14} /></button>
            <button className="close" aria-label="Close" onClick={api.close} disabled={screen === "installing"}><Icon n="x" s={14} /></button>
          </div>
        </header>
        <main className="setup-body">
          <div className="setup-hero">
            <Pearl mood={mood} size={170} />
            <div>
              <h1>{title}</h1>
              {version && <span className="muted mono">v{version}{found?.installed && found.version && screen === "welcome" ? ` · you have v${found.version}` : ""}</span>}
            </div>
          </div>

          {!found && screen !== "failed" ? <p className="lead">Looking around…</p>

          : screen === "welcome" && found?.installed ? <>
            <p className="lead">Update to the new version, fix a broken install, or remove ClamPearl from this computer. Quarantined files and settings are kept either way.</p>
            <div className="row end">
              <button className="btn ghost danger" onClick={() => run("Uninstall")}>Uninstall</button>
              <button className="btn" onClick={() => run("Repair")}>Repair</button>
              <button className="btn primary" onClick={() => run("Update")} autoFocus><Icon n="update" />Update</button>
            </div>
          </>

          : screen === "welcome" ? <>
            <p className="lead">A friendly window onto ClamAV, the free antivirus engine. This takes about a minute.</p>
            {choose ? <>
              <label>Install to
                <div className="row"><input type="text" value={path} onChange={e => setDir(e.target.value)} spellCheck={false} /><button className="btn" onClick={pick}>Change</button></div>
              </label>
              {win && <div className="seg" role="radiogroup" aria-label="Install for" style={{ alignSelf: "flex-start" }}>
                <button role="radio" aria-checked={!everyone} className={everyone ? "" : "on"} onClick={() => { setEveryone(false); setDir(null); }}>Just me</button>
                <button role="radio" aria-checked={everyone} className={everyone ? "on" : ""} onClick={() => { setEveryone(true); setDir(null); }}>Everyone on this PC</button>
              </div>}
            </> : <p className="muted" style={{ margin: 0 }}>Installs to <span className="mono">{path}</span></p>}
            {/* installing for everyone always adds the shared desktop shortcut: removing it again would need another admin prompt */}
            {choose && !(win && everyone) && <label className="check"><input type="checkbox" checked={desktop} onChange={e => setDesktop(e.target.checked)} />Add a desktop shortcut</label>}
            <div className="row end">
              <button className="btn ghost" onClick={api.close}>Cancel</button>
              <button className="btn primary" onClick={() => run("Install")} disabled={!path.trim()} autoFocus>Install</button>
            </div>
          </>

          : screen === "installing" ? <>
            <div className="meter" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={prog.pct} aria-label={prog.step}><i style={{ width: `${prog.pct}%` }} /></div>
            <div className="row muted">{prog.step}<span style={{ marginLeft: "auto" }} className="mono">{prog.pct}%</span></div>
          </>

          : screen === "done" ? <>
            <p className="lead">{verb === "Uninstall" ? "Thanks for trying it. ClamAV itself and your quarantined files weren't touched." : `Find it in ${WHERE[found?.os ?? "windows"]} any time. ClamPearl needs ClamAV installed; it'll show you how if it isn't.`}</p>
            {verb !== "Uninstall" && <label className="check"><input type="checkbox" checked={openNow} onChange={e => setOpenNow(e.target.checked)} />Open ClamPearl now</label>}
            <div className="row end"><button className="btn primary" onClick={finish} autoFocus>Finish</button></div>
          </>

          : <>
            <div className="banner bad" style={{ margin: 0 }}><Icon n="alert" s={20} /><div className="grow">{err}</div></div>
            <div className="row end">
              <button className="btn ghost" onClick={() => navigator.clipboard.writeText(err).catch(() => {})}><Icon n="files" />Copy details</button>
              {found && <button className="btn primary" onClick={() => run(verb)}><Icon n="update" />Try again</button>}
            </div>
          </>}
        </main>
      </div>
    </>
  );
}
