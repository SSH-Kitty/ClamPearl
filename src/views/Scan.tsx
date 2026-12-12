import { useEffect, useRef, useState } from "react";
import { ask, open } from "@tauri-apps/plugin-dialog";
import { allowThreat, cancelScan, deleteThreat, env, fetchUrl, fileName, ignoreThreat, pauseScan, quarantine, scan, scanPct, setSetting, settings, startScan, toCmdError, toolPath, type Engine, type Threat } from "../api";
import { ErrorBanner, Icon, LogStream, ProgressRing, RollingNumber, details, quarantineAndReport, toast, view } from "../ui";

/** Custom Scan: the OS picker, then straight into the scan. Folders and files are separate pickers on most systems. */
export async function pickAndScan(folders: boolean) {
  const picked = await open({ directory: folders, multiple: true, title: folders ? "Folders to scan" : "Files to scan" });
  const paths = picked === null ? [] : Array.isArray(picked) ? picked : [picked];
  if (!paths.length) return;
  view.set("scan");
  startScan("custom", paths);
}

const act = (f: () => Promise<unknown>, done: string) => f().then(() => toast(done)).catch(e => toast(toCmdError(e).message, true));

async function remove(t: Threat) {
  if (await ask(`Delete ${fileName(t.path)} permanently? It can't be restored afterwards.`, { title: "Delete file", kind: "warning", okLabel: "Delete" }))
    act(() => deleteThreat(t), `Deleted ${fileName(t.path)}`);
}

function Threats() {
  const list = scan.use(s => s.open);
  const running = scan.use(s => s.running);
  if (!list.length) return null;
  return (
    <section className="card flat" style={{ marginBottom: 16, borderColor: "color-mix(in srgb, var(--threat) 40%, transparent)" }}>
      <h3><Icon n="bug" s={14} />Threats found<span className="grow" />
        {!running && list.length > 1 && <button className="btn sm primary" onClick={() => quarantineAndReport(list)}>Quarantine all</button>}
      </h3>
      <div className="list">
        {list.map(t => (
          <div className="item" key={t.path}>
            <div className="ico"><Icon n="bug" /></div>
            <div className="what"><b>{fileName(t.path)} <span className="tag" style={{ display: "inline" }}>{t.name}</span></b><span className="selectable" title={t.path}>{t.path}</span></div>
            <div className="acts">
              <button className="btn sm primary" onClick={() => act(() => quarantine(t), `${fileName(t.path)} is in quarantine`)}><Icon n="vault" s={14} />Quarantine</button>
              <button className="btn sm danger" onClick={() => remove(t)}><Icon n="trash" s={14} />Delete</button>
              <button className="btn sm ghost" title="Leave it where it is, and don't flag this file for this again" onClick={() => { allowThreat(t); toast(`${fileName(t.path)} won't be flagged for ${t.name} again`); }}>Always allow</button>
              <button className="btn sm ghost" title="Leave the file where it is, this time" onClick={() => ignoreThreat(t)}>Ignore</button>
              <button className="btn sm ghost" aria-label="Details" title="Details" onClick={() => details.set({ path: t.path, sig: t.name })}><Icon n="info" s={14} /></button>
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}

/** How the last scan ended, when it didn't find anything to deal with. */
function Outcome() {
  const running = scan.use(s => s.running);
  const sum = scan.use(s => s.summary);
  if (running || !sum) return null;
  if (sum.outcome === "clean") return (
    <div className="banner good">
      <Icon n="check" s={20} />
      <div className="grow"><b>Nothing found</b><p>{sum.scanned.toLocaleString()} files are clean.{sum.errors > 0 && ` ${sum.errors.toLocaleString()} couldn't be read, usually because they belong to another user or the system.`}</p></div>
    </div>
  );
  if (sum.outcome === "cancelled") return <div className="banner"><Icon n="stop" s={20} /><div className="grow"><b>Scan cancelled</b><p>{sum.scanned.toLocaleString()} files were checked before it stopped.</p></div></div>;
  return null;
}

const dur = (s: number) => s < 60 ? "under a minute" : s < 3600 ? `${Math.round(s / 60)} min` : `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min`;

/** Files per second over the last 20 s, and the time left at that pace. */
function Eta() {
  const done = scan.use(s => s.done), total = scan.use(s => s.total), paused = scan.use(s => s.paused);
  const samples = useRef<[number, number][]>([]);
  useEffect(() => { samples.current = []; }, [paused]);
  useEffect(() => {
    const now = performance.now();
    samples.current = [...samples.current.filter(([t]) => now - t < 20000), [now, done]];
  }, [done]);
  if (paused) return <div className="eta">Paused. Nothing is being read until you resume.</div>;
  const s = samples.current, [t0, d0] = s[0] ?? [0, 0], [t1, d1] = s[s.length - 1] ?? [0, 0];
  const rate = t1 > t0 ? (d1 - d0) / ((t1 - t0) / 1000) : 0;
  if (!rate) return <div className="eta">&nbsp;</div>;
  return <div className="eta">{Math.round(rate).toLocaleString()} files/s{total ? ` · about ${dur(Math.max(0, total - done) / rate)} left` : ""}</div>;
}

/** Scan a web link: downloaded into ClamPearl's own folder first, never opened. */
function LinkScan({ can }: { can: boolean }) {
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true);
    try { startScan("custom", [await fetchUrl(url)]); setUrl(""); } catch (e) { toast(toCmdError(e).message, true); } finally { setBusy(false); }
  };
  return (
    <form className={`link-scan${!can ? " off" : ""}`} onSubmit={e => { e.preventDefault(); if (url) go(); }}>
      <div className="link-head"><Icon n="link" /><div><b>Check a link</b><span>Downloaded to ClamPearl's own folder and scanned, never opened.</span></div></div>
      <div className="link-field">
        <input type="url" placeholder="https://example.com/file.zip" aria-label="Link to scan" value={url} onChange={e => setUrl(e.target.value)} disabled={!can || busy} />
        <button className="btn sm primary" disabled={!can || busy || !/^https?:\/\/\S+$/i.test(url.trim())}>{busy ? <>Downloading…</> : <>Scan<Icon n="down" s={13} /></>}</button>
      </div>
    </form>
  );
}

function Progress() {
  const running = scan.use(s => s.running);
  const loading = scan.use(s => s.phase === "loading");
  const total = scan.use(s => s.total);
  const live = scan.use(s => scanPct(s));
  const outcome = scan.use(s => s.summary?.outcome);
  const scanned = scan.use(s => s.scanned);
  const found = scan.use(s => s.found);
  const errors = scan.use(s => s.errors);
  const e = env.use();
  const paused = scan.use(s => s.paused);
  const profiles = settings.use(s => s.profiles);
  const done = !running && outcome && outcome !== "cancelled";
  const pct = done ? 1 : running ? live : 0;
  const can = !running && !!toolPath(e, "clamscan");
  return (
    <section className="card flat">
      <div style={{ display: "grid", placeItems: "center", padding: "8px 0" }}>
        <ProgressRing pct={pct} size={210}>
          <b>{pct === null ? "…" : `${Math.floor(pct * 100)}%`}</b>
          <span>{running ? (loading ? "loading signatures" : total ? `of ${total.toLocaleString()} files` : "counting files") : outcome ? (outcome === "cancelled" ? "cancelled" : "done") : "ready"}</span>
        </ProgressRing>
      </div>
      <div className="stats3">
        <div><b><RollingNumber value={scanned} /></b><span>scanned</span></div>
        <div className={found ? "hot" : ""}><b><RollingNumber value={found} /></b><span>threats</span></div>
        <div><b><RollingNumber value={errors} /></b><span>unreadable</span></div>
      </div>
      {running && <Eta />}
      {running ? (
        <div style={{ display: "flex", gap: 8 }}>
          {e?.platform !== "windows" && <button className="btn grow" style={{ flex: 1 }} onClick={() => pauseScan(!paused).catch(err => toast(toCmdError(err).message, true))}>
            <Icon n={paused ? "play" : "pause"} s={14} />{paused ? "Resume" : "Pause"}</button>}
          <button className="btn danger" style={{ flex: 1 }} onClick={() => cancelScan()}><Icon n="stop" s={14} />Cancel scan</button>
        </div>
      ) : (
        <div className="targets">
          <div className="target-group">
            <h4>Full scans</h4>
          <button className="target" disabled={!can} onClick={() => startScan("quick")}>
            <Icon n="bolt" /><b>Quick Scan</b><span title={e?.quick_targets.join("\n")}>{e?.quick_targets.map(fileName).join(", ") || "Downloads, Desktop, Documents"}</span>
          </button>
          <button className="target" disabled={!can} onClick={() => startScan("deep")}>
            <Icon n="drive" /><b>Deep Scan</b><span>Every drive. Can take an hour or more.</span>
          </button>
          </div>
          <div className="target-group">
            <h4>Custom scans</h4>
          {profiles.map(p => <button key={p.id} className="target" disabled={!can} onClick={() => startScan("custom", p.paths)}>
            <Icon n="folder" /><b>{p.name}</b><span title={p.paths.join("\n")}>{p.paths.map(fileName).join(", ")}</span>
          </button>)}
          <button className="target" disabled={!can} onClick={() => pickAndScan(true)}>
            <Icon n="folder" /><b>Choose folders…</b><span>Scan folders you pick, or drop them on the window</span>
          </button>
          <button className="target" disabled={!can} onClick={() => pickAndScan(false)}>
            <Icon n="files" /><b>Choose files…</b><span>Scan single files</span>
          </button>
          </div>
          <div className="target-group">
            <h4>Other scans</h4>
            {!!e?.mail_targets.length && <button className="target" disabled={!can} onClick={() => startScan("mail")}>
              <Icon n="mail" /><b>Mail Scan</b><span title={e.mail_targets.join("\n")}>Thunderbird and Evolution mail folders</span>
            </button>}
            <LinkScan can={can} />
          </div>
        </div>
      )}
    </section>
  );
}

function Output() {
  const lines = scan.use(s => s.lines);
  const running = scan.use(s => s.running);
  const engine = scan.use(s => s.summary?.engine);
  return (
    <section className="card flat">
      <h3><Icon n="scan" s={14} />Scan activity{running && <span className="live-pill">live</span>}<span className="grow" />
        <span className="legend"><i className="ok" />clean<i className="threat" />threat<i className="error" />unreadable</span>
        {!running && engine && <span className="tag plain">{engine}</span>}</h3>
      <LogStream lines={lines} empty={running ? "Loading virus signatures…" : "Start a scan to see each file as it's checked."} />
    </section>
  );
}

export default function Scan() {
  const running = scan.use(s => s.running);
  const error = scan.use(s => s.error);
  const engine = settings.use(s => s.engine);
  return (
    <>
      <div className="page-head">
        <div className="seg" title="How scans run">
          {(["auto", "clamscan", "clamd"] as Engine[]).map(x => (
            <button key={x} className={engine === x ? "on" : ""} disabled={running} onClick={() => setSetting("engine", x)}>{x === "auto" ? "Auto" : x === "clamd" ? "Daemon" : "Standalone"}</button>
          ))}
        </div>
      </div>
      {error && <ErrorBanner error={error} />}
      <Outcome />
      <Threats />
      <div className="scan-layout">
        <Progress />
        <Output />
      </div>
    </>
  );
}
