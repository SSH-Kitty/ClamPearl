import { useEffect, useState } from "react";
import { ago, clamdStats, env, fileName, history, nextSlot, parseDbDate, pendingDrives, realtime, runUpdate, scan, scanPct, setSetting, settings, setupInfo, startScan, toolPath, update, updates, vault, type Mood, type Stats } from "../api";
import Pearl from "../Pearl";
import { ErrorBanner, INSTALL_URL, Icon, RollingNumber, installText, view } from "../ui";
import { openUrl } from "@tauri-apps/plugin-opener";
import { pickAndScan } from "./Scan";

const took = (s: number) => s < 60 ? `${Math.max(1, s)} s` : s < 3600 ? `${Math.round(s / 60)} min` : `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min`;
const KIND: Record<string, string> = { quick: "Quick Scan", deep: "Deep Scan", custom: "Custom Scan", mail: "Mail Scan" };
const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? "" : "s"}`;

function Hero({ mood }: { mood: Mood }) {
  const running = scan.use(s => s.running);
  const loading = scan.use(s => s.phase === "loading");
  const scanned = scan.use(s => s.scanned);
  const open = scan.use(s => s.open.length);
  const pctRaw = scan.use(s => scanPct(s));
  const summary = scan.use(s => s.summary);
  const e = env.use();
  const newest = history.use(h => h[0]); // both hooks always run; the scan's own summary wins
  const last = summary ?? newest;
  const pct = pctRaw === null ? null : Math.floor(pctRaw * 100);
  const can = !running && !!toolPath(e, "clamscan");
  const where = e?.quick_targets.map(fileName).join(", ") || "your usual folders";
  const [title, text] = {
    idle: [<>Ready when <em>you</em> are</>, `Click Pearl for a Quick Scan of ${where}.`],
    safe: [<>You're <em>protected</em></>, last ? `Last ${KIND[last.kind] ?? "scan"} ${ago(last.finished)}: ${last.scanned.toLocaleString()} files, nothing left to deal with.` : ""],
    scanning: [<>Scanning{pct !== null && <> <em>{pct}%</em></>}</>, loading ? "Loading virus signatures. This takes a few seconds." : `${scanned.toLocaleString()} files checked so far.`],
    updating: [<>Fetching <em>new signatures</em></>, "ClamAV is downloading the latest threat definitions."],
    threat: [<><em>{plural(open, "threat")}</em> found</>, "Quarantine them to lock them away safely, or delete them for good."],
  }[running ? "scanning" : mood];
  const sub = running && open ? ` ${plural(open, "threat")} found so far.` : "";
  return (
    <section className="card hero flat">
      <Pearl mood={mood} size={260} onClick={can ? () => startScan("quick") : undefined} />
      <div style={{ position: "relative" }}>
        <h2>{title}</h2>
        <p>{text}{sub}</p>
        <div className="actions">
          {mood === "threat" && !running ? <button className="btn primary" onClick={() => view.set("scan")}><Icon n="alert" />Review threats</button>
            : running ? <button className="btn primary" onClick={() => view.set("scan")}><Icon n="scan" />Watch live</button>
            : <button className="btn primary" disabled={!can} onClick={() => startScan("quick")}><Icon n="bolt" />Quick Scan</button>}
          <button className="btn" disabled={!can} onClick={() => { startScan("deep"); view.set("scan"); }}><Icon n="drive" />Deep Scan</button>
          <button className="btn" disabled={!can} onClick={() => pickAndScan(true)}><Icon n="folder" />Choose folders…</button>
        </div>
      </div>
    </section>
  );
}

/** Threats and files counters: the current scan while one runs or just finished, else the last one in history. */
function Counters() {
  const live = scan.use(s => s.running || !!s.summary);
  const running = scan.use(s => s.running);
  const found = scan.use(s => s.found);
  const scanned = scan.use(s => s.scanned);
  const open = scan.use(s => s.open.length);
  const summary = scan.use(s => s.summary);
  const newest = history.use(h => h[0]);
  const latest = summary ?? newest;
  const threats = live ? found : latest?.threats.length ?? 0;
  const past = history.use().slice(0, 10).reverse();
  return <>
    <section className="card tile">
      <h3><Icon n="bug" s={14} />Threats {live ? "this scan" : "last scan"}</h3>
      <div className={`big${threats ? " hot" : ""}`}><RollingNumber value={threats} /></div>
      <div className="sub">{open > 0 ? <><b style={{ color: "var(--threat)" }}>{open}</b> waiting for you</> : "all dealt with"}</div>
      {past.length > 1 && <Bars values={past.map(r => r.threats.length)} hot={past.map(r => r.threats.length > 0)} what="threats" />}
    </section>
    <section className="card tile">
      <h3><Icon n="files" s={14} />Files scanned</h3>
      <div className="big"><RollingNumber value={live ? scanned : latest?.scanned ?? 0} /></div>
      <div className="sub">{running ? "and counting" : latest ? <>{KIND[latest.kind] ?? "Scan"} {ago(latest.finished)}</> : "No scans yet"}</div>
      {past.length > 1 && <Bars values={past.map(r => r.scanned)} what="files" />}
    </section>
  </>;
}

/** The last few scans as tiny bars, oldest on the left. */
function Bars({ values, hot, what }: { values: number[]; hot?: boolean[]; what: string }) {
  const max = Math.max(1, ...values);
  return (
    <div className="bars" title={`Last ${values.length} scans, newest on the right`}>
      {values.map((v, i) => <i key={i} className={hot?.[i] ? "hot" : ""} style={{ height: `${Math.max(7, (v / max) * 100)}%` }} title={`${v.toLocaleString()} ${what}`} />)}
    </div>
  );
}

function Signatures() {
  const e = env.use();
  const updating = update.use(u => u.running);
  const list = updates.use();
  const v = e?.version;
  const date = parseDbDate(v?.db_date ?? null);
  const stale = date !== null && Date.now() / 1000 - date > 3 * 86400;
  return (
    <section className="card tile">
      <h3><Icon n="db" s={14} />Signatures<span className="grow" />{e?.freshclam_service && <span className="muted" style={{ textTransform: "none", letterSpacing: 0 }}>auto-updating</span>}</h3>
      <div className="big">{v?.db ? <RollingNumber value={v.db} plain /> : "—"}</div>
      <div className="sub">{date ? <>Released <b style={{ color: stale ? "var(--warn)" : undefined }}>{ago(date)}</b> · engine {v?.engine}</> : "No signatures downloaded yet"}</div>
      <div className="timeline" title="Recent updates, newest on the right">
        {list.slice(0, 7).reverse().flatMap((r, i) => [i ? <i key={`l${i}`} /> : null, <b key={`b${i}`} className={r.ok ? "" : "bad"} title={`${ago(r.at)}: ${r.ok ? `version ${r.db ?? "?"}` : r.message}`} />])}
        {list.length === 0 && <span className="muted" style={{ fontSize: 12 }}>No updates from ClamPearl yet</span>}
      </div>
      <div className="foot">
        <button className="btn sm" disabled={updating || !toolPath(e, "freshclam")} onClick={() => { runUpdate(); view.set("updates"); }}>
          <Icon n="update" s={14} />{updating ? "Updating…" : "Update now"}
        </button>
      </div>
    </section>
  );
}

function Engine() {
  const e = env.use();
  const engine = settings.use(s => s.engine);
  const [stats, setStats] = useState<Stats | null>(null);
  const alive = !!e?.daemon.alive;
  useEffect(() => {
    if (!alive) return;
    // one request at a time, and none while the window is hidden in the tray
    let t = 0, stop = false;
    const poll = async () => {
      if (!document.hidden) await clamdStats().then(setStats, () => setStats(null));
      if (!stop) t = window.setTimeout(poll, 3000);
    };
    poll();
    return () => { stop = true; clearTimeout(t); };
  }, [alive]);
  const using = engine === "clamscan" || (engine === "auto" && !alive) ? "clamscan" : "clamd";
  return (
    <section className="card tile">
      <h3><Icon n="cpu" s={14} />Engine</h3>
      <div style={{ fontSize: 20, fontWeight: 600 }}>{using === "clamd" ? "Daemon (clamd)" : "Standalone (clamscan)"}</div>
      {alive && stats ? (
        <div style={{ marginTop: 12 }}>
          <div className="kv"><span>Threads</span><b>{stats.live} / {stats.max}</b></div>
          <div className="meter"><i style={{ width: `${(stats.live / Math.max(1, stats.max)) * 100}%` }} /></div>
          <div className="kv"><span>Queue</span><b>{stats.queue}</b></div>
          {stats.memMb !== null && <div className="kv" style={{ marginTop: 6 }}><span>Memory</span><b>{stats.memMb.toLocaleString()} MB</b></div>}
        </div>
      ) : (
        <div className="sub">
          {alive ? "clamd is running." : e?.daemon.socket ? <>clamd isn't running at <span className="mono">{e.daemon.socket}</span>. Each scan loads signatures itself, which takes a few seconds and about 1 GB of memory.</>
            : "clamd isn't set up. Each scan loads signatures itself, which takes a few seconds and about 1 GB of memory."}
        </div>
      )}
      <div className="foot"><button className="btn sm" onClick={() => view.set("settings")}><Icon n="gear" s={14} />Engine settings</button></div>
    </section>
  );
}

/** Real-time protection (Linux) and the next scheduled scan. */
function Protection() {
  const r = realtime.use();
  const sc = settings.use(s => s.schedule);
  const next = nextSlot(sc, new Date());
  const live = r?.unit ? r.state === "active" : null;
  const e = env.use();
  const auto = settings.use(s => s.autoUpdate);
  const last = history.use(h => h[0]);
  const on = (v: boolean) => (v ? { color: "var(--safe)" } : undefined);
  return (
    <section className="card tile">
      <h3><Icon n="vault" s={14} />Protection</h3>
      {live !== null && <div className="kv"><span>Real-time</span><b style={on(live)}>{live ? "on" : r?.state === "failed" ? "failed" : "off"}</b></div>}
      <div className="kv"><span>Signature updates</span><b style={on(!!e?.freshclam_service || auto)}>{e?.freshclam_service ? "system" : auto ? "automatic" : "manual"}</b></div>
      <div className="kv"><span>Last scan</span><b>{last ? ago(last.finished) : "never"}</b></div>
      <div className="kv"><span>Next scan</span>
        <b>{next ? new Date(next * 1000).toLocaleString(undefined, { weekday: "short", hour: "2-digit", minute: "2-digit" }) : "not scheduled"}</b></div>
      <div className="foot"><button className="btn sm" onClick={() => view.set("settings")}><Icon n="clock" s={14} />{next ? "Change schedule" : "Schedule scans"}</button></div>
    </section>
  );
}

function Vault() {
  const q = vault.use();
  const n = q.length;
  const recent = [...q].sort((a, b) => b.at - a.at).slice(0, 2);
  return (
    <section className="card tile">
      <h3><Icon n="vault" s={14} />Quarantine</h3>
      <div className="big"><RollingNumber value={n} /></div>
      <div className="sub">{n ? "files locked away where they can't run" : "Nothing locked away"}</div>
      {recent.map(x => <div className="kv" key={x.id} style={{ marginTop: 8 }} title={x.original}><span className="mono" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{x.threat}</span><b>{ago(x.at)}</b></div>)}
      <div className="foot"><button className="btn sm" onClick={() => view.set("vault")}><Icon n="vault" s={14} />Open quarantine</button></div>
    </section>
  );
}

/** What's on and what isn't, each with the click that fixes it. */
function Health() {
  const e = env.use(), s = settings.use(), r = realtime.use(), last = history.use(h => h[0]), open = scan.use(x => x.open.length);
  const date = parseDbDate(e?.version?.db_date ?? null);
  const now = Date.now() / 1000;
  const checks: [boolean, string, string, () => void][] = [
    [!!date && now - date < 3 * 86400, "Signatures are up to date", "Update now", () => { runUpdate(); view.set("updates"); }],
    [!!last && now - last.finished < 7 * 86400, "Scanned in the last week", "Quick Scan", () => startScan("quick")],
    [s.schedule.every !== "off" || s.profiles.some(p => p.schedule.every !== "off"), "Scans run on a schedule", "Schedule", () => view.set("settings")],
    ...(r?.unit ? [[r.state === "active", "Real-time protection is on", "Settings", () => view.set("settings")] as [boolean, string, string, () => void]] : []),
    [s.pua, "Looks for unwanted apps (PUA)", "Turn on", () => setSetting("pua", true)],
    [s.shield, "New downloads are checked", "Turn on", () => setSetting("shield", true)],
    [!open, "No threats waiting", "Review", () => view.set("scan")],
  ];
  const ok = checks.filter(c => c[0]).length;
  return (
    <section className="card tile health">
      <h3><Icon n="heart" s={14} />Protection health</h3>
      <div className="score" style={{ color: ok === checks.length ? "var(--safe)" : ok < checks.length - 2 ? "var(--warn)" : undefined }}>{Math.round((ok / checks.length) * 100)}<small>%</small></div>
      <ul style={{ marginTop: 10 }}>
        {checks.map(([good, text, label, fix]) => (
          <li key={text}><span className={good ? "ok" : "no"}><Icon n={good ? "check" : "alert"} s={14} /></span><span>{text}</span>
            {!good && <button className="btn sm ghost" onClick={fix}>{label}</button>}</li>
        ))}
      </ul>
    </section>
  );
}

/** A drive plugged in while ClamPearl runs (Settings: USB drives "Ask"). */
function Drives() {
  const list = pendingDrives.use();
  const running = scan.use(s => s.running);
  if (!list.length) return null;
  const drop = (d: string) => pendingDrives.set(l => l.filter(x => x !== d));
  return <>{list.map(d => (
    <div className="banner" key={d}>
      <Icon n="usb" s={20} />
      <div className="grow"><b>{fileName(d)} was plugged in</b><p>Scan it before opening files from it? <span className="mono">{d}</span></p>
        <div style={{ display: "flex", gap: 8 }}>
          <button className="btn sm primary" disabled={running} onClick={() => { drop(d); view.set("scan"); startScan("custom", [d]); }}>Scan drive</button>
          <button className="btn sm ghost" onClick={() => drop(d)}>Not now</button>
        </div></div>
    </div>
  ))}</>;
}

function Recent() {
  const h = history.use();
  return (
    <section className="card recent">
      <h3><Icon n="clock" s={14} />Recent scans<span className="grow" />{h.length > 0 && <button className="btn sm ghost" style={{ textTransform: "none", letterSpacing: 0 }} onClick={() => view.set("history")}>View all</button>}</h3>
      <div className="list">
        {h.length === 0 && <div className="empty-state"><Icon n="clock" s={26} />No scans yet. Your scans and what they found show up here.</div>}
        {h.slice(0, 5).map((r, i) => (
          <div className="item scan-row" key={`${r.started}-${i}`}>
            <div className={`ico ${r.outcome === "threats" ? "" : r.outcome === "clean" ? "ok" : "mute"}`}><Icon n={r.outcome === "threats" ? "bug" : r.outcome === "clean" ? "check" : "x"} /></div>
            <div className="what">
              <b>{KIND[r.kind] ?? r.kind}<span className={`state ${r.outcome}`}>{r.outcome === "threats" ? plural(r.threats.length, "threat") : r.outcome}</span></b>
              {/* folder names, not full paths: every Quick Scan starts with the same /home/<you>/ */}
              <span className="where" title={r.targets.join("\n")}>{r.targets.map(t => fileName(t) || t).join(" · ")}</span>
            </div>
            <div className="when"><b>{ago(r.finished)}</b><span>{r.scanned.toLocaleString()} files · {took(r.finished - r.started)}</span></div>
          </div>
        ))}
      </div>
    </section>
  );
}

export default function Dashboard({ mood }: { mood: Mood }) {
  const e = env.use();
  const error = scan.use(s => s.error);
  const info = setupInfo.use();
  const missing = e && !toolPath(e, "clamscan");
  return (
    <>
      {missing && (
        <div className="banner bad">
          <Icon n="alert" s={20} />
          <div className="grow">
            <b>ClamAV isn't installed</b>
            <p>ClamPearl uses ClamAV, the free open-source antivirus engine, to do the actual scanning. Install it, then reopen ClamPearl (or point to it in Settings).</p>
            <pre className="selectable">{installText(e.platform, info)}</pre>
            <div style={{ display: "flex", gap: 8 }}>
              <button className="btn sm primary" onClick={() => view.set("welcome")}>Open setup</button>
              <button className="btn sm ghost" onClick={() => openUrl(INSTALL_URL)}>Installation guide</button>
            </div>
          </div>
        </div>
      )}
      {e && !missing && !e.version?.db && <ErrorBanner error={{ message: "No supported database files found", help: { kind: "no_database", title: "No virus signatures yet", explain: "ClamAV recognises threats by their signatures, and none have been downloaded on this computer. Download them once (about 200 MB), then scan.", fix: "update", fix_label: "Download signatures" } }} />}
      {error && <ErrorBanner error={error} />}
      <Drives />
      <div className="dash">
        <Hero mood={mood} />
        <Counters />
        <Signatures />
        <Engine />
        <Protection />
        <Vault />
        <Health />
        <Recent />
      </div>
    </>
  );
}
