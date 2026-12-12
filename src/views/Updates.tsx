import { useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { addRule, ago, cancelUpdate, clamdReload, env, fixing, loadRules, parseDbDate, removeRule, rules, runFix, runUpdate, setSetting, settings, setupInfo, toCmdError, toolPath, update, updates } from "../api";
import { ErrorBanner, Icon, LogStream, RollingNumber, toast } from "../ui";
import { Switch } from "./Settings";

const SOURCES = [
  { id: "sane_malware", name: "Sanesecurity: malware and bad macros", text: "Extra malware hashes, malicious Office macros and links from Sanesecurity's free feeds. A few MB." },
  { id: "sane_phish", name: "Sanesecurity: phishing and scams", text: "Phishing, scam and spam emails and their links. Most useful for Mail Scans." },
];
const err = (e: unknown) => toast(toCmdError(e).message, true);

/** Third-party signatures: on Linux written into the system's freshclam.conf (admin password), else into
 *  ClamPearl's own config, used from the next update. */
function Sources() {
  const on = settings.use(s => s.sources);
  const info = setupInfo.use();
  const e = env.use();
  const f = fixing.use();
  const system = e?.platform === "linux" && !!info?.updater.conf;
  const flip = async (id: string, v: boolean) => {
    const next = v ? [...on, id] : on.filter(x => x !== id);
    if (!system) { setSetting("sources", next); toast("Used from the next update"); return; }
    if (await runFix("sources", next)) { setSetting("sources", next); toast("Saved. New signatures arrive with the next update."); }
    else err(fixing.get().error);
  };
  return (
    <section className="card flat">
      <h3><Icon n="db" s={14} />Extra signature sources</h3>
      <p className="muted" style={{ marginTop: 0, fontSize: 13 }}>Free third-party signatures freshclam downloads beside ClamAV's own. {system ? <>Changes <span className="mono">{info?.updater.conf}</span>, so it asks for the admin password.</> : "Kept in ClamPearl's own update settings."}</p>
      {SOURCES.map(x => (
        <div className="field" key={x.id}>
          <label>{x.name}</label><small>{x.text}</small>
          <div className="ctl"><Switch label={x.name} on={on.includes(x.id)} disabled={!!f.part} set={v => flip(x.id, v)} /></div>
        </div>
      ))}
    </section>
  );
}

/** freshclam.conf's how-often, proxy and mirror (Linux system config). */
function Fresh() {
  const saved = settings.use(s => s.fresh);
  const f = fixing.use();
  const [v, setV] = useState(saved);
  const field = (k: keyof typeof v, label: string, hint: string, ph: string) => (
    <div className="field"><label>{label}</label><small>{hint}</small>
      <div className="ctl"><input aria-label={label} placeholder={ph} value={v[k]} onChange={e => setV({ ...v, [k]: e.target.value.trim() })} /></div></div>
  );
  const apply = async () => {
    if (await runFix("freshclam_opts", [v.checks, v.host, v.port, v.mirror])) { setSetting("fresh", v); toast("freshclam settings saved"); } else err(fixing.get().error);
  };
  return (
    <section className="card flat">
      <h3><Icon n="gear" s={14} />Update settings</h3>
      {field("checks", "Checks per day", "How often the freshclam service looks for new signatures. Fewer avoids the servers' cool-down. Empty: freshclam's default (12).", "12")}
      {field("host", "Proxy server", "Only if this network needs one to reach the internet.", "proxy.example.com")}
      {field("port", "Proxy port", "", "8080")}
      {field("mirror", "Private mirror", "A signature mirror on your own network, if you run one.", "mirror.local")}
      <div style={{ display: "flex", justifyContent: "flex-end" }}><button className="btn sm primary" disabled={!!f.part} onClick={apply}>Save to freshclam.conf</button></div>
    </section>
  );
}

/** The user's own YARA rules and signature files, loaded by standalone scans. */
function Rules() {
  const list = rules.use();
  useEffect(() => { loadRules(); }, []);
  const add = async () => {
    const p = await open({ title: "Add rules", multiple: true, filters: [{ name: "ClamAV rules and signatures", extensions: ["yar", "yara", "ndb", "ldb", "hdb", "hsb", "mdb", "msb", "fp", "sfp", "ign", "ign2", "cdb", "pdb", "wdb"] }] });
    for (const x of p === null ? [] : Array.isArray(p) ? p : [p]) await addRule(x).catch(err);
  };
  return (
    <section className="card flat">
      <h3><Icon n="files" s={14} />Your own rules<span className="grow" /><button className="btn sm" onClick={add}><Icon n="plus" s={14} />Add…</button></h3>
      <p className="muted" style={{ marginTop: 0, fontSize: 13 }}>YARA rules (.yar), signatures (.ndb, .hdb, .hsb…) and allow lists (.ign2, .sfp) loaded beside the regular signatures. Standalone scans only: the daemon loads its own folder.</p>
      <div className="chips">
        {list.length === 0 && <span className="muted" style={{ fontSize: 13 }}>None yet.</span>}
        {list.map(r => <span className="chip" key={r}>{r}<button aria-label={`Remove ${r}`} onClick={() => removeRule(r).catch(err)}><Icon n="x" s={12} /></button></span>)}
      </div>
    </section>
  );
}

export default function Updates() {
  const e = env.use();
  const u = update.use();
  const list = updates.use();
  const v = e?.version;
  const date = parseDbDate(v?.db_date ?? null);
  const lines = u.lines.map(l => ({ id: l.id, kind: /error/i.test(l.text) ? "error" as const : "note" as const, path: "", result: l.text }));
  return (
    <>
      <div className="page-head">
        {e?.daemon.alive && !u.running && <button className="btn" title="Make clamd load the signature folder again"
          onClick={() => clamdReload().then(() => toast("clamd is reloading its signatures"), err)}><Icon n="cpu" s={14} />Reload daemon</button>}
        {u.running
          ? <button className="btn danger" onClick={() => cancelUpdate()}><Icon n="stop" s={14} />Stop</button>
          : <button className="btn primary" disabled={!toolPath(e, "freshclam")} onClick={() => runUpdate()}><Icon n="update" />Update now</button>}
      </div>
      {u.error && <ErrorBanner error={u.error} />}
      {e?.freshclam_service && (
        <div className="banner good">
          <Icon n="check" s={20} />
          <div className="grow"><b>Updating automatically</b><p>The system's freshclam service keeps signatures up to date in the background. Update now only if you need the very latest.</p></div>
        </div>
      )}
      <div className="grid" style={{ marginBottom: 16 }}>
        <section className="card">
          <h3><Icon n="db" s={14} />Database version</h3>
          <div className="big">{v?.db ? <RollingNumber value={v.db} plain /> : "—"}</div>
          <div className="sub">{date ? <>Released <b>{ago(date)}</b></> : "Not downloaded yet"}</div>
        </section>
        <section className="card">
          <h3><Icon n="cpu" s={14} />Engine</h3>
          <div className="big" style={{ fontSize: 32 }}>{v?.engine ?? "—"}</div>
          <div className="sub">ClamAV</div>
        </section>
        <section className="card">
          <h3><Icon n="clock" s={14} />Last update from here</h3>
          <div className="big" style={{ fontSize: 26 }}>{list[0] ? ago(list[0].at) : "Never"}</div>
          <div className="sub">{list[0] ? (list[0].ok ? "Succeeded" : list[0].message) : "Updates by the system service aren't listed"}</div>
        </section>
      </div>
      <div className="split">
        <section className="card flat" style={{ minHeight: 300, display: "flex", flexDirection: "column" }}>
          <h3><Icon n="scan" s={14} />freshclam output</h3>
          <LogStream lines={lines} empty={u.running ? "Contacting ClamAV's servers…" : "Output appears here while updating."} />
        </section>
        <section className="card flat">
          <h3><Icon n="clock" s={14} />History</h3>
          <div className="list">
            {list.length === 0 && <div className="muted">No updates yet.</div>}
            {list.slice(0, 8).map((r, i) => (
              <div className="item" key={`${r.at}-${i}`} style={{ gridTemplateColumns: "auto 1fr" }}>
                <div className={`ico ${r.ok ? "ok" : ""}`}><Icon n={r.ok ? "check" : "x"} /></div>
                <div className="what"><b>{r.ok ? `Version ${r.db ?? "?"}` : "Failed"}</b><span>{ago(r.at)}{!r.ok && r.message ? ` · ${r.message}` : ""}</span></div>
              </div>
            ))}
          </div>
        </section>
      </div>
      <div className="grid" style={{ gridTemplateColumns: "1fr", marginTop: 16 }}>
        <Sources />
        {e?.platform === "linux" && <Fresh />}
        <Rules />
      </div>
    </>
  );
}
