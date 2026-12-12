import { useEffect, useState } from "react";
import { save } from "@tauri-apps/plugin-dialog";
import { ago, fileName, history, scanFiles, toCmdError, updates, writeText, type FileQuery, type Summary } from "../api";
import { Icon, LogStream, Search, details, toast } from "../ui";

const KIND: Record<string, string> = { quick: "Quick Scan", deep: "Deep Scan", custom: "Custom Scan", mail: "Mail Scan" };
const OUTCOMES = ["all", "threats", "clean", "cancelled", "failed"] as const;
const when = (s: number) => new Date(s * 1000).toLocaleString();
const esc = (s: string) => s.replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));

function csv(list: Summary[]) {
  const q = (v: string | number) => `"${String(v).replace(/"/g, '""')}"`;
  const rows = list.map(r => [when(r.started), KIND[r.kind] ?? r.kind, r.engine, r.outcome, r.scanned, r.errors, r.threats.length,
    r.threats.map(t => `${t.name} ${t.path}`).join("; "), r.targets.join("; ")].map(q).join(","));
  return ["started,kind,engine,outcome,files,unreadable,threats,found,targets", ...rows].join("\n") + "\n";
}

function html(list: Summary[]) {
  const rows = list.map(r => `<tr><td>${esc(when(r.started))}</td><td>${esc(KIND[r.kind] ?? r.kind)}</td><td>${esc(r.outcome)}</td><td>${r.scanned}</td><td>${r.threats.length}</td>
<td>${r.threats.map(t => `<b>${esc(t.name)}</b> ${esc(t.path)}`).join("<br>")}</td><td>${esc(r.targets.join(", "))}</td></tr>`).join("\n");
  return `<!doctype html><meta charset="utf-8"><title>ClamPearl scan report</title>
<style>body{font:14px system-ui;margin:24px;color:#0f172a}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}b{color:#e11d48}</style>
<h1>ClamPearl scan report</h1><p>${list.length} scans, made ${esc(new Date().toLocaleString())}</p>
<table><tr><th>Started</th><th>Kind</th><th>Outcome</th><th>Files</th><th>Threats</th><th>Found</th><th>Targets</th></tr>
${rows}</table>`;
}

async function exportList(list: Summary[]) {
  const path = await save({ title: "Save scan report", defaultPath: "clampearl-report.html", filters: [{ name: "Web page", extensions: ["html"] }, { name: "Spreadsheet", extensions: ["csv"] }, { name: "JSON", extensions: ["json"] }] });
  if (!path) return;
  const text = path.endsWith(".csv") ? csv(list) : path.endsWith(".json") ? JSON.stringify(list, null, 2) : html(list);
  writeText(path, text).then(() => toast("Report saved"), e => toast(toCmdError(e).message, true));
}

/** Scans per day over the last two weeks; a day with threats is red. */
function Days({ list }: { list: Summary[] }) {
  const day = (s: number) => new Date(s * 1000).toDateString();
  const days = Array.from({ length: 14 }, (_, i) => new Date(Date.now() - (13 - i) * 86400000));
  const per = days.map(d => list.filter(r => day(r.started) === d.toDateString()));
  const max = Math.max(1, ...per.map(p => p.length));
  return (
    <div className="bars" style={{ height: 90 }}>
      {per.map((p, i) => <i key={i} className={p.some(r => r.threats.length) ? "hot" : ""} style={{ height: `${Math.max(4, (p.length / max) * 100)}%`, opacity: p.length ? 1 : .3 }}
        title={`${days[i].toLocaleDateString(undefined, { weekday: "short", day: "numeric", month: "short" })}: ${p.length} scan${p.length === 1 ? "" : "s"}`} />)}
    </div>
  );
}

const took = (s: number) => s < 60 ? `${Math.max(1, s)} s` : s < 3600 ? `${Math.floor(s / 60)} min ${s % 60} s` : `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min`;
const FILE_KINDS = [["", "All"], ["threat", "Threats"], ["error", "Unreadable"], ["skip", "Skipped"], ["ok", "Clean"]] as const;

/** One past scan: what it covered, how it went, and (for the newest few) every file it checked, searchable. */
function ScanDetail({ r, close }: { r: Summary; close: () => void }) {
  const [kind, setKind] = useState("");
  const [q, setQ] = useState("");
  const [res, setRes] = useState<FileQuery | null>(null);
  useEffect(() => {
    const esc = (e: KeyboardEvent) => e.key === "Escape" && close();
    addEventListener("keydown", esc);
    return () => removeEventListener("keydown", esc);
  }, [close]);
  useEffect(() => {
    let live = true; // a slower, older search mustn't overwrite a newer one
    const t = setTimeout(() => scanFiles(r.started, kind, q.trim()).then(x => live && setRes(x), e => live && toast(toCmdError(e).message, true)), q ? 200 : 0);
    return () => { live = false; clearTimeout(t); };
  }, [r.started, kind, q]);
  const secs = Math.max(1, r.finished - r.started);
  const n = (k: string) => res?.counts[k] ?? 0;
  return (
    <div className="modal" onClick={close}>
      <section className="card flat panel wide" role="dialog" aria-label="Scan details" onClick={e => e.stopPropagation()}>
        <h3><Icon n="clock" s={14} />Scan details<span className="grow" /><button className="btn sm ghost" aria-label="Close" onClick={close}><Icon n="x" s={14} /></button></h3>
        <div className="panel-head"><b>{KIND[r.kind] ?? r.kind}</b><span className={`state ${r.outcome}`}>{r.outcome === "threats" ? `${r.threats.length} threat${r.threats.length === 1 ? "" : "s"}` : r.outcome}</span></div>
        {r.message && <p className="muted" style={{ marginTop: -4 }}>{r.message}</p>}
        <div className="detail-grid">
          <div><span>Started</span><b>{when(r.started)}</b></div>
          <div><span>Took</span><b>{took(secs)}</b></div>
          <div><span>Engine</span><b>{r.engine === "clamd" ? "Daemon (clamd)" : "Standalone (clamscan)"}</b></div>
          <div><span>Files checked</span><b>{r.scanned.toLocaleString()}</b></div>
          <div><span>Speed</span><b>{Math.round(r.scanned / secs).toLocaleString()} files/s</b></div>
          <div><span>Unreadable</span><b>{r.errors.toLocaleString()}</b></div>
        </div>
        <h4>Folders</h4>
        <div className="chips">{r.targets.map(t => <span className="chip selectable" key={t} title={t}>{t}</span>)}</div>
        {r.threats.length > 0 && <>
          <h4>Threats found</h4>
          <div className="list">{r.threats.map(t => (
            <div className="item" key={t.path} style={{ gridTemplateColumns: "auto 1fr auto" }}>
              <div className="ico"><Icon n="bug" /></div>
              <div className="what"><b>{fileName(t.path)} <span className="tag" style={{ display: "inline" }}>{t.name}</span></b><span className="selectable" title={t.path}>{t.path}</span></div>
              <button className="btn sm ghost" onClick={() => details.set({ path: t.path, sig: t.name })}>Details</button>
            </div>))}</div>
        </>}
        <h4>Files<span className="grow" />{res?.kept && <Search placeholder="Search file names or folders" label="Search this scan's files" value={q} onChange={setQ} />}</h4>
        {res && !res.kept ? <p className="muted" style={{ margin: 0 }}>{r.outcome === "cancelled" ? "Cancelled scans don’t keep a file list." : "The file list isn’t kept for this scan. ClamPearl keeps it for the 5 newest scans, plus the 5 newest Quick Scans and 2 newest Deep Scans."}</p> : <>
          <div className="seg" style={{ marginBottom: 10 }}>
            {FILE_KINDS.map(([k, label]) => <button key={k} className={kind === k ? "on" : ""} onClick={() => setKind(k)}>{label}{res && <small> {(k ? n(k) : Object.values(res.counts).reduce((a, b) => a + b, 0)).toLocaleString()}</small>}</button>)}
          </div>
          <div className="detail-files">
            <LogStream tail={false} lines={(res?.rows ?? []).map((l, id) => ({ ...l, id }))} empty={res ? "No files match." : "Loading…"} />
          </div>
          {res && res.matches > res.rows.length && <p className="muted" style={{ fontSize: 12.5, margin: "8px 0 0" }}>Showing the first {res.rows.length.toLocaleString()} of {res.matches.toLocaleString()} matches. Search to narrow it down.</p>}
        </>}
      </section>
    </div>
  );
}

export default function History() {
  const all = history.use();
  const ups = updates.use();
  const [outcome, setOutcome] = useState<(typeof OUTCOMES)[number]>("all");
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<Summary | null>(null);
  const needle = q.trim().toLowerCase();
  const list = all.filter(r => (outcome === "all" || r.outcome === outcome)
    && (!needle || [...r.targets, ...r.threats.flatMap(t => [t.name, t.path]), KIND[r.kind] ?? r.kind].some(x => x.toLowerCase().includes(needle))));
  const month = all.filter(r => Date.now() / 1000 - r.started < 30 * 86400);
  const upsOk = ups.filter(u => u.ok).length;
  return (
    <>
      <div className="page-head">
        <button className="btn" disabled={!list.length} onClick={() => exportList(list)}><Icon n="save" s={14} />Export…</button>
      </div>
      <div className="grid" style={{ marginBottom: 16 }}>
        <section className="card tile">
          <h3><Icon n="scan" s={14} />Scans, last 30 days</h3>
          <div className="big">{month.length}</div>
          <div className="sub">{month.reduce((n, r) => n + r.scanned, 0).toLocaleString()} files checked</div>
          <Days list={all} />
        </section>
        <section className="card tile">
          <h3><Icon n="bug" s={14} />Threats, last 30 days</h3>
          <div className={`big${month.some(r => r.threats.length) ? " hot" : ""}`}>{month.reduce((n, r) => n + r.threats.length, 0)}</div>
          <div className="sub">in {month.filter(r => r.threats.length).length} of {month.length} scans</div>
        </section>
        <section className="card tile">
          <h3><Icon n="update" s={14} />Signature updates</h3>
          <div className="big">{ups.length ? `${Math.round((upsOk / ups.length) * 100)}%` : "—"}</div>
          <div className="sub">{ups.length ? `${upsOk} of ${ups.length} worked · last ${ago(ups[0].at)}` : "None run from ClamPearl yet"}</div>
        </section>
      </div>
      <section className="card flat">
        <h3><Icon n="clock" s={14} />{list.length} scan{list.length === 1 ? "" : "s"}<span className="grow" />
          <Search placeholder="Search folders or threats" label="Search history" value={q} onChange={setQ} /></h3>
        <div className="seg" style={{ marginBottom: 12 }}>
          {OUTCOMES.map(o => <button key={o} className={outcome === o ? "on" : ""} onClick={() => setOutcome(o)}>{o[0].toUpperCase() + o.slice(1)}</button>)}
        </div>
        <div className="list">
          {list.length === 0 && <div className="empty-state"><Icon n="clock" s={26} />{all.length ? "No scans match." : "No scans yet."}</div>}
          {list.map((r, i) => (
            <button className="item clickable" key={`${r.started}-${i}`} onClick={() => setOpen(r)}>
              <div className={`ico ${r.outcome === "threats" ? "" : r.outcome === "clean" ? "ok" : "mute"}`}><Icon n={r.outcome === "threats" ? "bug" : r.outcome === "clean" ? "check" : "x"} /></div>
              <div className="what">
                <b>{KIND[r.kind] ?? r.kind} · {r.outcome === "threats" ? `${r.threats.length} threat${r.threats.length === 1 ? "" : "s"}` : r.outcome}{r.message ? ` · ${r.message}` : ""}</b>
                <span title={r.targets.join("\n")}>{r.targets.join(", ")}</span>
                {r.threats.slice(0, 5).map(t => <span key={t.path} style={{ color: "var(--threat-ink)" }} title={t.path}>{t.name} · {t.path}</span>)}
              </div>
              <div className="muted" style={{ fontSize: 12.5, textAlign: "right" }}>{when(r.started)}<br />{r.scanned.toLocaleString()} files · {Math.max(1, r.finished - r.started)} s · {r.engine}</div>
            </button>
          ))}
        </div>
      </section>
      {open && <ScanDetail r={open} close={() => setOpen(null)} />}
    </>
  );
}
