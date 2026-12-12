import { Component, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { openUrl } from "@tauri-apps/plugin-opener";
import { addAllow, ago, decodeSig, fileInfo, fileName, quarantineAll, runUpdate, setSetting, sigLookup, size, store, toCmdError, view, type CmdError, type FileInfo, type Line, type SetupInfo, type Threat } from "./api";

export { view, type View } from "./api";

const PATHS: Record<string, string> = {
  home: "M3 10.5 12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-6h-6v6H4a1 1 0 0 1-1-1z",
  scan: "M3 7V5a2 2 0 0 1 2-2h2M17 3h2a2 2 0 0 1 2 2v2M21 17v2a2 2 0 0 1-2 2h-2M7 21H5a2 2 0 0 1-2-2v-2M7 12h10",
  vault: "M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-.7 8-4.5 8-9V6zM9.5 12.5l2 2 3.5-4",
  update: "M21 12a9 9 0 1 1-2.6-6.4M21 4v5h-5",
  gear: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 0 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 0 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 0 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 0 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z",
  bolt: "M13 2 4 14h7l-1 8 9-12h-7z",
  folder: "M3 6a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z",
  drive: "M22 12H2M5.5 5h13L22 12v6a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-6zM6 16h.01M10 16h.01",
  alert: "M12 9v4M12 17h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z",
  bug: "M8 2l1.9 1.9M16 2l-1.9 1.9M9 7.1V6a3 3 0 0 1 6 0v1.1M12 20c-3.3 0-6-2.7-6-6v-3a4 4 0 0 1 4-4h4a4 4 0 0 1 4 4v3c0 3.3-2.7 6-6 6zM12 20v-9M6.5 9 3 7M6 13H2M3 21l3.5-2.5M17.5 9 21 7M22 13h-4M21 21l-3.5-2.5",
  check: "M20 6 9 17l-5-5",
  filter: "M3 5h18l-7 8.5V19l-4 2v-7.5z",
  search: "M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.3-4.3",
  sidebar: "M5 3h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2zM9 3v18",
  files: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6M8 13h8M8 17h5",
  db: "M12 8c4.4 0 8-1.3 8-3s-3.6-3-8-3-8 1.3-8 3 3.6 3 8 3zM4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3",
  cpu: "M9 3v2M15 3v2M9 19v2M15 19v2M3 9h2M3 15h2M19 9h2M19 15h2M7 5h10a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2zM9 9h6v6H9z",
  clock: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 6v6l4 2",
  trash: "M3 6h18M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6",
  undo: "M3 7v6h6M3 13a9 9 0 1 0 3-7.7L3 8",
  x: "M18 6 6 18M6 6l12 12",
  min: "M5 12h14",
  max: "M5 5h14v14H5z",
  plus: "M12 5v14M5 12h14",
  stop: "M6 6h12v12H6z",
  down: "M12 5v14M5 12l7 7 7-7",
  pause: "M8 5v14M16 5v14",
  play: "M7 5l12 7-12 7z",
  info: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 16v-4M12 8h.01",
  link: "M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7",
  mail: "M4 4h16a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2zM22 6l-10 7L2 6",
  usb: "M12 2v14M8 6l4-4 4 4M7 12v2a5 5 0 0 0 10 0v-2M12 22a2 2 0 1 0 0-4 2 2 0 0 0 0 4z",
  chart: "M3 3v18h18M7 16v-5M12 16V8M17 16v-8",
  heart: "M20.8 4.6a5.5 5.5 0 0 0-7.8 0L12 5.7l-1-1.1a5.5 5.5 0 0 0-7.8 7.8l1 1.1L12 21l7.8-7.5 1-1.1a5.5 5.5 0 0 0 0-7.8z",
  save: "M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2zM17 21v-8H7v8M7 3v5h8",
  copy: "M20 9h-9a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h9a2 2 0 0 0 2-2v-9a2 2 0 0 0-2-2zM5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1",
};

export function Icon({ n, s = 18 }: { n: keyof typeof PATHS | string; s?: number }) {
  return (
    <svg width={s} height={s} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      <path d={PATHS[n]} />
    </svg>
  );
}

export function WindowControls() {
  const w = getCurrentWindow();
  return (
    <div className="winctl">
      <button aria-label="Minimize" onClick={() => w.minimize()}><Icon n="min" s={14} /></button>
      <button aria-label="Maximize" onClick={() => w.toggleMaximize()}><Icon n="max" s={12} /></button>
      <button aria-label="Close" className="close" onClick={() => w.close()}><Icon n="x" s={14} /></button>
    </div>
  );
}

/** Motion is off: the Reduce motion setting or the system's. */
export const still = () => document.documentElement.hasAttribute("data-still") || matchMedia("(prefers-reduced-motion: reduce)").matches;

/** A number that rolls from its last value to the new one instead of jumping. Writes the text itself, so React
 *  doesn't re-render for each frame (the span has no React children for that reason). */
export function RollingNumber({ value, className, plain }: { value: number; className?: string; plain?: boolean }) {
  const ref = useRef<HTMLSpanElement>(null);
  const shown = useRef(value);
  const fmt = (v: number) => plain ? String(Math.round(v)) : Math.round(v).toLocaleString();
  useLayoutEffect(() => { if (ref.current) ref.current.textContent = fmt(shown.current); }, [plain]);
  useEffect(() => {
    const el = ref.current, from = shown.current, d = value - from;
    if (!el || !d) return;
    if (still() || document.hidden) { shown.current = value; el.textContent = fmt(value); return; }
    const ms = Math.min(600, 250 + Math.abs(d) / 2), t0 = performance.now();
    let frame = requestAnimationFrame(function tick(now) {
      const k = Math.min(1, (now - t0) / ms);
      shown.current = from + d * (1 - (1 - k) ** 3); // ease-out cubic
      el.textContent = fmt(shown.current);
      if (k < 1) frame = requestAnimationFrame(tick);
    });
    return () => cancelAnimationFrame(frame);
  }, [value]);
  return <span ref={ref} className={className} />;
}

/** Circular progress; `pct` null spins (still counting files). */
export function ProgressRing({ pct, size = 200, stroke = 10, children }: { pct: number | null; size?: number; stroke?: number; children?: ReactNode }) {
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const off = pct === null ? c * 0.75 : c * (1 - Math.min(1, pct));
  return (
    <div className="ring" style={{ width: size, height: size }}>
      <svg width={size} height={size}>
        <defs>
          <linearGradient id="ring-grad" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0" className="s-accent" />
            <stop offset="1" className="s-accent-2" />
          </linearGradient>
        </defs>
        <circle className="track" cx={size / 2} cy={size / 2} r={r} strokeWidth={stroke} />
        <circle className={`bar${pct === null ? " spinning" : ""}`} cx={size / 2} cy={size / 2} r={r} strokeWidth={stroke}
          strokeDasharray={c} strokeDashoffset={off} />
      </svg>
      <div className="label">{children}</div>
    </div>
  );
}

/** Scanner output, newest at the bottom. It follows new lines unless the user scrolls up to read; then a Latest
 *  button jumps back down. Each row shows the file name plainly and its folder dimmed, cut off at the start when
 *  it's too long so the name always shows. */
const DOT: Record<string, string> = { ok: "Clean", threat: "Threat", skip: "Skipped", error: "Couldn't be read" };

/** A search field with its icon and a clear button; Escape clears it too. */
export function Search({ value, onChange, placeholder, label }: { value: string; onChange: (v: string) => void; placeholder: string; label: string }) {
  return (
    <label className="search">
      <Icon n="search" s={14} />
      <input type="search" placeholder={placeholder} aria-label={label} value={value} onChange={e => onChange(e.target.value)}
        onKeyDown={e => { if (e.key === "Escape" && value) { e.stopPropagation(); onChange(""); } }} />
      {value && <button type="button" aria-label="Clear search" onClick={() => onChange("")}><Icon n="x" s={12} /></button>}
    </label>
  );
}

/** `tail`: stick to the newest line as lines arrive (live output); off for a fixed list read from the top. */
export function LogStream({ lines, empty, tail = true }: { lines: (Line & { id: number })[]; empty: string; tail?: boolean }) {
  const ref = useRef<HTMLDivElement>(null);
  const [follow, setFollow] = useState(tail);
  useLayoutEffect(() => {
    const el = ref.current;
    if (el && follow) el.scrollTop = el.scrollHeight;
  }, [lines, follow]);
  const onScroll = (e: React.UIEvent<HTMLDivElement>) => {
    const el = e.currentTarget;
    const atEnd = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
    if (tail && atEnd !== follow) setFollow(atEnd);
  };
  return (
    <div className="log-wrap">
      <div className="log" ref={ref} onScroll={onScroll} role="log" aria-live="off">
        {lines.length === 0 && <div className="empty"><Icon n="scan" s={28} />{empty}</div>}
        {lines.map(l => {
          const cut = Math.max(l.path.lastIndexOf("/"), l.path.lastIndexOf("\\")) + 1;
          return (
            <div key={l.id} className={`ln ${l.kind}`}>
              {l.path && <i className="dot" title={DOT[l.kind]} />}
              {l.path ? <>
                {/* file name first so the eye has a fixed column to read; the folder trails, dimmer, cut at its start (rtl) */}
                <span className="name" title={l.path}>{l.path.slice(cut) || l.path}</span>
                <span className="dir" title={l.path}><bdi>{l.path.slice(0, cut).replace(/^(\/home|\/Users)\/[^/]+(?=\/)/, "~")}</bdi></span>
              </> : <span className="p" title={l.result}>{l.result}</span>}
              {l.path && <span className="r">{l.result}</span>}
            </div>
          );
        })}
      </div>
      {!follow && lines.length > 0 && <button className="btn sm log-latest" onClick={() => setFollow(true)}><Icon n="down" s={14} />Latest</button>}
    </div>
  );
}

/* ---------- toasts ---------- */
type ToastT = { id: number; text: string; bad?: boolean };
const toasts = store<ToastT[]>([]);
export const toast = (text: string, bad = false) => {
  const t = { id: Date.now() + Math.random(), text, bad };
  toasts.set(l => [...l.slice(-3), t]);
  setTimeout(() => toasts.set(l => l.filter(x => x.id !== t.id)), 4200);
};
export function Toasts() {
  const list = toasts.use();
  return <div className="toasts" aria-live="polite">{list.map(t => <div key={t.id} className={`toast${t.bad ? " bad" : ""}`}>{t.text}</div>)}</div>;
}

/** Quarantines `list` and says how it went: every file, or how many failed and why the first one did. */
export async function quarantineAndReport(list: Threat[]) {
  const { moved, failed } = await quarantineAll(list);
  if (!failed.length) return toast(moved === 1 ? `${fileName(list[0].path)} is in quarantine` : `${moved} threats quarantined`);
  toast(`${moved ? `${moved} quarantined, ` : ""}${failed.length} couldn't be: ${failed[0].e.message}`, true);
}

/** Catches a crash in what it wraps and says so, instead of React leaving the window blank. */
export class Crash extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) { return { error }; }
  render() {
    const e = this.state.error;
    if (!e) return this.props.children;
    return (
      <div className="banner bad" role="alert" style={{ margin: 24 }}>
        <Icon n="alert" s={20} />
        <div className="grow">
          <b>This part of ClamPearl crashed</b>
          <p>A running scan or update carries on in the background. Reload the window to get back to it, and please report the details below.</p>
          <pre>{e.stack ?? String(e)}</pre>
          <button className="btn sm primary" onClick={() => location.reload()}>Reload window</button>
        </div>
      </div>
    );
  }
}

export const INSTALL_URL = "https://docs.clamav.net/manual/Installing.html";

const INSTALL: Record<string, string> = {
  linux: "sudo apt install clamav clamav-daemon clamav-freshclam   # Debian, Ubuntu, Mint\nsudo dnf install clamav clamd clamav-update          # Fedora\nsudo pacman -S clamav                                # Arch, CachyOS, Manjaro\nsudo zypper install clamav                           # openSUSE",
  macos: "brew install clamav",
  windows: "Download the installer from clamav.net/downloads",
};
/** How to install ClamAV here: this distribution's command when system.rs knows it, else the common ones. */
export const installText = (platform: string, info: SetupInfo | null) => (platform === "linux" && info?.install) || INSTALL[platform] || INSTALL.linux;

/** An error explained in plain English when errors.rs knows it, with its one-click fix. */
export function ErrorBanner({ error }: { error: CmdError }) {
  const [raw, setRaw] = useState(false);
  const h = error.help;
  const fix = (f: string) => {
    if (f === "install") openUrl(INSTALL_URL);
    if (f === "update") { view.set("updates"); runUpdate(); }
    if (f === "use_clamscan") { setSetting("engine", "clamscan"); view.set("scan"); toast("Scans will use clamscan from now on. Start the scan again."); }
  };
  return (
    <div className="banner bad" role="alert">
      <Icon n="alert" s={20} />
      <div className="grow">
        <b>{h?.title ?? "Something went wrong"}</b>
        <p>{h?.explain ?? error.message}</p>
        {h && raw && <pre>{error.message}</pre>}
        <div style={{ display: "flex", gap: 8 }}>
          {h?.fix && <button className="btn sm primary" onClick={() => fix(h.fix!)}>{h.fix_label}</button>}
          {h && <button className="btn sm ghost" onClick={() => setRaw(!raw)}>{raw ? "Hide details" : "Details"}</button>}
        </div>
      </div>
    </div>
  );
}

/* ---------- threat details ---------- */
export const FP_URL = "https://www.clamav.net/reports/fp";
/** The threat the details panel shows; `stored` when it's in quarantine (the original path is empty then). */
export const details = store<{ path: string; sig: string; stored?: boolean } | null>(null);
const copy = (text: string, what: string) => navigator.clipboard.writeText(text).then(() => toast(`${what} copied`), () => toast("Couldn't copy", true));

/** What's known about a flagged file and its signature, with VirusTotal, false-alarm report and allow-everywhere. */
export function ThreatPanel() {
  const d = details.use();
  const [info, setInfo] = useState<FileInfo | null>(null);
  const [def, setDef] = useState<string | null>(null);
  useEffect(() => {
    setInfo(null); setDef(null);
    if (!d) return;
    if (!d.stored) fileInfo(d.path).then(setInfo, () => {});
    sigLookup(d.sig).then(t => setDef(t || "Not found in the loaded signatures."), e => setDef(toCmdError(e).message));
    const esc = (e: KeyboardEvent) => e.key === "Escape" && details.set(null);
    addEventListener("keydown", esc);
    return () => removeEventListener("keydown", esc);
  }, [d]);
  if (!d) return null;
  const sig = decodeSig(d.sig);
  const report = () => { if (info?.sha256) copy(info.sha256, "SHA-256"); openUrl(FP_URL); };
  return (
    <div className="modal" onClick={() => details.set(null)}>
      <section className="card flat panel" role="dialog" aria-label="Threat details" onClick={e => e.stopPropagation()}>
        <h3><Icon n="bug" s={14} />Threat details<span className="grow" /><button className="btn sm ghost" aria-label="Close" onClick={() => details.set(null)}><Icon n="x" s={14} /></button></h3>
        <div className="panel-head"><b>{fileName(d.path)}</b><span className="tag">{d.sig}</span></div>
        <div className="kvs">
          {sig.platform && <div className="kv"><span>Targets</span><b>{sig.platform}</b></div>}
          {sig.category && <div className="kv"><span>Kind</span><b>{sig.category}</b></div>}
          {sig.family && <div className="kv"><span>Family</span><b>{sig.family}</b></div>}
          <div className="kv"><span>Where</span><b className="selectable" title={d.path}>{d.path}</b></div>
          {info?.kind && <div className="kv"><span>File type</span><b title={info.kind}>{info.kind}</b></div>}
          {info?.size != null && <div className="kv"><span>Size</span><b>{size(info.size)}</b></div>}
          {info?.modified != null && <div className="kv"><span>Changed</span><b>{ago(info.modified)}</b></div>}
          {info?.sha256 && <div className="kv"><span>SHA-256</span><b className="selectable hash" onClick={() => copy(info.sha256!, "SHA-256")} title="Copy">{info.sha256}</b></div>}
        </div>
        <h3 style={{ marginTop: 16 }}><Icon n="db" s={14} />Signature</h3>
        <pre className="selectable sigdef">{def ?? "Looking it up…"}</pre>
        <div className="foot">
          {info?.sha256 && <button className="btn sm" onClick={() => openUrl(`https://www.virustotal.com/gui/file/${info.sha256}`)} title="Opens VirusTotal with the file's hash only; the file isn't uploaded"><Icon n="link" s={14} />VirusTotal</button>}
          <button className="btn sm" onClick={report} title="Opens ClamAV's false positive form (the hash is copied for it)"><Icon n="alert" s={14} />Report false alarm</button>
          <button className="btn sm ghost" onClick={() => { addAllow({ path: null, sig: d.sig }); toast(`${d.sig} won't be flagged anywhere again`); details.set(null); }}>Allow this signature everywhere</button>
        </div>
      </section>
    </div>
  );
}
