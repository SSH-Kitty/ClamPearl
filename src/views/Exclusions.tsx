import { useEffect, useRef, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { SCAN_TYPES, env, fileName, realtime, removeAllow, setSetting, settings } from "../api";
import { Icon, Search, view } from "../ui";
import { DaemonSync, Switch } from "./Settings";

type Kind = "folder" | "ext" | "file" | "realtime";
type Entry = { kind: Kind; key: string; icon: string; name: string; detail?: string; sig?: string; remove?: () => void };
const BADGE: Record<Kind, string> = { folder: "Folder", ext: "Extension", file: "Allowed file", realtime: "Real-time" };
const FILTERS: [Kind | "all", string][] = [["all", "All"], ["folder", "Folders"], ["ext", "Extensions"], ["file", "Allowed files"], ["realtime", "Real-time"]];

/** Everything ClamPearl leaves alone, as one list (the way most antivirus apps show it): skipped folders and
 *  extensions, files allowed for a signature, and real-time protection's skipped folders. File types ClamAV opens
 *  are engine options, so they sit in their own card below. */
export default function Exclusions() {
  const s = settings.use();
  const e = env.use();
  const rt = realtime.use();
  const [q, setQ] = useState("");
  const [only, setOnly] = useState<Kind | "all">("all");
  const [ext, setExt] = useState<string | null>(null); // null: the extension box is closed
  const menu = useRef<HTMLDetailsElement>(null);
  useEffect(() => { // a menu closes when clicking anywhere else
    const close = (ev: MouseEvent) => { if (menu.current && !menu.current.contains(ev.target as Node)) menu.current.open = false; };
    addEventListener("click", close);
    return () => removeEventListener("click", close);
  }, []);

  const all: Entry[] = [
    ...s.excludes.map(x => ({ kind: "folder" as const, key: `f|${x}`, icon: "folder", name: fileName(x) || x, detail: x, remove: () => setSetting("excludes", s.excludes.filter(y => y !== x)) })),
    ...s.skipExt.map(x => ({ kind: "ext" as const, key: `e|${x}`, icon: "files", name: `.${x}`, detail: `Every file ending in .${x}`, remove: () => setSetting("skipExt", s.skipExt.filter(y => y !== x)) })),
    ...s.allow.map(a => ({ kind: "file" as const, key: `a|${a.path}|${a.sig}`, icon: "check", name: a.path ? fileName(a.path) : "Everywhere", detail: a.path ?? "Never reported, in any file", sig: a.sig, remove: () => removeAllow(a) })),
    ...(e?.platform === "linux" && rt?.unit && rt.paths.length ? rt.skipped.map(p => ({ kind: "realtime" as const, key: `r|${p}`, icon: "vault", name: fileName(p) || p, detail: p })) : []),
  ];
  const needle = q.trim().toLowerCase();
  const list = all.filter(x => (only === "all" || x.kind === only) && (!needle || [x.name, x.detail ?? "", x.sig ?? ""].some(v => v.toLowerCase().includes(needle))));
  const kinds = new Set(all.map(x => x.kind));

  const cleanExt = (ext ?? "").trim().replace(/^\./, "").toLowerCase();
  const addExt = () => { if (/^[a-z0-9]+$/.test(cleanExt)) { setSetting("skipExt", [...new Set([...s.skipExt, cleanExt])]); setExt(null); } };
  const addFolders = async () => {
    if (menu.current) menu.current.open = false;
    const p = await open({ directory: true, multiple: true, title: "Folders to exclude" });
    const add = p === null ? [] : Array.isArray(p) ? p : [p];
    setSetting("excludes", [...new Set([...s.excludes, ...add])]);
  };

  return (
    <>
      <section className="card flat excl" style={{ marginBottom: 16 }}>
        <h3><Icon n="filter" s={14} />{all.length} exclusion{all.length === 1 ? "" : "s"}<span className="grow" />
          {all.length > 5 && <Search placeholder="Search exclusions" label="Search exclusions" value={q} onChange={setQ} />}
          <details className="menu" ref={menu}>
            <summary className="btn sm primary"><Icon n="plus" s={14} />Add exclusion</summary>
            <div className="menu-list" role="menu">
              <button role="menuitem" onClick={addFolders}><Icon n="folder" s={16} /><span><b>Folder</b><small>Skip a folder and everything in it</small></span></button>
              <button role="menuitem" onClick={() => { if (menu.current) menu.current.open = false; setExt(""); }}><Icon n="files" s={16} /><span><b>File extension</b><small>Skip every file ending in it, like .iso</small></span></button>
            </div>
          </details>
        </h3>
        <p className="excl-hint">ClamPearl doesn't scan these. To allow a single file, use <b>Always allow</b> on a threat, or restore it from quarantine.</p>

        {ext !== null && (
          <form className="excl-new" onSubmit={ev => { ev.preventDefault(); addExt(); }}>
            <Icon n="files" s={16} />
            <div className="link-field">
              <span className="muted mono">.</span>
              <input autoFocus aria-label="Extension to skip" placeholder="iso" value={ext} onChange={ev => setExt(ev.target.value)} onKeyDown={ev => ev.key === "Escape" && setExt(null)} />
            </div>
            <button className="btn sm primary" disabled={!/^[a-z0-9]+$/.test(cleanExt)}>Add</button>
            <button type="button" className="btn sm ghost" onClick={() => setExt(null)}>Cancel</button>
          </form>
        )}

        {kinds.size > 1 && (
          <div className="seg" style={{ margin: "4px 0 6px" }}>
            {FILTERS.filter(([k]) => k === "all" || kinds.has(k)).map(([k, label]) => <button key={k} className={only === k ? "on" : ""} onClick={() => setOnly(k)}>{label}</button>)}
          </div>
        )}

        <div className="list">
          {all.length === 0 && <div className="empty-state"><Icon n="filter" s={24} />Nothing excluded. Every file is scanned.</div>}
          {all.length > 0 && list.length === 0 && <div className="empty-state"><Icon n="search" s={24} />Nothing matches.</div>}
          {list.map(x => (
            <div className="item" key={x.key} style={{ gridTemplateColumns: "auto 1fr auto auto" }}>
              <div className={`ico ${x.kind === "file" ? "ok" : "mute"}`}><Icon n={x.icon} /></div>
              <div className="what"><b>{x.name}{x.sig && <span className="tag plain" style={{ display: "inline", marginLeft: 8 }}>{x.sig}</span>}</b>
                {x.detail && <span className={x.kind === "ext" ? "" : "selectable"} title={x.detail}>{x.detail}</span>}</div>
              <span className="badge">{BADGE[x.kind]}</span>
              {x.remove ? <button className="btn sm ghost" onClick={x.remove}>Remove</button>
                : <button className="btn sm ghost" title="Real-time protection's folders are changed in Settings" onClick={() => view.set("settings")}>Settings</button>}
            </div>
          ))}
        </div>
      </section>

      <section className="card flat">
        <h3><Icon n="scan" s={14} />File types ClamAV opens</h3>
        <p className="excl-hint" style={{ marginTop: 0 }}>ClamAV looks inside these kinds of files. Turning one off makes scans faster, but threats hidden in it are missed.</p>
        <div className="type-grid">
          {SCAN_TYPES.map(([id, , name]) => {
            const on = !s.skipTypes.includes(id);
            return (
              <label key={id} className={`type-row${on ? "" : " off"}`}>
                <span>{name}</span>
                <Switch label={`Look inside ${name}`} on={on} set={v => setSetting("skipTypes", v ? s.skipTypes.filter(x => x !== id) : [...s.skipTypes, id])} />
              </label>
            );
          })}
        </div>
        <DaemonSync />
      </section>
    </>
  );
}
