import { useState } from "react";
import { ask, save } from "@tauri-apps/plugin-dialog";
import { ago, cleanNow, exportEntry, fileName, purge, rescanVault, restore, settings, size, toCmdError, vault, type QEntry } from "../api";
import { Icon, details, toast, view } from "../ui";

const act = (f: () => Promise<unknown>, done: string) => f().then(() => toast(done)).catch(e => toast(toCmdError(e).message, true));

async function restoreOne(e: QEntry) {
  const ok = await ask(`Put ${fileName(e.original)} back at ${e.original}? ClamAV flagged it as ${e.threat}; only restore it if you're sure it's safe. Later scans won't flag it for this again.`,
    { title: "Restore file", kind: "warning", okLabel: "Restore" });
  if (ok) act(() => restore(e), `${fileName(e.original)} restored. Later scans will leave it alone.`);
}

async function purgeOne(e: QEntry) {
  if (await ask(`Delete ${fileName(e.original)} permanently? It can't be restored afterwards.`, { title: "Delete file", kind: "warning", okLabel: "Delete" }))
    act(() => purge(e.id), `${fileName(e.original)} deleted`);
}

async function exportOne(e: QEntry) {
  const to = await save({ title: "Export for analysis", defaultPath: `${fileName(e.original)}.zip`, filters: [{ name: "Zip", extensions: ["zip"] }] });
  if (to) act(() => exportEntry(e.id, to), `Saved. The zip's password is "infected".`);
}

export default function Quarantine() {
  const list = vault.use();
  const clean = cleanNow.use();
  const { purgeDays, purgeMb } = settings.use();
  const [busy, setBusy] = useState(false);
  const rescan = () => {
    setBusy(true);
    rescanVault().then(ids => toast(ids.length ? `${ids.length} file${ids.length === 1 ? " is" : "s are"} no longer flagged. Probably false alarms.` : "All still flagged by today's signatures."),
      e => toast(toCmdError(e).message, true)).finally(() => setBusy(false));
  };
  return (
    <>
      <div className="page-head">
        <button className="btn" disabled={busy || !list.length} onClick={rescan} title="Check them again with today's signatures"><Icon n="scan" s={14} />{busy ? "Rescanning…" : "Rescan all"}</button>
      </div>
      {(purgeDays > 0 || purgeMb > 0) && <p className="muted" style={{ margin: "-8px 0 14px", fontSize: 13 }}>
        Cleaned up automatically: {[purgeDays > 0 && `files older than ${purgeDays} days`, purgeMb > 0 && `the oldest beyond ${purgeMb} MB`].filter(Boolean).join(" and ")} are deleted. <button className="btn sm ghost" onClick={() => view.set("settings")}>Change</button></p>}
      <section className="card flat">
        <h3><Icon n="vault" s={14} />{list.length} file{list.length === 1 ? "" : "s"} in quarantine</h3>
        {list.length === 0 ? (
          <div style={{ textAlign: "center", padding: "36px 0" }} className="muted">
            <div style={{ color: "var(--safe)", marginBottom: 8 }}><Icon n="check" s={32} /></div>
            Nothing in quarantine.
          </div>
        ) : (
          <div className="list">
            {list.map(e => (
              <div className="item" key={e.id}>
                <div className="ico"><Icon n="bug" /></div>
                <div className="what">
                  <b>{fileName(e.original)} <span className="tag" style={{ display: "inline" }}>{e.threat}</span>{clean.includes(e.id) && <span className="tag plain" style={{ display: "inline", marginLeft: 6, color: "var(--safe)" }}>no longer flagged</span>}</b>
                  <span className="selectable" title={e.original}>{e.original} · {size(e.size)} · {ago(e.at)}</span>
                </div>
                <div className="acts">
                  <button className="btn sm ghost" aria-label="Details" title="Details" onClick={() => details.set({ path: e.original, sig: e.threat, stored: true })}><Icon n="info" s={14} /></button>
                  <button className="btn sm ghost" title="Save it in a zip locked with the password infected, for an analyst or a false-alarm report" onClick={() => exportOne(e)}><Icon n="save" s={14} />Export</button>
                  <button className="btn sm" onClick={() => restoreOne(e)}><Icon n="undo" s={14} />Restore</button>
                  <button className="btn sm danger" onClick={() => purgeOne(e)}><Icon n="trash" s={14} />Delete</button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </>
  );
}
