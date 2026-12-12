//! Signature updates through freshclam. Linux distros ship a working freshclam.conf whose database folder belongs
//! to the clamav user, so updating there asks for the admin password (pkexec). Where there's no usable system config
//! (Windows, a fresh Homebrew install) ClamPearl keeps its own signatures in its data folder, which needs no admin
//! rights, and points every scan at them.

use crate::locate::{self, Overrides};
use crate::{CmdError, Job, Jobs, Res, command, data_dir, now, stream};
use std::time::{Duration, Instant};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tauri::{AppHandle, Manager, State, ipc::Channel};

pub const CONFS: &[&str] = &[
    "/etc/clamav/freshclam.conf",
    "/etc/freshclam.conf",
    "/opt/homebrew/etc/clamav/freshclam.conf",
    "/usr/local/etc/clamav/freshclam.conf",
    "/home/linuxbrew/.linuxbrew/etc/clamav/freshclam.conf",
];

/// Extra signature sources freshclam can add (DatabaseCustomURL), by the id Settings uses. Sanesecurity's free
/// signatures, from the HTTP mirror its own docs list (it also serves rsync, which freshclam can't use).
const SANE: &str = "https://mirror.rollernet.us/sanesecurity/";
pub const SOURCES: &[(&str, &[&str])] = &[
    ("sane_malware", &["sanesecurity.ftm", "badmacro.ndb", "malwarehash.hsb", "rogue.hdb", "winnow_malware.hdb", "winnow_malware_links.ndb"]),
    ("sane_phish", &["phish.ndb", "scam.ndb", "blurl.ndb", "jurlbl.ndb"]),
];
/// The URLs of the sources in `ids`; unknown ids are left out, so the window can't add any other URL.
pub fn source_urls(ids: &[String]) -> Vec<String> {
    SOURCES.iter().filter(|(id, _)| ids.iter().any(|i| i == id)).flat_map(|(_, f)| f.iter().map(|f| format!("{SANE}{f}"))).collect()
}
pub fn all_source_urls() -> Vec<String> { SOURCES.iter().flat_map(|(_, f)| f.iter().map(|f| format!("{SANE}{f}"))).collect() }

/// A freshclam.conf freshclam will accept: sample configs keep an `Example` line until someone edits them.
fn system_conf() -> Option<(PathBuf, String)> {
    if cfg!(windows) { return None }
    CONFS.iter().find_map(|c| {
        let text = std::fs::read_to_string(c).ok()?;
        let example = text.lines().any(|l| l.trim() == "Example");
        (!example).then(|| (PathBuf::from(c), text))
    })
}

fn db_dir_of(conf: &str) -> PathBuf {
    conf.lines().find_map(|l| l.trim().strip_prefix("DatabaseDirectory ").map(|d| PathBuf::from(d.trim())))
        .unwrap_or_else(|| if cfg!(target_os = "macos") { "/opt/homebrew/var/lib/clamav".into() } else { "/var/lib/clamav".into() })
}

/// The folder scans load signatures from: ClamPearl's own, else the system freshclam.conf's.
pub fn db_dir(app: &AppHandle) -> Option<PathBuf> {
    private_db(app).or_else(|| system_conf().map(|(_, t)| db_dir_of(&t))).filter(|d| d.is_dir())
}

/// ClamPearl's own signature folder, when the system has no freshclam setup of its own.
pub fn private_db(app: &AppHandle) -> Option<PathBuf> {
    if system_conf().is_some() { return None }
    let dir = data_dir(app).ok()?.join("database");
    std::fs::create_dir_all(&dir).ok()?;
    Some(dir)
}

fn writable(dir: &Path) -> bool {
    let probe = dir.join(".clampearl-write-test");
    let ok = std::fs::OpenOptions::new().write(true).create_new(true).open(&probe).is_ok();
    let _ = std::fs::remove_file(&probe);
    ok
}

/// pkexec runs freshclam as root, so it has to be a file only root can change: owned by root, not writable by group
/// or others, in folders that are the same all the way up. A freshclam in ~/.local/bin or picked in Settings could be
/// swapped by any program running as this user, and would then get root the moment the password is typed.
#[cfg(unix)]
pub fn root_only(p: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::canonicalize(p).is_ok_and(|p| p.ancestors().all(|a| std::fs::metadata(a).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0)))
}
#[cfg(not(unix))]
pub fn root_only(_: &Path) -> bool { false }

#[derive(Serialize, Deserialize, Clone)]
pub struct Record {
    at: u64,
    ok: bool,
    db: Option<u64>,
    message: Option<String>,
}

fn log_path(app: &AppHandle) -> Res<PathBuf> { Ok(data_dir(app)?.join("updates.json")) }

#[tauri::command]
pub async fn update_db(app: AppHandle, tools: Overrides, sources: Option<Vec<String>>, on_lines: Channel<Vec<String>>) -> Res<Record> {
    tauri::async_runtime::spawn_blocking(move || {
        let jobs = app.state::<Jobs>();
        let _running = jobs.update.start("An update")?;
        let freshclam = locate::require("freshclam", &tools)?;
        if let (None, Some((_, text))) = (private_db(&app), system_conf())
            && cfg!(target_os = "linux") && !writable(&db_dir_of(&text)) && daemon_running() {
            let (ok, message) = wake_daemon(&text, &jobs.update, &on_lines);
            return record(&app, &tools, ok, message);
        }
        let mut c = match (private_db(&app), system_conf()) {
            (Some(dir), _) => {
                let conf = data_dir(&app)?.join("freshclam.conf");
                let extra: String = source_urls(&sources.unwrap_or_default()).iter().map(|u| format!("DatabaseCustomURL {u}\n")).collect();
                std::fs::write(&conf, format!("DatabaseDirectory {}\nDatabaseMirror database.clamav.net\n{extra}", dir.display()))?;
                let mut c = command(&freshclam);
                c.arg(format!("--config-file={}", conf.display()));
                c
            }
            (None, Some((_, text))) if cfg!(target_os = "linux") && !writable(&db_dir_of(&text)) => {
                if !root_only(&freshclam) {
                    return Err(CmdError::new(format!("Updating needs the admin password, but {} can be changed without one, so ClamPearl won't run it as admin. Use the system's freshclam (Settings → ClamAV programs → Use default), or update from a terminal with sudo freshclam.", freshclam.display())));
                }
                let mut c = command(Path::new("pkexec"));
                c.arg(&freshclam);
                c
            }
            _ => command(&freshclam),
        };
        let child = c.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()
            .map_err(|e| CmdError::new(format!("Couldn't start freshclam: {e}")))?;
        let (mut batch, mut all) = (Vec::new(), Vec::new());
        let status = stream(child, &jobs.update, |l| match l {
            Some(l) if !l.trim().is_empty() => { batch.push(l.to_string()); all.push(l.to_string()); }
            None if !batch.is_empty() => { let _ = on_lines.send(std::mem::take(&mut batch)); }
            _ => {}
        });
        // freshclam: 0 updated, 1 already up to date. pkexec: 126 password prompt closed, 127 not allowed.
        let code = status.ok().and_then(|s| s.code());
        let ok = matches!(code, Some(0 | 1));
        let message = (!ok).then(|| match code {
            Some(126) => "Update cancelled: the password prompt was closed.".to_string(),
            Some(127) => "Update cancelled: this account isn't allowed to update signatures.".to_string(),
            _ => all.iter().rev().find(|l| l.contains("ERROR")).or(all.last()).cloned().unwrap_or_else(|| "freshclam stopped unexpectedly.".into()),
        });
        record(&app, &tools, ok, message)
    }).await?
}

/// Adds the outcome to the update history; a failure comes back as the error.
fn record(app: &AppHandle, tools: &Overrides, ok: bool, message: Option<String>) -> Res<Record> {
    let db = locate::find("clamscan", tools).and_then(|cs| locate::version(&cs, private_db(app).as_deref())).and_then(|v| v.db);
    let rec = Record { at: now(), ok, db, message };
    crate::log_entry(&log_path(app)?, rec.clone())?;
    if !ok { return Err(CmdError::new(rec.message.unwrap_or_default())) }
    Ok(rec)
}

/// The system's freshclam service is running (`freshclam -d`).
fn daemon_running() -> bool {
    command(Path::new("pgrep")).args(["-x", "freshclam"]).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

/// The system's freshclam service (`freshclam -d`) keeps its log file locked, so a second freshclam can't run beside
/// it ("Failed to lock the log file"). SIGUSR1 makes the service check for new signatures right away instead, and
/// its UpdateLogFile (readable by everyone on Debian and Arch) shows how that goes, line by line.
fn wake_daemon(conf: &str, job: &Job, on_lines: &Channel<Vec<String>>) -> (bool, Option<String>) {
    let fail = |m: &str| (false, Some(m.to_string()));
    let say = |l: &str| { let _ = on_lines.send(vec![l.to_string()]); };
    let Some(pkill) = locate::find("pkill", &Overrides::new()).filter(|p| root_only(p)) else {
        return fail("The system's freshclam service is already updating signatures in the background, and ClamPearl can't ask it to check now (pkill is missing).");
    };
    let log = crate::system::value(conf, "UpdateLogFile").map(PathBuf::from);
    let mut seen = log.as_ref().and_then(|l| std::fs::metadata(l).ok()).map_or(0, |m| m.len());
    let out = match command(Path::new("pkexec")).arg(&pkill).args(["-USR1", "-x", "freshclam"]).output() {
        Ok(o) => o,
        Err(e) => return fail(&format!("Couldn't ask for the admin password: {e}")),
    };
    match out.status.code() {
        Some(0) => {}
        Some(126) => return fail("Update cancelled: the password prompt was closed."),
        Some(127) if String::from_utf8_lossy(&out.stderr).contains("authentication agent") => return fail("No authentication agent found"),
        Some(127) => return fail("Update cancelled: this account isn't allowed to update signatures."),
        _ => return fail("The system's freshclam service stopped before it could be asked to check. Try again."),
    }
    say("Asked the system's freshclam service to check for new signatures now.");
    let Some(log) = log else {
        say("It logs to the system journal, so its progress doesn't show here. New signatures arrive within a minute or two.");
        return (true, None);
    };
    let (start, mut lines, mut begun) = (Instant::now(), Vec::<String>::new(), false);
    while start.elapsed() < Duration::from_secs(180) {
        if job.cancelled() { return fail("Stopped watching. The system's freshclam service carries on by itself.") }
        std::thread::sleep(Duration::from_millis(500));
        let Ok(bytes) = std::fs::read(&log) else { break };
        if (bytes.len() as u64) < seen { seen = 0 } // the log was rotated
        let new = &bytes[seen as usize..];
        let Some(end) = new.iter().rposition(|&b| b == b'\n') else { continue }; // whole lines only
        seen += end as u64 + 1;
        let fresh: Vec<String> = String::from_utf8_lossy(&new[..end]).lines().filter(|l| !l.trim().is_empty()).map(str::to_string).collect();
        if fresh.is_empty() { continue }
        let _ = on_lines.send(fresh.clone());
        let done = fresh.iter().any(|l| { begun |= l.contains("update process started"); begun && l.starts_with("---") });
        lines.extend(fresh);
        if done { break }
    }
    match lines.iter().rev().find(|l| l.contains("ERROR")) {
        Some(e) => (false, Some(e.clone())),
        None => (true, None),
    }
}

/// Stops freshclam. A pkexec'd one runs as root and can't be killed from here; its prompt can be closed instead.
#[tauri::command]
pub fn cancel_update(jobs: State<'_, Jobs>) { jobs.update.stop() }

#[tauri::command(async)]
pub fn update_history(app: AppHandle) -> Res<Vec<Record>> { Ok(crate::load_json(&log_path(&app)?)) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_database_dir() {
        assert_eq!(db_dir_of("UpdateLogFile /x\nDatabaseDirectory /srv/clam \n"), PathBuf::from("/srv/clam"));
        if cfg!(target_os = "linux") { assert_eq!(db_dir_of("DatabaseMirror database.clamav.net"), PathBuf::from("/var/lib/clamav")); }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_root_owned_programs_get_pkexec() {
        assert!(root_only(Path::new("/usr/bin/env")));
        let mine = std::env::temp_dir().join(format!("clampearl-freshclam-{}", std::process::id()));
        std::fs::write(&mine, "#!/bin/sh\n").unwrap();
        assert!(!root_only(&mine));
        std::fs::remove_file(&mine).unwrap();
    }
}
