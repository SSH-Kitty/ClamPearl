//! Smaller helpers the window asks for: a flagged file's details, signature lookups, saving reports, diagnostics,
//! fetching a link to scan, new drives and downloads to offer a scan for, the user's own rules, and telling clamd to
//! reload its signatures.

use crate::locate::{self, Overrides};
use crate::scan::{Allow, Threat};
use crate::{CmdError, Jobs, Res, clamd, command, data_dir};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use tauri::{AppHandle, Manager, State};

#[derive(Serialize)]
pub struct FileInfo {
    sha256: Option<String>,
    size: Option<u64>,
    modified: Option<u64>,
    /// `file`'s description ("PE32 executable (GUI) Intel 80386, for MS Windows"), where that's installed
    kind: Option<String>,
}

fn sha256(p: &Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut f = std::fs::File::open(p)?;
    let (mut h, mut buf) = (Sha256::new(), vec![0u8; 1 << 16]);
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 { break }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Details for the threat panel. Reading is all it does; a file that's gone or unreadable just has fewer details.
#[tauri::command(async)]
pub fn file_info(path: String) -> FileInfo {
    let p = Path::new(&path);
    let meta = std::fs::metadata(p).ok();
    FileInfo {
        sha256: sha256(p).ok(),
        size: meta.as_ref().map(|m| m.len()),
        modified: meta.and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs()),
        kind: locate::find("file", &Overrides::new())
            .and_then(|f| command(&f).arg("--brief").arg("--").arg(p).output().ok())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).filter(|s| !s.is_empty()),
    }
}

/// The signature's definition from sigtool, which searches the loaded databases by name.
#[tauri::command(async)]
pub fn sig_lookup(name: String, tools: Overrides) -> Res<String> {
    let sigtool = locate::require("sigtool", &tools)?;
    let regex: String = name.chars().flat_map(|c| if r"\.^$|?*+()[]{}".contains(c) { vec!['\\', c] } else { vec![c] }).collect();
    let out = command(&sigtool).arg(format!("--find-sigs={regex}")).output()?;
    let text = String::from_utf8_lossy(&out.stdout);
    // a whole signature can be kilobytes of hex; the first few lines say which database and what it matches
    let short: Vec<String> = text.lines().take(6).map(|l| if l.chars().count() > 300 { format!("{}…", l.chars().take(300).collect::<String>()) } else { l.to_string() }).collect();
    Ok(short.join("\n"))
}

/// Saves a report or diagnostics where the user picked in the save dialog. Only text formats ClamPearl writes.
#[tauri::command(async)]
pub fn write_text(path: String, text: String) -> Res<()> {
    let ok = Path::new(&path).extension().and_then(|e| e.to_str()).is_some_and(|e| ["html", "csv", "json", "txt"].contains(&e));
    if !ok { return Err(CmdError::new("Reports are saved as .html, .csv, .json or .txt.")) }
    std::fs::write(&path, text).map_err(|e| CmdError::new(format!("Couldn't save {path}: {e}")))
}

/// Everything a bug report needs: versions, configs ClamAV sees (clamconf), the daemon and the setup's state.
#[tauri::command(async)]
pub fn diagnostics(app: AppHandle, tools: Overrides) -> String {
    let run = |name: &str, args: &[&str]| locate::find(name, &tools)
        .and_then(|b| command(&b).args(args).output().ok())
        .map(|o| format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
        .unwrap_or_else(|| format!("({name} not found)\n"));
    let st = clamd::status();
    format!(
        "ClamPearl {} on {} {}\n\n## clamscan --version\n{}\n## clamd\nsocket: {:?}, running: {}\n\n## clamconf\n{}\n## data folder\n{}\n",
        app.package_info().version, std::env::consts::OS, std::env::consts::ARCH,
        run("clamscan", &["--version"]), st.socket(), st.alive(), run("clamconf", &[]),
        data_dir(&app).map(|d| d.display().to_string()).unwrap_or_default(),
    )
}

/// Downloads a link into ClamPearl's own folder (replacing the last one) so it can be scanned before it's opened.
/// Uses curl, which every desktop has; https and http only, at most 500 MB.
#[tauri::command(async)]
pub fn fetch_url(app: AppHandle, url: String) -> Res<String> {
    let url = url.trim();
    if !(url.starts_with("https://") || url.starts_with("http://")) || url.chars().any(char::is_whitespace) {
        return Err(CmdError::new("That isn't a web link (it should start with https://)."));
    }
    let curl = locate::require("curl", &Overrides::new())?;
    let dir = data_dir(&app)?.join("downloads");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let name: String = url.split(['?', '#']).next().unwrap_or("").rsplit('/').next().unwrap_or("")
        .chars().filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c)).collect();
    let file = dir.join(if name.is_empty() || name.starts_with('.') { "download".into() } else { name });
    let out = command(&curl).args(["-fsSL", "--proto", "=http,https", "--max-filesize", "524288000", "--max-time", "600", "-o"]).arg(&file).arg("--").arg(url).output()?;
    if !out.status.success() {
        return Err(CmdError::new(format!("Couldn't download it: {}", String::from_utf8_lossy(&out.stderr).trim().trim_start_matches("curl: "))));
    }
    Ok(file.display().to_string())
}

/// Removable drives that are mounted now: udisks' /run/media/<user> and /media/<user>, macOS's /Volumes.
#[tauri::command(async)]
pub fn mounts() -> Vec<String> {
    let user = std::env::var("USER").unwrap_or_default();
    let roots = [PathBuf::from("/run/media").join(&user), PathBuf::from("/media").join(&user), PathBuf::from("/Volumes")];
    roots.iter().flat_map(|r| std::fs::read_dir(r).into_iter().flatten().flatten())
        // the startup disk shows in /Volumes as a link to /
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.path().display().to_string()).collect()
}

/// Running on battery (Linux: any battery discharging; elsewhere never, as far as this knows).
#[tauri::command(async)]
pub fn on_battery() -> bool {
    std::fs::read_dir("/sys/class/power_supply").into_iter().flatten().flatten().any(|e| {
        let p = e.path();
        std::fs::read_to_string(p.join("type")).is_ok_and(|t| t.trim() == "Battery")
            && std::fs::read_to_string(p.join("status")).is_ok_and(|s| s.trim() == "Discharging")
    })
}

/// Files that landed in Downloads after `since` (unix seconds) and have stopped changing: not still being written,
/// and not a browser's partial download.
#[tauri::command(async)]
pub fn new_downloads(app: AppHandle, since: u64) -> Vec<String> {
    let Ok(dir) = app.path().download_dir() else { return vec![] };
    let now = crate::now();
    std::fs::read_dir(dir).into_iter().flatten().flatten().filter_map(|e| {
        let m = e.metadata().ok().filter(|m| m.is_file())?;
        let t = m.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_secs();
        let name = e.file_name().to_string_lossy().to_lowercase();
        let partial = [".part", ".crdownload", ".download", ".tmp", ".partial"].iter().any(|x| name.ends_with(x));
        (t > since && now.saturating_sub(t) >= 3 && !partial).then(|| e.path().display().to_string())
    }).collect()
}

/// Checks a few files right away, beside any running scan (the download shield): clamd when it's running, which
/// answers in moments, else clamscan. Threats come back, and Quarantine and Delete may act on them.
#[tauri::command(async)]
pub fn check_files(app: AppHandle, jobs: State<'_, Jobs>, paths: Vec<String>, tools: Overrides, allow: Vec<Allow>) -> Res<Vec<Threat>> {
    if paths.is_empty() { return Ok(vec![]) }
    let mut c = match locate::find("clamdscan", &tools).filter(|_| clamd::alive()) {
        Some(b) => { let mut c = command(&b); c.arg("--no-summary"); #[cfg(unix)] c.arg("--fdpass"); c }
        None => {
            let mut c = command(&locate::require("clamscan", &tools)?);
            c.arg("--no-summary");
            if let Some(db) = crate::update::private_db(&app) { c.arg(format!("--database={}", db.display())); }
            c
        }
    };
    let out = c.arg("--").args(&paths).output()?;
    let threats: Vec<Threat> = String::from_utf8_lossy(&out.stdout).lines().map(crate::scan::parse_line)
        .filter(|l| l.kind() == "threat")
        .map(|l| Threat { path: l.path().to_string(), name: l.result().to_string() })
        .filter(|t| !crate::scan::allowed(&allow, t)).collect();
    jobs.threats.lock().unwrap().extend(threats.iter().map(|t| t.path.clone()));
    Ok(threats)
}

/* ---------- the user's own rules ---------- */

/// What ClamAV loads from a database folder that a person would write by hand: YARA rules, hash and body
/// signatures, and allow/ignore lists.
const RULE_EXT: &[&str] = &["yar", "yara", "ndb", "ldb", "hdb", "hsb", "mdb", "msb", "fp", "sfp", "ign", "ign2", "cdb", "pdb", "wdb"];

#[tauri::command(async)]
pub fn rules_list(app: AppHandle) -> Res<Vec<String>> {
    let mut v: Vec<String> = std::fs::read_dir(crate::scan::rules_dir(&app)?)?.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
    v.sort();
    Ok(v)
}

#[tauri::command(async)]
pub fn rules_add(app: AppHandle, path: String) -> Res<Vec<String>> {
    let p = Path::new(&path);
    let ext = p.extension().and_then(|e| e.to_str()).map(str::to_lowercase).unwrap_or_default();
    if !RULE_EXT.contains(&ext.as_str()) {
        return Err(CmdError::new(format!("ClamAV doesn't load .{ext} files. Rules are .yar/.yara (YARA), .ndb/.ldb/.hdb/.hsb (signatures) or .ign2/.sfp (allow lists).")));
    }
    let name = p.file_name().ok_or_else(|| CmdError::new("That isn't a file."))?;
    std::fs::copy(p, crate::scan::rules_dir(&app)?.join(name))?;
    rules_list(app)
}

#[tauri::command(async)]
pub fn rules_remove(app: AppHandle, name: String) -> Res<Vec<String>> {
    if name.contains(['/', '\\']) || name.starts_with('.') { return Err(CmdError::new("Not a rule file.")) }
    std::fs::remove_file(crate::scan::rules_dir(&app)?.join(&name))?;
    rules_list(app)
}

/// Tells clamd to load its signature folder again (after an update, or new third-party sources).
#[tauri::command(async)]
pub fn clamd_reload() -> Res<String> {
    let addr = clamd::find().ok_or_else(|| CmdError::new("clamd isn't set up: no clamd.conf names a socket."))?;
    clamd::send(&addr, "RELOAD").map_err(|e| CmdError::new(format!("Could not connect to clamd at {addr}: {e}")))
}
