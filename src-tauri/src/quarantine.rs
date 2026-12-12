//! Moves infected files into the app's own folder with an index of where each came from, so Restore can put a file
//! back exactly where it was (clamscan --move only keeps the file name). On unix the stored copies get no permissions
//! at all, so nothing can run or open them by accident, and their bytes are scrambled (XOR) so no other scanner or
//! program recognises or runs them either.

use crate::{CmdError, Jobs, Res, data_dir, now, save_json};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tauri::{AppHandle, State};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Entry {
    id: String,
    original: String,
    threat: String,
    at: u64,
    size: u64,
    /// unix permission bits before quarantine
    mode: Option<u32>,
    /// stored scrambled; entries from before scrambling existed are stored as they were
    #[serde(default)]
    xor: bool,
}

const KEY: &[u8] = b"ClamPearl quarantine";

/// Scrambles (or unscrambles: XOR is its own inverse) a file in place, a chunk at a time.
fn xor_file(p: &Path) -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom, Write};
    let mut f = std::fs::OpenOptions::new().read(true).write(true).open(p)?;
    let (mut buf, mut at) = (vec![0u8; 1 << 16], 0u64);
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 { break }
        for (i, b) in buf[..n].iter_mut().enumerate() { *b ^= KEY[((at + i as u64) % KEY.len() as u64) as usize]; }
        f.seek(SeekFrom::Start(at))?;
        f.write_all(&buf[..n])?;
        at += n as u64;
    }
    f.sync_all()
}

/// The stored file, unscrambled, as `to` (for rescans and exports); the stored copy stays as it is.
fn decode_to(dir: &Path, e: &Entry, to: &Path) -> Res<()> {
    let stored = dir.join(format!("{}.bin", e.id));
    #[cfg(unix)]
    set_mode(&stored, 0o400)?;
    let r = std::fs::copy(&stored, to);
    #[cfg(unix)]
    let _ = set_mode(&stored, 0);
    r?;
    #[cfg(unix)]
    set_mode(to, 0o600)?;
    if e.xor { xor_file(to)?; }
    Ok(())
}

/// One quarantine change at a time, so two can't write the index at once.
static LOCK: Mutex<()> = Mutex::new(());

fn index(dir: &Path) -> PathBuf { dir.join("index.json") }

/// The index: empty when there isn't one yet. A damaged one is set aside instead of being read as empty, because the
/// next change would then overwrite it and lose where every quarantined file came from.
fn load(dir: &Path) -> Res<Vec<Entry>> {
    let path = index(dir);
    let bytes = match std::fs::read(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        r => r?,
    };
    serde_json::from_slice(&bytes).map_err(|e| {
        let kept = dir.join(format!("index.json.damaged-{}", now()));
        let _ = std::fs::rename(&path, &kept);
        CmdError::new(format!("The quarantine list was damaged ({e}). It was kept as {} and a new list started; the quarantined files are still in {}.", kept.display(), dir.display()))
    })
}

/// rename() can't cross drives or filesystems; copy then delete does.
fn move_file(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::rename(from, to).or_else(|_| {
        std::fs::copy(from, to)?;
        std::fs::remove_file(from).inspect_err(|_| { let _ = std::fs::remove_file(to); })
    })
}

#[cfg(unix)]
fn set_mode(p: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))
}

pub fn add(dir: &Path, path: &Path, threat: &str) -> Res<Entry> {
    let _g = LOCK.lock().unwrap();
    let meta = std::fs::symlink_metadata(path).map_err(|e| CmdError::new(format!("Couldn't open {}: {e}", path.display())))?;
    if !meta.is_file() { return Err(CmdError::new(format!("{} isn't a regular file.", path.display()))) }
    std::fs::create_dir_all(dir)?;
    let mut list = load(dir)?;
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let id = format!("{nanos:x}");
    let stored = dir.join(format!("{id}.bin"));
    move_file(path, &stored).map_err(|e| CmdError::new(format!("Couldn't move {} into quarantine: {e}", path.display())))?;
    #[cfg(unix)]
    let _ = set_mode(&stored, 0o600);
    let xor = xor_file(&stored).is_ok();
    #[cfg(unix)]
    let mode = { use std::os::unix::fs::PermissionsExt; let m = meta.permissions().mode() & 0o7777; let _ = set_mode(&stored, 0); Some(m) };
    #[cfg(not(unix))]
    let mode = None;
    let e = Entry { id, original: path.display().to_string(), threat: threat.into(), at: now(), size: meta.len(), mode, xor };
    list.insert(0, e.clone());
    save_json(&index(dir), &list)?;
    Ok(e)
}

pub fn restore(dir: &Path, id: &str) -> Res<()> {
    let _g = LOCK.lock().unwrap();
    let mut list = load(dir)?;
    let i = list.iter().position(|e| e.id == id).ok_or_else(|| CmdError::new("That file isn't in quarantine anymore."))?;
    let to = PathBuf::from(&list[i].original);
    if std::fs::symlink_metadata(&to).is_ok() {
        return Err(CmdError::new(format!("Something else is at {} now. Move it away first, then restore.", to.display())));
    }
    let stored = dir.join(format!("{id}.bin"));
    if let Some(parent) = to.parent() { std::fs::create_dir_all(parent)?; }
    // unscrambled with the owner's rights, then its own permissions back before moving (copying across drives has to
    // read it)
    if list[i].xor {
        #[cfg(unix)]
        set_mode(&stored, 0o600)?;
        xor_file(&stored)?;
    }
    #[cfg(unix)]
    set_mode(&stored, list[i].mode.unwrap_or(0o600))?;
    let scrambled = list[i].xor;
    move_file(&stored, &to).map_err(|e| {
        #[cfg(unix)]
        let _ = set_mode(&stored, 0o600);
        if scrambled { let _ = xor_file(&stored); }
        #[cfg(unix)]
        let _ = set_mode(&stored, 0);
        CmdError::new(format!("Couldn't restore to {}: {e}", to.display()))
    })?;
    list.remove(i);
    save_json(&index(dir), &list)
}

pub fn delete(dir: &Path, id: &str) -> Res<()> {
    let _g = LOCK.lock().unwrap();
    let mut list = load(dir)?;
    let stored = dir.join(format!("{id}.bin"));
    match std::fs::remove_file(&stored) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    list.retain(|e| e.id != id);
    save_json(&index(dir), &list)
}

fn qdir(app: &AppHandle) -> Res<PathBuf> { Ok(data_dir(app)?.join("quarantine")) }

// async: moving a big file to another drive is a copy, which mustn't freeze the window
#[tauri::command(async)]
pub fn quarantine_list(app: AppHandle) -> Res<Vec<Entry>> { load(&qdir(&app)?) }

/// Only files a scan flagged, so the window can't be used to move arbitrary files away.
#[tauri::command(async)]
pub fn quarantine_add(app: AppHandle, jobs: State<'_, Jobs>, path: String, threat: String) -> Res<Entry> {
    jobs.flagged(&path)?;
    let e = add(&qdir(&app)?, Path::new(&path), &threat)?;
    jobs.forget(&path);
    Ok(e)
}

#[tauri::command(async)]
pub fn quarantine_restore(app: AppHandle, id: String) -> Res<()> { restore(&qdir(&app)?, &id) }

#[tauri::command(async)]
pub fn quarantine_delete(app: AppHandle, id: String) -> Res<()> { delete(&qdir(&app)?, &id) }

/// Scans every quarantined file again with today's signatures. Returns the ids ClamAV no longer flags: likely false
/// alarms the user may want to restore. The copies scanned are unscrambled ones in a private folder, removed after.
#[tauri::command(async)]
pub fn quarantine_rescan(app: AppHandle, tools: crate::locate::Overrides) -> Res<Vec<String>> {
    let dir = qdir(&app)?;
    let list = load(&dir)?;
    if list.is_empty() { return Ok(vec![]) }
    let tmp = data_dir(&app)?.join("rescan");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;
    #[cfg(unix)]
    set_mode(&tmp, 0o700)?;
    let r = (|| {
        for e in &list { decode_to(&dir, e, &tmp.join(&e.id))?; }
        let mut c = crate::command(&crate::locate::require("clamscan", &tools)?);
        c.args(["-r", "--no-summary"]);
        if let Some(db) = crate::update::private_db(&app) { c.arg(format!("--database={}", db.display())); }
        let out = c.arg(&tmp).output()?;
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(text.lines().map(crate::scan::parse_line).filter(|l| l.is_ok())
            .filter_map(|l| Path::new(l.path()).file_name().map(|f| f.to_string_lossy().to_string())).collect())
    })();
    let _ = std::fs::remove_dir_all(&tmp);
    r
}

/// Saves a quarantined file in a zip locked with the password "infected", the way malware samples are passed to
/// analysts (and how ClamAV's own false-positive form takes them). Uses 7z or zip, whichever is installed.
#[tauri::command(async)]
pub fn quarantine_export(app: AppHandle, id: String, to: String) -> Res<()> {
    let dir = qdir(&app)?;
    let e = load(&dir)?.into_iter().find(|e| e.id == id).ok_or_else(|| CmdError::new("That file isn't in quarantine anymore."))?;
    let tmp = data_dir(&app)?.join("export");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;
    let name = Path::new(&e.original).file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_else(|| e.id.clone());
    let file = tmp.join(&name);
    let r = (|| {
        decode_to(&dir, &e, &file)?;
        let _ = std::fs::remove_file(&to); // both tools add to an existing zip instead of replacing it
        let out = if let Some(z) = crate::locate::find("7z", &Default::default()).or_else(|| crate::locate::find("7za", &Default::default())) {
            crate::command(&z).args(["a", "-tzip", "-pinfected"]).arg(&to).arg(&file).output()?
        } else if let Some(z) = crate::locate::find("zip", &Default::default()) {
            crate::command(&z).args(["-j", "-P", "infected"]).arg(&to).arg(&file).output()?
        } else {
            return Err(CmdError::new("Exporting needs 7-Zip (7z) or zip installed."));
        };
        if !out.status.success() { return Err(CmdError::new(String::from_utf8_lossy(&out.stderr).trim().to_string())) }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&tmp);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let root = std::env::temp_dir().join(format!("clampearl-q-{}", std::process::id()));
        let (dir, file) = (root.join("q"), root.join("home/bad.exe"));
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "payload").unwrap();
        #[cfg(unix)]
        set_mode(&file, 0o640).unwrap();

        let e = add(&dir, &file, "Eicar-Test-Signature").unwrap();
        assert!(!file.exists());
        assert!(e.xor);
        #[cfg(unix)]
        set_mode(&dir.join(format!("{}.bin", e.id)), 0o600).unwrap();
        assert_ne!(std::fs::read(dir.join(format!("{}.bin", e.id))).unwrap(), b"payload", "stored scrambled");
        #[cfg(unix)]
        set_mode(&dir.join(format!("{}.bin", e.id)), 0).unwrap();
        let out = root.join("decoded");
        decode_to(&dir, &e, &out).unwrap();
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "payload");
        assert_eq!(load(&dir).unwrap(), vec![e.clone()]);

        // won't overwrite a new file that took its place
        std::fs::write(&file, "new").unwrap();
        assert!(restore(&dir, &e.id).is_err());
        std::fs::remove_file(&file).unwrap();

        restore(&dir, &e.id).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "payload");
        #[cfg(unix)]
        { use std::os::unix::fs::PermissionsExt; assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o640); }
        assert!(load(&dir).unwrap().is_empty());

        let e = add(&dir, &file, "x").unwrap();
        delete(&dir, &e.id).unwrap();
        assert!(!dir.join(format!("{}.bin", e.id)).exists());
        assert!(load(&dir).unwrap().is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn damaged_index_is_kept_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("clampearl-qbad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(index(&dir), "[{\"id\": \"half a").unwrap();
        assert!(load(&dir).is_err());
        assert!(!index(&dir).exists());
        let kept: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().starts_with("index.json.damaged-")).collect();
        assert_eq!(kept.len(), 1);
        assert!(load(&dir).unwrap().is_empty(), "a fresh list starts after that");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
