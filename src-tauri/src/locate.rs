use crate::{Res, clamd, command};
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tauri::{AppHandle, Manager};

/// Paths the user picked in Settings, by tool name ("clamscan" -> "/opt/clamav/bin/clamscan").
pub type Overrides = HashMap<String, String>;

pub const TOOLS: [&str; 4] = ["clamscan", "clamdscan", "freshclam", "clamd"];

/// Places ClamAV installs put its programs that apps started from a desktop menu or Finder may not have on PATH.
fn extra_dirs() -> Vec<PathBuf> {
    if cfg!(windows) {
        let mut v: Vec<PathBuf> = std::env::var_os("CLAMAV_HOME").map(PathBuf::from).into_iter().collect();
        for var in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(p) = std::env::var_os(var) { v.push(PathBuf::from(p).join("ClamAV")); }
        }
        v.push(r"C:\Program Files\ClamAV".into());
        v
    } else {
        let mut v: Vec<PathBuf> = ["/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/usr/sbin", "/opt/local/bin", "/opt/local/sbin",
            // NixOS keeps programs in profiles, not /usr; Homebrew on Linux (Bazzite, SteamOS) in /home/linuxbrew
            "/run/current-system/sw/bin", "/nix/var/nix/profiles/default/bin", "/home/linuxbrew/.linuxbrew/bin", "/home/linuxbrew/.linuxbrew/sbin"]
            .map(PathBuf::from).to_vec();
        if let Some(h) = std::env::var_os("HOME").map(PathBuf::from) {
            v.extend([h.join(".nix-profile/bin"), h.join(".linuxbrew/bin")]);
        }
        v
    }
}

/// The user's override if it points at a file, else the first match on PATH, else the usual install folders.
pub fn find(name: &str, overrides: &Overrides) -> Option<PathBuf> {
    if let Some(p) = overrides.get(name).map(PathBuf::from).filter(|p| p.is_file()) {
        return Some(p);
    }
    let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect::<Vec<_>>()).unwrap_or_default()
        .into_iter().chain(extra_dirs())
        .map(|d| d.join(&file))
        .find(|p| p.is_file())
}

pub fn require(name: &str, overrides: &Overrides) -> Res<PathBuf> {
    find(name, overrides).ok_or_else(|| crate::CmdError::new(format!("{name} not found: ClamAV isn't installed, or {name} is somewhere ClamPearl doesn't look.")))
}

#[derive(Serialize, Debug, PartialEq, Default)]
pub struct Version {
    pub engine: String,
    pub db: Option<u64>,
    pub db_date: Option<String>,
}

/// `ClamAV 1.5.4/28158/Mon Oct 19 09:26:01 2026`, or just `ClamAV 1.5.4` when no signatures are installed.
pub fn parse_version(s: &str) -> Option<Version> {
    let mut parts = s.trim().strip_prefix("ClamAV ")?.splitn(3, '/');
    Some(Version {
        engine: parts.next()?.to_string(),
        db: parts.next().and_then(|d| d.parse().ok()),
        db_date: parts.next().map(str::to_string),
    })
}

#[derive(Serialize)]
pub struct Tool {
    name: &'static str,
    path: Option<String>,
}

#[derive(Serialize)]
pub struct Env {
    platform: &'static str,
    tools: Vec<Tool>,
    version: Option<Version>,
    daemon: clamd::Status,
    /// Linux: the distro's freshclam service keeps signatures fresh on its own
    freshclam_service: bool,
    quick_targets: Vec<String>,
    /// mail client folders (Thunderbird, Evolution) for a Mail Scan
    mail_targets: Vec<String>,
}

/// Where desktop mail clients keep their mail on this computer (mbox and Maildir, which ClamAV reads).
pub fn mail_targets() -> Vec<PathBuf> {
    let Some(h) = std::env::var_os("HOME").map(PathBuf::from) else { return vec![] };
    [".thunderbird", ".var/app/org.mozilla.Thunderbird/.thunderbird", "snap/thunderbird/common/.thunderbird",
     "Library/Thunderbird", "AppData/Roaming/Thunderbird", ".local/share/evolution/mail", ".var/app/org.gnome.Evolution/data/evolution/mail"]
        .iter().map(|d| h.join(d)).filter(|d| d.is_dir()).collect()
}

/// Folders a Quick Scan covers: where new files usually land.
pub fn quick_targets(app: &AppHandle) -> Vec<PathBuf> {
    let p = app.path();
    [p.download_dir(), p.desktop_dir(), p.document_dir()].into_iter().flatten()
        .chain([std::env::temp_dir()])
        .filter(|d| d.is_dir())
        .collect()
}

pub fn version(clamscan: &Path, database: Option<&Path>) -> Option<Version> {
    let mut c = command(clamscan);
    c.arg("--version");
    if let Some(db) = database { c.arg(format!("--database={}", db.display())); }
    let out = c.output().ok()?;
    parse_version(&String::from_utf8_lossy(&out.stdout))
}

#[tauri::command]
pub async fn detect(app: AppHandle, overrides: Overrides) -> Res<Env> {
    tauri::async_runtime::spawn_blocking(move || {
        let tools: Vec<Tool> = TOOLS.iter().map(|&name| Tool { name, path: find(name, &overrides).map(|p| p.display().to_string()) }).collect();
        let database = crate::update::private_db(&app);
        Ok(Env {
            platform: std::env::consts::OS,
            version: find("clamscan", &overrides).and_then(|c| version(&c, database.as_deref())),
            tools,
            daemon: clamd::status(),
            freshclam_service: crate::system::updater_active(),
            quick_targets: quick_targets(&app).iter().map(|p| p.display().to_string()).collect(),
            mail_targets: mail_targets().iter().map(|p| p.display().to_string()).collect(),
        })
    }).await?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_versions() {
        assert_eq!(parse_version("ClamAV 1.5.4/28158/Mon Oct 19 09:26:01 2026\n"), Some(Version {
            engine: "1.5.4".into(), db: Some(28158), db_date: Some("Mon Oct 19 09:26:01 2026".into()),
        }));
        assert_eq!(parse_version("ClamAV 1.0.0"), Some(Version { engine: "1.0.0".into(), db: None, db_date: None }));
        assert_eq!(parse_version("bash: clamscan: not found"), None);
    }

    #[test]
    fn override_wins_and_bad_override_falls_back() {
        let exe = std::env::current_exe().unwrap();
        let o: Overrides = [("clamscan".to_string(), exe.display().to_string())].into();
        assert_eq!(find("clamscan", &o), Some(exe));
        let bad: Overrides = [("nope-not-a-tool".to_string(), "/does/not/exist".to_string())].into();
        assert_eq!(find("nope-not-a-tool", &bad), None);
    }
}
