//! Real-time protection, Linux only: clamonacc watches folders through the kernel's fanotify and has clamd scan each
//! file as it's opened. It runs as root from the distro's service, so turning it on and off asks for the admin
//! password (system::admin). The folders it watches are clamd.conf's OnAccessIncludePath lines, which the setup
//! wizard writes (system::setup_fix "onaccess").

use crate::system::{self, Init, Plan, Role};
use crate::{CmdError, Jobs, Res, clamd, command};
use serde::Serialize;
use std::path::Path;
use tauri::State;

#[derive(Serialize, Default)]
pub struct Realtime {
    /// the systemd service that runs clamonacc; None where there isn't one (macOS, Windows, no clamonacc installed)
    unit: Option<String>,
    /// systemd's ActiveState: active | activating | inactive | failed
    state: String,
    conf: Option<String>,
    /// folders clamd.conf tells clamonacc to watch
    paths: Vec<String>,
    /// where the service's own --move/--copy puts infected files: outside ClamPearl's quarantine, usually root-only
    moves: Option<String>,
    /// the service's --log file, the only record of what clamonacc caught
    log: Option<String>,
    /// OnAccessExcludePath folders
    skipped: Vec<String>,
    /// OnAccessPrevention: opening an infected file is blocked, not just reported
    prevention: bool,
}

fn systemctl(args: &[&str]) -> String {
    command(Path::new("systemctl")).args(args).output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default()
}

/// OnAccessIncludePath (and OnAccessMountPath, which watches a whole mount) values, skipping commented-out samples.
pub fn watched(conf: &str) -> Vec<String> {
    conf.lines().map(str::trim).filter_map(|l| {
        let (key, val) = l.split_once(char::is_whitespace)?;
        matches!(key, "OnAccessIncludePath" | "OnAccessMountPath").then(|| val.trim().to_string())
    }).collect()
}

/// OnAccessExcludePath values: folders inside the watched ones that clamonacc leaves alone.
pub fn skipped(conf: &str) -> Vec<String> {
    conf.lines().map(str::trim).filter_map(|l| {
        let (key, val) = l.split_once(char::is_whitespace)?;
        (key == "OnAccessExcludePath").then(|| val.trim().to_string())
    }).collect()
}

/// The value of `--name=value` in systemd's ExecStart dump (`{ path=… ; argv[]=… ; … }`).
pub fn flag(exec: &str, name: &str) -> Option<String> {
    exec.split_whitespace().find_map(|a| a.strip_prefix(name)?.strip_prefix('=')).map(str::to_string)
}

/// Where `unit`'s clamonacc moves (or copies) what it catches: its --move/--copy folder.
pub fn moves_to(unit: &str) -> Option<std::path::PathBuf> {
    if system::init() != Init::Systemd { return None }
    let exec = systemctl(&["show", "-P", "ExecStart", unit]);
    flag(&exec, "--move").or_else(|| flag(&exec, "--copy")).map(Into::into)
}

fn status() -> Realtime {
    if !cfg!(target_os = "linux") { return Realtime::default() }
    let init = system::init();
    let unit = system::service(init, Role::OnAccess);
    let conf = clamd::conf();
    let systemd = init == Init::Systemd;
    let exec = unit.as_ref().filter(|_| systemd).map(|u| systemctl(&["show", "-P", "ExecStart", u])).unwrap_or_default();
    Realtime {
        moves: flag(&exec, "--move").or_else(|| flag(&exec, "--copy")),
        log: flag(&exec, "--log"),
        state: match &unit {
            Some(u) if systemd => systemctl(&["show", "-P", "ActiveState", u]),
            Some(u) => (if system::active(init, u) { "active" } else { "inactive" }).into(),
            None => String::new(),
        },
        unit,
        paths: conf.as_ref().map(|(_, t)| watched(t)).unwrap_or_default(),
        skipped: conf.as_ref().map(|(_, t)| skipped(t)).unwrap_or_default(),
        prevention: conf.as_ref().and_then(|(_, t)| system::value(t, "OnAccessPrevention")).is_some_and(|v| v.eq_ignore_ascii_case("yes")),
        conf: conf.map(|(c, _)| c.to_string()),
    }
}

#[tauri::command]
pub async fn realtime_status() -> Res<Realtime> {
    Ok(tauri::async_runtime::spawn_blocking(status).await?)
}

#[tauri::command]
pub async fn set_realtime(app: tauri::AppHandle, on: bool) -> Res<Realtime> {
    tauri::async_runtime::spawn_blocking(move || {
        use tauri::Manager;
        let now = status();
        let unit = now.unit.ok_or_else(|| CmdError::new(if cfg!(target_os = "linux") {
            "clamonacc isn't installed. It comes with ClamAV's daemon package (clamav-daemon on Debian and Ubuntu, clamd on Fedora)."
        } else {
            "Real-time protection needs Linux: ClamAV can't watch files as they open on macOS or Windows."
        }))?;
        if on && now.paths.is_empty() {
            return Err(CmdError::new(format!("No folders to watch: {} has no OnAccessIncludePath line.", now.conf.as_deref().unwrap_or("clamd.conf"))));
        }
        let jobs: State<Jobs> = app.state();
        let _running = jobs.update.start("A setup step or signature update")?;
        // start enables it too, so it's on (or off) right away and after every restart; a failed start is reported
        system::admin(Plan { act: if on { "start" } else { "stop" }, mkdir: moves_to(&unit), service: Some(unit), ..Default::default() }, &jobs.update, |_| {})?;
        Ok(status())
    }).await?
}

/// What clamonacc caught lately, newest last: "FOUND" lines from its --log file, else from the journal (which needs
/// the user to be allowed to read the system journal). Empty when neither can be read.
#[tauri::command]
pub async fn realtime_events() -> Res<Vec<String>> {
    tauri::async_runtime::spawn_blocking(|| {
        let r = status();
        let found = |t: &str| t.lines().filter(|l| l.contains("FOUND")).map(str::to_string).collect::<Vec<_>>();
        if let Some(text) = r.log.as_ref().and_then(|l| std::fs::read_to_string(l).ok()) {
            let v = found(&text);
            return Ok(v[v.len().saturating_sub(50)..].to_vec());
        }
        let Some(unit) = r.unit.filter(|_| system::init() == Init::Systemd) else { return Ok(vec![]) };
        let out = command(Path::new("journalctl")).args(["-u", &unit, "-g", "FOUND", "-n", "50", "-o", "short-iso", "--no-pager"]).output()?;
        Ok(found(&String::from_utf8_lossy(&out.stdout)))
    }).await?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_watched_folders() {
        assert_eq!(watched("#OnAccessIncludePath /home\nOnAccessIncludePath /home/a b\n  OnAccessMountPath /srv\nOnAccessExcludeUname clamav"), vec!["/home/a b", "/srv"]);
        assert!(watched("LocalSocket /run/clamav/clamd.ctl").is_empty());
    }

    #[test]
    fn reads_service_flags() {
        let exec = "{ path=/usr/sbin/clamonacc ; argv[]=/usr/sbin/clamonacc -F --log=/var/log/clamav/clamonacc.log --move=/root/quarantine ; ignore_errors=no }";
        assert_eq!(flag(exec, "--move").as_deref(), Some("/root/quarantine"));
        assert_eq!(flag(exec, "--log").as_deref(), Some("/var/log/clamav/clamonacc.log"));
        assert_eq!(flag(exec, "--copy"), None);
    }
}
