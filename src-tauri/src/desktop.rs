//! Linux desktop integration, all in the user's own folders (no admin password): "Scan with ClamPearl" in the file
//! manager's right-click menu (Dolphin, Nautilus, Nemo), and a systemd user timer that starts ClamPearl in the tray
//! at the scheduled time, so a scheduled scan still runs after ClamPearl was quit. The timer only wakes ClamPearl;
//! the schedule itself stays in the window, which scans when it's due (and only once, however it was woken).

use crate::{CmdError, Res, command, locate};
use serde::Serialize;
use std::path::{Path, PathBuf};

fn home() -> Res<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| CmdError::new("HOME isn't set."))
}

/// The program to start: the AppImage itself when running from one (its mounted copy is gone once it quits).
fn exe() -> Res<String> {
    let p = std::env::var_os("APPIMAGE").map(PathBuf::from).map_or_else(std::env::current_exe, Ok)?;
    let s = p.display().to_string();
    if s.chars().any(char::is_control) { return Err(CmdError::new("ClamPearl's own path has a line break in it, so it can't be put in a menu.")) }
    Ok(s)
}

/// Quoted for a .desktop file's Exec (and systemd's ExecStart, which reads it the same way): `"`, `` ` ``, `$` and
/// `\` escaped inside double quotes, and `%` doubled since both treat it as a field code.
fn exec_quote(s: &str) -> String {
    let mut q = String::from("\"");
    for c in s.chars() {
        if "\"`$\\".contains(c) { q.push('\\') }
        if c == '%' { q.push('%') }
        q.push(c);
    }
    q + "\""
}

/// Quoted for /bin/sh.
fn sh_quote(s: &str) -> String { format!("'{}'", s.replace('\'', r"'\''")) }

/// Each file manager's menu file: (its program, the file, its text). Only the ones installed get one.
fn menus(exe: &str) -> Res<Vec<(&'static str, PathBuf, String)>> {
    let h = home()?;
    let data = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).unwrap_or_else(|| h.join(".local/share"));
    let e = exec_quote(exe);
    Ok(vec![
        ("dolphin", data.join("kio/servicemenus/clampearl-scan.desktop"), format!(
            "[Desktop Entry]\nType=Service\nMimeType=all/all;\nActions=scan;\nX-KDE-ServiceTypes=KonqPopupMenu/Plugin\n\n[Desktop Action scan]\nName=Scan with ClamPearl\nIcon=clampearl\nExec={e} --scan %F\n")),
        ("nautilus", data.join("nautilus/scripts/Scan with ClamPearl"), format!("#!/bin/sh\nexec {} --scan \"$@\"\n", sh_quote(exe))),
        ("nemo", data.join("nemo/actions/clampearl-scan.nemo_action"), format!(
            "[Nemo Action]\nName=Scan with ClamPearl\nComment=Check with ClamAV\nExec={e} --scan %F\nIcon-Name=clampearl\nSelection=notnone\nExtensions=any;\n")),
    ])
}

/// Wayland has no per-window icon: KDE, GNOME and their task bars and system monitors find the icon through the
/// .desktop file named after the window's app id ("clampearl", GTK's default: the program name). The .deb and .rpm
/// install theirs as ClamPearl.desktop and an AppImage installs none, so put one (and the icons) in the user's own
/// folders on every start. It must not be NoDisplay: Plasma's task manager skips those when matching windows.
pub fn install_launcher() -> Res<()> {
    let data = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).unwrap_or(home()?.join(".local/share"));
    let changed = std::cell::Cell::new(false);
    let put = |path: PathBuf, bytes: &[u8]| -> Res<()> {
        if std::fs::read(&path).ok().as_deref() == Some(bytes) { return Ok(()) }
        std::fs::create_dir_all(path.parent().unwrap())?;
        changed.set(true);
        Ok(std::fs::write(&path, bytes)?)
    };
    let icons = data.join("icons/hicolor");
    put(icons.join("32x32/apps/clampearl.png"), include_bytes!("../icons/32x32.png"))?;
    put(icons.join("64x64/apps/clampearl.png"), include_bytes!("../icons/64x64.png"))?;
    put(icons.join("128x128/apps/clampearl.png"), include_bytes!("../icons/128x128.png"))?;
    put(icons.join("256x256/apps/clampearl.png"), include_bytes!("../icons/128x128@2x.png"))?;
    put(icons.join("512x512/apps/clampearl.png"), include_bytes!("../icons/icon.png"))?;
    put(icons.join("scalable/apps/clampearl.svg"), include_bytes!("../icons/icon.svg"))?;
    // An icon-theme.cache in the folder (left by another app) is trusted by Qt and GTK as long as the folder itself
    // looks unchanged, so new icons in its subfolders stay invisible to the task bar. Rebuild it, or drop it if the
    // tool isn't there (without one they look in the folders directly).
    let cache = icons.join("icon-theme.cache");
    if changed.get() && cache.exists() {
        let rebuilt = ["gtk-update-icon-cache", "gtk4-update-icon-cache"].iter().any(|t|
            command(Path::new(t)).args(["-f", "-t"]).arg(&icons).output().is_ok_and(|o| o.status.success()));
        if !rebuilt { let _ = std::fs::remove_file(&cache); }
    }
    // a .deb/.rpm's own ClamPearl.desktop already matches (Plasma compares the name ignoring case); a second entry
    // would show twice in the app menu. ponytail: only the usual system folders are checked
    let mine = data.join("applications/clampearl.desktop");
    // a dev build only works with `tauri dev`'s page server running: never point the app menu at it
    if cfg!(debug_assertions) { return Ok(()) }
    if ["/usr/share/applications", "/usr/local/share/applications"].iter()
        .any(|d| Path::new(d).join("ClamPearl.desktop").exists() || Path::new(d).join("clampearl.desktop").exists()) {
        let _ = std::fs::remove_file(&mine);
        return Ok(());
    }
    put(mine, format!(
        "[Desktop Entry]\nType=Application\nName=ClamPearl\nGenericName=Virus Scanner\nComment=A modern front end for ClamAV\nExec={}\nIcon=clampearl\nTerminal=false\nCategories=Utility;Security;\nStartupWMClass=clampearl\n",
        exec_quote(&exe()?)).as_bytes())
}

fn unit_dir() -> Res<PathBuf> {
    let h = home()?;
    Ok(std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| h.join(".config")).join("systemd/user"))
}
const TIMER: &str = "clampearl-scan.timer";

#[derive(Serialize)]
pub struct Desktop {
    /// file managers this computer has that the menu can go in
    managers: Vec<&'static str>,
    menus: bool,
    /// systemd user timers work here
    timers: bool,
    timer: bool,
}

#[tauri::command(async)]
pub fn desktop_status() -> Res<Desktop> {
    if !cfg!(target_os = "linux") { return Ok(Desktop { managers: vec![], menus: false, timers: false, timer: false }) }
    let found = |n: &str| locate::find(n, &Default::default()).is_some();
    let all = menus("")?;
    Ok(Desktop {
        managers: all.iter().filter(|(n, ..)| found(n)).map(|(n, ..)| *n).collect(),
        menus: all.iter().any(|(_, p, _)| p.exists()),
        timers: found("systemctl") && Path::new("/run/systemd/system").exists(),
        timer: unit_dir()?.join(TIMER).exists(),
    })
}

/// Adds (or removes) "Scan with ClamPearl" in every installed file manager.
#[tauri::command(async)]
pub fn set_file_menus(on: bool) -> Res<Desktop> {
    let exe = exe()?;
    for (name, path, text) in menus(&exe)? {
        if !on || locate::find(name, &Default::default()).is_none() { let _ = std::fs::remove_file(&path); continue }
        std::fs::create_dir_all(path.parent().unwrap())?;
        std::fs::write(&path, text)?;
        // Dolphin (KDE 6) and Nautilus only run menu files that are executable
        #[cfg(unix)]
        { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?; }
    }
    desktop_status()
}

/// `calendars` are systemd OnCalendar times ("Mon *-*-* 09:30:00", "*-*-* 12:00:00"), one per schedule; none removes
/// the timer.
#[tauri::command(async)]
pub fn set_scan_timer(calendars: Vec<String>) -> Res<Desktop> {
    let dir = unit_dir()?;
    let systemctl = |args: &[&str]| command(Path::new("systemctl")).arg("--user").args(args).output();
    match calendars.is_empty() {
        true => {
            let _ = systemctl(&["disable", "--now", TIMER]);
            let _ = std::fs::remove_file(dir.join(TIMER));
            let _ = std::fs::remove_file(dir.join("clampearl-scan.service"));
        }
        false => {
            // they end up in a unit file, so only what a calendar time is made of
            if let Some(cal) = calendars.iter().find(|c| c.is_empty() || !c.chars().all(|c| c.is_ascii_alphanumeric() || " *:-,".contains(c))) {
                return Err(CmdError::new(format!("Not a schedule time: {cal}")));
            }
            let cal: String = calendars.iter().map(|c| format!("OnCalendar={c}\n")).collect();
            std::fs::create_dir_all(&dir)?;
            std::fs::write(dir.join("clampearl-scan.service"), format!(
                "[Unit]\nDescription=Start ClamPearl for a scheduled scan\n\n[Service]\nType=exec\nExecStart={} --hidden\n", exec_quote(&exe()?)))?;
            // Persistent: a time missed while the computer was off counts once it's back on
            std::fs::write(dir.join(TIMER), format!(
                "[Unit]\nDescription=ClamPearl scheduled scan\n\n[Timer]\n{cal}Persistent=true\n\n[Install]\nWantedBy=timers.target\n"))?;
            systemctl(&["daemon-reload"])?;
            let out = systemctl(&["enable", "--now", TIMER])?;
            if !out.status.success() { return Err(CmdError::new(String::from_utf8_lossy(&out.stderr).trim().to_string())) }
        }
    }
    desktop_status()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_paths_for_menus_and_shells() {
        assert_eq!(exec_quote("/opt/My Apps/clam\"pearl$1%"), r#""/opt/My Apps/clam\"pearl\$1%%""#);
        assert_eq!(sh_quote("/a/it's"), r"'/a/it'\''s'");
    }

    /// The switch writes the Dolphin menu where Plasma 6 reads it, executable, and the status then says it's on.
    #[cfg(target_os = "linux")]
    #[test]
    fn file_menus_land_where_dolphin_looks() {
        if locate::find("dolphin", &Default::default()).is_none() { return }
        let home = std::env::temp_dir().join(format!("clampearl-menus-{}", std::process::id()));
        // the only test in this crate that touches HOME
        unsafe { std::env::set_var("HOME", &home); std::env::remove_var("XDG_DATA_HOME"); }
        let st = set_file_menus(true).unwrap();
        let menu = home.join(".local/share/kio/servicemenus/clampearl-scan.desktop");
        let found = std::fs::metadata(&menu);
        eprintln!("status menus={} managers={:?} file={:?}", st.menus, st.managers, found.as_ref().map(|m| m.len()));
        assert!(found.is_ok(), "no menu file at {}", menu.display());
        { use std::os::unix::fs::PermissionsExt; assert!(found.unwrap().permissions().mode() & 0o111 != 0); }
        assert!(st.menus);
        assert!(!set_file_menus(false).unwrap().menus && !menu.exists());
        let _ = std::fs::remove_dir_all(&home);
    }
}
