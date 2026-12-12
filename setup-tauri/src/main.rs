// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! ClamPearl Setup: the friendly installer. The UI is installer.html (src/setup); this side finds an existing copy,
//! installs the payload baked in by build.rs, removes it again, and starts it. On Windows the payload is Tauri's own NSIS
//! setup run silently, so uninstall entries, the Start menu and the in-app updater work exactly as with the plain setup.

use serde::Serialize;
use std::{fs, path::PathBuf, process::Command};
use tauri::{AppHandle, Emitter};

static PAYLOAD: &[u8] = include_bytes!(env!("CP_PAYLOAD_PATH"));
type Res<T> = Result<T, String>;

#[derive(Serialize)]
struct Found {
    installed: bool,
    version: String,
    /// where it is now, or where it will go
    path: String,
    all_users: bool,
    /// default folders for "Just me" and "Everyone"; only Windows lets you pick
    default_user: String,
    default_all: String,
    os: &'static str,
}

/// Where install and uninstall report how far along they are: the window, or nothing in tests.
type Progress<'a> = &'a (dyn Fn(u32, &str) + Sync);

fn check_payload(payload: &[u8]) -> Res<()> {
    if payload.is_empty() { Err("This copy of Setup was built without ClamPearl inside it (CP_PAYLOAD wasn't set).".into()) } else { Ok(()) }
}

#[cfg_attr(windows, allow(dead_code))]
fn home() -> PathBuf {
    PathBuf::from(std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).unwrap_or_default())
}

/// A system program run from Setup. The AppImage launcher points LD_LIBRARY_PATH at Setup's bundled libraries;
/// gio and friends must load their own.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn cmd(program: &str) -> Command {
    let mut c = Command::new(program);
    if cfg!(target_os = "linux") && std::env::var_os("APPIMAGE").is_some() { c.env_remove("LD_LIBRARY_PATH"); }
    c
}

/// Deletes a file or folder; one that's already gone is fine.
#[cfg_attr(windows, allow(dead_code))]
fn remove(p: &PathBuf) -> Res<()> {
    let r = if p.is_dir() { fs::remove_dir_all(p) } else { fs::remove_file(p) };
    match r {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("Couldn't remove {}: {e}", p.display())),
        _ => Ok(()),
    }
}

#[cfg(target_os = "windows")]
mod os {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    const NO_WINDOW: u32 = 0x0800_0000;
    const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\ClamPearl"; // written by Tauri's NSIS template

    fn reg(hive: &str, name: &str) -> Option<String> {
        let out = Command::new("reg").args(["query", &format!(r"{hive}\{KEY}"), "/v", name]).creation_flags(NO_WINDOW).output().ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let line = text.lines().find(|l| l.trim_start().starts_with(name))?;
        Some(line.split_once("REG_SZ")?.1.trim().trim_matches('"').to_string())
    }

    pub fn detect() -> Found {
        let env = |k: &str| std::env::var(k).unwrap_or_default();
        let default_user = format!(r"{}\ClamPearl", env("LOCALAPPDATA"));
        let default_all = format!(r"{}\ClamPearl", env("ProgramFiles"));
        let at = ["HKCU", "HKLM"].into_iter().find_map(|h| Some((h, reg(h, "DisplayVersion")?, reg(h, "InstallLocation")?)));
        match at {
            Some((hive, version, path)) => Found { installed: true, version, path, all_users: hive == "HKLM", default_user, default_all, os: "windows" },
            None => Found { installed: false, version: String::new(), path: default_user.clone(), all_users: false, default_user, default_all, os: "windows" },
        }
    }

    /// Runs through ShellExecute, which shows the admin prompt when the exe asks for it (the NSIS setup does when
    /// installing for everyone). Paths go in as environment variables so nothing in them is read as PowerShell.
    fn run(exe: &PathBuf, args: &str) -> Res<()> {
        let script = "$p = Start-Process -FilePath $env:CP_EXE -ArgumentList $env:CP_ARGS -Wait -PassThru; exit $p.ExitCode";
        let out = Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env("CP_EXE", exe).env("CP_ARGS", args).creation_flags(NO_WINDOW).output().map_err(|e| e.to_string())?;
        if out.status.success() { return Ok(()); }
        let err = String::from_utf8_lossy(&out.stderr);
        Err(if err.contains("canceled") || err.contains("cancelled") { "Windows asked for permission and it wasn't given. Try again and choose Yes.".into() }
            else { format!("The installer stopped with code {:?}. {}", out.status.code(), err.trim()) })
    }

    pub fn install(p: Progress, payload: &[u8], dir: &str, all_users: bool, desktop: bool, _: &str) -> Res<()> {
        check_payload(payload)?;
        p(5, "Unpacking…");
        // a fresh folder of its own, not a fixed name in %TEMP%: another program could have put its own exe (or a DLL the
        // installer loads) at a known path, and it would then run with the admin rights asked for here
        let tmp = std::env::temp_dir().join(format!("ClamPearl setup {}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir(&tmp).map_err(|e| format!("Couldn't unpack the installer: {e}"))?;
        let exe = tmp.join("ClamPearl installer.exe");
        fs::write(&exe, payload).map_err(|e| format!("Couldn't unpack the installer: {e}"))?;
        // ponytail: the silent NSIS setup reports no progress, so the bar eases towards 95% over ~10s and jumps to 100% when it exits.
        // Upgrade path: read NSIS's progress through a /LOG file or a custom page hook if this looks wrong on slow machines.
        let done = AtomicBool::new(false);
        // /D= must come last and unquoted, even with spaces. Not /NS: it skips the Start menu shortcut too, so the desktop one is removed after.
        let args = format!("/S {} /D={dir}", if all_users { "/AllUsers" } else { "/CurrentUser" });
        let r = std::thread::scope(|s| {
            s.spawn(|| {
                let start = Instant::now();
                while !done.load(Ordering::Relaxed) {
                    let t = start.elapsed().as_secs_f64();
                    p(10 + (85.0 * (1.0 - (-t / 4.0).exp())) as u32, "Copying files…");
                    std::thread::sleep(Duration::from_millis(250));
                }
            });
            let r = run(&exe, &args);
            done.store(true, Ordering::Relaxed);
            r
        });
        let _ = fs::remove_dir_all(&tmp);
        r?;
        if !desktop {
            // the Desktop folder can be moved (OneDrive), so Windows is asked where it is
            let script = "Remove-Item -LiteralPath (Join-Path ([Environment]::GetFolderPath('Desktop')) 'ClamPearl.lnk') -ErrorAction SilentlyContinue";
            let _ = Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", script]).creation_flags(NO_WINDOW).status();
        }
        p(100, "Done");
        Ok(())
    }

    pub fn uninstall(p: Progress, path: &str) -> Res<()> {
        p(20, "Removing ClamPearl…");
        let dir = PathBuf::from(path);
        let un = dir.join("uninstall.exe");
        if !un.exists() { return Err(format!("Couldn't find the uninstaller in {path}. Remove ClamPearl from Settings → Apps instead.")); }
        // _?= runs the uninstaller in place so we can wait for it; it must come last and unquoted
        run(&un, &format!("/S _?={path}"))?;
        let _ = fs::remove_file(&un);
        let _ = fs::remove_dir(&dir); // only goes if empty
        p(100, "Done");
        Ok(())
    }

    pub fn launch(path: &str) -> Res<()> {
        Command::new(PathBuf::from(path).join("clampearl.exe")).spawn().map(|_| ()).map_err(|e| e.to_string())
    }
}

#[cfg(target_os = "macos")]
mod os {
    use super::*;

    const APP: &str = "ClamPearl.app";

    fn version(app: &PathBuf) -> String {
        Command::new("plutil").args(["-extract", "CFBundleShortVersionString", "raw"]).arg(app.join("Contents/Info.plist")).output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default()
    }

    /// /Applications when this account may write there (admins), otherwise the account's own ~/Applications
    fn target() -> PathBuf {
        let sys = PathBuf::from("/Applications");
        let probe = sys.join(".clampearl-setup-probe");
        if fs::write(&probe, b"").is_ok() { let _ = fs::remove_file(&probe); sys.join(APP) } else { home().join("Applications").join(APP) }
    }

    pub fn detect() -> Found {
        let at = [PathBuf::from("/Applications").join(APP), home().join("Applications").join(APP)].into_iter().find(|p| p.exists());
        let path = at.clone().unwrap_or_else(target);
        Found { installed: at.is_some(), version: at.as_ref().map(version).unwrap_or_default(), path: path.display().to_string(),
            all_users: false, default_user: String::new(), default_all: String::new(), os: "macos" }
    }

    pub fn install(p: Progress, payload: &[u8], path: &str, _: bool, _: bool, _: &str) -> Res<()> {
        check_payload(payload)?;
        let dest = PathBuf::from(path);
        let parent = dest.parent().ok_or("Bad install location")?;
        fs::create_dir_all(parent).map_err(|e| format!("Couldn't create {}: {e}", parent.display()))?;
        p(15, "Making room…");
        remove(&dest)?; // an update or repair replaces the whole bundle
        p(30, "Copying files…");
        // the payload is the updater's ClamPearl.app.tar.gz
        let mut tar = Command::new("tar").args(["-xzf", "-", "-C"]).arg(parent).stdin(std::process::Stdio::piped()).spawn().map_err(|e| e.to_string())?;
        std::io::Write::write_all(tar.stdin.as_mut().unwrap(), payload).map_err(|e| e.to_string())?;
        drop(tar.stdin.take());
        if !tar.wait().map_err(|e| e.to_string())?.success() { return Err("Couldn't unpack ClamPearl.".into()); }
        p(90, "Finishing up…");
        // so the first launch isn't blocked as "downloaded from the internet"
        let _ = Command::new("xattr").args(["-dr", "com.apple.quarantine"]).arg(&dest).status();
        p(100, "Done");
        Ok(())
    }

    pub fn uninstall(p: Progress, path: &str) -> Res<()> {
        // the whole folder goes, so only ever a ClamPearl.app
        let app = PathBuf::from(path);
        if app.file_name().and_then(|n| n.to_str()) != Some(APP) { return Err(format!("{path} isn't a ClamPearl app, so Setup won't remove it.")); }
        p(30, "Removing ClamPearl…");
        remove(&app)?;
        p(100, "Done");
        Ok(())
    }

    pub fn launch(path: &str) -> Res<()> {
        Command::new("open").arg(path).spawn().map(|_| ()).map_err(|e| e.to_string())
    }
}

#[cfg(target_os = "linux")]
mod os {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    static ICON: &[u8] = include_bytes!("../../src-tauri/icons/128x128.png");
    const VERSION_KEY: &str = "X-ClamPearl-Version=";

    const APPIMAGE: &str = "clampearl.AppImage";

    /// ~/.local/bin unless another folder was picked
    fn default_dir() -> PathBuf { home().join(".local/bin") }
    fn entry() -> PathBuf { home().join(".local/share/applications/clampearl.desktop") }
    fn icon() -> PathBuf { home().join(".local/share/icons/hicolor/128x128/apps/clampearl.png") }
    fn shortcut() -> PathBuf {
        let dir = cmd("xdg-user-dir").arg("DESKTOP").output().ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).filter(|s| !s.is_empty());
        dir.map(PathBuf::from).unwrap_or_else(|| home().join("Desktop")).join("clampearl.desktop")
    }

    /// The folder it's in, read back from the apps-menu entry Setup wrote (its Exec line), and the version noted there.
    fn installed() -> Option<(PathBuf, String)> {
        let text = fs::read_to_string(entry()).ok()?;
        let line = |key: &str| text.lines().find_map(|l| l.strip_prefix(key).map(str::to_string));
        let exe = PathBuf::from(exec_unquote(&line("Exec=")?));
        exe.exists().then(|| (exe.parent().unwrap().to_path_buf(), line(VERSION_KEY).unwrap_or_default()))
    }

    /// The Exec= value for `p`: quoted, with the escapes the desktop entry spec wants (a folder named "$HOME" or "50%" stays itself).
    pub(crate) fn exec_quote(p: &str) -> String {
        let mut out = String::from("\"");
        for c in p.chars() {
            match c {
                // quoting escapes these with "\", then the string escape doubles that backslash
                '"' | '`' | '$' => { out.push_str("\\\\"); out.push(c) }
                '\\' => out.push_str("\\\\\\\\"),
                '%' => out.push_str("%%"),
                _ => out.push(c),
            }
        }
        out + "\""
    }

    pub(crate) fn exec_unquote(v: &str) -> String {
        let s = v.trim().strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(v.trim()).replace("%%", "%").replace("\\\\", "\\");
        let (mut out, mut it) = (String::new(), s.chars());
        while let Some(c) = it.next() { out.push(if c == '\\' { it.next().unwrap_or(c) } else { c }) }
        out
    }

    pub fn detect() -> Found {
        let default = default_dir().display().to_string();
        let found = installed();
        let (path, version) = found.clone().map(|(d, v)| (d.display().to_string(), v)).unwrap_or((default.clone(), String::new()));
        Found { installed: found.is_some(), version, path, all_users: false, default_user: default.clone(), default_all: default, os: "linux" }
    }

    fn write(p: &PathBuf, bytes: &[u8], mode: u32) -> Res<()> {
        let err = |e: std::io::Error| format!("Couldn't write {}: {e}", p.display());
        fs::create_dir_all(p.parent().unwrap()).map_err(err)?;
        // written next to it and renamed over, so updating works while the old AppImage is running ("text file busy")
        let tmp = p.with_extension("new");
        fs::write(&tmp, bytes).map_err(err)?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)).map_err(err)?;
        fs::rename(&tmp, p).map_err(err)
    }

    pub fn install(p: Progress, payload: &[u8], dir: &str, _: bool, desktop: bool, version: &str) -> Res<()> {
        check_payload(payload)?;
        let dir = PathBuf::from(dir.trim());
        if !dir.is_absolute() { return Err("Pick a full folder path, like /home/you/Applications.".into()); }
        let bin = dir.join(APPIMAGE);
        let old = installed().map(|(old, _)| old).filter(|old| *old != dir);
        p(10, "Copying ClamPearl…");
        write(&bin, payload, 0o755)?;
        // moved to another folder: the old copy goes once the new one is in place, so there aren't two
        if let Some(old) = old { remove(&old.join(APPIMAGE))?; }
        p(80, "Adding it to your apps…");
        write(&icon(), ICON, 0o644)?;
        let desk = format!("[Desktop Entry]\nType=Application\nName=ClamPearl\nComment=A modern front end for ClamAV\n\
            Exec={}\nIcon=clampearl\nCategories=System;Security;Utility;\nTerminal=false\nStartupWMClass=clampearl\n{VERSION_KEY}{version}\n", exec_quote(&bin.to_string_lossy()));
        write(&entry(), desk.as_bytes(), 0o644)?;
        if desktop {
            write(&shortcut(), desk.as_bytes(), 0o755)?;
            // GNOME won't start a desktop file until it's marked trusted; other desktops ignore this
            let _ = cmd("gio").args(["set"]).arg(shortcut()).args(["metadata::trusted", "true"]).status();
        } else {
            remove(&shortcut())?;
        }
        let _ = cmd("update-desktop-database").arg(home().join(".local/share/applications")).status();
        p(100, "Done");
        Ok(())
    }

    pub fn uninstall(p: Progress, dir: &str) -> Res<()> {
        p(30, "Removing ClamPearl…");
        for f in [PathBuf::from(dir).join(APPIMAGE), entry(), icon(), shortcut()] { remove(&f)?; }
        // a "ClamPearl" folder made for it goes too, once empty; a shared one like ~/.local/bin stays
        if dir.ends_with("ClamPearl") { let _ = fs::remove_dir(dir); }
        p(100, "Done");
        Ok(())
    }

    pub fn launch(dir: &str) -> Res<()> {
        Command::new(PathBuf::from(dir).join(APPIMAGE)).spawn().map(|_| ()).map_err(|e| e.to_string())
    }
}

fn version(app: &AppHandle) -> String { app.package_info().version.to_string() }
fn emit(app: &AppHandle) -> impl Fn(u32, &str) + Sync + '_ { move |pct, step| { let _ = app.emit("progress", (pct, step)); } }

// off the main thread: on Windows this runs `reg query` four times
#[tauri::command(async)]
fn detect() -> Found { os::detect() }

// blocking file work, so these run off the main thread (async) and the window keeps animating
#[tauri::command]
async fn install(app: AppHandle, dir: String, all_users: bool, desktop: bool) -> Res<()> {
    os::install(&emit(&app), PAYLOAD, &dir, all_users, desktop, &version(&app))
}

#[tauri::command]
async fn uninstall(app: AppHandle, path: String) -> Res<()> { os::uninstall(&emit(&app), &path) }

#[tauri::command(async)]
fn launch(path: String) -> Res<()> { os::launch(&path) }

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![detect, install, uninstall, launch])
        .run(tauri::generate_context!())
        .expect("error while running ClamPearl Setup");
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn installs_and_uninstalls_on_linux() {
    // everything goes under HOME, so a throwaway one keeps this off the real desktop
    let home = std::env::temp_dir().join(format!("cp-setup-test-{}", std::process::id()));
    unsafe { std::env::set_var("HOME", &home) }; // the only test in this binary, so nothing else reads HOME meanwhile
    let (none, app) = (|_: u32, _: &str| {}, b"#!/bin/sh\n");
    let bin_dir = home.join(".local/bin").display().to_string();
    let other = home.join("Apps/ClamPearl");
    let found = os::detect();
    assert!(!found.installed && found.path == bin_dir && found.default_user == bin_dir, "defaults to ~/.local/bin");
    assert!(os::install(&none, b"", &bin_dir, false, true, "1.2.3").is_err(), "an empty payload is refused");
    assert!(os::install(&none, app, "relative/dir", false, true, "1.2.3").is_err(), "a relative folder is refused");
    os::install(&none, app, &bin_dir, false, true, "1.2.3").unwrap();
    let found = os::detect();
    assert!(found.installed && found.version == "1.2.3" && found.path == bin_dir, "{} {} {}", found.installed, found.version, found.path);
    let entry = fs::read_to_string(home.join(".local/share/applications/clampearl.desktop")).unwrap();
    assert!(entry.contains(&format!("Exec=\"{bin_dir}/clampearl.AppImage\"")));
    assert!(home.join("Desktop/clampearl.desktop").exists());
    os::install(&none, app, &bin_dir, false, false, "1.2.4").unwrap(); // repair without the shortcut removes it
    assert!(!home.join("Desktop/clampearl.desktop").exists());
    // moving it to another folder leaves no copy behind, and the menu entry follows
    os::install(&none, app, &other.display().to_string(), false, false, "1.2.4").unwrap();
    assert!(!home.join(".local/bin/clampearl.AppImage").exists() && other.join("clampearl.AppImage").exists());
    assert_eq!(os::detect().path, other.display().to_string());
    os::uninstall(&none, &os::detect().path).unwrap();
    for p in ["/a b/x", "/odd \"$`\\%dir/x"] { assert_eq!(os::exec_unquote(&os::exec_quote(p)), p); }
    assert!(!os::detect().installed && !other.exists(), "its own ClamPearl folder is removed too");
    assert!(!home.join(".local/share/applications/clampearl.desktop").exists());
    let _ = fs::remove_dir_all(&home);
}
