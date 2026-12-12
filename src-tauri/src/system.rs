//! Linux system setup for the welcome wizard and Settings: which distribution, init system and ClamAV services this
//! is, what its clamd.conf / freshclam.conf still need, and the fixes that make them work. A fix is one password
//! prompt: pkexec runs the fixed shell script below, which gets its values as positional arguments and the new config
//! file through stdin (never a temp file another program could swap), backs the old file up, starts the service and
//! puts the old file back if the service then fails.

use crate::locate::{self, Overrides};
use crate::{CmdError, Jobs, Res, clamd, command, stream};
use serde::Serialize;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tauri::{AppHandle, Manager, ipc::Channel};

/* ---------- distribution ---------- */

#[derive(Debug, PartialEq, Default)]
pub struct Os {
    pub id: String,
    /// ID_LIKE: the distributions this one is based on (Mint: ubuntu debian)
    pub like: Vec<String>,
    pub name: String,
}

pub fn parse_os_release(text: &str) -> Os {
    let mut os = Os::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim().trim_matches(['"', '\'']).to_string();
        match k.trim() {
            "ID" => os.id = v.to_lowercase(),
            "ID_LIKE" => os.like = v.to_lowercase().split_whitespace().map(str::to_string).collect(),
            "PRETTY_NAME" => os.name = v,
            _ => {}
        }
    }
    if os.name.is_empty() { os.name = os.id.clone() }
    os
}

fn os() -> Os {
    ["/etc/os-release", "/usr/lib/os-release"].iter().find_map(|p| std::fs::read_to_string(p).ok()).map(|t| parse_os_release(&t)).unwrap_or_default()
}

/// The command (or, on NixOS, the configuration) that installs ClamAV with its daemon and updater. `ostree`: an
/// image-based Fedora (Silverblue, Kinoite, Bazzite), where packages are layered with rpm-ostree.
pub fn install_cmd(os: &Os, ostree: bool) -> Option<String> {
    let is = |names: &[&str]| names.iter().any(|n| os.id == *n || os.like.iter().any(|l| l == n));
    Some(if os.id == "nixos" {
        "# add to /etc/nixos/configuration.nix, then run: sudo nixos-rebuild switch\nservices.clamav.daemon.enable = true;\nservices.clamav.updater.enable = true;".into()
    } else if os.id == "steamos" {
        "# SteamOS's system is read-only: install Homebrew (brew.sh), then\nbrew install clamav".into()
    } else if ostree {
        "sudo rpm-ostree install clamav clamd clamav-update\n# then restart the computer".into()
    } else if is(&["rhel", "centos"]) {
        "sudo dnf install epel-release\nsudo dnf install clamav clamd clamav-update".into()
    } else if is(&["fedora"]) {
        "sudo dnf install clamav clamd clamav-update".into()
    } else if is(&["debian", "ubuntu"]) {
        "sudo apt install clamav clamav-daemon clamav-freshclam".into()
    } else if is(&["arch"]) {
        "sudo pacman -S clamav".into()
    } else if is(&["suse", "opensuse"]) {
        "sudo zypper install clamav".into()
    } else if is(&["gentoo"]) {
        "sudo emerge --ask app-antivirus/clamav".into()
    } else if is(&["alpine"]) {
        "sudo apk add clamav".into()
    } else if is(&["void"]) {
        "sudo xbps-install -S clamav".into()
    } else if is(&["solus"]) {
        "sudo eopkg install clamav".into()
    } else {
        return None;
    })
}

/* ---------- init system and services ---------- */

#[derive(Serialize, Clone, Copy, PartialEq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Init { Systemd, Openrc, Runit, Unknown }

impl Init {
    fn name(self) -> &'static str {
        match self { Init::Systemd => "systemd", Init::Openrc => "openrc", Init::Runit => "runit", Init::Unknown => "unknown" }
    }
}

pub fn init() -> Init {
    if !cfg!(target_os = "linux") { Init::Unknown }
    else if Path::new("/run/systemd/system").is_dir() { Init::Systemd }
    else if Path::new("/run/openrc").is_dir() { Init::Openrc }
    else if Path::new("/run/runit").is_dir() || Path::new("/etc/runit/runsvdir").is_dir() { Init::Runit }
    else { Init::Unknown }
}

#[derive(Clone, Copy)]
pub enum Role { Daemon, Updater, OnAccess }

/// Service names across distributions, most common first. Debian, Ubuntu and Arch: clamav-*; Fedora and RHEL:
/// clamd@scan; openSUSE and Gentoo: clamd, freshclam. OpenRC (Alpine, Gentoo, Artix) and runit (Void) use the short names.
fn candidates(role: Role, init: Init) -> &'static [&'static str] {
    match (init, role) {
        (Init::Systemd, Role::Daemon) => &["clamav-daemon.service", "clamd@scan.service", "clamd.service"],
        (Init::Systemd, Role::Updater) => &["clamav-freshclam.service", "freshclam.service", "clamav-freshclam-once.timer", "freshclam.timer"],
        (Init::Systemd, Role::OnAccess) => &["clamav-clamonacc.service", "clamonacc.service"],
        (_, Role::Daemon) => &["clamd"],
        (_, Role::Updater) => &["freshclam"],
        (_, Role::OnAccess) => &["clamonacc"],
    }
}

fn systemctl(args: &[&str]) -> String {
    command(Path::new("systemctl")).args(args).output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default()
}

/// Where runit looks for enabled services: /var/service on Void, /run/runit/service on Artix.
fn runit_dir() -> &'static str {
    if Path::new("/var/service").is_dir() { "/var/service" } else { "/run/runit/service" }
}

fn exists(init: Init, name: &str) -> bool {
    match init {
        Init::Systemd => systemctl(&["show", "-P", "LoadState", name]) == "loaded",
        Init::Openrc => Path::new("/etc/init.d").join(name).is_file(),
        Init::Runit => Path::new("/etc/sv").join(name).is_dir(),
        Init::Unknown => false,
    }
}

pub fn active(init: Init, name: &str) -> bool {
    match init {
        Init::Systemd => command(Path::new("systemctl")).args(["is-active", "--quiet", name]).status().is_ok_and(|s| s.success()),
        Init::Openrc => command(Path::new("rc-service")).args([name, "status"]).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success()),
        // `sv status` needs root on most setups; an enabled service is one runsvdir keeps running
        Init::Runit => Path::new(runit_dir()).join(name).exists(),
        Init::Unknown => false,
    }
}

/// The installed service for `role`, if there is one.
pub fn service(init: Init, role: Role) -> Option<String> {
    candidates(role, init).iter().find(|n| exists(init, n)).map(|n| n.to_string())
}

/// The system keeps signatures fresh on its own (a freshclam service or timer is running).
pub fn updater_active() -> bool {
    let i = init();
    service(i, Role::Updater).is_some_and(|s| active(i, &s))
}

/* ---------- config files ---------- */

/// The config file named by `-c FILE` or `--config-file=FILE` in a systemd ExecStart dump. Template units
/// (clamd@scan) may show `%i` unexpanded, so it's filled in from the unit's instance name.
pub fn conf_in_exec(exec: &str, unit: &str) -> Option<PathBuf> {
    let args: Vec<&str> = exec.split_whitespace().collect();
    let p = args.iter().enumerate().find_map(|(i, a)| {
        if *a == "-c" || *a == "--config-file" { args.get(i + 1).copied() } else { a.strip_prefix("--config-file=") }
    })?;
    let instance = unit.split_once('@').and_then(|(_, r)| r.split_once('.')).map(|(i, _)| i).unwrap_or("");
    Some(PathBuf::from(p.trim_end_matches(';').replace("%i", instance)))
}

/// The folder ClamAV was built to read its configs from, as clamconf reports it ("Checking configuration files in /etc").
fn clamconf_dir() -> Option<PathBuf> {
    let bin = locate::find("clamconf", &Overrides::new())?;
    let out = command(&bin).output().ok()?;
    String::from_utf8_lossy(&out.stdout).lines().find_map(|l| l.strip_prefix("Checking configuration files in ").map(|d| PathBuf::from(d.trim())))
}

/// The config file `unit` starts its program with, else the build's default, else the usual places.
fn conf_for(unit: Option<&str>, file: &str, fallback: &[&str]) -> Option<PathBuf> {
    let from_unit = unit.filter(|_| init() == Init::Systemd).and_then(|u| conf_in_exec(&systemctl(&["show", "-P", "ExecStart", u]), u));
    from_unit.filter(|p| p.is_file())
        .or_else(|| clamconf_dir().map(|d| d.join(file)).filter(|p| p.is_file()))
        .or_else(|| fallback.iter().map(PathBuf::from).find(|p| p.is_file()))
}

/// One change a config file needs.
#[derive(Clone)]
pub enum Edit {
    /// comment out every live `key` line (the samples' `Example`)
    Off(&'static str),
    /// `key` must have a live line: an existing one stays, else the sample `#key value` is uncommented, else
    /// `key value` is added
    On(&'static str, &'static str),
    /// the exact line `key value` must be live, for keys that may repeat (OnAccessIncludePath)
    Has(&'static str, String),
    /// the exact line `key value` must not be live: commented out if it is
    Not(&'static str, String),
    /// `key` set to exactly `value` (an existing line changed, else added); an empty value comments it out
    Set(&'static str, String),
}

/// A config line split up: (commented out, key, value). Only `#Key value`, with no space after the `#`, counts as
/// a commented-out setting; `# Key is ...` is prose in ClamAV's sample files.
fn split(line: &str) -> (bool, &str, &str) {
    let t = line.trim();
    let (off, body) = match t.strip_prefix('#') {
        Some(b) if !b.starts_with(char::is_whitespace) => (true, b),
        Some(_) => return (true, "", ""),
        None => (false, t),
    };
    let (k, v) = body.split_once(char::is_whitespace).unwrap_or((body, ""));
    (off, k, v.trim())
}

/// Applies `edits` to a config file's text, changing only the lines that need it. Returns the new text and the
/// changes in words; no changes means the text comes back as it was. Running it again changes nothing.
pub fn patch(text: &str, edits: &[Edit]) -> (String, Vec<String>) {
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let mut said = Vec::new();
    let mut added = Vec::new();
    for e in edits {
        match e {
            Edit::Off(key) => {
                for l in lines.iter_mut().filter(|l| matches!(split(l), (false, k, _) if k == *key)) {
                    *l = format!("#{}", l.trim_start());
                    said.push(format!("Comment out \"{key}\""));
                }
            }
            Edit::On(key, value) => {
                if lines.iter().any(|l| matches!(split(l), (false, k, _) if k == *key)) { continue }
                if let Some(l) = lines.iter_mut().find(|l| matches!(split(l), (true, k, v) if k == *key && !v.is_empty())) {
                    *l = l.trim_start().trim_start_matches('#').to_string();
                    said.push(format!("Turn on \"{l}\""));
                } else {
                    added.push(format!("{key} {value}"));
                }
            }
            Edit::Set(key, value) if value.is_empty() => {
                for l in lines.iter_mut().filter(|l| matches!(split(l), (false, k, _) if k == *key)) {
                    *l = format!("#{}", l.trim_start());
                    said.push(format!("Comment out \"{key}\""));
                }
            }
            Edit::Set(key, value) => {
                let mut found = false;
                for l in lines.iter_mut().filter(|l| matches!(split(l), (false, k, _) if k == *key)) {
                    found = true;
                    if split(l).2 != value { *l = format!("{key} {value}"); said.push(format!("Set \"{key} {value}\"")); }
                }
                if !found { added.push(format!("{key} {value}")); }
            }
            Edit::Not(key, value) => {
                for l in lines.iter_mut().filter(|l| split(l) == (false, *key, value.as_str())) {
                    *l = format!("#{}", l.trim_start());
                    said.push(format!("Comment out \"{key} {value}\""));
                }
            }
            Edit::Has(key, value) => {
                if lines.iter().any(|l| split(l) == (false, *key, value.as_str())) || added.iter().any(|a| *a == format!("{key} {value}")) { continue }
                if let Some(l) = lines.iter_mut().find(|l| split(l) == (true, *key, value.as_str())) {
                    *l = l.trim_start().trim_start_matches('#').to_string();
                    said.push(format!("Turn on \"{l}\""));
                } else {
                    added.push(format!("{key} {value}"));
                }
            }
        }
    }
    if !added.is_empty() {
        lines.push(String::new());
        lines.push("# Added by ClamPearl".into());
        for a in &added { said.push(format!("Add \"{a}\"")); }
        lines.extend(added);
    }
    if said.is_empty() { return (text.to_string(), said) }
    (lines.join("\n") + "\n", said)
}

/// A live setting's value (the first one).
pub fn value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|l| match split(l) { (false, k, v) if k == key => Some(v), _ => None })
}

/// Folders clamonacc should watch must be real, absolute folders, and on one line each: a newline in a folder's
/// name would otherwise write a second setting into clamd.conf.
pub fn watch_path(p: &str) -> Res<String> {
    let real = std::fs::canonicalize(p).map_err(|e| CmdError::new(format!("{p}: {e}")))?;
    let s = real.display().to_string();
    if !real.is_dir() || s.chars().any(char::is_control) { return Err(CmdError::new(format!("{p} isn't a folder ClamAV can watch."))) }
    Ok(s)
}

/// What clamonacc needs in clamd.conf: folders to watch, and to leave clamd's own reads alone (without that it
/// scans the files clamd opens to scan, forever). clamd running as root (no User line) is excluded by root's UID.
fn onaccess_edits(text: &str, paths: &[String]) -> Vec<Edit> {
    let mut v: Vec<Edit> = paths.iter().map(|p| Edit::Has("OnAccessIncludePath", p.clone())).collect();
    v.push(match value(text, "User") {
        Some(u) => Edit::Has("OnAccessExcludeUname", u.to_string()),
        None => Edit::Has("OnAccessExcludeRootUID", "yes".into()),
    });
    v
}

const CLAMD_EDITS: &[Edit] = &[Edit::Off("Example"), Edit::On("LocalSocket", "/run/clamav/clamd.ctl")];

/// The folder clamd's socket goes in when only its owner and group may enter it (Fedora: /run/clamd.scan, 0710
/// clamscan:virusgroup), with that group's name. Elsewhere it's open to everyone and None.
#[cfg(not(unix))]
fn private_socket_dir(_: &str) -> Option<(PathBuf, String)> { None }
#[cfg(unix)]
fn private_socket_dir(conf: &str) -> Option<(PathBuf, String)> {
    use std::os::unix::fs::MetadataExt;
    let sock = PathBuf::from(value(conf, "LocalSocket")?);
    let dir = sock.parent()?.to_path_buf();
    let m = std::fs::metadata(&dir).ok()?;
    if m.mode() & 0o001 != 0 { return None }
    let groups = std::fs::read_to_string("/etc/group").ok()?;
    let name = groups.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() > 2 && f[2].parse() == Ok(m.gid())).then(|| f[0].to_string())
    })?;
    Some((dir, name))
}

/// clamd.conf's fixes: Example off, a socket on, and where the socket's folder is private, a socket its group may
/// use (the user is added to that group by the fix).
fn clamd_edits(text: &str) -> Vec<Edit> {
    let mut v = CLAMD_EDITS.to_vec();
    if let Some((_, group)) = private_socket_dir(&patch(text, CLAMD_EDITS).0) {
        v.push(Edit::On("LocalSocketGroup", leak(group)));
        v.push(Edit::On("LocalSocketMode", "660"));
    }
    v
}

/// Edit::On takes a &'static str; a group name is looked up once per fix, so keeping it is a few bytes.
fn leak(s: String) -> &'static str { Box::leak(s.into_boxed_str()) }
const FRESHCLAM_EDITS: &[Edit] = &[Edit::Off("Example")];

/// clamd.conf settings Settings → Scanning may change, so daemon scans follow the same options as standalone ones.
const DAEMON_KEYS: &[&str] = &["DetectPUA", "AlertOLE2Macros", "AlertEncrypted", "StructuredDataDetection", "AlertExceedsMax", "MaxRecursion",
    "MaxFiles", "MaxScanTime", "MaxFileSize", "MaxScanSize", "FollowDirectorySymlinks", "FollowFileSymlinks", "CrossFilesystems", "ScanArchive",
    "ScanMail", "ScanPDF", "ScanHTML", "ScanOLE2", "ScanPE", "ScanELF", "ScanSWF", "ScanXMLDOCS", "ScanHWP3", "ScanOneNote", "ScanImage"];

/// NixOS builds /etc from its configuration, so files there are links into the read-only /nix/store.
fn managed(p: &Path) -> bool {
    std::fs::canonicalize(p).is_ok_and(|r| r.starts_with("/nix/store"))
}

/* ---------- status ---------- */

#[derive(Serialize, Default)]
pub struct Part {
    service: Option<String>,
    /// running; for the daemon, answering on its socket
    active: bool,
    conf: Option<String>,
    /// what the fix would change in `conf`, in words; empty when it's already right
    changes: Vec<String>,
    /// the config can't be changed from here (NixOS, or ClamPearl can't read it)
    locked: bool,
}

#[derive(Serialize, Default)]
pub struct Setup {
    distro: String,
    init: Option<Init>,
    install: Option<String>,
    nixos: bool,
    /// pkexec is there to ask for the admin password
    admin: bool,
    mem_gb: Option<u32>,
    /// Fedora/RHEL: SELinux blocks clamd from reading files until antivirus_can_scan_system is on
    selinux_off: bool,
    /// a system tray to sit in; None when it couldn't be checked
    tray: Option<bool>,
    home: Option<String>,
    /// clamd is up but this session may not use its socket: it was just added to the socket's group and has to
    /// log out and back in once
    daemon_denied: bool,
    updater: Part,
    daemon: Part,
    onaccess: Part,
}

fn part(init: Init, role: Role, conf: Option<PathBuf>, edits: impl Fn(&str) -> Vec<String>) -> Part {
    let service = service(init, role);
    let text = conf.as_ref().and_then(|c| std::fs::read_to_string(c).ok());
    Part {
        active: service.as_ref().is_some_and(|s| active(init, s)),
        changes: text.as_deref().map(&edits).unwrap_or_default(),
        locked: conf.as_ref().is_some_and(|c| text.is_none() || managed(c)),
        conf: conf.map(|c| c.display().to_string()),
        service,
    }
}

fn selinux_off() -> bool {
    std::fs::read_to_string("/sys/fs/selinux/enforce").is_ok_and(|e| e.trim() == "1")
        && command(Path::new("getsebool")).arg("antivirus_can_scan_system").output().is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim().ends_with("off"))
}

/// Whether a StatusNotifierItem host (the tray) is on the session bus. GNOME has none without the AppIndicator
/// extension, and ClamPearl closed to a tray that isn't there can't be opened or quit again.
pub fn tray_host() -> Option<bool> {
    let name = "org.kde.StatusNotifierWatcher";
    if let Ok(s) = command(Path::new("busctl")).args(["--user", "--no-pager", "status", name]).stdout(Stdio::null()).stderr(Stdio::null()).status() {
        return Some(s.success());
    }
    let out = command(Path::new("gdbus")).args(["call", "--session", "--dest", "org.freedesktop.DBus", "--object-path", "/org/freedesktop/DBus",
        "--method", "org.freedesktop.DBus.NameHasOwner", name]).output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).contains("true"))
}

fn mem_gb() -> Option<u32> {
    let m = std::fs::read_to_string("/proc/meminfo").ok()?;
    let kb: u64 = m.lines().find_map(|l| l.strip_prefix("MemTotal:"))?.trim().trim_end_matches("kB").trim().parse().ok()?;
    Some(((kb as f64) / 1048576.0).round() as u32)
}

fn home(app: &AppHandle) -> Option<String> {
    app.path().home_dir().ok().and_then(|h| watch_path(&h.display().to_string()).ok())
}

fn clamd_conf(init: Init) -> Option<PathBuf> {
    conf_for(service(init, Role::Daemon).as_deref(), "clamd.conf", clamd::CONFS)
}

/// clamonacc reads the --config-file its service names, else clamd's.
fn onaccess_conf(init: Init) -> Option<PathBuf> {
    let unit = service(init, Role::OnAccess);
    let exec = unit.as_ref().filter(|_| init == Init::Systemd).map(|u| systemctl(&["show", "-P", "ExecStart", u])).unwrap_or_default();
    crate::realtime::flag(&exec, "--config-file").map(PathBuf::from).filter(|p| p.is_file()).or_else(|| clamd_conf(init))
}

fn status(app: &AppHandle) -> Setup {
    if !cfg!(target_os = "linux") { return Setup { distro: std::env::consts::OS.into(), ..Default::default() } }
    let os = os();
    let init = init();
    let words = |(_, s): (String, Vec<String>)| s;
    let home = home(app);
    let default_paths: Vec<String> = home.iter().cloned().collect();
    let mut daemon = part(init, Role::Daemon, clamd_conf(init), |t| words(patch(t, &clamd_edits(t))));
    daemon.active = clamd::alive();
    Setup {
        install: install_cmd(&os, Path::new("/run/ostree-booted").exists()),
        nixos: os.id == "nixos",
        distro: os.name,
        admin: locate::find("pkexec", &Overrides::new()).is_some(),
        mem_gb: mem_gb(),
        selinux_off: selinux_off(),
        tray: tray_host(),
        updater: part(init, Role::Updater, conf_for(None, "freshclam.conf", crate::update::CONFS), |t| words(patch(t, FRESHCLAM_EDITS))),
        daemon,
        onaccess: part(init, Role::OnAccess, onaccess_conf(init), |t| {
            // folders already watched stay as they are; otherwise the fix watches the home folder
            let paths = if crate::realtime::watched(t).is_empty() { default_paths.clone() } else { vec![] };
            words(patch(t, &onaccess_edits(t, &paths)))
        }),
        init: Some(init),
        home,
        daemon_denied: clamd::denied(),
    }
}

/// The config editor's file: clamd.conf or freshclam.conf, its path and text.
#[tauri::command(async)]
pub fn read_conf(which: String) -> Res<(String, String)> {
    let init = init();
    let conf = match which.as_str() {
        "clamd" => clamd_conf(init),
        "freshclam" => conf_for(None, "freshclam.conf", crate::update::CONFS),
        _ => None,
    }.ok_or_else(|| CmdError::new(format!("No {which}.conf found.")))?;
    let text = std::fs::read_to_string(&conf).map_err(|e| CmdError::new(format!("Couldn't read {}: {e}", conf.display())))?;
    Ok((conf.display().to_string(), text))
}

#[tauri::command]
pub async fn setup_status(app: AppHandle) -> Res<Setup> {
    Ok(tauri::async_runtime::spawn_blocking(move || status(&app)).await?)
}

/* ---------- fixes ---------- */

/// Runs as root through pkexec. $1 config file to replace with stdin ("" for none), $2 init system, $3 start | stop
/// | "", $4 service, $5 1 to let SELinux allow scanning, $6 a freshclam to run first ("" for none), $7 clamd's
/// socket folder when the user has to join its group to reach it ("" for none), $8 a folder the service needs to
/// exist before it starts ("" for none). pkexec sets PKEXEC_UID to the user.
const SCRIPT: &str = r#"
conf=$1 init=$2 act=$3 svc=$4 sebool=$5 fresh=$6 sockdir=$7 mk=$8
fail() { echo "$1" >&2; exit "$2"; }
rundir() { if [ -d /var/service ]; then echo /var/service; else echo /run/runit/service; fi; }
restart() {
  case $init in
    systemd) systemctl restart "$svc" ;;
    openrc) rc-service "$svc" restart ;;
    runit) sv restart "$svc" ;;
  esac
}
if [ -n "$conf" ]; then
  [ -e "$conf.clampearl.orig" ] || cp -p -- "$conf" "$conf.clampearl.orig" || fail "Couldn't back up $conf" 10
  cp -p -- "$conf" "$conf.clampearl.bak" || fail "Couldn't back up $conf" 10
  cat > "$conf" || { cat -- "$conf.clampearl.bak" > "$conf"; fail "Couldn't write $conf" 10; }
  echo "Changed $conf (the old one is saved as $conf.clampearl.bak)"
fi
if [ "$sebool" = 1 ]; then
  setsebool -P antivirus_can_scan_system 1 || fail "Couldn't turn on the SELinux setting antivirus_can_scan_system" 11
  echo "SELinux now lets ClamAV scan files"
fi
if [ -n "$fresh" ]; then
  "$fresh"
  [ $? -le 1 ] || fail "freshclam couldn't download signatures" 12
fi
[ -n "$svc" ] && [ -n "$act" ] || exit 0
if [ "$act" = start ] && [ -n "$mk" ] && [ ! -d "$mk" ]; then
  mkdir -p -m 0700 -- "$mk" || fail "Couldn't create $mk" 15
  echo "Created $mk, where $svc moves the threats it catches"
fi
case $init/$act in
  systemd/start) systemctl enable "$svc" && systemctl restart "$svc" ;;
  systemd/stop) systemctl disable --now "$svc" ;;
  openrc/start) rc-update add "$svc" default && rc-service "$svc" restart ;;
  openrc/stop) rc-service "$svc" stop; rc-update del "$svc" default ;;
  runit/start) d=$(rundir); if [ -e "$d/$svc" ]; then sv restart "$svc"; else ln -s "/etc/sv/$svc" "$d/"; fi ;;
  runit/stop) d=$(rundir); sv stop "$svc"; rm -f "$d/$svc" ;;
  *) fail "ClamPearl doesn't know how to manage services on this system. Start $svc yourself." 14 ;;
esac
r=$?
if [ "$init/$act" = systemd/start ] && [ "${svc%.timer}" = "$svc" ]; then
  # a bad setting stops it within moments; wait those out so a broken change is put back now, not found later
  i=0
  while [ $i -lt 10 ] && ! systemctl is-failed --quiet "$svc"; do sleep 1; i=$((i+1)); done
  systemctl is-failed --quiet "$svc" && r=1
fi
if [ $r -ne 0 ]; then
  [ "$init" = systemd ] && journalctl -u "$svc" -n 8 --no-pager -o cat >&2
  if [ -n "$conf" ]; then
    cat -- "$conf.clampearl.bak" > "$conf" && echo "Put the old $conf back" >&2
    restart >/dev/null 2>&1
  fi
  fail "$svc didn't start" 13
fi
echo "$svc is $( [ "$act" = start ] && echo on || echo off )"
if [ "$act" = start ] && [ -n "$sockdir" ] && [ -n "${PKEXEC_UID:-}" ]; then
  i=0
  while [ ! -d "$sockdir" ] && [ $i -lt 10 ]; do sleep 1; i=$((i+1)); done
  g=$(stat -c %G "$sockdir" 2>/dev/null) u=$(id -un "$PKEXEC_UID" 2>/dev/null)
  if [ -n "$g" ] && [ -n "$u" ] && ! id -nG "$u" | tr ' ' '\n' | grep -qx "$g"; then
    { usermod -aG "$g" "$u" || addgroup "$u" "$g"; } >/dev/null 2>&1 &&
      echo "Added $u to the $g group so ClamPearl can reach clamd. Log out and back in once for that to take effect."
  fi
fi
"#;

/// What one fix does, as root.
#[derive(Default)]
pub struct Plan {
    pub conf: Option<(PathBuf, String)>,
    pub act: &'static str,
    pub service: Option<String>,
    pub selinux: bool,
    pub freshclam: Option<PathBuf>,
    /// clamd's socket folder when only its group may enter it: the user asking gets added to that group
    pub sockdir: Option<PathBuf>,
    /// a folder the service needs before it starts: clamonacc's --move/--copy folder (Debian's and Arch's units
    /// use /root/quarantine, which nothing creates, and clamonacc won't start without it)
    pub mkdir: Option<PathBuf>,
}

/// Runs `plan` with one admin password prompt, passing its output lines to `on`.
pub fn admin(plan: Plan, job: &crate::Job, mut on: impl FnMut(&str)) -> Res<()> {
    if locate::find("pkexec", &Overrides::new()).is_none() {
        return Err(CmdError::new("pkexec isn't installed, so ClamPearl can't ask for the admin password. Install polkit (it provides pkexec), then try again."));
    }
    let arg = |p: Option<&Path>| p.map(|p| p.display().to_string()).unwrap_or_default();
    let mut c = command(Path::new("pkexec"));
    c.args(["/bin/sh", "-c", SCRIPT, "clampearl-setup"])
        .arg(arg(plan.conf.as_ref().map(|(p, _)| p.as_path())))
        .arg(init().name())
        .arg(plan.act)
        .arg(plan.service.clone().unwrap_or_default())
        .arg(if plan.selinux { "1" } else { "0" })
        .arg(arg(plan.freshclam.as_deref()))
        .arg(arg(plan.sockdir.as_deref()))
        .arg(arg(plan.mkdir.as_deref()))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = c.spawn().map_err(|e| CmdError::new(format!("Couldn't ask for the admin password: {e}")))?;
    let mut stdin = child.stdin.take().unwrap();
    // the prompt is still up when this is written; the pipe holds a config file's worth until the script reads it
    let text = plan.conf.map(|(_, t)| t).unwrap_or_default();
    let writer = std::thread::spawn(move || { let _ = stdin.write_all(text.as_bytes()); });
    let mut all = Vec::new();
    let st = stream(child, job, |l| if let Some(l) = l.filter(|l| !l.trim().is_empty()) { on(l); all.push(l.to_string()); })?;
    let _ = writer.join();
    let last = || all.iter().rev().take(10).rev().cloned().collect::<Vec<_>>().join("\n");
    match st.code() {
        Some(0) => Ok(()),
        Some(126) => Err(CmdError::new("Cancelled: the password prompt was closed.")),
        Some(127) if all.iter().any(|l| l.contains("authentication agent")) => Err(CmdError::new("No authentication agent found")),
        Some(127) => Err(CmdError::new("This account isn't allowed to make system changes.")),
        _ => Err(CmdError::new(last())),
    }
}

/// `part`: "updater" (signatures and their service), "daemon" (clamd), "onaccess" (real-time protection, watching
/// `paths`), "onaccess_off".
#[tauri::command]
pub async fn setup_fix(app: AppHandle, part: String, paths: Vec<String>, skip: Option<Vec<String>>, tools: Overrides, on_lines: Channel<Vec<String>>) -> Res<Setup> {
    let skip = skip.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || {
        if !cfg!(target_os = "linux") { return Err(CmdError::new("This setup step is for Linux.")) }
        let jobs = app.state::<Jobs>();
        let _running = jobs.update.start("A setup step or signature update")?;
        let init = init();
        let st = status(&app);
        let need = |role: Role, what: &str| service(init, role).ok_or_else(|| CmdError::new(format!(
            "{what} isn't installed.{}", st.install.as_deref().map(|i| format!(" Install it with:\n{i}")).unwrap_or_default())));
        let edit = |conf: Option<PathBuf>, edits: &dyn Fn(&str) -> Vec<Edit>| -> Res<Option<(PathBuf, String)>> {
            let Some(conf) = conf else { return Ok(None) };
            if st.nixos || managed(&conf) {
                return Err(CmdError::new(format!("{} is managed by NixOS. Set this up in configuration.nix instead:\n{}", conf.display(), st.install.as_deref().unwrap_or(""))));
            }
            let text = std::fs::read_to_string(&conf).map_err(|e| CmdError::new(format!("Couldn't read {}: {e}", conf.display())))?;
            let (new, changes) = patch(&text, &edits(&text));
            Ok((!changes.is_empty()).then_some((conf, new)))
        };
        let plan = match part.as_str() {
            "updater" => {
                let svc = service(init, Role::Updater);
                let running = svc.as_ref().is_some_and(|s| active(init, s));
                // freshclam runs first so its progress shows; a running service already does the downloading itself
                let fresh = locate::find("freshclam", &tools).filter(|f| !running && crate::update::root_only(f));
                Plan {
                    conf: edit(conf_for(None, "freshclam.conf", crate::update::CONFS), &|_| FRESHCLAM_EDITS.to_vec())?,
                    act: if svc.is_some() && !running { "start" } else { "" },
                    service: svc, freshclam: fresh, ..Default::default()
                }
            }
            "daemon" => {
                let conf = edit(clamd_conf(init), &clamd_edits)?;
                let text = conf.as_ref().map(|(_, t)| t.clone()).or_else(|| clamd_conf(init).and_then(|c| std::fs::read_to_string(c).ok())).unwrap_or_default();
                Plan {
                    sockdir: private_socket_dir(&text).map(|(d, _)| d),
                    conf, act: "start", service: Some(need(Role::Daemon, "clamd, ClamAV's scanning service,")?), selinux: st.selinux_off, ..Default::default()
                }
            }
            "onaccess" => {
                let svc = need(Role::OnAccess, "clamonacc, ClamAV's real-time scanner,")?;
                let paths = paths.iter().map(|p| watch_path(p)).collect::<Res<Vec<_>>>()?;
                let conf = edit(onaccess_conf(init), &|t| {
                    let watched = crate::realtime::watched(t);
                    let mut v = onaccess_edits(t, &paths);
                    if watched.is_empty() && paths.is_empty() { v.clear() }
                    v
                })?;
                let watched = conf.as_ref().map(|(_, t)| crate::realtime::watched(t))
                    .or_else(|| onaccess_conf(init).and_then(|c| std::fs::read_to_string(c).ok()).map(|t| crate::realtime::watched(&t)))
                    .unwrap_or_default();
                if watched.is_empty() { return Err(CmdError::new("Pick at least one folder to watch.")) }
                Plan { conf, act: "start", mkdir: crate::realtime::moves_to(&svc), service: Some(svc), selinux: st.selinux_off, ..Default::default() }
            }
            // `paths` are source ids from update::SOURCES: those on, the rest off
            "sources" => {
                let on = crate::update::source_urls(&paths);
                let svc = service(init, Role::Updater);
                let running = svc.as_ref().is_some_and(|s| active(init, s));
                let edits = |_: &str| {
                    let mut v = FRESHCLAM_EDITS.to_vec();
                    for u in crate::update::all_source_urls() {
                        v.push(if on.contains(&u) { Edit::Has("DatabaseCustomURL", u) } else { Edit::Not("DatabaseCustomURL", u) });
                    }
                    v
                };
                Plan {
                    conf: edit(conf_for(None, "freshclam.conf", crate::update::CONFS), &edits)?,
                    // the service reads its config when it starts; without one, freshclam downloads them now
                    act: if running { "start" } else { "" },
                    freshclam: locate::find("freshclam", &tools).filter(|f| !running && crate::update::root_only(f)),
                    service: svc, ..Default::default()
                }
            }
            // Settings → Signatures, advanced: [checks per day, proxy host, proxy port, private mirror], "" for unset
            "freshclam_opts" => {
                let [checks, host, port, mirror] = <[String; 4]>::try_from(paths.clone()).map_err(|_| CmdError::new("Expected four freshclam settings."))?;
                let checks = if checks.is_empty() { checks } else {
                    let n: u32 = checks.parse().ok().filter(|n| (1..=50).contains(n)).ok_or_else(|| CmdError::new("Checks per day is a number from 1 to 50."))?;
                    n.to_string()
                };
                if !port.is_empty() && port.parse::<u16>().is_err() { return Err(CmdError::new("The proxy port is a number up to 65535.")) }
                for v in [&host, &mirror] {
                    if v.chars().any(|c| c.is_whitespace() || c.is_control()) { return Err(CmdError::new(format!("\"{v}\" can't have spaces in it."))) }
                }
                let svc = service(init, Role::Updater);
                let running = svc.as_ref().is_some_and(|s| active(init, s));
                Plan {
                    conf: edit(conf_for(None, "freshclam.conf", crate::update::CONFS), &|_| {
                        let mut v = FRESHCLAM_EDITS.to_vec();
                        v.extend([Edit::Set("Checks", checks.clone()), Edit::Set("HTTPProxyServer", host.clone()), Edit::Set("HTTPProxyPort", port.clone()), Edit::Set("PrivateMirror", mirror.clone())]);
                        v
                    })?,
                    act: if running { "start" } else { "" }, service: svc, ..Default::default()
                }
            }
            // exactly these watched folders (`paths`) and skipped folders (`skip`), then clamonacc restarted
            "onaccess_paths" => {
                let svc = need(Role::OnAccess, "clamonacc, ClamAV's real-time scanner,")?;
                let inc = paths.iter().map(|p| watch_path(p)).collect::<Res<Vec<_>>>()?;
                let exc = skip.iter().map(|p| watch_path(p)).collect::<Res<Vec<_>>>()?;
                if inc.is_empty() { return Err(CmdError::new("Pick at least one folder to watch.")) }
                let conf = edit(onaccess_conf(init), &|t| {
                    let mut v = onaccess_edits(t, &inc);
                    for w in crate::realtime::watched(t).into_iter().filter(|w| !inc.contains(w)) { v.push(Edit::Not("OnAccessIncludePath", w)); }
                    for w in crate::realtime::skipped(t).into_iter().filter(|w| !exc.contains(w)) { v.push(Edit::Not("OnAccessExcludePath", w)); }
                    v.extend(exc.iter().map(|e| Edit::Has("OnAccessExcludePath", e.clone())));
                    v
                })?;
                let on = active(init, &svc);
                Plan { conf, act: if on { "start" } else { "" }, mkdir: crate::realtime::moves_to(&svc), service: Some(svc), ..Default::default() }
            }
            // block opening an infected file instead of only reporting it (needs clamonacc restarted, and clamd for
            // OnAccess settings to be read again)
            "prevention_on" | "prevention_off" => {
                let svc = need(Role::OnAccess, "clamonacc, ClamAV's real-time scanner,")?;
                let v = if part == "prevention_on" { "yes" } else { "no" };
                let on = active(init, &svc);
                Plan { conf: edit(onaccess_conf(init), &|_| vec![Edit::Set("OnAccessPrevention", v.into())])?, act: if on { "start" } else { "" }, mkdir: crate::realtime::moves_to(&svc), service: Some(svc), ..Default::default() }
            }
            // the config editor: [which: clamd | freshclam, the whole new text]
            "conf_raw" => {
                let [which, text] = <[String; 2]>::try_from(paths.clone()).map_err(|_| CmdError::new("Expected a config and its text."))?;
                let (conf, role) = match which.as_str() {
                    "clamd" => (clamd_conf(init), Role::Daemon),
                    "freshclam" => (conf_for(None, "freshclam.conf", crate::update::CONFS), Role::Updater),
                    _ => return Err(CmdError::new(format!("Unknown config: {which}"))),
                };
                let conf = conf.ok_or_else(|| CmdError::new(format!("No {which}.conf found.")))?;
                if st.nixos || managed(&conf) { return Err(CmdError::new(format!("{} is managed by NixOS. Change it in configuration.nix instead.", conf.display()))) }
                let svc = service(init, role);
                let on = svc.as_ref().is_some_and(|s| active(init, s));
                Plan { conf: Some((conf, if text.ends_with('\n') { text } else { text + "\n" })), act: if on { "start" } else { "" }, service: svc, ..Default::default() }
            }
            // Settings' scan options for daemon scans: `paths` are "Key value" lines for clamd.conf ("Key" alone puts
            // ClamAV's default back), only keys from DAEMON_KEYS
            "daemon_opts" => {
                let mut edits = Vec::new();
                for line in &paths {
                    let (k, v) = line.split_once(' ').unwrap_or((line, ""));
                    let key = DAEMON_KEYS.iter().find(|x| **x == k).ok_or_else(|| CmdError::new(format!("ClamPearl doesn't set {k} in clamd.conf.")))?;
                    if !v.chars().all(|c| c.is_ascii_alphanumeric()) { return Err(CmdError::new(format!("Bad value for {k}: {v}"))) }
                    edits.push(Edit::Set(key, v.to_string()));
                }
                let svc = need(Role::Daemon, "clamd")?;
                let on = active(init, &svc);
                Plan { conf: edit(clamd_conf(init), &|_| edits.clone())?, act: if on { "start" } else { "" }, service: Some(svc), selinux: st.selinux_off, ..Default::default() }
            }
            "daemon_restart" => Plan { act: "start", service: Some(need(Role::Daemon, "clamd")?), ..Default::default() },
            "daemon_stop" => Plan { act: "stop", service: Some(need(Role::Daemon, "clamd")?), ..Default::default() },
            "onaccess_off" => Plan { act: "stop", service: Some(need(Role::OnAccess, "clamonacc")?), ..Default::default() },
            _ => return Err(CmdError::new(format!("Unknown setup step: {part}"))),
        };
        let mut batch = Vec::new();
        let r = admin(plan, &jobs.update, |l| {
            batch.push(l.to_string());
            if batch.len() >= 5 { let _ = on_lines.send(std::mem::take(&mut batch)); }
        });
        if !batch.is_empty() { let _ = on_lines.send(batch); }
        r?;
        Ok(status(&app))
    }).await?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_os_release() {
        let mint = parse_os_release("NAME=\"Linux Mint\"\nID=linuxmint\nID_LIKE=\"ubuntu debian\"\nPRETTY_NAME=\"Linux Mint 22\"\n");
        assert_eq!(mint, Os { id: "linuxmint".into(), like: vec!["ubuntu".into(), "debian".into()], name: "Linux Mint 22".into() });
        let cmd = |os: &str, ostree| install_cmd(&parse_os_release(os), ostree);
        assert!(cmd("ID=linuxmint\nID_LIKE=\"ubuntu debian\"", false).unwrap().starts_with("sudo apt install"));
        assert_eq!(cmd("ID=cachyos\nID_LIKE=arch", false).as_deref(), Some("sudo pacman -S clamav"));
        assert!(cmd("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"", false).unwrap().contains("epel-release"));
        assert_eq!(cmd("ID=fedora", false).as_deref(), Some("sudo dnf install clamav clamd clamav-update"));
        assert!(cmd("ID=fedora", true).unwrap().starts_with("sudo rpm-ostree install"));
        assert_eq!(cmd("ID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\"", false).as_deref(), Some("sudo zypper install clamav"));
        assert!(cmd("ID=nixos", false).unwrap().contains("services.clamav.daemon.enable"));
        assert_eq!(cmd("ID=something-new", false), None);
    }

    #[test]
    fn finds_config_in_exec_start() {
        let fedora = "{ path=/usr/sbin/clamd ; argv[]=/usr/sbin/clamd -c /etc/clamd.d/%i.conf ; ignore_errors=no }";
        assert_eq!(conf_in_exec(fedora, "clamd@scan.service"), Some("/etc/clamd.d/scan.conf".into()));
        let onacc = "{ path=/usr/sbin/clamonacc ; argv[]=/usr/sbin/clamonacc -F --config-file=/etc/clamd.d/scan.conf --log=/x ; }";
        assert_eq!(conf_in_exec(onacc, "clamav-clamonacc.service"), Some("/etc/clamd.d/scan.conf".into()));
        assert_eq!(conf_in_exec("{ path=/usr/sbin/clamd ; argv[]=/usr/sbin/clamd --foreground=true ; }", "clamav-daemon.service"), None);
    }

    /// Fedora's scan.conf as shipped: an Example line, the socket commented out, prose that starts with a key.
    const FEDORA: &str = "##\n## Example config file\n##\n\n# Comment or remove the line below.\nExample\n\n# Path to a local socket file the daemon will listen on.\n#LocalSocket /run/clamd.scan/clamd.sock\n\n# OnAccessIncludePath is a folder to watch\n#OnAccessIncludePath /home\nUser clamscan\n";

    #[test]
    fn sets_and_clears_values() {
        let (t, _) = patch("Checks 12\n#HTTPProxyPort 1\n", &[Edit::Set("Checks", "24".into()), Edit::Set("HTTPProxyPort", "8080".into())]);
        assert_eq!(value(&t, "Checks"), Some("24"));
        assert_eq!(value(&t, "HTTPProxyPort"), Some("8080"));
        let (t, _) = patch(&t, &[Edit::Set("Checks", String::new())]);
        assert_eq!(value(&t, "Checks"), None);
        assert_eq!(patch(&t, &[Edit::Set("HTTPProxyPort", "8080".into())]).1.len(), 0, "already right: nothing to do");
    }

    #[test]
    fn turns_sources_on_and_off() {
        let url = "https://x/a.ndb".to_string();
        let (t, _) = patch("DatabaseMirror m\n", &[Edit::Has("DatabaseCustomURL", url.clone())]);
        assert!(t.contains("\nDatabaseCustomURL https://x/a.ndb\n"));
        let (t, said) = patch(&t, &[Edit::Not("DatabaseCustomURL", url.clone())]);
        assert!(t.contains("#DatabaseCustomURL https://x/a.ndb") && said.len() == 1);
        let (back, _) = patch(&t, &[Edit::Has("DatabaseCustomURL", url)]);
        assert_eq!(back.matches("DatabaseCustomURL").count(), 1, "the commented line is turned back on, not added twice");
    }

    #[test]
    fn patches_only_what_is_needed() {
        let (out, said) = patch(FEDORA, CLAMD_EDITS);
        assert!(out.contains("\n#Example\n") && out.contains("\nLocalSocket /run/clamd.scan/clamd.sock\n"), "{out}");
        assert_eq!(said.len(), 2);
        assert_eq!(clamd::parse_conf(&out), Some(clamd::Addr::Unix("/run/clamd.scan/clamd.sock".into())));
        // everything else is untouched, and a second run changes nothing
        assert_eq!(out.lines().count(), FEDORA.lines().count());
        assert!(out.contains("# Comment or remove the line below.\n") && out.contains("# OnAccessIncludePath is a folder"));
        assert_eq!(patch(&out, CLAMD_EDITS), (out.clone(), vec![]));

        // no sample to uncomment: the setting is added at the end
        let (out, said) = patch("Example\nLogTime yes", CLAMD_EDITS);
        assert_eq!(out, "#Example\nLogTime yes\n\n# Added by ClamPearl\nLocalSocket /run/clamav/clamd.ctl\n");
        assert_eq!(said, vec!["Comment out \"Example\"", "Add \"LocalSocket /run/clamav/clamd.ctl\""]);
        // an already working file comes back byte for byte
        let arch = "#Example\nLocalSocket /run/clamav/clamd.ctl\r\nUser clamav";
        assert_eq!(patch(arch, CLAMD_EDITS), (arch.to_string(), vec![]));
    }

    #[test]
    fn on_access_watches_folders_and_skips_clamd_itself() {
        let paths = vec!["/home".to_string(), "/srv/share".to_string()];
        let (out, said) = patch(FEDORA, &onaccess_edits(FEDORA, &paths));
        assert_eq!(crate::realtime::watched(&out), vec!["/home", "/srv/share"]);
        assert!(out.contains("\nOnAccessExcludeUname clamscan\n"), "the clamd User from the file, not a guess: {out}");
        assert_eq!(said[0], "Turn on \"OnAccessIncludePath /home\"");
        assert_eq!(patch(&out, &onaccess_edits(&out, &paths)).1, Vec::<String>::new());
        let (out, _) = patch("LocalSocket /x", &onaccess_edits("LocalSocket /x", &paths[..1]));
        assert!(out.contains("OnAccessExcludeRootUID yes"), "clamd running as root is excluded by UID");
    }

    #[test]
    fn watch_paths_must_be_real_folders() {
        assert_eq!(watch_path("/tmp/../tmp").unwrap(), std::fs::canonicalize("/tmp").unwrap().display().to_string());
        assert!(watch_path("/does/not/exist").is_err());
        assert!(watch_path("/etc/os-release").is_err(), "a file, not a folder");
        let odd = std::env::temp_dir().join(format!("clampearl\nOnAccessIncludePath /-{}", std::process::id()));
        std::fs::create_dir_all(&odd).unwrap();
        assert!(watch_path(&odd.display().to_string()).is_err(), "a newline would add a second setting");
        std::fs::remove_dir(&odd).unwrap();
    }

    /// The root script's file handling, run as this user on a scratch file with no service to start: backup made,
    /// new text from stdin written in place (same file, same permissions), nothing else touched.
    #[cfg(target_os = "linux")]
    #[test]
    fn script_backs_up_and_writes_from_stdin() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("clampearl-script-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let conf = dir.join("clamd.conf");
        std::fs::write(&conf, "Example\n").unwrap();
        std::fs::set_permissions(&conf, std::fs::Permissions::from_mode(0o640)).unwrap();
        let mut c = std::process::Command::new("/bin/sh");
        c.args(["-c", SCRIPT, "t"]).arg(&conf).args(["systemd", "", "", "0", "", "", ""]).stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = c.spawn().unwrap();
        child.stdin.take().unwrap().write_all(b"#Example\nLocalSocket /x\n").unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{out:?}");
        assert_eq!(std::fs::read_to_string(&conf).unwrap(), "#Example\nLocalSocket /x\n");
        assert_eq!(std::fs::read_to_string(dir.join("clamd.conf.clampearl.bak")).unwrap(), "Example\n");
        assert_eq!(std::fs::metadata(&conf).unwrap().permissions().mode() & 0o777, 0o640);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// clamonacc's --move folder (/root/quarantine on Debian and Arch) is made, owner-only, before the service
    /// starts; without it clamonacc exits with "Failed to get realpath".
    #[cfg(target_os = "linux")]
    #[test]
    fn script_creates_the_move_folder_first() {
        use std::os::unix::fs::PermissionsExt;
        let q = std::env::temp_dir().join(format!("clampearl-move-{}", std::process::id())).join("quarantine");
        let out = std::process::Command::new("/bin/sh").args(["-c", SCRIPT, "t", "", "unknown", "start", "x.service", "0", "", ""]).arg(&q)
            .stdin(Stdio::null()).output().unwrap();
        assert_eq!(out.status.code(), Some(14), "no init system to start it with here: {out:?}");
        assert_eq!(std::fs::metadata(&q).unwrap().permissions().mode() & 0o777, 0o700);
        std::fs::remove_dir_all(q.parent().unwrap()).unwrap();
    }

    /// Real config files from distributions (tests/confs, or the folder in CLAMPEARL_CONFS): each one the wizard
    /// would fix ends up naming a socket clamd can use, and fixing it twice changes nothing.
    #[test]
    fn fixes_real_distro_configs() {
        let dir = std::env::var_os("CLAMPEARL_CONFS").map(PathBuf::from).unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/confs"));
        let mut n = 0;
        for f in std::fs::read_dir(dir).unwrap().flatten() {
            let name = f.file_name().to_string_lossy().to_string();
            let text = std::fs::read_to_string(f.path()).unwrap();
            if name.ends_with(".md") { continue }
            if name.contains("clamd") || name.contains("scan") {
                let (out, _) = patch(&text, CLAMD_EDITS);
                assert!(clamd::parse_conf(&out).is_some(), "{name} still has no usable socket:\n{out}");
                assert!(patch(&out, CLAMD_EDITS).1.is_empty(), "{name}: second run changed something");
                let paths = vec!["/home".to_string()];
                let (on, _) = patch(&out, &onaccess_edits(&out, &paths));
                assert!(crate::realtime::watched(&on).contains(&"/home".to_string()), "{name}");
            } else if name.contains("freshclam") {
                let (out, _) = patch(&text, FRESHCLAM_EDITS);
                assert!(!out.lines().any(|l| l.trim() == "Example"), "{name}");
            }
            n += 1;
        }
        assert!(n > 0, "CLAMPEARL_CONFS is empty");
    }
}
