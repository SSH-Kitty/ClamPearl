mod clamd;
mod desktop;
mod errors;
mod locate;
mod quarantine;
mod realtime;
mod scan;
mod system;
mod tools;
mod update;

use serde::{Serialize, de::DeserializeOwned};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::menu::MenuItem;
use tauri::{AppHandle, Emitter, Manager, Wry};

#[derive(Serialize, Debug, Clone)]
pub struct CmdError {
    message: String,
    help: Option<errors::Help>,
}

impl CmdError {
    fn new(message: impl Into<String>) -> Self {
        let message = message.into();
        let help = errors::explain(&message);
        CmdError { message, help }
    }
}

impl<E: std::fmt::Display> From<E> for CmdError {
    fn from(e: E) -> Self { CmdError::new(e.to_string()) }
}

type Res<T> = Result<T, CmdError>;

/// One kind of background job (a scan, a signature update): at most one runs at a time, and Cancel can stop it at any
/// point, even before its process has started.
#[derive(Default)]
pub struct Job {
    busy: AtomicBool,
    cancel: AtomicBool,
    paused: AtomicBool,
    /// its processes: one, or several for a daemon scan split across clamdscans
    child: Mutex<Vec<Child>>,
}

/// Holds a Job's place while it runs; dropping it (on success, error or panic) frees the job again.
pub struct Running<'a>(&'a Job);
impl Drop for Running<'_> {
    fn drop(&mut self) { self.0.busy.store(false, Ordering::SeqCst) }
}

impl Job {
    /// Claims the job, or says it's already running. Claiming clears any Cancel meant for an earlier run.
    fn start(&self, what: &str) -> Res<Running<'_>> {
        if self.busy.swap(true, Ordering::SeqCst) { return Err(CmdError::new(format!("{what} is already running."))) }
        self.cancel.store(false, Ordering::SeqCst);
        self.paused.store(false, Ordering::SeqCst);
        Ok(Running(self))
    }
    /// Freezes (SIGSTOP) or thaws (SIGCONT) its processes. Kill still works on a frozen one, so Cancel needs nothing
    /// extra. Returns whether it's paused now.
    fn pause(&self, on: bool) -> Res<bool> {
        if !cfg!(unix) { return Err(CmdError::new("Pausing a scan only works on Linux and macOS.")) }
        let kids = self.child.lock().unwrap();
        if kids.is_empty() { return Ok(false) }
        for c in kids.iter() {
            command(Path::new("kill")).args([if on { "-STOP" } else { "-CONT" }, &c.id().to_string()]).status()?;
        }
        self.paused.store(on, Ordering::SeqCst);
        Ok(on)
    }
    fn paused(&self) -> bool { self.paused.load(Ordering::SeqCst) }
    /// Asks the job to stop and kills its process if it has one. A process started a moment later is killed by
    /// `stream` instead, because it checks the flag after storing the child.
    fn stop(&self) {
        self.cancel.store(true, Ordering::SeqCst);
        for c in self.child.lock().unwrap().iter_mut() { let _ = c.kill(); }
    }
    fn cancelled(&self) -> bool { self.cancel.load(Ordering::SeqCst) }
}

pub struct Jobs {
    scan: Job,
    update: Job,
    /// Paths scans reported as threats. Delete and Quarantine only act on these, so the window can't be used to
    /// delete or move arbitrary files.
    pub threats: Mutex<HashSet<String>>,
}

impl Default for Jobs {
    fn default() -> Self { Jobs { scan: Job::default(), update: Job::default(), threats: Mutex::new(HashSet::new()) } }
}

impl Jobs {
    fn flagged(&self, path: &str) -> Res<()> {
        if self.threats.lock().unwrap().contains(path) { Ok(()) } else { Err(CmdError::new(format!("{path} wasn't flagged by a scan, so ClamPearl won't touch it."))) }
    }
    fn forget(&self, path: &str) { self.threats.lock().unwrap().remove(path); }
}

/// Builds a ClamAV process that never waits for keyboard input and never flashes a console window.
fn command(bin: &Path) -> Command {
    let mut c = Command::new(bin);
    c.stdin(Stdio::null()).env("LANGUAGE", "en");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    // The AppImage launcher points LD_LIBRARY_PATH at its bundled libs; system binaries must load their own.
    if cfg!(target_os = "linux") && std::env::var_os("APPIMAGE").is_some() {
        c.env_remove("LD_LIBRARY_PATH");
    }
    c
}

/// Runs `child` to the end, calling `on(Some(line))` for each stdout/stderr line and `on(None)` about every 100 ms so
/// callers can send progress in batches instead of one message per line. `job` holds the child meanwhile so Cancel can
/// kill it; killing it closes its pipes, which ends the loop.
fn stream(child: Child, job: &Job, on: impl FnMut(Option<&str>)) -> std::io::Result<ExitStatus> {
    stream_all(vec![child], job, on).map(|mut s| s.remove(0))
}

/// `stream` for several processes at once, their lines merged (each line stays whole); their exit statuses in order.
fn stream_all(mut children: Vec<Child>, job: &Job, mut on: impl FnMut(Option<&str>)) -> std::io::Result<Vec<ExitStatus>> {
    let (tx, rx) = mpsc::channel::<String>();
    let pipes: Vec<Box<dyn Read + Send>> = children.iter_mut()
        .flat_map(|c| [Box::new(c.stdout.take().unwrap()) as Box<dyn Read + Send>, Box::new(c.stderr.take().unwrap())])
        .collect();
    for pipe in pipes {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut r = BufReader::new(pipe);
            let mut buf = Vec::new();
            // read_until, not lines(): file names don't have to be UTF-8
            while r.read_until(b'\n', &mut buf).unwrap_or(0) > 0 {
                let line = String::from_utf8_lossy(&buf).trim_end_matches(['\r', '\n']).to_string();
                if tx.send(line).is_err() { break }
                buf.clear();
            }
        });
    }
    drop(tx);
    *job.child.lock().unwrap() = children;
    if job.cancelled() { job.stop() } // Cancel came while the process was starting
    let mut last = Instant::now();
    loop {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(line) => on(Some(&line)),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        if last.elapsed() >= Duration::from_millis(100) {
            on(None);
            last = Instant::now();
        }
    }
    on(None);
    let children = std::mem::take(&mut *job.child.lock().unwrap());
    if children.is_empty() { return Err(std::io::Error::other("process vanished")) }
    children.into_iter().map(|mut c| c.wait()).collect()
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn data_dir(app: &AppHandle) -> Res<PathBuf> {
    let dir = app.path().app_data_dir()?;
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn load_json<T: DeserializeOwned + Default>(path: &Path) -> T {
    std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Writes to a temp file, flushed to disk, then renames it over the old one, so a crash or power cut mid-write can't
/// leave half a file (the quarantine index lives on this).
fn save_json<T: Serialize>(path: &Path, value: &T) -> Res<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(&serde_json::to_vec_pretty(value)?)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Adds `entry` to the front of the JSON list at `path`, keeping the newest 100.
fn log_entry<T: Serialize + DeserializeOwned>(path: &Path, entry: T) -> Res<()> {
    let mut list: Vec<T> = load_json(path);
    list.insert(0, entry);
    list.truncate(100);
    save_json(path, &list)
}

fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

/// Tray menu entries that change with what ClamPearl is doing.
struct TrayItems {
    status: MenuItem<Wry>,
    quick: MenuItem<Wry>,
    deep: MenuItem<Wry>,
    pause: MenuItem<Wry>,
    cancel: MenuItem<Wry>,
}

/// The tray icon keeps ClamPearl running for scheduled scans after its window is closed (when Settings says so).
/// Scan and update are handed to the window, which runs them the same way its own buttons do.
fn tray(app: &tauri::App) -> tauri::Result<()> {
    use tauri::menu::{Menu, PredefinedMenuItem};
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
    let item = |id: &str, label: &str, on: bool| MenuItem::with_id(app, id, label, on, None::<&str>);
    // Linux trays show no tooltips, so the status is also the menu's first (greyed out) line
    let items = TrayItems {
        status: item("status", "Ready to scan", false)?, quick: item("quick", "Quick Scan", true)?, deep: item("deep", "Deep Scan", true)?,
        pause: item("pause", "Pause scan", false)?, cancel: item("cancel", "Cancel scan", false)?,
    };
    let menu = Menu::with_items(app, &[
        &items.status,
        &PredefinedMenuItem::separator(app)?,
        &item("show", "Open ClamPearl", true)?,
        &items.quick,
        &items.deep,
        &items.pause,
        &items.cancel,
        &item("update", "Update signatures", true)?,
        &item("vault", "Open quarantine", true)?,
        &item("rt_pause", "Pause real-time protection for 1 hour", true)?,
        &PredefinedMenuItem::separator(app)?,
        &item("quit", "Quit ClamPearl", true)?,
    ])?;
    app.manage(items);
    let mut t = TrayIconBuilder::with_id("main").tooltip("ClamPearl").menu(&menu).show_menu_on_left_click(false)
        .on_menu_event(|app, e| match e.id.as_ref() {
            "show" => show(app),
            "vault" => { show(app); let _ = app.emit("tray", "vault"); }
            "quit" => app.exit(0), // RunEvent::Exit stops a running scan or update
            "cancel" => app.state::<Jobs>().scan.stop(),
            id => { let _ = app.emit("tray", id); }
        })
        // Windows and macOS; Linux trays only open the menu
        .on_tray_icon_event(|t, e| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e { show(t.app_handle()) }
        });
    // macOS menu bars want a one-colour "template" icon they tint themselves; elsewhere the app icon reads on any panel
    #[cfg(target_os = "macos")]
    { t = t.icon(tauri::include_image!("icons/tray.png")).icon_as_template(true); }
    #[cfg(not(target_os = "macos"))]
    if let Some(icon) = app.default_window_icon() { t = t.icon(icon.clone()); }
    t.build(app)?;
    Ok(())
}

/// Paths after `--scan` on the command line (the file manager's "Scan with ClamPearl"), made absolute against `cwd`.
fn scan_args(argv: &[String], cwd: &Path) -> Vec<String> {
    argv.iter().skip_while(|a| *a != "--scan").skip(1).filter(|a| !a.starts_with("--"))
        .map(|a| cwd.join(a).display().to_string()).collect()
}

/// What this process was started to scan; the window takes it once it's up.
#[derive(Default)]
struct Launch(Mutex<Vec<String>>);

#[tauri::command]
fn launch_paths(launch: tauri::State<'_, Launch>) -> Vec<String> { std::mem::take(&mut *launch.0.lock().unwrap()) }

/// Started at login: the autostart entry passes --hidden. Development builds (npm run tauri dev) always open.
fn login_start() -> bool {
    !cfg!(debug_assertions) && std::env::args().any(|a| a == "--hidden")
}

/// The window starts hidden (tauri.conf.json) and calls this once it has drawn its first frame, so it never shows up
/// blank or in the wrong theme. Started at login it stays in the tray, unless the tray is turned off or there's no
/// tray to sit in (GNOME without the AppIndicator extension), where it would be running with no way to reach it.
#[tauri::command]
fn ready(app: AppHandle, tray: bool) {
    if !(tray && login_start() && system::tray_host() != Some(false)) { show(&app) }
}

/// The window reports what ClamPearl is doing ("Scanning 42%", "2 threats need attention") for the tray.
#[tauri::command]
fn set_tray(app: AppHandle, status: String, scanning: bool, paused: Option<bool>) {
    if let Some(t) = app.tray_by_id("main") { let _ = t.set_tooltip(Some(format!("ClamPearl: {status}"))); }
    if let Some(i) = app.try_state::<TrayItems>() {
        let _ = i.status.set_text(&status);
        let _ = i.quick.set_enabled(!scanning);
        let _ = i.deep.set_enabled(!scanning);
        let _ = i.pause.set_enabled(scanning && cfg!(unix));
        let _ = i.pause.set_text(if paused == Some(true) { "Resume scan" } else { "Pause scan" });
        let _ = i.cancel.set_enabled(scanning);
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run_app() {
    // WebKitGTK's DMA-BUF renderer draws a blank window with NVIDIA's driver on many Wayland setups (a known Tauri
    // issue); its older renderer works everywhere. Set before any thread starts, and only if the user hasn't chosen.
    #[cfg(target_os = "linux")]
    if std::path::Path::new("/proc/driver/nvidia").exists() && std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none() {
        // SAFETY: nothing else is running yet, so no other thread can be reading the environment
        unsafe { std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1") }
    }
    tauri::Builder::default()
        // opening ClamPearl again while it sits in the tray brings that one back instead of starting a second scheduler
        // started again by the file manager's menu: scan what it was given; by the scan timer (--hidden): stay in the tray
        .plugin(tauri_plugin_single_instance::init(|app, argv, cwd| {
            let paths = scan_args(&argv, Path::new(&cwd));
            if !paths.is_empty() { show(app); let _ = app.emit("scan-paths", paths); }
            else if !argv.iter().any(|a| a == "--hidden") { show(app) }
        }))
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        // "Start with your computer": the login item passes --hidden, so ClamPearl starts in the tray
        .plugin(tauri_plugin_autostart::init(tauri_plugin_autostart::MacosLauncher::LaunchAgent, Some(vec!["--hidden"])))
        .manage(Jobs::default())
        .manage(scan::Watch::default())
        .manage(Launch(Mutex::new(std::env::current_dir().map(|d| scan_args(&std::env::args().collect::<Vec<_>>(), &d)).unwrap_or_default())))
        .setup(|app| {
            tray(app)?;
            // the task bar / system monitor icon on Wayland; best effort, off the startup path
            #[cfg(target_os = "linux")]
            std::thread::spawn(|| { let _ = desktop::install_launcher(); });
            // opened by hand, the window must appear even if the page never calls `ready` (a script error, or a
            // hidden WebKitGTK window that's never given an animation frame)
            if !login_start() {
                let handle = app.handle().clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_secs(3));
                    if handle.get_webview_window("main").is_some_and(|w| !w.is_visible().unwrap_or(true)) { show(&handle) }
                });
            }
            // WebKitGTK jumps a few lines per mouse-wheel notch unless told to glide; Windows and macOS already glide
            #[cfg(target_os = "linux")]
            for w in app.webview_windows().values() {
                w.with_webview(|v| {
                    use webkit2gtk::{SettingsExt, WebViewExt};
                    if let Some(s) = v.inner().settings() { s.set_enable_smooth_scrolling(true); }
                })?;
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            locate::detect,
            scan::start_scan,
            scan::cancel_scan,
            scan::pause_scan,
            scan::attach_scan,
            scan::scan_history,
            scan::scan_files,
            scan::delete_file,
            update::update_db,
            update::cancel_update,
            update::update_history,
            clamd::clamd_stats,
            quarantine::quarantine_list,
            quarantine::quarantine_add,
            quarantine::quarantine_restore,
            quarantine::quarantine_delete,
            quarantine::quarantine_rescan,
            quarantine::quarantine_export,
            realtime::realtime_events,
            tools::file_info,
            tools::sig_lookup,
            tools::write_text,
            tools::diagnostics,
            tools::fetch_url,
            tools::mounts,
            tools::on_battery,
            tools::new_downloads,
            tools::check_files,
            tools::rules_list,
            tools::rules_add,
            tools::rules_remove,
            tools::clamd_reload,
            realtime::realtime_status,
            realtime::set_realtime,
            system::setup_status,
            system::setup_fix,
            system::read_conf,
            desktop::desktop_status,
            desktop::set_file_menus,
            desktop::set_scan_timer,
            launch_paths,
            set_tray,
            ready,
        ])
        .build(tauri::generate_context!())
        .expect("error while running tauri application")
        .run(|app, e| match e {
            // a running clamscan or freshclam would outlive the app otherwise
            tauri::RunEvent::Exit => {
                let jobs = app.state::<Jobs>();
                jobs.scan.stop();
                jobs.update.stop();
            }
            // macOS: clicking the Dock icon brings back a window closed to the tray
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen { .. } => show(app),
            _ => {}
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_args_are_absolute() {
        let argv = ["clampearl", "--scan", "a b.txt", "/abs/x"].map(String::from);
        assert_eq!(scan_args(&argv, Path::new("/home/u")), vec!["/home/u/a b.txt", "/abs/x"]);
        assert!(scan_args(&["clampearl", "--hidden"].map(String::from), Path::new("/")).is_empty());
    }

    #[test]
    fn one_job_at_a_time_and_cancel_resets() {
        let job = Job::default();
        job.stop(); // a Cancel left over from before…
        let running = job.start("A scan").unwrap();
        assert!(!job.cancelled(), "…doesn't cancel the next run");
        assert!(job.start("A scan").is_err(), "a second start is refused while the first runs");
        job.stop();
        assert!(job.cancelled());
        drop(running);
        assert!(job.start("A scan").is_ok(), "free again once the first is done");
    }
}
