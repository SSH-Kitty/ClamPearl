use crate::locate::{self, Overrides};
use crate::{CmdError, Job, Jobs, Res, clamd, command, data_dir, now, stream_all};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tauri::{AppHandle, Emitter, Manager, State, ipc::Channel};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanOpts {
    /// "quick" | "deep" | "custom"
    kind: String,
    #[serde(default)]
    paths: Vec<String>,
    /// "auto" | "clamscan" | "clamd"
    engine: String,
    #[serde(default)]
    tools: Overrides,
    #[serde(default)]
    excludes: Vec<String>,
    max_file_mb: Option<u32>,
    #[serde(default = "yes")]
    archives: bool,
    /// potentially unwanted apps (adware, cracking tools...)
    #[serde(default)]
    pua: bool,
    /// Office macros and password-protected archives count as threats
    #[serde(default)]
    strict: bool,
    #[serde(default)]
    allow: Vec<Allow>,
    /// every signature a file matches, not just the first
    #[serde(default)]
    allmatch: bool,
    /// file types not to look inside: ids from SCAN_TYPES
    #[serde(default)]
    skip_types: Vec<String>,
    max_recursion: Option<u32>,
    max_files: Option<u32>,
    /// seconds per file
    max_scantime: Option<u32>,
    /// files over the limits count as threats (Heuristics.Limits.Exceeded) instead of passing unchecked
    #[serde(default)]
    alert_limits: bool,
    #[serde(default)]
    follow_links: bool,
    #[serde(default = "yes")]
    cross_fs: bool,
    /// file extensions to skip, without the dot
    #[serde(default)]
    skip_ext: Vec<String>,
    /// credit card and US social security numbers
    #[serde(default)]
    structured: bool,
    /// lowest CPU and disk priority
    #[serde(default)]
    low_impact: bool,
}

/// File types a scan can leave unopened, as clamscan's --scan-<id>=no.
const SCAN_TYPES: &[&str] = &["mail", "pdf", "html", "ole2", "pe", "elf", "swf", "xmldocs", "hwp3", "onenote", "image"];

/// Extensions kept to letters and digits, so they can go in a regex and a file name test as they are.
fn clean_ext(ext: &[String]) -> Vec<String> {
    ext.iter().map(|e| e.trim().trim_start_matches('.').to_lowercase()).filter(|e| !e.is_empty() && e.chars().all(|c| c.is_ascii_alphanumeric())).collect()
}
fn has_ext(p: &Path, ext: &[String]) -> bool {
    !ext.is_empty() && p.extension().is_some_and(|e| ext.iter().any(|x| e.eq_ignore_ascii_case(x)))
}
/// clamscan --exclude for those extensions, either case (its regexes have no case-insensitive flag).
fn ext_regex(ext: &[String]) -> String {
    format!(r"\.({})$", ext.iter().flat_map(|e| [e.clone(), e.to_uppercase()]).collect::<Vec<_>>().join("|"))
}

/// The user's own rules (.yar, .ndb, .hdb, .ign2...) that scans load beside the signatures.
pub fn rules_dir(app: &AppHandle) -> Res<PathBuf> {
    let d = data_dir(app)?.join("rules");
    std::fs::create_dir_all(&d)?;
    Ok(d)
}

/// A detection the user said is fine: one file (`path`) with that signature, or the signature anywhere (no path).
#[derive(Deserialize, Clone, Debug)]
pub struct Allow {
    path: Option<String>,
    sig: String,
}

pub fn allowed(allow: &[Allow], t: &Threat) -> bool {
    allow.iter().any(|a| a.sig == t.name && a.path.as_ref().is_none_or(|p| *p == t.path))
}
fn yes() -> bool { true }

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Threat {
    pub path: String,
    pub name: String,
}

/// One result line from clamscan/clamdscan. `kind`: ok | threat | skip | error | note
#[derive(Serialize, Debug, PartialEq)]
pub struct Line {
    kind: &'static str,
    path: String,
    result: String,
}
impl Line {
    pub fn is_ok(&self) -> bool { self.kind == "ok" }
    pub fn path(&self) -> &str { &self.path }
    pub fn kind(&self) -> &'static str { self.kind }
    pub fn result(&self) -> &str { &self.result }
}

/// `<path>: OK`, `<path>: Eicar-Test-Signature FOUND`, `<path>: Access denied`... Paths can contain ": " themselves,
/// so the result is what follows the last one. Lines that aren't about a file (warnings, errors) are notes.
pub fn parse_line(s: &str) -> Line {
    let note = |s: &str| Line { kind: "note", path: String::new(), result: s.to_string() };
    if s.starts_with("LibClamAV ") || s.starts_with("ERROR:") || s.starts_with("WARNING:") { return note(s) }
    let Some((path, result)) = s.rsplit_once(": ") else { return note(s) };
    let kind = match result {
        "OK" => "ok",
        r if r.ends_with(" FOUND") => "threat",
        "Empty file" | "Symbolic link" => "skip",
        r if r.starts_with("Excluded") => "skip",
        _ => "error",
    };
    let result = result.strip_suffix(" FOUND").unwrap_or(result);
    Line { kind, path: path.to_string(), result: result.to_string() }
}

/// Sent to the window about every 100 ms while a scan runs. `lines` are only the newest, to keep messages small.
#[derive(Serialize, Default)]
pub struct Progress {
    /// "loading" (reading signatures) | "scanning"
    phase: &'static str,
    scanned: u64,
    errors: u64,
    /// every file clamscan reported on (clean, infected, skipped or unreadable), for the percentage
    done: u64,
    /// files in the targets, once counting them has finished
    total: Option<u64>,
    lines: Vec<Line>,
    threats: Vec<Threat>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Summary {
    kind: String,
    engine: String,
    targets: Vec<String>,
    started: u64,
    finished: u64,
    scanned: u64,
    errors: u64,
    threats: Vec<Threat>,
    /// clean | threats | cancelled | failed
    outcome: String,
    message: Option<String>,
}

/// Top-level folders a Deep Scan skips: they're the kernel's view of devices and processes, not files on disk, and
/// reading some of them never ends. macOS's /System/Volumes holds the same files as / again, and btrfs's /.snapshots
/// (openSUSE, CachyOS, snapper) holds whole copies of the system. /run/media is added back in `deep_targets`.
const DEEP_SKIP: &[&str] = &["/proc", "/sys", "/dev", "/run", "/System/Volumes", "/Volumes", "/private/var/vm", "/snap", "/.snapshots", "/lost+found"];

/// Deep scans list the top-level entries instead of passing "/" so both clamscan and clamdscan skip the same folders.
fn deep_targets() -> Vec<PathBuf> {
    if cfg!(windows) {
        // ponytail: probes C..Z; a dead network drive can stall this, list with GetLogicalDrives if that bites
        return (b'C'..=b'Z').map(|d| PathBuf::from(format!("{}:\\", d as char))).filter(|p| p.exists()).collect();
    }
    let mut v: Vec<PathBuf> = std::fs::read_dir("/").into_iter().flatten().flatten().map(|e| e.path())
        .filter(|p| !DEEP_SKIP.iter().any(|s| p == Path::new(s)))
        .collect();
    // /run is skipped, but udisks mounts USB drives under /run/media on Fedora, Arch and openSUSE
    if Path::new("/run/media").is_dir() { v.push("/run/media".into()) }
    v.sort();
    v
}

/// Calls `each` with every regular file under `targets` the way clamscan walks them (no symlinks followed), leaving
/// out `excludes`, until `stop` says so.
fn walk(targets: &[PathBuf], excludes: &[PathBuf], ext: &[String], stop: &dyn Fn() -> bool, mut each: impl FnMut(PathBuf)) {
    let mut stack: Vec<PathBuf> = targets.to_vec();
    while let Some(p) = stack.pop() {
        if stop() { break }
        if excludes.iter().any(|e| p.starts_with(e)) { continue }
        let Ok(meta) = std::fs::symlink_metadata(&p) else { continue };
        if meta.is_dir() {
            stack.extend(std::fs::read_dir(&p).into_iter().flatten().flatten().map(|e| e.path()));
        } else if meta.is_file() && !has_ext(&p, ext) {
            each(p);
        }
    }
}

/// Counts the files a scan will report on, so the window can show a percentage.
fn count_files(targets: &[PathBuf], excludes: &[PathBuf], ext: &[String], stop: &AtomicBool) -> u64 {
    let mut n = 0;
    walk(targets, excludes, ext, &|| stop.load(Ordering::Relaxed), |_| n += 1);
    n
}

/// clamdscans a daemon scan is split across. clamd scans their files in parallel (up to its MaxThreads), about as
/// fast as one --multiscan, which only reports whole folders and never the clean files in them.
const CLAMD_PROCS: usize = 8;

/// The daemon scan's clamdscan commands: every file under `targets` listed out (the window shows each one, and
/// Settings' skipped folders apply), dealt round-robin into one --file-list per process in `dir`. A file list has one
/// path per line, so a name with a line break in it is passed as an argument instead of being left out.
fn clamd_commands(bin: &Path, targets: &[PathBuf], excludes: &[PathBuf], ext: &[String], allmatch: bool, dir: &Path, stop: &dyn Fn() -> bool) -> Res<(Vec<std::process::Command>, u64)> {
    let mut files = Vec::new();
    walk(targets, excludes, ext, stop, |f| files.push(f));
    let base = || {
        let mut c = command(bin);
        c.arg("--no-summary");
        if allmatch { c.arg("--allmatch"); }
        // hands clamd (running as its own user) an open file instead of a path it may not be allowed to read
        #[cfg(unix)]
        c.arg("--fdpass");
        c
    };
    if files.is_empty() {
        let mut c = base();
        c.args(targets);
        return Ok((vec![c], 0));
    }
    let bytes = |p: &Path| -> Vec<u8> {
        #[cfg(unix)]
        { use std::os::unix::ffi::OsStrExt; p.as_os_str().as_bytes().to_vec() }
        #[cfg(not(unix))]
        { p.display().to_string().into_bytes() }
    };
    let n = CLAMD_PROCS.min(files.len());
    let (mut lists, mut odd) = (vec![Vec::<u8>::new(); n], Vec::new());
    for (i, f) in files.iter().enumerate() {
        let b = bytes(f);
        if b.contains(&b'\n') { odd.push(f.clone()); continue }
        lists[i % n].extend(b);
        lists[i % n].push(b'\n');
    }
    std::fs::create_dir_all(dir)?;
    let mut cmds = Vec::new();
    for (i, list) in lists.iter().enumerate().filter(|(_, l)| !l.is_empty()) {
        let path = dir.join(format!("list-{i}.txt"));
        std::fs::write(&path, list)?;
        let mut c = base();
        c.arg(format!("--file-list={}", path.display()));
        cmds.push(c);
    }
    if !odd.is_empty() {
        let mut c = base();
        c.args(&odd);
        cmds.push(c);
    }
    Ok((cmds, files.len() as u64))
}

/// clamscan's --exclude-dir takes a regular expression, so a folder path has to be escaped to only match itself (and
/// what's inside it: /home/a/Down must not also skip /home/a/Downloads).
pub fn exclude_regex(path: &Path) -> String {
    let mut s = String::from("^");
    for c in path.display().to_string().trim_end_matches(['/', '\\']).chars() {
        if r"\.^$|?*+()[]{}".contains(c) { s.push('\\') }
        s.push(c);
    }
    s + r"([/\\]|$)"
}

/// The running scan as far as it has got, kept so a window that reloads (or opens again) mid-scan can pick it up:
/// `attach_scan` hands it over and points the progress at the new window.
#[derive(Serialize, Clone)]
pub struct Live {
    kind: String,
    phase: &'static str,
    scanned: u64,
    errors: u64,
    done: u64,
    total: Option<u64>,
    threats: Vec<Threat>,
    paused: bool,
}

struct Watching {
    live: Live,
    channel: Channel<Progress>,
}

#[derive(Default)]
pub struct Watch(Mutex<Option<Watching>>);

/// Sent as the `scan-finished` event when a scan ends, for a window that attached to it instead of starting it.
#[derive(Serialize, Clone)]
struct Finished {
    summary: Option<Summary>,
    error: Option<CmdError>,
}

fn history_path(app: &AppHandle) -> Res<PathBuf> { Ok(data_dir(app)?.join("history.json")) }

#[tauri::command]
pub async fn start_scan(app: AppHandle, opts: ScanOpts, on_progress: Channel<Progress>) -> Res<Summary> {
    tauri::async_runtime::spawn_blocking(move || {
        let jobs = app.state::<Jobs>();
        let _running = jobs.scan.start("A scan")?;
        let watch = app.state::<Watch>();
        let live = Live { kind: opts.kind.clone(), phase: "loading", scanned: 0, errors: 0, done: 0, total: None, threats: Vec::new(), paused: false };
        *watch.0.lock().unwrap() = Some(Watching { live, channel: on_progress });
        let r = scan(&app, &jobs, &watch, opts);
        *watch.0.lock().unwrap() = None;
        let _ = app.emit("scan-finished", Finished { summary: r.as_ref().ok().cloned(), error: r.as_ref().err().cloned() });
        r
    }).await?
}

/// Hands a window the scan that's running (None when there isn't one), and sends its progress there from now on.
#[tauri::command]
pub fn attach_scan(watch: State<'_, Watch>, jobs: State<'_, Jobs>, on_progress: Channel<Progress>) -> Option<Live> {
    watch.0.lock().unwrap().as_mut().map(|w| { w.channel = on_progress; Live { paused: jobs.scan.paused(), ..w.live.clone() } })
}

fn scan(app: &AppHandle, jobs: &Jobs, watch: &Watch, opts: ScanOpts) -> Res<Summary> {
    let targets: Vec<PathBuf> = match opts.kind.as_str() {
        "quick" => locate::quick_targets(app),
        "deep" => deep_targets(),
        "mail" => locate::mail_targets(),
        _ => opts.paths.iter().map(PathBuf::from).collect(),
    };
    if targets.is_empty() { return Err(CmdError::new("Nothing to scan: pick at least one file or folder.")) }
    if let Some(gone) = targets.iter().find(|t| !t.exists()) {
        return Err(CmdError::new(format!("{} isn't there anymore.", gone.display())));
    }
    let excludes: Vec<PathBuf> = opts.excludes.iter().map(PathBuf::from).collect();
    let ext = clean_ext(&opts.skip_ext);

    let use_clamd = match opts.engine.as_str() {
        "clamd" => true,
        "clamscan" => false,
        _ => locate::find("clamdscan", &opts.tools).is_some() && clamd::alive(),
    };
    let lists = data_dir(app)?.join("scan-lists");
    let (cmds, total) = if use_clamd {
        let bin = locate::require("clamdscan", &opts.tools)?;
        let (cmds, n) = clamd_commands(&bin, &targets, &excludes, &ext, opts.allmatch, &lists, &|| jobs.scan.cancelled())?;
        (cmds, Total::Known(n))
    } else {
        let mut c = command(&locate::require("clamscan", &opts.tools)?);
        c.args(["-r", "--no-summary"]);
        let rules = rules_dir(app)?;
        let own_rules = std::fs::read_dir(&rules).is_ok_and(|mut d| d.next().is_some());
        match (crate::update::private_db(app), own_rules.then(|| crate::update::db_dir(app)).flatten()) {
            // --database replaces the default folder, so with the user's rules the signatures' folder is named too
            (_, Some(db)) => { c.arg(format!("--database={}", db.display())).arg(format!("--database={}", rules.display())); }
            (Some(db), None) => { c.arg(format!("--database={}", db.display())); }
            _ => {}
        }
        if opts.allmatch { c.arg("--allmatch"); }
        for t in opts.skip_types.iter().filter(|t| SCAN_TYPES.contains(&t.as_str())) { c.arg(format!("--scan-{t}=no")); }
        if let Some(n) = opts.max_recursion { c.arg(format!("--max-recursion={n}")); }
        if let Some(n) = opts.max_files { c.arg(format!("--max-files={n}")); }
        if let Some(n) = opts.max_scantime { c.arg(format!("--max-scantime={}", n.saturating_mul(1000))); }
        if opts.alert_limits { c.arg("--alert-exceeds-max=yes"); }
        // ponytail: the file count for the percentage doesn't follow links or stop at other drives, so it can be off then
        if opts.follow_links { c.args(["--follow-dir-symlinks=2", "--follow-file-symlinks=2"]); }
        if !opts.cross_fs { c.arg("--cross-fs=no"); }
        if !ext.is_empty() { c.arg(format!("--exclude={}", ext_regex(&ext))); }
        if opts.structured { c.arg("--detect-structured=yes"); }
        if !opts.archives { c.arg("--scan-archive=no"); }
        // ponytail: only clamscan takes these per scan; daemon scans follow clamd.conf's DetectPUA / AlertOLE2Macros
        if opts.pua { c.arg("--detect-pua=yes"); }
        if opts.strict { c.args(["--alert-macros=yes", "--alert-encrypted=yes"]); }
        if let Some(mb) = opts.max_file_mb { c.arg(format!("--max-filesize={mb}M")).arg(format!("--max-scansize={}M", mb.saturating_mul(4))); }
        for e in &excludes { c.arg(format!("--exclude-dir={}", exclude_regex(e))); }
        c.args(&targets);
        (vec![c], Total::Count(targets.clone(), excludes, ext))
    };
    let started = now();
    // every file the scan reported on, for searching it later in History; best effort, a scan never fails over it
    let files = files_dir(app)?;
    let mut rec = std::fs::create_dir_all(&files).and_then(|_| std::fs::File::create(files.join(format!("{started}-{}.json.gz", opts.kind))))
        .ok().map(|f| flate2::write::GzEncoder::new(std::io::BufWriter::new(f), flate2::Compression::fast()));
    let r = run(cmds, total, &jobs.scan, &opts.allow, opts.low_impact, |l| if let Some(w) = rec.as_mut() {
        use std::io::Write;
        let _ = serde_json::to_writer(&mut *w, &(l.kind, &l.result, &l.path));
        let _ = w.write_all(b"\n");
    }, |p| {
        if let Some(w) = watch.0.lock().unwrap().as_mut() {
            let l = &mut w.live;
            (l.phase, l.scanned, l.errors, l.done, l.total) = (p.phase, p.scanned, p.errors, p.done, p.total);
            l.threats.extend(p.threats.iter().cloned());
            let _ = w.channel.send(p);
        }
    });
    let _ = std::fs::remove_dir_all(&lists);
    if let Some(w) = rec { let _ = w.finish(); }
    // a cancelled scan's list is partial and would push out a finished one
    if r.as_ref().map_or(true, |r| r.outcome == "cancelled") { let _ = std::fs::remove_file(files.join(format!("{started}-{}.json.gz", opts.kind))); }
    prune_files(&files);
    let r = r?;
    jobs.threats.lock().unwrap().extend(r.threats.iter().map(|t| t.path.clone()));
    let summary = Summary {
        kind: opts.kind, engine: if use_clamd { "clamd" } else { "clamscan" }.into(),
        targets: targets.iter().map(|t| t.display().to_string()).collect(),
        started, finished: now(), scanned: r.scanned, errors: r.errors, threats: r.threats, outcome: r.outcome.into(), message: r.message,
    };
    crate::log_entry(&history_path(app)?, summary.clone())?;
    if summary.outcome == "failed" { return Err(CmdError::new(summary.message.unwrap_or_default())) }
    Ok(summary)
}

struct Run {
    scanned: u64,
    errors: u64,
    threats: Vec<Threat>,
    outcome: &'static str,
    message: Option<String>,
}

/// How many files a scan will report on: already known (the daemon's file lists), or counted alongside (targets,
/// excludes) while clamscan loads its signatures.
enum Total { Known(u64), Count(Vec<PathBuf>, Vec<PathBuf>, Vec<String>) }

/// Runs prepared clamscan/clamdscan commands (all at once, their output merged) and sends batched progress to
/// `send`. Separate from start_scan so tests can run it without a window.
fn run(cmds: Vec<std::process::Command>, total: Total, job: &Job, allow: &[Allow], low: bool, mut keep: impl FnMut(&Line), mut send: impl FnMut(Progress)) -> Res<Run> {
    let children = cmds.into_iter().map(|mut c| c.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| CmdError::new(format!("Couldn't start the scanner: {e}")))?;
    // ponytail: a daemon scan's work happens in clamd, which this can't slow down; only the clamdscans get it
    if low && cfg!(unix) {
        for c in &children {
            let pid = c.id().to_string();
            let _ = command(Path::new("renice")).args(["-n", "19", "-p", &pid]).output();
            if cfg!(target_os = "linux") { let _ = command(Path::new("ionice")).args(["-c", "3", "-p", &pid]).output(); }
        }
    }

    let stop = Arc::new(AtomicBool::new(false));
    let total = match total {
        Total::Known(n) => Arc::new(AtomicU64::new(n)),
        Total::Count(targets, excludes, ext) => {
            let t = Arc::new(AtomicU64::new(u64::MAX));
            let (stop, t2) = (stop.clone(), t.clone());
            std::thread::spawn(move || {
                let n = count_files(&targets, &excludes, &ext, &stop);
                if !stop.load(Ordering::Relaxed) { t2.store(n, Ordering::Relaxed) }
            });
            t
        }
    };

    let (mut p, mut threats, mut notes) = (Progress { phase: "loading", ..Default::default() }, Vec::new(), Vec::<String>::new());
    let statuses = stream_all(children, job, |raw| {
        let Some(raw) = raw else {
            let t = total.load(Ordering::Relaxed);
            p.total = (t != u64::MAX).then_some(t);
            let keep = p.lines.len().saturating_sub(200);
            p.lines.drain(..keep);
            let msg = Progress { phase: p.phase, scanned: p.scanned, errors: p.errors, done: p.done, total: p.total, lines: std::mem::take(&mut p.lines), threats: std::mem::take(&mut p.threats) };
            send(msg);
            return;
        };
        let mut line = parse_line(raw);
        if line.kind == "threat" && allowed(allow, &Threat { path: line.path.clone(), name: line.result.clone() }) {
            line.kind = "skip";
            line.result = format!("{} (allowed)", line.result);
            p.scanned += 1;
        }
        match line.kind {
            "ok" => p.scanned += 1,
            "threat" => {
                p.scanned += 1;
                let t = Threat { path: line.path.clone(), name: line.result.clone() };
                threats.push(t.clone());
                p.threats.push(t);
            }
            "error" => p.errors += 1,
            "note" => notes.push(line.result.clone()),
            _ => {}
        }
        if line.kind != "note" { p.phase = "scanning"; p.done += 1; keep(&line) }
        p.lines.push(line);
    });
    stop.store(true, Ordering::Relaxed);

    // clamscan exits 0 when clean, 1 when it found something, 2 on errors, which includes "some files couldn't be
    // read" after a scan that otherwise worked. Several clamdscans count as their worst; one killed counts as failed.
    let code = statuses.ok().and_then(|s| s.iter().map(|s| s.code()).collect::<Option<Vec<_>>>()).and_then(|c| c.into_iter().max());
    let (outcome, message) = if job.cancelled() {
        ("cancelled", None)
    } else if !threats.is_empty() {
        ("threats", None)
    } else if code == Some(0) || (code == Some(2) && p.scanned > 0) {
        ("clean", None)
    } else {
        let err = notes.iter().rev().find(|n| n.contains("ERROR")).or(notes.last()).cloned();
        ("failed", Some(err.unwrap_or_else(|| "The scanner stopped unexpectedly.".into())))
    };
    Ok(Run { scanned: p.scanned, errors: p.errors, threats, outcome, message })
}

#[tauri::command]
pub fn cancel_scan(jobs: State<'_, Jobs>) { jobs.scan.stop() }

/// Pause (SIGSTOP) or carry on (SIGCONT). Unix only; the window hides the button elsewhere.
#[tauri::command]
pub fn pause_scan(jobs: State<'_, Jobs>, on: bool) -> Res<bool> { jobs.scan.pause(on) }

#[tauri::command(async)]
pub fn scan_history(app: AppHandle) -> Res<Vec<Summary>> {
    Ok(crate::load_json(&history_path(&app)?))
}

/// Each finished scan's file list: `<started>-<kind>.json.gz`, one `[kind, result, path]` per line. A big scan's list
/// is a few MB even compressed, so only some are kept: see `keep_list`.
fn files_dir(app: &AppHandle) -> Res<PathBuf> { Ok(data_dir(app)?.join("scans")) }

/// Kept: the 5 newest scans of any kind, plus the 5 newest Quick Scans and 2 newest Deep Scans, so a run of small
/// right-click scans can't push out the big ones. `newest_first` is (started, scan kind).
fn keep_list(newest_first: &[(u64, String)]) -> Vec<bool> {
    let (mut quick, mut deep) = (0, 0);
    newest_first.iter().enumerate().map(|(i, (_, k))| {
        let n = match k.as_str() { "quick" => { quick += 1; quick } "deep" => { deep += 1; deep } _ => usize::MAX };
        i < 5 || (k == "quick" && n <= 5) || (k == "deep" && n <= 2)
    }).collect()
}

/// `<started>-<kind>.json.gz` split into its parts.
fn list_name(name: &str) -> Option<(u64, String)> {
    let (n, k) = name.strip_suffix(".json.gz")?.split_once('-')?;
    Some((n.parse().ok()?, k.to_string()))
}

fn prune_files(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut all: Vec<((u64, String), PathBuf)> = rd.flatten().filter_map(|e| Some((list_name(e.file_name().to_str()?)?, e.path()))).collect();
    all.sort_by_key(|a| std::cmp::Reverse(a.0.0)); // newest first
    let keep = keep_list(&all.iter().map(|a| a.0.clone()).collect::<Vec<_>>());
    for ((_, p), k) in all.into_iter().zip(keep) { if !k { let _ = std::fs::remove_file(p); } }
}

#[derive(Serialize, Deserialize)]
pub struct FileRow { kind: String, result: String, path: String }

#[derive(Serialize, Default)]
pub struct FileQuery {
    /// false: this scan's list wasn't kept (older than the newest few, or from before lists were kept)
    kept: bool,
    /// files per kind (ok, threat, skip, error) in the whole scan
    counts: std::collections::BTreeMap<String, u64>,
    /// how many match `kind` and `q`; only the first `MAX_ROWS` are sent
    matches: u64,
    rows: Vec<FileRow>,
}
const MAX_ROWS: usize = 500;

/// Searches one scan's file list: `kind` empty for all, `q` matched anywhere in the path, ignoring case.
#[tauri::command(async)]
pub fn scan_files(app: AppHandle, started: u64, kind: String, q: String) -> Res<FileQuery> {
    use std::io::BufRead;
    let found = std::fs::read_dir(files_dir(&app)?).ok().and_then(|rd| rd.flatten()
        .find(|e| e.file_name().to_str().and_then(list_name).is_some_and(|(n, _)| n == started)));
    let Some(Ok(f)) = found.map(|e| std::fs::File::open(e.path())) else { return Ok(FileQuery::default()) };
    Ok(query_files(std::io::BufReader::new(flate2::read::GzDecoder::new(f)).lines().map_while(Result::ok), &kind, &q))
}

fn query_files(lines: impl Iterator<Item = String>, kind: &str, q: &str) -> FileQuery {
    let q = q.to_lowercase();
    let mut r = FileQuery { kept: true, ..Default::default() };
    for l in lines {
        let Ok((k, result, path)) = serde_json::from_str::<(String, String, String)>(&l) else { continue };
        *r.counts.entry(k.clone()).or_default() += 1;
        if (!kind.is_empty() && k != kind) || (!q.is_empty() && !path.to_lowercase().contains(&q)) { continue }
        r.matches += 1;
        if r.rows.len() < MAX_ROWS { r.rows.push(FileRow { kind: k, result, path }) }
    }
    r
}

/// "Delete" on a threat in the scan results: gone for good, no quarantine. Only files a scan flagged.
#[tauri::command(async)]
pub fn delete_file(jobs: State<'_, Jobs>, path: String) -> Res<()> {
    jobs.flagged(&path)?;
    let p = Path::new(&path);
    if !std::fs::symlink_metadata(p)?.is_file() { return Err(CmdError::new(format!("{path} isn't a file."))) }
    std::fs::remove_file(p).map_err(|e| CmdError::new(format!("Couldn't delete {path}: {e}")))?;
    jobs.forget(&path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_newest_five_plus_big_scans() {
        // newest first: 6 small custom scans, then 6 quick and 3 deep
        let list: Vec<(u64, String)> = ["custom"; 6].into_iter().chain(["quick"; 6]).chain(["deep"; 3])
            .enumerate().map(|(i, k)| (100 - i as u64, k.to_string())).collect();
        let keep = keep_list(&list);
        assert_eq!(keep.iter().filter(|k| **k).count(), 5 + 5 + 2);
        assert!(!keep[5], "6th custom scan goes");
        assert!(keep[6..11].iter().all(|k| *k) && !keep[11], "5 quick kept, 6th goes");
        assert!(keep[12] && keep[13] && !keep[14], "2 deep kept");
        assert_eq!(list_name("1797115724-quick.json.gz"), Some((1797115724, "quick".into())));
    }

    #[test]
    fn searches_file_lists() {
        let lines = [r#"["ok","OK","/home/a/Notes.txt"]"#, r#"["threat","Eicar","/home/a/eicar.com"]"#, r#"["ok","OK","/tmp/notes.md"]"#, "garbage"];
        let all = || lines.iter().map(|s| s.to_string());
        let r = query_files(all(), "", "NOTES");
        assert_eq!((r.matches, r.counts["ok"], r.counts["threat"]), (2, 2, 1));
        let r = query_files(all(), "threat", "");
        assert_eq!((r.matches, r.rows[0].path.as_str()), (1, "/home/a/eicar.com"));
    }

    #[test]
    fn parses_result_lines() {
        let l = parse_line("/home/a/sub: x/eicar.com: Eicar-Test-Signature FOUND");
        assert_eq!((l.kind, l.path.as_str(), l.result.as_str()), ("threat", "/home/a/sub: x/eicar.com", "Eicar-Test-Signature"));
        assert_eq!(parse_line("C:\\Users\\a\\x.txt: OK").kind, "ok");
        assert_eq!(parse_line("/t/empty: Empty file").kind, "skip");
        assert_eq!(parse_line("/t/link: Symbolic link").kind, "skip");
        assert_eq!(parse_line("/t/locked: Access denied").kind, "error");
        assert_eq!(parse_line("LibClamAV Warning: cli_scanxz: decompress file size exceeds limits").kind, "note");
        assert_eq!(parse_line("ERROR: Could not connect to clamd on LocalSocket /run/clamav/clamd.ctl: No such file or directory").kind, "note");
    }

    #[test]
    fn allow_matches_file_or_signature() {
        let t = Threat { path: "/a/x".into(), name: "PUA.Win.Tool".into() };
        assert!(allowed(&[Allow { path: Some("/a/x".into()), sig: "PUA.Win.Tool".into() }], &t));
        assert!(allowed(&[Allow { path: None, sig: "PUA.Win.Tool".into() }], &t));
        assert!(!allowed(&[Allow { path: Some("/a/y".into()), sig: "PUA.Win.Tool".into() }], &t));
        assert!(!allowed(&[Allow { path: Some("/a/x".into()), sig: "Other".into() }], &t), "same file, new detection: still flagged");
    }

    #[test]
    fn escapes_exclude_paths() {
        assert_eq!(exclude_regex(Path::new("/home/a/my.stuff (old)")), r"^/home/a/my\.stuff \(old\)([/\\]|$)");
        assert_eq!(exclude_regex(Path::new(r"C:\Temp\")), r"^C:\\Temp([/\\]|$)");
    }

    /// The real clamscan against an EICAR test file (the antivirus industry's harmless test signature).
    /// Skipped where ClamAV or its signatures aren't installed.
    #[test]
    fn finds_eicar_with_real_clamscan() {
        let Some(clamscan) = locate::find("clamscan", &Overrides::new()) else { return };
        if locate::version(&clamscan, None).and_then(|v| v.db).is_none() { return }
        let d = std::env::temp_dir().join(format!("clampearl-eicar-{}", std::process::id()));
        std::fs::create_dir_all(d.join("odd: name")).unwrap();
        std::fs::write(d.join("odd: name/eicar.com"), concat!("X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")).unwrap();
        std::fs::write(d.join("clean.txt"), "hello").unwrap();
        let mut c = command(&clamscan);
        c.args(["-r", "--no-summary"]).arg(&d);
        let (job, mut batches) = (Job::default(), Vec::new());
        let r = run(vec![c], Total::Count(vec![d.clone()], vec![], vec![]), &job, &[], false, |_| {}, |p| batches.push(p)).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        assert_eq!(r.outcome, "threats");
        assert_eq!(r.scanned, 2);
        assert_eq!(r.threats, vec![Threat { path: d.join("odd: name/eicar.com").display().to_string(), name: "Eicar-Test-Signature".into() }]);
        assert_eq!(batches.iter().map(|b| b.threats.len()).sum::<usize>(), 1, "each threat is sent once");
        assert_eq!(batches.last().unwrap().total, Some(2));
        assert_eq!(batches.last().unwrap().done, 2);
    }

    /// A daemon scan through the running clamd: every file is reported on its own (not just its folder), skipped
    /// folders stay skipped, and a name with a line break in it is still scanned. Skipped where clamd isn't running.
    #[test]
    fn daemon_scan_reports_every_file() {
        let Some(bin) = locate::find("clamdscan", &Overrides::new()) else { return };
        if !clamd::alive() { return }
        let d = std::env::temp_dir().join(format!("clampearl-clamd-{}", std::process::id()));
        std::fs::create_dir_all(d.join("sub")).unwrap();
        std::fs::create_dir_all(d.join("skip")).unwrap();
        for i in 0..20 { std::fs::write(d.join(format!("sub/f{i}.txt")), format!("file {i}")).unwrap(); }
        std::fs::write(d.join("skip/x.txt"), "x").unwrap();
        std::fs::write(d.join("line\nbreak.txt"), "y").unwrap();
        std::fs::write(d.join("eicar.com"), concat!("X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")).unwrap();
        let lists = d.join("lists");
        let (cmds, n) = clamd_commands(&bin, std::slice::from_ref(&d), &[d.join("skip"), lists.clone()], &[], false, &lists, &|| false).unwrap();
        assert_eq!(n, 22, "20 + the odd name + eicar, not the skipped folder");
        assert_eq!(cmds.len(), CLAMD_PROCS + 1, "8 lists and one for the name with a line break");
        let (job, mut batches) = (Job::default(), Vec::new());
        let r = run(cmds, Total::Known(n), &job, &[], false, |_| {}, |p| batches.push(p)).unwrap();
        let reported: Vec<String> = batches.iter().flat_map(|b| b.lines.iter()).filter(|l| l.kind != "note").map(|l| l.path.clone()).collect();
        std::fs::remove_dir_all(&d).unwrap();
        assert_eq!(r.outcome, "threats");
        assert_eq!(r.threats.len(), 1);
        assert_eq!(r.scanned, 22, "{reported:?}");
        assert!(!reported.iter().any(|p| p.contains("/skip/")));
        assert_eq!(batches.last().unwrap().done, 22);
    }

    #[test]
    fn counts_files_without_following_links() {
        let d = std::env::temp_dir().join(format!("clampearl-count-{}", std::process::id()));
        std::fs::create_dir_all(d.join("a/b")).unwrap();
        std::fs::write(d.join("x"), "1").unwrap();
        std::fs::write(d.join("a/b/y"), "2").unwrap();
        std::fs::write(d.join("a/skip"), "3").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&d, d.join("a/loop")).unwrap();
        let stop = AtomicBool::new(false);
        assert_eq!(count_files(std::slice::from_ref(&d), &[], &[], &stop), 3);
        assert_eq!(count_files(std::slice::from_ref(&d), &[d.join("a/b")], &[], &stop), 2);
        assert_eq!(count_files(std::slice::from_ref(&d), &[], &["SKIP".into()], &stop), 3, "no extension, not skipped");
        std::fs::write(d.join("a/big.iso"), "4").unwrap();
        assert_eq!(count_files(std::slice::from_ref(&d), &[], &clean_ext(&[".ISO".into(), "bad*".into()]), &stop), 3);
        assert_eq!(ext_regex(&clean_ext(&["iso".into()])), r"\.(iso|ISO)$");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
