//! Talks to the clamd daemon directly for PING/VERSION/STATS. Scans still go through clamdscan, which already knows
//! how to stream files to it. clamd listens on a Unix socket on Linux/macOS and on TCP on Windows (LocalSocket is
//! Unix-only there), so the address is whichever its clamd.conf names.

use crate::Res;
use serde::Serialize;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, PartialEq, Clone)]
pub enum Addr {
    #[cfg_attr(not(unix), allow(dead_code))]
    Unix(PathBuf),
    Tcp(String),
}

impl std::fmt::Display for Addr {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Addr::Unix(p) => write!(f, "{}", p.display()),
            Addr::Tcp(a) => write!(f, "tcp://{a}"),
        }
    }
}

pub const CONFS: &[&str] = &[
    "/etc/clamav/clamd.conf",
    "/etc/clamd.d/scan.conf",
    "/etc/clamd.conf",
    "/opt/homebrew/etc/clamav/clamd.conf",
    "/usr/local/etc/clamav/clamd.conf",
    "/home/linuxbrew/.linuxbrew/etc/clamav/clamd.conf",
    r"C:\Program Files\ClamAV\clamd.conf",
];

/// The socket a clamd.conf tells clamd to listen on. A Unix socket wins over TCP, like clamdscan.
/// Sample configs still have their `Example` line in and clamd refuses to start with them, so they don't count.
pub fn parse_conf(text: &str) -> Option<Addr> {
    let (mut local, mut port, mut host) = (None, None, None);
    for line in text.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
        let (key, val) = line.split_once(char::is_whitespace).map(|(k, v)| (k, v.trim())).unwrap_or((line, ""));
        match key {
            "Example" => return None,
            "LocalSocket" => local = Some(val.to_string()),
            "TCPSocket" => port = Some(val.to_string()),
            "TCPAddr" => host = host.or(Some(val.to_string())),
            _ => {}
        }
    }
    #[cfg(unix)]
    if let Some(p) = local { return Some(Addr::Unix(p.into())) }
    #[cfg(not(unix))]
    let _ = local;
    port.map(|p| Addr::Tcp(format!("{}:{p}", host.unwrap_or_else(|| "127.0.0.1".into()))))
}

/// The clamd.conf in use: the first one that names a socket. Its path and text.
pub fn conf() -> Option<(&'static str, String)> {
    CONFS.iter().find_map(|&c| std::fs::read_to_string(c).ok().filter(|t| parse_conf(t).is_some()).map(|t| (c, t)))
}

pub fn find() -> Option<Addr> {
    conf().and_then(|(_, t)| parse_conf(&t))
}

trait Conn: Read + Write {}
impl<T: Read + Write> Conn for T {}

fn connect(addr: &Addr) -> std::io::Result<Box<dyn Conn>> {
    let t = Some(Duration::from_secs(3));
    Ok(match addr {
        #[cfg(unix)]
        Addr::Unix(p) => {
            let s = std::os::unix::net::UnixStream::connect(p)?;
            s.set_read_timeout(t)?;
            Box::new(s)
        }
        #[cfg(not(unix))]
        Addr::Unix(_) => return Err(std::io::Error::other("Unix sockets need Linux or macOS")),
        Addr::Tcp(a) => {
            let sock = std::net::ToSocketAddrs::to_socket_addrs(a)?.next().ok_or_else(|| std::io::Error::other("bad address"))?;
            let s = std::net::TcpStream::connect_timeout(&sock, Duration::from_secs(2))?;
            s.set_read_timeout(t)?;
            Box::new(s)
        }
    })
}

/// Sends one command in clamd's null-terminated form (`zPING\0`) and returns the whole reply.
pub fn send(addr: &Addr, cmd: &str) -> std::io::Result<String> {
    let mut c = connect(addr)?;
    c.write_all(format!("z{cmd}\0").as_bytes())?;
    let mut out = Vec::new();
    c.read_to_end(&mut out)?;
    Ok(String::from_utf8_lossy(&out).trim_end_matches(['\0', '\n']).to_string())
}

#[derive(Serialize, Default)]
pub struct Status {
    socket: Option<String>,
    alive: bool,
    version: Option<String>,
}

impl Status {
    pub fn socket(&self) -> Option<&str> { self.socket.as_deref() }
    pub fn alive(&self) -> bool { self.alive }
}

pub fn status() -> Status {
    let Some(addr) = find() else { return Status::default() };
    let alive = send(&addr, "PING").is_ok_and(|r| r == "PONG");
    Status { socket: Some(addr.to_string()), alive, version: alive.then(|| send(&addr, "VERSION").ok()).flatten() }
}

/// clamd's socket is there but this user isn't allowed to use it (not in its group yet).
pub fn denied() -> bool {
    find().is_some_and(|a| matches!(connect(&a), Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied))
}

pub fn alive() -> bool {
    find().is_some_and(|a| send(&a, "PING").is_ok_and(|r| r == "PONG"))
}

/// clamd's raw STATS text (threads, queue, memory); the frontend parses it.
#[tauri::command]
pub async fn clamd_stats() -> Res<String> {
    tauri::async_runtime::spawn_blocking(|| {
        let addr = find().ok_or_else(|| crate::CmdError::new("clamd isn't set up: no clamd.conf names a socket."))?;
        send(&addr, "STATS").map_err(|e| crate::CmdError::new(format!("Could not connect to clamd at {addr}: {e}")))
    }).await?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_socket_from_conf() {
        #[cfg(unix)]
        assert_eq!(parse_conf("# LocalSocket /no\nLocalSocket /run/clamav/clamd.ctl\nTCPSocket 3310\n"), Some(Addr::Unix("/run/clamav/clamd.ctl".into())));
        assert_eq!(parse_conf("TCPSocket 3310\nTCPAddr localhost\n"), Some(Addr::Tcp("localhost:3310".into())));
        assert_eq!(parse_conf("TCPSocket 3310"), Some(Addr::Tcp("127.0.0.1:3310".into())));
        assert_eq!(parse_conf("Example\nLocalSocket /tmp/x"), None);
        assert_eq!(parse_conf("LogTime yes"), None);
    }
}
