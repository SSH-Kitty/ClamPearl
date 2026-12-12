use serde::Serialize;

/// Plain-English explanation of a ClamAV failure, plus an optional one-click fix the UI knows how to run.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Help {
    pub kind: &'static str,
    pub title: &'static str,
    pub explain: &'static str,
    pub fix: Option<&'static str>,
    pub fix_label: Option<&'static str>,
}

const fn help(kind: &'static str, title: &'static str, explain: &'static str, fix: Option<(&'static str, &'static str)>) -> Help {
    let (fix, fix_label) = match fix {
        Some((f, l)) => (Some(f), Some(l)),
        None => (None, None),
    };
    Help { kind, title, explain, fix, fix_label }
}

/// Order matters: first match wins, so specific patterns come before generic ones.
pub fn explain(message: &str) -> Option<Help> {
    let s = message.to_lowercase();
    let has = |needles: &[&str]| needles.iter().any(|n| s.contains(n));

    let h = if has(&["cool-down", "cooldown", "http 429", "status code: 429"]) {
        help("cooldown", "ClamAV's servers asked to wait",
            "The signature servers (a CDN) refused this computer for now, because it asked too often or from a blocked address. freshclam then waits until the time it printed before it tries again. Nothing is broken: your current signatures still work. Update less often (Settings → Signatures), or try again after the cool-down ends.",
            None)
    } else if has(&["not found: clamav isn't installed"]) {
        help("not_installed", "ClamAV isn't installed",
            "ClamPearl is a window onto ClamAV, the free antivirus engine, so it needs ClamAV installed to scan. Install it, then reopen ClamPearl. If it's installed somewhere unusual, point to it in Settings.",
            Some(("install", "How to install ClamAV")))
    } else if has(&["no supported database files found", "cl_load(): can't open"]) {
        help("no_database", "No virus signatures yet",
            "ClamAV recognises threats by their signatures, and none have been downloaded on this computer. Download them once (about 200 MB), then scan again.",
            Some(("update", "Download signatures")))
    } else if has(&["no authentication agent found"]) {
        help("no_agent", "No password prompt available",
            "ClamPearl asks for the admin password through polkit, and no polkit authentication agent is running in this desktop session (common on i3, Sway and Hyprland). Start one, for example polkit-gnome-authentication-agent-1, lxqt-policykit-agent or hyprpolkitagent, then try again.",
            None)
    } else if has(&["could not connect to clamd", "can't connect to clamd"]) || (has(&["connection refused"]) && has(&["clamd"])) {
        help("no_daemon", "The scanning service isn't running",
            "Fast scans go through clamd, ClamAV's background service, and it isn't answering. Set it up (Settings → Run setup again), or scan without it for now.",
            Some(("use_clamscan", "Scan without the service")))
    } else if has(&["cool-down", "error code 429", "rate limit"]) {
        help("cooldown", "ClamAV's servers asked to wait",
            "The signature servers limit how often each computer may download. ClamPearl will be able to update again in a few hours; your current signatures still work.",
            None)
    } else if has(&["failed to lock", "is locked by another process"]) || (has(&["already running"]) && has(&["freshclam"])) {
        help("busy", "Signatures are already being updated",
            "Another freshclam (often the system's own update service) is updating right now. Wait a minute and check again.",
            None)
    } else if has(&["didn't start"]) && has(&[".service", "clamd", "clamonacc", "freshclam"]) {
        help("service_failed", "The service didn't start",
            "ClamAV's service stopped right after starting. The lines below show why; the configuration file was put back the way it was.",
            None)
    } else if has(&["can't connect to port", "can't download", "connection timed out", "could not resolve host", "update failed"])
        || (has(&["failed to get"]) && has(&["database", "server", "remote", "cdn", "daily"])) {
        help("offline", "Couldn't reach ClamAV's servers",
            "freshclam couldn't download new signatures. Check the internet connection (and any proxy or firewall), then try again.",
            Some(("update", "Try again")))
    } else if has(&["permission denied", "can't create temporary directory", "can't change dir"]) && has(&["freshclam", "database", "/var/lib/clamav"]) {
        help("needs_admin", "Updating needs admin rights",
            "The signature folder belongs to the system, so updating it needs the admin password.",
            Some(("update", "Try again")))
    } else {
        return None;
    };
    Some(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explains_real_clamav_messages() {
        let kind = |m: &str| explain(m).map(|h| h.kind);
        assert_eq!(kind("WARNING: FreshClam received error code 429 from the ClamAV Content Delivery Network (CDN). ... You are on cool-down until after: 2026-12-14 10:00:00"), Some("cooldown"));
        assert_eq!(kind("LibClamAV Error: cli_loaddbdir(): No supported database files found in /var/lib/clamav"), Some("no_database"));
        assert_eq!(kind("ERROR: Could not connect to clamd on LocalSocket /run/clamav/clamd.ctl: No such file or directory"), Some("no_daemon"));
        assert_eq!(kind("WARNING: FreshClam received error code 429 from the ClamAV Content Delivery Network (CDN). You are on cool-down until after: 2026-10-20 06:00:00"), Some("cooldown"));
        assert_eq!(kind("ERROR: Can't create temporary directory /var/lib/clamav/tmp.5c0f: Permission denied"), Some("needs_admin"));
        assert_eq!(kind("clamscan not found: ClamAV isn't installed, or clamscan is somewhere ClamPearl doesn't look."), Some("not_installed"));
        assert_eq!(kind("Error executing command as another user: No authentication agent found."), Some("no_agent"));
        assert_eq!(kind("action_setup: Failed to get realpath of /root/quarantine\nclamav-clamonacc.service didn't start"), Some("service_failed"), "not the network");
        assert_eq!(kind("ERROR: Failed to get daily database version information from server"), Some("offline"));
        assert_eq!(kind("something new"), None);
        // a 429 in a file name isn't the servers' rate limit, and a refused proxy isn't clamd
        assert_eq!(kind("Couldn't delete /home/a/IMG_4290.jpg: Permission denied (os error 13)"), None);
        assert_eq!(kind("A scan is already running."), None, "ClamPearl's own message, not freshclam's lock");
        assert_eq!(kind("ERROR: Download failed (7) ERROR: Message: Couldn't connect to server: Connection refused"), None);
    }
}
