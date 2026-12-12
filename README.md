# ClamPearl

A modern desktop app for [ClamAV](https://www.clamav.net/), the free open-source antivirus engine. It's in the spirit of ClamTK, rebuilt for today's desktops. Runs on Linux, macOS and Windows.

ClamPearl doesn't reimplement any scanning. It runs the ClamAV programs already installed on your computer (`clamscan`, `clamdscan`, `freshclam`) and shows what they do. That way scan results are exactly what ClamAV reports, and nothing goes through a ClamPearl account or server.

## What it does

- **Dashboard.** Pearl, the clam mascot, is the Quick Scan button. You also get threat and file counters, signature version and age, clamd health (threads, queue, memory) and recent scans. The whole window glows by state: cyan for idle, blue for scanning, crimson for threats, teal for all clear.
- **Scans.** Quick (Downloads, Desktop, Documents, temp), Deep (every drive, skipping `/proc`, `/sys`, `/dev`, `/run` and macOS's duplicate volumes), or Custom (any files or folders, picked or dropped onto the window). The live output streams each file as it's checked, with a progress ring and Cancel.
- **Quarantine.** Threats move into ClamPearl's own folder with no permissions, along with a record of where each came from. Restore puts a file back exactly where it was (and refuses if something else is there now); Delete removes it for good.
- **Setup wizard.** The first launch walks through installing ClamAV (with the right command for the distribution), downloading signatures, the scan engine, real-time protection and scheduled scans. On Linux it fixes the system's ClamAV configuration where needed (the sample `Example` line, the daemon's socket, Fedora's socket group, SELinux's `antivirus_can_scan_system`) and turns the services on, with one admin password prompt per step. It shows each change first, backs the old file up as `.clampearl.bak`, and puts it back if the service then fails. Works with systemd, OpenRC and runit; on NixOS it shows the `configuration.nix` lines instead. Run it again from Settings.
- **Signatures.** Runs `freshclam` with live output. Where no system service keeps them fresh (Windows, macOS), ClamPearl downloads new ones once a day by itself. On Linux it asks for the admin password (pkexec) when the system database needs it. Where there's no system freshclam setup (Windows, a fresh Homebrew install), ClamPearl keeps its own signatures in its data folder, so no admin rights are needed.
- **Engines.** Standalone (`clamscan`, which loads signatures for each scan) or Daemon (`clamdscan` through the running `clamd`, which starts instantly). Auto uses the daemon when it answers.
- **Scheduled scans.** A Quick or Deep Scan every day or week at a set time. One missed while ClamPearl wasn't running happens the next time it starts.
- **Tray icon.** Closing the window leaves ClamPearl in the system tray (you can turn this off), so scheduled scans keep running. The tray menu shows what ClamPearl is doing and has Quick Scan, Cancel scan, Update signatures and Quit. "Start with your computer" in Settings opens it in the tray at login.
- **Real-time protection (Linux).** One switch turns ClamAV's on-access scanner (`clamonacc`) on or off through its service, asking for the admin password. It watches the folders in clamd.conf's `OnAccessIncludePath` lines; when there are none, Set up adds the home folder. ClamAV has no on-access scanning on macOS or Windows.
- **Light and dark themes.** Follows the system, or pick one in Settings.
- **Plain-English errors.** Common ClamAV failures are explained, with one-click fixes: no signatures yet, daemon not running, rate-limited by the signature servers, offline, needs admin.

## Install

Download ClamPearl from [Releases](https://github.com/SSH-Kitty/ClamPearl/releases). `Install-ClamPearl` (`.exe`, `.dmg` or `.AppImage`) installs, updates and removes it; the plain `-setup.exe`, `.dmg`, `.deb`, `.rpm` and `.AppImage` files work too. ClamPearl updates itself from Releases after that.

### Install ClamAV first

```sh
sudo apt install clamav clamav-daemon    # Debian, Ubuntu, Mint
sudo dnf install clamav clamav-update     # Fedora
sudo pacman -S clamav                     # Arch, CachyOS, Manjaro
brew install clamav                       # macOS
```
On Windows, use the installer from [clamav.net/downloads](https://www.clamav.net/downloads).

## Development

You need Node 22+ and Rust stable, plus the [Tauri prerequisites](https://tauri.app/start/prerequisites/) for your OS.

```sh
npm install
npm run tauri dev                              # run the app
npx tsc --noEmit && node tests/parse.test.ts   # frontend checks
cargo clippy --all-targets --manifest-path src-tauri/Cargo.toml -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml  # Rust tests (one runs the real clamscan on an EICAR test file)
```

| Path | What's there |
| --- | --- |
| `src/App.tsx` | Window frame, sidebar, state glow |
| `src/api.ts` | Calls into Rust, the small stores, and output parsers |
| `src/Pearl.tsx` | The mascot (SVG; moods animated in `theme.css`) |
| `src/ui.tsx` | Rolling numbers, progress ring, live log, error banner |
| `src/views/` | Dashboard, Scan, Quarantine, Signatures, Settings |
| `src-tauri/src/scan.rs` | Runs clamscan/clamdscan, parses results, batches progress every 100 ms |
| `src-tauri/src/clamd.rs` | Talks to clamd over its Unix socket (Linux, macOS) or TCP (Windows) |
| `src-tauri/src/quarantine.rs` | Quarantine folder and index |
| `src-tauri/src/update.rs` | freshclam, pkexec and the private signature folder |
| `src-tauri/src/locate.rs` | Finds the ClamAV programs on PATH and in the usual install folders |
| `src-tauri/src/errors.rs` | ClamAV messages in plain English |
| `src-tauri/src/realtime.rs` | Real-time protection: clamonacc's service (Linux) |
| `src-tauri/src/system.rs` | Linux system setup: distribution, init system, ClamAV services, config fixes run through pkexec |
| `src-tauri/tests/confs/` | Config files as distributions ship them, for system.rs's tests |
| `src/views/Welcome.tsx` | The first-run setup wizard |
| `src/setup/`, `setup-tauri/` | ClamPearl Setup, the installer (`installer.html` is its page) |
| `scripts/notices.mjs` | Writes `THIRD_PARTY_NOTICES.txt`, the licenses of everything bundled |

## Releasing

1. Bump the version in `package.json` (both apps read it from there) and `src-tauri/Cargo.toml`.
2. Push a tag: `git tag v0.2.0 && git push origin v0.2.0`. The Release workflow builds every installer, including ClamPearl Setup and a Windows portable zip, and attaches them to a draft release.
3. Publish the draft. The in-app updater picks it up from `latest.json`.

The workflow needs one repository secret, `TAURI_SIGNING_PRIVATE_KEY`: the contents of the updater's private key (`~/.tauri/clampearl.key`, no password). Its public half is in `tauri.conf.json`. Keep a backup of the key: without it, installed copies can't verify new updates.

## License

GPL-2.0-or-later. See [LICENSE](LICENSE). ClamAV is a trademark of Cisco Systems, Inc.; ClamPearl isn't affiliated with Cisco or the ClamAV project.
