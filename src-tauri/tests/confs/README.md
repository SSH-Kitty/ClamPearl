Config files as distributions ship them, for `system::tests::fixes_real_distro_configs`. Each one the setup wizard
would fix must end up naming a socket clamd can use, and fixing it twice must change nothing.

- `fedora-scan.conf`, `fedora-freshclam.conf`: Fedora 43 (`clamav-filesystem`, `clamav-freshclam` packages)
- `opensuse-*.conf`: openSUSE Tumbleweed (`clamav` package)
- `alpine-*.conf`: Alpine latest-stable (`clamav-daemon`, `freshclam` packages)
- `debian-clamd.conf`: what Debian's `clamav-daemon` postinst generates with its default answers
- `upstream-sample-clamd.conf`: ClamAV's own sample (`Example` on, socket off), as Homebrew and source installs have it
