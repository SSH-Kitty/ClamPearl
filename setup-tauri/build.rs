// The installer ClamPearl Setup carries is baked into its binary, so Setup is a single file. CP_PAYLOAD points at it:
// the NSIS setup .exe on Windows, the .app.tar.gz on macOS, the .AppImage on Linux. Without it (local dev) Setup
// carries an empty file and installing fails with a clear message.
fn main() {
    println!("cargo:rerun-if-env-changed=CP_PAYLOAD");
    let path = match std::env::var("CP_PAYLOAD") {
        Ok(p) if !p.is_empty() => std::fs::canonicalize(&p).unwrap_or_else(|e| panic!("CP_PAYLOAD {p}: {e}")),
        _ => {
            let empty = std::path::Path::new(&std::env::var("OUT_DIR").unwrap()).join("empty");
            std::fs::write(&empty, b"").unwrap();
            empty
        }
    };
    println!("cargo:rerun-if-changed={}", path.display());
    println!("cargo:rustc-env=CP_PAYLOAD_PATH={}", path.display());
    tauri_build::build()
}
