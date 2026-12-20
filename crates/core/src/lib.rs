//! Antidetect browser core: deterministic per-profile fingerprints on top of a
//! stock Chrome/Chromium via CDP. No Chromium fork, no patched binaries.
#![recursion_limit = "512"]

pub mod api;
pub mod app_updater;
pub mod audit;
pub mod backup;
pub mod bundle;
pub mod cdp;
pub mod devices;
pub mod doctor;
pub mod dolphin;
pub mod dolphin_import;
pub mod engine_updater;
pub mod extensions;
pub mod fingerprint;
pub mod importer;
pub mod launch;
pub mod net;
pub mod perf;
pub mod privacy;
pub mod proc;
pub mod profile;
pub mod proxies;
pub mod proxy;
pub mod schedule;
pub mod templates;
pub mod secret;
pub mod sessions;
pub mod settings;
pub mod store;
pub mod totp;
pub mod vault;

pub use profile::{Profile, Proxy};

use std::path::PathBuf;

/// Data root: `ANTIDETECT_HOME`, else `%APPDATA%\antidetect` (or `~/.antidetect`).
pub fn data_root() -> PathBuf {
    if let Ok(p) = std::env::var("ANTIDETECT_HOME") {
        return PathBuf::from(p);
    }
    let base = std::env::var("APPDATA")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| ".".into());
    PathBuf::from(base).join("antidetect")
}

/// The engine's real version, so the UA never lies about the binary. The binary
/// `discover_chrome` would actually launch → `<root>/bin/chrome-version.txt` →
/// env → a build we do not ship. The last resort stays a constant on purpose:
/// guessing a release number is worse than an obviously synthetic one.
pub fn chrome_version_hint(root: &std::path::Path) -> String {
    // The binary we would actually launch is the authority: after an update the
    // stale marker can name a build the launcher does not use (an
    // `ANTIDETECT_CHROME` pin, a packaged dist), and a profile born from the
    // marker then claims a version the engine does not run.
    if let Some(exe) = launch::LaunchOptions::discover_chrome(root) {
        if let Some(v) = launch::engine_version(&exe) {
            return v;
        }
    }
    if let Ok(text) = std::fs::read_to_string(root.join("bin").join("chrome-version.txt")) {
        let v = text.trim();
        if !v.is_empty() {
            return v.to_string();
        }
    }
    std::env::var("ANTIDETECT_CHROME_VERSION").unwrap_or_else(|_| "159.0.0.0".into())
}

/// Resolve + stage the browser binary for launching.
pub fn engine(root: &std::path::Path) -> Result<PathBuf, String> {
    let chrome = launch::LaunchOptions::discover_chrome(root)
        .ok_or("no Chrome/Edge found; set ANTIDETECT_CHROME")?;
    launch::LaunchOptions::stage_engine(&chrome, root)
}

pub fn launch_opts(root: &std::path::Path, headless: bool) -> Result<launch::LaunchOptions, String> {
    Ok(launch::LaunchOptions {
        chrome: engine(root)?,
        root: root.to_path_buf(),
        headless,
        allow_dead_proxy: false,
        position: None,
    })
}

/// Scratch directory for tests: `target/test-tmp/<tag>-<pid>` inside the repo.
/// `std::env::temp_dir()` is denied by the ACLs on some hosts, and a test failing
/// on a sandbox quirk says nothing about the code under test.
#[cfg(test)]
pub(crate) fn test_dir(tag: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("test-tmp")
        .join(format!("{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}
