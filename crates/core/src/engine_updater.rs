//! In-product engine update path.
//!
//! The engine ships as a staged copy under `<root>/bin` and the launcher now
//! resolves it through a pointer file (`bin/engine-pointer.txt`). An update
//! therefore never touches the build a live profile is running from: the zip is
//! verified, extracted into a scratch directory, moved to its final
//! `chrome-<version>-win64` name in one rename, and only then is the pointer
//! swapped. Any failure before that swap — dead network, truncated body, HTML
//! error page, archive with no `chrome.exe` — leaves the existing engine and
//! pointer exactly as they were.
//!
//! HTTP is `curl`, like `net.rs`: the workspace carries no HTTP crate, and a TLS
//! stack for one JSON read plus one zip download is not worth a dependency.
//! No new dependency, no new runtime.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::io::Write;

/// Chrome for Testing: last known good versions per channel, with downloads.
const CHANNEL_FEED: &str =
    "https://googlechromelabs.github.io/chrome-for-testing/last-known-good-versions-with-downloads.json";

/// Fingerprint URLs are per-OS; the product ships Windows builds, and the other
/// arms exist so the crate still compiles and the tests run on a dev host.
fn platform() -> &'static str {
    if cfg!(windows) {
        "win64"
    } else if cfg!(target_os = "macos") {
        "mac-arm64"
    } else {
        "linux64"
    }
}

fn exe_name() -> &'static str {
    if cfg!(windows) {
        "chrome.exe"
    } else {
        "chrome"
    }
}

/// `<root>/bin` is where `stage_engine` already puts the browser.
fn bin_dir(root: &Path) -> PathBuf {
    root.join("bin")
}

/// Pointer file: one line, the staged directory's name inside `bin/`.
fn pointer_file(root: &Path) -> PathBuf {
    bin_dir(root).join("engine-pointer.txt")
}

/// `bin/chrome-<version>-win64`, matching the naming `stage_engine` produces
/// (`chrome-*win64`) so a hand-placed build stays discoverable.
fn engine_dir(root: &Path, version: &str) -> PathBuf {
    bin_dir(root).join(format!("chrome-{}-win64", version))
}

fn exe_in(dir: &Path) -> Option<PathBuf> {
    let exe = dir.join(exe_name());
    exe.exists().then_some(exe)
}

/// The engine the updater most recently staged, i.e. what the next launch uses.
///
/// A blank, malformed or dangling pointer is `None`: the pointer only ever names
/// a build whose `chrome.exe` really is on disk, so a half-finished update can
/// never take the launcher's only engine away.
pub fn staged(root: &Path) -> Option<PathBuf> {
    let name = std::fs::read_to_string(pointer_file(root)).ok()?;
    let name = name.trim();
    // Trust boundary: the file is writable by anyone who can write the data
    // root, so a name like `..\..\x` must not escape into a path join.
    if name.is_empty() || name.contains("..") || name.contains(['/', '\\', ':']) {
        return None;
    }
    exe_in(&bin_dir(root).join(name))
}

/// Check the stable channel and, when `apply` is set, stage a newer engine.
///
/// Returns the newer version when one exists (installed if `apply`, merely
/// available if not) and `None` when the engine is already current. Network and
/// archive problems come back as `Err(String)`; nothing is ever panicked or
/// partially installed.
pub async fn check_and_update(root: &Path, apply: bool) -> Result<Option<String>, String> {
    let root = root.to_path_buf();
    // Everything below shells out (curl, tar) or moves hundreds of MB; keep it
    // off the async runtime's worker threads.
    tokio::task::spawn_blocking(move || update_blocking(&root, apply))
        .await
        .map_err(|e| format!("engine update task died: {e}"))?
}

fn update_blocking(root: &Path, apply: bool) -> Result<Option<String>, String> {
    // One update at a time: concurrent GUI/CLI updates would race on the fixed
    // `.engine-tmp` directory and the final `bin/chrome-<ver>-win64` rename.
    static UPDATE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = UPDATE_LOCK.lock().map_err(|_| "engine update lock poisoned".to_string())?;
    let feed = fetch_text(CHANNEL_FEED)?;
    let (version, url) = parse_stable(&feed)?;

    let current = current_version(root);
    if let Some(current) = current.as_deref() {
        if !is_newer(&version, current) {
            return Ok(None);
        }
    }
    if !apply {
        return Ok(Some(version));
    }

    // A previous run may already have staged this build (download interrupted
    // after the rename, pointer write failed): reuse it instead of re-fetching.
    if exe_in(&engine_dir(root, &version)).is_none() {
        let tmp = bin_dir(root).join(".engine-tmp");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).map_err(|e| format!("mkdir {}: {e}", tmp.display()))?;
        let zip = tmp.join("engine.zip");
        let fetched = fetch_file(&url, &zip)
            .and_then(|()| stage_zip(root, &version, &zip));
        let _ = std::fs::remove_dir_all(&tmp);
        fetched?;
    }
    write_pointer(root, &version)?;
    Ok(Some(version))
}

/// Version the launcher would actually start right now.
fn current_version(root: &Path) -> Option<String> {
    let exe = crate::launch::LaunchOptions::discover_chrome(root)?;
    crate::launch::engine_version(&exe)
}

/// `candidate` is a strictly newer release than `current`.
///
/// Chrome versions are dotted decimal (`159.0.8154.107`); comparing them as
/// strings puts `159.0.10` above `159.0.9`, so compare numerically, and treat a
/// missing component as zero so `159.0` equals `159.0.0.0`.
fn is_newer(candidate: &str, current: &str) -> bool {
    let parts = |v: &str| -> Vec<u64> {
        v.trim().split('.').map(|p| p.trim().parse::<u64>().unwrap_or(0)).collect()
    };
    let (a, b) = (parts(candidate), parts(current));
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (*a.get(i).unwrap_or(&0), *b.get(i).unwrap_or(&0));
        if x != y {
            return x > y;
        }
    }
    false
}

/// Stable version and its download URL, from the channel feed body.
fn parse_stable(feed: &str) -> Result<(String, String), String> {
    let v: serde_json::Value =
        serde_json::from_str(feed).map_err(|e| format!("channel feed is not JSON: {e}"))?;
    let stable = v
        .get("channels")
        .and_then(|c| c.get("Stable"))
        .ok_or("channel feed has no Stable channel")?;
    let version = stable
        .get("version")
        .and_then(serde_json::Value::as_str)
        .filter(|s| {
            !s.is_empty()
                && s.split('.').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        })
        .ok_or("Stable channel has no usable version")?
        .to_string();
    let platform = platform();
    let url = stable
        .get("downloads")
        .and_then(|d| d.get("chrome"))
        .and_then(serde_json::Value::as_array)
        .and_then(|a| {
            a.iter()
                .find(|d| d.get("platform").and_then(|p| p.as_str()) == Some(platform))
        })
        .and_then(|d| d.get("url"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("channel feed has no chrome download for {platform}"))?
        .to_string();
    Ok((version, url))
}

/// Every HTTP error is a string, never a panic: the caller surfaces it in the
/// CLI and as a toast, and the engine on disk is untouched either way.
fn fetch_text(url: &str) -> Result<String, String> {
    let mut cmd = Command::new("curl");
    crate::proc::hidden(&mut cmd);
    let out = cmd
        .args(["-fsSL", "--max-time", "30", url])
        .output()
        .map_err(|e| format!("curl not runnable: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "channel feed request failed: {}",
            crate::net::curl_reason(out.status.code().unwrap_or(-1))
        ));
    }
    String::from_utf8(out.stdout).map_err(|e| format!("channel feed is not UTF-8: {e}"))
}

fn fetch_file(url: &str, dest: &Path) -> Result<(), String> {
    let dest = dest.to_str().ok_or("temp path is not valid UTF-8")?;
    let mut cmd = Command::new("curl");
    crate::proc::hidden(&mut cmd);
    let out = cmd
        .args(["-fsSL", "--retry", "2", "--max-time", "900", "-o", dest, url])
        .output()
        .map_err(|e| format!("curl not runnable: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "engine download failed: {}",
            crate::net::curl_reason(out.status.code().unwrap_or(-1))
        ));
    }
    Ok(())
}

/// A zip starts with `PK\x03\x04`. Checking this before extraction is what stops
/// a captive-portal page or a truncated transfer from being unpacked as if it
/// were a browser.
fn verify_zip(zip: &Path) -> Result<(), String> {
    // Read the header, not the file: these archives are ~200 MB.
    let mut f = std::fs::File::open(zip).map_err(|e| format!("open {}: {e}", zip.display()))?;
    let mut head = [0u8; 4];
    let n = std::io::Read::read(&mut f, &mut head).map_err(|e| format!("read {}: {e}", zip.display()))?;
    if n < 4 {
        return Err(format!("downloaded file is truncated ({n} bytes)"));
    }
    if head != *b"PK\x03\x04" {
        return Err(format!(
            "download is not a zip (starts with {head:02x?}); refusing to install"
        ));
    }
    Ok(())
}

pub(crate) fn extract_zip(zip: &Path, dst: &Path) -> Result<(), String> {
    let file = std::fs::File::open(zip).map_err(|e| format!("open zip: {e}"))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| format!("read zip: {e}"))?;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| format!("read zip entry: {e}"))?;
        let name = entry
            .name()
            .map_err(|e| format!("read zip entry name: {e}"))?
            .replace('\\', "/");
        let rel = Path::new(&name);
        if rel.is_absolute() || rel.components().any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::Prefix(_))) {
            return Err(format!("zip contains unsafe path: {name}"));
        }
        let target = dst.join(rel);
        if entry.is_dir() {
            std::fs::create_dir_all(&target).map_err(|e| format!("create {}: {e}", target.display()))?;
            continue;
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        let mut out = std::fs::File::create(&target).map_err(|e| format!("create {}: {e}", target.display()))?;
        std::io::copy(&mut entry, &mut out).map_err(|e| format!("extract {}: {e}", target.display()))?;
        out.flush().map_err(|e| format!("flush {}: {e}", target.display()))?;
    }
    Ok(())
}

/// The archive holds one top-level directory (`chrome-win64/chrome.exe`); accept
/// a flat archive too rather than hard-coding the layout.
fn find_chrome(dir: &Path) -> Option<PathBuf> {
    if let Some(exe) = exe_in(dir) {
        return Some(exe);
    }
    std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter(|e| e.path().is_dir())
        .find_map(|e| exe_in(&e.path()))
}

/// Verify → extract → rename into place → write the version markers. The
/// pointer is deliberately not touched here; `write_pointer` does that last.
fn stage_zip(root: &Path, version: &str, zip: &Path) -> Result<PathBuf, String> {
    verify_zip(zip)?;
    let work = bin_dir(root).join(".engine-tmp").join("unz");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).map_err(|e| format!("mkdir {}: {e}", work.display()))?;
    extract_zip(zip, &work)?;
    let inner = find_chrome(&work)
        .ok_or_else(|| format!("archive has no {}: {}", exe_name(), zip.display()))?;
    let src = inner.parent().ok_or("extracted engine has no directory")?;
    let final_dir = engine_dir(root, version);
    if let Some(exe) = exe_in(&final_dir) {
        // Already complete from an earlier attempt; never rewrite a build that
        // could be running.
        return Ok(exe);
    }
    std::fs::create_dir_all(&bin_dir(root))
        .map_err(|e| format!("mkdir {}: {e}", bin_dir(root).display()))?;
    // One rename inside the same volume: either the whole engine appears or the
    // previous one remains. A live profile's engine lives under a different
    // version-named directory, so this move cannot pull files out from under it.
    std::fs::rename(src, &final_dir)
        .map_err(|e| format!("move engine into {}: {e}", final_dir.display()))?;
    std::fs::write(final_dir.join("chrome-version.txt"), format!("{version}\n"))
        .map_err(|e| format!("write version marker: {e}"))?;
    // `engine_version` reads this file first, so a staged build needs no
    // `chrome.exe --version` spawn to be identified.
    Ok(final_dir.join(exe_name()))
}

/// Swap the pointer. Both marker files are written through a temp name and a
/// rename so a crash mid-write cannot leave a half-line that points nowhere.
fn write_pointer(root: &Path, version: &str) -> Result<(), String> {
    let dir = bin_dir(root);
    std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    let dir_name = format!("chrome-{}-win64", version);
    crate::store::write_atomic(&pointer_file(root), format!("{dir_name}\n").as_bytes())?;
    // `chrome_version_hint` (used by new profiles and the GUI label) reads the
    // staged marker at `bin/chrome-version.txt`, so it must follow the pointer.
    crate::store::write_atomic(&dir.join("chrome-version.txt"), format!("{version}\n").as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The one comparison that decides whether 200 MB is downloaded.
    #[test]
    fn version_compare_older_equal_newer() {
        assert!(is_newer("160.0.1.0", "159.0.8154.107"), "newer major");
        assert!(is_newer("159.0.8155.0", "159.0.8154.107"), "newer build");
        assert!(!is_newer("159.0.8154.107", "159.0.8154.107"), "equal is not newer");
        assert!(!is_newer("159.0.8153.999", "159.0.8154.107"), "older");
        // Numeric, not lexicographic: "159.0.10" is above "159.0.9".
        assert!(is_newer("159.0.10", "159.0.9"));
        // Missing components are zeros, not a difference.
        assert!(!is_newer("159.0", "159.0.0.0"));
        assert!(is_newer("159.0.1", "159.0"));
    }

    /// Feed shape as the endpoint really returns it (trimmed to the parts read).
    #[test]
    fn parses_stable_version_and_download_from_the_feed() {
        let feed = r#"{"channels":{"Stable":{"channel":"Stable","version":"159.0.8154.107",
            "downloads":{"chrome":[
              {"platform":"linux64","url":"https://storage.googleapis.com/x/linux64/chrome-linux64.zip"},
              {"platform":"win64","url":"https://storage.googleapis.com/x/win64/chrome-win64.zip"}]}}},
            "timestamp":"2026-12-16T23:09:07.643Z"}"#;
        let (version, url) = parse_stable(feed).unwrap();
        assert_eq!(version, "159.0.8154.107");
        match platform() {
            "win64" => assert!(url.ends_with("win64/chrome-win64.zip"), "{url}"),
            "linux64" => assert!(url.contains("linux64"), "{url}"),
            _ => assert!(url.contains("mac-arm64"), "{url}"),
        }
        // A captive-portal body must not look like a feed.
        assert!(parse_stable("<html>login required</html>").is_err());
        // A feed without the platform's download is an error, not a silent skip.
        assert!(parse_stable(r#"{"channels":{"Stable":{"version":"159.0.1.0","downloads":{"chrome":[]}}}}"#).is_err());
    }

    /// The "corrupt download" path: an HTML error page saved as a zip must be
    /// refused, and the staged engine + pointer must survive untouched.
    #[test]
    fn corrupt_download_is_rejected_and_engine_untouched() {
        let root = crate::test_dir("engine update");
        let _ = std::fs::remove_dir_all(&root);
        let old = engine_dir(&root, "159.0.8154.107");
        std::fs::create_dir_all(&old).unwrap();
        std::fs::write(old.join(exe_name()), b"stub").unwrap();
        std::fs::write(old.join("chrome-version.txt"), "159.0.8154.107\n").unwrap();
        write_pointer(&root, "159.0.8154.107").unwrap();
        let before = staged(&root).expect("pointer resolves before the update");

        let tmp = bin_dir(&root).join(".engine-tmp");
        std::fs::create_dir_all(&tmp).unwrap();
        let bad = tmp.join("engine.zip");
        for body in [
            b"<!DOCTYPE html><html>gateway timeout</html>".as_slice(),
            b"PK".as_slice(),   // truncated, fewer than 4 magic bytes
            b"".as_slice(),     // sidecar of an interrupted transfer
        ] {
            std::fs::write(&bad, body).unwrap();
            let err = stage_zip(&root, "160.0.9000.1", &bad).unwrap_err();
            assert!(
                err.contains("not a zip") || err.contains("truncated"),
                "{err}"
            );
            // Nothing new appeared and the old build is still the one that runs.
            assert!(!engine_dir(&root, "160.0.9000.1").exists());
            assert_eq!(staged(&root).unwrap(), before);
        }

        // A real zip header but garbage archive: extraction fails, still no damage.
        std::fs::write(&bad, b"PK\x03\x04 certainly not a zip").unwrap();
        assert!(stage_zip(&root, "160.0.9000.1", &bad).is_err());
        assert_eq!(staged(&root).unwrap(), before);

        // A pointer that escapes the data root is ignored, never joined.
        std::fs::write(pointer_file(&root), "../../etc/passwd\n").unwrap();
        assert!(staged(&root).is_none());
        std::fs::remove_dir_all(&root).ok();
    }
}
