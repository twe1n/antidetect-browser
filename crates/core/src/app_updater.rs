//! In-product application updates from GitHub Releases.
//!
//! The repository publishes `antidetect-<version>-update.zip`, a small archive
//! that carries only the launcher (`antidetect.exe`), `README.md` and the
//! engine version marker. The engine, profiles and settings on disk are never
//! part of it, so installing an update cannot touch user data or the 200 MB
//! Chrome build.
//!
//! The GitHub API reports a sha256 digest for every uploaded asset; the
//! download is checked against that digest before anything is extracted, and
//! the running exe is renamed aside and only replaced once the new copy is in
//! place — a failed copy rolls the old exe back. Windows lets a running exe be
//! renamed, which is what makes self-update without a helper process possible.
//!
//! HTTP is `curl`, as everywhere else in the workspace: no HTTP/TLS crate is
//! pulled in for one JSON read and one zip download.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

const LATEST_RELEASE: &str = "https://api.github.com/repos/twe1n/rustyfox-anty/releases/latest";

/// Launcher name inside the install directory and inside the update archive.
const EXE: &str = "antidetect.exe";

/// Archived files that go next to the exe. Anything else in the archive
/// (engine, data, scripts) is ignored on purpose: engine updates have their own
/// updater, and a profile's data must survive the app update.
const EXTRA_FILES: &[&str] = &["README.md", "data/bin/chrome-version.txt"];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Release {
    /// Version without the leading `v` (`0.6.4`).
    pub version: String,
    pub asset: String,
    pub url: String,
    /// Lowercase hex sha256 of the archive, from the GitHub asset digest.
    pub sha256: String,
    pub size: u64,
    pub notes: String,
    pub published_at: String,
    pub html_url: String,
}

#[derive(Debug, Serialize)]
pub struct Check {
    pub current: String,
    pub available: bool,
    pub latest: Option<Release>,
}

/// Version compiled into this binary.
pub fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// QA/staging override: point the updater at another GitHub API URL (or a local
/// mock feed). Unset in normal use.
fn releases_url() -> String {
    std::env::var("ANTIDETECT_UPDATE_FEED").unwrap_or_else(|_| LATEST_RELEASE.to_string())
}

/// `candidate` is strictly newer than `current`. Both are dotted decimal app
/// versions (`0.6.4`); compare numerically, missing components are zero.
fn is_newer(candidate: &str, current: &str) -> bool {
    let parts = |v: &str| -> Vec<u64> {
        v.trim().trim_start_matches(['v', 'V']).split('.').map(|p| p.trim().parse::<u64>().unwrap_or(0)).collect()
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

/// GitHub "latest release" JSON → the update asset's metadata.
///
/// A release without our update archive, without a valid tag or without a
/// sha256 digest is an error, never a silent "no update": installing something
/// unverified is worse than not updating.
fn parse_release(body: &str) -> Result<Release, String> {
    let v: serde_json::Value = serde_json::from_str(body).map_err(|e| format!("release feed is not JSON: {e}"))?;
    if v.get("draft").and_then(serde_json::Value::as_bool) == Some(true) {
        return Err("release feed returned a draft".into());
    }
    let tag = v
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .ok_or("release feed has no tag_name")?;
    let version = tag.trim().trim_start_matches(['v', 'V']).to_string();
    if version.is_empty() || !version.split('.').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) {
        return Err(format!("release tag {tag:?} is not a dotted version"));
    }
    let asset_name = format!("antidetect-{version}-update.zip");
    let assets = v.get("assets").and_then(serde_json::Value::as_array).ok_or("release feed has no assets")?;
    let asset = assets
        .iter()
        .find(|a| a.get("name").and_then(serde_json::Value::as_str) == Some(asset_name.as_str()))
        .ok_or_else(|| format!("release {tag} has no {asset_name} asset"))?;
    let url = asset
        .get("browser_download_url")
        .and_then(serde_json::Value::as_str)
        .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
        .ok_or_else(|| format!("release {tag}: {asset_name} has no download URL"))?
        .to_string();
    let digest = asset
        .get("digest")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("release {tag}: {asset_name} has no digest; refusing an unverified update"))?;
    let sha256 = digest
        .strip_prefix("sha256:")
        .map(str::to_ascii_lowercase)
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| format!("release {tag}: unexpected asset digest {digest:?}"))?;
    Ok(Release {
        version,
        asset: asset_name,
        url,
        sha256,
        size: asset.get("size").and_then(serde_json::Value::as_u64).unwrap_or(0),
        notes: v.get("body").and_then(serde_json::Value::as_str).unwrap_or("").trim().to_string(),
        published_at: v.get("published_at").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
        html_url: v.get("html_url").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
    })
}

fn curl_text(url: &str) -> Result<String, String> {
    let mut cmd = Command::new("curl");
    crate::proc::hidden(&mut cmd);
    let out = cmd
        .args(["-fsSL", "--max-time", "25", "-H", "Accept: application/vnd.github+json"])
        .arg("-H")
        .arg(format!("User-Agent: Rustyfox-Anty/{}", current_version()))
        .arg(url)
        .output()
        .map_err(|e| format!("curl not runnable: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "update check failed: {}",
            crate::net::curl_reason(out.status.code().unwrap_or(-1))
        ));
    }
    String::from_utf8(out.stdout).map_err(|e| format!("release feed is not UTF-8: {e}"))
}

fn fetch_file(url: &str, dest: &Path) -> Result<(), String> {
    let dest = dest.to_str().ok_or("temp path is not valid UTF-8")?;
    let mut cmd = Command::new("curl");
    crate::proc::hidden(&mut cmd);
    let out = cmd
        .args(["-fsSL", "--retry", "2", "--max-time", "600", "-o", dest, url])
        .output()
        .map_err(|e| format!("curl not runnable: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "update download failed: {}",
            crate::net::curl_reason(out.status.code().unwrap_or(-1))
        ));
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Stream the archive through sha256 and compare with the digest GitHub
/// published for this exact asset.
fn verify_sha256(file: &Path, expected: &str) -> Result<(), String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut f = std::fs::File::open(file).map_err(|e| format!("open {}: {e}", file.display()))?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("read {}: {e}", file.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    let got = hex(&h.finalize());
    if got != expected.to_ascii_lowercase() {
        return Err(format!("update archive checksum mismatch: expected {expected}, got {got}"));
    }
    Ok(())
}

fn latest_release() -> Result<Release, String> {
    parse_release(&curl_text(&releases_url())?)
}

/// Ask GitHub for the latest release and compare it with this build.
pub fn check() -> Result<Check, String> {
    let rel = latest_release()?;
    let current = current_version().to_string();
    let available = is_newer(&rel.version, &current);
    Ok(Check { current, available, latest: Some(rel) })
}

/// The archive's `antidetect.exe`: top-level, inside `antidetect/`, or inside
/// any single top-level folder.
fn find_update_exe(dir: &Path) -> Option<PathBuf> {
    let direct = dir.join(EXE);
    if direct.is_file() {
        return Some(direct);
    }
    std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter(|e| e.path().is_dir())
        .map(|e| e.path().join(EXE))
        .find(|p| p.is_file())
}

/// Download → verify digest → extract into `<root>/updates/unz`. Returns the
/// staged exe; nothing outside `<root>/updates` is touched.
fn fetch_and_stage(root: &Path, rel: &Release) -> Result<PathBuf, String> {
    let dir = root.join("updates");
    let work = dir.join("unz");
    let zip = dir.join("update.zip");
    let _ = std::fs::remove_dir_all(&work);
    let _ = std::fs::remove_file(&zip);
    std::fs::create_dir_all(&work).map_err(|e| format!("mkdir {}: {e}", work.display()))?;
    let staged = fetch_file(&rel.url, &zip)
        .and_then(|()| verify_sha256(&zip, &rel.sha256))
        .and_then(|()| crate::engine_updater::extract_zip(&zip, &work).map_err(|e| format!("update archive: {e}")))
        .and_then(|()| {
            find_update_exe(&work).ok_or_else(|| format!("update archive has no {EXE}"))
        });
    match staged {
        Ok(exe) => Ok(exe),
        Err(e) => {
            let _ = std::fs::remove_file(&zip);
            let _ = std::fs::remove_dir_all(&work);
            Err(e)
        }
    }
}

/// Put the staged files into `target_dir` (the install folder). The exe is the
/// only critical file: the old one is renamed aside, the new one copied in,
/// and on a failed copy the old name is restored. README and the engine version
/// marker are best-effort extras.
fn apply_staged(staged_exe: &Path, target_dir: &Path) -> Result<(), String> {
    let exe = target_dir.join(EXE);
    let old = target_dir.join("antidetect.exe.old");
    let _ = std::fs::remove_file(&old);
    let had_old = exe.exists();
    if had_old {
        std::fs::rename(&exe, &old).map_err(|e| format!("cannot move the running exe aside: {e}"))?;
    }
    if let Err(e) = std::fs::copy(staged_exe, &exe) {
        if had_old {
            let _ = std::fs::rename(&old, &exe);
        }
        return Err(format!("cannot install the new exe: {e}"));
    }
    if let Some(staged_dir) = staged_exe.parent() {
        for rel in EXTRA_FILES {
            let src = staged_dir.join(rel);
            if !src.is_file() {
                continue;
            }
            let dst = target_dir.join(rel);
            if let Some(p) = dst.parent() {
                let _ = std::fs::create_dir_all(p);
            }
            if let Ok(bytes) = std::fs::read(&src) {
                let _ = crate::store::write_atomic(&dst, &bytes);
            }
        }
    }
    Ok(())
}

/// Delete the previous exe left behind by an earlier update. A running exe
/// cannot be deleted, so this runs on the next start, when it is no longer
/// locked. Best effort: a leftover `.old` is harmless.
pub fn cleanup_old(install_dir: &Path) {
    let _ = std::fs::remove_file(install_dir.join("antidetect.exe.old"));
}

/// Check GitHub again (never trust the version the UI saw earlier), download,
/// verify and install into `target_dir`. `Ok(None)` means this build is current.
/// Call from a blocking thread: curl, hashing and extraction are synchronous.
pub fn install(root: &Path, target_dir: &Path) -> Result<Option<String>, String> {
    static UPDATE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = UPDATE_LOCK.lock().map_err(|_| "update lock poisoned".to_string())?;
    let rel = latest_release()?;
    if !is_newer(&rel.version, current_version()) {
        return Ok(None);
    }
    let staged = fetch_and_stage(root, &rel)?;
    apply_staged(&staged, target_dir)?;
    let dir = root.join("updates");
    let _ = std::fs::remove_file(dir.join("update.zip"));
    let _ = std::fs::remove_dir_all(dir.join("unz"));
    Ok(Some(rel.version))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_compare_numeric() {
        assert!(is_newer("0.6.4", "0.6.3"));
        assert!(is_newer("0.10.0", "0.9.9"), "numeric, not lexicographic");
        assert!(is_newer("1.0", "0.9.9"));
        assert!(!is_newer("0.6.3", "0.6.3"));
        assert!(!is_newer("0.6.2", "0.6.3"));
        assert!(!is_newer("v0.6.3", "0.6.3.0"), "missing components are zero");
    }

    #[test]
    fn parses_the_update_asset_and_requires_a_digest() {
        let hex64 = "a".repeat(64);
        let feed = format!(
            r#"{{"tag_name":"v0.6.4","draft":false,"prerelease":false,"body":"Fixes\r\n- one","published_at":"2026-12-20T10:00:00Z","html_url":"https://github.com/twe1n/rustyfox-anty/releases/tag/v0.6.4","assets":[
                {{"name":"antidetect-0.6.4-win64.zip","size":220000000,"digest":"sha256:{}","browser_download_url":"https://github.com/x/full.zip"}},
                {{"name":"antidetect-0.6.4-update.zip","size":4200000,"digest":"sha256:{hex64}","browser_download_url":"https://github.com/x/update.zip"}}]}}"#,
            "b".repeat(64)
        );
        let rel = parse_release(&feed).unwrap();
        assert_eq!(rel.version, "0.6.4");
        assert_eq!(rel.asset, "antidetect-0.6.4-update.zip");
        assert_eq!(rel.url, "https://github.com/x/update.zip");
        assert_eq!(rel.sha256, hex64);
        assert_eq!(rel.notes, "Fixes\r\n- one");
        assert!(is_newer(&rel.version, "0.6.3"));

        // No update asset (an older-style release): an error, not "no update".
        assert!(parse_release(&feed.replace("-update.zip", "-other.zip")).is_err());
        // No digest: refuse rather than install unverified bytes.
        assert!(parse_release(&feed.replace(&format!("\"sha256:{hex64}\""), "null")).is_err());
        assert!(parse_release(&feed.replace(&format!("sha256:{hex64}"), "sha256:nothex")).is_err());
        // Captive portal / HTML error page.
        assert!(parse_release("<html>login required</html>").is_err());
        // Drafts never ship.
        assert!(parse_release(&feed.replace("\"draft\":false", "\"draft\":true")).is_err());
    }

    #[test]
    fn sha256_verification_matches_the_known_vector() {
        let root = crate::test_dir("update-hash");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let f = root.join("abc.bin");
        std::fs::write(&f, b"abc").unwrap();
        // sha256("abc"), the NIST test vector.
        let good = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        verify_sha256(&f, good).unwrap();
        verify_sha256(&f, &good.to_uppercase()).unwrap();
        let err = verify_sha256(&f, &"0".repeat(64)).unwrap_err();
        assert!(err.contains("checksum mismatch"), "{err}");
        std::fs::write(&f, b"abd").unwrap();
        assert!(verify_sha256(&f, good).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Swap succeeds, extra files land, engine/data from the archive are ignored;
    /// a failed copy leaves the old exe in place.
    #[test]
    fn apply_replaces_exe_and_rolls_back_on_failure() {
        let root = crate::test_dir("update-apply");
        let _ = std::fs::remove_dir_all(&root);
        let target = root.join("install");
        std::fs::create_dir_all(target.join("data/bin")).unwrap();
        std::fs::create_dir_all(target.join("engine")).unwrap();
        std::fs::write(target.join(EXE), b"old exe").unwrap();
        std::fs::write(target.join("README.md"), b"old readme").unwrap();
        std::fs::write(target.join("data/bin/chrome-version.txt"), b"159.0.8154.107\n").unwrap();
        std::fs::write(target.join("engine/keep.txt"), b"engine must stay").unwrap();

        let staged_dir = root.join("staged/antidetect");
        std::fs::create_dir_all(staged_dir.join("data/bin")).unwrap();
        std::fs::create_dir_all(staged_dir.join("engine")).unwrap();
        std::fs::write(staged_dir.join(EXE), b"new exe").unwrap();
        std::fs::write(staged_dir.join("README.md"), b"new readme").unwrap();
        std::fs::write(staged_dir.join("data/bin/chrome-version.txt"), b"160.0.9000.1\n").unwrap();
        std::fs::write(staged_dir.join("engine/new.txt"), b"must not be copied").unwrap();

        // Failed copy: staged exe missing → old name must be restored untouched.
        let err = apply_staged(&staged_dir.join("missing.exe"), &target).unwrap_err();
        assert!(err.contains("cannot install"), "{err}");
        assert_eq!(std::fs::read(target.join(EXE)).unwrap(), b"old exe");
        assert_eq!(std::fs::read(target.join("README.md")).unwrap(), b"old readme");
        assert_eq!(std::fs::read(target.join("data/bin/chrome-version.txt")).unwrap(), b"159.0.8154.107\n");

        // Successful swap.
        apply_staged(&staged_dir.join(EXE), &target).unwrap();
        assert_eq!(std::fs::read(target.join(EXE)).unwrap(), b"new exe");
        assert_eq!(std::fs::read(target.join("README.md")).unwrap(), b"new readme");
        assert_eq!(std::fs::read(target.join("data/bin/chrome-version.txt")).unwrap(), b"160.0.9000.1\n");
        assert_eq!(std::fs::read(target.join("engine/keep.txt")).unwrap(), b"engine must stay");
        assert!(!target.join("engine/new.txt").exists());
        cleanup_old(&target);
        assert!(!target.join("antidetect.exe.old").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Real archive handling: zip → extract → find the exe; only the update's
    /// files are staged, never the engine that happens to sit in the archive.
    #[cfg(windows)]
    #[test]
    fn stages_update_exe_from_a_zip() {
        let root = crate::test_dir("update-zip");
        let _ = std::fs::remove_dir_all(&root);
        let src = root.join("src");
        std::fs::create_dir_all(src.join("antidetect/data/bin")).unwrap();
        std::fs::create_dir_all(src.join("antidetect/engine/chrome-win64")).unwrap();
        std::fs::write(src.join("antidetect/antidetect.exe"), b"new exe").unwrap();
        std::fs::write(src.join("antidetect/README.md"), b"readme").unwrap();
        std::fs::write(src.join("antidetect/data/bin/chrome-version.txt"), b"160.0.9000.1\n").unwrap();
        std::fs::write(src.join("antidetect/engine/chrome-win64/chrome.exe"), b"huge engine").unwrap();
        let zip = root.join("update.zip");
        let out = Command::new("tar").args(["--format", "zip", "-cf"]).arg(&zip).arg("antidetect").current_dir(&src).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

        let rel = Release {
            version: "0.6.4".into(),
            asset: "antidetect-0.6.4-update.zip".into(),
            url: "https://example.invalid/update.zip".into(),
            sha256: String::new(),
            size: 0,
            notes: String::new(),
            published_at: String::new(),
            html_url: String::new(),
        };
        // Point the downloader at a file:// URL is not allowed by curl args; use a
        // local HTTP-free path: copy the zip into place, then exercise the verify +
        // extract + find chain directly.
        let dir = root.join("data/updates");
        let work = dir.join("unz");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::write(dir.join("update.zip"), std::fs::read(&zip).unwrap()).unwrap();
        let mut rel = rel;
        // sha256 of the generated zip (tar embeds timestamps, so hash the copy).
        let bytes = std::fs::read(dir.join("update.zip")).unwrap();
        use sha2::{Digest, Sha256};
        rel.sha256 = hex(&Sha256::digest(&bytes));
        verify_sha256(&dir.join("update.zip"), &rel.sha256).unwrap();
        crate::engine_updater::extract_zip(&dir.join("update.zip"), &work).unwrap();
        let exe = find_update_exe(&work).expect("exe in archive");
        assert!(exe.ends_with("antidetect/antidetect.exe"), "{}", exe.display());
        assert!(exe.parent().unwrap().join(EXTRA_FILES[0]).is_file());

        let target = root.join("install");
        std::fs::create_dir_all(&target).unwrap();
        apply_staged(&exe, &target).unwrap();
        assert_eq!(std::fs::read(target.join(EXE)).unwrap(), b"new exe");
        assert_eq!(std::fs::read(target.join("data/bin/chrome-version.txt")).unwrap(), b"160.0.9000.1\n");
        assert!(!target.join("engine").exists(), "engine from the archive must be ignored");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Live GitHub check of the published release. Network test: run with
    /// `cargo test -p antidetect-core --offline live_release -- --ignored`.
    #[test]
    #[ignore]
    fn live_release_downloads_and_verifies() {
        let root = crate::test_dir("update-live");
        let _ = std::fs::remove_dir_all(&root);
        let rel = latest_release().expect("GitHub latest release");
        eprintln!("live release: {} -> {} ({})", rel.version, rel.url, rel.sha256);
        let staged = fetch_and_stage(&root, &rel).expect("download + digest + extract");
        assert!(staged.is_file(), "{}", staged.display());
        eprintln!("staged: {}", staged.display());
        let _ = std::fs::remove_dir_all(&root);
    }
}
