//! App-level settings: one JSON file, defaults filled in on load so a hand-edited
//! or older file still works.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Settings {
    /// Launch headed by default (headless is detectable).
    #[serde(default)]
    pub headless_default: bool,
    /// Local automation API.
    #[serde(default)]
    pub api_enabled: bool,
    #[serde(default = "default_api_port")]
    pub api_port: u16,
    #[serde(default)]
    pub api_token: String,
    /// Keep the engine log per profile (`profiles/<id>/chrome.log`).
    #[serde(default = "default_true")]
    pub keep_logs: bool,
    /// How many profiles may run at once. Past this a launch is refused rather
    /// than accepted and left to starve: a 25-browser host is already at the
    /// edge of what one machine can carry, and the failure is opaque.
    #[serde(default = "default_max_concurrent")]
    pub max_concurrent: usize,
    /// Seal a profile's browser data (cookies, logins, storage) between sessions.
    /// On by default: the data sits on disk as plaintext files otherwise.
    #[serde(default = "default_true")]
    pub encrypt_profile_data: bool,
    /// How many automatic backups in `exports/` to keep (0 = keep all).
    #[serde(default = "default_backup_keep")]
    pub backup_keep: usize,
}

fn default_backup_keep() -> usize {
    10
}

fn default_true() -> bool {
    true
}

fn default_api_port() -> u16 {
    3001
}

pub fn default_max_concurrent() -> usize {
    25
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            headless_default: false,
            api_enabled: false,
            api_port: 3001,
            api_token: String::new(),
            keep_logs: true,
            max_concurrent: default_max_concurrent(),
            encrypt_profile_data: true,
            backup_keep: default_backup_keep(),
        }
    }
}

fn file(root: &Path) -> PathBuf {
    root.join("settings.json")
}

pub fn load(root: &Path) -> Settings {
    let mut s: Settings = std::fs::read_to_string(file(root))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    // On disk the token is DPAPI-encrypted; in memory it is the real one.
    s.api_token = crate::secret::decrypt(&s.api_token);
    if s.api_token.is_empty() {
        s.api_token = token();
    }
    // A hand-edited/older file that lacks the newest keys must not silently
    // reset everything else: serde defaults fill only the missing fields.
    s
}

pub fn save(root: &Path, s: &Settings) -> Result<(), String> {
    let _g = guard();
    save_unlocked(root, s)
}

/// Serialises settings read-modify-write inside this process: a full-struct
/// `save` from a stale copy would otherwise revert a concurrent token rotation
/// or API PATCH. Every mutation must go through `update` (or hold `guard`).
/// ponytail: process-wide lock; a lock file per root if CLI/GUI concurrent edits matter.
fn guard() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Read-modify-write the settings under the process lock. The closure gets a
/// freshly loaded copy; the save happens only when it returns Ok.
pub fn update<T>(root: &Path, f: impl FnOnce(&mut Settings) -> Result<T, String>) -> Result<T, String> {
    let _g = guard();
    let mut s = load(root);
    let out = f(&mut s)?;
    save_unlocked(root, &s)?;
    Ok(out)
}

fn save_unlocked(root: &Path, s: &Settings) -> Result<(), String> {
    std::fs::create_dir_all(root).map_err(|e| format!("mkdir: {e}"))?;
    let mut on_disk = s.clone();
    on_disk.api_token = crate::secret::encrypt(&on_disk.api_token);
    let text = serde_json::to_string_pretty(&on_disk).map_err(|e| e.to_string())?;
    crate::store::write_atomic(&file(root), text.as_bytes())
}

/// 32 hex chars from the OS entropy source. No `rand` dependency.
pub fn token() -> String {
    let mut buf = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut buf).is_ok() {
            return buf.iter().map(|b| format!("{b:02x}")).collect();
        }
    }
    #[cfg(windows)]
    if let Some(bytes) = os_random_16() {
        return bytes.iter().map(|b| format!("{b:02x}")).collect();
    }
    // Last resort (no /dev/urandom, no BCryptGenRandom): clock + pid. Good
    // enough for a localhost-only token, clearly weaker than the above.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id() as u128;
    format!("{:032x}", nanos ^ (pid << 64) ^ 0x9E37_79B9_7F4A_7C15_1234_5678)
}

/// BCryptGenRandom(NULL, buf, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG). `bcrypt.dll`
/// ships with every supported Windows; no crate needed for 16 bytes.
#[cfg(windows)]
fn os_random_16() -> Option<[u8; 16]> {
    extern "system" {
        fn BCryptGenRandom(alg: *mut std::ffi::c_void, buf: *mut u8, len: u32, flags: u32) -> i32;
    }
    let mut buf = [0u8; 16];
    let status = unsafe { BCryptGenRandom(std::ptr::null_mut(), buf.as_mut_ptr(), 16, 0x0000_0002) };
    (status == 0).then_some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_fill_token_and_survive_roundtrip() {
        let tmp = crate::test_dir("settings");
        let _ = std::fs::remove_dir_all(&tmp);
        let mut s = load(&tmp);
        assert_eq!(s.api_token.len(), 32);
        s.api_port = 4004;
        save(&tmp, &s).unwrap();
        assert_eq!(load(&tmp).api_port, 4004);
        assert_eq!(load(&tmp).api_token, s.api_token);
        let raw = std::fs::read_to_string(file(&tmp)).unwrap();
        if crate::secret::supported() {
            assert!(!raw.contains(&s.api_token), "api token in plaintext: {raw}");
            assert!(raw.contains("enc:v1:"));
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A read-modify-write through `update` must keep fields another writer
    /// changed after our load — this is what stops a stale GUI form from
    /// reverting an API token rotation or port change.
    #[test]
    fn update_keeps_fields_changed_by_another_writer() {
        let tmp = crate::test_dir("settings-update");
        let _ = std::fs::remove_dir_all(&tmp);
        let mut first = load(&tmp);
        first.api_token = "first-token-0123456789abcdef".into();
        first.api_port = 4001;
        save(&tmp, &first).unwrap();

        // Writer A had loaded `first` before writer B rotated the token.
        update(&tmp, |s| {
            s.headless_default = true;
            Ok(())
        })
        .unwrap();
        update(&tmp, |s| {
            s.api_token = "second-token-0123456789abcdef".into();
            Ok(())
        })
        .unwrap();
        let after = load(&tmp);
        assert!(after.headless_default);
        assert_eq!(after.api_token, "second-token-0123456789abcdef");
        assert_eq!(after.api_port, 4001);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A settings file from an older build (or hand-edited with a key removed)
    /// keeps every field it does have; missing keys fall back one by one, not
    /// by resetting the whole struct (port, token, encryption...).
    #[test]
    fn missing_fields_fall_back_individually() {
        let tmp = crate::test_dir("settings-missing");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(
            file(&tmp),
            r#"{"headless_default":true,"api_enabled":true,"api_port":4004,"api_token":"keep-this-token-0123456789abcdef","encrypt_profile_data":false}"#,
        )
        .unwrap();
        let s = load(&tmp);
        assert!(s.headless_default);
        assert!(s.api_enabled);
        assert_eq!(s.api_port, 4004);
        assert_eq!(s.api_token, "keep-this-token-0123456789abcdef");
        assert!(!s.encrypt_profile_data);
        assert!(s.keep_logs, "missing keep_logs falls back to its default only");
        assert_eq!(s.max_concurrent, default_max_concurrent());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Completely unreadable JSON is still not silently rewritten as defaults
    /// over the user's file on load; load returns defaults in memory only.
    #[test]
    fn malformed_settings_load_as_defaults_without_clobbering_file() {
        let tmp = crate::test_dir("settings-malformed");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let raw = r#"{"api_port": 4004, "#;
        std::fs::write(file(&tmp), raw).unwrap();
        let s = load(&tmp);
        assert_eq!(s.api_port, 3001);
        assert_eq!(std::fs::read_to_string(file(&tmp)).unwrap(), raw);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Older settings.json holds a plaintext token; it must keep working and be
    /// encrypted on the next save.
    #[test]
    fn reads_legacy_plaintext_token() {
        let tmp = crate::test_dir("settings-legacy");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(file(&tmp), r#"{"headless_default":false,"api_enabled":false,"api_port":3001,"api_token":"legacy-token-0123456789abcdef","keep_logs":true}"#).unwrap();
        let s = load(&tmp);
        assert_eq!(s.api_token, "legacy-token-0123456789abcdef");
        save(&tmp, &s).unwrap();
        assert_eq!(load(&tmp).api_token, "legacy-token-0123456789abcdef");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
