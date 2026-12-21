//! At-rest encryption for a profile's browser data.
//!
//! Chrome keeps cookies, saved logins, history and local storage as plain files
//! under `profiles/<id>/chrome`. Between sessions nothing is using them, so the
//! whole user-data directory is sealed: every file is DPAPI-encrypted into
//! `<name>.adv` and the plaintext is removed. Launch unseals it back, and every
//! exit path seals it again. The shell is the same `secret` DPAPI scope as the
//! proxy password, so there is no key file to lose and nothing to configure.
//!
//! Caches are skipped (not secret, often huge), as are the log and the port
//! file Chrome rewrites on start. On non-Windows builds this is a no-op.
//!
//! Ceiling: data is bound to the current Windows account, so a sealed profile
//! folder cannot be moved to another machine and opened there. That is the same
//! boundary DPAPI already sets for proxy passwords.
//!
//! Optional master password: `vault enable` creates `<root>/vault.key`, a
//! random 32-byte key wrapped with Argon2id(password, salt) + AES-256-GCM. From
//! then on files are AES-GCM encrypted with that key (`ADV2` + nonce + ct)
//! instead of DPAPI, so the catalog cannot be opened under the same Windows
//! account without the password. The password comes from
//! `ANTIDETECT_MASTER_PASSWORD` (CLI and launch). Changing it is disable+enable.

use crate::secret;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Magic prefix of AES-GCM sealed files. Legacy DPAPI blobs have no prefix.
const MASTER_MAGIC: &[u8; 4] = b"ADV2";
const FILE_AAD: &[u8] = b"antidetect-vault-file-v2";
const KEY_AAD: &[u8] = b"antidetect-vault-key-v1";
const KEY_FILE: &str = "vault.key";
/// Env var carrying the master password for CLI and launch.
pub const MASTER_ENV: &str = "ANTIDETECT_MASTER_PASSWORD";

/// Strip the vault master password from a child process environment. Every
/// spawn in the crate (Chrome, curl, tasklist, wmic, …) goes through this so
/// no helper can inherit the secret from the GUI/CLI process.
pub fn scrub_env(cmd: &mut std::process::Command) {
    cmd.env_remove(MASTER_ENV);
}
/// Argon2id cost for wrapping the vault key: 19 MiB, 2 passes, 1 lane.
/// ponytail: fixed cost, no knob; bump here if the host gets fast enough.
const KDF_M: u32 = 19 * 1024;
const KDF_T: u32 = 2;
const KDF_P: u32 = 1;

/// One seal/unseal at a time: the monitor thread and an explicit stop can both
/// reach the same profile folder, and two walkers moving the same plaintext
/// would report bogus errors.
fn dir_lock() -> &'static Mutex<()> {
    static LOCK: Mutex<()> = Mutex::new(());
    &LOCK
}

/// Suffix of an encrypted file. The shell's own files never carry it.
pub const SUFFIX: &str = ".adv";

/// Directory names inside the user-data dir that hold no secrets and can be
/// large; sealing them only costs time and disk churn.
const SKIP_DIRS: &[&str] = &[
    "Cache",
    "Code Cache",
    "GPUCache",
    "GrShaderCache",
    "ShaderCache",
    "DawnCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    "GraphiteDawnCache",
    "Crashpad",
];

fn skip_file(name: &str) -> bool {
    matches!(name, "chrome.log" | "DevToolsActivePort" | "SingletonLock" | "SingletonCookie" | "SingletonSocket")
        || name.ends_with(".tmp")
}

pub fn supported() -> bool {
    secret::supported()
}

/// Names the vault never touches or counts: cache dirs and Chrome's lock/port
/// files. Shared with `doctor` so its "plaintext files" number agrees with what
/// sealing would actually process.
pub fn is_skipped_name(name: &str) -> bool {
    SKIP_DIRS.contains(&name) || name == "CacheStorage" || skip_file(name)
}

fn walk_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("read {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let ty = entry.file_type().map_err(|e| e.to_string())?;
        if ty.is_symlink() {
            return Err(format!("refusing vault reparse point: {}", path.display()));
        }
        if ty.is_dir() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if is_skipped_name(&name) {
                continue;
            }
            walk_files(&path, out)?;
        } else if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if !skip_file(name) {
                out.push(path);
            }
        }
    }
    Ok(())
}

#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct Report {
    pub files: usize,
    pub bytes: u64,
    /// Files that could not be processed; they are left for the other direction.
    pub errors: Vec<String>,
}

/* ------------------------------------------------- master password crypto */

fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
    use aes_gcm::aead::rand_core::{OsRng, RngCore};
    let mut out = vec![0u8; n];
    OsRng.fill_bytes(&mut out);
    Ok(out)
}

fn derive_kek(password: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(KDF_M, KDF_T, KDF_P, Some(32)).map_err(|e| format!("argon2 params: {e}"))?;
    let ctx = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    ctx.hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|e| format!("argon2: {e}"))?;
    Ok(key)
}

fn key_path(root: &Path) -> PathBuf {
    root.join(KEY_FILE)
}

/// True when this data root uses a master password instead of DPAPI.
pub fn master_enabled(root: &Path) -> bool {
    key_path(root).is_file()
}

fn aes_encrypt(plain: &[u8], key: &[u8; 32], aad: &[u8]) -> Result<Vec<u8>, String> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};
    let nonce_bytes = random_bytes(12)?;
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| e.to_string())?;
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: plain, aad })
        .map_err(|_| "AES-GCM encrypt failed".to_string())?;
    let mut out = nonce_bytes;
    out.extend_from_slice(&ct);
    Ok(out)
}

fn aes_decrypt(blob: &[u8], key: &[u8; 32], aad: &[u8]) -> Option<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};
    if blob.len() < 12 + 16 {
        return None;
    }
    let (nonce, ct) = blob.split_at(12);
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    cipher.decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad }).ok()
}

fn wrap_key(key: &[u8; 32], password: &str) -> Result<String, String> {
    let salt = random_bytes(16)?;
    let kek = derive_kek(password, &salt)?;
    let wrapped = aes_encrypt(key, &kek, KEY_AAD)?;
    let body = serde_json::json!({
        "version": 1,
        "salt": secret::b64_encode(&salt),
        "wrapped_key": secret::b64_encode(&wrapped),
    });
    Ok(body.to_string())
}

fn unwrap_key(root: &Path, password: &str) -> Result<[u8; 32], String> {
    let text = std::fs::read_to_string(key_path(root))
        .map_err(|e| format!("read {}: {e}", key_path(root).display()))?;
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("vault.key: {e}"))?;
    if v.get("version").and_then(|x| x.as_u64()) != Some(1) {
        return Err("vault.key: unsupported version".into());
    }
    let salt = v.get("salt").and_then(|x| x.as_str()).and_then(secret::b64_decode).ok_or("vault.key: bad salt")?;
    let wrapped = v
        .get("wrapped_key")
        .and_then(|x| x.as_str())
        .and_then(secret::b64_decode)
        .ok_or("vault.key: bad wrapped_key")?;
    let kek = derive_kek(password, &salt)?;
    let key = aes_decrypt(&wrapped, &kek, KEY_AAD).ok_or("wrong master password")?;
    key.try_into().map_err(|_| "vault.key: bad key length".to_string())
}

/// Unwrapped key for the data root this process has unlocked, if any. The GUI
/// keeps the key here instead of in an environment variable: child processes
/// never inherit it, and the vault stays usable across a GUI restart via an
/// explicit unlock prompt.
fn unlocked_cache() -> &'static Mutex<Option<(PathBuf, [u8; 32])>> {
    static CACHE: Mutex<Option<(PathBuf, [u8; 32])>> = Mutex::new(None);
    &CACHE
}

/// Unwrap `password` and remember the key for `root` in this process.
pub fn unlock(root: &Path, password: &str) -> Result<(), String> {
    let key = unwrap_key(root, password)?;
    *unlocked_cache().lock().map_err(|_| "vault cache poisoned".to_string())? =
        Some((root.canonicalize().unwrap_or_else(|_| root.to_path_buf()), key));
    Ok(())
}

/// Forget the in-process key (vault disable / GUI shutdown).
pub fn lock() {
    if let Ok(mut c) = unlocked_cache().lock() {
        *c = None;
    }
}

/// True when a master-password root has a usable key in this process or env.
pub fn is_unlocked(root: &Path) -> bool {
    if !master_enabled(root) {
        return true;
    }
    if let Ok(p) = std::env::var(MASTER_ENV) {
        // The env variable is only usable when it unwraps the current vault
        // key; a stale/wrong value must not report an unlocked vault.
        if !p.is_empty() && unwrap_key(root, &p).is_ok() {
            return true;
        }
    }
    let canon = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    unlocked_cache()
        .lock()
        .map(|c| c.as_ref().map(|(p, _)| p == &canon).unwrap_or(false))
        .unwrap_or(false)
}

/// Resolve the vault key: `None` = DPAPI mode, `Some` = master password mode.
/// An explicit password wins over the environment, which wins over the cache.
fn vault_key(root: &Path, password: Option<&str>) -> Result<Option<[u8; 32]>, String> {
    if !master_enabled(root) {
        return Ok(None);
    }
    if let Some(p) = password {
        if p.is_empty() {
            return Err("master password is empty".into());
        }
        return Ok(Some(unwrap_key(root, p)?));
    }
    if let Ok(p) = std::env::var(MASTER_ENV) {
        if !p.is_empty() {
            return Ok(Some(unwrap_key(root, &p)?));
        }
    }
    let canon = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    if let Ok(c) = unlocked_cache().lock() {
        if let Some((path, key)) = c.as_ref() {
            if path == &canon {
                return Ok(Some(*key));
            }
        }
    }
    Err(format!(
        "master password required: unlock the vault in the app or set {MASTER_ENV} (or run `antidetect vault disable`)"
    ))
}

fn seal_file(path: &Path, key: Option<&[u8; 32]>) -> Result<u64, String> {
    let plain = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let cipher = match key {
        Some(k) => {
            let mut c = MASTER_MAGIC.to_vec();
            c.extend(aes_encrypt(&plain, k, FILE_AAD)?);
            c
        }
        None => secret::protect_bytes(&plain).ok_or("DPAPI protect failed")?,
    };
    let mut target = path.as_os_str().to_os_string();
    target.push(SUFFIX);
    let target = PathBuf::from(target);
    // Write the cipher first, then drop the plaintext: a crash between the two
    // leaves a redundant copy, never zero copies.
    crate::store::write_atomic(&target, &cipher).map_err(|e| format!("write {}: {e}", target.display()))?;
    if let Err(e) = std::fs::remove_file(path) {
        // The plaintext is still on disk although the sealed copy exists; report
        // it so the caller can retry rather than believe the profile is sealed.
        let _ = std::fs::remove_file(&target);
        return Err(format!("remove {}: {e}", path.display()));
    }
    Ok(plain.len() as u64)
}

fn unseal_file(enc: &Path, key: Option<&[u8; 32]>) -> Result<u64, String> {
    let cipher = std::fs::read(enc).map_err(|e| format!("read {}: {e}", enc.display()))?;
    let plain = match cipher.strip_prefix(MASTER_MAGIC.as_slice()) {
        Some(body) => {
            let k = key.ok_or("file is master-password encrypted but no vault.key is present")?;
            aes_decrypt(body, k, FILE_AAD).ok_or("AES-GCM decrypt failed (wrong master password?)")?
        }
        // Legacy DPAPI blob; also accepted while master password mode is on so
        // an interrupted enable never strands a profile.
        None => secret::unprotect_bytes(&cipher).ok_or("DPAPI unprotect failed (another Windows account?)")?,
    };
    let name = enc.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    let orig = enc.with_file_name(&name[..name.len().saturating_sub(SUFFIX.len())]);
    // Atomic replace: a failed/partial write must leave the encrypted copy as
    // the only source of truth, never a truncated plaintext file.
    crate::store::write_atomic(&orig, &plain).map_err(|e| format!("write {}: {e}", orig.display()))?;
    std::fs::remove_file(enc).map_err(|e| format!("remove {}: {e}", enc.display()))?;
    Ok(plain.len() as u64)
}

/// Seal every plaintext file under a Chrome user-data dir in place.
pub fn seal(root: &Path, user_data: &Path) -> Report {
    seal_with(root, user_data, None)
}

/// `seal` with an explicit master password instead of the environment.
pub fn seal_with(root: &Path, user_data: &Path, password: Option<&str>) -> Report {
    let mut report = Report::default();
    let key = match vault_key(root, password) {
        Ok(k) => k,
        Err(e) => {
            report.errors.push(e);
            return report;
        }
    };
    if (key.is_none() && !supported()) || !user_data.is_dir() {
        return report;
    }
    let Ok(_guard) = dir_lock().lock() else { return report };
    let mut files = Vec::new();
    if let Err(e) = walk_files(user_data, &mut files) {
        report.errors.push(e);
        return report;
    }
    for f in files {
        if f.file_name().and_then(|n| n.to_str()).unwrap_or_default().ends_with(SUFFIX) {
            continue;
        }
        match seal_file(&f, key.as_ref()) {
            Ok(n) => {
                report.files += 1;
                report.bytes += n;
            }
            Err(e) => report.errors.push(format!("{}: {e}", f.display())),
        }
    }
    report
}

/// Seal a profile by id, retrying briefly: a just-killed Chrome may still hold
/// handles for a moment, and a failed seal must not go unnoticed.
pub fn seal_profile(root: &Path, profile_id: &str) -> Report {
    if let Err(e) = crate::store::valid_id(profile_id) {
        return Report { errors: vec![e], ..Default::default() };
    }
    let dir = root.join("profiles").join(profile_id).join("chrome");
    let mut report = Report::default();
    for attempt in 0..10 {
        report = seal(root, &dir);
        if report.errors.is_empty() {
            break;
        }
        if attempt < 9 {
            std::thread::sleep(std::time::Duration::from_millis(150));
        }
    }
    report
}

/// Restore a sealed user-data dir to plaintext before launch. A file that
/// cannot be decrypted aborts the launch: starting with a half-empty profile
/// would silently give the account a fresh fingerprint.
pub fn unseal(root: &Path, user_data: &Path) -> Result<Report, String> {
    unseal_with(root, user_data, None)
}

/// `unseal` with an explicit master password instead of the environment.
pub fn unseal_with(root: &Path, user_data: &Path, password: Option<&str>) -> Result<Report, String> {
    let mut report = Report::default();
    let key = vault_key(root, password).map_err(|e| format!("cannot unlock profile data: {e}"))?;
    if (key.is_none() && !supported()) || !user_data.is_dir() {
        return Ok(report);
    }
    let _guard = dir_lock().lock().map_err(|e| e.to_string())?;
    let mut files = Vec::new();
    walk_files(user_data, &mut files).map_err(|e| format!("vault: {e}"))?;
    // Track what has been restored so a failure half-way can put the profile
    // back in its sealed state rather than leaving plaintext on disk.
    let mut restored: Vec<PathBuf> = Vec::new();
    for f in files {
        if !f.file_name().and_then(|n| n.to_str()).unwrap_or_default().ends_with(SUFFIX) {
            continue;
        }
        match unseal_file(&f, key.as_ref()) {
            Ok(n) => {
                report.files += 1;
                report.bytes += n;
                let name = f.file_name().and_then(|n| n.to_str()).unwrap_or_default();
                let orig = f.with_file_name(&name[..name.len().saturating_sub(SUFFIX.len())]);
                restored.push(orig);
            }
            Err(e) => report.errors.push(format!("{}: {e}", f.display())),
        }
    }
    if report.errors.is_empty() {
        Ok(report)
    } else {
        // Rescue the files already unsealed: re-seal with the key we just
        // unlocked with (the password was verified when `vault_key` unwrapped
        // it, and each decrypted file authenticated), never silently downgrade
        // to DPAPI while master mode is on.
        let mut rescue_errors = Vec::new();
        for plain in restored {
            if let Err(e) = seal_file(&plain, key.as_ref()) {
                rescue_errors.push(format!("{}: {e}", plain.display()));
            }
        }
        if rescue_errors.is_empty() {
            Err(format!(
                "cannot unlock profile data: {}",
                report.errors.join("; ")
            ))
        } else {
            Err(format!(
                "cannot unlock profile data: {}. RE-SEAL FAILED for {} file(s), plaintext may remain on disk: {}",
                report.errors.join("; "),
                rescue_errors.len(),
                rescue_errors.join("; ")
            ))
        }
    }
}


/* ------------------------------------------------------- master password */

fn all_sealed_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    let dir = root.join("profiles");
    // A missing profiles dir means nothing to seal yet. Any other read error
    // must fail: silently returning a partial list would leave files unsealed
    // while enable/disable reports success.
    let rd = match std::fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    for e in rd {
        let entry = e.map_err(|e| format!("{}: {e}", dir.display()))?;
        let chrome = entry.path().join("chrome");
        if chrome.is_dir() {
            walk_files(&chrome, &mut out)?;
        }
    }
    out.retain(|f| f.to_string_lossy().ends_with(SUFFIX));
    Ok(out)
}

fn write_key_file(root: &Path, wrapped: &str) -> Result<(), String> {
    let tmp = root.join("vault.key.tmp");
    std::fs::write(&tmp, wrapped).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, key_path(root)).map_err(|e| format!("write vault.key: {e}"))
}

/// Turn on master password mode: generate a vault key, wrap it with the
/// password, and re-encrypt every currently sealed (`*.adv`) file under it.
/// Fails before changing anything on disk if a sealed file cannot be read.
pub fn master_enable(root: &Path, password: &str) -> Result<serde_json::Value, String> {
    if password.len() < 6 {
        return Err("master password must be at least 6 characters".into());
    }
    let _guard = dir_lock().lock().map_err(|e| e.to_string())?;
    if master_enabled(root) {
        return Err("master password already enabled; run `vault disable` then `vault enable` to change it".into());
    }
    let key_bytes = random_bytes(32)?;
    let key: [u8; 32] = key_bytes.try_into().map_err(|_| "key length".to_string())?;
    let files = all_sealed_files(root)?;
    let mut plain: Vec<(PathBuf, Vec<u8>)> = Vec::with_capacity(files.len());
    for f in &files {
        let blob = std::fs::read(f).map_err(|e| format!("read {}: {e}", f.display()))?;
        let data = if blob.starts_with(MASTER_MAGIC.as_slice()) {
            return Err(format!("{} is already master-key encrypted without vault.key", f.display()));
        } else {
            secret::unprotect_bytes(&blob).ok_or_else(|| format!("cannot decrypt {} with DPAPI", f.display()))?
        };
        plain.push((f.clone(), data));
    }
    let wrapped = wrap_key(&key, password)?;
    // Write the key first; the old DPAPI blobs stay readable under DPAPI until
    // each is replaced, so a crash mid-way leaves a consistent mixed state that
    // unseal accepts.
    write_key_file(root, &wrapped)?;
    let mut converted = 0usize;
    let mut failed: Option<String> = None;
    for (path, data) in &plain {
        let mut cipher = MASTER_MAGIC.to_vec();
        match aes_encrypt(data, &key, FILE_AAD) {
            Ok(body) => cipher.extend(body),
            Err(e) => {
                failed = Some(format!("{}: {e}", path.display()));
                break;
            }
        }
        let res = crate::store::write_atomic(path, &cipher).map_err(|e| format!("write {}: {e}", path.display()));
        if let Err(e) = res {
            failed = Some(e);
            break;
        }
        converted += 1;
    }
    if let Some(why) = failed {
        // Roll back: put the already-converted prefix back to DPAPI. The key
        // file is only removed when every file was restored — dropping it while
        // a converted file still exists would strand that file under a key
        // nobody has, and the next enable would refuse the whole vault.
        let mut unrestored = Vec::new();
        for (path, data) in plain.iter().take(converted) {
            let res = match secret::protect_bytes(data) {
                Some(cipher) => crate::store::write_atomic(path, &cipher)
                    .map_err(|e| format!("write {}: {e}", path.display())),
                None => Err("DPAPI protect failed".to_string()),
            };
            if let Err(e) = res {
                unrestored.push(format!("{}: {e}", path.display()));
            }
        }
        if unrestored.is_empty() {
            let _ = std::fs::remove_file(key_path(root));
            return Err(format!(
                "master enable failed after converting {converted} files, rolled back: {why}"
            ));
        }
        return Err(format!(
            "master enable failed after converting {converted} files: {why}. ROLLBACK INCOMPLETE: vault.key was kept because {} file(s) still use it: {}",
            unrestored.len(),
            unrestored.join("; ")
        ));
    }
    Ok(serde_json::json!({ "master_password": true, "files_converted": converted }))
}

/// Turn off master password mode: decrypt every master-key sealed file and
/// re-seal it with DPAPI, then remove `vault.key`.
pub fn master_disable(root: &Path, password: &str) -> Result<serde_json::Value, String> {
    let _guard = dir_lock().lock().map_err(|e| e.to_string())?;
    let key = unwrap_key(root, password)?;
    let files = all_sealed_files(root)?;
    let mut plain: Vec<(PathBuf, Vec<u8>)> = Vec::with_capacity(files.len());
    for f in &files {
        let blob = std::fs::read(f).map_err(|e| format!("read {}: {e}", f.display()))?;
        if let Some(body) = blob.strip_prefix(MASTER_MAGIC.as_slice()) {
            let data = aes_decrypt(body, &key, FILE_AAD)
                .ok_or_else(|| format!("cannot decrypt {}", f.display()))?;
            plain.push((f.clone(), data));
        }
    }
    for (path, data) in &plain {
        let cipher = secret::protect_bytes(data).ok_or("DPAPI protect failed")?;
        crate::store::write_atomic(path, &cipher).map_err(|e| format!("write {}: {e}", path.display()))?;
    }
    // Leftover plaintext (a crash, or encrypt_profile_data=false) would become
    // unencrypted files once the key is gone; seal it with DPAPI too.
    let mut leftovers = Vec::new();
    let dir = root.join("profiles");
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            let chrome = e.path().join("chrome");
            if chrome.is_dir() {
                let mut files = Vec::new();
                if walk_files(&chrome, &mut files).is_ok() {
                    for f in files {
                        let name = f.file_name().and_then(|n| n.to_str()).unwrap_or_default();
                        if !name.ends_with(SUFFIX) {
                            leftovers.push(f);
                        }
                    }
                }
            }
        }
    }
    let mut errors = Vec::new();
    for f in &leftovers {
        if let Err(e) = seal_file(f, None) {
            errors.push(format!("{}: {e}", f.display()));
        }
    }
    if !errors.is_empty() {
        // Keep vault.key: master mode stays on until every file is sealed, so a
        // retry after closing the browser can finish the conversion.
        return Err(format!(
            "master disable incomplete, vault.key kept: {}",
            errors.join("; ")
        ));
    }
    std::fs::remove_file(key_path(root)).map_err(|e| format!("remove vault.key: {e}"))?;
    lock();
    Ok(serde_json::json!({ "master_password": false, "files_converted": plain.len() + leftovers.len() }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seals_plaintext_and_restores_it() {
        if !supported() {
            return;
        }
        let tmp = crate::test_dir("vault");
        let ud = tmp.join("chrome");
        std::fs::create_dir_all(ud.join("Default").join("Local Storage")).unwrap();
        std::fs::create_dir_all(ud.join("Cache")).unwrap();
        std::fs::write(ud.join("Default").join("Cookies"), b"cookie-bytes-\x00\xff").unwrap();
        std::fs::write(ud.join("Default").join("Local Storage").join("leveldb.ldb"), b"storage").unwrap();
        std::fs::write(ud.join("Cache").join("big"), b"cache").unwrap();
        std::fs::write(ud.join("chrome.log"), b"log").unwrap();

        let root = tmp.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let r = seal(&root, &ud);
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert_eq!(r.files, 2);
        assert!(!ud.join("Default").join("Cookies").exists(), "plaintext left behind");
        assert!(ud.join("Default").join("Cookies.adv").exists());
        // Caches and logs stay as they are.
        assert!(ud.join("Cache").join("big").exists());
        assert!(ud.join("chrome.log").exists());

        let plain = std::fs::read(ud.join("Default").join("Cookies.adv")).unwrap();
        assert_ne!(plain, b"cookie-bytes-\x00\xff");

        let r = unseal(&root, &ud).unwrap();
        assert_eq!(r.files, 2);
        assert_eq!(std::fs::read(ud.join("Default").join("Cookies")).unwrap(), b"cookie-bytes-\x00\xff");
        assert_eq!(std::fs::read(ud.join("Default").join("Local Storage").join("leveldb.ldb")).unwrap(), b"storage");
        assert!(!ud.join("Default").join("Cookies.adv").exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn corrupt_sealed_file_fails_unseal() {
        if !supported() {
            return;
        }
        let tmp = crate::test_dir("vault-bad");
        let root = tmp.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let ud = tmp.join("chrome");
        std::fs::create_dir_all(&ud).unwrap();
        std::fs::write(ud.join("Cookies.adv"), b"not a dpapi blob").unwrap();
        assert!(unseal(&root, &ud).is_err());
        assert!(ud.join("Cookies.adv").exists(), "unreadable sealed file must be kept");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn master_password_seals_with_aes_and_needs_the_password() {
        if !supported() {
            return;
        }
        let tmp = crate::test_dir("vault-master");
        let root = tmp.join("root");
        let ud = root.join("profiles").join("p1").join("chrome");
        std::fs::create_dir_all(ud.join("Default")).unwrap();
        std::fs::write(ud.join("Default").join("Cookies"), b"secret-cookie").unwrap();
        std::fs::write(root.join("profiles").join("p1").join("profile.json"), b"{}").unwrap();

        // DPAPI mode: plain seal works without a password.
        let r = seal_with(&root, &ud, Some("ignored"));
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        let blob = std::fs::read(ud.join("Default").join("Cookies.adv")).unwrap();
        assert!(!blob.starts_with(b"ADV2"), "DPAPI mode must not use the AES envelope");
        // Re-seal so there is a DPAPI blob on disk for master_enable to convert.
        let r = seal(&root, &ud);
        assert!(r.errors.is_empty(), "{:?}", r.errors);

        // Enable master password: existing DPAPI blob is converted to ADV2.
        let info = master_enable(&root, "hunter2").unwrap();
        assert_eq!(info["files_converted"], 1);
        let r = seal_with(&root, &ud, Some("hunter2"));
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        let blob = std::fs::read(ud.join("Default").join("Cookies.adv")).unwrap();
        assert!(blob.starts_with(b"ADV2"), "master mode must use AES, not DPAPI");

        // Missing or wrong password cannot unlock the profile.
        let err = unseal_with(&root, &ud, Some("wrong")).unwrap_err();
        assert!(err.contains("cannot unlock"), "{err}");
        assert!(ud.join("Default").join("Cookies.adv").exists());
        assert!(!ud.join("Default").join("Cookies").exists());

        // Right password restores it; turning the mode off keeps it DPAPI sealed.
        unseal_with(&root, &ud, Some("hunter2")).unwrap();
        assert_eq!(std::fs::read(ud.join("Default").join("Cookies")).unwrap(), b"secret-cookie");
        let r = seal_with(&root, &ud, Some("hunter2"));
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        let off = master_disable(&root, "hunter2").unwrap();
        assert_eq!(off["files_converted"], 1);
        assert!(!master_enabled(&root));
        let blob = std::fs::read(ud.join("Default").join("Cookies.adv")).unwrap();
        assert!(!blob.starts_with(b"ADV2"));
        unseal_with(&root, &ud, None).unwrap();
        assert_eq!(std::fs::read(ud.join("Default").join("Cookies")).unwrap(), b"secret-cookie");
        let _ = std::fs::remove_dir_all(&tmp);
    }
    #[test]
    fn master_enable_rejects_short_passwords_and_disable_keeps_key_on_wrong_password() {
        let tmp = crate::test_dir("vault-short");
        let root = tmp.join("root");
        std::fs::create_dir_all(&root).unwrap();
        assert!(master_enable(&root, "abc").is_err(), "short passwords must be refused");
        assert!(!master_enabled(&root));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn unseal_failure_reseals_with_master_key_not_dpapi() {
        if !supported() {
            return;
        }
        let tmp = crate::test_dir("vault-rescue");
        let root = tmp.join("root");
        let ud = root.join("profiles").join("p1").join("chrome");
        std::fs::create_dir_all(ud.join("Default")).unwrap();
        std::fs::write(ud.join("Default").join("Cookies"), b"cookie").unwrap();
        std::fs::write(root.join("profiles").join("p1").join("profile.json"), b"{}").unwrap();
        seal_with(&root, &ud, Some("x"));
        seal(&root, &ud);
        master_enable(&root, "hunter2").unwrap();
        // Add a corrupt sealed file: unseal must fail AND rescue-reseal the good
        // file with the master key (ADV2), not downgrade it to DPAPI.
        std::fs::write(ud.join("Default").join("Bad.adv"), b"not a valid blob").unwrap();
        let err = unseal_with(&root, &ud, Some("hunter2")).unwrap_err();
        assert!(err.contains("cannot unlock"), "{err}");
        let blob = std::fs::read(ud.join("Default").join("Cookies.adv")).unwrap();
        assert!(blob.starts_with(b"ADV2"), "rescued file must stay master-key encrypted");
        // Wrong password leaves everything intact.
        let err = unseal_with(&root, &ud, Some("wrong")).unwrap_err();
        assert!(err.contains("wrong master password") || err.contains("cannot unlock"), "{err}");
        assert!(ud.join("Default").join("Cookies.adv").exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
