//! On-disk profile store. One JSON file per profile under `<root>/profiles`.
//! No database: a handful of profiles, human-editable, trivially backed up.

use crate::profile::Profile;
use std::path::{Path, PathBuf};

pub fn dir(root: &Path) -> PathBuf {
    root.join("profiles")
}

/// One place that decides what a profile id may look like. Ids arrive from CLI
/// args, API path segments and imported bundles; joining an unvalidated one to
/// `profiles/` lets `..` escape (and `remove` would `remove_dir_all` the parent).
/// Anything with a separator, a drive prefix, a dot segment, a control char or
/// leading/trailing whitespace is refused rather than "cleaned up": a bad id is
/// a caller bug, and silently rewriting it would target a different profile.
pub fn valid_id(id: &str) -> Result<(), String> {
    let bad = |why: &str| Err(format!("invalid profile id {id:?}: {why}"));
    if id.is_empty() {
        return bad("empty");
    }
    // 255 is the single-component filesystem limit: ids written by older
    // versions came from an unbounded slug, so a lower cap would make an
    // existing profile unloadable. New slugs are truncated to 80 chars.
    if id.len() > 255 {
        return bad("too long");
    }
    if id != id.trim() {
        return bad("leading/trailing whitespace");
    }
    if id.contains(['/', '\\']) || id.contains(':') {
        return bad("path separator or drive prefix");
    }
    if id.chars().any(|c| c.is_control()) {
        return bad("control character");
    }
    if id == "." || id == ".." || id.starts_with('.') {
        return bad("dot segment");
    }
    // Allowlist, not a denylist: Windows aliases `p.` to `p`, treats `*?<>|"`
    // and `CON`/`NUL`/`COM1` as device names, so anything outside the slug
    // alphabet or shaped like a device is refused.
    if !id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
        return bad("only letters, digits, '.', '_' and '-' are allowed");
    }
    if id.ends_with('.') {
        return bad("trailing dot");
    }
    const DEVICES: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    let stem = id.split('.').next().unwrap_or(id).to_ascii_uppercase();
    if DEVICES.contains(&stem.as_str()) {
        return bad("reserved device name");
    }
    Ok(())
}

pub fn path_for(root: &Path, id: &str) -> PathBuf {
    dir(root).join(id).join("profile.json")
}

/// Whether an id may still be handed out. The directory counts, not just
/// `profile.json`: a profile whose JSON is corrupt or half-written still holds
/// cookies and local storage, and reusing its id would give that data a new
/// fingerprint — the one thing this product must never do.
pub fn taken(root: &Path, id: &str) -> bool {
    valid_id(id).is_err() || dir(root).join(id).exists()
}

/// Write via a temp file in the same directory + rename, so a crash mid-write
/// leaves the old file intact instead of a truncated JSON that loses a profile.
pub fn copy_tree(src: &Path, dst: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
    // ponytail: follows symlinks, so a cyclic junction would recurse forever.
    // Unpacked extensions/engines do not ship those; add a visited set if one ever does.
    for entry in std::fs::read_dir(src).map_err(|e| format!("read {}: {e}", src.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if from.is_dir() {
            copy_tree(&from, &to)?;
        } else {
            std::fs::copy(&from, &to)
                .map_err(|e| format!("copy {} -> {}: {e}", from.display(), to.display()))?;
        }
    }
    Ok(())
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    // Unique temp name per call: concurrent saves of one file in this process
    // must not interleave into the same temp before renaming.
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.{}.{seq}.tmp", std::process::id()));
    let res = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("write {}: {e}", path.display()));
    }
    Ok(())
}

/// Read a JSON list file; a missing or corrupt file is an empty list.
pub fn load_list<T: serde::de::DeserializeOwned>(path: &Path) -> Vec<T> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_json::from_str::<Vec<T>>(&t).ok())
        .unwrap_or_default()
}

/// Pretty-print `list` to `path`, creating `root` and writing atomically.
pub fn save_list<T: serde::Serialize>(root: &Path, path: &Path, list: &[T]) -> Result<(), String> {
    std::fs::create_dir_all(root).map_err(|e| format!("mkdir: {e}"))?;
    let text = serde_json::to_string_pretty(list).map_err(|e| e.to_string())?;
    write_atomic(path, text.as_bytes())
}

/// Serialises profile mutations inside this process. `save` alone is not
/// enough: a handler that loads, edits one field and saves back would write
/// its stale copy over a concurrent edit. Every read-modify-write goes through
/// `update` (or holds this guard across load+save). Cross-process callers
/// (the CLI running next to the GUI) are not covered by this lock; `create_new`
/// is still atomic across processes because the directory claim is.
/// ponytail: process-wide lock; a lock file per root if CLI/GUI concurrent edits matter.
fn guard() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Create a profile under its own id. The directory is claimed with an atomic
/// `create_dir`: two concurrent creates with the same name cannot both win and
/// overwrite one profile.json. A failed write gives the id back.
pub fn create_new(root: &Path, p: &Profile) -> Result<(), String> {
    valid_id(&p.id)?;
    let _g = guard();
    let d = dir(root).join(&p.id);
    std::fs::create_dir_all(dir(root)).map_err(|e| format!("mkdir: {e}"))?;
    match std::fs::create_dir(&d) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(format!("a profile with id \"{}\" already exists — pick another name", p.id));
        }
        Err(e) => return Err(format!("{}: {e}", d.display())),
    }
    if let Err(e) = save_unlocked(root, p) {
        let _ = std::fs::remove_dir_all(&d);
        return Err(e);
    }
    Ok(())
}

/// Read-modify-write one profile under the process lock. The closure gets the
/// freshly loaded profile; the save happens only when it returns Ok.
pub fn update<T>(root: &Path, id: &str, f: impl FnOnce(&mut Profile) -> Result<T, String>) -> Result<T, String> {
    let _g = guard();
    let (mut p, migrated) = read_profile(root, id)?;
    if migrated {
        p.reset_device_fingerprint();
    }
    let out = f(&mut p)?;
    save_unlocked(root, &p)?;
    Ok(out)
}

pub fn save(root: &Path, p: &Profile) -> Result<(), String> {
    valid_id(&p.id)?;
    let _g = guard();
    save_unlocked(root, p)
}

/// Writes `p` without taking the lock; callers must hold `guard()`.
fn save_unlocked(root: &Path, p: &Profile) -> Result<(), String> {
    valid_id(&p.id)?;
    let path = path_for(root, &p.id);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
    }
    // Only the credential inside `proxy.url` is encrypted; the rest of the URL
    // stays readable so the file is still usable for a human/diagnostics.
    let mut on_disk = p.clone();
    if !on_disk.totp_secret.is_empty() {
        on_disk.totp_secret = crate::secret::encrypt(&on_disk.totp_secret);
    }
    if let Some(proxy) = on_disk.proxy.as_mut() {
        proxy.url = crate::secret::encrypt_url(&proxy.url);
    }
    if let Some(d) = on_disk.dolphin.as_mut() {
        if !d.cookies.is_empty() {
            d.cookies = crate::secret::encrypt(&d.cookies);
        }
    }
    let json = serde_json::to_string_pretty(&on_disk).map_err(|e| e.to_string())?;
    write_atomic(&path, json.as_bytes())
}

pub fn load(root: &Path, id: &str) -> Result<Profile, String> {
    let (p, migrated) = read_profile(root, id)?;
    if !migrated {
        return Ok(p);
    }
    // Old device fields: re-read under the write lock so persisting the reset
    // cannot overwrite an edit that landed between our read and the save.
    let _g = guard();
    let (mut p, migrated) = read_profile(root, id)?;
    if migrated {
        p.reset_device_fingerprint();
        save_unlocked(root, &p)?;
    }
    Ok(p)
}

/// Decrypt and deserialise one profile; the flag says its device fields
/// predate the device-table migration and must be reset before the next save.
fn read_profile(root: &Path, id: &str) -> Result<(Profile, bool), String> {
    valid_id(id)?;
    let path = path_for(root, id);
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut p: Profile = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    p.totp_secret = crate::secret::decrypt(&p.totp_secret);
    if let Some(proxy) = p.proxy.as_mut() {
        proxy.url = crate::secret::decrypt_url(&proxy.url);
    }
    if let Some(d) = p.dolphin.as_mut() {
        d.cookies = crate::secret::decrypt(&d.cookies);
    }
    // Migration: profiles written before the device table drew four surfaces
    // independently can claim "24 cores + 8 GB + integrated GPU". Only a file
    // that predates `max_touch_points` is migrated: the renderer text is a
    // user-overridable field (operators may pin a vendor|renderer without a
    // PCI id), so keying the migration on it wiped manual overrides on every
    // load. A present field means the profile was already written by the
    // device-table era and is left alone.
    let migrated = !text.contains("\"max_touch_points\"");
    Ok((p, migrated))
}

pub fn list(root: &Path) -> Vec<Profile> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir(root)) else { return out };
    for e in entries.flatten() {
        let p = e.path().join("profile.json");
        if let Ok(text) = std::fs::read_to_string(&p) {
            if let Ok(mut profile) = serde_json::from_str::<Profile>(&text) {
                profile.totp_secret = crate::secret::decrypt(&profile.totp_secret);
                if let Some(proxy) = profile.proxy.as_mut() {
                    proxy.url = crate::secret::decrypt_url(&proxy.url);
                }
                if let Some(d) = profile.dolphin.as_mut() {
                    d.cookies = crate::secret::decrypt(&d.cookies);
                }
                out.push(profile);
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Profiles whose `profile.json` does not parse, as `(id, error)`.
///
/// `list` skips these so one corrupt file cannot blank the whole UI, but a
/// profile that silently vanishes looks like data loss to the operator. Surface
/// them next to the good ones instead of hiding the failure.
pub fn broken(root: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir(root)) else { return out };
    for e in entries.flatten() {
        let path = e.path().join("profile.json");
        if !path.exists() {
            continue;
        }
        let err = match std::fs::read_to_string(&path) {
            Ok(text) => match serde_json::from_str::<Profile>(&text) {
                Ok(_) => continue,
                Err(e) => e.to_string(),
            },
            Err(e) => e.to_string(),
        };
        out.push((e.file_name().to_string_lossy().into_owned(), err));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

pub fn remove(root: &Path, id: &str) -> Result<(), String> {
    valid_id(id)?;
    let _g = guard();
    let d = dir(root).join(id);
    std::fs::remove_dir_all(&d).map_err(|e| format!("remove {}: {e}", d.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_that_escape_the_profiles_dir_are_refused() {
        let tmp = crate::test_dir("store-ids");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("profiles")).unwrap();
        for bad in [
            "", "..", ".", "../x", "a/b", "a\\b", "C:evil", "a\0b", " x", "x ", ".hidden", "p.",
            "CON", "nul", "COM1", "LPT9.txt", "a*b", "a?b", "a|b", "a\"b", "a<b", "a>b",
        ] {
            assert!(valid_id(bad).is_err(), "should reject {bad:?}");
            assert!(load(&tmp, bad).is_err());
            assert!(remove(&tmp, bad).is_err());
            assert!(taken(&tmp, bad));
        }
        std::fs::create_dir_all(tmp.join("profiles").join("..").join("outside")).unwrap();
        assert!(valid_id("p-1").is_ok());
        assert!(load(&tmp, "nope").is_err());
        assert!(!taken(&tmp, "fresh"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn roundtrip() {
        let tmp = crate::test_dir("store");
        let _ = std::fs::remove_dir_all(&tmp);
        let mut p = Profile::generate("roundtrip", "159.0.0.0");
        p.proxy = Some(crate::profile::Proxy { url: "http://u:p@1.2.3.4:8080".into() });
        save(&tmp, &p).unwrap();
        let back = load(&tmp, &p.id).unwrap();
        assert_eq!(back.seed, p.seed);
        assert_eq!(back.proxy.unwrap().url, "http://u:p@1.2.3.4:8080");
        if crate::secret::supported() {
            let raw = std::fs::read_to_string(path_for(&tmp, &p.id)).unwrap();
            assert!(!raw.contains("u:p@"), "profile proxy password in plaintext: {raw}");
        }
        assert_eq!(list(&tmp).len(), 1);
        remove(&tmp, &p.id).unwrap();
        assert!(list(&tmp).is_empty());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A manual device override (a renderer pinned without a PCI id) must
    /// survive a load: only files predating `max_touch_points` are migrated.
    #[test]
    fn load_keeps_manual_overrides_on_current_profiles() {
        let tmp = crate::test_dir("store-migrate");
        let _ = std::fs::remove_dir_all(&tmp);
        let mut p = Profile::generate("manual", "159.0.0.0");
        p.apply_field("webgl", "NVIDIA Corporation|ANGLE (NVIDIA, GTX 1050)").unwrap();
        p.apply_field("hw", "6").unwrap();
        save(&tmp, &p).unwrap();
        let back = load(&tmp, &p.id).unwrap();
        assert_eq!(back.webgl.renderer, "ANGLE (NVIDIA, GTX 1050)", "manual renderer kept");
        assert_eq!(back.hardware_concurrency, 6, "manual cores kept");
        assert!(back.device_overridden());
        // A legacy file without max_touch_points is still migrated.
        let raw = std::fs::read_to_string(path_for(&tmp, &p.id)).unwrap();
        let mut v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        v.as_object_mut().unwrap().remove("max_touch_points");
        std::fs::write(path_for(&tmp, &p.id), v.to_string()).unwrap();
        let migrated = load(&tmp, &p.id).unwrap();
        assert!(!migrated.device_overridden(), "legacy file re-derived from the seed");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A corrupt file must stay visible: `list` drops it (one bad file cannot
    /// blank the UI) and `broken` reports it, so the operator sees "damaged"
    /// instead of "my profile disappeared".
    #[test]
    fn corrupt_profile_is_reported_not_silently_dropped() {
        let tmp = crate::test_dir("store-broken");
        let _ = std::fs::remove_dir_all(&tmp);
        let good = Profile::generate("good", "159.0.0.0");
        save(&tmp, &good).unwrap();
        std::fs::create_dir_all(dir(&tmp).join("bent")).unwrap();
        std::fs::write(dir(&tmp).join("bent").join("profile.json"), "{ not json").unwrap();

        assert_eq!(list(&tmp).len(), 1, "list keeps working");
        let b = broken(&tmp);
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].0, "bent");
        assert!(!b[0].1.is_empty());
        // A damaged profile still holds cookies: its id must not be reissued to
        // a freshly generated fingerprint.
        assert!(taken(&tmp, "bent"));
        std::fs::create_dir_all(dir(&tmp).join("half-written")).unwrap();
        assert!(taken(&tmp, "half-written"));
        assert!(!taken(&tmp, "never-existed"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn write_atomic_replaces_and_leaves_no_temp() {
        let tmp = crate::test_dir("store-atomic");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let f = tmp.join("x.json");
        write_atomic(&f, b"one").unwrap();
        write_atomic(&f, b"two").unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "two");
        let leftovers: Vec<_> = std::fs::read_dir(&tmp).unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != "x.json")
            .collect();
        assert!(leftovers.is_empty(), "temp files left behind: {leftovers:?}");
        // A rename over a missing directory fails cleanly and leaves no temp.
        let bad = tmp.join("no-such-dir").join("y.json");
        assert!(write_atomic(&bad, b"z").is_err());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}

/// Clone a profile (fingerprint + settings, fresh data dir; cookies and local
/// storage deliberately stay behind). `name` empty means "<src> copy". Audits
/// the create; `via` appended to the audit detail when given ("via api").
pub fn duplicate(root: &Path, id: &str, name: &str, via: Option<&str>) -> Result<Profile, String> {
    let _g = guard();
    let src = read_profile(root, id)?.0;
    let name = {
        let n = name.trim();
        if n.is_empty() { format!("{} copy", src.name) } else { n.to_string() }
    };
    let mut p = src.clone();
    p.id = crate::profile::slug(&name);
    p.name = name;
    p.created_at = crate::proxies::now().to_string();
    p.start_url = "about:blank".into();
    // The extension folders are not copied with the fingerprint, so a clone that
    // kept the slugs would list extensions it does not have.
    p.extensions.clear();
    // A clone must not inherit the one-shot cookie jar meant for the original.
    if let Some(d) = p.dolphin.as_mut() {
        d.cookies.clear();
    }
    if taken(root, &p.id) {
        return Err(format!("id \"{}\" already taken", p.id));
    }
    save_unlocked(root, &p)?;
    let detail = match via {
        Some(v) => format!("clone of {id} {v}"),
        None => format!("clone of {id}"),
    };
    crate::audit::record(root, "create", &p.id, "ok", &detail);
    Ok(p)
}

/// Put a profile's device surfaces back to what its seed produces and audit it.
pub fn reset_fingerprint(root: &Path, id: &str, via: Option<&str>) -> Result<Profile, String> {
    let p = update(root, id, |p| {
        p.reset_device_fingerprint();
        Ok(p.clone())
    })?;
    let detail = match via {
        Some(v) => format!("device surfaces from seed {v}"),
        None => "device surfaces from seed".to_string(),
    };
    crate::audit::record(root, "fingerprint_reset", id, "ok", &detail);
    Ok(p)
}

#[cfg(test)]
mod rmw_tests {
    use super::*;

    /// Two handlers append to the same profile. Without the lock in `update`
    /// both read the old file and the second save drops the first tag.
    #[test]
    fn concurrent_updates_do_not_lose_edits() {
        let tmp = crate::test_dir("store-rmw");
        let _ = std::fs::remove_dir_all(&tmp);
        let p = Profile::generate("rmw", "159.0.0.0");
        create_new(&tmp, &p).unwrap();
        let mut handles = Vec::new();
        for i in 0..8 {
            let root = tmp.clone();
            let id = p.id.clone();
            handles.push(std::thread::spawn(move || {
                update(&root, &id, |p| {
                    p.tags.push(format!("t{i}"));
                    Ok(())
                })
                .unwrap();
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let back = load(&tmp, &p.id).unwrap();
        assert_eq!(back.tags.len(), 8, "lost edits: {:?}", back.tags);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Two concurrent creates with the same name: exactly one may own the id,
    /// and the other must not overwrite the first (nor take its data dir).
    #[test]
    fn concurrent_create_claims_the_id_once() {
        let tmp = crate::test_dir("store-create-race");
        let _ = std::fs::remove_dir_all(&tmp);
        let mut a = Profile::generate("race", "159.0.0.0");
        a.note = "first".into();
        let mut b = a.clone();
        b.note = "second".into();
        let (ra, rb) = std::thread::scope(|s| {
            let ta = s.spawn(|| create_new(&tmp, &a));
            let tb = s.spawn(|| create_new(&tmp, &b));
            (ta.join().unwrap(), tb.join().unwrap())
        });
        assert!(ra.is_ok() ^ rb.is_ok(), "both claims succeeded: {ra:?} / {rb:?}");
        let back = list(&tmp);
        assert_eq!(back.len(), 1);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A removed profile must not be silently recreated by a late save.
    #[test]
    fn update_on_removed_profile_fails_instead_of_resurrecting_it() {
        let tmp = crate::test_dir("store-removed");
        let _ = std::fs::remove_dir_all(&tmp);
        let p = Profile::generate("gone", "159.0.0.0");
        create_new(&tmp, &p).unwrap();
        remove(&tmp, &p.id).unwrap();
        assert!(update(&tmp, &p.id, |_| Ok(())).is_err());
        assert!(list(&tmp).is_empty());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
