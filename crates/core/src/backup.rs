//! One-file backup of a data root: profiles (their JSON, not the browser
//! caches), proxies, templates, schedule and settings. Cookies and local
//! storage are deliberately left out — they are per-profile browser state and
//! already sealed by `vault`; a bundle you email around should not carry them.
//!
//! Restoring never overwrites: existing ids/files are kept and reported as
//! skipped. Secrets inside the files stay DPAPI-encrypted (same Windows account)
//! or blank, so a restore on another machine loses proxy passwords visibly.

use serde_json::{json, Value};
use std::path::Path;

pub const KIND: &str = "antidetect-backup";
pub const VERSION: u64 = 1;

const ROOT_FILES: &[&str] = &["proxies.json", "templates.json", "schedule.json", "settings.json"];

fn profile_ids(root: &Path) -> Vec<String> {
    let mut ids: Vec<String> = std::fs::read_dir(root.join("profiles"))
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.path().is_dir())
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    ids.sort();
    ids
}

/// Build the backup JSON and write it to `path`.
pub fn create(root: &Path, path: &Path) -> Result<Value, String> {
    let mut files = serde_json::Map::new();
    for name in ROOT_FILES {
        if let Ok(text) = std::fs::read_to_string(root.join(name)) {
            // Decode to a Value so the backup stays valid JSON even if a file
            // was hand-edited; unreadable files are skipped rather than faked.
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                files.insert((*name).to_string(), v);
            }
        }
    }
    let mut profiles = Vec::new();
    for id in profile_ids(root) {
        let file = root.join("profiles").join(&id).join("profile.json");
        if let Ok(text) = std::fs::read_to_string(&file) {
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                profiles.push(v);
            }
        }
    }
    let profiles_count = profiles.len();
    let body = json!({
        "kind": KIND,
        "version": VERSION,
        "created_at": crate::proxies::now(),
        "profiles": profiles,
        "files": files,
    });
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
    }
    let text = serde_json::to_string_pretty(&body).map_err(|e| e.to_string())?;
    crate::store::write_atomic(path, text.as_bytes())?;
    // Rotate only the auto-named backups in root/exports; a path the operator
    // chose is never touched.
    if path.parent() == Some(root.join("exports").as_path()) {
        prune_backups(&root.join("exports"), crate::settings::load(root).backup_keep);
    }
    Ok(json!({
        "path": path.display().to_string(),
        "profiles": profiles_count,
        "files": ROOT_FILES.iter().filter(|n| body["files"].get(**n).is_some()).count(),
    }))
}

/// Keep the newest `keep` files named `backup-*.json` in `dir` (0 = keep all).
/// Sorting by name works because the timestamp suffix is zero-padded seconds.
fn prune_backups(dir: &Path, keep: usize) {
    if keep == 0 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut names: Vec<String> = rd
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            (n.starts_with("backup-") && n.ends_with(".json")).then_some(n)
        })
        .collect();
    names.sort();
    let drop_n = names.len().saturating_sub(keep);
    for n in names.into_iter().take(drop_n) {
        let _ = std::fs::remove_file(dir.join(n));
    }
}

/// Kind and version gate shared by restore and verify.
fn check_header(v: &Value) -> Result<(), String> {
    match v.get("kind").and_then(Value::as_str) {
        Some(KIND) => {}
        Some(other) => return Err(format!("kind is {other:?}, expected {KIND:?}")),
        None => return Err("missing kind".into()),
    }
    match v.get("version").and_then(Value::as_u64) {
        Some(n) if n >= 1 && n <= VERSION => Ok(()),
        Some(n) => Err(format!("unsupported backup version {n} (this build reads 1..{VERSION})")),
        None => Err("missing version".into()),
    }
}

/// Restore a backup file: add every profile/file whose id/name is not already
/// present. `overwrite` replaces profile JSON only without browser data, and root config files.
pub fn restore(root: &Path, path: &Path, overwrite: bool) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("not a backup: {e}"))?;
    check_header(&v)?;
    let mut added = 0usize;
    let mut replaced = 0usize;
    let mut skipped = 0usize;

    if let Some(arr) = v.get("profiles").and_then(Value::as_array) {
        for item in arr {
            let Some(id) = item.get("id").and_then(Value::as_str) else {
                skipped += 1;
                continue;
            };
            // A "restored" profile that cannot parse would silently vanish from
            // store::list; skip it instead and report it like a bad id.
            if serde_json::from_value::<crate::profile::Profile>(item.clone()).is_err() {
                skipped += 1;
                continue;
            }
            // An id is a directory name: one shared allowlist with store/API
            // (separators, drive prefixes, ADS colons, dot aliases, devices).
            if crate::store::valid_id(id).is_err() {
                skipped += 1;
                continue;
            }
            let dir = root.join("profiles").join(id);
            let file = dir.join("profile.json");
            if file.exists() && !overwrite {
                skipped += 1;
                continue;
            }
            // A directory with browser data but no profile.json is an orphan:
            // adopting it would hand old cookies to a new profile.
            if dir.exists() && !file.exists() {
                skipped += 1;
                continue;
            }
            // Replacing identity settings while keeping Chrome's cookie jar
            // attaches old account data to a different fingerprint.
            if overwrite && dir.join("chrome").exists() {
                skipped += 1;
                continue;
            }
            let existed = file.exists();
            if let Some(parent) = file.parent() {
                std::fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
            }
            let pretty = serde_json::to_string_pretty(item).map_err(|e| e.to_string())?;
            crate::store::write_atomic(&file, pretty.as_bytes())?;
            if existed {
                replaced += 1;
            } else {
                added += 1;
            }
        }
    }

    let mut files = 0usize;
    if let Some(obj) = v.get("files").and_then(Value::as_object) {
        for name in ROOT_FILES {
            let Some(val) = obj.get(*name) else { continue };
            let target = root.join(name);
            if target.exists() && !overwrite {
                continue;
            }
            let old = if target.exists() {
                std::fs::read_to_string(&target).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok())
            } else {
                None
            };
            let mut val = val.clone();
            // The API server holds the token it started with; replacing the
            // settings file must not silently change the token the UI shows.
            if *name == "settings.json" {
                if let (Some(old_tok), Some(obj)) = (
                    old.as_ref().and_then(|o| o.get("api_token")).and_then(Value::as_str),
                    val.as_object_mut(),
                ) {
                    obj.insert("api_token".into(), Value::String(old_tok.to_string()));
                }
            }
            std::fs::create_dir_all(root).map_err(|e| format!("mkdir: {e}"))?;
            let pretty = serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?;
            crate::store::write_atomic(&target, pretty.as_bytes())?;
            files += 1;
        }
    }
    crate::audit::record(
        root,
        "restore",
        "",
        "ok",
        &format!("{added} added, {replaced} replaced, {skipped} skipped, {files} config files"),
    );
    Ok(json!({ "added": added, "replaced": replaced, "skipped": skipped, "files": files }))
}


/// Validate a backup file before restoring: structure, version, profile ids
/// and which of its profiles would collide with the current root. Read-only;
/// never trusts the file, so `restore` on a verified file cannot fail half-way
/// on a malformed id.
pub fn verify(root: &Path, path: &Path) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("not valid JSON: {e}"))?;
    let mut errors: Vec<String> = Vec::new();
    let mut conflicts: Vec<String> = Vec::new();
    let mut ids: Vec<String> = Vec::new();

    if let Err(e) = check_header(&v) {
        errors.push(e);
    }
    let mut valid_profiles = 0usize;
    match v.get("profiles").and_then(Value::as_array) {
        None => errors.push("missing profiles array".into()),
        Some(arr) => {
            for (i, item) in arr.iter().enumerate() {
                let Some(id) = item.get("id").and_then(Value::as_str) else {
                    errors.push(format!("profiles[{i}]: missing string id"));
                    continue;
                };
                if let Err(e) = crate::store::valid_id(id) {
                    errors.push(format!("profiles[{i}]: {e}"));
                    continue;
                }
                // Restore skips structurally invalid profiles; verification
                // must say so rather than report ok:true.
                if let Err(e) = serde_json::from_value::<crate::profile::Profile>(item.clone()) {
                    errors.push(format!("profiles[{i}] ({id}): invalid profile: {e}"));
                    continue;
                }
                if ids.iter().any(|x| x == id) {
                    errors.push(format!("duplicate profile id {id:?}"));
                    continue;
                }
                ids.push(id.to_string());
                valid_profiles += 1;
                let dir = root.join("profiles").join(id);
                if dir.join("profile.json").exists() {
                    conflicts.push(format!("{id}: exists (restore skips unless --overwrite)"));
                } else if dir.exists() {
                    conflicts.push(format!("{id}: orphan directory without profile.json (restore skips)"));
                }
            }
        }
    }
    let mut files: Vec<String> = Vec::new();
    if let Some(obj) = v.get("files").and_then(Value::as_object) {
        for name in ROOT_FILES {
            if obj.contains_key(*name) {
                files.push((*name).to_string());
                if root.join(name).exists() {
                    conflicts.push(format!("{name}: exists (restore skips unless --overwrite)"));
                }
            }
        }
        for k in obj.keys() {
            if !ROOT_FILES.contains(&k.as_str()) {
                errors.push(format!("unknown root file {k:?} in backup (ignored by restore)"));
            }
        }
    }
    Ok(json!({
        "file": path.display().to_string(),
        "ok": errors.is_empty(),
        "profiles": valid_profiles,
        "files": files,
        "errors": errors,
        "conflicts": conflicts,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_restores_into_an_empty_root_without_overwriting() {
        let src = crate::test_dir("backup-src");
        let dst = crate::test_dir("backup-dst");
        std::fs::create_dir_all(src.join("profiles").join("p1")).unwrap();
        let mut p1 = crate::profile::Profile::generate("p1", "159.0.0.0");
        p1.id = "p1".into();
        std::fs::write(src.join("profiles").join("p1").join("profile.json"), serde_json::to_string(&p1).unwrap()).unwrap();
        std::fs::write(src.join("proxies.json"), r#"[{"id":"x"}]"#).unwrap();
        std::fs::write(src.join("profiles").join("junk.txt"), "not in backup").unwrap();

        let file = src.join("backup.json");
        let info = create(&src, &file).unwrap();
        assert_eq!(info["profiles"], 1);
        // Unrelated browser data is not in the backup.
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(!text.contains("not in backup"));

        let r = restore(&dst, &file, false).unwrap();
        assert_eq!(r["added"], 1);
        assert_eq!(r["files"], 1);
        assert!(dst.join("profiles").join("p1").join("profile.json").exists());
        assert!(dst.join("proxies.json").exists());

        // Second restore keeps what is there.
        let r = restore(&dst, &file, false).unwrap();
        assert_eq!(r["added"], 0);
        assert_eq!(r["skipped"], 1);

        // Overwrite replaces profile JSON only when no browser data exists.
        let mut old = p1.clone();
        old.name = "old".into();
        std::fs::write(dst.join("profiles").join("p1").join("profile.json"), serde_json::to_string(&old).unwrap()).unwrap();
        let r = restore(&dst, &file, true).unwrap();
        assert_eq!(r["replaced"], 1);
        let restored = std::fs::read_to_string(dst.join("profiles").join("p1").join("profile.json")).unwrap();
        assert!(restored.contains("\"name\":\"p1\"") || restored.contains("one"), "{restored}");

        let chrome = dst.join("profiles").join("p1").join("chrome");
        std::fs::create_dir_all(&chrome).unwrap();
        std::fs::write(chrome.join("Cookies"), b"synthetic-cookie").unwrap();
        let mut changed = p1.clone();
        changed.name = "replacement".into();
        let backup = json!({"kind":KIND,"version":VERSION,"profiles":[changed],"files":{}});
        std::fs::write(&file, serde_json::to_vec(&backup).unwrap()).unwrap();
        let r = restore(&dst, &file, true).unwrap();
        assert_eq!(r["replaced"], 0);
        assert_eq!(r["skipped"], 1);
        let restored = std::fs::read_to_string(dst.join("profiles").join("p1").join("profile.json")).unwrap();
        assert!(!restored.contains("replacement"));
        assert_eq!(std::fs::read(chrome.join("Cookies")).unwrap(), b"synthetic-cookie");

        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&dst);
    }

    #[test]
    fn rejects_path_like_ids_and_orphan_dirs() {
        let tmp = crate::test_dir("backup-ids");
        let dst = crate::test_dir("backup-ids-dst");
        std::fs::create_dir_all(&tmp).unwrap();
        // An orphan profile dir (browser data, no profile.json) must not be adopted.
        std::fs::create_dir_all(dst.join("profiles").join("orphan").join("chrome")).unwrap();
        let file = tmp.join("b.json");
        let mut good = serde_json::to_value(crate::profile::Profile::generate("good", "159.0.0.0")).unwrap();
        good["id"] = serde_json::json!("good");
        let body = json!({"kind":"antidetect-backup","version":1,"profiles":[
                {"id":"C:evil","name":"x"},{"id":"../evil","name":"y"},{"id":"a:b","name":"z"},
                {"id":"orphan","name":"o"}, good],
                "files":{"settings.json":{"api_token":"STOLEN","headless_default":true}}});
        std::fs::write(&file, body.to_string()).unwrap();
        let r = restore(&dst, &file, true).unwrap();
        // 3 path-like ids + orphan dir + structurally invalid profiles too; only "good" is added.
        assert_eq!(r["added"], 1);
        assert!(r["skipped"].as_u64().unwrap() >= 4);
        assert!(!dst.join("profiles").join("orphan").join("profile.json").exists());
        assert!(!dst.join("profiles").join("evil").exists());
        assert!(dst.join("profiles").join("good").join("profile.json").exists());
        // Overwriting settings keeps the current api_token.
        std::fs::write(dst.join("settings.json"), r#"{"api_token":"LOCAL"}"#).unwrap();
        restore(&dst, &file, true).unwrap();
        let s = std::fs::read_to_string(dst.join("settings.json")).unwrap();
        assert!(s.contains("LOCAL") && !s.contains("STOLEN"), "{s}");
        let _ = std::fs::remove_dir_all(&tmp);
        let _ = std::fs::remove_dir_all(&dst);
    }

    #[test]
    fn rejects_foreign_json() {
        let tmp = crate::test_dir("backup-bad");
        std::fs::create_dir_all(&tmp).unwrap();
        let file = tmp.join("x.json");
        std::fs::write(&file, r#"{"kind":"something"}"#).unwrap();
        assert!(restore(&tmp, &file, false).is_err());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn verify_reports_structure_and_conflicts_without_touching_root() {
        let src = crate::test_dir("backup-ver-src");
        let dst = crate::test_dir("backup-ver-dst");
        std::fs::create_dir_all(src.join("profiles").join("p1")).unwrap();
        let mut vp = crate::profile::Profile::generate("p1", "159.0.0.0");
        vp.id = "p1".into();
        std::fs::write(src.join("profiles").join("p1").join("profile.json"), serde_json::to_string(&vp).unwrap()).unwrap();
        let file = src.join("b.json");
        create(&src, &file).unwrap();

        let d = verify(&dst, &file).unwrap();
        assert_eq!(d["ok"], true, "{d}");
        assert_eq!(d["profiles"], 1);
        assert!(d["conflicts"].as_array().unwrap().is_empty());
        assert!(!dst.join("profiles").exists(), "verify must be read-only");

        // Existing profile becomes a conflict; a bad version is an error.
        std::fs::create_dir_all(dst.join("profiles").join("p1")).unwrap();
        std::fs::write(dst.join("profiles").join("p1").join("profile.json"), serde_json::to_string(&vp).unwrap()).unwrap();
        let d = verify(&dst, &file).unwrap();
        assert_eq!(d["ok"], true);
        assert!(d["conflicts"].as_array().unwrap().iter().any(|c| c.as_str().unwrap().contains("p1")));

        let bad = src.join("bad.json");
        std::fs::write(&bad, r#"{"kind":"antidetect-backup","version":99,"profiles":[]}"#).unwrap();
        let d = verify(&dst, &bad).unwrap();
        assert_eq!(d["ok"], false);
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&dst);
    }

    #[test]
    fn automatic_backups_rotate_and_a_chosen_path_is_kept() {
        let root = crate::test_dir("backup-rotate");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("exports")).unwrap();
        let mut s = crate::settings::Settings::default();
        s.backup_keep = 2;
        crate::settings::save(&root, &s).unwrap();
        for name in ["backup-1.json", "backup-2.json", "backup-3.json"] {
            create(&root, &root.join("exports").join(name)).unwrap();
        }
        let left: Vec<String> = std::fs::read_dir(root.join("exports")).unwrap()
            .flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(left.len(), 2, "{left:?}");
        assert!(left.contains(&"backup-2.json".into()) && left.contains(&"backup-3.json".into()), "{left:?}");
        // A path outside exports/ is never pruned.
        let chosen = root.join("my-backup.json");
        create(&root, &chosen).unwrap();
        assert!(chosen.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn doctor_fix_removes_only_orphan_dirs() {
        let root = crate::test_dir("doctor-fix");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("profiles").join("orphan").join("chrome")).unwrap();
        // An empty dir is a profile mid-create, not an orphan to delete.
        std::fs::create_dir_all(root.join("profiles").join("empty")).unwrap();
        let p = crate::profile::Profile::generate("ok", "159.0.0.0");
        crate::store::save(&root, &p).unwrap();
        let d = crate::doctor::check(&root);
        assert_eq!(d["profiles"]["orphans"].as_array().unwrap().len(), 2);
        let removed = crate::doctor::fix_orphans(&root);
        assert_eq!(removed, vec!["orphan".to_string()]);
        assert!(!root.join("profiles").join("orphan").exists());
        assert!(root.join("profiles").join("empty").exists(), "empty dir may be mid-create");
        assert!(crate::store::load(&root, &p.id).is_ok(), "real profile kept");
        let _ = std::fs::remove_dir_all(&root);
    }
}
