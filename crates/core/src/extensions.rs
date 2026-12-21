//! Per-profile unpacked Chrome extensions.
//!
//! Extensions live *inside* the profile folder (`profiles/<id>/extensions/<slug>/`),
//! so `store::remove` deletes them with the profile and moving the folder moves
//! them too. `profile.json` keeps only the slugs: an absolute path would go stale
//! the moment the data root moves.

use crate::profile::{slug, Profile};
use serde::Serialize;
use serde_json::Value;
use std::path::{Path, PathBuf};

/// `<root>/profiles/<id>/extensions`. An invalid id never reaches `profiles/`
/// as a path segment: it collapses to a fixed placeholder folder (the public
/// entry points already refuse it through `store::load`).
pub fn dir(root: &Path, profile_id: &str) -> PathBuf {
    let id = if crate::store::valid_id(profile_id).is_ok() { profile_id } else { "invalid-id" };
    root.join("profiles").join(id).join("extensions")
}

/// A launch's user-data dir is `<...>/profiles/<id>/chrome`, so the extension
/// folder sits right next to it — no extra field has to travel through `chrome_args`.
pub fn beside_user_data(user_data: &Path) -> PathBuf {
    match user_data.parent() {
        Some(p) => p.join("extensions"),
        None => user_data.join("extensions"),
    }
}

/// A slug is only ever a folder name this module created. A hand-edited or
/// imported `profile.json` could carry `"../../.."`, and every path here is
/// built from the slug — so anything that does not survive the round trip
/// through `slug()` is refused rather than resolved.
pub fn safe_slug(s: &str) -> bool {
    !s.is_empty() && slug(s) == s
}

/// Absolute extension directories to pass on the command line, in profile order,
/// skipping slugs whose folder is gone (a hand-edited profile.json) and any
/// path containing a comma, which Chrome would treat as a list separator.
pub fn launch_dirs(p: &Profile, user_data: &Path) -> Vec<PathBuf> {
    let base = beside_user_data(user_data);
    p.extensions
        .iter()
        .filter(|s| safe_slug(s))
        .map(|s| base.join(s))
        .filter(|d| d.join("manifest.json").exists())
        .filter(|d| {
            let ok = !d.display().to_string().contains(',');
            if !ok {
                crate::launch::trace(&format!("skipping extension with a comma in its path: {}", d.display()));
            }
            ok
        })
        .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct Extension {
    pub slug: String,
    pub name: String,
    pub version: String,
    pub path: String,
}

struct Manifest {
    name: String,
    version: String,
}

fn read_manifest(dir_path: &Path) -> Result<Manifest, String> {
    let path = dir_path.join("manifest.json");
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("{}: {e} — an unpacked extension needs a manifest.json", path.display()))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("{}: not JSON: {e}", path.display()))?;
    let mv = v.get("manifest_version").and_then(|x| {
        x.as_u64()
            .or_else(|| x.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
    });
    match mv {
        // Chrome 159 refuses MV2 outright, so accepting it here would report
        // "added" for an extension the browser then silently drops.
        Some(3) => {}
        Some(2) => return Err(format!("{}: manifest_version 2 (MV2) is no longer loadable by this engine — port it to MV3", path.display())),
        Some(n) => return Err(format!("manifest_version {n} is not supported (only 3)")),
        None => return Err(format!("{}: no manifest_version", path.display())),
    }
    let name = v
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{}: empty or missing name", path.display()))?
        .to_string();
    // Also mandatory, and an empty one makes Chrome skip the extension.
    let version = v
        .get("version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{}: empty or missing version", path.display()))?
        .to_string();
    Ok(Manifest { name, version })
}

/// Everything installed on a profile, name/version read back from each manifest.
pub fn list(root: &Path, profile_id: &str) -> Result<Vec<Extension>, String> {
    let p = crate::store::load(root, profile_id)?;
    let base = dir(root, profile_id);
    Ok(p.extensions
        .iter()
        .filter(|s| safe_slug(s))
        .map(|s| {
            let d = base.join(s);
            match read_manifest(&d) {
                Ok(m) => Extension {
                    slug: s.clone(),
                    name: m.name,
                    version: m.version,
                    path: d.display().to_string(),
                },
                // A slug whose folder is gone still shows, so the operator can remove it.
                Err(_) => Extension {
                    slug: s.clone(),
                    name: s.clone(),
                    version: String::new(),
                    path: d.display().to_string(),
                },
            }
        })
        .collect())
}

/// Install an unpacked extension directory. Archive support: see the error text.
pub fn add(root: &Path, profile_id: &str, src: &str) -> Result<Extension, String> {
    // Loaded first on purpose: installing into a profile that does not exist
    // would create a stray `profiles/<id>/extensions` folder.
    let p = crate::store::load(root, profile_id)?;
    let src = PathBuf::from(src.trim());
    if src.as_os_str().is_empty() {
        return Err("extension path is empty".into());
    }
    if !src.exists() {
        return Err(format!("{}: no such file or directory", src.display()));
    }
    if src.is_file() {
        return Err(format!(
            "{}: zip/crx пока не поддержан — распакуйте архив и укажите каталог",
            src.display()
        ));
    }
    // Validated before anything is copied, so a bad manifest writes nothing.
    let man = read_manifest(&src)?;

    let ext_root = dir(root, profile_id);
    // Refuse to copy a folder into itself: the staging dir lives under
    // `ext_root`, so `read_dir(src)` would descend into the copy it is writing.
    let src_abs = src.canonicalize().map_err(|e| format!("{}: {e}", src.display()))?;
    // The staging dir is `ext_root/.tmp-*`, so the copy would read its own
    // output if the source contains it. Only that case is refused.
    let ext_abs = ext_root.canonicalize().unwrap_or_else(|_| ext_root.clone());
    if ext_abs.starts_with(&src_abs) {
        return Err(format!(
            "{} contains this profile's extensions folder — pick the extension folder itself",
            src.display()
        ));
    }
    std::fs::create_dir_all(&ext_root).map_err(|e| format!("mkdir {}: {e}", ext_root.display()))?;

    // Staging leftovers from a killed install; harmless but they pile up.
    if let Ok(entries) = std::fs::read_dir(&ext_root) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with(".tmp-") || name.starts_with(".old-") {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }

    // Re-adding an extension with the same manifest name replaces it in place;
    // a different extension that merely slugs the same gets a hash suffix.
    let mut target_slug: Option<String> = None;
    if let Ok(entries) = std::fs::read_dir(&ext_root) {
        for e in entries.flatten() {
            let d = e.path();
            if !d.is_dir() {
                continue;
            }
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with(".tmp-") || name.starts_with(".old-") {
                continue;
            }
            if read_manifest(&d).map(|m| m.name == man.name).unwrap_or(false) {
                target_slug = Some(name);
            }
        }
    }
    let slug = match target_slug {
        Some(s) => s,
        None => {
            let base = slug(&man.name);
            if ext_root.join(&base).exists() {
                format!("{base}-{:06x}", short_hash(src.to_string_lossy().as_ref()))
            } else {
                base
            }
        }
    };

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = ext_root.join(format!(".tmp-{}-{stamp}", std::process::id()));
    let cleanup = |tmp: &Path| {
        let _ = std::fs::remove_dir_all(tmp);
    };
    if let Err(e) = crate::store::copy_tree(&src, &tmp) {
        cleanup(&tmp);
        return Err(e);
    }
    // The staged copy is what gets recorded; a truncated copy must not be.
    if let Err(e) = read_manifest(&tmp) {
        cleanup(&tmp);
        return Err(e);
    }
    // Recorded before the swap, not after: if the profile write fails the disk
    // is still untouched, so there is no folder nobody knows about. A swap
    // failure then rolls the entry back out.
    let newly_added = !p.extensions.iter().any(|s| *s == slug);
    if newly_added {
        // Recorded under the store lock: a concurrent edit saved while the
        // copy was being staged must not be overwritten by our stale copy.
        if let Err(e) = crate::store::update(root, profile_id, |q| {
            if !q.extensions.iter().any(|s| *s == slug) {
                q.extensions.push(slug.clone());
            }
            Ok(())
        }) {
            return Err(format!("record in profile.json: {e}"));
        }
    }

    let final_dir = ext_root.join(&slug);
    let mut parked: Option<PathBuf> = None;
    let fail = |why: String| {
        if newly_added {
            let _ = crate::store::update(root, profile_id, |q| {
                q.extensions.retain(|s| *s != slug);
                Ok(())
            });
        }
        why
    };
    if final_dir.exists() {
        let old = ext_root.join(format!(".old-{}-{stamp}", std::process::id()));
        // Park instead of delete: if the move below fails the old version survives.
        if let Err(e) = std::fs::rename(&final_dir, &old) {
            cleanup(&tmp);
            return Err(fail(format!("replace {}: {e}", final_dir.display())));
        }
        parked = Some(old);
    }
    if let Err(e) = std::fs::rename(&tmp, &final_dir) {
        cleanup(&tmp);
        if let Some(old) = &parked {
            let _ = std::fs::rename(old, &final_dir);
        }
        return Err(fail(format!("move into place {}: {e}", final_dir.display())));
    }
    if let Some(old) = &parked {
        let _ = std::fs::remove_dir_all(old);
    }

    Ok(Extension {
        slug,
        name: man.name,
        version: man.version,
        path: final_dir.display().to_string(),
    })
}

/// One profile's outcome from `add_group`: a bad profile must not stop the rest.
#[derive(Debug, Clone, Serialize)]
pub struct GroupResult {
    pub profile: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension: Option<Extension>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Install the same unpacked extension into every profile that has `group`.
/// Keeps going past a failed profile and reports each outcome; fails up front
/// only when there is nothing to apply to.
pub fn add_group(root: &Path, group: &str, src: &str) -> Result<Vec<GroupResult>, String> {
    let group = group.trim();
    if group.is_empty() {
        return Err("group is empty".into());
    }
    let members: Vec<String> = crate::store::list(root)
        .into_iter()
        .filter(|p| p.group == group)
        .map(|p| p.id)
        .collect();
    if members.is_empty() {
        return Err(format!("no profiles in group '{group}'"));
    }
    Ok(members
        .into_iter()
        .map(|id| match add(root, &id, src) {
            Ok(x) => GroupResult { profile: id, ok: true, extension: Some(x), error: None },
            Err(e) => GroupResult { profile: id, ok: false, extension: None, error: Some(e) },
        })
        .collect())
}

/// Remove one extension from every profile in `group`, same per-profile outcome shape.
pub fn remove_group(root: &Path, group: &str, name_or_slug: &str) -> Result<Vec<GroupResult>, String> {
    let group = group.trim();
    if group.is_empty() {
        return Err("group is empty".into());
    }
    let members: Vec<String> = crate::store::list(root)
        .into_iter()
        .filter(|p| p.group == group)
        .map(|p| p.id)
        .collect();
    if members.is_empty() {
        return Err(format!("no profiles in group '{group}'"));
    }
    let want = name_or_slug.trim();
    let mut out = Vec::new();
    for id in members {
        let has = list(root, &id)
            .map(|xs| xs.iter().any(|x| x.slug == want || x.name == want || slug(&x.name) == slug(want)))
            .unwrap_or(false);
        if !has {
            // Report the miss instead of silently dropping the member: a
            // caller seeing an empty list cannot tell "not installed" from
            // "nothing to do".
            out.push(GroupResult {
                profile: id,
                ok: false,
                extension: None,
                error: Some(format!("extension '{want}' is not installed in this profile")),
            });
            continue;
        }
        out.push(match remove(root, &id, name_or_slug) {
            Ok(()) => GroupResult { profile: id, ok: true, extension: None, error: None },
            Err(e) => GroupResult { profile: id, ok: false, extension: None, error: Some(e) },
        });
    }
    Ok(out)
}

/// Remove by slug, or by the manifest `name` the UI shows.
pub fn remove(root: &Path, profile_id: &str, name_or_slug: &str) -> Result<(), String> {
    let p = crate::store::load(root, profile_id)?;
    let want = name_or_slug.trim();
    if want.is_empty() {
        return Err("extension name is empty".into());
    }
    let base = dir(root, profile_id);
    let hit = p.extensions.iter().find(|s| {
        safe_slug(s)
            && (s.as_str() == want
                || s.eq_ignore_ascii_case(want)
                || read_manifest(&base.join(s))
                    .map(|m| m.name == want || slug(&m.name) == slug(want))
                    .unwrap_or(false))
    });
    let Some(slug) = hit.cloned() else {
        let have = if p.extensions.is_empty() {
            "none installed".to_string()
        } else {
            p.extensions.join(", ")
        };
        return Err(format!("no extension '{want}' on profile {profile_id} (have: {have})"));
    };
    let d = base.join(&slug);
    if d.exists() {
        std::fs::remove_dir_all(&d).map_err(|e| format!("remove {}: {e}", d.display()))?;
    }
    crate::store::update(root, profile_id, |q| {
        q.extensions.retain(|s| *s != slug);
        Ok(())
    })?;
    Ok(())
}

fn short_hash(s: &str) -> u64 {
    crate::profile::hash_str(s) & 0xFF_FFFF
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_root(tag: &str) -> PathBuf {
        let d = crate::test_dir(tag);
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn make_ext(dir: &Path, name: &str, version: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join("manifest.json"),
            format!(r#"{{"manifest_version":3,"name":"{name}","version":"{version}","action":{{}}}}"#),
        )
        .unwrap();
        std::fs::write(dir.join("background.js"), "// probe").unwrap();
    }

    /// (c) a manifest directory lands under the profile folder and is recorded.
    #[test]
    fn add_copies_a_directory_and_records_the_slug() {
        let root = tmp_root("ext-add");
        let p = Profile::generate("exthost", "159.0.0.0");
        crate::store::save(&root, &p).unwrap();
        let src = root.join("src-ext");
        make_ext(&src, "My Probe", "1.2");

        let got = add(&root, &p.id, &src.display().to_string()).unwrap();
        assert_eq!(got.slug, "my-probe");
        assert_eq!(got.name, "My Probe");
        assert_eq!(got.version, "1.2");
        let dest = dir(&root, &p.id).join("my-probe");
        assert!(dest.join("manifest.json").exists());
        assert!(dest.join("background.js").exists(), "files copied recursively");

        let back = crate::store::load(&root, &p.id).unwrap();
        assert_eq!(back.extensions, vec!["my-probe".to_string()]);
        // Nothing staged is left behind.
        let leftovers: Vec<String> = std::fs::read_dir(dir(&root, &p.id))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with('.'))
            .collect();
        assert!(leftovers.is_empty(), "temp dirs left: {leftovers:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// (d) a directory without manifest.json is refused before anything is written.
    #[test]
    fn add_without_a_manifest_changes_nothing() {
        let root = tmp_root("ext-bad");
        let p = Profile::generate("exthost2", "159.0.0.0");
        crate::store::save(&root, &p).unwrap();
        let before: Vec<_> = std::fs::read_dir(root.join("profiles").join(&p.id))
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        let src = root.join("not-an-ext");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("readme.txt"), "nope").unwrap();

        let err = add(&root, &p.id, &src.display().to_string()).unwrap_err();
        assert!(err.contains("manifest.json"), "{err}");
        let after: Vec<_> = std::fs::read_dir(root.join("profiles").join(&p.id))
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(before.len(), after.len(), "profile folder must not change");
        assert_eq!(crate::store::load(&root, &p.id).unwrap().extensions.len(), 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A manifest with no name / a bogus version is refused too.
    #[test]
    fn add_rejects_a_broken_manifest() {
        let root = tmp_root("ext-broken-manifest");
        let p = Profile::generate("exthost3", "159.0.0.0");
        crate::store::save(&root, &p).unwrap();
        let src = root.join("bad");
        std::fs::create_dir_all(&src).unwrap();
        for (i, body) in [
            r#"{"manifest_version":3,"name":""}"#,
            r#"{"manifest_version":1,"name":"Old","version":"1"}"#,
            // MV2 is refused by Chrome 159 itself; accepting it would lie.
            r#"{"manifest_version":2,"name":"Legacy","version":"1"}"#,
            r#"{"name":"NoVersion"}"#,
            // Chrome silently skips an extension with an empty version.
            r#"{"manifest_version":3,"name":"EmptyVersion","version":""}"#,
            "not json",
        ]
        .iter()
        .enumerate()
        {
            std::fs::write(src.join("manifest.json"), body).unwrap();
            assert!(add(&root, &p.id, &src.display().to_string()).is_err(), "case {i} must fail");
        }
        assert!(!dir(&root, &p.id).exists(), "no extension dir on failure");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A slug is a folder name we created, so anything that would escape the
    /// extensions folder (an imported `profile.json` can say `../..`) is not a
    /// slug and must never become a path.
    #[test]
    fn unsafe_slugs_never_become_paths() {
        for bad in ["../../..", "..", "a/b", "a\\b", "", "/abs"] {
            assert!(!safe_slug(bad), "{bad:?} must not pass as a slug");
        }
        for good in ["header-probe", "my-probe-00ab12"] {
            assert!(safe_slug(good), "{good:?} is a slug");
        }

        let root = tmp_root("ext-unsafe-slug");
        let mut p = Profile::generate("exthost5", "159.0.0.0");
        p.extensions = vec!["../../..".to_string()];
        crate::store::save(&root, &p).unwrap();
        let outside = root.join("escape-me");
        std::fs::create_dir_all(&outside).unwrap();
        assert!(remove(&root, &p.id, "../../..").is_err(), "removal must refuse an escape");
        assert!(outside.exists(), "nothing outside the profile may be touched");
        assert!(launch_dirs(&p, &root.join("profiles").join(&p.id)).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// (e) remove deletes the folder and the slug; re-adding replaces in place.
    #[test]
    fn remove_deletes_the_folder_and_the_slug() {
        let root = tmp_root("ext-remove");
        let p = Profile::generate("exthost4", "159.0.0.0");
        crate::store::save(&root, &p).unwrap();
        let src = root.join("src-ext");
        make_ext(&src, "Remove Me", "0.1");
        add(&root, &p.id, &src.display().to_string()).unwrap();

        // By the human name the UI shows.
        remove(&root, &p.id, "Remove Me").unwrap();
        assert!(!dir(&root, &p.id).join("remove-me").exists());
        assert!(crate::store::load(&root, &p.id).unwrap().extensions.is_empty());

        // Re-add, then remove by slug.
        add(&root, &p.id, &src.display().to_string()).unwrap();
        remove(&root, &p.id, "remove-me").unwrap();
        assert!(crate::store::load(&root, &p.id).unwrap().extensions.is_empty());
        assert!(remove(&root, &p.id, "remove-me").is_err(), "second remove must complain");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Group add hits every member of the group and nobody outside it; a group
    /// with no members is an error rather than a silent no-op.
    #[test]
    fn group_add_and_remove_touch_only_members() {
        let root = tmp_root("ext-group");
        let mut a = Profile::generate("extgrp-a", "159.0.0.0");
        a.group = "Team".into();
        let mut b = Profile::generate("extgrp-b", "159.0.0.0");
        b.group = "Team".into();
        let mut c = Profile::generate("extgrp-c", "159.0.0.0");
        c.group = "Other".into();
        for p in [&a, &b, &c] {
            crate::store::save(&root, p).unwrap();
        }
        let src = root.join("src-ext");
        make_ext(&src, "Group Probe", "1.0");

        let r = add_group(&root, "Team", &src.display().to_string()).unwrap();
        assert_eq!(r.len(), 2);
        assert!(r.iter().all(|x| x.ok), "{r:?}");
        assert!(crate::store::load(&root, &a.id).unwrap().extensions.contains(&"group-probe".into()));
        assert!(crate::store::load(&root, &b.id).unwrap().extensions.contains(&"group-probe".into()));
        assert!(crate::store::load(&root, &c.id).unwrap().extensions.is_empty());

        let gone = remove_group(&root, "Team", "Group Probe").unwrap();
        assert_eq!(gone.len(), 2);
        assert!(gone.iter().all(|x| x.ok), "{gone:?}");
        assert!(crate::store::load(&root, &a.id).unwrap().extensions.is_empty());
        assert!(add_group(&root, "Nope", &src.display().to_string()).is_err());

        // Removing something nobody has still reports every group member with
        // ok=false rather than an empty "success".
        let miss = remove_group(&root, "Team", "Group Probe").unwrap();
        assert_eq!(miss.len(), 2);
        assert!(miss.iter().all(|x| !x.ok && x.error.is_some()), "{miss:?}");
        let _ = std::fs::remove_dir_all(&root);
    }
}
