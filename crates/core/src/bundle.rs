//! Portable bundle of profiles and proxies (one JSON file, `kind:
//! antidetect-bundle`). Shared by the GUI commands, the CLI and the API so the
//! redaction and conflict rules cannot drift between the three frontends.

use crate::profile::Profile;
use crate::{proxies, store};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// Export every profile and proxy. Proxy passwords and inline profile proxy
/// credentials are stripped unless `secrets` is set — the common path is
/// "attach to a support ticket", and that file must not leak credentials.
pub fn export(root: &Path, path: Option<PathBuf>, secrets: bool) -> Result<String, String> {
    let path = match path {
        Some(p) => p,
        None => {
            let dir = root.join("exports");
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            dir.join(format!("bundle-{}.json", proxies::now()))
        }
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut list = proxies::list(root);
    let mut profiles = store::list(root);
    if !secrets {
        for spec in &mut list {
            spec.pass.clear();
        }
        // Profiles created before the proxy library — and CLI-made ones — carry
        // their credentials inline in `proxy.url`. `Display` redacts them.
        for p in &mut profiles {
            if let Some(proxy) = p.proxy.as_mut() {
                proxy.url = proxy.to_string();
            }
            p.totp_secret.clear();
            if let Some(d) = p.dolphin.as_mut() {
                d.cookies.clear();
            }
        }
    }
    let body = json!({
        "kind": "antidetect-bundle",
        "version": 1,
        "secrets": secrets,
        "profiles": profiles,
        "proxies": list,
    });
    let text = serde_json::to_string_pretty(&body).map_err(|e| e.to_string())?;
    crate::store::write_atomic(&path, text.as_bytes())?;
    Ok(path.display().to_string())
}

/// Import a bundle. Existing ids are kept, not overwritten — silently replacing
/// a profile someone is logged into is worse than a duplicate.
pub fn import(root: &Path, path: &Path) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("not a bundle: {e}"))?;
    if v.get("kind").and_then(Value::as_str) != Some("antidetect-bundle") {
        return Err("not a bundle: missing kind=antidetect-bundle".into());
    }
    let mut added = 0;
    let mut skipped = 0;
    // A skipped proxy (same id or same endpoint already on this machine) still
    // has to translate the profile's `proxy_id` to whatever local proxy is the
    // same one — otherwise the imported profile points at nothing.
    let mut proxy_map: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    if let Some(arr) = v.get("proxies").and_then(Value::as_array) {
        for item in arr {
            match serde_json::from_value::<proxies::ProxySpec>(item.clone()) {
                Ok(spec) => {
                    let old_id = spec.id.clone();
                    if proxies::get(root, &old_id).is_some() {
                        proxy_map.insert(old_id.clone(), old_id);
                        skipped += 1;
                    } else if let Some(local) = proxies::duplicate_of(root, &spec, None) {
                        proxy_map.insert(old_id, local);
                        skipped += 1;
                    } else {
                        let saved = proxies::upsert(root, spec)?;
                        proxy_map.insert(old_id, saved.id);
                    }
                }
                // An unreadable item is skipped like a duplicate profile: counted,
                // not silently dropped.
                _ => skipped += 1,
            }
        }
    }
    let mut stripped = 0;
    if let Some(arr) = v.get("profiles").and_then(Value::as_array) {
        for item in arr {
            match serde_json::from_value::<Profile>(item.clone()) {
                Ok(mut p) if !store::taken(root, &p.id) => {
                    if let Some(old) = p.proxy_id.take() {
                        if let Some(local) = proxy_map.get(&old) {
                            p.proxy_id = Some(local.clone());
                        } else if proxies::get(root, &old).is_some() {
                            p.proxy_id = Some(old);
                        }
                        // else: the bundle referred to a proxy it did not carry.
                    }
                    // A safe export replaces inline credentials with `***`;
                    // importing that literally would leave an unusable proxy.
                    if p.proxy.as_ref().is_some_and(|x| x.url.contains("***@")) {
                        p.proxy = None;
                        stripped += 1;
                    }
                    // Claim the id atomically: two imports racing on the same
                    // bundle id must not overwrite each other's profile.
                    match store::create_new(root, &p) {
                        Ok(()) => added += 1,
                        Err(_) if store::taken(root, &p.id) => skipped += 1,
                        Err(e) => return Err(e),
                    }
                }
                _ => skipped += 1,
            }
        }
    }
    Ok(json!({ "added": added, "skipped": skipped, "redacted_proxies_stripped": stripped }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_redacts_by_default_and_import_keeps_existing_ids() {
        let root = crate::test_dir("bundle");
        let dir = root.join("src");
        let mut p = Profile::generate("Alice", "159.0.0.0");
        p.group = "G".into();
        p.apply_field("totp", "JBSWY3DPEHPK3PXP").unwrap();
        p.apply_field("proxy", "http://user:pass@198.51.100.9:8080").unwrap();
        store::save(&dir, &p).unwrap();
        let mut spec = proxies::ProxySpec::parse("198.51.100.7:63488:user:pass", "").unwrap();
        spec.id = "px-1".into();
        proxies::upsert(&dir, spec).unwrap();

        let file = root.join("b.json");
        export(&dir, Some(file.clone()), false).unwrap();
        let raw: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(raw["proxies"][0]["pass"], "");
        assert_eq!(raw["secrets"], false);
        // Inline proxy credentials and the TOTP seed must not survive a safe export.
        assert_eq!(raw["profiles"][0]["proxy"]["url"], "http://***@198.51.100.9:8080");
        assert_eq!(raw["profiles"][0]["totp_secret"], "");

        // Into a fresh root: both arrive.
        let dst = root.join("dst");
        let r = import(&dst, &file).unwrap();
        assert_eq!(r["added"], 1);
        assert!(store::load(&dst, &p.id).is_ok());
        assert!(proxies::get(&dst, "px-1").is_some());

        // Second import: the profile and the proxy are already there, both are
        // skipped and counted.
        let r = import(&dst, &file).unwrap();
        assert_eq!(r["added"], 0);
        assert_eq!(r["skipped"], 2);

        // Secrets are included only when asked.
        let secret = root.join("s.json");
        export(&dir, Some(secret.clone()), true).unwrap();
        let raw: Value = serde_json::from_str(&std::fs::read_to_string(&secret).unwrap()).unwrap();
        assert_eq!(raw["proxies"][0]["pass"], "pass");
        assert_eq!(raw["profiles"][0]["totp_secret"], "JBSWY3DPEHPK3PXP");

        // A random JSON file is rejected, not half-imported.
        let bad = root.join("bad.json");
        std::fs::write(&bad, "{}").unwrap();
        assert!(import(&root.join("dst2"), &bad).is_err());

        // A bundle carrying the same endpoint under another id is a duplicate,
        // not a second proxy: import into dst2 still yields exactly one proxy.
        let dup = root.join("dup.json");
        let mut other = proxies::ProxySpec::parse("198.51.100.7:63488:user:otherpass", "").unwrap();
        other.id = "px-other".into();
        std::fs::write(&dup, serde_json::to_string(&json!({
            "kind": "antidetect-bundle", "version": 1, "secrets": true,
            "proxies": [other], "profiles": []
        })).unwrap()).unwrap();
        let r = import(&dst, &dup).unwrap();
        assert_eq!(r["added"], 0);
        assert_eq!(proxies::list(&dst).len(), 1, "same endpoint under a new id must be skipped");
    }

    /// A profile whose proxy already exists here under another id must point at
    /// that local proxy after import, not at the foreign bundle id.
    #[test]
    fn import_remaps_proxy_id_to_the_existing_local_proxy() {
        let root = crate::test_dir("bundle-remap");
        let src = root.join("src");
        let dst = root.join("dst");
        let mut spec = proxies::ProxySpec::parse("198.51.100.7:63488:user:pass", "").unwrap();
        spec.id = "px-foreign".into();
        proxies::upsert(&src, spec.clone()).unwrap();
        let mut p = Profile::generate("Bob", "159.0.0.0");
        p.proxy_id = Some("px-foreign".into());
        store::save(&src, &p).unwrap();
        let file = root.join("b.json");
        export(&src, Some(file.clone()), true).unwrap();

        // Same endpoint already local under a different id.
        let mut local = proxies::ProxySpec::parse("198.51.100.7:63488:user:pass", "").unwrap();
        local.id = "px-local".into();
        proxies::upsert(&dst, local).unwrap();

        let r = import(&dst, &file).unwrap();
        assert_eq!(r["added"], 1);
        assert_eq!(proxies::list(&dst).len(), 1);
        let got = store::load(&dst, &p.id).unwrap();
        assert_eq!(got.proxy_id.as_deref(), Some("px-local"));
    }

    /// A safe export cannot carry inline secrets; re-importing must not install
    /// the literal `***` credential as a proxy.
    #[test]
    fn import_drops_inline_proxy_whose_credentials_were_redacted() {
        let root = crate::test_dir("bundle-redacted");
        let src = root.join("src");
        let dst = root.join("dst");
        let mut p = Profile::generate("Carol", "159.0.0.0");
        p.apply_field("proxy", "http://user:pass@198.51.100.9:8080").unwrap();
        store::save(&src, &p).unwrap();
        let file = root.join("safe.json");
        export(&src, Some(file.clone()), false).unwrap();
        let r = import(&dst, &file).unwrap();
        assert_eq!(r["added"], 1);
        assert_eq!(r["redacted_proxies_stripped"], 1);
        let got = store::load(&dst, &p.id).unwrap();
        assert!(got.proxy.is_none(), "redacted inline proxy must not be imported verbatim: {:?}", got.proxy);
    }
}
