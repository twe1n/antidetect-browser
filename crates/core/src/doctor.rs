//! Support snapshot: one JSON that answers "what is this install, and what is
//! broken?" without making the operator read the data root by hand.
//!
//! Read-only. Every probe catches its own failure and reports it as a value:
//! a doctor that panics on a broken install is useless exactly when it is needed.

use serde_json::{json, Value};
use std::path::Path;

fn profile_health(root: &Path) -> Value {
    let dir = root.join("profiles");
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return json!({ "count": 0, "broken": [] });
    };
    let mut count = 0usize;
    let mut broken = Vec::new();
    let mut orphans = Vec::new();
    for e in rd.flatten() {
        if !e.path().is_dir() {
            continue;
        }
        let id = e.file_name().to_string_lossy().into_owned();
        count += 1;
        let f = e.path().join("profile.json");
        if !f.exists() {
            // A directory with browser data but no profile.json cannot be
            // launched or deleted from the UI; doctor lists it so --fix can.
            orphans.push(id.clone());
        }
        let why = match std::fs::read_to_string(&f) {
            Ok(t) => match serde_json::from_str::<crate::profile::Profile>(&t) {
                Ok(p) if p.id == id => None,
                Ok(_) => Some("id in profile.json does not match the directory".to_string()),
                Err(err) => Some(format!("invalid profile.json: {err}")),
            },
            Err(_) => Some("profile.json missing".to_string()),
        };
        if let Some(why) = why {
            broken.push(json!({ "id": id, "error": why }));
        }
    }
    json!({ "count": count, "broken": broken, "orphans": orphans })
}

/// Delete profile directories that have no `profile.json` (orphans from an
/// interrupted remove). Only called with explicit consent (`doctor --fix` or the
/// GUI button); returns the removed ids.
///
/// An EMPTY directory is never deleted: `store::save` creates `profiles/<id>`
/// before writing `profile.json`, so an empty dir may be a profile mid-creation.
/// A genuinely abandoned one stays reported by `check` and can be removed by
/// hand. Real orphans carry browser data (at least a `chrome` subdirectory).
pub fn fix_orphans(root: &Path) -> Vec<String> {
    let before = profile_health(root);
    let candidates: Vec<String> = before["orphans"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let mut removed = Vec::new();
    for id in candidates {
        let dir = root.join("profiles").join(&id);
        let non_empty = std::fs::read_dir(&dir).map(|mut d| d.next().is_some()).unwrap_or(false);
        if !non_empty {
            continue;
        }
        // Err: still locked or already gone: leave it for the next run.
        if std::fs::remove_dir_all(&dir).is_ok() {
            removed.push(id);
        }
    }
    removed
}

fn count_files(dir: &Path, sealed: &mut usize, plain: &mut usize) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for f in entries.flatten() {
        let p = f.path();
        if p.is_dir() {
            if !f.file_name().to_string_lossy().is_empty() && !crate::vault::is_skipped_name(&f.file_name().to_string_lossy()) {
                count_files(&p, sealed, plain);
            }
        } else if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            if name.ends_with(crate::vault::SUFFIX) {
                *sealed += 1;
            } else if !crate::vault::is_skipped_name(name) {
                *plain += 1;
            }
        }
    }
}

fn vault_status(root: &Path) -> Value {
    let (mut sealed, mut plain) = (0usize, 0usize);
    if let Ok(rd) = std::fs::read_dir(root.join("profiles")) {
        for e in rd.flatten() {
            count_files(&e.path().join("chrome"), &mut sealed, &mut plain);
        }
    }
    json!({
        "supported": crate::vault::supported(),
        "master_password": crate::vault::master_enabled(root),
        "sealed_files": sealed,
        "plaintext_files": plain,
    })
}

fn api_port_status(port: u16) -> Value {
    if port == 0 {
        return json!({ "port": 0, "note": "ephemeral port" });
    }
    match std::net::TcpListener::bind(("127.0.0.1", port)) {
        Ok(_) => json!({ "port": port, "in_use": false }),
        Err(_) => json!({ "port": port, "in_use": true, "note": "either our API is running or another process holds it" }),
    }
}

/// Collect the whole snapshot. Cheap: a handful of file reads and one bind probe.
pub fn check(root: &Path) -> Value {
    let s = crate::settings::load(root);
    let proxies = crate::proxies::list(root);
    let ok = proxies.iter().filter(|p| p.check.status == "ok").count();
    let fail = proxies.iter().filter(|p| p.check.status == "fail").count();
    let dead: Vec<&str> = proxies.iter().filter(|p| p.check.suspected_dead()).map(|p| p.id.as_str()).collect();
    let profiles = crate::store::list(root);
    // A profile rides a dead proxy either by id or by an inline URL with the
    // same endpoint — the launch path uses both, so the doctor must too.
    let dead_specs: Vec<_> = proxies.iter().filter(|p| p.check.suspected_dead()).collect();
    let rides_dead = |p: &crate::profile::Profile| {
        if let Some(id) = p.proxy_id.as_deref() {
            return dead.contains(&id);
        }
        let Some(url) = p.proxy.as_ref().map(|x| x.url.trim()).filter(|u| !u.is_empty()) else { return false };
        let Ok(spec) = crate::proxies::ProxySpec::parse(url, "inline") else { return false };
        dead_specs.iter().any(|d| crate::proxies::same_endpoint(d, &spec))
    };
    let dead_profiles: Vec<&str> = profiles
        .iter()
        .filter(|p| rides_dead(p))
        .map(|p| p.id.as_str())
        .collect();
    let audit_bytes = std::fs::metadata(root.join("audit.log")).map(|m| m.len()).unwrap_or(0);
    let engine = crate::launch::LaunchOptions::discover_chrome(root)
        .map(|p| p.display().to_string());
    let engine_version = crate::chrome_version_hint(root);
    let staged = crate::engine_updater::staged(root).map(|p| p.display().to_string());
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "root": root.display().to_string(),
        "engine": { "path": engine, "version": engine_version, "staged_update": staged },
        "settings": {
            "headless_default": s.headless_default,
            "max_concurrent": s.max_concurrent,
            "encrypt_profile_data": s.encrypt_profile_data,
            "api_enabled": s.api_enabled,
            "api_port": s.api_port,
        },
        "api": api_port_status(s.api_port),
        "profiles": profile_health(root),
        "proxies": {
            "total": proxies.len(),
            "ok": ok,
            "fail": fail,
            "suspected_dead": dead,
            "profiles_on_dead": dead_profiles,
        },
        "vault": vault_status(root),
        "live": crate::sessions::live_ids(root),
        "audit_bytes": audit_bytes,
        "schedule": crate::schedule::list(root).len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_reports_a_clean_root_and_a_broken_profile() {
        let root = crate::test_dir("doctor");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let p = crate::profile::Profile::generate("ok", "159.0.0.0");
        crate::store::save(&root, &p).unwrap();
        // A directory with no profile.json is an orphan: reported, not counted as ok.
        std::fs::create_dir_all(root.join("profiles").join("orphan")).unwrap();
        std::fs::create_dir_all(root.join("profiles").join("corrupt")).unwrap();
        std::fs::write(root.join("profiles").join("corrupt").join("profile.json"), "{not json").unwrap();

        let d = check(&root);
        assert_eq!(d["profiles"]["count"], 3);
        let broken = d["profiles"]["broken"].as_array().unwrap();
        assert_eq!(broken.len(), 2, "{broken:?}");
        assert!(broken.iter().any(|b| b["id"] == "orphan"));
        assert!(broken.iter().any(|b| b["id"] == "corrupt"));
        assert_eq!(d["proxies"]["total"], 0);
        assert_eq!(d["live"], serde_json::json!([]));
        assert_eq!(d["settings"]["max_concurrent"], crate::settings::default_max_concurrent());
        // JSON must be serializable verbatim (what CLI/API print).
        assert!(serde_json::to_string(&d).is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn doctor_flags_proxies_that_failed_three_checks_and_their_profiles() {
        let root = crate::test_dir("doctor-dead");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let mut px = crate::proxies::ProxySpec::parse("http://u:p@1.2.3.4:8080", "px-dead").unwrap();
        for _ in 0..3 {
            px.check.record(crate::proxies::Check { status: "fail".into(), error: Some("timeout".into()), ..Default::default() });
        }
        crate::proxies::upsert(&root, px).unwrap();
        let mut prof = crate::profile::Profile::generate("on-dead", "159.0.0.0");
        prof.proxy_id = Some("px-dead".into());
        crate::store::save(&root, &prof).unwrap();

        let d = check(&root);
        assert_eq!(d["proxies"]["fail"], 1);
        assert_eq!(d["proxies"]["suspected_dead"], serde_json::json!(["px-dead"]));
        assert_eq!(d["proxies"]["profiles_on_dead"], serde_json::json!([prof.id]));
        // Same endpoint as an inline URL: still counted as riding the dead proxy.
        let mut inline = crate::profile::Profile::generate("inline-on-dead", "159.0.0.0");
        inline.proxy = Some(crate::profile::Proxy { url: "http://u:p@1.2.3.4:8080".into() });
        crate::store::save(&root, &inline).unwrap();
        let d = check(&root);
        let on_dead = d["proxies"]["profiles_on_dead"].as_array().unwrap();
        assert_eq!(on_dead.len(), 2);
        assert!(on_dead.contains(&serde_json::json!(inline.id)));
        let _ = std::fs::remove_dir_all(&root);
    }
}
