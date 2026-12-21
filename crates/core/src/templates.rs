//! Profile templates. A template is just the defaults a new profile starts
//! from: a group, tags, note, start URL and optional proxy / locale / screen.
//! `apply` creates a profile through the exact same path as the UI (a seeded
//! `Profile::generate` + `apply_field`), so a template can never invent a
//! fingerprint shape the normal create flow would reject.
//!
//! Stored as one JSON file `<root>/templates.json` for the same reason the
//! proxies are: the UI lists them from disk and the API can reach them.

use crate::profile::Profile;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Template {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub start_url: String,
    /// Optional proxy library id copied into new profiles.
    #[serde(default)]
    pub proxy_id: String,
    /// Optional profile fields applied after generation: screen/hw/webgl/noise.
    /// Every key/value goes through `Profile::apply_field`, so the same
    /// validation and error text apply.
    #[serde(default)]
    pub fields: std::collections::BTreeMap<String, String>,
}

fn file(root: &Path) -> PathBuf {
    root.join("templates.json")
}

pub fn list(root: &Path) -> Vec<Template> {
    crate::store::load_list(&file(root))
}

pub fn save_all(root: &Path, list: &[Template]) -> Result<(), String> {
    crate::store::save_list(root, &file(root), list)
}

pub fn get(root: &Path, id: &str) -> Option<Template> {
    list(root).into_iter().find(|t| t.id == id)
}

/// Validate a template the same way a profile would be validated: every field
/// is applied to a throwaway profile so a bad "screen" or "webgl" is rejected
/// at save time instead of silently breaking every profile created from it.
static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn guard() -> std::sync::MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn upsert(root: &Path, t: Template) -> Result<Template, String> {
    let _g = guard();
    let name = t.name.trim();
    if name.is_empty() {
        return Err("template name is required".into());
    }
    let mut probe = Profile::generate("template-probe", "159.0.0.0");
    for (k, v) in &t.fields {
        probe.apply_field(k, v).map_err(|e| format!("{k}: {e}"))?;
    }
    let explicit = !t.id.trim().is_empty();
    let mut id = t.id.trim().to_string();
    let mut all = list(root);
    if !explicit {
        // New template: names that slug the same ("A B" / "A-B") must not
        // silently overwrite each other, so suffix like profile ids do.
        let base = format!("tpl-{}", crate::profile::slug(name));
        id = base.clone();
        let mut n = 2;
        while all.iter().any(|x| x.id == id) {
            id = format!("{base}-{n}");
            n += 1;
        }
    }
    // Same id replaces in place (edit), otherwise append.
    let tpl = Template { id: id.clone(), name: name.to_string(), ..t };
    match all.iter_mut().find(|x| x.id == id) {
        Some(slot) => *slot = tpl.clone(),
        None => all.push(tpl.clone()),
    }
    save_all(root, &all)?;
    Ok(tpl)
}

pub fn remove(root: &Path, id: &str) -> Result<(), String> {
    let _g = guard();
    let mut all = list(root);
    all.retain(|t| t.id != id);
    save_all(root, &all)
}

/// Create a profile from a template. The caller supplies the root and the
/// profile name; fingerprint-generating inputs (name, engine version) are the
/// only things a template cannot decide.
pub fn create_profile(
    _root: &Path,
    tpl: &Template,
    name: &str,
    chrome_version: &str,
) -> Result<Profile, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("name is required".into());
    }
    let mut p = Profile::generate(name, chrome_version);
    if !tpl.group.is_empty() {
        p.group = tpl.group.clone();
    }
    if !tpl.tags.is_empty() {
        p.tags = tpl.tags.clone();
    }
    if !tpl.note.is_empty() {
        p.note = tpl.note.clone();
    }
    if !tpl.start_url.is_empty() {
        p.start_url = tpl.start_url.clone();
    }
    if !tpl.proxy_id.is_empty() {
        p.apply_field("proxy_id", &tpl.proxy_id)?;
    }
    for (k, v) in &tpl.fields {
        p.apply_field(k, v)?;
    }
    Ok(p)
}

/// Create a profile from a saved template, check its id is free, align its
/// clock/language to its proxy when it has one, save it and audit the create.
/// Shared by CLI `template from` and the API `POST /templates/:id/create`.
pub fn create_saved(root: &Path, template_id: &str, name: &str) -> Result<Profile, String> {
    let t = get(root, template_id).ok_or_else(|| format!("no such template: {template_id}"))?;
    let version = crate::chrome_version_hint(root);
    let mut p = create_profile(root, &t, name, &version)?;
    if crate::store::taken(root, &p.id) {
        return Err(format!("A profile with id \"{}\" already exists — pick another name", p.id));
    }
    if p.proxy_id.is_some() {
        crate::proxies::align_geo(root, &mut p);
    }
    crate::store::create_new(root, &p)?;
    crate::audit::record(root, "create", &p.id, "ok", &format!("from template {template_id}"));
    Ok(p)
}

pub fn to_json(root: &Path) -> Value {
    let templates: Vec<Value> = list(root)
        .into_iter()
        .map(|t| serde_json::to_value(&t).unwrap_or(Value::Null))
        .collect();
    json!({ "templates": templates })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_template_roundtrips_and_creates_a_profile() {
        let root = crate::test_dir("templates");
        let _ = std::fs::remove_dir_all(&root);
        let t = upsert(
            &root,
            Template {
                id: String::new(),
                name: "Budget facebook".into(),
                group: "Facebook".into(),
                tags: vec!["fb".into(), "cold".into()],
                note: "2FA on phone".into(),
                start_url: "https://facebook.com".into(),
                proxy_id: String::new(),
                fields: [("noise".to_string(), "canvas,webgl".to_string())].into_iter().collect(),
            },
        )
        .unwrap();
        assert_eq!(t.id, "tpl-budget-facebook");
        assert_eq!(list(&root).len(), 1);

        let p = create_profile(&root, &t, "FB #1", "159.0.0.0").unwrap();
        assert_eq!(p.group, "Facebook");
        assert_eq!(p.tags, vec!["fb", "cold"]);
        assert_eq!(p.note, "2FA on phone");
        assert_eq!(p.start_url, "https://facebook.com");
        assert!(p.noise.canvas && p.noise.webgl && !p.noise.audio && !p.noise.fonts);

        // A bad field is rejected at save time, not per profile.
        let bad = Template { fields: [("screen".into(), "huge".into())].into_iter().collect(), ..t.clone() };
        assert!(upsert(&root, bad).is_err());
        // Editing the same id replaces instead of duplicating.
        let edited = Template { note: "updated".into(), ..t.clone() };
        upsert(&root, edited).unwrap();
        assert_eq!(list(&root).len(), 1);
        assert_eq!(list(&root)[0].note, "updated");
        remove(&root, &t.id).unwrap();
        assert!(list(&root).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Two new templates whose names slug identically must both survive; an
    /// explicit id still edits that template in place.
    #[test]
    fn slug_colliding_template_names_do_not_overwrite_each_other() {
        let root = crate::test_dir("templates-slug");
        let _ = std::fs::remove_dir_all(&root);
        let mk = |name: &str, note: &str| Template {
            id: String::new(), name: name.into(), group: String::new(), tags: vec![],
            note: note.into(), start_url: String::new(), proxy_id: String::new(), fields: Default::default(),
        };
        let a = upsert(&root, mk("A B", "first")).unwrap();
        let b = upsert(&root, mk("A-B", "second")).unwrap();
        assert_ne!(a.id, b.id, "distinct templates need distinct ids");
        assert_eq!(list(&root).len(), 2);
        assert_eq!(get(&root, &a.id).unwrap().note, "first");
        assert_eq!(get(&root, &b.id).unwrap().note, "second");
        // Creating another with the same name gets yet another id.
        let c = upsert(&root, mk("A B", "third")).unwrap();
        assert_eq!(list(&root).len(), 3);
        assert_ne!(c.id, a.id);
        // Explicit id replaces.
        let edit = Template { id: a.id.clone(), note: "edited".into(), ..mk("A B", "") };
        upsert(&root, edit).unwrap();
        assert_eq!(list(&root).len(), 3);
        assert_eq!(get(&root, &a.id).unwrap().note, "edited");
        let _ = std::fs::remove_dir_all(&root);
    }
}
