#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! Tauri shell around antidetect-core.
//!
//! State model: one process-wide `Manager` owns live sessions, one `root` owns
//! files. Every command is a thin adapter — the logic lives in core so the CLI
//! and the API behave identically to the UI.

use antidetect_core::{
    api, audit, fingerprint, launch, launch::LaunchOptions, perf, privacy, profile::Profile,
    proxies, sessions, settings, store,
};
use serde_json::{json, Value};
use std::path::PathBuf;
use tauri::{Manager, State};

struct App {
    root: PathBuf,
    live: sessions::Manager,
    /// The bound local API, if any: port plus the handle that stops it, so a
    /// second click cannot double-bind and Settings can actually turn it off.
    api: std::sync::Arc<std::sync::Mutex<Option<api::Api>>>,
    /// Token the running API checks; the same cell `rotate_token` writes, so a
    /// rotation applies without restarting the server.
    api_token: std::sync::Arc<std::sync::RwLock<String>>,
}

fn root() -> PathBuf {
    antidetect_core::data_root()
}

fn opts(app: &App, headless: bool) -> Result<LaunchOptions, String> {
    antidetect_core::launch_opts(&app.root, headless)
}

/// Everything the dashboard needs in one round-trip: profiles, live state,
/// proxies, settings and the tail of the audit log. One poll, one render.
#[tauri::command]
async fn bootstrap(app: State<'_, App>) -> Result<Value, String> {
    // A dead browser's slot is cleared by its monitor thread only after the
    // Session drop has sealed the profile; reap() used to race that seal.
    let mut setting = serde_json::to_value(settings::load(&app.root)).map_err(|e| e.to_string())?;
    // Report where the API really is, not where settings would put it: a
    // boot bind that failed must not leave the status line claiming "listening".
    let bound = api_bound(&app);
    setting["api_present"] = json!(bound.is_some());
    if let Some(port) = bound {
        setting["api_port"] = json!(port);
    }
    setting["master_password"] = json!(antidetect_core::vault::master_enabled(&app.root));
    setting["vault_locked"] =
        json!(antidetect_core::vault::master_enabled(&app.root) && !antidetect_core::vault::is_unlocked(&app.root));
    // The TOTP secret stays out of the webview: the UI only needs to know
    // whether one is set, and asks the backend for the current code.
    let profiles: Vec<Value> = store::list(&app.root)
        .into_iter()
        .map(|p| p.redacted_json())
        .collect();
    Ok(json!({
        "profiles": profiles,
        // Corrupt profile.json files are skipped by `list`; reporting them is what
        // stops "my profile vanished" turning into a support ticket.
        "broken": store::broken(&app.root).into_iter().map(|(id, err)| json!({
            "id": id, "error": err,
        })).collect::<Vec<_>>(),
        "live": sessions::all_live(&app.root, &app.live),
        "launching": app.live.launching(),
        "proxies": proxies::list(&app.root).iter().map(|p| p.redacted_spec()).collect::<Vec<_>>(),
        "settings": setting,
        "engine": engine_label(&app.root),
        "presets": antidetect_core::profile::ui_presets(),
        "audit": audit::feed(&app.root, 200),
        "root": app.root.display().to_string(),
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

/// Lightweight status poll for the 5-second timer: live state, the data
/// signature the UI compares against its last full load, and nothing else
/// (no engine probe, no audit read, no profiles payload).
#[tauri::command]
async fn poll(app: State<'_, App>) -> Result<Value, String> {
    // A dead browser's slot is cleared by its monitor thread only after the
    // Session drop has sealed the profile; reap() used to race that seal.
    // Cheap change detector: names, sizes and mtimes of the files the
    // dashboard renders. No JSON parsing, no decryption, no audit read.
    let mut sig = String::new();
    let mut stamp = |path: &std::path::Path| {
        if let Ok(m) = std::fs::metadata(path) {
            use std::fmt::Write;
            let _ = write!(sig, "{}:{}:{};", path.display(), m.len(), m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_nanos()).unwrap_or(0));
        }
    };
    stamp(&app.root.join("proxies.json"));
    // Settings changed elsewhere (HTTP PATCH, a rotation, another process)
    // must reach the form without waiting for a manual Reload.
    stamp(&app.root.join("settings.json"));
    if let Ok(rd) = std::fs::read_dir(app.root.join("profiles")) {
        let mut names: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        names.sort();
        for dir in names {
            stamp(&dir.join("profile.json"));
        }
    }
    Ok(json!({
        "sig": sig,
        "live": sessions::all_live(&app.root, &app.live),
        "launching": app.live.launching(),
    }))
}

/// Port the local API is listening on, or `None` while it is not up.
fn api_bound(app: &App) -> Option<u16> {
    app.api.lock().ok().and_then(|g| g.as_ref().map(|a| a.port))
}

fn stop_bound_api(slot: &std::sync::Mutex<Option<api::Api>>) -> Option<u16> {
    let bound = slot.lock().ok().and_then(|mut g| g.take());
    bound.map(|a| {
        a.stop.notify_one();
        a.port
    })
}

/// Apply a settings change to the live listener without restarting the app.
/// The replacement port is probed BEFORE the old server is stopped, so a busy
/// or invalid port leaves the working server alone. A same-port rebind retries
/// briefly because the old accept loop releases the socket asynchronously.
async fn rebind_api(c: &ApiCtl, s: &settings::Settings) -> Result<Option<u16>, String> {
    if !s.api_enabled {
        if let Some(old) = stop_bound_api(&c.slot) {
            audit::record(&c.root, "api", "", "ok", &format!("stopped :{old}"));
        }
        return Ok(None);
    }
    if s.api_port != 0 {
        std::net::TcpListener::bind(("127.0.0.1", s.api_port))
            .map_err(|e| format!("port {}: {e}", s.api_port))?;
    }
    if let Some(old) = stop_bound_api(&c.slot) {
        audit::record(&c.root, "api", "", "ok", &format!("stopped :{old}"));
    }
    let mut last = String::new();
    for attempt in 0..20 {
        match serve_api(&c.root, &c.live, &c.slot, &c.token).await {
            Ok(port) => return Ok(Some(port)),
            Err(e) => {
                last = e;
                if attempt < 19 {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
        }
    }
    Err(last)
}

fn engine_label(root: &std::path::Path) -> Value {
    let Some(exe) = launch::LaunchOptions::discover_chrome(root) else {
        return json!({ "found": false, "path": "", "version": "", "name": "", "bundled": false });
    };
    // Name it what it is: "Chrome" over a launched Edge is a lie the operator sees.
    let (name, version) = launch::LaunchOptions::engine_label(&exe);
    json!({
        "found": true,
        "path": exe.display().to_string(),
        "version": version.unwrap_or_else(|| antidetect_core::chrome_version_hint(root)),
        "name": name,
        // ponytail: only the staged copy under <root>/bin counts as bundled; a
        // repo-checkout bin/ reports false. Upgrade if the UI ever cares.
        "bundled": exe.starts_with(root.join("bin")),
    })
}

/* ------------------------------------------------------------------ profiles */

/// One place that turns a name plus form fields into a ready-to-save profile,
/// so single and bulk creation cannot drift apart.
fn build_profile(
    root: &std::path::Path,
    name: &str,
    fields: [(&str, &str); 5],
    proxy_id: Option<&str>,
) -> Result<Profile, String> {
    let mut p = Profile::generate(name, &antidetect_core::chrome_version_hint(root));
    for (f, v) in fields {
        if !v.trim().is_empty() {
            p.apply_field(f, v)?;
        }
    }
    if let Some(id) = proxy_id.filter(|s| !s.trim().is_empty()) {
        p.apply_field("proxy_id", id)?;
        // A proxy that already passed a check tells us where traffic will exit, and
        // a profile matching that exit on both timezone and locale is the single
        // biggest "does it look real" win. Align silently at creation.
        align_geo(root, &mut p);
    }
    Ok(p)
}

#[tauri::command]
fn create_profile(
    app: State<'_, App>,
    name: String,
    group: String,
    tags: String,
    note: String,
    proxy_id: Option<String>,
    start_url: String,
    template_id: Option<String>,
    overrides: Option<std::collections::BTreeMap<String, String>>,
    dolphin: Option<antidetect_core::dolphin::Dolphin>,
) -> Result<Value, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("Profile name is required".into());
    }
    let mut p = build_profile(
        &app.root,
        name,
        [
            ("group", group.as_str()),
            ("tags", tags.as_str()),
            ("note", note.as_str()),
            ("start_url", start_url.as_str()),
            ("", ""),
        ],
        proxy_id.as_deref(),
    )?;
    if store::taken(&app.root, &p.id) {
        return Err(format!("A profile with id \"{}\" already exists — pick another name", p.id));
    }
    let mut detail = name.to_string();
    // The form sends every field the user sees; a selected template contributes
    // the fingerprint fields the form has no controls for (screen/hw/webgl/noise).
    if let Some(tid) = template_id.as_deref().filter(|t| !t.is_empty()) {
        let t = antidetect_core::templates::get(&app.root, tid).ok_or_else(|| format!("no template {tid}"))?;
        for (k, v) in &t.fields {
            p.apply_field(k, v).map_err(|e| format!("template {k}: {e}"))?;
        }
        detail = format!("from template {tid}");
    }
    // Explicit values typed in the form win over the template's defaults.
    if let Some(map) = &overrides {
        for (k, v) in map {
            if !v.trim().is_empty() {
                p.apply_field(k, v).map_err(|e| format!("{k}: {e}"))?;
            }
        }
    }
    // Dolphin-style editor block last, so manual fingerprint/geo/UA settings
    // from the same form are validated and applied atomically on top.
    if let Some(d) = dolphin {
        d.apply(&mut p).map_err(|e| format!("settings: {e}"))?;
    }
    store::create_new(&app.root, &p)?;
    audit::record(&app.root, "create", &p.id, "ok", &detail);
    Ok(p.redacted_json())
}

/// Bulk creation: `count` profiles named "<prefix> 1..N" in one go. A proxy id
/// list is rotated across them, which is how a batch of accounts is normally
/// spread over exits. Ids are derived from the name, so a collision gets a
/// numeric suffix instead of failing the whole batch.
#[tauri::command]
fn create_profiles(
    app: State<'_, App>,
    count: u32,
    prefix: String,
    group: String,
    tags: String,
    note: String,
    start_url: String,
    proxy_ids: Vec<String>,
    template_id: Option<String>,
    overrides: Option<std::collections::BTreeMap<String, String>>,
) -> Result<Value, String> {
    let tpl = template_id
        .as_deref()
        .filter(|t| !t.is_empty())
        .map(|tid| antidetect_core::templates::get(&app.root, tid).ok_or_else(|| format!("no template {tid}")))
        .transpose()?;
    let prefix = prefix.trim();
    if prefix.is_empty() {
        return Err("A name prefix is required".into());
    }
    if count == 0 || count > 200 {
        return Err("Count must be between 1 and 200".into());
    }
    let version = antidetect_core::chrome_version_hint(&app.root);
    let mut created = Vec::new();
    let mut skipped = 0u32;
    let mut errors = Vec::new();
    for n in 1..=count {
        let mut name = format!("{prefix} {n}");
        let mut attempt = 0;
        let placed = loop {
            let p = Profile::generate(&name, &version);
            // A directory without a readable profile.json is still taken: its
            // cookies and local storage are real, and giving that data a new
            // fingerprint is exactly the thing this product exists to prevent.
            if !store::taken(&app.root, &p.id) {
                break Some(p);
            }
            // A taken id means the name is taken; suffix until it is not.
            attempt += 1;
            if attempt > 50 {
                break None;
            }
            name = format!("{prefix} {n} ({attempt})");
        };
        let Some(mut p) = placed else {
            skipped += 1;
            continue;
        };
        // One bad item must not abort a batch whose earlier items are on disk.
        let one = (|| -> Result<(), String> {
            if let Some(t) = &tpl {
                for (k, v) in &t.fields {
                    p.apply_field(k, v).map_err(|e| format!("template {k}: {e}"))?;
                }
            }
            if let Some(map) = &overrides {
                for (k, v) in map {
                    if !v.trim().is_empty() {
                        p.apply_field(k, v).map_err(|e| format!("{k}: {e}"))?;
                    }
                }
            }
            for (f, v) in [
                ("group", group.as_str()),
                ("tags", tags.as_str()),
                ("note", note.as_str()),
                ("start_url", start_url.as_str()),
            ] {
                if !v.trim().is_empty() {
                    p.apply_field(f, v)?;
                }
            }
            if !proxy_ids.is_empty() {
                let id = &proxy_ids[(n as usize - 1) % proxy_ids.len()];
                p.apply_field("proxy_id", id)?;
                align_geo(&app.root, &mut p);
            }
            store::create_new(&app.root, &p)
        })();
        match one {
            Ok(()) => {
                audit::record(&app.root, "create", &p.id, "ok", &format!("bulk {n}/{count}"));
                created.push(p.id);
            }
            Err(e) => {
                audit::record(&app.root, "create", &p.id, "fail", &e);
                errors.push(format!("{}: {e}", p.name));
            }
        }
    }
    Ok(json!({ "created": created, "skipped": skipped, "errors": errors }))
}

/// Put a profile's device surfaces back to what its seed produces.
#[tauri::command]
fn reset_fingerprint(app: State<'_, App>, id: String) -> Result<Value, String> {
    Ok(store::reset_fingerprint(&app.root, &id, None)?.redacted_json())
}

/// Clone fingerprint + settings into a new profile with a fresh data dir.
/// Cookies and local storage deliberately do NOT come along: a clone of a logged-in
/// session is how accounts get linked.
#[tauri::command]
fn duplicate_profile(app: State<'_, App>, id: String, name: String) -> Result<Value, String> {
    Ok(store::duplicate(&app.root, &id, &name, None)?.redacted_json())
}

#[tauri::command]
fn set_field(app: State<'_, App>, id: String, field: String, value: String) -> Result<Value, String> {
    let out = store::update(&app.root, &id, |p| {
        // apply_field already realigns the locale on a timezone edit, and it knows
        // not to stomp a locale the operator chose by hand. Doing it here too made
        // the GUI silently override that choice.
        p.apply_field(&field, &value)?;
        if field == "proxy" || field == "proxy_id" {
            align_geo(&app.root, p);
        }
        Ok(p.redacted_json())
    })?;
    audit::record(&app.root, "update", &id, "ok", &format!("{field} edited"));
    Ok(out)
}

/// Save the Dolphin-style editor for an existing profile. `d` is the JSON
/// value of the `dolphin` block; `pairs` are ordinary profile fields (name,
/// timezone, language, screen, hw, mem, webgl, start_url, group, tags, note)
/// edited in the same form. All-or-nothing: validate the block before saving.
#[tauri::command]
fn save_dolphin(
    app: State<'_, App>,
    id: String,
    d: Option<Value>,
    pairs: Option<Vec<(String, String)>>,
) -> Result<Value, String> {
    // The form never sends the stored cookie jar back; if it did (an older UI),
    // a load-then-save through `update` still sees the current jar, so compare
    // against what was sent and refuse to replace the jar with a blank.
    let out = store::update(&app.root, &id, |p| {
        let before = (p.proxy_id.clone(), p.proxy.as_ref().map(|x| x.url.clone()));
        for (k, v) in pairs.clone().unwrap_or_default() {
            p.apply_field(&k, &v)?;
        }
        if (p.proxy_id.clone(), p.proxy.as_ref().map(|x| x.url.clone())) != before {
            align_geo(&app.root, p);
        }
        if let Some(raw) = d.clone() {
            // An edit form never sees the stored cookie jar. Only replace it when
            // the caller explicitly sent a `cookies` key; otherwise keep it.
            let cookies_sent = raw.get("cookies").is_some();
            let mut dv: antidetect_core::dolphin::Dolphin =
                serde_json::from_value(raw).map_err(|e| format!("settings: {e}"))?;
            if !cookies_sent {
                dv.cookies = p.dx().cookies;
            }
            dv.apply(p)?;
            let after = (p.proxy_id.clone(), p.proxy.as_ref().map(|x| x.url.clone()));
            if after != before && p.dx().timezone_mode == "auto" {
                align_geo(&app.root, p);
            }
        }
        Ok(p.redacted_json())
    })?;
    audit::record(&app.root, "update", &id, "ok", "dolphin editor");
    Ok(out)
}

/// Export a profile in the Dolphin-compatible JSON shape for the clipboard.
/// Secrets are masked (proxy password `***`, pasted cookies omitted).
#[tauri::command]
fn export_dolphin(app: State<'_, App>, id: String) -> Result<Value, String> {
    let p = store::load(&app.root, &id)?;
    let mut v = antidetect_core::dolphin::export_json(&p);
    // A saved library proxy is the one the profile actually uses; export its
    // endpoint with the password masked, exactly like an inline proxy.
    if p.proxy.is_none() {
        if let Some(id) = p.proxy_id.as_deref() {
            if let Some(spec) = proxies::get(&app.root, id) {
                let scheme = spec.scheme.as_str();
                v["proxy"] = if spec.user.is_empty() {
                    json!({ "type": scheme, "host": spec.host, "port": spec.port })
                } else {
                    json!({ "type": scheme, "host": spec.host, "port": spec.port, "username": spec.user, "password": "***" })
                };
            }
        }
    }
    Ok(v)
}

/// Point a profile's clock and language at its proxy's real exit. No proxy, or
/// a proxy nobody has checked yet, leaves the fingerprint alone — guessing would
/// be worse than the curated default. Shared with the core geo-assign path.
fn align_geo(root: &std::path::Path, p: &mut Profile) -> bool {
    antidetect_core::proxies::align_geo(root, p)
}

/// Reverse of sync_geo: hand selected profiles checked proxies whose exit is
/// in `country` (empty = any checked exit) and align their clock/locale.
#[tauri::command]
fn assign_proxies_by_geo(
    app: State<'_, App>,
    ids: Vec<String>,
    country: String,
) -> Result<Value, String> {
    if ids.is_empty() {
        return Err("Select at least one profile".into());
    }
    let done = antidetect_core::proxies::assign_by_geo(&app.root, &ids, &country)?;
    let assigned: Vec<Value> = done
        .iter()
        .map(|(id, px, cc)| json!({ "id": id, "proxy_id": px, "country": cc }))
        .collect();
    audit::record(
        &app.root,
        "geo_assign",
        "",
        "ok",
        &format!("{} profiles → {} (country {})", done.len(), done[0].1, if country.trim().is_empty() { "any" } else { country.trim() }),
    );
    Ok(json!({ "assigned": assigned }))
}

fn geo_for(root: &std::path::Path, p: &Profile) -> Option<(String, String, String)> {
    let (tz, lang, langs) = proxies::geo_for(root, p)?;
    Some((tz.unwrap_or_else(|| p.timezone.clone()), lang, langs.join(",")))
}

/// Re-point timezone + locale at the proxy's measured exit. Exposed as a button
/// because an operator can change a proxy after the check was taken.
#[tauri::command]
fn sync_geo(app: State<'_, App>, id: String) -> Result<Value, String> {
    let (out, tz, lang) = store::update(&app.root, &id, |p| {
        // Distinguish "no proxy" from "proxy unchecked": the first is a misclick,
        // and telling the operator to run a check they cannot run is a dead end.
        if p.proxy_id.is_none() && p.proxy.is_none() {
            return Err("This profile uses a direct connection — there is no proxy exit to sync to.".into());
        }
        let (tz, lang, langs) = geo_for(&app.root, p).ok_or(
            "This profile's proxy has no measured exit yet — run Check on it first.",
        )?;
        p.timezone = tz.clone();
        p.language = lang.clone();
        p.languages = langs.split(',').map(str::to_string).collect();
        Ok((p.redacted_json(), tz, lang))
    })?;
    audit::record(&app.root, "geo", &id, "ok", &format!("{tz} / {lang}"));
    Ok(out)
}

#[tauri::command]
async fn remove_profile(app: State<'_, App>, id: String) -> Result<(), String> {
    app.live.refuse_if_launching(&id)?;
    // A browser started by another process (CLI, previous run) also holds the
    // profile data; stop it through CDP and seal before deleting the folder.
    if sessions::any_port(&app.root, Some(&app.live), &id).is_some() {
        sessions::stop_any(&app.root, Some(&app.live), &id).await?;
        app.live.clear(&id);
    }
    store::remove(&app.root, &id)?;
    audit::record(&app.root, "remove", &id, "ok", "");
    Ok(())
}

/// Bulk delete.
#[tauri::command]
async fn remove_profiles(app: State<'_, App>, ids: Vec<String>) -> Result<usize, String> {
    let mut n = 0;
    for id in ids {
        if let Err(e) = app.live.refuse_if_launching(&id) {
            audit::record(&app.root, "remove", &id, "fail", &e);
            continue;
        }
        if sessions::any_port(&app.root, Some(&app.live), &id).is_some() {
            if let Err(e) = sessions::stop_any(&app.root, Some(&app.live), &id).await {
                audit::record(&app.root, "remove", &id, "fail", &format!("stop: {e}"));
                continue;
            }
            app.live.clear(&id);
        }
        if store::remove(&app.root, &id).is_ok() {
            audit::record(&app.root, "remove", &id, "ok", "bulk");
            n += 1;
        }
    }
    Ok(n)
}

#[tauri::command]
fn extensions_list(app: State<'_, App>, id: String) -> Result<Vec<antidetect_core::extensions::Extension>, String> {
    antidetect_core::extensions::list(&app.root, &id)
}

#[tauri::command]
fn extension_add(app: State<'_, App>, id: String, path: String) -> Result<antidetect_core::extensions::Extension, String> {
    let x = antidetect_core::extensions::add(&app.root, &id, &path)?;
    audit::record(&app.root, "extension_add", &id, "ok", &format!("{} {}", x.slug, x.name));
    Ok(x)
}

#[tauri::command]
fn extension_remove(app: State<'_, App>, id: String, name: String) -> Result<(), String> {
    antidetect_core::extensions::remove(&app.root, &id, &name)?;
    audit::record(&app.root, "extension_remove", &id, "ok", &name);
    Ok(())
}

/// Install one unpacked extension into every profile in a group. Per-profile
/// failures come back in the result list so a bad profile doesn't hide the rest.
#[tauri::command]
fn extension_add_group(app: State<'_, App>, group: String, path: String) -> Result<Vec<antidetect_core::extensions::GroupResult>, String> {
    let r = antidetect_core::extensions::add_group(&app.root, &group, &path)?;
    let ok = r.iter().filter(|x| x.ok).count();
    let status = if ok == r.len() { "ok" } else if ok == 0 { "fail" } else { "partial" };
    audit::record(&app.root, "extension_add_group", &group, status, &format!("{ok}/{} profiles", r.len()));
    Ok(r)
}

#[tauri::command]
fn extension_remove_group(app: State<'_, App>, group: String, name: String) -> Result<Vec<antidetect_core::extensions::GroupResult>, String> {
    let r = antidetect_core::extensions::remove_group(&app.root, &group, &name)?;
    let ok = r.iter().filter(|x| x.ok).count();
    let status = if ok == r.len() { "ok" } else if ok == 0 { "fail" } else { "partial" };
    audit::record(&app.root, "extension_remove_group", &group, status, &format!("{ok}/{} profiles", r.len()));
    Ok(r)
}

/// Export every profile and proxy to a portable JSON bundle. Returns the path.
#[tauri::command]
fn export_bundle(app: State<'_, App>, secrets: Option<bool>, path: Option<String>) -> Result<String, String> {
    let path = path.filter(|p| !p.trim().is_empty()).map(PathBuf::from);
    let out = antidetect_core::bundle::export(&app.root, path, secrets.unwrap_or(false))?;
    audit::record(&app.root, "export", "", "ok", &out);
    Ok(out)
}

/// Import a bundle. Existing ids are kept, not overwritten.
#[tauri::command]
fn import_bundle(app: State<'_, App>, path: String) -> Result<Value, String> {
    let r = antidetect_core::bundle::import(&app.root, std::path::Path::new(&path))?;
    audit::record(&app.root, "import", "", "ok", &format!("{} added, {} skipped", r["added"], r["skipped"]));
    Ok(r)
}

/// Import a real Dolphin Anty profile from its local `.datadir.zip`, its
/// profile folder, or an extracted user-data folder.
#[tauri::command]
fn import_dolphin(app: State<'_, App>, path: String) -> Result<Value, String> {
    antidetect_core::dolphin_import::import_path(&app.root, std::path::Path::new(&path))
}

/// Full data-root backup (profiles, proxies, templates, schedule, settings) to
/// one JSON file. Browser data (cookies/storage) is not included — it is sealed
/// per profile by `vault` and stays with the profile folder.
#[tauri::command]
fn backup_data(app: State<'_, App>, path: Option<String>) -> Result<Value, String> {
    let path = match path {
        Some(p) if !p.trim().is_empty() => std::path::PathBuf::from(p),
        _ => {
            let dir = app.root.join("exports");
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            dir.join(format!("backup-{}.json", proxies::now()))
        }
    };
    let info = antidetect_core::backup::create(&app.root, &path)?;
    audit::record(&app.root, "backup", "", "ok", &path.display().to_string());
    Ok(info)
}

#[tauri::command]
fn restore_data(app: State<'_, App>, path: String, overwrite: Option<bool>) -> Result<Value, String> {
    no_live_browsers(&app.root, &app.live, "restoring a backup")?;
    let r = antidetect_core::backup::restore(&app.root, std::path::Path::new(&path), overwrite.unwrap_or(false))?;
    audit::record(&app.root, "restore", "", "ok", &path);
    Ok(r)
}

/// Import profiles/proxies from another tool's CSV or JSON export. The heavy
/// lifting (column aliases, quoting, dedupe) lives in `antidetect_core::importer`
/// so the CLI and tests use the same rules as this button.
#[tauri::command]
fn import_profiles(app: State<'_, App>, path: String) -> Result<Value, String> {
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    let report = antidetect_core::importer::import_text(&app.root, &text);
    audit::record(
        &app.root,
        "import",
        "",
        "ok",
        &format!(
            "csv/json: {} profiles, {} proxies, {} errors",
            report.profiles_added,
            report.proxies_added,
            report.errors.len()
        ),
    );
    Ok(report.to_json())
}

/// Current RFC 6238 code for a profile with TOTP configured. Computed here so
/// the secret never has to travel to the webview.
#[tauri::command]
fn totp_current(app: State<'_, App>, id: String) -> Result<Value, String> {
    let p = store::load(&app.root, &id)?;
    if p.totp_secret.is_empty() {
        return Err("This profile has no TOTP secret set".into());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let code = antidetect_core::totp::code_at(&p.totp_secret, now, 6)?;
    Ok(json!({ "code": code, "seconds_left": antidetect_core::totp::seconds_left(now), "period": 30 }))
}

/* ------------------------------------------------------------------ templates */

#[tauri::command]
fn templates_list(app: State<'_, App>) -> Value {
    antidetect_core::templates::to_json(&app.root)
}

#[tauri::command]
fn template_save(app: State<'_, App>, tpl: antidetect_core::templates::Template) -> Result<Value, String> {
    let t = antidetect_core::templates::upsert(&app.root, tpl)?;
    audit::record(&app.root, "template-save", &t.id, "ok", &t.name);
    Ok(json!(t))
}

#[tauri::command]
fn template_remove(app: State<'_, App>, id: String) -> Result<(), String> {
    antidetect_core::templates::remove(&app.root, &id)
}

/* ------------------------------------------------------------------ scheduler */

/// Fire every schedule entry whose time has come. Called by the GUI's periodic
/// tick and by the API; entries are claimed before anything launches.
async fn run_schedule_due(root: &std::path::Path, live: &sessions::Manager) -> Vec<Value> {
    antidetect_core::schedule::run_due(root, live, false).await.0
}

#[tauri::command]
fn schedule_list(app: State<'_, App>) -> Value {
    antidetect_core::schedule::to_json(&app.root, antidetect_core::proxies::now())
}

#[tauri::command]
fn schedule_add(app: State<'_, App>, action: String, profiles: Vec<String>, at: u64, repeat_secs: Option<u64>) -> Result<Value, String> {
    let t = antidetect_core::schedule::add(&app.root, &action, profiles, at, repeat_secs.unwrap_or(0))?;
    audit::record(&app.root, "schedule-add", &t.id, "ok", &format!("{} at {}", t.action, t.at));
    Ok(json!(t))
}

#[tauri::command]
fn schedule_remove(app: State<'_, App>, id: String) -> Result<(), String> {
    antidetect_core::schedule::remove(&app.root, &id)?;
    audit::record(&app.root, "schedule-remove", &id, "ok", "");
    Ok(())
}

#[tauri::command]
async fn schedule_run_due(app: State<'_, App>) -> Result<Value, String> {
    let results = run_schedule_due(&app.root, &app.live).await;
    Ok(json!({ "fired": results }))
}

/* ------------------------------------------------------------------ sessions */

#[tauri::command]
async fn launch_profile(
    app: State<'_, App>,
    id: String,
    headless: Option<bool>,
    allow_dead_proxy: Option<bool>,
) -> Result<Value, String> {
    let root = app.root.clone();
    let p = store::load(&root, &id)?;
    if sessions::any_port(&root, Some(&app.live), &id).is_some() {
        return Err(format!("{id} is already running"));
    }
    let setting = settings::load(&root);
    let headless = headless.unwrap_or(setting.headless_default);
    let mut o = opts(&app, headless)?;
    o.allow_dead_proxy = allow_dead_proxy.unwrap_or(false);
    let live = app.live.launch(&p, o).await.map_err(|e| {
        audit::record(&root, "launch", &id, "fail", &e);
        e
    })?;
    audit::record(&root, "launch", &id, "ok", &format!("pid {} port {} ready {}ms", live.pid, live.port, live.ready_ms));
    Ok(json!(live))
}

/// Launch many profiles at once with a bounded number of concurrent Chrome
/// starts. Serial launching makes a 20-profile batch wait 20 cold starts in a
/// row; unbounded launching forks a browser army at once and the host swaps.
/// The limit is the launch slot count (default 4, max 8), independent of
/// `max_concurrent` which still caps the total number of live browsers.
#[tauri::command]
async fn launch_profiles(
    app: State<'_, App>,
    ids: Vec<String>,
    limit: Option<usize>,
) -> Result<Value, String> {
    let root = app.root.clone();
    let limit = limit.unwrap_or(4).clamp(1, 8);
    let setting = settings::load(&root);
    // Run with bounded concurrency: a tiny semaphore of owned permits.
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(limit));
    let mut tasks = Vec::new();
    for id in ids {
        let root = root.clone();
        let o = opts(&app, setting.headless_default).map_err(|e| e.to_string())?;
        let live_mgr = app.live.clone();
        let sem = sem.clone();
        tasks.push(tokio::spawn(async move {
            let _permit = match sem.acquire_owned().await {
                Ok(p) => p,
                Err(e) => return (id, Err(e.to_string())),
            };
            let p = match store::load(&root, &id) {
                Ok(p) => p,
                Err(e) => return (id.clone(), Err(e)),
            };
            if sessions::any_port(&root, Some(&live_mgr), &id).is_some() {
                return (id.clone(), Err(format!("{id} is already running")));
            }
            match live_mgr.launch(&p, o).await {
                Ok(live) => {
                    audit::record(&root, "launch", &id, "ok", &format!("pid {} port {} ready {}ms", live.pid, live.port, live.ready_ms));
                    (id, Ok(json!({"pid": live.pid, "port": live.port})))
                }
                Err(e) => {
                    audit::record(&root, "launch", &id, "fail", &e);
                    (id, Err(e))
                }
            }
        }));
    }
    let mut started = Vec::new();
    let mut failed = Vec::new();
    for t in tasks {
        match t.await {
            Ok((id, Ok(v))) => started.push(json!({"id": id, "live": v})),
            Ok((id, Err(e))) => failed.push(json!({"id": id, "error": e})),
            Err(e) => failed.push(json!({"id": "", "error": e.to_string()})),
        }
    }
    Ok(json!({ "started": started, "failed": failed }))
}

#[tauri::command]
fn launch_log(app: State<'_, App>, id: String, lines: Option<usize>) -> Result<String, String> {
    antidetect_core::launch::read_launch_log(&app.root, &id, lines.unwrap_or(60))
}

#[tauri::command]
async fn stop_profile(app: State<'_, App>, id: String) -> Result<(), String> {
    sessions::stop_any(&app.root, Some(&app.live), &id).await?;
    app.live.clear(&id);
    audit::record(&app.root, "stop", &id, "ok", "");
    Ok(())
}

#[tauri::command]
async fn stop_all(app: State<'_, App>) -> Result<usize, String> {
    let n = sessions::stop_all_any(&app.root, &app.live).await;
    audit::record(&app.root, "stop", "all", "ok", &format!("{n} profiles"));
    Ok(n)
}

/// Arrange every live browser window into a grid filling the work area.
/// Headless sessions have no window to move and are skipped.
#[tauri::command]
async fn tile_windows(app: State<'_, App>, cascade: Option<bool>) -> Result<Value, String> {
    sessions::tile_all(&app.root, &app.live, cascade.unwrap_or(false)).await
}

#[tauri::command]
async fn open_url(app: State<'_, App>, id: String, url: String) -> Result<(), String> {
    let port = sessions::any_port(&app.root, Some(&app.live), &id).ok_or_else(|| format!("{id} is not running"))?;
    sessions::open_url(port, &url).await
}

/* ------------------------------------------------------------------ inspection */

#[tauri::command]
async fn privacy_check(app: State<'_, App>, id: String, headless: Option<bool>) -> Result<Value, String> {
    let p = store::load(&app.root, &id)?;
    // Never disturb a live session: it would kill the profile's cookies-in-use.
    if sessions::any_port(&app.root, Some(&app.live), &id).is_some() {
        return Err("Stop this profile first — the check opens its own session".into());
    }
    let _probe = app.live.begin_probe(&id)?;
    let o = opts(&app, headless.unwrap_or(true))?;
    // If the proxy has a recorded exit IP, the egress row can prove the tunnel.
    let expected = proxies::expected_exit(&app.root, &p);
    let rows = privacy::run(&p, o, expected).await?;
    let t = privacy::tally(&rows);
    audit::record(
        &app.root,
        "privacy_check",
        &id,
        if t["fail"].as_u64().unwrap_or(0) > 0 { "fail" } else { "ok" },
        &format!("{} pass / {} warn / {} fail", t["pass"], t["warn"], t["fail"]),
    );
    Ok(json!({ "rows": rows, "tally": t }))
}

#[tauri::command]
async fn fingerprint_profile(app: State<'_, App>, id: String, headless: Option<bool>) -> Result<Value, String> {
    let p = store::load(&app.root, &id)?;
    if sessions::any_port(&app.root, Some(&app.live), &id).is_some() {
        return Err("Stop this profile first — the probe launches its own session".into());
    }
    let _probe = app.live.begin_probe(&id)?;
    let o = opts(&app, headless.unwrap_or(true))?;
    let mut s = launch::launch(&p, &o).await?;
    let report = s.cdp.eval(Some(&s.page_session), fingerprint::REPORT_JS).await;
    // Kill and wait before `?`: dropping the Session while Chrome is alive
    // would seal files the browser is still writing.
    sessions::kill_tree(s.child.id());
    let _ = s.child.wait();
    Ok(json!({ "report": report? }))
}

#[tauri::command]
async fn verify_profile(app: State<'_, App>, id: String) -> Result<Value, String> {
    let p = store::load(&app.root, &id)?;
    if sessions::any_port(&app.root, Some(&app.live), &id).is_some() {
        return Err("Stop this profile first — the probe launches its own session".into());
    }
    let _probe = app.live.begin_probe(&id)?;
    let o = opts(&app, true)?;
    let mut s = launch::launch(&p, &o).await?;
    let first = s.cdp.eval(Some(&s.page_session), fingerprint::REPORT_JS).await;
    let reloaded = s.cdp.call(Some(&s.page_session), "Page.reload", json!({})).await;
    let second = if reloaded.is_ok() {
        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        Some(s.cdp.eval(Some(&s.page_session), fingerprint::REPORT_JS).await)
    } else {
        None
    };
    sessions::kill_tree(s.child.id());
    let _ = s.child.wait();
    reloaded?;
    let (first, second) = (first?, second.ok_or("reload did not run")??);
    Ok(json!({ "first": first, "second": second, "stable": first == second }))
}

#[tauri::command]
async fn perf_check(app: State<'_, App>, id: String, samples: Option<usize>) -> Result<Value, String> {
    let p = store::load(&app.root, &id)?;
    if sessions::any_port(&app.root, Some(&app.live), &id).is_some() {
        return Err("Stop this profile first — the benchmark launches its own session".into());
    }
    let _probe = app.live.begin_probe(&id)?;
    let o = opts(&app, true)?;
    let b = perf::run(&p, &o, samples.unwrap_or(10)).await;
    Ok(serde_json::to_value(&b).map_err(|e| e.to_string())?)
}

/* ------------------------------------------------------------------ proxies */

#[tauri::command]
fn add_proxy(app: State<'_, App>, input: String, label: String, group: String) -> Result<proxies::ProxySpec, String> {
    proxies::add(&app.root, &input, &label, &group).map(|s| s.redacted_spec())
}

#[tauri::command]
fn edit_proxy(app: State<'_, App>, id: String, input: String, label: String, group: String) -> Result<proxies::ProxySpec, String> {
    proxies::edit(&app.root, &id, &input, Some(&label), Some(&group)).map(|s| s.redacted_spec())
}

#[tauri::command]
fn delete_proxy(app: State<'_, App>, id: String) -> Result<(), String> {
    proxies::remove_detaching(&app.root, &id)?;
    Ok(())
}

/// Real reachability + exit-IP check. Blocking (curl), so off the UI thread.
#[tauri::command]
async fn check_proxy(app: State<'_, App>, id: String) -> Result<proxies::Check, String> {
    proxies::check_one(&app.root, &id).await
}

#[tauri::command]
async fn check_all_proxies(app: State<'_, App>) -> Result<Vec<proxies::Check>, String> {
    let root = app.root.clone();
    let out = proxies::check_all(&root, 8).await?;
    for (id, c) in &out {
        audit::record(&root, "proxy_check", "", &c.status, id);
    }
    Ok(out.into_iter().map(|(_, c)| c).collect())
}

/* ------------------------------------------------------------------ cookies */

#[tauri::command]
async fn cookies_export(app: State<'_, App>, id: String, path: Option<String>) -> Result<String, String> {
    let port = sessions::any_port(&app.root, Some(&app.live), &id).ok_or_else(|| format!("{id} is not running"))?;
    let (cookies, truncated) = sessions::export_cookies(port).await?;
    let path = match path {
        Some(p) if !p.trim().is_empty() => std::path::PathBuf::from(p),
        _ => {
            let dir = app.root.join("profiles").join(&id);
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            dir.join(format!("cookies-{}.json", proxies::now()))
        }
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let text = serde_json::to_string_pretty(&cookies).map_err(|e| e.to_string())?;
    antidetect_core::store::write_atomic(&path, text.as_bytes())?;
    let note = if truncated { format!(" (capped at {})", sessions::MAX_COOKIE_EXPORT) } else { String::new() };
    audit::record(&app.root, "cookie_export", &id, "ok", &format!("{}{note}", path.display()));
    Ok(path.display().to_string())
}

/// Native pickers. Typing absolute paths into the UI was the single worst
/// rough edge: nobody selling this expects to paste C:\Users\....
#[tauri::command]
async fn pick_folder(title: Option<String>) -> Option<String> {
    rfd::FileDialog::new()
        .set_title(title.unwrap_or_else(|| "Choose a folder".into()))
        .pick_folder()
        .map(|p| p.display().to_string())
}

#[tauri::command]
async fn pick_file(title: Option<String>, filter: Option<String>) -> Option<String> {
    let mut d = rfd::FileDialog::new().set_title(title.unwrap_or_else(|| "Choose a file".into()));
    match filter.as_deref() {
        Some("Dolphin archive") => d = d.add_filter("Dolphin archive", &["zip"]),
        Some(name) => d = d.add_filter(name, &["json", "txt"]),
        None => {}
    }
    d.pick_file().map(|p| p.display().to_string())
}

#[tauri::command]
fn save_file_dialog(title: Option<String>, name: String) -> Option<String> {
    rfd::FileDialog::new()
        .set_title(title.unwrap_or_else(|| "Save as".into()))
        .set_file_name(name)
        .save_file()
        .map(|p| p.display().to_string())
}

#[tauri::command]
async fn cookies_import(app: State<'_, App>, id: String, path: String) -> Result<usize, String> {
    let port = sessions::any_port(&app.root, Some(&app.live), &id).ok_or_else(|| format!("{id} is not running"))?;
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("not cookies JSON: {e}"))?;
    let arr = v
        .get("cookies")
        .and_then(Value::as_array)
        .cloned()
        .or_else(|| v.as_array().cloned())
        .ok_or("expected a cookie array")?;
    let n = sessions::import_cookies(port, &arr).await?;
    audit::record(&app.root, "cookie_import", &id, "ok", &format!("{n} cookies"));
    Ok(n)
}

/* ------------------------------------------------------------------ settings / api */


/// Re-encrypting every sealed file while a browser holds those files open
/// either fails mid-way or leaves the running browser with a key that is
/// about to change. Refuse instead asking the operator to close browsers.
fn no_live_browsers(root: &std::path::Path, live: &sessions::Manager, what: &str) -> Result<(), String> {
    let running = sessions::all_live(root, live);
    let launching = live.launching();
    if running.is_empty() && launching.is_empty() {
        return Ok(());
    }
    Err(format!(
        "Stop all browsers before {what} ({} running{}).",
        running.len(),
        if launching.is_empty() { String::new() } else { format!(", {} launching", launching.len()) }
    ))
}

#[tauri::command]
fn vault_enable(app: State<'_, App>, password: String) -> Result<Value, String> {
    if password.len() < 6 {
        return Err("master password must be at least 6 characters".into());
    }
    no_live_browsers(&app.root, &app.live, "enabling the master password")?;
    let out = antidetect_core::vault::master_enable(&app.root, &password)?;
    // Keep the key in this process, not in an env var: children never inherit
    // it, and the next GUI start asks for the password again.
    antidetect_core::vault::unlock(&app.root, &password)?;
    audit::record(&app.root, "vault", "", "ok", "master password enabled");
    Ok(out)
}

#[tauri::command]
fn vault_disable(app: State<'_, App>, password: String) -> Result<Value, String> {
    no_live_browsers(&app.root, &app.live, "disabling the master password")?;
    let out = antidetect_core::vault::master_disable(&app.root, &password)?;
    antidetect_core::vault::lock();
    audit::record(&app.root, "vault", "", "ok", "master password disabled");
    Ok(out)
}

#[tauri::command]
fn vault_unlock(app: State<'_, App>, password: String) -> Result<Value, String> {
    antidetect_core::vault::unlock(&app.root, &password)?;
    audit::record(&app.root, "vault", "", "ok", "vault unlocked");
    Ok(json!({ "unlocked": true }))
}

/// Apply only the fields present in a settings patch. Shared by the Tauri
/// command and HTTP PATCH so neither can revert a field it did not touch.
fn apply_settings_patch(s: &mut settings::Settings, body: &Value) -> Result<bool, String> {
    let mut token_changed = false;
    if let Some(v) = body.get("headless_default").and_then(Value::as_bool) {
        s.headless_default = v;
    }
    if let Some(v) = body.get("max_concurrent").and_then(Value::as_u64) {
        // 0 means unlimited; anything huge would also be accepted but is never
        // intended. Keep the same cap the API and the CLI enforce.
        s.max_concurrent = (v as usize).min(500);
    }
    if let Some(v) = body.get("backup_keep").and_then(Value::as_u64) {
        s.backup_keep = (v as usize).min(1000);
    }
    if let Some(v) = body.get("encrypt_profile_data").and_then(Value::as_bool) {
        s.encrypt_profile_data = v;
    }
    if let Some(v) = body.get("keep_logs").and_then(Value::as_bool) {
        s.keep_logs = v;
    }
    if let Some(v) = body.get("api_enabled").and_then(Value::as_bool) {
        s.api_enabled = v;
    }
    if let Some(v) = body.get("api_port").and_then(Value::as_u64) {
        if v < 1024 || v > 65535 {
            return Err("api_port must be between 1024 and 65535".into());
        }
        s.api_port = v as u16;
    }
    if let Some(v) = body.get("api_token").and_then(Value::as_str) {
        let v = v.trim();
        if v.len() < 16 {
            return Err("api_token must be at least 16 characters".into());
        }
        if body.get("api_token").and_then(Value::as_str).map(str::trim).is_some_and(|t| t != v) {
            return Err("api_token must not have leading or trailing whitespace".into());
        }
        token_changed = s.api_token != v;
        s.api_token = v.to_string();
    }
    Ok(token_changed)
}

#[tauri::command]
async fn save_settings(app: State<'_, App>, s: Value) -> Result<settings::Settings, String> {
    let (token_changed, saved) = settings::update(&app.root, |cur| {
        let token_changed = apply_settings_patch(cur, &s)?;
        Ok((token_changed, cur.clone()))
    })?;
    // The running API reads this cell per request; without the update a saved
    // token edit would only take effect after a restart.
    if token_changed {
        if let Ok(mut t) = app.api_token.write() {
            *t = saved.api_token.clone();
        }
    }
    // Reconcile the listener with the saved toggle: turning it off really
    // stops the port; a port change restarts it; enabling starts it.
    let bound = api_bound(&app);
    let want = saved.api_enabled.then(|| if saved.api_port == 0 { 0 } else { saved.api_port });
    let matched = match (bound, want) {
        (Some(p), Some(w)) => w == 0 || p == w,
        (None, None) => true,
        _ => false,
    };
    if !matched {
        if let Some(old) = stop_bound_api(&app.api) {
            audit::record(&app.root, "api", "", "ok", &format!("stopped :{old}"));
        }
        if saved.api_enabled {
            serve_api(&app.root, &app.live, &app.api, &app.api_token).await?;
        }
    }
    Ok(saved)
}

#[tauri::command]
fn rotate_token(app: State<'_, App>) -> Result<String, String> {
    let token = settings::update(&app.root, |s| {
        s.api_token = settings::token();
        Ok(s.api_token.clone())
    })?;
    // Live rotation: the already-running API checks this cell on every request,
    // so the old token stops working and the new one works immediately.
    if let Ok(mut t) = app.api_token.write() {
        *t = token.clone();
    }
    Ok(token)
}

#[tauri::command]
async fn start_api(app: State<'_, App>) -> Result<u16, String> {
    serve_api(&app.root, &app.live, &app.api, &app.api_token).await
}

/// Boxed because the HTTP `PATCH /settings` route can rebind the listener from
/// inside the server's own handler: the future is recursive, and an opaque
/// `async fn` future cannot prove `Send` across that cycle.
fn serve_api<'a>(
    root: &'a std::path::Path,
    live: &'a sessions::Manager,
    slot: &'a std::sync::Arc<std::sync::Mutex<Option<api::Api>>>,
    token: &'a std::sync::Arc<std::sync::RwLock<String>>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<u16, String>> + Send + 'a>> {
    Box::pin(async move {
    if let Some(port) = slot.lock().ok().and_then(|g| g.as_ref().map(|a| a.port)) {
        return Ok(port);
    }
    let s = settings::load(root);
    let api_root = root.to_path_buf();
    let api_live = live.clone();
    let ctl = ApiCtl { root: root.to_path_buf(), live: live.clone(), slot: slot.clone(), token: token.clone() };
    let api = api::serve(s, token.clone(), move |method, segs, body| {
        let root = api_root.clone();
        let live = api_live.clone();
        let ctl = ctl.clone();
        Box::pin(async move { api_route_ctl(&root, &live, Some(&ctl), method, segs, body).await })
    })
    .await?;
    let port = api.port;
    if let Ok(mut g) = slot.lock() {
        *g = Some(api);
    }
    audit::record(root, "api", "", "ok", &format!("listening on 127.0.0.1:{port}"));
    Ok(port)
    })
}

/// Handles the running HTTP server needs so `PATCH /settings` can rotate the
/// token cell and rebind the listener instead of only writing the file.
#[derive(Clone)]
struct ApiCtl {
    root: std::path::PathBuf,
    live: sessions::Manager,
    slot: std::sync::Arc<std::sync::Mutex<Option<api::Api>>>,
    token: std::sync::Arc<std::sync::RwLock<String>>,
}

/// Route table shared by the local API. Reads the store, so UI and API can never
/// disagree about what exists; launch/stop go through the same `Manager` the UI
/// uses, so a profile cannot be started twice from two places.
#[cfg(test)]
async fn api_route(
    root: &std::path::Path,
    live: &sessions::Manager,
    method: &str,
    segs: &[String],
    body: &Value,
) -> Result<Value, String> {
    api_route_ctl(root, live, None, method, segs, body).await
}

async fn api_route_ctl(
    root: &std::path::Path,
    live: &sessions::Manager,
    ctl: Option<&ApiCtl>,
    method: &str,
    segs: &[String],
    body: &Value,
) -> Result<Value, String> {
    let head = segs.first().map(String::as_str).unwrap_or("");
    let id = segs.get(1).map(String::as_str).unwrap_or("");
    let action = segs.get(2).map(String::as_str).unwrap_or("");
    match (method, head, segs.len()) {
        ("GET", "profiles", 1) => {
            let all = store::list(root);
            // Pagination is opt-in: a bare GET /profiles still returns the plain
            // array every existing client expects. With limit/offset it returns
            // {profiles, total, limit, offset} so a large library can be paged.
            // Present-but-invalid is an error, not a silent fallback: a typo
            // must not quietly hand a paging client the whole library.
            let uint = |name: &str, min: u64| -> Result<Option<u64>, String> {
                let Some(v) = body.get(name) else { return Ok(None) };
                let n = match v {
                    Value::Number(n) => n.as_u64(),
                    Value::String(t) => t.trim().parse::<u64>().ok(),
                    _ => None,
                };
                match n {
                    Some(n) if n >= min => Ok(Some(n)),
                    _ => Err(format!("bad {name}: expected an integer >= {min}")),
                }
            };
            let limit = uint("limit", 1)?;
            let offset = uint("offset", 0)?.unwrap_or(0) as usize;
            let redact = |v: Vec<Profile>| -> Vec<Value> { v.iter().map(|p| p.redacted_json()).collect() };
            match limit {
                None => Ok(json!(redact(all))),
                Some(limit) => {
                    let total = all.len();
                    let limit = limit as usize;
                    let page: Vec<Profile> = all.into_iter().skip(offset).take(limit).collect();
                    Ok(json!({ "profiles": redact(page), "total": total, "limit": limit, "offset": offset }))
                }
            }
        }
        ("POST", "profiles", 1) => {
            let name = body.get("name").and_then(Value::as_str).unwrap_or("api profile");
            let mut p = Profile::generate(name, &antidetect_core::chrome_version_hint(root));
            // Never overwrite an existing id: that would hand a new identity to
            // the old profile's cookie jar.
            if store::taken(root, &p.id) {
                return Err(format!("a profile with id \"{}\" already exists", p.id));
            }
            if let Some(pid) = body.get("proxy_id").and_then(Value::as_str) {
                p.proxy_id = Some(pid.to_string());
                align_geo(root, &mut p);
            }
            store::create_new(root, &p)?;
            audit::record(root, "create", &p.id, "ok", "via api");
            Ok(p.redacted_json())
        }
        ("GET", "profiles", 2) => Ok(store::load(root, id)?.redacted_json()),
        ("DELETE", "profiles", 2) => {
            live.refuse_if_launching(id)?;
            if sessions::any_port(root, Some(live), id).is_some() {
                sessions::stop_any(root, Some(live), id).await?;
                live.clear(id);
            }
            store::remove(root, id)?;
            audit::record(root, "remove", id, "ok", "via api");
            Ok(json!({ "deleted": id }))
        }
        // The whole point of the API for an operator: start and stop browsers
        // from a script, exactly like the UI button does.
        ("POST", "profiles", 3) if action == "launch" => {
            let p = store::load(root, id)?;
            if sessions::any_port(root, Some(live), id).is_some() {
                return Err(format!("{id} is already running"));
            }
            let setting = settings::load(root);
            let headless = body.get("headless").and_then(Value::as_bool).unwrap_or(setting.headless_default);
            let mut o = antidetect_core::launch_opts(root, headless)?;
            // `POST /launch {"window_position":[x,y]}` places the first window.
            o.position = body
                .get("window_position")
                .and_then(Value::as_array)
                .and_then(|a| Some((a.first()?.as_i64()? as i32, a.get(1)?.as_i64()? as i32)));
            o.allow_dead_proxy = body.get("allow_dead_proxy").and_then(Value::as_bool).unwrap_or(false);
            let l = live.launch(&p, o).await.map_err(|e| {
                audit::record(root, "launch", id, "fail", &e);
                e
            })?;
            audit::record(root, "launch", id, "ok", &format!("pid {} port {} ready {}ms", l.pid, l.port, l.ready_ms));
            Ok(json!(l))
        }
        ("POST", "profiles", 3) if action == "stop" => {
            sessions::stop_any(root, Some(live), id).await?;
            live.clear(id);
            audit::record(root, "stop", id, "ok", "via api");
            Ok(json!({ "stopped": id }))
        }
        ("GET", "profiles", 3) if action == "status" => Ok(match sessions::all_live(root, live).into_iter().find(|l| l.id == id) {
            Some(l) => json!({ "running": true, "pid": l.pid, "port": l.port, "headless": l.headless, "external": l.pid == 0 }),
            None => json!({ "running": false }),
        }),
        ("POST", "profiles", 3) if action == "open" => {
            let url = body.get("url").and_then(Value::as_str).ok_or("body needs {url}")?;
            let port = sessions::any_port(root, Some(live), id).ok_or_else(|| format!("{id} is not running"))?;
            sessions::open_url(port, url).await?;
            Ok(json!({ "opened": url }))
        }
        ("GET", "live", 1) => Ok(json!(sessions::all_live(root, live))),
        ("POST", "stop-all", 1) => Ok(json!({ "stopped": sessions::stop_all_any(root, live).await })),
        ("POST", "tile", 1) => {
            let cascade = body.get("cascade").and_then(Value::as_bool).unwrap_or(false);
            sessions::tile_all(root, live, cascade).await
        }
        ("PATCH", "profiles", 2) => {
            let obj = body.as_object().ok_or("body must be an object")?;
            let out = store::update(root, id, |p| {
                let before = (p.proxy_id.clone(), p.proxy.as_ref().map(|x| x.url.clone()));
                for (k, v) in obj {
                    let s = match v {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    if let Err(e) = p.apply_field(k, &s) {
                        return Err(format!("{k}: {e}"));
                    }
                }
                // Realign only when the proxy actually changed, matching the GUI
                // picker (which writes proxy_id solely on a real change): echoing
                // the current value back must not silently rewrite clock/locale.
                let after = (p.proxy_id.clone(), p.proxy.as_ref().map(|x| x.url.clone()));
                if after != before {
                    align_geo(root, p);
                }
                Ok(p.redacted_json())
            })?;
            audit::record(root, "update", id, "ok", "via api");
            Ok(out)
        }
        // Clone a profile (fingerprint + settings, fresh data dir, no cookies
        // or extensions) — same rules as the GUI button.
        ("POST", "profiles", 3) if action == "duplicate" => {
            let name = body.get("name").and_then(Value::as_str).unwrap_or("");
            Ok(store::duplicate(root, id, name, Some("via api"))?.redacted_json())
        }
        ("POST", "profiles", 3) if action == "reset-fingerprint" => {
            Ok(store::reset_fingerprint(root, id, Some("via api"))?.redacted_json())
        }
        // `cookies_export` writes the live jar, so it goes through the same
        // session manager the UI uses instead of reading files directly.
        // Hand external automation (Puppeteer `connect({ browserURL })`, Selenium
        // 4 `debuggerAddress`) the running profile's CDP WebSocket. The port is
        // loopback-only and this route is token-gated, so the browser's own
        // DevTools endpoint is not exposed any wider than the API.
        ("GET", "profiles", 3) if action == "cdp" || action == "ws" => {
            let port = sessions::any_port(root, Some(live), id).ok_or_else(|| format!("{id} is not running"))?;
            let ws = sessions::browser_ws(port).await?;
            Ok(json!({ "ws": ws, "port": port }))
        }
        ("GET", "profiles", 3) if action == "logs" => {
            let n = body
                .get("lines")
                .and_then(|v| match v {
                    Value::Number(n) => n.as_u64(),
                    Value::String(t) => t.trim().parse::<u64>().ok(),
                    _ => None,
                })
                .map(|v| v.clamp(1, 500) as usize)
                .unwrap_or(60);
            let text = antidetect_core::launch::read_launch_log(root, id, n)
                .map_err(|_| format!("no launch log for {id} yet"))?;
            Ok(json!({ "id": id, "log": text }))
        }
        ("GET", "profiles", 3) if action == "totp" => {
            let p = store::load(root, id)?;
            if p.totp_secret.is_empty() {
                return Err(format!("{id} has no TOTP secret"));
            }
            let now = proxies::now();
            let code = antidetect_core::totp::code_at(&p.totp_secret, now, 6)?;
            Ok(json!({ "code": code, "seconds_left": antidetect_core::totp::seconds_left(now), "period": 30 }))
        }
        ("GET", "profiles", 3) if action == "cookies" => {
            let port = sessions::any_port(root, Some(live), id).ok_or_else(|| format!("{id} is not running"))?;
            let (cookies, truncated) = sessions::export_cookies(port).await?;
            Ok(json!({ "cookies": cookies, "truncated": truncated, "max": sessions::MAX_COOKIE_EXPORT }))
        }
        ("POST", "profiles", 3) if action == "cookies" => {
            let port = sessions::any_port(root, Some(live), id).ok_or_else(|| format!("{id} is not running"))?;
            let path = body.get("path").and_then(Value::as_str).ok_or("body needs {path}")?;
            let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
            let v: Value = serde_json::from_str(&text).map_err(|e| format!("not cookies JSON: {e}"))?;
            let arr = v
                .get("cookies")
                .and_then(Value::as_array)
                .cloned()
                .or_else(|| v.as_array().cloned())
                .ok_or("expected a cookie array")?;
            let n = sessions::import_cookies(port, &arr).await?;
            audit::record(root, "cookie_import", id, "ok", &format!("{n} cookies"));
            Ok(json!({ "imported": n }))
        }
        ("GET", "profiles", 3) if action == "extensions" => {
            store::load(root, id)?;
            Ok(json!(antidetect_core::extensions::list(root, id)?))
        }
        ("POST", "profiles", 3) if action == "extensions" => {
            store::load(root, id)?;
            let path = body.get("path").and_then(Value::as_str).ok_or("body needs {path}")?;
            Ok(json!(antidetect_core::extensions::add(root, id, path)?))
        }
        ("DELETE", "profiles", 4) if action == "extensions" && !segs.get(3).map(String::as_str).unwrap_or("").is_empty() => {
            store::load(root, id)?;
            let name = segs.get(3).map(String::as_str).unwrap_or("");
            audit::record(root, "extension-remove", id, "ok", name);
            Ok(json!(antidetect_core::extensions::remove(root, id, name)?))
        }
        // Group-wide extension management: one call installs/removes the same
        // unpacked extension across every profile in a group (add_group).
        ("GET", "groups", 3) if action == "extensions" => {
            let mut seen = std::collections::BTreeMap::<String, Value>::new();
            for p in store::list(root).into_iter().filter(|p| p.group == id) {
                for x in antidetect_core::extensions::list(root, &p.id).unwrap_or_default() {
                    seen.entry(x.slug.clone()).or_insert_with(|| json!({ "slug": x.slug, "name": x.name, "version": x.version }));
                }
            }
            Ok(json!({ "group": id, "extensions": seen.into_values().collect::<Vec<_>>() }))
        }
        ("POST", "groups", 3) if action == "extensions" => {
            let path = body.get("path").and_then(Value::as_str).ok_or("body needs {path}")?;
            let r = antidetect_core::extensions::add_group(root, id, path)?;
            let ok = r.iter().filter(|x| x.ok).count();
            let status = if ok == r.len() { "ok" } else if ok == 0 { "fail" } else { "partial" };
            audit::record(root, "extension_add_group", id, status, &format!("{ok}/{} profiles", r.len()));
            Ok(json!({ "results": r }))
        }
        ("DELETE", "groups", 4) if action == "extensions" => {
            let name = segs.get(3).map(String::as_str).unwrap_or("");
            let r = antidetect_core::extensions::remove_group(root, id, name)?;
            let ok = r.iter().filter(|x| x.ok).count();
            let status = if ok == r.len() { "ok" } else if ok == 0 { "fail" } else { "partial" };
            audit::record(root, "extension_remove_group", id, status, &format!("{ok}/{} profiles", r.len()));
            Ok(json!({ "results": r }))
        }
        ("POST", "assign-geo", 1) => {
            let ids: Vec<String> = body
                .get("ids")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            let country = body.get("country").and_then(Value::as_str).unwrap_or("").to_string();
            if ids.is_empty() {
                return Err("body must carry a non-empty \"ids\" array".into());
            }
            let done = antidetect_core::proxies::assign_by_geo(root, &ids, &country)?;
            audit::record(
                root,
                "geo_assign",
                "",
                "ok",
                &format!("{} profiles → {} (country {})", done.len(), done[0].1, if country.trim().is_empty() { "any" } else { country.trim() }),
            );
            Ok(json!({
                "assigned": done.iter().map(|(id, px, cc)| json!({ "id": id, "proxy_id": px, "country": cc })).collect::<Vec<_>>()
            }))
        }
        ("POST", "import", 1) => {
            let text = body.get("text").and_then(Value::as_str).ok_or("body needs {text}")?;
            Ok(antidetect_core::importer::import_text(root, text).to_json())
        }
        ("GET", "proxies", 1) => Ok(json!(proxies::list(root).iter().map(|p| p.redacted_spec()).collect::<Vec<_>>())),
        ("POST", "proxies", 1) => {
            let input = body.get("input").and_then(Value::as_str).ok_or("body needs {input}")?;
            let label = body.get("label").and_then(Value::as_str).unwrap_or("");
            let group = body.get("group").and_then(Value::as_str).unwrap_or("");
            Ok(json!(proxies::add(root, input, label, group)?.redacted_spec()))
        }
        ("PATCH", "proxies", 2) => {
            let input = body.get("input").and_then(Value::as_str).ok_or("body needs {input}")?;
            let label = body.get("label").and_then(Value::as_str);
            let group = body.get("group").and_then(Value::as_str);
            Ok(json!(proxies::edit(root, id, input, label, group)?.redacted_spec()))
        }
        ("DELETE", "proxies", 2) => {
            let detached = proxies::remove_detaching(root, id)?;
            audit::record(root, "proxy_delete", id, "ok", &format!("detached {detached} profiles"));
            Ok(json!({ "deleted": id, "detached": detached }))
        }
        ("POST", "proxies", 2) if id == "check-all" => {
            let out = proxies::check_all(root, 8).await?;
            for (id, c) in &out {
                audit::record(root, "proxy_check", "", &c.status, id);
            }
            Ok(json!(out.into_iter().map(|(id, check)| json!({ "id": id, "check": check })).collect::<Vec<_>>()))
        }
        ("POST", "proxies", n) if (n == 2 && id != "rotate") || (n == 3 && action == "check") => {
            Ok(json!(proxies::check_one(root, id).await?))
        }
        ("GET", "templates", 1) => Ok(antidetect_core::templates::to_json(root)),
        ("POST", "templates", 1) => {
            let t: antidetect_core::templates::Template =
                serde_json::from_value(body.clone()).map_err(|e| format!("bad template: {e}"))?;
            Ok(json!(antidetect_core::templates::upsert(root, t)?))
        }
        ("DELETE", "templates", 2) => {
            antidetect_core::templates::remove(root, id)?;
            Ok(json!({ "removed": id }))
        }
        ("POST", "templates", 3) if action == "create" && !id.is_empty() => {
            let name = body.get("name").and_then(Value::as_str).ok_or("body needs {name}")?;
            Ok(antidetect_core::templates::create_saved(root, id, name)?.redacted_json())
        }
        ("GET", "schedule", 1) => Ok(antidetect_core::schedule::to_json(root, antidetect_core::proxies::now())),
        ("POST", "schedule", 1) => {
            let action = body.get("action").and_then(Value::as_str).ok_or("body needs {action: launch|stop}")?;
            let profiles: Vec<String> = body
                .get("profiles")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                .unwrap_or_default();
            let at = body.get("at").and_then(Value::as_u64).ok_or("body needs {at: unix seconds}")?;
            let repeat = body.get("repeat_secs").and_then(Value::as_u64).unwrap_or(0);
            Ok(json!(antidetect_core::schedule::add(root, action, profiles, at, repeat)?))
        }
        ("POST", "schedule", 2) if id == "run" => {
            let results = run_schedule_due(root, live).await;
            Ok(json!({ "fired": results }))
        }
        ("DELETE", "schedule", 2) => {
            antidetect_core::schedule::remove(root, id)?;
            Ok(json!({ "removed": id }))
        }
        ("GET", "schedule", 2) if id == "list" => Ok(antidetect_core::schedule::to_json(root, antidetect_core::proxies::now())),
        ("POST", "export", 1) => {
            let secrets = body.get("secrets").and_then(Value::as_bool).unwrap_or(false);
            let path = match body.get("path").and_then(Value::as_str) {
                Some(p) if !p.trim().is_empty() => Some(std::path::PathBuf::from(p)),
                _ => None,
            };
            let out = antidetect_core::bundle::export(root, path, secrets)?;
            audit::record(root, "export", "", "ok", &out);
            Ok(json!({ "path": out }))
        }
        ("POST", "import-bundle", 1) => {
            let path = body.get("path").and_then(Value::as_str).ok_or("body needs {path}")?;
            let r = antidetect_core::bundle::import(root, std::path::Path::new(path))?;
            audit::record(root, "import", "", "ok", &format!("{} added, {} skipped", r["added"], r["skipped"]));
            Ok(r)
        }
        ("POST", "import-dolphin", 1) => {
            let path = body.get("path").and_then(Value::as_str).ok_or("body needs {path}")?;
            antidetect_core::dolphin_import::import_path(root, std::path::Path::new(path))
        }
        ("POST", "backup", 1) => {
            let path = match body.get("path").and_then(Value::as_str) {
                Some(p) if !p.trim().is_empty() => std::path::PathBuf::from(p),
                _ => root.join("exports").join(format!("backup-{}.json", proxies::now())),
            };
            let info = antidetect_core::backup::create(root, &path)?;
            audit::record(root, "backup", "", "ok", &path.display().to_string());
            Ok(info)
        }
        ("POST", "backup", 2) if id == "verify" => {
            let path = body.get("path").and_then(Value::as_str).ok_or("body needs {path}")?;
            let info = antidetect_core::backup::verify(root, std::path::Path::new(path))?;
            audit::record(root, "backup_verify", "", if info.get("ok").and_then(Value::as_bool) == Some(true) { "ok" } else { "conflict" }, path);
            Ok(info)
        }
        ("POST", "restore", 1) => {
            no_live_browsers(root, live, "restoring a backup")?;
            let path = body.get("path").and_then(Value::as_str).ok_or("body needs {path}")?;
            let overwrite = body.get("overwrite").and_then(Value::as_bool).unwrap_or(false);
            let r = antidetect_core::backup::restore(root, std::path::Path::new(path), overwrite)?;
            audit::record(root, "restore", "", "ok", path);
            Ok(r)
        }
        ("GET", "audit", _) => {
            let kind = body.get("kind").and_then(Value::as_str);
            let status = body.get("status").and_then(Value::as_str);
            let profile = body.get("profile").and_then(Value::as_str);
            let limit = match body.get("limit") {
                Some(Value::Number(n)) => n.as_u64().unwrap_or(100) as usize,
                Some(Value::String(t)) => t.trim().parse().unwrap_or(100),
                _ => 100,
            };
            let events = audit::query(root, kind, status, profile, limit.min(1000));
            Ok(json!({ "events": events }))
        }
        ("GET", "doctor", 1) => Ok(antidetect_core::doctor::check(root)),
        ("POST", "doctor", 2) if id == "fix" => {
            let removed = antidetect_core::doctor::fix_orphans(root);
            audit::record(root, "doctor", "", "ok", &format!("removed orphans: {removed:?}"));
            Ok(json!({ "removed": removed }))
        }
        ("POST", "proxies", 2) if id == "rotate" => {
            let group = body.get("group").and_then(Value::as_str).ok_or("body needs {group}")?;
            let moved: Vec<Value> = proxies::rotate_group(root, group)?
                .into_iter()
                .map(|(id, proxy_id)| json!({ "id": id, "proxy_id": proxy_id }))
                .collect();
            Ok(json!({ "group": group, "moved": moved }))
        }
        ("POST", "vault", 2) if id == "enable" => {
            let pw = body.get("password").and_then(Value::as_str).ok_or("body needs {password}")?;
            if pw.len() < 6 {
                return Err("master password must be at least 6 characters".into());
            }
            if !sessions::all_live(root, live).is_empty() || !live.launching().is_empty() {
                return Err("Stop all browsers before enabling the master password.".into());
            }
            let out = antidetect_core::vault::master_enable(root, pw)?;
            // Keep the running process able to open profiles it just sealed,
            // without putting the password in an environment children inherit.
            antidetect_core::vault::unlock(root, pw)?;
            audit::record(root, "vault", "", "ok", "master password enabled");
            Ok(out)
        }
        ("POST", "vault", 2) if id == "disable" => {
            let pw = body.get("password").and_then(Value::as_str).ok_or("body needs {password}")?;
            if !sessions::all_live(root, live).is_empty() || !live.launching().is_empty() {
                return Err("Stop all browsers before disabling the master password.".into());
            }
            let out = antidetect_core::vault::master_disable(root, pw)?;
            antidetect_core::vault::lock();
            audit::record(root, "vault", "", "ok", "master password disabled");
            Ok(out)
        }
        ("POST", "vault", 2) if id == "unlock" => {
            let pw = body.get("password").and_then(Value::as_str).ok_or("body needs {password}")?;
            antidetect_core::vault::unlock(root, pw)?;
            Ok(json!({ "unlocked": true }))
        }
        ("GET", "vault", 1) => {
            let enabled = antidetect_core::vault::master_enabled(root);
            Ok(json!({
                "master_password": enabled,
                "locked": enabled && !antidetect_core::vault::is_unlocked(root),
                "os_keystore": cfg!(windows),
            }))
        }
        ("GET", "settings", 1) => {
            let s = settings::load(root);
            Ok(json!({
                "headless_default": s.headless_default,
                "api_enabled": s.api_enabled,
                "api_port": s.api_port,
                "max_concurrent": s.max_concurrent,
                "backup_keep": s.backup_keep,
                "keep_logs": s.keep_logs,
                "encrypt_profile_data": s.encrypt_profile_data,
                "master_password": antidetect_core::vault::master_enabled(root),
            }))
        }
        ("PATCH", "settings", 1) => {
            let (token_changed, s, before) = settings::update(root, |s| {
                let before = (s.api_enabled, s.api_port);
                let token_changed = apply_settings_patch(s, body)?;
                Ok((token_changed, s.clone(), before))
            })?;
            audit::record(root, "settings", "", "ok", "via api");
            let mut restart_required = false;
            let mut api_bound_now: Option<u16> = None;
            if token_changed {
                // The running server reads this cell on every request, so a new
                // token applies immediately — and the request that made the
                // change is already past the auth check.
                if let Some(c) = ctl {
                    if let Ok(mut t) = c.token.write() {
                        *t = s.api_token.clone();
                    }
                    restart_required = false;
                } else {
                    restart_required = true;
                }
            }
            if before != (s.api_enabled, s.api_port) {
                if let Some(c) = ctl {
                    match rebind_api(c, &s).await {
                        Ok(bound) => {
                            api_bound_now = bound;
                            restart_required = false;
                        }
                        Err(e) => {
                            audit::record(root, "api", "", "fail", &format!("rebind: {e}"));
                            return Err(format!("settings saved, but the API could not be rebound: {e}"));
                        }
                    }
                } else {
                    // No control handle (bare route tests / no GUI): the caller
                    // has to restart the app for the new listener settings.
                    restart_required = true;
                }
            }
            Ok(json!({
                "headless_default": s.headless_default,
                "max_concurrent": s.max_concurrent,
                "encrypt_profile_data": s.encrypt_profile_data,
                "keep_logs": s.keep_logs,
                "backup_keep": s.backup_keep,
                "api_enabled": s.api_enabled,
                "api_port": s.api_port,
                "api_bound": api_bound_now,
                "token_changed": token_changed,
                "restart_required": restart_required,
            }))
        }
        _ => Err(format!("no route: {method} /{}", segs.join("/"))),
    }
}

#[cfg(test)]
mod api_tests {
    use super::*;
    use antidetect_core::sessions::Manager;

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
    }

    fn segs(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn api_totp_and_settings_routes() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("target")
            .join("test-tmp")
            .join(format!("api-routes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let live = Manager::new(root.clone());
        let rt = rt();

        let mut p = Profile::generate("api-totp", "159.0.0.0");
        p.apply_field("totp", "JBSWY3DPEHPK3PXP").unwrap();
        store::save(&root, &p).unwrap();

        let got = rt
            .block_on(api_route(&root, &live, "GET", &segs(&["profiles", &p.id, "totp"]), &json!({})))
            .unwrap();
        let code = got["code"].as_str().unwrap();
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
        assert!(got["seconds_left"].as_u64().unwrap() >= 1);
        assert_eq!(got["period"], 30);

        // A profile without a secret gets a named error, not a bogus code.
        let plain = Profile::generate("api-plain", "159.0.0.0");
        store::save(&root, &plain).unwrap();
        let err = rt
            .block_on(api_route(&root, &live, "GET", &segs(&["profiles", &plain.id, "totp"]), &json!({})))
            .unwrap_err();
        assert!(err.contains("no TOTP secret"), "{err}");

        // Settings: GET default then PATCH two fields, other fields stay.
        let before = rt
            .block_on(api_route(&root, &live, "GET", &segs(&["settings"]), &json!({})))
            .unwrap();
        assert_eq!(before["max_concurrent"], settings::default_max_concurrent());
        let patched = rt
            .block_on(api_route(
                &root,
                &live,
                "PATCH",
                &segs(&["settings"]),
                &json!({ "headless_default": true, "max_concurrent": 7 }),
            ))
            .unwrap();
        assert_eq!(patched["headless_default"], true);
        assert_eq!(patched["max_concurrent"], 7);
        let after = settings::load(&root);
        assert!(after.headless_default);
        assert_eq!(after.max_concurrent, 7);
        // A field the PATCH didn't mention is untouched.
        assert_eq!(after.encrypt_profile_data, before["encrypt_profile_data"]);

        // PATCH settings validates the API token length and port range instead
        // of poisoning the next start with a bad token or port.
        let token_on_disk = settings::load(&root).api_token;
        for bad in [
            json!({ "api_token": "short" }),
            json!({ "api_port": 80 }),
            json!({ "api_port": 70000 }),
        ] {
            let e = rt.block_on(api_route(&root, &live, "PATCH", &segs(&["settings"]), &bad)).unwrap_err();
            assert!(!e.is_empty(), "{bad} was accepted");
        }
        // The refused PATCHes left the token that was on disk untouched.
        assert_eq!(settings::load(&root).api_token, token_on_disk);

        // A valid token+port PATCH lands and flags that a restart is needed.
        let tok = "0123456789abcdef0123456789abcdef";
        let patched = rt.block_on(api_route(
            &root, &live, "PATCH", &segs(&["settings"]),
            &json!({ "api_token": tok, "api_port": 38412, "api_enabled": true }),
        )).unwrap();
        // The token is write-only over HTTP: it lands on disk but is not echoed.
        assert!(patched.get("api_token").is_none(), "{patched}");
        assert_eq!(patched["api_port"], 38412);
        assert_eq!(patched["restart_required"], true, "{patched}");
        let on_disk = settings::load(&root);
        assert_eq!(on_disk.api_token, tok);
        assert_eq!(on_disk.api_port, 38412);
        assert!(on_disk.api_enabled);

        // Reading a profile over HTTP never discloses the TOTP seed, but says
        // TOTP is configured.
        let got = rt.block_on(api_route(&root, &live, "GET", &segs(&["profiles", &p.id]), &json!({}))).unwrap();
        assert_eq!(got["totp_secret"], "");
        assert_eq!(got["totp"], true, "{got}");

        // Vault HTTP toggle is refused while a profile is running (nothing live
        // here, so the refusal path is the password-length check).
        let e = rt.block_on(api_route(&root, &live, "POST", &segs(&["vault", "enable"]), &json!({ "password": "short" }))).unwrap_err();
        assert!(e.contains("password"), "{e}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn settings_patch_only_touches_named_fields() {
        let mut s = settings::Settings::default();
        s.api_port = 4010;
        s.api_token = "keep-token-0123456789abcdef".into();
        s.backup_keep = 10;
        s.keep_logs = true;

        // A PATCH that only mentions the toggle keeps port/token/backup_keep.
        let changed = apply_settings_patch(&mut s, &json!({ "api_enabled": true })).unwrap();
        assert!(!changed);
        assert!(s.api_enabled);
        assert_eq!(s.api_port, 4010);
        assert_eq!(s.api_token, "keep-token-0123456789abcdef");
        assert_eq!(s.backup_keep, 10);
        assert!(s.keep_logs);

        // Limits and validation match the API: max_concurrent capped at 500,
        // backup_keep capped at 1000, bad port/token refused without mutating
        // later fields.
        let changed = apply_settings_patch(
            &mut s,
            &json!({ "max_concurrent": 9000, "backup_keep": 5000, "keep_logs": false }),
        )
        .unwrap();
        assert!(!changed);
        assert_eq!(s.max_concurrent, 500);
        assert_eq!(s.backup_keep, 1000);
        assert!(!s.keep_logs);
        assert!(apply_settings_patch(&mut s, &json!({ "api_port": 80 })).is_err());
        assert_eq!(s.api_port, 4010);

        // A new token reports the change so the live cell is updated.
        let changed =
            apply_settings_patch(&mut s, &json!({ "api_token": "next-token-0123456789abcdef" })).unwrap();
        assert!(changed);
        assert_eq!(s.api_token, "next-token-0123456789abcdef");
    }

    #[test]
    fn api_proxy_crud_and_bundle_routes() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..").join("..").join("target").join("test-tmp")
            .join(format!("api-stage9-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let live = Manager::new(root.clone());
        let rt = rt();

        // POST /proxies → PATCH label/group keeps id+credentials → DELETE detaches profiles.
        let added = rt.block_on(api_route(
            &root, &live, "POST", &segs(&["proxies"]),
            &json!({ "input": "http://10.0.0.1:8080:alice:secret", "label": "Main", "group": "US" }),
        )).unwrap();
        let px = added["id"].as_str().unwrap().to_string();
        assert_eq!(added["label"], "Main");
        assert_eq!(added["group"], "US");
        assert!(rt.block_on(api_route(&root, &live, "GET", &segs(&["proxies"]), &json!({}))).unwrap().as_array().unwrap().len() == 1);

        let edited = rt.block_on(api_route(
            &root, &live, "PATCH", &segs(&["proxies", &px]),
            &json!({ "input": "http://10.0.0.1:8080:alice:secret", "label": "Renamed" }),
        )).unwrap();
        assert_eq!(edited["id"], px);
        assert_eq!(edited["label"], "Renamed");
        assert_eq!(edited["group"], "US", "PATCH without group keeps the old group");

        let mut p = Profile::generate("px-owner", "159.0.0.0");
        p.proxy_id = Some(px.clone());
        store::save(&root, &p).unwrap();
        let del = rt.block_on(api_route(&root, &live, "DELETE", &segs(&["proxies", &px]), &json!({}))).unwrap();
        assert_eq!(del["detached"], 1);
        assert!(store::load(&root, &p.id).unwrap().proxy_id.is_none());
        let missing = rt.block_on(api_route(&root, &live, "DELETE", &segs(&["proxies", &px]), &json!({})));
        assert!(missing.is_err());

        // Bundle export → import into a second root; backup verify on the same root.
        let out = rt.block_on(api_route(&root, &live, "POST", &segs(&["export"]), &json!({}))).unwrap();
        let path = out["path"].as_str().unwrap().to_string();
        let root2 = root.join("second");
        let live2 = Manager::new(root2.clone());
        let imported = rt.block_on(api_route(&root2, &live2, "POST", &segs(&["import-bundle"]), &json!({ "path": path }))).unwrap();
        assert_eq!(imported["added"], 1);
        assert!(store::taken(&root2, &p.id));

        let backup = root.join("bk.json");
        let bk = rt.block_on(api_route(&root, &live, "POST", &segs(&["backup"]), &json!({ "path": backup.to_string_lossy() }))).unwrap();
        assert_eq!(bk["profiles"], 1, "{bk}");
        assert!(bk["files"].as_u64().unwrap_or(0) >= 1, "{bk}");
        let v = rt.block_on(api_route(&root, &live, "POST", &segs(&["backup", "verify"]), &json!({ "path": backup.to_string_lossy() }))).unwrap();
        assert_eq!(v["ok"], true, "{v}");

        // A tampered file is not ok.
        let bad = root.join("bad.json");
        std::fs::write(&bad, "{\"kind\":\"nope\"}").unwrap();
        let v = rt.block_on(api_route(&root, &live, "POST", &segs(&["backup", "verify"]), &json!({ "path": bad.to_string_lossy() }))).unwrap();
        assert_eq!(v["ok"], false, "{v}");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn api_audit_filters_doctor_and_proxy_rotate() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..").join("..").join("target").join("test-tmp")
            .join(format!("api-stage7-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let live = Manager::new(root.clone());
        let rt = rt();

        audit::record(&root, "launch", "p1", "ok", "a");
        audit::record(&root, "launch", "p1", "fail", "b");
        audit::record(&root, "stop", "p1", "ok", "c");
        let got = rt.block_on(api_route(
            &root, &live, "GET", &segs(&["audit"]),
            &json!({ "kind": "launch", "status": "ok", "limit": "5" }),
        )).unwrap();
        let events = got["events"].as_array().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["detail"], "a");

        let doc = rt.block_on(api_route(&root, &live, "GET", &segs(&["doctor"]), &json!({}))).unwrap();
        assert!(doc["version"].is_string());
        assert!(doc["profiles"].is_object());

        // Two checked proxies + two profiles in a group: rotate swaps each to the next one.
        let mk = |id: &str, _ip: &str| proxies::ProxySpec {
            id: id.into(), label: id.into(), scheme: proxies::Scheme::Http,
            host: "127.0.0.1".into(), port: 1, user: String::new(), pass: String::new(), group: String::new(),
            check: proxies::Check { status: "ok".into(), country: Some("US".into()), ..Default::default() },
        };
        let mut specs = vec![mk("px1", "1.1.1.1"), mk("px2", "2.2.2.2")];
        for (i, sp) in specs.iter_mut().enumerate() {
            sp.check.ip = Some(format!("1.1.1.{}", i + 1));
        }
        proxies::save_all(&root, &specs).unwrap();
        let mut a = Profile::generate("g-a", "159.0.0.0");
        a.group = "G".into(); a.proxy_id = Some("px1".into());
        let mut b = Profile::generate("g-b", "159.0.0.0");
        b.group = "G".into(); b.proxy_id = Some("px1".into());
        let c = Profile::generate("other", "159.0.0.0"); // not in the group
        store::save(&root, &a).unwrap(); store::save(&root, &b).unwrap(); store::save(&root, &c).unwrap();
        let r = rt.block_on(api_route(
            &root, &live, "POST", &segs(&["proxies", "rotate"]), &json!({ "group": "G" }),
        )).unwrap();
        assert_eq!(r["moved"].as_array().unwrap().len(), 2);
        assert_eq!(store::load(&root, &a.id).unwrap().proxy_id.as_deref(), Some("px2"));
        assert_eq!(store::load(&root, &b.id).unwrap().proxy_id.as_deref(), Some("px2"));
        assert!(store::load(&root, &c.id).unwrap().proxy_id.is_none(), "outside-group profile untouched");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn api_profiles_pagination_is_opt_in_and_keeps_array_default() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..").join("..").join("target").join("test-tmp")
            .join(format!("api-paging-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let live = Manager::new(root.clone());
        let rt = rt();
        for i in 0..5 {
            store::save(&root, &Profile::generate(&format!("p{i}"), "159.0.0.0")).unwrap();
        }
        // No query params: unchanged plain array.
        let all = rt.block_on(api_route(&root, &live, "GET", &segs(&["profiles"]), &json!({}))).unwrap();
        assert_eq!(all.as_array().unwrap().len(), 5);

        let page = rt.block_on(api_route(
            &root, &live, "GET", &segs(&["profiles"]), &json!({ "limit": "2", "offset": "3" }),
        )).unwrap();
        assert_eq!(page["total"], 5);
        assert_eq!(page["limit"], 2);
        assert_eq!(page["offset"], 3);
        assert_eq!(page["profiles"].as_array().unwrap().len(), 2);
        // A numeric limit works too, and a limit past the end yields an empty page, not an error.
        let tail = rt.block_on(api_route(
            &root, &live, "GET", &segs(&["profiles"]), &json!({ "limit": 10, "offset": 4 }),
        )).unwrap();
        assert_eq!(tail["profiles"].as_array().unwrap().len(), 1);
        assert_eq!(tail["total"], 5);
        // Present-but-invalid paging values are errors, not a silent full dump.
        for bad in [json!({ "limit": 0 }), json!({ "limit": "abc" }), json!({ "offset": -1 })] {
            let r = rt.block_on(api_route(&root, &live, "GET", &segs(&["profiles"]), &bad));
            assert!(r.is_err(), "expected error for {bad}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// API parity: duplicate/reset-fingerprint routes, id collisions refused,
    /// traversal ids refused before touching the filesystem.
    #[test]
    fn api_duplicate_reset_collision_and_traversal() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..").join("..").join("target").join("test-tmp")
            .join(format!("api-dup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let live = Manager::new(root.clone());
        let rt = rt();
        let src = Profile::generate("src", "159.0.0.0");
        store::save(&root, &src).unwrap();

        let dup = rt.block_on(api_route(
            &root, &live, "POST", &segs(&["profiles", &src.id, "duplicate"]), &json!({ "name": "clone one" }),
        )).unwrap();
        assert_eq!(dup["name"], "clone one");
        assert_ne!(dup["id"], src.id);
        // Same name again collides and is refused instead of overwriting.
        let again = rt.block_on(api_route(
            &root, &live, "POST", &segs(&["profiles", &src.id, "duplicate"]), &json!({ "name": "clone one" }),
        ));
        assert!(again.is_err(), "duplicate id must be refused: {again:?}");

        // Pin a device surface away from the seed, then reset must bring it back.
        let mut pinned = store::load(&root, &src.id).unwrap();
        let seed_mem = pinned.device_memory;
        pinned.device_memory = if seed_mem == 16 { 8 } else { 16 };
        store::save(&root, &pinned).unwrap();
        assert!(pinned.device_overridden());
        let reset = rt.block_on(api_route(
            &root, &live, "POST", &segs(&["profiles", &src.id, "reset-fingerprint"]), &json!({}),
        )).unwrap();
        assert_eq!(reset["id"], src.id);
        assert!(!store::load(&root, &src.id).unwrap().device_overridden(), "reset must restore seed surfaces");

        // Personal data outside profiles must survive a traversal-shaped id.
        std::fs::write(root.join("keep.txt"), "x").unwrap();
        let bad = rt.block_on(api_route(&root, &live, "DELETE", &segs(&["profiles", ".."]), &json!({})));
        assert!(bad.is_err(), "traversal id must be refused: {bad:?}");
        assert!(root.join("keep.txt").exists(), "nothing outside profiles/ may be removed");
        let _ = std::fs::remove_dir_all(&root);
    }
}

/* ------------------------------------------------------------------ boot */

/// Check (and with `update`, install) a newer engine. Returns the updated
/// version, or the version merely available when `update` is false.
#[tauri::command]
async fn engine_check(app: State<'_, App>, update: Option<bool>) -> Result<Value, String> {
    let update = update.unwrap_or(false);
    let root = app.root.clone();
    let newer = antidetect_core::engine_updater::check_and_update(&root, update).await?;
    Ok(json!({
        "updated": if update { newer.clone() } else { None },
        "available": newer,
        "engine": engine_label(&root),
    }))
}

/// Ask GitHub Releases whether a newer launcher exists. A network failure is
/// reported, not cached: the UI keeps the last answer and offers a retry.
#[tauri::command]
async fn app_update_check() -> Result<Value, String> {
    let r = tauri::async_runtime::spawn_blocking(antidetect_core::app_updater::check)
        .await
        .map_err(|e| format!("update check task died: {e}"))??;
    serde_json::to_value(r).map_err(|e| e.to_string())
}

/// Download, digest-verify and install the latest launcher over the running
/// one, then hand over to a fresh process and exit. Running browsers are
/// stopped and sealed first, exactly as on a normal window close. Only the exe
/// (plus README and the engine version marker) is replaced; profiles, settings
/// and the engine stay where they are.
#[tauri::command]
async fn app_update_apply(app: State<'_, App>) -> Result<Value, String> {
    let root = app.root.clone();
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate the running exe: {e}"))?;
    let dir = exe.parent().ok_or("the running exe has no directory")?.to_path_buf();
    let installed = tauri::async_runtime::spawn_blocking(move || antidetect_core::app_updater::install(&root, &dir))
        .await
        .map_err(|e| format!("update task died: {e}"))??;
    let Some(version) = installed else {
        return Ok(json!({ "installed": null, "restarting": false }));
    };
    // Seal every profile before the new instance may open the data root.
    stop_bound_api(&app.api);
    let tracked = app.live.stop_all();
    if tracked > 0 {
        audit::record(&app.root, "shutdown", "", "ok", &format!("stopped {tracked} profiles for update {version}"));
    }
    let (r, l) = (app.root.clone(), app.live.clone());
    let _ = std::thread::spawn(move || {
        if let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
            rt.block_on(sessions::stop_all_any(&r, &l));
        }
    })
    .join();
    // The new instance waits for this pid to disappear, so WebView2's data
    // folder is free when it starts.
    std::process::Command::new(&exe)
        .env("ANTIDETECT_WAIT_PID", std::process::id().to_string())
        .spawn()
        .map_err(|e| format!("version {version} is installed, but the restart failed ({e}); start the app again"))?;
    audit::record(&app.root, "update", "", "ok", &format!("installed {version}, restarting"));
    // Exit after this reply is written: the webview needs to receive it.
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(500));
        std::process::exit(0);
    });
    Ok(json!({ "installed": version, "restarting": true }))
}

/// A packaged build (`antidetect-gui.exe` next to `engine\chrome-win64`) keeps
/// its data in `<exe dir>\data` so every extracted copy is self-contained and
/// never picks up another install's profiles. A dev build (no bundled engine)
/// leaves the env untouched and uses the usual app-data root.
fn init_packaged_env() {
    if std::env::var_os("ANTIDETECT_HOME").is_some() {
        return;
    }
    let Ok(exe) = std::env::current_exe() else { return };
    let Some(dir) = exe.parent() else { return };
    let engine = dir.join("engine").join("chrome-win64").join("chrome.exe");
    if !engine.exists() {
        return;
    }
    let data = dir.join("data");
    let bin = data.join("bin");
    let _ = std::fs::create_dir_all(&bin);
    std::env::set_var("ANTIDETECT_HOME", &data);
    if std::env::var_os("ANTIDETECT_CHROME").is_none() {
        std::env::set_var("ANTIDETECT_CHROME", &engine);
    }
    // data\bin\chrome-win64 -> engine, so stage_engine does not copy 460 MB
    // into the data dir. Recreate a broken leftover instead of failing.
    let link = bin.join("chrome-win64");
    if !link.join("chrome.exe").exists() {
        let _ = std::fs::remove_dir(&link);
        use std::os::windows::process::CommandExt;
        let _ = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(dir.join("engine").join("chrome-win64"))
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .status();
    }
}

/// This binary is built for the windows subsystem so double-clicking it never
/// flashes a console. When it is started with CLI arguments from a terminal,
/// reattach to the parent console so println!/eprintln! land somewhere visible.
#[cfg(windows)]
fn attach_parent_console() {
    #[link(name = "kernel32")]
    extern "system" {
        fn AttachConsole(pid: u32) -> i32;
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            sa: *mut core::ffi::c_void,
            disposition: u32,
            flags: u32,
            template: *mut core::ffi::c_void,
        ) -> *mut core::ffi::c_void;
        fn SetStdHandle(which: u32, handle: *mut core::ffi::c_void) -> i32;
        fn GetStdHandle(which: u32) -> *mut core::ffi::c_void;
    }
    unsafe {
        const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
        const GENERIC_READ_WRITE: u32 = 0xC000_0000;
        const FILE_SHARE_READ_WRITE: u32 = 0x3;
        const OPEN_EXISTING: u32 = 3;
        const INVALID_HANDLE: isize = -1;
        if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
            return;
        }
        let name: Vec<u16> = "CONOUT$\0".encode_utf16().collect();
        let h = CreateFileW(
            name.as_ptr(),
            GENERIC_READ_WRITE,
            FILE_SHARE_READ_WRITE,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        );
        if h as isize == INVALID_HANDLE || h.is_null() {
            return;
        }
        // stdout = -11, stderr = -12; only replace handles that are not already
        // a real pipe/file (e.g. tools spawning us with piped output).
        for which in [-11i32, -12i32] {
            let cur = GetStdHandle(which as u32);
            if cur.is_null() || cur as isize == INVALID_HANDLE {
                SetStdHandle(which as u32, h);
            }
        }
    }
}

/// Wait (bounded) for another process to exit; used only by an update restart.
#[cfg(windows)]
fn wait_pid_gone(pid: u32, max: std::time::Duration) {
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut core::ffi::c_void;
        fn WaitForSingleObject(handle: *mut core::ffi::c_void, ms: u32) -> u32;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    }
    const SYNCHRONIZE: u32 = 0x0010_0000;
    unsafe {
        let h = OpenProcess(SYNCHRONIZE, 0, pid);
        if h.is_null() {
            return;
        }
        WaitForSingleObject(h, max.as_millis() as u32);
        CloseHandle(h);
    }
}

#[cfg(not(windows))]
fn wait_pid_gone(_pid: u32, _max: std::time::Duration) {}

fn main() {
    // Packaged root/env first: CLI subcommands must see the same data dir as
    // the GUI when launched from the portable folder.
    init_packaged_env();
    if std::env::args_os().len() > 1 {
        #[cfg(windows)]
        attach_parent_console();
        antidetect_cli::main();
        return;
    }
    // Restarted by the in-app updater: wait until the previous process has
    // exited so its console/WebView2 profile locks are gone.
    if let Some(pid) = std::env::var("ANTIDETECT_WAIT_PID").ok().and_then(|p| p.trim().parse::<u32>().ok()) {
        wait_pid_gone(pid, std::time::Duration::from_secs(15));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            antidetect_core::app_updater::cleanup_old(dir);
        }
    }
    // Keep WebView2's profile inside our data root. The default location
    // (%LOCALAPPDATA%\<identifier>) is shared by every instance and by a
    // stale leftover, which makes a relaunch fail with "resource busy"
    // (0x800700AA) or "access denied" before the window ever shows.
    std::env::set_var("WEBVIEW2_USER_DATA_FOLDER", root().join("webview"));
    tauri::Builder::default()
        .setup(|app| {
            let root = root();
            std::fs::create_dir_all(&root).ok();
            // Keep the settings file materialised so the token shown in the UI
            // is the one the API will use, even before the first save.
            let s = settings::load(&root);
            let _ = settings::save(&root, &s);
            let live = sessions::Manager::new(root.clone());
            let api = std::sync::Arc::new(std::sync::Mutex::new(None));
            let api_token = api::token_cell(&settings::load(&root).api_token);
            // "Enable on boot" must mean something: bind before the window shows,
            // and log a failure instead of leaving a dead toggle in the UI.
            if settings::load(&root).api_enabled {
                let (r, l, a, t) = (root.clone(), live.clone(), api.clone(), api_token.clone());
                tauri::async_runtime::spawn(async move {
                    match serve_api(&r, &l, &a, &t).await {
                        Ok(port) => audit::record(&r, "api", "", "ok", &format!("boot start on :{port}")),
                        Err(e) => audit::record(&r, "api", "", "fail", &format!("boot start: {e}")),
                    }
                });
            }
            // Scheduler tick: pull-based, every 20 s. Missed slots after
            // downtime are skipped rather than fired in a burst.
            {
                let (r, l) = (root.clone(), live.clone());
                tauri::async_runtime::spawn(async move {
                    loop {
                        tokio::time::sleep(std::time::Duration::from_secs(20)).await;
                        let _ = run_schedule_due(&r, &l).await;
                    }
                });
            }
            app.manage(App { root, live, api, api_token });
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing the window must stop every browser and seal its profile;
            // otherwise Chrome keeps running as an orphan with plaintext data.
            if let tauri::WindowEvent::Destroyed = event {
                if let Some(app) = window.try_state::<App>() {
                    stop_bound_api(&app.api);
                    // The handler runs on the main thread; block_on an async
                    // runtime there could deadlock if it is the same runtime
                    // driving the CDP closes. Tracked sessions stop synchronously;
                    // external (CLI/API-started) ones are closed by a dedicated
                    // thread that is joined here, so the process does not exit
                    // while their data is still being sealed.
                    let tracked = app.live.stop_all();
                    if tracked > 0 {
                        audit::record(&app.root, "shutdown", "", "ok", &format!("stopped {tracked} profiles"));
                    }
                    let root = app.root.clone();
                    let live = app.live.clone();
                    let joiner = std::thread::spawn(move || {
                        if let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
                            rt.block_on(sessions::stop_all_any(&root, &live));
                        }
                    });
                    let _ = joiner.join();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            bootstrap,
            poll,
            engine_check,
            app_update_check,
            app_update_apply,
            create_profile,
            create_profiles,
            reset_fingerprint,
            duplicate_profile,
            set_field,
            save_dolphin,
            export_dolphin,
            remove_profile,
            remove_profiles,
            export_bundle,
            import_bundle,
            import_dolphin,
            backup_data,
            restore_data,
            import_profiles,
            launch_profile,
            launch_profiles,
            launch_log,
            stop_profile,
            stop_all,
            open_url,
            privacy_check,
            fingerprint_profile,
            verify_profile,
            perf_check,
            add_proxy,
            edit_proxy,
            delete_proxy,
            check_proxy,
            check_all_proxies,
            cookies_export,
            cookies_import,
            pick_folder,
            pick_file,
            save_file_dialog,
            extensions_list,
            extension_add,
            extension_remove,
            extension_add_group,
            extension_remove_group,
            tile_windows,
            save_settings,
            vault_enable,
            vault_disable,
            vault_unlock,
            rotate_token,
            start_api,
            sync_geo,
            assign_proxies_by_geo,
            totp_current,
            schedule_list,
            schedule_add,
            schedule_remove,
            schedule_run_due,
            templates_list,
            template_save,
            template_remove,
        ])
        .run(tauri::generate_context!())
        .expect("error while running the app");

}
