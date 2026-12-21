//! Bulk import of profiles and proxies from CSV or JSON that other antidetect
//! tools export. Deliberately tiny: RFC-4180-ish splitting (quotes, escaped
//! quotes, embedded comma/newline) and header-based columns; no csv dependency
//! for the handful of shapes the panels hand out.

use crate::profile::Profile;
use crate::proxies::{self, ProxySpec};
use crate::store;
use serde_json::{json, Value};
use std::path::Path;

/// Result of one import run, both as a struct and ready for JSON.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct ImportReport {
    pub profiles_added: usize,
    pub profiles_skipped: usize,
    pub proxies_added: usize,
    pub proxies_skipped: usize,
    pub errors: Vec<String>,
}

impl ImportReport {
    pub fn to_json(&self) -> Value {
        json!({
            "profiles_added": self.profiles_added,
            "profiles_skipped": self.profiles_skipped,
            "proxies_added": self.proxies_added,
            "proxies_skipped": self.proxies_skipped,
            "errors": self.errors,
        })
    }
}

/// Split a CSV/TSV body into rows of fields. Handles quoted fields, doubled
/// quotes and newlines inside quotes. Delimiter is auto-detected from the first
/// line (`;` or tab or `,`), because panels in the wild export all three.
pub fn parse_csv(text: &str) -> Vec<Vec<String>> {
    let text = text.trim_start_matches('\u{feff}');
    let first_line = text.lines().next().unwrap_or("");
    let delim = if first_line.matches(';').count() > first_line.matches(',').count() {
        ';'
    } else if first_line.matches('\t').count() > first_line.matches(',').count() {
        '\t'
    } else {
        ','
    };
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else if c == '"' {
            in_quotes = true;
        } else if c == delim {
            row.push(std::mem::take(&mut field));
        } else if c == '\n' || c == '\r' {
            if c == '\r' && chars.peek() == Some(&'\n') {
                chars.next();
            }
            row.push(std::mem::take(&mut field));
            if !(row.len() == 1 && row[0].is_empty()) {
                rows.push(std::mem::take(&mut row));
            } else {
                row.clear();
            }
        } else {
            field.push(c);
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

/// Case-insensitive header lookup; returns the column index for any of the
/// accepted aliases.
fn col(headers: &[String], names: &[&str]) -> Option<usize> {
    headers.iter().position(|h| names.iter().any(|n| h.trim().eq_ignore_ascii_case(n)))
}

fn next_id(root: &Path, base: &str) -> String {
    let mut id = base.to_string();
    let mut n = 2;
    while store::taken(root, &id) {
        id = format!("{base}-{n}");
        n += 1;
    }
    id
}

/// One cell by column aliases: first matching header, trimmed, empty = absent.
fn get<'a>(header: &[String], row: &'a [String], names: &[&str]) -> Option<&'a str> {
    col(header, names).and_then(|i| row.get(i)).map(|s| s.trim()).filter(|s| !s.is_empty())
}

/// Apply one row of profile fields to a fresh or existing profile.
fn apply_profile_row(p: &mut Profile, header: &[String], row: &[String], root: &Path, report: &mut ImportReport) {
    let fields: [(&str, &[&str]); 10] = [
        ("name", &["name", "title", "profile"]),
        ("group", &["group", "folder"]),
        ("tags", &["tags", "tag"]),
        ("note", &["note", "notes", "comment"]),
        ("start_url", &["start_url", "start url", "url", "homepage"]),
        ("timezone", &["timezone", "tz"]),
        ("language", &["language", "lang", "locale"]),
        ("screen", &["screen"]),
        ("webgl", &["webgl"]),
        ("noise", &["noise"]),
    ];
    for (field, aliases) in fields {
        if let Some(v) = get(header, row, aliases) {
            if let Err(e) = p.apply_field(field, v) {
                report.errors.push(format!("{}: {}: {e}", p.name, field));
            }
        }
    }
    // A proxy URL column points at a saved proxy when one matches host:port,
    // otherwise it is stored as an inline proxy (same one-fact rule as the UI).
    if let Some(url) = get(header, row, &["proxy", "proxy url", "proxy_url"]) {
        let parsed = ProxySpec::parse(url, "").ok();
        let existing = parsed.as_ref().and_then(|spec| {
            proxies::list(root).into_iter().find(|x| proxies::same_endpoint(x, spec))
        });
        if let Some(x) = existing {
            p.proxy_id = Some(x.id);
            p.proxy = None;
        } else if let Err(e) = p.apply_field("proxy", url) {
            report.errors.push(format!("{}: proxy: {e}", p.name));
        }
    }
}

/// Dolphin Anty export/API JSON -> a Rustyfox Profile. Accepts the full editor
/// shape: `name`, `notes`, `tags`, `group`/`folder`, `fingerprint` object,
/// `proxy` object, `cookies` array, numeric ids. Unknown keys (cloud ids,
/// timestamps) are ignored; known keys are validated through `apply_field`.
pub fn import_dolphin_item(root: &Path, item: &Value) -> Result<Profile, String> {
    let p = dolphin_to_profile(root, item)?;
    // Browsers of an imported profile are untouched; pasted cookies travel as
    // an editor jar and are seeded on the profile's first launch.
    Ok(p)
}

fn dolphin_to_profile(root: &Path, item: &Value) -> Result<Profile, String> {
    let o = item.as_object().ok_or("profile must be an object")?;
    let name = o.get("name").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).ok_or("Dolphin profile needs a name")?;
    let ver = crate::chrome_version_hint(root);
    let base = Profile::generate(name, &ver);
    let id = next_id(root, &base.id);
    let mut p = if id == base.id { base } else { Profile::generate_with_id(&id, name, &ver) };
    if let Some(want) = o.get("id").and_then(Value::as_str).filter(|v| crate::store::valid_id(v).is_ok() && !crate::store::taken(root, v)) {
        // String ids from Rustyfox exports are kept only when free and safe,
        // and only when the seed is ours to regenerate (no explicit seed).
        if o.get("seed").is_none() && want != p.id {
            p = Profile::generate_with_id(want, name, &ver);
        }
    }
    if let Some(seed) = o.get("seed").and_then(Value::as_u64) { p.seed = seed; }
    let fp = o.get("fingerprint").and_then(Value::as_object);
    let pick = |k: &str| fp.and_then(|f| f.get(k)).or_else(|| o.get(k));
    let sval = |v: Option<&Value>| -> Option<String> { v.and_then(|x| match x { Value::String(s) => Some(s.clone()), Value::Number(n) => Some(n.to_string()), Value::Bool(b) => Some(if *b { "true".into() } else { "false".into() }), _ => None }) };
    let set = |p: &mut Profile, field: &str, val: Option<String>| { if let Some(v) = val.filter(|s| !s.trim().is_empty()) { if let Err(e) = p.apply_field(field, &v) { crate::audit::record(root, "import", &p.id, "fail", &format!("{field}: {e}")); } } };
    let mut d = p.dx();
    if let Some(v) = sval(o.get("notes").or_else(|| o.get("note"))) { p.note = v; }
    if let Some(v) = sval(o.get("group").or_else(|| o.get("folder"))) { p.group = v; }
    if let Some(v) = o.get("tags") { p.tags = match v { Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(), Value::String(s) => s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(), _ => vec![] }; }
    for (field, key) in [("timezone", "timezone"), ("language", "language"), ("start_url", "starturl"), ("start_url", "start_url")] { set(&mut p, field, sval(pick(key))); }
    if sval(pick("timezone")).is_some() { d.timezone_mode = "manual".into(); }
    if let Some(v) = sval(pick("platform").or_else(|| o.get("os"))) { let l = v.to_ascii_lowercase(); if l.contains("win10") || l == "windows 10" || l == "win10" { d.os = "win10".into(); } else if l.contains("win") { d.os = "win11".into(); } }
    if let Some(v) = sval(pick("useragent").or_else(|| pick("user_agent")).or_else(|| o.get("user_agent"))) { d.ua_mode = "manual".into(); d.ua = v; }
    // screen: width/height or "1920x1080"; cpu: cores/"4"; memory.
    if let Some(f) = fp {
        if let Some(scr) = f.get("screen") {
            let s = match scr { Value::String(s) => Some(s.clone()), Value::Object(m) => Some(format!("{}x{}", m.get("width").and_then(Value::as_u64).unwrap_or(0), m.get("height").and_then(Value::as_u64).unwrap_or(0))), _ => None };
            set(&mut p, "screen", s);
        }
        if let Some(v) = sval(f.get("cpu").or_else(|| f.get("cores"))) { set(&mut p, "hw", Some(v)); }
        if let Some(v) = sval(f.get("memory").or_else(|| f.get("mem"))) { let gb = v.trim_end_matches("GB").trim().to_string(); set(&mut p, "mem", Some(gb)); }
        // Explicit mode keys from our own (or future Dolphin) export win over the
        // heuristic "value present => manual"; Real/Auto must survive a round-trip.
        if let Some(v) = f.get("cpu_mode").and_then(Value::as_str) { d.cpu_mode = v.to_string(); } else if sval(f.get("cpu")).is_some() { d.cpu_mode = "manual".into(); }
        if let Some(v) = f.get("memory_mode").and_then(Value::as_str) { d.memory_mode = v.to_string(); } else if sval(f.get("memory")).is_some() { d.memory_mode = "manual".into(); }
        if let Some(v) = f.get("screen_mode").and_then(Value::as_str) { d.screen_mode = v.to_string(); } else if sval(f.get("screen")).is_some() { d.screen_mode = "manual".into(); }
        if let Some(v) = f.get("timezone_mode").and_then(Value::as_str) { d.timezone_mode = v.to_string(); } else if sval(f.get("timezone")).is_some() { d.timezone_mode = "manual".into(); }
        if let Some(v) = f.get("language_mode").and_then(Value::as_str) { d.language_mode = v.to_string(); } else if sval(f.get("language")).is_some() { d.language_mode = "manual".into(); }
        if let Some(v) = f.get("geolocation_mode").and_then(Value::as_str) { d.geolocation_mode = v.to_string(); }
        if let Some(v) = f.get("webgl_info_mode").and_then(Value::as_str) { d.webgl_info = v.to_string(); }
        d.mac_mode = if sval(f.get("mac_address")).is_some() { "manual".into() } else { "off".into() };
        if let Some(v) = sval(f.get("mac_address")) { d.mac_address = v; }
        d.device_mode = if sval(f.get("device_name")).is_some() { "manual".into() } else { "off".into() };
        if let Some(v) = sval(f.get("device_name")) { d.device_name = v; }
        // Make sure a re-imported export keeps its persisted manual device values:
        // they arrive in the nested fingerprint block above.
        if let Some(g) = f.get("webgl_info").and_then(Value::as_object) { if let (Some(v), Some(r)) = (g.get("vendor").and_then(Value::as_str), g.get("renderer").and_then(Value::as_str)) { set(&mut p, "webgl", Some(format!("{v}|{r}"))); if f.get("webgl_info_mode").is_none() { d.webgl_info = "manual".into(); } } }
        if let Some(v) = sval(f.get("webgl")) { d.webgl = if v == "true" || v == "noise" { "noise".into() } else if v == "false" || v == "real" { "real".into() } else { v }; }
        if let Some(v) = sval(f.get("canvas")) { d.canvas = if v == "true" || v == "noise" { "noise".into() } else if v == "false" || v == "real" { "real".into() } else { v }; }
        if let Some(v) = sval(f.get("audio")) { d.audio = if v == "true" || v == "noise" { "noise".into() } else { "real".into() }; }
        if let Some(v) = sval(f.get("webrtc")) { d.webrtc = v.to_ascii_lowercase().replace(' ', "_"); }
        if let Some(v) = f.get("webgpu").and_then(Value::as_bool) { d.webgpu = v; }
        if let Some(v) = f.get("do_not_track").and_then(Value::as_bool) { d.do_not_track = v; }
        if let Some(v) = sval(f.get("cmd_switches")) { d.cmd_switches = v; }
    }
    if let Some(pr) = o.get("proxy").and_then(Value::as_object) {
        let ty = pr.get("type").and_then(Value::as_str).unwrap_or("http").to_ascii_lowercase();
        if pr.get("host").and_then(Value::as_str).is_some_and(|h| !h.is_empty()) && ty != "none" {
            let host = pr["host"].as_str().unwrap_or("");
            let port = pr.get("port").and_then(|x| x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse().ok()))).unwrap_or(0);
            let scheme = match ty.as_str() { "socks5" | "socks5h" => ty.as_str(), "https" => "https", _ => "http" };
            let user = pr.get("username").or_else(|| pr.get("login")).and_then(Value::as_str).unwrap_or("");
            let pass = pr.get("password").and_then(Value::as_str).unwrap_or("");
            let url = if user.is_empty() { format!("{scheme}://{host}:{port}") } else { format!("{scheme}://{user}:{pass}@{host}:{port}") };
            if port > 0 { set(&mut p, "proxy", Some(url)); }
        }
    }
    if let Some(c) = o.get("cookies") {
        let arr = match c { Value::Array(a) => a.clone(), Value::String(s) => serde_json::from_str::<Value>(s).ok().and_then(|v| v.as_array().cloned()).unwrap_or_default(), _ => vec![] };
        d.cookies = serde_json::to_string(&arr).unwrap_or_default();
    }
    // Newer Dolphin/API exports nest the editor switches under `fingerprint`.
    if let Some(f) = fp {
        // Mode keys above already fixed Auto/Manual; values without mode keys
        // (hand-written Dolphin exports) default to Manual.
        if f.get("timezone").and_then(Value::as_str).is_some() && f.get("timezone_mode").is_none() { d.timezone_mode = "manual".into(); }
        if f.get("language").and_then(Value::as_str).is_some() && f.get("language_mode").is_none() { d.language_mode = "manual".into(); }
        if let Some(v) = f.get("webrtc_ip").and_then(Value::as_str) { d.webrtc_ip = v.to_string(); }
        if sval(o.get("timezone")).is_none() { if let Some(v) = f.get("timezone").and_then(Value::as_str) { set(&mut p, "timezone", Some(v.to_string())); } }
        if sval(o.get("language")).is_none() { if let Some(v) = f.get("language").and_then(Value::as_str) { set(&mut p, "language", Some(v.to_string())); } }
        if sval(o.get("start_url")).is_none() { if let Some(v) = f.get("start_url").and_then(Value::as_str) { set(&mut p, "start_url", Some(v.to_string())); } }
        if let Some(g) = f.get("geolocation").and_then(Value::as_object) {
            // A geolocation object is only manual when it carries coordinates;
            // an exported "auto" stays auto.
            if g.get("latitude").is_some() && g.get("longitude").is_some() {
                d.geolocation_mode = "manual".into();
            }
            d.latitude = g.get("latitude").and_then(Value::as_f64);
            d.longitude = g.get("longitude").and_then(Value::as_f64);
        }
        if let Some(v) = f.get("useragent").and_then(Value::as_str) { d.ua_mode = "manual".into(); d.ua = v.to_string(); }
        if let Some(v) = f.get("ua_mode").and_then(Value::as_str) { d.ua_mode = v.to_string(); }
        if let Some(m) = f.get("media").and_then(Value::as_object) {
            d.media_mode = "manual".into();
            d.audio_inputs = m.get("audio_inputs").and_then(Value::as_u64).unwrap_or(1) as u32;
            d.audio_outputs = m.get("audio_outputs").and_then(Value::as_u64).unwrap_or(1) as u32;
            d.video_inputs = m.get("video_inputs").and_then(Value::as_u64).unwrap_or(1) as u32;
        } else if let Some(v) = f.get("media").and_then(Value::as_str) { d.media_mode = v.to_string(); }
        if let Some(v) = f.get("client_rects").and_then(Value::as_str) { d.client_rects = v.to_string(); }
        if let Some(v) = f.get("ports").and_then(Value::as_str) { d.ports_mode = if v == "real" { "real".into() } else { d.protected_ports = v.to_string(); "protect".into() }; }
        if let Some(v) = f.get("do_not_track").and_then(Value::as_bool) { d.do_not_track = v; }
        if let Some(v) = f.get("cmd_switches").and_then(Value::as_str) { d.cmd_switches = v.to_string(); }
        if let Some(v) = f.get("hide_profile_name").and_then(Value::as_bool) { d.hide_profile_name = v; }
        if let Some(v) = f.get("video_cookie_spoofing").and_then(Value::as_str) { d.video_cookie_spoofing = v.to_string(); }
        if let Some(v) = f.get("substitute_bp").and_then(Value::as_str) { d.substitute_bp = v.to_string(); }
        if let Some(v) = f.get("profile_type").and_then(Value::as_str) { d.profile_type = v.to_string(); }
        if let Some(v) = f.get("note_color").and_then(Value::as_str).filter(|v| !v.is_empty()) { d.note_color = v.to_string(); }
        if let Some(v) = f.get("fonts_mode").and_then(Value::as_str) { d.fonts_mode = v.to_string(); }
        if let Some(v) = f.get("fonts").and_then(Value::as_array) { let list: Vec<String> = v.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(); if !list.is_empty() { p.fonts = list; if f.get("fonts_mode").is_none() { d.fonts_mode = "manual".into(); } } }
        if let Some(v) = f.get("webgl_info").and_then(Value::as_object) {
            let manual = v.get("manual").and_then(Value::as_bool).or_else(|| v.get("manual").and_then(Value::as_str).map(|s| s == "true"));
            if f.get("webgl_info_mode").is_none() { d.webgl_info = if manual == Some(false) { "real".into() } else { "manual".into() }; }
        }
    }
    // Only fail on a genuinely invalid fingerprint block (bad MAC/UA etc.);
    // keep the profile otherwise so a partial Dolphin import still lands.
    if d.apply(&mut p).is_err() { p.dolphin = None; }
    Ok(p)
}

/// Import profiles from rows with a header line. New ids are derived from the
/// name; an existing id is skipped rather than overwritten.
pub fn import_profile_rows(root: &Path, header: &[String], rows: &[Vec<String>], report: &mut ImportReport) {
    for row in rows {
        if row.iter().all(|f| f.trim().is_empty()) {
            continue;
        }
        let name = get(header, row, &["name", "title", "profile"]).unwrap_or("imported");
        let ver = crate::chrome_version_hint(root);
        let base = Profile::generate(name, &ver);
        let id = next_id(root, &base.id);
        let mut p = if id == base.id { base } else { Profile::generate_with_id(&id, name, &ver) };
        apply_profile_row(&mut p, header, row, root, report);
        // Atomic id claim: an import racing on the same name skips instead of
        // overwriting the profile the other one just created.
        match store::create_new(root, &p) {
            Ok(()) => report.profiles_added += 1,
            Err(_) if store::taken(root, &p.id) => report.profiles_skipped += 1,
            Err(e) => {
                report.profiles_skipped += 1;
                report.errors.push(format!("{name}: {e}"));
            }
        }
    }
}

/// Import proxies from rows with a header line. Accepts the common column
/// layouts: a full `proxy`/`url` column or host+port+user+pass columns.
pub fn import_proxy_rows(root: &Path, header: &[String], rows: &[Vec<String>], report: &mut ImportReport) {
    for (row_idx, row) in rows.iter().enumerate() {
        if row.iter().all(|f| f.trim().is_empty()) {
            continue;
        }
        let input = if let Some(u) = get(header, row, &["proxy", "url", "proxy url", "proxy_url"]) {
            u.to_string()
        } else {
            let host = get(header, row, &["host", "ip", "hostname"]).unwrap_or("");
            let port = get(header, row, &["port"]).unwrap_or("");
            if host.is_empty() || port.is_empty() {
                report.proxies_skipped += 1;
                // Row number only: the row itself may carry proxy credentials.
                report.errors.push(format!("row {} without proxy or host:port", row_idx + 1));
                continue;
            }
            match (get(header, row, &["user", "username", "login"]), get(header, row, &["pass", "password", "pwd"])) {
                (Some(user), pass) => format!("{host}:{port}:{user}:{}", pass.unwrap_or("")),
                (None, _) => format!("{host}:{port}"),
            }
        };
        let mut spec = match ProxySpec::parse(&input, "") {
            Ok(s) => s,
            Err(e) => {
                report.proxies_skipped += 1;
                report.errors.push(format!("row {}: {e}", row_idx + 1));
                continue;
            }
        };
        if proxies::duplicate_of(root, &spec, None).is_some() {
            report.proxies_skipped += 1;
            continue;
        }
        spec.id = proxies::new_id(root, &spec);
        spec.label = get(header, row, &["label"]).map(str::to_string).unwrap_or_else(|| format!("{}:{}", spec.host, spec.port));
        spec.group = get(header, row, &["group"]).unwrap_or("").to_string();
        match proxies::upsert(root, spec) {
            Ok(_) => report.proxies_added += 1,
            Err(e) => {
                report.proxies_skipped += 1;
                report.errors.push(e);
            }
        }
    }
}

/// Top-level import: picks JSON vs CSV by content, and profile vs proxy rows by
/// the header names. Text with a JSON array/object is parsed as JSON records.
pub fn import_text(root: &Path, text: &str) -> ImportReport {
    let mut report = ImportReport::default();
    let trimmed = text.trim_start();
    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
            let items: Vec<Value> = match v {
                Value::Array(a) => a,
                Value::Object(o) => o.get("profiles").and_then(Value::as_array).cloned().unwrap_or_else(|| vec![Value::Object(o)]),
                _ => Vec::new(),
            };
            for item in items {
                if let Ok(spec) = serde_json::from_value::<ProxySpec>(item.clone()) {
                    if proxies::get(root, &spec.id).is_none() && proxies::duplicate_of(root, &spec, None).is_none() {
                        match proxies::upsert(root, spec) {
                            Ok(_) => report.proxies_added += 1,
                            Err(e) => report.errors.push(e),
                        }
                    } else {
                        report.proxies_skipped += 1;
                    }
                } else if let Ok(p) = serde_json::from_value::<Profile>(item.clone()) {
                    match store::create_new(root, &p) {
                        Ok(()) => report.profiles_added += 1,
                        Err(_) if store::taken(root, &p.id) => report.profiles_skipped += 1,
                        Err(e) => {
                            report.profiles_skipped += 1;
                            report.errors.push(e);
                        }
                    }
                } else if item.as_object().is_some_and(|o| o.get("fingerprint").and_then(Value::as_object).is_some() || o.get("proxy").and_then(Value::as_object).is_some() && o.get("seed").is_none()) {
                    // Dolphin Anty export/API shape: nested fingerprint + proxy objects.
                    match import_dolphin_item(root, &item) {
                        Ok(p) => match store::create_new(root, &p) {
                            Ok(()) => report.profiles_added += 1,
                            Err(_) if store::taken(root, &p.id) => report.profiles_skipped += 1,
                            Err(e) => { report.profiles_skipped += 1; report.errors.push(format!("{}: {e}", p.name)); }
                        },
                        Err(e) => { report.profiles_skipped += 1; report.errors.push(e); }
                    }
                } else if let Some(obj) = item.as_object() {
                    // A loose JSON object (e.g. exported by another panel): use
                    // the same header/row path as CSV.
                    let header: Vec<String> = obj.keys().cloned().collect();
                    let row: Vec<String> = obj.values().map(|v| match v {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    }).collect();
                    let is_proxy = obj.contains_key("host") || obj.contains_key("proxy") || (obj.contains_key("url") && !obj.contains_key("name"));
                    if is_proxy {
                        import_proxy_rows(root, &header, &[row], &mut report);
                    } else {
                        import_profile_rows(root, &header, &[row], &mut report);
                    }
                } else {
                    report.errors.push("unsupported JSON item".into());
                }
            }
            return report;
        }
    }
    let rows = parse_csv(text);
    let Some((header, body)) = rows.split_first() else {
        return report;
    };
    // A proxy sheet has host/port or a proxy/url column and no name column;
    // groups and tags exist on both sides, so they do not decide it.
    let is_proxy = col(header, &["host", "proxy", "url", "port"]).is_some()
        && col(header, &["name", "title", "profile"]).is_none();
    if is_proxy {
        import_proxy_rows(root, header, body, &mut report);
    } else {
        import_profile_rows(root, header, body, &mut report);
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        crate::test_dir(tag)
    }

    #[test]
    fn csv_handles_quotes_semicolons_and_newlines() {
        let rows = parse_csv("name;group;tags\n\"Smith, John\";Work;\"a,b\"\n\"multi\nline\";G;x\n");
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1], vec!["Smith, John", "Work", "a,b"]);
        assert_eq!(rows[2][0], "multi\nline");
        let tab = parse_csv("name\tgroup\nA\tB\n");
        assert_eq!(tab[1], vec!["A", "B"]);
    }

    #[test]
    fn imports_profiles_and_proxies_from_csv() {
        let root = tmp("imp-csv");
        let csv = "name,group,tags,proxy\nalpha,Sales,\"vip,eu\",1.2.3.4:8080:user:pass\nbeta,Ops,x,\n";
        let r = import_text(&root, csv);
        assert_eq!(r.profiles_added, 2, "{:?}", r.errors);
        assert_eq!(r.proxies_added, 0); // proxy stored inline, not as a saved record
        let all = store::list(&root);
        assert_eq!(all.len(), 2);
        let alpha = all.iter().find(|p| p.name == "alpha").unwrap();
        assert_eq!(alpha.group, "Sales");
        assert_eq!(alpha.tags, vec!["vip", "eu"]);
        assert!(alpha.proxy.is_some());
        // Same CSV again must skip existing profile ids, never overwrite.
        let r2 = import_text(&root, csv);
        assert_eq!(r2.profiles_added, 2); // new ids p-alpha-2/p-beta-2 (derived ids avoid collisions)
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn imports_proxy_list_and_json_records() {
        let root = tmp("imp-proxy");
        let r = import_text(&root, "host,port,user,pass,label,group\n9.9.9.9,1080,u,p,Main,EU\n8.8.8.8,1080,,,Backup,US\n");
        assert_eq!(r.proxies_added, 2, "{:?}", r.errors);
        assert_eq!(proxies::list(&root).len(), 2);
        // Duplicate endpoint is skipped.
        let r2 = import_text(&root, "host,port,user,pass\n9.9.9.9,1080,u,p\n");
        assert_eq!(r2.proxies_added, 0);
        assert_eq!(r2.proxies_skipped, 1);
        // Same host:port:user but another scheme is a different endpoint (since
        // Stage 12 same_endpoint compares scheme too).
        let r2b = import_text(&root, "proxy\nsocks5://u:p@9.9.9.9:1080\n");
        assert_eq!(r2b.proxies_added, 1, "{:?}", r2b.errors);
        // A profile proxy column matching a saved endpoint by scheme+host+port+user
        // attaches it by id instead of copying it inline.
        let r4 = import_text(&root, "name,proxy\ngamma,socks5://u:p@9.9.9.9:1080\n");
        assert_eq!(r4.profiles_added, 1, "{:?}", r4.errors);
        let gamma = store::list(&root).into_iter().find(|p| p.name == "gamma").unwrap();
        assert!(gamma.proxy_id.is_some() && gamma.proxy.is_none());
        // JSON objects become profiles through the same headers.
        let r3 = import_text(&root, r#"[{"name":"jsonprof","group":"J","tags":"a,b"}]"#);
        assert_eq!(r3.profiles_added, 1, "{:?}", r3.errors);
        // A JSON proxy with the same endpoint under another id is a duplicate.
        let dup_json = r#"[{"id":"px-dup","host":"9.9.9.9","port":1080,"user":"u"}]"#;
        let r5 = import_text(&root, dup_json);
        assert_eq!(r5.proxies_added, 0, "{:?}", r5.errors);
        assert_eq!(r5.proxies_skipped, 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Two rows with the same name get distinct ids AND distinct fingerprints:
    /// the seed must be regenerated from the final id, not frozen at the slug.
    #[test]
    fn duplicate_profile_names_get_distinct_fingerprints() {
        let root = tmp("imp-dup-names");
        let r = import_text(&root, "name\nDup\nDup\nDup\n");
        assert_eq!(r.profiles_added, 3, "{:?}", r.errors);
        let all = store::list(&root);
        assert_eq!(all.len(), 3);
        let ids: std::collections::HashSet<_> = all.iter().map(|p| p.id.clone()).collect();
        assert_eq!(ids.len(), 3, "ids must be unique: {ids:?}");
        let seeds: std::collections::HashSet<_> = all.iter().map(|p| p.seed).collect();
        assert_eq!(seeds.len(), 3, "duplicate names must not share a fingerprint seed");
        for p in &all {
            // The drawn surfaces must match the stored seed, not the dead slug seed.
            let again = crate::profile::Profile::generate_with_id(&p.id, &p.name, &crate::chrome_version_hint(&root));
            assert_eq!(p.user_agent, again.user_agent, "{} surfaces come from the final id", p.id);
            assert_eq!(p.seed, again.seed);
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
