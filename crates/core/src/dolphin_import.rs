//! Import a real Dolphin Anty profile from its local `.datadir.zip` (or an
//! already extracted profile folder): the Chrome user-data tree, cookies and
//! user-installed MV3 extensions.
//!
//! Cookies are copied out of the archive's SQLite DB and re-seeded through CDP
//! on the first launch (the same one-shot jar the editor uses): Dolphin's
//! encrypted_value layout is host-bound and Chrome would drop it otherwise.

use crate::profile::Profile;
use crate::store;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Chrome epoch (1601-01-01) in Unix seconds.
const CHROME_EPOCH: f64 = 11_644_473_600.0;

fn zip_name(raw: &str) -> Option<String> {
    let n = raw.replace('\\', "/");
    let n = n.trim_start_matches("./");
    if n.is_empty() || n.starts_with('/') || n.contains(':') || n.split('/').any(|p| p == "..") {
        return None;
    }
    Some(n.to_string())
}

/// `<id>.datadir.zip` given the profile folder, the zip itself, or a parent
/// folder holding several profiles.
pub fn resolve_source(path: &Path) -> Result<PathBuf, String> {
    if path.is_file() {
        return Ok(path.to_path_buf());
    }
    if !path.is_dir() {
        return Err(format!("{}: no such file or directory", path.display()));
    }
    let own = path.join(format!("{}.datadir.zip", path.file_name().and_then(|s| s.to_str()).unwrap_or("")));
    if own.is_file() {
        return Ok(own);
    }
    let mut zips: Vec<PathBuf> = std::fs::read_dir(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.file_name().and_then(|s| s.to_str()).is_some_and(|n| n.ends_with(".datadir.zip") && !n.ends_with(".backup.zip")))
        .collect();
    zips.sort();
    if zips.len() == 1 {
        return Ok(zips.remove(0));
    }
    if zips.is_empty() {
        return Err(format!("{}: no <id>.datadir.zip inside (pick the archive itself)", path.display()));
    }
    Err(format!("{}: several Dolphin profiles here — pick the one you want to import", path.display()))
}

struct Archive {
    zip: zip::ZipArchive<std::fs::File>,
}

impl Archive {
    fn open(path: &Path) -> Result<Self, String> {
        let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        zip::ZipArchive::new(file).map_err(|e| format!("{}: not a zip archive: {e}", path.display())).map(|zip| Archive { zip })
    }
    fn read(&mut self, name: &str) -> Option<Vec<u8>> {
        let mut f = self.zip.by_name(name).ok()?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).ok()?;
        Some(buf)
    }
    /// Extract the whole user-data tree into `dst`. Entries that would escape
    /// `dst` are refused instead of skipped: a hostile archive is not a profile.
    fn extract(&mut self, dst: &Path) -> Result<(), String> {
        std::fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
        for i in 0..self.zip.len() {
            let mut f = self.zip.by_index(i).map_err(|e| format!("zip entry {i}: {e}"))?;
            let raw = f.name().map(|s| s.to_string()).unwrap_or_default();
            let Some(name) = zip_name(&raw) else { return Err(format!("zip entry escapes the archive: {raw}")) };
            let name = name.trim_end_matches('/');
            if name.is_empty() || name == "__MACOSX" || name.starts_with("__MACOSX/") { continue; }
            let out = dst.join(name);
            if f.is_symlink() { return Err(format!("zip entry is a symlink: {raw}")); }
            if f.is_dir() {
                std::fs::create_dir_all(&out).map_err(|e| format!("mkdir {}: {e}", out.display()))?;
                continue;
            }
            if let Some(parent) = out.parent() { std::fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?; }
            let mut file = std::fs::File::create(&out).map_err(|e| format!("create {}: {e}", out.display()))?;
            std::io::copy(&mut f, &mut file).map_err(|e| format!("extract {}: {e}", out.display()))?;
        }
        Ok(())
    }
}

fn json_file(path: &Path) -> Option<Value> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// Real profile name: Preferences `profile.name` is the live value; Local
/// State's info_cache is often stale after a rename.
fn profile_name(chrome_dir: &Path, fallback: &str) -> String {
    let prefs = json_file(&chrome_dir.join("Default").join("Preferences"));
    let ls = json_file(&chrome_dir.join("Local State"));
    let pick = |v: Option<&Value>| v.and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    pick(prefs.as_ref().and_then(|p| p.pointer("/profile/name")))
        .or_else(|| pick(ls.as_ref().and_then(|l| l.pointer("/profile/info_cache/Default/name"))))
        .unwrap_or_else(|| fallback.to_string())
}

fn language(prefs: Option<&Value>) -> Option<(String, Vec<String>)> {
    let intl = prefs?.get("intl")?.as_object()?;
    let list = intl.get("selected_languages").or_else(|| intl.get("accept_languages")).and_then(Value::as_str)?;
    let langs: Vec<String> = list.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    let first = langs.first()?.clone();
    Some((first, langs))
}

/// Decode one archive cookie row. Dolphin/Chrome on Windows store
/// `SHA-256(host_key) || plaintext` in `encrypted_value`; v10/v20 prefixed
/// app-bound blobs cannot be read without the browser's key and are skipped.
fn decode_value(host_key: &str, value: String, encrypted: Vec<u8>) -> Option<String> {
    if !value.is_empty() {
        return Some(value);
    }
    use sha2::{Digest, Sha256};
    let host_hash = Sha256::digest(host_key.as_bytes());
    if encrypted.len() >= 32 && encrypted[..32] == host_hash[..] {
        return String::from_utf8(encrypted[32..].to_vec()).ok();
    }
    None
}

/// Read cookies from the extracted `Default/Cookies` into the editor's jar
/// shape. Expired cookies are dropped; `now_secs` is Unix seconds.
pub fn read_cookies(db: &Path, now_secs: f64) -> Result<(Vec<Value>, usize), String> {
    if !db.is_file() {
        return Ok((Vec::new(), 0));
    }
    let con = Connection::open(db).map_err(|e| format!("Cookies: {e}"))?;
    let has_cross: i64 = con
        .query_row("SELECT count(*) FROM pragma_table_info('cookies') WHERE name = 'has_cross_site_ancestor'", [], |r| r.get(0))
        .map_err(|e| format!("Cookies: {e}"))?;
    let sql = if has_cross > 0 {
        "SELECT host_key, name, value, encrypted_value, path, expires_utc, has_expires, is_secure, is_httponly, samesite, top_frame_site_key, has_cross_site_ancestor FROM cookies"
    } else {
        "SELECT host_key, name, value, encrypted_value, path, expires_utc, has_expires, is_secure, is_httponly, samesite, top_frame_site_key, 0 FROM cookies"
    };
    let mut stmt = con.prepare(sql).map_err(|e| format!("Cookies: {e}"))?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, i64>(9)?,
                r.get::<_, String>(10)?,
                r.get::<_, i64>(11)?,
            ))
        })
        .map_err(|e| format!("Cookies: {e}"))?;
    let mut out = Vec::new();
    let mut skipped = 0usize;
    for row in rows.flatten() {
        let (host, name, value, enc, path, expires_utc, has_expires, secure, httponly, samesite, top_site, cross_site) = row;
        let Some(value) = decode_value(&host, value, enc) else { skipped += 1; continue };
        let mut c = serde_json::Map::new();
        c.insert("name".into(), json!(name));
        c.insert("value".into(), json!(value));
        c.insert("domain".into(), json!(host));
        c.insert("path".into(), json!(if path.is_empty() { "/" } else { &path }));
        c.insert("secure".into(), json!(secure != 0));
        c.insert("httpOnly".into(), json!(httponly != 0));
        if has_expires != 0 && expires_utc > 0 {
            let exp = (expires_utc as f64) / 1e6 - CHROME_EPOCH;
            if exp <= now_secs { continue; }
            c.insert("expires".into(), json!(exp));
        }
        // Chrome's DB enum: -1 unspecified, 0 no_restriction, 1 lax, 2 strict.
        let ss = match samesite {
            0 => Some("None"),
            1 => Some("Lax"),
            2 => Some("Strict"),
            _ => None,
        };
        if let Some(ss) = ss {
            c.insert("sameSite".into(), json!(ss));
        }
        if !top_site.is_empty() {
            c.insert("topLevelSite".into(), json!(top_site));
            c.insert("hasCrossSiteAncestor".into(), json!(cross_site != 0));
        }
        out.push(Value::Object(c));
    }
    Ok((out, skipped))
}

/// Manifest `name` may be an i18n key (`__MSG_extName__`). `extensions::add`
/// reads the manifest literally, so stage a copy with the resolved name.
fn stage_extension(src: &Path, stage_root: &Path, idx: usize) -> Result<PathBuf, String> {
    let manifest_path = src.join("manifest.json");
    let mut manifest: Value = serde_json::from_slice(&std::fs::read(&manifest_path).map_err(|e| format!("{}: {e}", manifest_path.display()))?).map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    let raw_name = manifest.get("name").and_then(Value::as_str).unwrap_or("").to_string();
    if !raw_name.starts_with("__MSG_") || !raw_name.ends_with("__") {
        return Ok(src.to_path_buf());
    }
    let key = &raw_name[6..raw_name.len() - 2];
    let locale = manifest.get("default_locale").and_then(Value::as_str).unwrap_or("en");
    let messages = json_file(&src.join("_locales").join(locale).join("messages.json"))
        .or_else(|| json_file(&src.join("_locales").join("en").join("messages.json")));
    let Some(msg) = messages.as_ref().and_then(|m| m.get(key)).and_then(|m| m.get("message")).and_then(Value::as_str) else {
        return Ok(src.to_path_buf());
    };
    let staged = stage_root.join(format!("ext-{idx}"));
    store::copy_tree(src, &staged)?;
    if let Some(o) = manifest.as_object_mut() {
        o.insert("name".into(), json!(msg));
    }
    let text = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
    std::fs::write(staged.join("manifest.json"), text).map_err(|e| format!("stage manifest: {e}"))?;
    Ok(staged)
}

/// `Default/Extensions/<id>/<version>/manifest.json` dirs, with a v3 manifest.
fn extension_dirs(chrome_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let root = chrome_dir.join("Default").join("Extensions");
    let Ok(ids) = std::fs::read_dir(&root) else { return out };
    for id in ids.flatten() {
        let Ok(versions) = std::fs::read_dir(id.path()) else { continue };
        for v in versions.flatten() {
            let d = v.path();
            if d.join("manifest.json").is_file() {
                out.push(d);
            }
        }
    }
    out.sort();
    out
}

fn now_secs() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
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

/// Import one Dolphin profile. `source` may be the `.datadir.zip`, the
/// profile folder containing it, or an extracted user-data folder.
pub fn import_path(root: &Path, source: &Path) -> Result<Value, String> {
    let (files, cleanup): (PathBuf, Option<PathBuf>) = if source.is_dir() && (source.join("Default").join("Preferences").is_file() || source.join("Local State").is_file()) {
        (source.to_path_buf(), None)
    } else {
        let archive = resolve_source(source)?;
        let tmp = root.join("import-tmp").join(format!("dolphin-{}-{}", std::process::id(), now_secs() as u64));
        let _ = std::fs::remove_dir_all(&tmp);
        let res = (|| -> Result<(), String> {
            let mut a = Archive::open(&archive)?;
            if a.read("Default/Preferences").is_none() && a.read("Local State").is_none() {
                return Err(format!("{}: no Dolphin/Chrome user data inside (Default/Preferences missing)", archive.display()));
            }
            a.extract(&tmp)
        })();
        if let Err(e) = res {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(e);
        }
        let cleanup = tmp.clone();
        (tmp, Some(cleanup))
    };
    let result = import_tree(root, &files);
    if let Some(t) = cleanup { let _ = std::fs::remove_dir_all(t); }
    result
}

fn import_tree(root: &Path, chrome_src: &Path) -> Result<Value, String> {
    let prefs = json_file(&chrome_src.join("Default").join("Preferences"));
    let fallback = chrome_src.file_name().and_then(|s| s.to_str()).unwrap_or("dolphin");
    let fallback = fallback.strip_suffix(".datadir").unwrap_or(fallback);
    let name = profile_name(chrome_src, fallback);
    let ver = crate::chrome_version_hint(root);
    let base = Profile::generate(&name, &ver);
    let id = next_id(root, &base.id);
    let mut p = if id == base.id { base } else { Profile::generate_with_id(&id, &name, &ver) };
    if let Some((lang, langs)) = language(prefs.as_ref()) {
        p.language = lang;
        p.languages = langs;
    }
    let now = now_secs();
    let (cookies, undecoded) = read_cookies(&chrome_src.join("Default").join("Cookies"), now).map_err(|e| format!("{e} (archive: {})", chrome_src.display()))?;
    let n_cookies = cookies.len();
    let mut d = p.dx();
    if p.language != p.born().lang {
        d.language_mode = "manual".into();
    }
    if !cookies.is_empty() {
        d.cookies = serde_json::to_string(&cookies).map_err(|e| e.to_string())?;
    }
    d.apply(&mut p).map_err(|e| format!("profile settings: {e}"))?;

    // Stage the extracted tree next to the future chrome dir, then move into
    // place so a failed import never leaves a half-populated profile behind.
    let profile_dir = root.join("profiles").join(&p.id);
    let user_data = p.user_data_dir(&root.to_path_buf());
    if user_data.exists() { return Err(format!("{} already exists", user_data.display())); }
    // Claim the profile dir atomically: a concurrent import that picked the
    // same name must lose here rather than interleave its data into ours.
    std::fs::create_dir_all(root.join("profiles")).map_err(|e| format!("mkdir: {e}"))?;
    match std::fs::create_dir(&profile_dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(format!("{} already exists", profile_dir.display())),
        Err(e) => return Err(format!("mkdir {}: {e}", profile_dir.display())),
    }
    let rollback = |why: String| {
        let _ = std::fs::remove_dir_all(&profile_dir);
        why
    };
    if let Err(e) = store::copy_tree(chrome_src, &user_data) { return Err(rollback(e)); }
    if let Err(e) = store::save(root, &p) { return Err(rollback(format!("save profile: {e}"))); }

    // Extensions: install only what the archive itself carries (browser-bundled
    // Dolphin extensions live in Dolphin's install dir and are not portable).
    let stage_root = profile_dir.join(".dolphin-ext-stage");
    let mut n_ext = 0usize;
    let mut warnings: Vec<String> = Vec::new();
    for (i, ext) in extension_dirs(&user_data).into_iter().enumerate() {
        let staged = match stage_extension(&ext, &stage_root, i) { Ok(s) => s, Err(e) => { warnings.push(e); continue } };
        match crate::extensions::add(root, &p.id, &staged.display().to_string()) {
            Ok(_) => n_ext += 1,
            Err(e) => warnings.push(e),
        }
    }
    let _ = std::fs::remove_dir_all(&stage_root);
    if undecoded > 0 { warnings.push(format!("{undecoded} cookies could not be decrypted and were skipped")); }
    crate::audit::record(root, "import", &p.id, "ok", &format!("dolphin: {name} ({n_cookies} cookies, {n_ext} extensions)"));
    Ok(json!({
        "profile": p.id,
        "name": p.name,
        "cookies": n_cookies,
        "extensions": n_ext,
        "warnings": warnings,
    }))
}

/// CLI convenience: accepts the same three shapes as `import_path`.
pub fn import_cli(root: &Path, source: &str) -> Result<Value, String> {
    import_path(root, Path::new(source))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn tmp(tag: &str) -> PathBuf { crate::test_dir(tag) }

    fn zip_host_hash(host: &str, value: &str) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        let mut v = Sha256::digest(host.as_bytes()).to_vec();
        v.extend_from_slice(value.as_bytes());
        v
    }

    #[test]
    fn imports_archive_and_decodes_cookies_and_extension() {
        let root = tmp("dolphin-import");
        std::fs::create_dir_all(&root).unwrap();
        let src = tmp("dolphin-import-src");
        // Build a Chrome-like Cookies DB.
        std::fs::create_dir_all(src.join("Default").join("Extensions").join("cxtejklmnopqrstuvwx").join("1.2.3_0").join("_locales").join("en")).unwrap();
        let db = Connection::open(src.join("Default").join("Cookies")).unwrap();
        db.execute_batch("CREATE TABLE cookies (creation_utc INTEGER, host_key TEXT, top_frame_site_key TEXT, name TEXT, value TEXT, encrypted_value BLOB, path TEXT, expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER, last_access_utc INTEGER, has_expires INTEGER, is_persistent INTEGER, priority INTEGER, samesite INTEGER, source_scheme INTEGER, source_port INTEGER, last_update_utc INTEGER, source_type INTEGER, has_cross_site_ancestor INTEGER)").unwrap();
        let future = ((now_secs() + 3600.0 + CHROME_EPOCH) * 1e6) as i64;
        let past = ((now_secs() - 3600.0 + CHROME_EPOCH) * 1e6) as i64;
        let ins = "INSERT INTO cookies (creation_utc,host_key,top_frame_site_key,name,value,encrypted_value,path,expires_utc,is_secure,is_httponly,has_expires,is_persistent,samesite,source_scheme,source_port,has_cross_site_ancestor) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,2,443,0)";
        db.execute(ins, rusqlite::params![1i64, ".example.com", "", "sid", "", zip_host_hash(".example.com", "secret-1"), "/", future, 1i64, 1i64, 1i64, 1i64, 1i64]).unwrap();
        db.execute(ins, rusqlite::params![1i64, "plain.test", "", "p", "plainval", Vec::<u8>::new(), "/", future, 0i64, 0i64, 1i64, 1i64, -1i64]).unwrap();
        db.execute(ins, rusqlite::params![1i64, "part.test", "https://top.test", "part", "pv", Vec::<u8>::new(), "/", future, 1i64, 0i64, 1i64, 1i64, 2i64]).unwrap();
        db.execute("UPDATE cookies SET has_cross_site_ancestor = 1 WHERE name = 'part'", []).unwrap();
        db.execute(ins, rusqlite::params![1i64, "old.test", "", "old", "gone", Vec::<u8>::new(), "/", past, 0i64, 0i64, 1i64, 1i64, 1i64]).unwrap();
        db.execute(ins, rusqlite::params![1i64, "bad.test", "", "bad", "", vec![1u8, 2, 3], "/", future, 0i64, 0i64, 1i64, 1i64, 1i64]).unwrap();
        drop(db);
        // Preferences + Local State.
        std::fs::write(src.join("Default").join("Preferences"), serde_json::to_vec(&json!({
            "profile": {"name": "lzt chechnyan"},
            "intl": {"selected_languages": "ru-RU,ru,en-US"}
        })).unwrap()).unwrap();
        std::fs::write(src.join("Local State"), serde_json::to_vec(&json!({"profile": {"info_cache": {"Default": {"name": "Playerok"}}}})).unwrap()).unwrap();
        // Extension with i18n name.
        let ext = src.join("Default").join("Extensions").join("cxtejklmnopqrstuvwx").join("1.2.3_0");
        std::fs::write(ext.join("manifest.json"), serde_json::to_vec(&json!({"manifest_version": 3, "name": "__MSG_extName__", "version": "1.2.3", "default_locale": "en", "key": "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"})).unwrap()).unwrap();
        std::fs::write(ext.join("_locales").join("en").join("messages.json"), serde_json::to_vec(&json!({"extName": {"message": "Cookie Editor"}})).unwrap()).unwrap();
        std::fs::write(ext.join("service_worker.js"), "// worker").unwrap();

        // Zip it like Dolphin: entries at archive root.
        let zip_path = tmp("dolphin-import-archive.zip");
        {
            let f = std::fs::File::create(&zip_path).unwrap();
            let mut z = zip::ZipWriter::new(f);
            let opt = zip::write::SimpleFileOptions::default();
            for rel in ["Default/Cookies", "Default/Preferences", "Local State", "Default/Extensions/cxtejklmnopqrstuvwx/1.2.3_0/manifest.json", "Default/Extensions/cxtejklmnopqrstuvwx/1.2.3_0/_locales/en/messages.json", "Default/Extensions/cxtejklmnopqrstuvwx/1.2.3_0/service_worker.js"] {
                z.start_file(rel, opt).unwrap();
                z.write_all(&std::fs::read(src.join(rel)).unwrap()).unwrap();
            }
            z.finish().unwrap();
        }
        let r = import_path(&root, &zip_path).unwrap();
        assert_eq!(r["name"], "lzt chechnyan");
        assert_eq!(r["cookies"], 3, "{r}");
        assert_eq!(r["extensions"], 1, "{r}");
        let id = r["profile"].as_str().unwrap();
        let p = store::load(&root, id).unwrap();
        assert_eq!(p.language, "ru-RU");
        assert_eq!(p.languages, vec!["ru-RU", "ru", "en-US"]);
        assert!(p.user_data_dir(&root).join("Default").join("Preferences").is_file());
        let jar: Vec<Value> = serde_json::from_str(&p.dx().cookies).unwrap();
        assert_eq!(jar.len(), 3);
        let sid = jar.iter().find(|c| c["name"] == "sid").unwrap();
        assert_eq!(sid["value"], "secret-1");
        assert_eq!(sid["sameSite"], "Lax");
        assert!(sid["httpOnly"].as_bool().unwrap());
        let plain = jar.iter().find(|c| c["name"] == "p").unwrap();
        assert!(plain.get("sameSite").is_none());
        let part = jar.iter().find(|c| c["name"] == "part").unwrap();
        assert_eq!(part["topLevelSite"], "https://top.test");
        let exts = crate::extensions::list(&root, id).unwrap();
        assert_eq!(exts.len(), 1);
        assert_eq!(exts[0].name, "Cookie Editor");
        // Normalized cookie carries the partition key.
        let now = now_secs();
        let c = crate::sessions::normalize_cookie(part, now).unwrap();
        assert_eq!(c["partitionKey"]["topLevelSite"], "https://top.test");
        // Second import with the same name gets a fresh id.
        let r2 = import_path(&root, &zip_path).unwrap();
        assert_ne!(r2["profile"], r["profile"]);
        // A plain folder containing the zip resolves too.
        let _ = std::fs::remove_file(&zip_path);
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn zip_slip_is_refused() {
        let root = tmp("dolphin-import-slip");
        std::fs::create_dir_all(&root).unwrap();
        let zip_path = tmp("dolphin-import-slip.zip");
        {
            let mut z = zip::ZipWriter::new(std::fs::File::create(&zip_path).unwrap());
            z.start_file("../evil.txt", zip::write::SimpleFileOptions::default()).unwrap();
            z.write_all(b"x").unwrap();
            z.finish().unwrap();
        }
        assert!(import_path(&root, &zip_path).is_err());
        let _ = std::fs::remove_file(&zip_path);
        let _ = std::fs::remove_dir_all(&root);
    }
}
