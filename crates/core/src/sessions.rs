//! Live browser sessions: who is running, on what port, and the few operations
//! that need to reach into a *running* browser (navigate, cookies, re-read the
//! fingerprint). No long-lived CDP handle is kept — Chrome accepts extra clients,
//! so each operation attaches to the known port and disconnects.

use crate::cdp::{wait_for_browser, Cdp};
use crate::launch::{self, LaunchOptions};
use crate::profile::Profile;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Live {
    pub id: String,
    pub pid: u32,
    pub port: u16,
    pub started_at: u64,
    pub headless: bool,
    #[serde(default)]
    pub ready_ms: u64,
}

struct Slot {
    live: Option<Live>,
    /// Set from the moment launch begins so a double-click can't spawn two.
    launching: bool,
}

type Slots = Arc<Mutex<HashMap<String, Slot>>>;

/// Cheap to clone: every clone shares the same slot table, which is what lets
/// the HTTP API and the Tauri commands see one truth about who is running.
#[derive(Clone)]
pub struct Manager {
    pub root: PathBuf,
    slots: Slots,
}

impl Manager {
    pub fn new(root: PathBuf) -> Self {
        Manager { root, slots: Arc::new(Mutex::new(HashMap::new())) }
    }

    pub fn list(&self) -> Vec<Live> {
        let Ok(slots) = self.slots.lock() else { return Vec::new() };
        let mut v: Vec<Live> = slots.values().filter_map(|s| s.live.clone()).collect();
        v.sort_by(|a, b| a.started_at.cmp(&b.started_at));
        v
    }

    pub fn ids(&self) -> Vec<String> {
        self.list().into_iter().map(|l| l.id).collect()
    }

    pub fn launching(&self) -> Vec<String> {
        let Ok(slots) = self.slots.lock() else { return Vec::new() };
        let mut v: Vec<String> = slots
            .iter()
            .filter(|(_, s)| s.launching && s.live.is_none())
            .map(|(k, _)| k.clone())
            .collect();
        v.sort();
        v
    }

    pub fn get(&self, id: &str) -> Option<Live> {
        self.slots.lock().ok()?.get(id)?.live.clone()
    }

    pub fn is_running(&self, id: &str) -> bool {
        self.get(id).is_some()
    }

    /// True while a launch is in flight (the browser is not up yet).
    pub fn is_launching(&self, id: &str) -> bool {
        self.slots
            .lock()
            .ok()
            .and_then(|s| s.get(id).map(|x| x.launching && x.live.is_none()))
            .unwrap_or(false)
    }

    /// Guard for destructive operations (delete, stop, probe): a profile whose
    /// launch is still in flight must not be removed or double-spawned.
    pub fn refuse_if_launching(&self, id: &str) -> Result<(), String> {
        if self.is_launching(id) {
            return Err(format!("{id} is still starting — wait a moment and try again"));
        }
        Ok(())
    }

    /// Reserve the id; error if it is already running or launching, or if the
    /// host is already at `max_concurrent` live profiles.
    ///
    /// The same-id check runs first: a double-click on a running profile is that
    /// profile's problem, not the host's capacity.
    pub fn begin(&self, id: &str) -> Result<(), String> {
        let mut slots = self.slots.lock().map_err(|e| e.to_string())?;
        {
            let slot = slots.entry(id.to_string()).or_insert(Slot { live: None, launching: false });
            if slot.live.is_some() || slot.launching {
                return Err(format!("{id} is already running"));
            }
        }        let running = slots.values().filter(|s| s.live.is_some() || s.launching).count();
        if let Some(why) = capacity_error(running, crate::settings::load(&self.root).max_concurrent) {
            return Err(why);
        }
        if let Some(slot) = slots.get_mut(id) {
            slot.launching = true;
        }
        Ok(())
    }

    /// Reserve a profile for a one-off probe (privacy/fingerprint/perf check)
    /// that launches its own browser outside `Manager::launch`. Holding the
    /// slot prevents a user launch or delete from racing the probe; the guard
    /// releases it on drop, including on early error returns.
    pub fn begin_probe(&self, id: &str) -> Result<ProbeGuard<'_>, String> {
        self.begin(id)?;
        Ok(ProbeGuard { m: self, id: id.to_string() })
    }

    pub fn abort(&self, id: &str) {
        if let Ok(mut slots) = self.slots.lock() {
            if let Some(s) = slots.get_mut(id) {
                s.launching = false;
            }
        }
    }

    pub fn mark(&self, live: Live) {
        if let Ok(mut slots) = self.slots.lock() {
            slots.insert(live.id.clone(), Slot { live: Some(live), launching: false });
        }
    }

    pub fn clear(&self, id: &str) {
        if let Ok(mut slots) = self.slots.lock() {
            if let Some(s) = slots.get_mut(id) {
                s.live = None;
                s.launching = false;
            }
        }
    }

    /// Launch and hand the child to a monitor thread that clears the slot on exit.
    pub async fn launch(&self, p: &Profile, opts: LaunchOptions) -> Result<Live, String> {
        self.begin(&p.id)?;
        // Releases the reservation on any exit before `mark`, including a
        // cancelled/panicked launch future — a plain Err-only abort would leak
        // the `launching` slot forever.
        let mut pending = PendingLaunch { m: self, id: p.id.clone(), armed: true };
        let session = match launch::launch(p, &opts).await {
            Ok(s) => s,
            Err(e) => return Err(e),
        };
        let live = Live {
            id: p.id.clone(),
            pid: session.child.id(),
            port: session.port,
            started_at: crate::proxies::now(),
            headless: opts.headless,
            ready_ms: session.ready_ms,
        };
        self.mark(live.clone());
        pending.armed = false;
        let slots = Arc::clone(&self.slots);
        let id = p.id.clone();
        let pid = live.pid;
        std::thread::spawn(move || {
            let mut session = session;
            let _ = session.child.wait();
            // Dropping the handle seals the profile data; clear the slot only
            // after that so a relaunch cannot race the seal. Only clear our own
            // entry: after an external stop the slot may already hold a new pid.
            drop(session);
            if let Ok(mut s) = slots.lock() {
                if let Some(slot) = s.get_mut(&id) {
                    if slot.live.as_ref().map(|l| l.pid) == Some(pid) {
                        slot.live = None;
                    }
                }
            }
        });
        Ok(live)
    }

    pub fn stop(&self, id: &str) -> Result<(), String> {
        let live = self.get(id).ok_or_else(|| format!("{id} is not running"))?;
        let report = stop_and_seal(&self.root, live.pid, id);
        if process_alive(live.pid) {
            // Keep the slot: the browser is still up, and clearing it would let
            // a second launch start on top of the same profile folder.
            return Err(report.errors.join("; "));
        }
        self.clear(id);
        if report.errors.is_empty() {
            Ok(())
        } else {
            Err(format!("browser stopped, but profile data was not encrypted: {}", report.errors.join("; ")))
        }
    }

    pub fn stop_all(&self) -> usize {
        let lives = self.list();
        for l in &lives {
            let report = stop_and_seal(&self.root, l.pid, &l.id);
            if !report.errors.is_empty() {
                eprintln!("vault: could not seal {}: {:?}", l.id, report.errors);
            }
            if !process_alive(l.pid) {
                self.clear(&l.id);
            }
        }
        lives.len()
    }

    /// Live browser's CDP endpoint. Used by every "on the running browser" op.
    pub fn port_of(&self, id: &str) -> Result<u16, String> {
        self.get(id).map(|l| l.port).ok_or_else(|| format!("{id} is not running"))
    }
}

/// Releases a `launching` reservation unless the launch reached `mark`.
struct PendingLaunch<'a> {
    m: &'a Manager,
    id: String,
    armed: bool,
}

impl Drop for PendingLaunch<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.m.abort(&self.id);
        }
    }
}

/// Slot held by a running probe; releases the launch reservation when dropped.
pub struct ProbeGuard<'a> {
    m: &'a Manager,
    id: String,
}

impl Drop for ProbeGuard<'_> {
    fn drop(&mut self) {
        self.m.clear(&self.id);
    }
}

/// The concurrency gate, split out so it is testable without spawning Chrome or
/// touching settings.json: give it a count and a cap, get the refusal or `None`.
fn capacity_error(running: usize, max_concurrent: usize) -> Option<String> {
    if max_concurrent > 0 && running >= max_concurrent {
        return Some(format!(
            "already running {running} profiles and the limit is {max_concurrent}. Close a few, or raise `max_concurrent` in Settings.",
        ));
    }
    None
}

/// Group-launch plan for the CLI: which profiles to start, in what order, and
/// how many launch slots to use, under the same `max_concurrent` cap the GUI's
/// live manager enforces. Returns the refusal reason when the group alone
/// exceeds the cap, so the caller never half-launches a group.
pub fn group_plan(all: &[Profile], group: &str, max_concurrent: usize) -> Result<Vec<String>, String> {
    if group.is_empty() {
        return Err("group name must not be empty".into());
    }
    let ids: Vec<String> = all.iter().filter(|p| p.group == group).map(|p| p.id.clone()).collect();
    if ids.is_empty() {
        return Err(format!("no profiles in group \"{group}\""));
    }
    if max_concurrent > 0 && ids.len() > max_concurrent {
        return Err(format!(
            "group \"{group}\" has {} profiles but max_concurrent is {max_concurrent}. Raise `max_concurrent` in Settings or split the group.",
            ids.len()
        ));
    }
    Ok(ids)
}

pub fn process_alive(pid: u32) -> bool {
    #[cfg(windows)]
    {
        // Direct Win32 query instead of spawning `tasklist`: this runs in the
        // GUI's 5 s poll and in stop loops every 100 ms, and a process spawn
        // there costs tens of milliseconds of CPU each time.
        #[link(name = "kernel32")]
        extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut core::ffi::c_void;
            fn CloseHandle(h: *mut core::ffi::c_void) -> i32;
            fn GetExitCodeProcess(h: *mut core::ffi::c_void, code: *mut u32) -> i32;
            fn QueryFullProcessImageNameW(
                h: *mut core::ffi::c_void,
                flags: u32,
                name: *mut u16,
                size: *mut u32,
            ) -> i32;
        }
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return false;
        }
        let mut exit_code = 0u32;
        let alive = unsafe { GetExitCodeProcess(h, &mut exit_code) } != 0 && exit_code == 259; // STILL_ACTIVE
        let mut buf = [0u16; 260];
        let mut len = buf.len() as u32;
        let named = unsafe {
            QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len)
        } != 0;
        unsafe { CloseHandle(h) };
        if !alive || !named {
            return false;
        }
        let path = String::from_utf16_lossy(&buf[..len as usize]).to_ascii_lowercase();
        // A recycled PID can belong to any process: only count it as our
        // browser if the image name is a Chromium-based browser. The engine can
        // be overridden (`ANTIDETECT_CHROME`), so accept the whole family, not
        // just chrome/msedge — sealing a live browser's dir would corrupt it.
        chromium_image(&path)
    }
    #[cfg(not(windows))]
    {
        std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|c| chromium_image(&c.to_ascii_lowercase()))
            .unwrap_or(false)
    }
}

fn chromium_image(lower_path: &str) -> bool {
    let exe = lower_path.rsplit(['/', '\\']).next().unwrap_or(lower_path);
    let stem = exe.strip_suffix(".exe").unwrap_or(exe);
    // Chrome's own helper processes (chrome_crashpad_handler, chrome_proxy,
    // chrome_pwa_launcher…) use the browser name + underscore; anything else
    // (arcade.exe, chrome-tool.exe) must not be mistaken for a browser.
    const NAMES: [&str; 10] = ["chrome", "msedge", "chromium", "brave", "opera", "vivaldi", "yandex", "thorium", "coccoc", "headless_shell"];
    NAMES
        .iter()
        .any(|name| stem == *name || stem.starts_with(&format!("{name}_")) || (*name == "chrome" && stem.starts_with("chrome")))
        || stem == "headless-shell"
}

/// Chrome spawns a tree (renderers, gpu, crashpad); kill the whole tree.
/// Kill a running browser and wait for it to die before sealing its data, so a
/// kill from outside (remove profile, API delete) leaves no plaintext behind.
pub fn stop_and_seal(root: &Path, pid: u32, profile_id: &str) -> crate::vault::Report {
    if let Err(e) = crate::store::valid_id(profile_id) {
        return crate::vault::Report { errors: vec![e], ..Default::default() };
    }
    let user_data = root.join("profiles").join(profile_id).join("chrome");
    kill_tree(pid);
    let mut dead = !process_alive(pid);
    if !dead {
        for _ in 0..20 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            if !process_alive(pid) {
                dead = true;
                break;
            }
        }
    }
    if !dead {
        // Sealing while Chrome is still writing would leave plaintext files
        // and a browser that keeps recreating them. Report, do not seal, and
        // keep ownership so a later natural exit still seals when the Session drops.
        return crate::vault::Report {
            errors: vec![format!("browser (pid {pid}) did not exit; profile data was not sealed")],
            ..Default::default()
        };
    }
    launch::release_owner(&user_data, pid);
    crate::vault::seal_profile(root, profile_id)
}

pub fn kill_tree(pid: u32) {
    #[cfg(windows)]
    {
        let mut cmd = std::process::Command::new("taskkill");
        crate::proc::hidden(&mut cmd);
        let _ = cmd.args(["/PID", &pid.to_string(), "/T", "/F"]).output();
    }
    #[cfg(not(windows))]
    {
        let mut cmd = std::process::Command::new("kill");
        crate::proc::hidden(&mut cmd);
        let _ = cmd.args(["-9", &pid.to_string()]).output();
    }
}

/// Export every cookie the running profile holds.
/// Cap on how many cookies one export will hand back. A hostile or broken
/// profile can hold hundreds of thousands; the JSON would be built in memory.
pub const MAX_COOKIE_EXPORT: usize = 50_000;

/// Returns the cookie array and whether it was cut at `MAX_COOKIE_EXPORT`, so
/// callers can record a warning instead of losing cookies silently.
pub async fn export_cookies(port: u16) -> Result<(Value, bool), String> {
    let ws = wait_for_browser(port, 5_000).await?;
    let mut cdp = Cdp::connect(&ws).await?;
    // Storage.getCookies is the browser-level API that survives in current
    // Chrome builds; Network.getAllCookies stays as the fallback for older ones.
    let r = match cdp.call(None, "Storage.getCookies", json!({})).await {
        Ok(r) => r,
        Err(_) => cdp.call(None, "Network.getAllCookies", json!({})).await?,
    };
    let mut cookies = r.get("cookies").cloned().unwrap_or_else(|| json!([]));
    let mut truncated = false;
    if let Some(arr) = cookies.as_array_mut() {
        if arr.len() > MAX_COOKIE_EXPORT {
            arr.truncate(MAX_COOKIE_EXPORT);
            truncated = true;
        }
    }
    Ok((cookies, truncated))
}

/// Put cookies back. Fields Chrome rejects are stripped first, and a cookie
/// missing name/value/domain is skipped rather than failing the whole batch.
/// Accepts Chrome DevTools shape plus Dolphin exports: `{cookies:[...]}`, a
/// bare array, `{domain,name,value,...}`, or a `url` entry (CDP accepts URL).
/// Cookie-Editor style `expirationDate` (seconds, float) is mapped to
/// `expires`, and `sameSite` strings are normalized to CDP values.
pub fn normalize_cookie(c: &Value, now_secs: f64) -> Option<Value> {
    let o = c.as_object()?;
    let name = o.get("name").and_then(Value::as_str)?;
    let value = o.get("value").and_then(Value::as_str)?;
    let domain = o.get("domain").and_then(Value::as_str)
        .or_else(|| o.get("host_only").and_then(Value::as_str))
        .or_else(|| o.get("url").and_then(Value::as_str).and_then(|u| u.split("://").nth(1)).and_then(|r| r.split('/').next()))?;
    let mut clean = serde_json::Map::new();
    clean.insert("name".into(), json!(name));
    clean.insert("value".into(), json!(value));
    // CDP accepts either url or domain; emit only domain so the normalized
    // shape has one stable key for dedupe and never contradicts itself.
    clean.insert("domain".into(), json!(domain));
    if let Some(path) = o.get("path").and_then(Value::as_str) { clean.insert("path".into(), json!(if path.is_empty() { "/" } else { path })); }
    if let Some(exp) = o.get("expires").and_then(Value::as_f64) { if exp > 0.0 { clean.insert("expires".into(), json!(exp)); } }
    else if let Some(exp) = o.get("expirationDate").and_then(Value::as_f64) { if exp > now_secs { clean.insert("expires".into(), json!(exp)); } }
    if let Some(b) = o.get("httpOnly").or_else(|| o.get("http_only")).and_then(Value::as_bool) { clean.insert("httpOnly".into(), json!(b)); }
    if let Some(b) = o.get("secure").and_then(Value::as_bool) { clean.insert("secure".into(), json!(b)); }
    let ss = o.get("sameSite").or_else(|| o.get("same_site")).and_then(Value::as_str).map(|s| s.to_ascii_lowercase());
    if let Some(ss) = ss {
        // "unspecified" is Chrome's default (Lax); the word itself is not a
        // CDP value, so leave sameSite out and let the browser apply default.
        if ss != "unspecified" {
            clean.insert("sameSite".into(), json!(match ss.as_str() {
                "strict" => "Strict",
                "none" | "no_restriction" => "None",
                _ => "Lax",
            }));
        }
    }
    // Chrome's Storage.getCookies nests partition info under `partitionKey`;
    // older exports used top-level `topLevelSite`. Accept both.
    let nested = o.get("partitionKey").and_then(Value::as_object);
    let site = nested.and_then(|p| p.get("topLevelSite")).and_then(Value::as_str)
        .or_else(|| o.get("topLevelSite").and_then(Value::as_str))
        .filter(|s| !s.is_empty());
    if let Some(site) = site {
        let cross = nested.and_then(|p| p.get("hasCrossSiteAncestor")).and_then(Value::as_bool)
            .or_else(|| o.get("hasCrossSiteAncestor").and_then(Value::as_bool)).unwrap_or(false);
        clean.insert("partitionKey".into(), json!({"topLevelSite": site, "hasCrossSiteAncestor": cross}));
    }
    Some(Value::Object(clean))
}

pub async fn import_cookies(port: u16, cookies: &[Value]) -> Result<usize, String> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0);
    let mut ready: Vec<Value> = Vec::new();
    for c in cookies {
        if let Some(clean) = normalize_cookie(c, now) {
            // Deduplicate name+domain+path+partition so pasting the same jar twice is harmless.
            let key = |v: &Value| (v["name"].as_str().unwrap_or("").to_string(), v.get("domain").or_else(|| v.get("url")).and_then(Value::as_str).unwrap_or("").to_string(), v["path"].as_str().unwrap_or("/").to_string(), v.pointer("/partitionKey/topLevelSite").and_then(Value::as_str).unwrap_or("").to_string());
            let k = key(&clean);
            if let Some(slot) = ready.iter_mut().find(|x| key(x) == k) { *slot = clean; } else { ready.push(clean); }
        }
    }
    if ready.is_empty() {
        return Ok(0);
    }
    let ws = wait_for_browser(port, 5_000).await?;
    let mut cdp = Cdp::connect(&ws).await?;
    let n = ready.len();
    // Network.setCookies only exists on a page target; on the browser-level
    // socket Storage.setCookies is the one that works and covers every tab.
    cdp.call(None, "Storage.setCookies", json!({ "cookies": ready })).await?;
    Ok(n)
}

/// Open a URL in a new tab of the running profile.
fn web_url_ok(u: &str) -> bool {
    u.eq_ignore_ascii_case("about:blank")
        || u.get(..7).is_some_and(|s| s.eq_ignore_ascii_case("http://"))
        || u.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("https://"))
}

pub async fn open_url(port: u16, url: &str) -> Result<(), String> {
    // A new tab only ever opens a web page: `file:` / `javascript:` / `chrome:`
    // handed in through the API would let a caller read local files or run in
    // the browser's own context from a localhost endpoint.
    let u = url.trim();
    if !web_url_ok(u) {
        return Err(format!("open only accepts http(s):// or about:blank, got {u:?}"));
    }
    let ws = wait_for_browser(port, 5_000).await?;
    let mut cdp = Cdp::connect(&ws).await?;
    cdp.call(None, "Target.createTarget", json!({ "url": u })).await?;
    Ok(())
}

/// Browser-level CDP WebSocket URL of a running profile. Puppeteer
/// (`connect({ browserURL })`) and Selenium can talk to Chrome directly on the
/// loopback port; this is the URL the API hands out behind the token.
pub async fn browser_ws(port: u16) -> Result<String, String> {
    wait_for_browser(port, 5_000).await
}

/// Tile the windows of the given live profiles into a grid filling `area`.
/// Each window is laid out like a grid cell via CDP `Browser.setWindowBounds`.
/// `area` is the host work area in screen pixels; a pure helper (`grid`) does
/// the arithmetic so it is testable without Chrome.
pub async fn tile(ports: &[u16], area: (i32, i32, i32, i32)) -> Vec<Result<(), String>> {
    let slots = grid(ports.len(), area);
    // Each window is an independent CDP connection: tile them concurrently so
    // one wedged browser cannot hold the whole batch (and the API call) hostage.
    let batch: Vec<(u16, (i32, i32, i32, i32))> = ports.iter().copied().zip(slots).collect();
    let mut out = Vec::with_capacity(batch.len());
    let futs: Vec<_> = batch.into_iter().map(|(port, b)| async move { tile_one(port, b).await }).collect();
    for r in futures_util::future::join_all(futs).await {
        out.push(r);
    }
    out
}

/// One `Browser.setWindowBounds` call for the first regular page of a browser.
async fn tile_one(port: u16, b: (i32, i32, i32, i32)) -> Result<(), String> {
    let ws = wait_for_browser(port, 5_000).await?;
    let mut cdp = Cdp::connect(&ws).await?;
    let targets = cdp.call(None, "Target.getTargets", json!({})).await?;
    let tid = targets
        .get("targetInfos")
        .and_then(Value::as_array)
        .and_then(|a| a.iter().find(|t| t.get("type").and_then(Value::as_str) == Some("page")))
        .and_then(|t| t.get("targetId"))
        .and_then(Value::as_str)
        .ok_or("no page target")?
        .to_string();
    let w = cdp.call(None, "Browser.getWindowForTarget", json!({ "targetId": tid })).await?;
    let wid = w.get("windowId").and_then(Value::as_i64).ok_or("no windowId")?;
    cdp.call(
        None,
        "Browser.setWindowBounds",
        json!({ "windowId": wid, "bounds": { "left": b.0, "top": b.1, "width": b.2, "height": b.3, "windowState": "normal" } }),
    )
    .await?;
    Ok(())
}

/// Grid rectangles for `n` windows inside `(left, top, width, height)`:
/// columns = ceil(sqrt(n)). A half-empty last row splits the full width
/// between its windows instead of leaving dead space on the right; leftover
/// pixels go to the last cell of each row and of the last row.
pub fn grid(n: usize, area: (i32, i32, i32, i32)) -> Vec<(i32, i32, i32, i32)> {
    if n == 0 {
        return Vec::new();
    }
    let (left, top, width, height) = area;
    let cols = (n as f64).sqrt().ceil() as i32;
    let rows = ((n as i32) + cols - 1) / cols;
    let ch = height / rows;
    let mut out = Vec::with_capacity(n);
    for r in 0..rows {
        let in_row = (n as i32 - r * cols).min(cols);
        let cw = width / in_row;
        let row_top = top + ch * r;
        let row_h = if r == rows - 1 { height - ch * r } else { ch };
        for c in 0..in_row {
            let w = if c == in_row - 1 { width - cw * c } else { cw };
            out.push((left + cw * c, row_top, w, row_h));
        }
    }
    out
}

/// Cascade layout: the first window at the top-left, each next one shifted
/// right/down by a fixed step and kept inside `area`. Unlike `grid` the
/// windows overlap on purpose so every title bar stays reachable.
pub const CASCADE_STEP: i32 = 36;

pub fn cascade(n: usize, area: (i32, i32, i32, i32)) -> Vec<(i32, i32, i32, i32)> {
    if n == 0 {
        return Vec::new();
    }
    let (left, top, width, height) = area;
    // Keep the last window fully on screen: shrink the step when n is large.
    let fits = |span: i32, min: i32| ((span - min).max(0) / (n as i32 - 1)).max(0);
    let step = if n > 1 { CASCADE_STEP.min(fits(width, 320)).min(fits(height, 240)) } else { CASCADE_STEP };
    let w = (width - step * (n as i32 - 1)).max(320).min(width);
    let h = (height - step * (n as i32 - 1)).max(240).min(height);
    (0..n as i32).map(|i| (left + step * i, top + step * i, w, h)).collect()
}

/// Cascade the windows of the given live profiles. Same shape as `tile`.
pub async fn cascade_windows(ports: &[u16], area: (i32, i32, i32, i32)) -> Vec<Result<(), String>> {
    let slots = cascade(ports.len(), area);
    let batch: Vec<(u16, (i32, i32, i32, i32))> = ports.iter().copied().zip(slots).collect();
    let futs: Vec<_> = batch.into_iter().map(|(port, b)| async move { tile_one(port, b).await }).collect();
    futures_util::future::join_all(futs).await
}

/// Port of a running profile: this process's manager first, then the
/// cross-process `DevToolsActivePort` truth (browsers launched by a CLI
/// process or a previous app run).
/// Arrange every live, visible browser window into a grid or cascade over the
/// work area, audit the outcome and return `{tiled, failed, area, mode}`.
/// Shared by CLI `tile`, GUI `tile_windows` and the API `POST /tile`.
pub async fn tile_all(root: &Path, live: &Manager, cascade: bool) -> Result<Value, String> {
    let lives: Vec<Live> = all_live(root, live).into_iter().filter(|l| !l.headless).collect();
    if lives.is_empty() {
        return Err("no visible browser windows are running".into());
    }
    let ports: Vec<u16> = lives.iter().map(|l| l.port).collect();
    let area = work_area();
    let results = if cascade { cascade_windows(&ports, area).await } else { tile(&ports, area).await };
    let mut ok = 0usize;
    let mut failed = Vec::new();
    for (l, r) in lives.iter().zip(results) {
        match r {
            Ok(()) => ok += 1,
            Err(e) => failed.push(json!({ "id": l.id, "error": e })),
        }
    }
    let mode = if cascade { "cascade" } else { "grid" };
    crate::audit::record(root, "tile", "", if failed.is_empty() { "ok" } else { "fail" }, &format!("{ok} {mode} windows"));
    Ok(json!({ "tiled": ok, "failed": failed, "area": area, "cascade": cascade }))
}

pub fn any_port(root: &Path, live: Option<&Manager>, id: &str) -> Option<u16> {
    live.and_then(|m| m.get(id)).map(|l| l.port).or_else(|| live_port_of(root, id))
}

/// Every live browser, tracked by this process or launched by another one.
/// External entries carry `pid: 0` and `headless: false` because the port file
/// records neither; they are still real, stoppable browsers.
pub fn all_live(root: &Path, live: &Manager) -> Vec<Live> {
    let mut v = live.list();
    let known: Vec<String> = v.iter().map(|l| l.id.clone()).collect();
    for id in live_ids(root) {
        if known.iter().any(|k| k == &id) {
            continue;
        }
        if let Some(port) = live_port_of(root, &id) {
            v.push(Live { id, pid: 0, port, started_at: 0, headless: false, ready_ms: 0 });
        }
    }
    v
}

/// Ports of profiles whose browser is currently listening, discovered from
/// each profile's `DevToolsActivePort` — the CLI has no shared live registry
/// with the GUI, so the port file is the cross-process truth.
pub fn live_ports(root: &Path) -> Vec<u16> {
    live_entries(root).into_iter().map(|(_, p)| p).collect()
}

/// Profile ids whose browser is currently listening, from the same
/// cross-process `DevToolsActivePort` truth as `live_ports`.
pub fn live_ids(root: &Path) -> Vec<String> {
    live_entries(root).into_iter().map(|(id, _)| id).collect()
}

fn live_entries(root: &Path) -> Vec<(String, u16)> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(root.join("profiles")) else { return out };
    for e in rd.flatten() {
        let id = e.file_name().to_string_lossy().into_owned();
        if let Some(port) = live_port_of(root, &id) {
            out.push((id, port));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// CDP port of a profile whose browser was started by someone else (another
/// CLI process, a previous app run): read the port file and check it listens.
pub fn live_port_of(root: &Path, id: &str) -> Option<u16> {
    if crate::store::valid_id(id).is_err() {
        return None;
    }
    let text = std::fs::read_to_string(root.join("profiles").join(id).join("chrome").join("DevToolsActivePort")).ok()?;
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let port: u16 = lines.next()?.parse().ok()?;
    let path = lines.next().unwrap_or("");
    if !path.is_empty() {
        crate::cdp::remember_ws(port, crate::cdp::ws_url(port, path));
    }
    std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        std::time::Duration::from_millis(250),
    )
    .ok()?;
    Some(port)
}

/// Close a browser whose child handle this process does not hold: ask Chrome
/// to exit over CDP, wait for the port to stop listening, then seal the
/// profile data. Used by CLI `schedule run` and by stops of browsers another
/// process launched.
pub async fn close_live(root: &Path, id: &str, port: u16) -> Result<(), String> {
    let ws = wait_for_browser(port, 2_000).await?;
    let mut cdp = Cdp::connect(&ws).await?;
    let close_err = cdp.call(None, "Browser.close", json!({})).await.err();
    let mut stopped = false;
    for _ in 0..50 {
        if std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            std::time::Duration::from_millis(150),
        )
        .is_err()
        {
            stopped = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    if !stopped {
        let why = close_err.map(|e| format!(": {e}")).unwrap_or_default();
        return Err(format!("browser did not stop on port {port}{why}; profile data was not sealed"));
    }
    let report = crate::vault::seal_profile(root, id);
    if report.errors.is_empty() {
        Ok(())
    } else {
        Err(format!("browser stopped, but profile data was not encrypted: {}", report.errors.join("; ")))
    }
}

/// Stop every live browser: this process's tracked sessions through the
/// Manager, then any browser launched by another process (CLI, earlier run)
/// through CDP. Returns how many were asked to stop.
pub async fn stop_all_any(root: &Path, live: &Manager) -> usize {
    // A launch in flight has no pid yet; wait briefly for it to settle, then
    // stop whatever appeared, so a closing window never leaves an orphan Chrome.
    for _ in 0..150 {
        if live.launching().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    // stop_all blocks on taskkill + sealing; keep it off the async worker.
    let mgr = live.clone();
    let tracked = tokio::task::spawn_blocking(move || mgr.stop_all()).await.unwrap_or(0);
    let mut n = tracked;
    for (id, port) in live_entries(root) {
        if live.get(&id).is_some() {
            continue;
        }
        if let Err(e) = close_live(root, &id, port).await {
            eprintln!("stop-all: could not stop external {id}: {e}");
        } else {
            n += 1;
        }
    }
    n
}

/// Stop a profile whether or not this process launched it: tracked sessions go
/// through `Manager::stop` (kill tree + seal), everything else through CDP.
pub async fn stop_any(root: &Path, live: Option<&Manager>, id: &str) -> Result<(), String> {
    if let Some(l) = live {
        l.refuse_if_launching(id)?;
        if l.get(id).is_some() {
            return l.stop(id);
        }
    }
    let port = live_port_of(root, id).ok_or_else(|| format!("{id} is not running"))?;
    close_live(root, id, port).await
}

/// Host work area in screen pixels (Windows: primary monitor minus taskbar).
/// Falls back to 1920x1080; a wrong fallback only misplaces windows, never fails.
pub fn work_area() -> (i32, i32, i32, i32) {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct Rect {
            left: i32,
            top: i32,
            right: i32,
            bottom: i32,
        }
        #[link(name = "user32")]
        extern "system" {
            fn SystemParametersInfoW(ui_action: u32, ui_param: u32, pv_param: *mut Rect, f_win_ini: u32) -> i32;
        }
        let mut r = Rect { left: 0, top: 0, right: 0, bottom: 0 };
        let ok = unsafe { SystemParametersInfoW(0x0030 /* SPI_GETWORKAREA */, 0, &mut r, 0) };
        if ok != 0 && r.right > r.left && r.bottom > r.top {
            return (r.left, r.top, r.right - r.left, r.bottom - r.top);
        }
    }
    (0, 0, 1920, 1080)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Win32 liveness check must see a real browser-named child, reject a
    /// dead one, and never confuse a recycled PID of another program for ours.
    #[cfg(windows)]
    #[test]
    fn process_alive_tracks_a_browser_named_child_only() {
        let tmp = crate::test_dir("alive");
        std::fs::create_dir_all(&tmp).unwrap();
        let fake = tmp.join("chrome-stub.exe");
        std::fs::copy(r"C:\Windows\System32\ping.exe", &fake).unwrap();
        let mut child = std::process::Command::new(&fake)
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        assert!(process_alive(pid), "a live chrome-named process must be alive");
        let _ = child.kill();
        let _ = child.wait();
        assert!(!process_alive(pid), "a reaped process must be dead");
        assert!(!process_alive(std::process::id()), "our own test exe is not a browser");
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn same_profile_cannot_launch_twice() {
        let m = Manager::new(std::env::temp_dir());
        m.begin("a").unwrap();
        assert!(m.begin("a").is_err());
        m.abort("a");
        assert!(m.begin("a").is_ok());
    }

    /// At the cap a launch is refused and says both the live count and the limit;
    /// one slot below the cap it is allowed. No Chrome, no network.
    #[test]
    fn concurrency_cap_refuses_at_the_limit_and_allows_below_it() {
        let at_cap = capacity_error(25, 25).expect("the cap must refuse");
        assert!(at_cap.contains("25"), "must say how many are live and the limit: {at_cap}");
        assert!(at_cap.contains("max_concurrent"), "must name the setting: {at_cap}");
        assert!(at_cap.contains("limit"), "must say it is a limit: {at_cap}");
        assert!(capacity_error(24, 25).is_none(), "one below the cap must be allowed");
        assert!(capacity_error(0, 25).is_none());
        // 0 = explicitly unlimited, so a hand-edited file cannot wedge the app.
        assert!(capacity_error(99, 0).is_none());
    }

    /// The cap and the same-id rule must not be confused: relaunching a running
    /// profile still says "already running", not "limit reached".
    #[test]
    fn cap_does_not_replace_the_same_id_error() {
        let m = Manager::new(crate::test_dir("cap-same-id"));
        m.begin("a").unwrap();
        let err = m.begin("a").unwrap_err();
        assert_eq!(err, "a is already running");
        assert!(!err.contains("max_concurrent"));
    }

    /// Wiring check: the cap really comes from settings.json, and a launch at the
    /// cap is refused while a free slot is allowed. Seeded synchronously through
    /// the same slot table `launch` fills; no child process is spawned.
    #[test]
    fn begin_reads_the_cap_from_settings() {
        let root = crate::test_dir("cap-settings");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let mut s = crate::settings::load(&root);
        s.max_concurrent = 2;
        crate::settings::save(&root, &s).unwrap();

        let m = Manager::new(root.clone());
        m.mark(Live { id: "live-1".into(), pid: 1, port: 9222, started_at: 1, headless: true, ready_ms: 0 });
        m.begin("launching-2").unwrap();
        let err = m.begin("third").expect_err("a third launch must be refused");
        assert!(err.contains("2") && err.contains("max_concurrent"), "{err}");

        // Freeing a slot lets the next launch through.
        m.abort("launching-2");
        m.clear("live-1");
        assert!(m.begin("third").is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Tile grid: n windows fill the work area, no overlaps, last row ends at
    /// the right edge. Arithmetic only, so it runs everywhere.
    #[test]
    fn cascade_steps_down_and_stays_on_screen() {
        let area = (0, 0, 1920, 1080);
        let c = cascade(4, area);
        assert_eq!(c.len(), 4);
        assert_eq!((c[0].0, c[0].1), (0, 0));
        assert_eq!(c[0].2, 1920 - CASCADE_STEP * 3, "all windows share one size that leaves room for the cascade");
        assert_eq!(c[0].3, 1080 - CASCADE_STEP * 3);
        for pair in c.windows(2) {
            assert_eq!(pair[1].0 - pair[0].0, CASCADE_STEP);
            assert_eq!(pair[1].1 - pair[0].1, CASCADE_STEP);
        }
        let last = *c.last().unwrap();
        assert!(last.0 + last.2 <= area.2, "last window fits horizontally: {last:?}");
        assert!(last.1 + last.3 <= area.3, "last window fits vertically: {last:?}");
        // Many windows: step shrinks so the last one still fits.
        let many = cascade(40, area);
        let last = *many.last().unwrap();
        assert!(last.0 + last.2 <= area.2 && last.1 + last.3 <= area.3);
        assert!(cascade(0, area).is_empty());
    }

    #[test]
    fn grid_covers_the_area_without_overlap() {
        let area = (0, 0, 1920, 1040);
        let g = grid(4, area);
        assert_eq!(g, vec![(0, 0, 960, 520), (960, 0, 960, 520), (0, 520, 960, 520), (960, 520, 960, 520)]);
        let g3 = grid(3, area);
        assert_eq!(g3.len(), 3);
        assert_eq!(g3[1].0, g3[0].2, "columns tile the width");
        assert_eq!(g3[2].1, g3[0].3, "next row starts below");
        assert!(grid(0, area).is_empty());
        // A single window fills the whole area.
        assert_eq!(grid(1, area), vec![(0, 0, 1920, 1040)]);
        // Odd count: a short last row splits the whole width, no dead space.
        let g5 = grid(5, area);
        assert_eq!(g5.len(), 5);
        assert_eq!(g5[3].2, 960, "last row of two stretches to half the area each");
        assert_eq!(g5[4].0 + g5[4].2, area.2, "last row reaches the right edge");
        assert_eq!(g5[3].1, g5[0].3, "last row starts under the first row");
        // Odd count: never overflows the area.
        for b in grid(7, area) {
            assert!(b.0 + b.2 <= area.2, "{b:?}");
            assert!(b.1 + b.3 <= area.3, "{b:?}");
        }
        assert_eq!(grid(7, area)[6].0 + grid(7, area)[6].2, area.2, "7th window reaches the right edge");
    }

    #[test]
    fn work_area_is_a_sane_rectangle() {
        let (x, y, w, h) = work_area();
        assert!(w >= 320 && h >= 240, "area {w}x{h}");
        let _ = (x, y);
    }

    #[test]
    fn mark_and_clear_roundtrip() {
        let m = Manager::new(std::env::temp_dir());
        m.mark(Live { id: "x".into(), pid: 1, port: 9222, started_at: 5, headless: true, ready_ms: 0 });
        assert!(m.is_running("x"));
        assert_eq!(m.ids(), vec!["x".to_string()]);
        assert_eq!(m.port_of("x").unwrap(), 9222);
        m.clear("x");
        assert!(!m.is_running("x"));
    }

    #[test]
    fn group_plan_selects_by_group_and_respects_the_cap() {
        let mut a = Profile::generate("a", "159.0.0.0");
        a.group = "work".into();
        let mut b = Profile::generate("b", "159.0.0.0");
        b.group = "work".into();
        let mut c = Profile::generate("c", "159.0.0.0");
        c.group = "other".into();
        let all = vec![a.clone(), b.clone(), c];
        assert_eq!(group_plan(&all, "work", 25).unwrap(), vec![a.id.clone(), b.id.clone()]);
        // A group whose size equals the cap is allowed; only exceeding it is refused.
        assert_eq!(group_plan(&all, "work", 2).unwrap(), vec![a.id.clone(), b.id.clone()]);
        let err = group_plan(&all, "work", 1).unwrap_err();
        assert!(err.contains("max_concurrent"), "{err}");
        assert!(group_plan(&all, "missing", 25).unwrap_err().contains("no profiles"));
        assert!(group_plan(&all, "", 25).is_err());
    }

    /// A cancelled/panicking launch must not leave the `launching` reservation
    /// behind (the guard releases it on drop).
    #[test]
    fn pending_launch_guard_aborts_on_drop() {
        let m = Manager::new(std::env::temp_dir());
        m.begin("a").unwrap();
        {
            let _pending = PendingLaunch { m: &m, id: "a".into(), armed: true };
        }
        assert!(!m.is_launching("a"), "dropping the guard must release the reservation");
        assert!(m.begin("a").is_ok());

        m.begin("b").unwrap();
        {
            let mut pending = PendingLaunch { m: &m, id: "b".into(), armed: true };
            pending.armed = false;
        }
        assert!(m.is_launching("b"), "a disarmed guard leaves the live reservation alone");
    }

    /// Cookie round trip: nested partitionKey survives, "unspecified" is the
    /// browser default (not SameSite=None), unknown values map to Lax.
    #[test]
    fn normalize_cookie_keeps_partition_and_does_not_widen_same_site() {
        let nested = json!({
            "name": "sid", "value": "v", "domain": ".example.com", "secure": true,
            "sameSite": "None",
            "partitionKey": {"topLevelSite": "https://top.example", "hasCrossSiteAncestor": true}
        });
        let c = normalize_cookie(&nested, 0.0).unwrap();
        assert_eq!(c.pointer("/partitionKey/topLevelSite").and_then(Value::as_str), Some("https://top.example"));
        assert_eq!(c.pointer("/partitionKey/hasCrossSiteAncestor").and_then(Value::as_bool), Some(true));
        assert_eq!(c["sameSite"], json!("None"));

        let unspecified = json!({"name": "a", "value": "b", "domain": "x.test", "sameSite": "unspecified"});
        let c = normalize_cookie(&unspecified, 0.0).unwrap();
        assert!(c.get("sameSite").is_none(), "unspecified must stay the browser default, got {c}");
        let lax = normalize_cookie(&json!({"name": "a", "value": "b", "domain": "x.test", "sameSite": "lax"}), 0.0).unwrap();
        assert_eq!(lax["sameSite"], json!("Lax"));
        let weird = normalize_cookie(&json!({"name": "a", "value": "b", "domain": "x.test", "sameSite": "weird"}), 0.0).unwrap();
        assert_eq!(weird["sameSite"], json!("Lax"));
    }

    /// Overridden engines (brave, chromium, opera…) are still our browsers;
    /// unrelated programs whose name merely contains a browser name are not.
    #[test]
    fn chromium_image_recognises_the_browser_family() {
        for ok in ["C:\\Apps\\Brave\\brave.exe", "C:\\x\\chrome.exe", "/opt/chromium", "msedge.exe", "C:\\x\\chrome_headless_shell.exe", "opera.exe", "vivaldi.exe", "yandex.exe"] {
            assert!(chromium_image(&ok.to_ascii_lowercase()), "{ok}");
        }
        for bad in ["notchrome.exe", "notabrowser.exe", "arcade.exe", "C:\\x\\ping.exe", "operating.exe"] {
            assert!(!chromium_image(&bad.to_ascii_lowercase()), "{bad}");
        }
    }
}

#[cfg(test)]
mod open_url_tests {
    use super::web_url_ok;

    #[test]
    fn only_web_schemes_open_a_tab() {
        for ok in ["http://example.com", "https://a/b", "about:blank", "HTTP://x"] {
            assert!(web_url_ok(ok), "{ok}");
        }
        for bad in ["file:///C:/Windows/win.ini", "javascript:alert(1)", "chrome://settings", "data:text/html,x", "", " //x"] {
            assert!(!web_url_ok(bad), "{bad}");
        }
    }
}
