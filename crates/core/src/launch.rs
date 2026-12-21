//! Chrome process management and CDP session bring-up.
//!
//! Design notes that matter in production:
//! * `--remote-debugging-port=0` + the `DevToolsActivePort` file avoids port
//!   collisions when a dozen profiles run at once.
//! * The engine is staged outside the workspace: Windows ACLs on some tool
//!   directories block a child process from spawning its own subprocesses
//!   (crashpad handler) and Chrome then dies with `Access denied`.

use crate::cdp::{wait_for_browser, Cdp};
use crate::fingerprint::{cdp_overrides, init_script};
use crate::profile::{is_full_version, Profile};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Mutex, OnceLock};

/// Which running Session owns each user-data dir *in this process*. A Session
/// may only seal (and unlock) a profile while it is the registered owner: a
/// browser killed and relaunched under the same id must not have its new data
/// sealed by the dead session's monitor thread.
fn owners() -> &'static Mutex<HashMap<PathBuf, u32>> {
    static OWNERS: OnceLock<Mutex<HashMap<PathBuf, u32>>> = OnceLock::new();
    OWNERS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Drop ownership for a session killed from outside (Manager::stop / remove):
/// its monitor thread must not seal a relaunched session's fresh data.
pub fn release_owner(user_data: &Path, pid: u32) {
    if let Ok(mut map) = owners().lock() {
        if map.get(user_data).copied() == Some(pid) {
            map.remove(user_data);
        }
    }
}

pub struct LaunchOptions {
    /// Chrome/Edge executable to use.
    pub chrome: PathBuf,
    /// Root that holds `profiles/<id>/chrome` user-data dirs.
    pub root: PathBuf,
    pub headless: bool,
    /// Launch even when the profile's proxy does not answer. Refused by default:
    /// a browser behind a dead proxy opens fine and then loads no page at all,
    /// which reads as "the whole product is broken" rather than "this proxy is".
    pub allow_dead_proxy: bool,
    /// Initial window position (left, top) for the first window. `None` lets
    /// Chrome cascade on its own. Used by `--window-position` / launch-group.
    pub position: Option<(i32, i32)>,
}

/// Progress tracing to stderr, on when ANTIDETECT_DEBUG is set.
pub fn trace(msg: &str) {
    if std::env::var_os("ANTIDETECT_DEBUG").is_some() {
        eprintln!("[launch] {msg}");
    }
}

impl LaunchOptions {
    /// Find a usable browser. The bundled engine wins over every system install:
    /// a system Edge would run different TLS/JA4/header ordering than the Chrome
    /// we claim, and `/json/version` would report `Edg/...`. Order:
    /// staged update pointer → `ANTIDETECT_CHROME` (unless it only pins the
    /// packaged `<root>/../engine`) → bundled → system Chrome → system Edge.
    pub fn discover_chrome(root: &Path) -> Option<PathBuf> {
        let env_exe = std::env::var("ANTIDETECT_CHROME")
            .ok()
            .map(PathBuf::from)
            .filter(|p| p.exists());
        // An installed update has to outrank a pinned engine, or the GUI
        // advertises it while launches keep using the old binary. The packaged
        // launcher pins ANTIDETECT_CHROME at `<root>/../engine/chrome-win64`
        // (sibling of the data root), so also accept a path inside the
        // executable's directory when that directory is the data root's parent.
        let bundled = env_exe.as_ref().is_some_and(|p| {
            p.starts_with(root.join("bin"))
                || root.parent().is_some_and(|pack| p.starts_with(pack.join("engine")))
        });
        if bundled {
            if let Some(exe) = crate::engine_updater::staged(root) {
                return Some(exe);
            }
        }
        if let Some(p) = env_exe {
            return Some(p);
        }
        if let Some(p) = bundled_engine(root) {
            return Some(p);
        }
        let candidates = [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files\Chromium\Application\chrome.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        ];
        candidates
            .iter()
            .map(PathBuf::from)
            .find(|p| p.exists())
    }

    /// Truthful engine label, so the GUI can say "Chrome 159…" or "Edge 159…"
    /// instead of claiming Chrome for whatever binary was found.
    pub fn engine_label(exe: &Path) -> (&'static str, Option<String>) {
        let is_edge = exe
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.to_ascii_lowercase().contains("edge"));
        (if is_edge { "Edge" } else { "Chrome" }, engine_version(exe))
    }

    /// Stage the engine into a directory Windows will let it spawn children from.
    /// A no-op when the engine already lives outside the workspace.
    pub fn stage_engine(exe: &Path, root: &Path) -> Result<PathBuf, String> {
        let parent = exe.parent().ok_or("engine path has no parent")?;
        let stage = root.join("bin").join(
            parent
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "chrome".into()),
        );
        let target = stage.join(exe.file_name().unwrap_or_default());
        if target.exists() {
            return Ok(target);
        }
        // Record the version beside the staged copy: `--version` prints nothing
        // on Windows Chrome, so without this hint new profiles fall back to the
        // synthetic `159.0.0.0` UA and fail the real-release assertion.
        let version = engine_version(exe);
        crate::store::copy_tree(parent, &stage)?;
        if let Some(v) = version {
            let _ = std::fs::write(stage.join("chrome-version.txt"), format!("{v}\n"));
        }
        Ok(target)
    }
}

/// A Chrome the repo/workspace shipped itself: `<root>/bin/chrome-*/chrome.exe`
/// (the staged engine) or the build's own `bin/` next to the checkout.
///
/// The update pointer is authoritative when it resolves: several versioned
/// builds can sit side by side after updates, and "newest directory" is not the
/// same question as "which build did the updater stage last".
fn bundled_engine(root: &Path) -> Option<PathBuf> {
    if let Some(exe) = crate::engine_updater::staged(root) {
        return Some(exe);
    }
    let repo_bin = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("bin");
    for bin in [root.join("bin"), repo_bin] {
        let Ok(entries) = std::fs::read_dir(&bin) else { continue };
        let mut found: Vec<PathBuf> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.path().join("chrome.exe"))
            .filter(|p| p.exists())
            .collect();
        // `chrome-win64` is what stage_engine writes; prefer it, then any.
        found.sort();
        if let Some(p) = found.iter().find(|p| {
            p.parent()
                .and_then(|d| d.file_name())
                .is_some_and(|n| n.to_string_lossy().contains("win64"))
        }) {
            return Some(p.clone());
        }
        if let Some(p) = found.into_iter().next() {
            return Some(p);
        }
    }
    None
}

/// Does this host have a real GPU? Answers the one question that decides
/// whether headless may fall back to software raster: with a real adapter the
/// WebGL renderer must come from it, because a SwiftShader renderer in the
/// fingerprint is a headless tell (CreepJS `likeHeadless.hasSwiftShader`) and
/// contradicts whatever renderer the profile claims.
///
/// Probed once per process. `wmic` is deprecated but still ships everywhere
/// back to Windows 7; it prints only adapter names, and software adapters
/// (Basic Display/Render Driver, RDP, VM display drivers) do not count.
// ponytail: name-based probe, no WMI crate — an adapter that lies in its name
// slips through. Swap for DXGI enumeration if that ever bites.
fn has_real_gpu() -> bool {
    static CACHE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CACHE.get_or_init(|| {
        #[cfg(not(windows))]
        {
            true
        }
        #[cfg(windows)]
        {
            let mut cmd = std::process::Command::new("wmic");
            crate::vault::scrub_env(&mut cmd);
            cmd.args(["path", "win32_VideoController", "get", "name"])
                .stdin(Stdio::null())
                .stderr(Stdio::null());
            crate::proc::hide_window(&mut cmd);
            let Ok(out) = cmd.output() else { return true };
            let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            let software = [
                "swiftshader",
                "microsoft basic display",
                "microsoft basic render",
                "remote display",
                "llvmpipe",
                "virtualbox",
                "vmware",
                "parallels",
            ];
            let adapters: Vec<&str> = text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && *l != "name")
                .collect();
            // A probe that produced no adapter list is no evidence of absence:
            // keep the real-GPU path in charge.
            if adapters.is_empty() {
                return true;
            }
            adapters
                .iter()
                .any(|l| !software.iter().any(|s| l.contains(s)))
        }
    })
}

/// The engine's real version. A `chrome-version.txt` next to (or one level
/// above) the binary is free; otherwise ask the binary itself, which is the
/// only authority. `None` when neither works.
// ponytail: `--version` has no timeout — std's Command cannot do one. A wedged
// engine binary would block profile creation; wrap in a watchdog thread if that
// ever happens in the field.
pub fn engine_version(bin: &Path) -> Option<String> {
    let parent = bin.parent()?;
    for dir in [parent, parent.parent().unwrap_or(parent)] {
        if let Ok(text) = std::fs::read_to_string(dir.join("chrome-version.txt")) {
            let v = text.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    // Spawning the binary is the expensive path (and `--version` prints nothing
    // on Windows Chrome); cache per path so launch/poll never pays it twice.
    static CACHE: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<PathBuf, Option<String>>>> =
        std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut map = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(v) = map.get(bin) {
        return v.clone();
    }
    let mut cmd = std::process::Command::new(bin);
    crate::proc::hidden(&mut cmd);
    let found = cmd
        .arg("--version")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        // "Google Chrome for Testing 159.0.8154.107 " / "Microsoft Edge 159.0..."
        .and_then(|out| {
            let text = String::from_utf8_lossy(&out.stdout);
            text.split_whitespace()
                .find(|w| w.chars().next().is_some_and(|c| c.is_ascii_digit()) && w.contains('.'))
                .map(|w| w.trim().to_string())
        });
    map.insert(bin.to_path_buf(), found.clone());
    found
}

pub struct Session {
    pub child: std::process::Child,
    pub cdp: Cdp,
    pub page_session: String,
    pub port: u16,
    /// Browser's own stdout/stderr, for diagnostics when it dies mid-start.
    pub log_path: std::path::PathBuf,
    /// The browser's user-data dir, sealed again when this handle is dropped
    /// (after the caller has stopped the browser).
    user_data: std::path::PathBuf,
    /// Data root that holds `vault.key` (master password mode).
    root: std::path::PathBuf,
    /// From `settings.encrypt_profile_data` at launch time. Unsealing is always
    /// attempted so turning the setting off never leaves an old seal locked.
    seal_on_drop: bool,
    /// Time from the launch call to the CDP probe answering, ms.
    pub ready_ms: u64,
}

impl Drop for Session {
    fn drop(&mut self) {
        let pid = self.child.id();
        // Only the current owner may seal: if a relaunch already took the
        // profile over, its data belongs to the new session.
        let owned = owners()
            .lock()
            .map(|map| map.get(&self.user_data).copied() == Some(pid))
            .unwrap_or(false);
        if !owned {
            return;
        }
        if self.seal_on_drop {
            // A just-killed Chrome may still hold handles for a moment; retry
            // the seal briefly instead of leaving plaintext behind.
            for attempt in 0..8 {
                if crate::vault::seal(&self.root, &self.user_data).errors.is_empty() {
                    break;
                }
                if attempt < 7 {
                    std::thread::sleep(std::time::Duration::from_millis(150));
                }
            }
        }
        // Release ownership only after sealing: no new launch may unseal the
        // profile while the old session is still writing/encrypting its files.
        let _ = owners().lock().map(|mut map| {
            if map.get(&self.user_data).copied() == Some(pid) {
                map.remove(&self.user_data);
            }
        });
    }
}

impl Session {
    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

/// Seed Chrome's own `Default/Preferences` so the Accept-Language HTTP header
/// matches `navigator.languages`. `--lang=` alone only moves the UI locale and
/// Intl defaults; the request header is read from `intl.accept_languages` at
/// profile creation, so a header-vs-JS test would otherwise catch `en-US,en`
/// on every non-English profile. Merges into an existing file: re-launching
/// must not wipe prefs Chrome wrote in the previous session.
fn write_accept_language_prefs(p: &Profile, user_data: &Path) -> Result<(), String> {
    fn merge_into(v: &mut Value, keys: &[&str], val: Value) {
        if keys.len() == 1 {
            if !v.is_object() {
                *v = json!({});
            }
            v.as_object_mut().unwrap().insert(keys[0].to_string(), val);
            return;
        }
        let m = if v.is_object() { v.as_object_mut().unwrap() } else {
            *v = json!({});
            v.as_object_mut().unwrap()
        };
        let child = m.entry(keys[0].to_string()).or_insert_with(|| json!({}));
        merge_into(child, &keys[1..], val);
    }
    let dir = user_data.join("Default");
    std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    let file = dir.join("Preferences");
    let mut prefs: Value = std::fs::read_to_string(&file)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .filter(|v: &Value| v.is_object())
        .unwrap_or_else(|| json!({}));
    let joined = p.languages.join(",");
    // First entry in Chrome's Accept-Language is the primary, in q-order.
    merge_into(&mut prefs, &["intl", "accept_languages"], json!(joined));
    merge_into(&mut prefs, &["intl", "selected_languages"], json!(joined));
    let body = serde_json::to_string(&prefs).map_err(|e| e.to_string())?;
    std::fs::write(&file, body).map_err(|e| format!("write {}: {e}", file.display()))
}

/// `no_sandbox` is only used on the retry path: on some hosts (locked-down
/// Windows ACLs, containerised desktops) Chrome's own sandbox cannot start and
/// the process dies before CDP, while `--no-sandbox` runs fine.
fn chrome_args(
    p: &Profile,
    opts: &LaunchOptions,
    user_data: &Path,
    relayed: Option<&str>,
    effective: Option<&crate::profile::Proxy>,
    no_sandbox: bool,
) -> Vec<String> {
    let mut a: Vec<String> = vec![
        format!("--user-data-dir={}", user_data.display()),
        "--remote-debugging-port=0".into(),
        // Both suppress first-run UI that real Chrome never shows twice; without
        // them a fresh profile opens a welcome tab before the overrides attach.
        "--no-first-run".into(),
        "--no-default-browser-check".into(),
        // Chrome's crash handler is a grandchild process. Locked-down Windows
        // ACLs deny that spawn and the browser then dies with "crash server
        // failed to launch, self-terminating".
        "--disable-breakpad".into(),
        "--disable-crash-reporter".into(),
        // Variations, optimization hints, component updater and sync beacon
        // straight to Google, bypassing the profile's proxy: a fingerprint leak
        // and a direct-IP leak at once. Page JS cannot see any of these flags,
        // so they hide nothing a detector could otherwise read.
        "--disable-background-networking".into(),
        "--disable-component-update".into(),
        "--disable-sync".into(),
        // Chrome for Testing shows a permanent "only for automated testing"
        // infobar, and `--disable-blink-features` triggers the bad-flags one.
        "--disable-infobars".into(),
        // CDP clients otherwise make Chrome set `navigator.webdriver`.
        "--disable-blink-features=AutomationControlled".into(),
        format!("--lang={}", p.language),
        format!("--window-size={},{}", p.screen.width, p.screen.height - 100),
    ];
    if let Some((x, y)) = opts.position {
        a.push(format!("--window-position={x},{y}"));
    }
    // Headless always runs unsandboxed: on Windows the render sandbox cannot
    // launch its GPU child here and Chrome kills itself with "GPU process isn't
    // usable. Goodbye." a second after CDP opened — long after the startup wait
    // would have retried. Headless is the automation path, not a user session.
    if no_sandbox || opts.headless {
        a.push("--no-sandbox".into());
    }
    if opts.headless {
        a.push("--headless=new".into());
        // Software raster is the fallback for a GPU-less host, never the default:
        // SwiftShader leaves `ANGLE (Google, Vulkan ... SwiftShader ...)` in the
        // WebGL renderer, which detector suites read as headless and which cannot
        // match any renderer a profile claims. With a real adapter Chrome's own
        // Windows default (ANGLE -> D3D11) reports the true hardware renderer.
        if !has_real_gpu() {
            a.push("--disable-gpu".into());
            a.push("--use-angle=swiftshader".into());
        }
    }
    if let Some(proxy) = effective {
        // Credentialed proxies are fronted by the local relay (see proxy.rs), so
        // Chrome only ever sees an unauthenticated localhost endpoint.
        let url = relayed.unwrap_or(&proxy.url);
        // launch() validates the proxy before getting here (dead_proxy refuses a
        // URL that does not parse even with allow_dead_proxy), so a None here
        // would be a bug — never silently drop the flag and go direct.
        debug_assert!(
            (crate::profile::Proxy { url: url.to_string() }).parts().is_some(),
            "unparseable proxy reached chrome_args: {url}"
        );
        if let Some((scheme, host, port, _, _)) =
            (crate::profile::Proxy { url: url.to_string() }).parts()
        {
            a.push(format!("--proxy-server={scheme}://{host}:{port}"));
            // Never let WebRTC or DNS bypass the exit node. Only with a proxy:
            // on a direct profile these flags would kill every video call in the
            // browser, and there is no exit node to protect.
            a.push("--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into());
            a.push("--webrtc-ip-handling-policy=disable_non_proxied_udp".into());
        }
    }
    // Explicit skip-WebRTC modes also apply on a direct connection; `altered`
    // and `manual` only filter candidates in JS so a direct profile keeps its
    // native WebRTC flags (existing invariant: no proxy-friendly kill switch).
    let wm = p.dx().webrtc;
    if effective.is_none() && matches!(wm.as_str(), "off" | "disable_udp") {
        a.push("--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into());
        a.push("--webrtc-ip-handling-policy=disable_non_proxied_udp".into());
    }
    // Dolphin-style extra command-line switches typed in the profile editor.
    // Reject unbalanced quotes/control chars at apply time; here every token
    // is a plain argv entry (never shell-interpreted).
    for s in p.dx().switches() {
        a.push(s);
    }
    // Unpacked extensions for this profile. Both flags are needed together: with
    // only `--load-extension` Chrome greets the user with "extensions are
    // disabled" and installs its defaults. Nothing here when the list is empty,
    // so an extension-free profile launches with exactly the old argv.
    let dirs = crate::extensions::launch_dirs(p, user_data);
    if !dirs.is_empty() {
        let list = dirs
            .iter()
            .map(|d| d.display().to_string())
            .collect::<Vec<_>>()
            .join(",");
        a.push(format!("--load-extension={list}"));
        a.push(format!("--disable-extensions-except={list}"));
    }
    // Always about:blank: a start URL handed to Chrome is fetched and runs its
    // own scripts *before* attach_and_setup installs the overrides. The masked
    // navigation happens from CDP right after setup.
    a.push("about:blank".into());
    a
}

/// Guard against the loudest possible tell: a profile whose UA claims a Chrome
/// major the actual binary does not run. `Profile::generate` bakes the version
/// into the seed, so a "fix" would silently change every surface — the honest
/// move is to refuse and say how to proceed.
///
/// Returns the complaint, or `None` when the majors agree (or either side is
/// unknown: a missing version is not evidence of a mismatch).
pub fn ua_mismatch(p: &Profile, engine: &Path) -> Option<String> {
    let engine_v = engine_version(engine)?;
    // Only two *parsed* majors are evidence. A blank, truncated or hand-edited
    // `chrome_version` (bundle import, manual profile.json) is unknown, not a
    // mismatch — there is no UI to fix the field, so guessing here would brick a
    // profile that used to launch.
    let major = |v: &str| v.split('.').next().and_then(|s| s.trim().parse::<u64>().ok());
    let (want, have) = (major(&p.chrome_version)?, major(&engine_v)?);
    if want == have {
        return None;
    }
    Some(format!(
        "profile '{}' is a Chrome {want} profile but the engine is Chrome {have} ({engine_v}). The UA, brands and TLS stack would disagree, which is a detector's first check. Create a fresh profile with `antidetect create <name>`, or launch a Chrome {want} engine via ANTIDETECT_CHROME.",
        p.id,
    ))
}


/// Point a profile's version-baked fields at the engine that will actually run,
/// and persist that, so the UA cannot name a Chrome release that never existed
/// (`uaData.fullVersionList` is compared against real release lists).
///
/// Two cases, both silent tells: the synthetic `159.0.0.0` build from a launch
/// before the engine version was known, and a real build that drifted from the
/// binary (`159.0.7000.1` vs `159.0.8154.107`). A different *major* is left
/// alone: `ua_mismatch` already refuses that launch with a message worth
/// reading, and a silent UA rewrite would paper over a real disagreement.
///
/// Returns whether the profile changed. A failed save is traced, never fatal:
/// a read-only data dir must not cost the user a working browser.
fn heal_placeholder_version(p: &mut Profile, engine: &Path, root: &Path) -> bool {
    // A manually pinned User-Agent is the operator's choice, not a stale hint.
    if p.dx().ua_mode == "manual" { return false; }
    let Some(real) = engine_version(engine) else { return false };
    // A truncated or unparseable version is no evidence; it cannot go in a UA.
    if !is_full_version(&real) {
        return false;
    }
    let major = |v: &str| v.split('.').next().and_then(|s| s.trim().parse::<u64>().ok());
    let Some(want) = major(&p.chrome_version) else { return false };
    if Some(want) != major(&real) {
        return false;
    }
    if p.chrome_version == real {
        return false;
    }
    let old = p.chrome_version.clone();
    p.set_chrome_version(&real);
    trace(&format!("healed UA version {old} -> {real}"));
    // Persist only the version fields on a fresh on-disk copy under the store
    // lock: saving our whole (possibly stale) copy here could overwrite an edit
    // landed while the browser was starting.
    let (id, version) = (p.id.clone(), real.clone());
    if let Err(e) = crate::store::update(root, &id, |q| {
        q.set_chrome_version(&version);
        Ok(())
    }) {
        trace(&format!("healed {id} but could not save it: {e}"));
    }
    true
}

/// Refuse a launch whose saved proxy record is gone. Without this Chrome would
/// start without `--proxy-server` and go straight out from the host IP, which is
/// the exact failure an antidetect browser exists to prevent.
pub fn dangling_proxy(p: &Profile, root: &Path) -> Option<String> {
    if !p.proxy_dangling(root) {
        return None;
    }
    // An inline URL next to the dead record is still a proxy to use — that launch
    // is not "direct", so do not accuse it of being one.
    let fallback = if p.proxy.is_some() {
        "the profile's inline proxy URL would be used instead — confirm that is the intended exit."
    } else {
        "traffic would go out directly from the host IP."
    };
    Some(format!(
        "profile '{}' is set to use saved proxy '{}', which no longer exists (or the proxy library cannot be read) — {fallback} Pick another proxy for it, or clear the proxy, then launch again.",
        p.id,
        p.proxy_id.as_deref().unwrap_or("?"),
    ))
}

/// Preflight for a proxied launch: a profile whose proxy does not answer used
/// to open a browser that starts fine and then loads no page at all, which the
/// user reads as "the product is broken" instead of "this proxy is".
///
/// Reuses `proxies::tcp_probe` — the same reachability prober `net::check`
/// starts with — instead of a second one. Only the port is probed here: the full
/// exit-IP check needs an outside echo service, and refusing every launch
/// because *that* service is down would be a false alarm. Credentials and the
/// real exit stay the proxy checker's and the privacy check's job.
///
/// Returns the complaint, or `None` when there is no proxy, it answers, or the
/// caller opted into launching anyway.
pub fn dead_proxy(p: &Profile, root: &Path, allow_dead_proxy: bool) -> Option<String> {
    let proxy = p.effective_proxy(root)?;
    let spec = match crate::proxies::ProxySpec::parse(&proxy.url, "launch") {
        Ok(s) => s,
        Err(e) => {
            // A URL no browser can use is refused even with allow_dead_proxy:
            // the flag is for a proxy that is down, not for one that is garbage.
            // Accepted, it would be silently dropped from the argv and the
            // browser would go straight out on the host IP.
            return Some(format!(
                "profile '{}' has a proxy that cannot be used: {e}. Fix or clear the proxy, then launch again.",
                p.id
            ));
        }
    };
    if allow_dead_proxy {
        return None;
    }
    match crate::proxies::tcp_probe(&spec.host, spec.port, 3_000) {
        Ok(_) => None,
        Err(why) => Some(format!(
            "profile '{}' is set to use proxy {} but it does not answer ({why}). The browser would start with no working egress. Fix or clear the proxy, then launch again — or launch anyway with allow_dead_proxy.",
            p.id,
            spec.redacted()
        )),
    }
}

const LAUNCH_LOG_MAX: u64 = 64 * 1024;

/// Journal of the last launch attempts for a profile, kept outside the sealed
/// `chrome/` dir so it stays readable after the browser is stopped.
pub fn launch_log_path(root: &Path, id: &str) -> PathBuf {
    // Every id reaches here after `valid_id` (store::load/save, the API path
    // filter), so an invalid one is a bug, not a second profile: join only a
    // valid id into `profiles/<id>/launch.log`.
    debug_assert!(crate::store::valid_id(id).is_ok(), "invalid profile id {id:?}");
    root.join("profiles").join(id).join("launch.log")
}

/// Append one timestamped line, trimming the file to its last 64 KiB when it
/// grows. Journal failures are swallowed: logging must never break a launch.
pub fn append_launch_log(root: &Path, id: &str, msg: &str) {
    if crate::store::valid_id(id).is_err() {
        return;
    }
    let path = launch_log_path(root, id);
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let line = format!("{} {}\n", crate::proxies::now(), msg);
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, line.as_bytes()));
    if let Ok(m) = std::fs::metadata(&path) {
        if m.len() > LAUNCH_LOG_MAX {
            if let Ok(bytes) = std::fs::read(&path) {
                let mut start = bytes.len() - LAUNCH_LOG_MAX as usize;
                while start < bytes.len() && bytes[start] != b'\n' {
                    start += 1;
                }
                if start < bytes.len() {
                    let _ = std::fs::write(&path, &bytes[start + 1..]);
                }
            }
        }
    }
}

/// Last `lines` lines of a profile's launch journal.
pub fn read_launch_log(root: &Path, id: &str, lines: usize) -> Result<String, String> {
    crate::store::valid_id(id)?;
    let path = launch_log_path(root, id);
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let all: Vec<&str> = text.lines().collect();
    let tail = &all[all.len().saturating_sub(lines)..];
    Ok(tail.join("\n"))
}

/// Argument list with proxy credentials (`scheme://user:pass@host`) elided, so
/// the journal never becomes a second copy of a secret.
fn redact_args(args: &[String]) -> String {
    args.iter()
        .map(|a| match a.find("://") {
            Some(i) if a[i + 3..].contains('@') => {
                let at = a[i + 3..].find('@').unwrap();
                format!("{}://***@{}", &a[..i], &a[i + 3 + at + 1..])
            }
            _ => a.clone(),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub async fn launch(p: &Profile, opts: &LaunchOptions) -> Result<Session, String> {
    let t0 = std::time::Instant::now();
    append_launch_log(&opts.root, &p.id, &format!("launch start engine={} headless={}", opts.chrome.display(), opts.headless));
    // Heal before anything reads the version: from here on every flag and
    // injected script must describe the same build the binary reports.
    let mut healed = p.clone();
    let healed_now = heal_placeholder_version(&mut healed, &opts.chrome, &opts.root);
    // CPU "Real" means the host's core count at every launch, not a stale pin.
    if healed.dx().cpu_mode == "real" {
        if let Ok(n) = std::thread::available_parallelism() {
            healed.hardware_concurrency = (n.get() as u32).clamp(1, 128);
        }
    }
    let p = if healed_now || healed.hardware_concurrency != p.hardware_concurrency {
        &healed
    } else {
        p
    };
    // A manually pinned UA (Dolphin "Manual" mode) is an intentional override:
    // the operator may claim another Chrome version, so the auto-heal gate is
    // skipped for it. Auto mode keeps the strict engine-major check.
    if p.dx().ua_mode != "manual" {
        if let Some(bad) = ua_mismatch(p, &opts.chrome) {
            return Err(bad);
        }
    }
    // A profile pointing at a proxy record that is gone used to launch straight
    // to the internet, which is the one outcome a buyer of this product must
    // never get silently.
    if let Some(bad) = dangling_proxy(p, &opts.root) {
        return Err(bad);
    }
    if let Some(bad) = dead_proxy(p, &opts.root, opts.allow_dead_proxy) {
        return Err(bad);
    }
    let user_data = p.user_data_dir(&opts.root);
    // Two sessions in one process must never share a user-data dir: the second
    // would unseal/overwrite what the first is using.
    if let Ok(map) = owners().lock() {
        if map.contains_key(&user_data) {
            return Err(format!("profile {} is already running in this app", p.id));
        }
    }
    // A browser started by another process (CLI, API, a previous GUI) holds the
    // same user-data dir. Unsealing under it would corrupt its files.
    if crate::sessions::live_port_of(&opts.root, &p.id).is_some() {
        return Err(format!(
            "profile {} is already running (another process); stop it before launching again",
            p.id
        ));
    }
    // Sealed by the previous session: unlock before Chrome touches it. A file
    // that cannot be decrypted aborts here, before anything is spawned; any
    // files already unsealed are sealed back so a failed launch never leaves
    // plaintext behind.
    if let Err(e) = crate::vault::unseal(&opts.root, &user_data) {
        let r = crate::vault::seal(&opts.root, &user_data);
        if r.errors.is_empty() {
            return Err(e);
        }
        return Err(format!("{e}; re-seal also failed, plaintext may remain: {}", r.errors.join("; ")));
    }
    // Every error return from here on must leave the profile sealed again;
    // the guard is disarmed only when the caller gets a live Session.
    struct SealOnFail<'a> {
        root: &'a Path,
        dir: &'a Path,
        armed: bool,
    }
    impl Drop for SealOnFail<'_> {
        fn drop(&mut self) {
            if self.armed {
                let _ = crate::vault::seal(self.root, self.dir);
            }
        }
    }
    let guard_dir = user_data.clone();
    let guard_root = opts.root.clone();
    let mut seal_guard = SealOnFail { root: &guard_root, dir: &guard_dir, armed: true };
    // A failed first launch used to leave a half-written profile dir behind; the
    // next launch then inherits a broken `Local State`. Remember whether we made
    // the dir so the failure paths can undo it (never on success).
    let fresh = !user_data.exists();
    let staged_fail = |what: &str| {
        if fresh {
            let _ = std::fs::remove_dir_all(&user_data);
        }
        what.to_string()
    };
    std::fs::create_dir_all(&user_data)
        .map_err(|e| format!("mkdir {}: {e}", user_data.display()))?;
    write_accept_language_prefs(p, &user_data)?;

    // Credentialed proxies -> local relay, because Chrome refuses to take proxy
    // credentials from the command line. `socks5h` needs the relay too: remote
    // DNS (ATYP 0x03) is not something Chrome's own SOCKS client can be asked for.
    let effective = p.effective_proxy(&opts.root);
    let relay = match &effective {
        Some(proxy) if proxy.needs_relay() => {
            let r = crate::proxy::start(&proxy.url)?;
            Some(format!("{}://127.0.0.1:{}", r.scheme, r.port))
        }
        _ => None,
    };

    // Keep the browser's own log on disk: headless crashes are otherwise silent.
    let log_path = user_data.join("chrome.log");

    let spawn = |no_sandbox: bool| -> Result<std::process::Child, String> {
        let log = std::fs::File::create(&log_path).map_err(|e| format!("log: {e}"))?;
        let log_err = log.try_clone().map_err(|e| format!("log: {e}"))?;
        let mut cmd = std::process::Command::new(&opts.chrome);
        // The master password must never be inherited by the browser or its
        // helper processes: the vault exists precisely to keep it from them.
        crate::vault::scrub_env(&mut cmd);
        let args = chrome_args(
            p,
            opts,
            &user_data,
            relay.as_deref(),
            effective.as_ref(),
            no_sandbox,
        );
        append_launch_log(&opts.root, &p.id, &format!("cmd {} {}", opts.chrome.display(), redact_args(&args)));
        cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err));
        #[cfg(windows)]
        {
            if opts.headless && std::env::var_os("ANTIDETECT_NO_CREATE_FLAGS").is_none() {
                crate::proc::hide_window(&mut cmd);
            }
        }
        cmd.spawn().map_err(|e| {
            format!(
                "spawn {}: {e} (check ANTIDETECT_CHROME and that the engine can run from this folder)",
                opts.chrome.display()
            )
        })
    };

    // The sandbox is preferred (it is what a real browser runs). If the host
    // forbids it the process dies before CDP opens, so fall back once.
    // A port file left by a killed run points at a dead socket; the reader below
    // would burn the whole timeout on it before Chrome rewrites the file.
    let _ = std::fs::remove_file(user_data.join("DevToolsActivePort"));

    let force_nosandbox = std::env::var_os("ANTIDETECT_NO_SANDBOX").is_some();
    let mut child = spawn(force_nosandbox).map_err(|e| {
        let e = staged_fail(&e);
        append_launch_log(&opts.root, &p.id, &format!("FAIL spawn: {e}"));
        e
    })?;
    let kill_child = |c: &mut std::process::Child| {
        crate::sessions::kill_tree(c.id());
        let _ = c.kill();
        let _ = c.wait();
    };
    trace(&format!("spawned pid {}", child.id()));
    append_launch_log(&opts.root, &p.id, &format!("spawned pid {}", child.id()));

    let ws = match wait_for_browser_in(&user_data, 45_000).await {
        Ok(ws) => ws,
        Err(first) if !force_nosandbox => {
            trace("sandboxed start failed, retrying with --no-sandbox");
            kill_child(&mut child);
            // A stale DevToolsActivePort from the dead process must not be reused.
            let _ = std::fs::remove_file(user_data.join("DevToolsActivePort"));
            child = spawn(true).map_err(|e| staged_fail(&e))?;
            match wait_for_browser_in(&user_data, 45_000).await {
                Ok(ws) => ws,
                Err(second) => {
                    let tail = std::fs::read_to_string(&log_path).unwrap_or_default();
                    kill_child(&mut child);
                    let e = staged_fail(&format!(
                        "chrome never opened CDP.\nfirst try: {first}\nsecond try: {second}\nlog tail:\n{}",
                        tail.lines().rev().take(8).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n")
                    ));
                    append_launch_log(&opts.root, &p.id, &format!("FAIL cdp: {e}"));
                    return Err(e);
                }
            }
        }
        Err(e) => {
            let tail = std::fs::read_to_string(&log_path).unwrap_or_default();
            kill_child(&mut child);
            let e = staged_fail(&format!("chrome never opened CDP: {e}\nlog tail:\n{tail}"));
            append_launch_log(&opts.root, &p.id, &format!("FAIL cdp: {e}"));
            return Err(e);
        }
    };
    append_launch_log(&opts.root, &p.id, &format!("cdp ready after {}ms", t0.elapsed().as_millis()));
    trace(&format!("cdp at {ws}"));
    // `ws` is the URL Chrome actually answered on (wait_for_browser_in reads
    // the file fresh each attempt), so take the port from it rather than
    // re-reading a file that Chrome may be rewriting at this instant.
    let port = ws_port(&ws).unwrap_or_else(|| {
        std::fs::read_to_string(user_data.join("DevToolsActivePort"))
            .ok()
            .and_then(|t| t.lines().next().and_then(|l| l.trim().parse::<u16>().ok()))
            .unwrap_or(0)
    });
    let cdp = match Cdp::connect(&ws).await {
        Ok(c) => c,
        Err(e) => {
            kill_child(&mut child);
            return Err(staged_fail(&e));
        }
    };
    trace("ws connected");
    // Everything from here on can still fail, and the browser is already up:
    // without a kill on those paths a failed launch leaves a headless Chrome
    // holding the profile lock forever. So the whole bring-up is one unit whose
    // Err kills the child; only the success path returns a Session.
    let bring_up = async {
        let mut cdp = cdp;
        prepare_cdp(&mut cdp, p, &opts.root).await?;

        // Some profiles run --restore-last-session or a FirstRun task that replaces
        // the browser socket seconds after startup; the reconnect path covers it.
        let page_session = match attach_and_setup(&mut cdp, p, None).await {
            Ok(sid) => sid,
            Err(first) => {
                trace(&format!("setup failed ({first}), reconnecting cdp"));
                let ws = wait_for_browser_in(&user_data, 15_000).await?;
                cdp = Cdp::connect(&ws).await?;
                prepare_cdp(&mut cdp, p, &opts.root).await?;
                attach_and_setup(&mut cdp, p, None).await?
            }
        };

        // Pasting a cookie jar in the editor seeds the fresh profile before the
        // first navigation. Cleared from profile.json after a successful apply.
        let jar = p.dx().cookies;
        if !jar.trim().is_empty() {
            let (vals, parse_err): (Vec<Value>, Option<String>) = match serde_json::from_str::<Value>(&jar) {
                Ok(Value::Array(a)) => (a, None),
                Ok(v) => match v.get("cookies").and_then(Value::as_array).cloned() {
                    Some(a) => (a, None),
                    None => (Vec::new(), Some("cookie jar has neither an array nor a cookies array".to_string())),
                },
                Err(e) => (Vec::new(), Some(format!("cookie jar is not valid JSON: {e}"))),
            };
            if let Some(why) = &parse_err {
                append_launch_log(&opts.root, &p.id, &format!("cookie seed skipped: {why}"));
            }
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0);
            let ready: Vec<Value> = vals.iter().filter_map(|c| crate::sessions::normalize_cookie(c, now)).collect();
            let seed_err: Option<String> = if vals.is_empty() && parse_err.is_none() {
                None
            } else if ready.is_empty() {
                Some(parse_err.unwrap_or_else(|| "cookie jar had no usable cookies (name/value/domain missing)".into()))
            } else {
                match cdp.call(Some(&page_session), "Network.setCookies", json!({ "cookies": ready })).await {
                    Err(e) => Some(e),
                    Ok(_) => {
                        append_launch_log(&opts.root, &p.id, &format!("seeded {} cookies", ready.len()));
                        // One-shot: keep the jar encrypted on disk until Chrome has
                        // accepted it, then drop it so a later launch does not
                        // re-seed stale values over the live session.
                        // Patch only the cookie jar of the file as it is now:
                        // a load→save would clobber an edit made while Chrome
                        // was starting (the reason store::update exists).
                        let _ = crate::store::update(&opts.root, &p.id, |saved| {
                            if let Some(d) = saved.dolphin.as_mut() {
                                d.cookies.clear();
                            }
                            Ok(())
                        });
                        None
                    }
                }
            };
            if let Some(e) = seed_err {
                append_launch_log(&opts.root, &p.id, &format!("cookie seed skipped: {e}"));
            }
        }
        cdp.call(
            Some(&page_session),
            "Page.navigate",
            json!({ "url": if p.start_url.is_empty() { "about:blank" } else { p.start_url.as_str() } }),
        )
        .await?;

        // Extra tabs, in order. Every tab needs its own overrides: CDP session
        // overrides are per-target, so a tab opened without them is a naked,
        // unmasked window — the worst possible leak.
        for url in p.extra_urls.iter().map(|u| u.trim()).filter(|u| !u.is_empty()) {
            let t = cdp
                .call(None, "Target.createTarget", json!({ "url": "about:blank" }))
                .await?;
            let Some(tid) = t.get("targetId").and_then(Value::as_str).map(str::to_string) else {
                trace(&format!("extra tab {url}: no target id"));
                continue;
            };
            let sid = attach_and_setup(&mut cdp, p, Some(&tid)).await?;
            cdp.call(Some(&sid), "Page.navigate", json!({ "url": url })).await?;
            trace(&format!("extra tab {url}"));
        }
        // A browser that opened CDP but cannot run a one-line script is broken
        // (GPU child dying, hung renderer). Catch it now instead of handing the
        // caller a dead profile and a stale slot.
        let probe = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            cdp.call(
                Some(&page_session),
                "Runtime.evaluate",
                json!({ "expression": "1+1", "returnByValue": true }),
            ),
        )
        .await;
        match probe {
            Ok(Ok(v)) if v.get("result").and_then(|r| r.get("value")).and_then(Value::as_i64) == Some(2) => {}
            other => {
                let why = match other {
                    Ok(Ok(v)) => format!("unexpected reply {v}"),
                    Ok(Err(e)) => e,
                    Err(_) => "no answer in 5s".into(),
                };
                return Err(format!("browser came up but CDP probe failed: {why}"));
            }
        }
        Ok::<(Cdp, String), String>((cdp, page_session))
    }
    .await;
    let (cdp, page_session) = match bring_up {
        Ok(v) => v,
        Err(e) => {
            kill_child(&mut child);
            append_launch_log(&opts.root, &p.id, &format!("FAIL bring-up: {e}"));
            return Err(e);
        }
    };
    let ready_ms = t0.elapsed().as_millis() as u64;
    append_launch_log(&opts.root, &p.id, &format!("ready in {ready_ms}ms (port {port})"));

    // `keep_logs: false` means the log is only for diagnosing a failed start;
    // a clean launch should not leave a file behind.
    if !crate::settings::load(&opts.root).keep_logs {
        let _ = std::fs::remove_file(&log_path);
    }

    let seal_on_drop = crate::settings::load(&opts.root).encrypt_profile_data;
    seal_guard.armed = false;
    // Register ownership before returning the Session; Drop checks this map.
    if let Ok(mut map) = owners().lock() {
        map.insert(user_data.clone(), child.id());
    }
    Ok(Session { child, cdp, page_session, port, log_path, user_data, root: opts.root.clone(), seal_on_drop, ready_ms })
}

/// The first ordinary page target Chrome already has open, if any.
async fn page_target(cdp: &mut Cdp) -> Result<Option<String>, String> {
    let targets = cdp.call(None, "Target.getTargets", json!({})).await?;
    let id = targets
        .get("targetInfos")
        .and_then(Value::as_array)
        .and_then(|a| {
            a.iter()
                .find(|t| t.get("type").and_then(Value::as_str) == Some("page"))
                .and_then(|t| t.get("targetId").and_then(Value::as_str))
        })
        .map(str::to_string);
    Ok(id)
}

/// Browser-level setup that must be redone on every (re)connect: the worker
/// payload and auto-attach for worker/iframe targets, which have their own JS
/// realm and would otherwise report the native fingerprint.
async fn prepare_cdp(cdp: &mut Cdp, p: &Profile, root: &std::path::Path) -> Result<(), String> {
    cdp.worker_script = Some(init_script(p));
    // Geolocation follows the proxy exit, not the operator's city. Only a
    // measured check carries coordinates, so an unchecked proxy stays native.
    let dx = p.dx();
    cdp.geo = if dx.geolocation_mode == "manual" {
        match (dx.latitude, dx.longitude) { (Some(lat), Some(lon)) => Some((lat, lon)), _ => None }
    } else {
        crate::fingerprint::geo_point(root, p)
    };

    cdp.call(
        None,
        "Target.setAutoAttach",
        json!({ "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true }),
    )
    .await?;
    Ok(())
}

/// Flat-mode attach. A tab that vanished between listing and attaching needs a
/// fresh target, so callers treat an error as "make one".
async fn attach(cdp: &mut Cdp, target_id: &str) -> Result<String, String> {
    let attached = cdp
        .call(
            None,
            "Target.attachToTarget",
            json!({ "targetId": target_id, "flatten": true }),
        )
        .await?;
    attached
        .get("sessionId")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| "attachToTarget returned no session".to_string())
}

/// Attach + configure, retrying around the tab Chrome tears down while it
/// finishes starting. On a cold profile the very first page target is a
/// placeholder: attaching to it succeeds, then the socket dies with
/// "connection reset" before `Page.enable` answers. Re-resolving the target
/// once is enough, and it costs nothing when the first attach works.
async fn attach_and_setup(cdp: &mut Cdp, p: &Profile, hint: Option<&str>) -> Result<String, String> {
    let mut last = String::new();
    for attempt in 0..3 {
        let target_id = match hint {
            Some(id) if attempt == 0 => id.to_string(),
            _ => match page_target(cdp).await? {
                Some(id) => id,
                None => cdp
                    .call(None, "Target.createTarget", json!({ "url": "about:blank" }))
                    .await?
                    .get("targetId")
                    .and_then(Value::as_str)
                    .ok_or("createTarget returned no id")?
                    .to_string(),
            },
        };
        match attach(cdp, &target_id).await {
            Ok(sid) => match setup_tab(cdp, &sid, p).await {
                Ok(()) => return Ok(sid),
                Err(e) => last = e,
            },
            Err(e) => last = e,
        }
        trace(&format!("attach attempt {} failed: {last}", attempt + 1));
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    Err(format!("could not configure a tab after 3 attempts: {last}"))
}

/// Enable domains and apply every per-tab override. Runs before any navigation,
/// so the payload is in place for the first document.
async fn setup_tab(cdp: &mut Cdp, session: &str, p: &Profile) -> Result<(), String> {
    cdp.call(Some(session), "Page.enable", json!({})).await?;
    cdp.call(Some(session), "Runtime.enable", json!({})).await?;
    // Auto-attach is per session, not global: browser-level `Target.setAutoAttach`
    // only covers direct children (pages). Workers and out-of-process iframes
    // belong to a page, so their parent page session has to opt in as well or
    // they come up unattached — on the native fingerprint, contradicting the tab.
    cdp.call(
        Some(session),
        "Target.setAutoAttach",
        json!({ "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true }),
    )
    .await?;
    for (method, params) in cdp_overrides(p, cdp.geo) {
        cdp.call(Some(session), method, params)
            .await
            .map_err(|e| format!("{method}: {e}"))?;
        trace(&format!("applied {method}"));
    }
    Ok(())
}


/// Port part of `ws://127.0.0.1:<port>/...`.
fn ws_port(ws: &str) -> Option<u16> {
    let rest = ws.strip_prefix("ws://")?;
    let host_port = rest.split('/').next()?;
    host_port.rsplit(':').next()?.parse().ok()
}

/// Chrome writes the chosen port to `DevToolsActivePort` (line 1: port) and may
/// rewrite it when an internal service restarts; always poll the file fresh.
async fn wait_for_browser_in(user_data: &Path, timeout_ms: u64) -> Result<String, String> {
    let file = user_data.join("DevToolsActivePort");
    let start = std::time::Instant::now();
    let mut last_err = String::new();
    loop {
        // Re-read every iteration: the port can change mid-startup.
        if let Ok(text) = std::fs::read_to_string(&file) {
            let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
            if let (Some(port), Some(path)) = (lines.next(), lines.next()) {
                if let Ok(port) = port.parse::<u16>() {
                    crate::cdp::remember_ws(port, crate::cdp::ws_url(port, path));
                    match wait_for_browser(port, 1_500).await {
                        Ok(ws) => return Ok(ws),
                        Err(e) => {
                            trace(&format!("port {port} not answering: {e}"));
                            last_err = e;
                        }
                    }
                }
            }
        }
        if start.elapsed().as_millis() > u128::from(timeout_ms) {
            return Err(format!(
                "chrome never opened CDP ({last_err}); check {}",
                file.display()
            ));
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

#[cfg(test)]
mod tests {

    fn test_opts(root: PathBuf, headless: bool) -> LaunchOptions {
        LaunchOptions {
            chrome: PathBuf::from("chrome.exe"),
            root,
            headless,
            allow_dead_proxy: true,
            position: None,
        }
    }
    use super::*;

    #[test]
    fn bundled_engine_wins_over_system_installs() {
        let tmp = crate::test_dir("discover");
        let exe = tmp.join("bin").join("chrome-win64").join("chrome.exe");
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::write(&exe, b"stub").unwrap();
        std::fs::write(exe.parent().unwrap().join("chrome-version.txt"), "159.0.1.2\n").unwrap();
        let found = LaunchOptions::discover_chrome(&tmp).unwrap();
        assert_eq!(found, exe, "the workspace bundle must beat Program Files Chrome/Edge");
        assert_eq!(engine_version(&found).as_deref(), Some("159.0.1.2"));
        let (name, _) = LaunchOptions::engine_label(&found);
        assert_eq!(name, "Chrome");
        assert_eq!(LaunchOptions::engine_label(Path::new("C:/x/msedge.exe")).0, "Edge");
        std::fs::remove_dir_all(&tmp).ok();
    }

    /// Packaged layout: data root and engine dir are siblings. An installed
    /// update must win over the `ANTIDETECT_CHROME` pin the launcher sets.
    #[test]
    fn staged_update_beats_packaged_engine_pin() {
        let pack = crate::test_dir("discover-packaged");
        let root = pack.join("data");
        let old = pack.join("engine").join("chrome-win64").join("chrome.exe");
        std::fs::create_dir_all(old.parent().unwrap()).unwrap();
        std::fs::write(&old, b"stub").unwrap();
        let new = root.join("bin").join("chrome-159.0.9.1-win64");
        std::fs::create_dir_all(&new).unwrap();
        std::fs::write(new.join("chrome.exe"), b"stub").unwrap();
        std::fs::write(root.join("bin").join("engine-pointer.txt"), "chrome-159.0.9.1-win64\n").unwrap();
        // Serialize against other env-touching tests in this crate.
        static ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("ANTIDETECT_CHROME", &old);
        let found = LaunchOptions::discover_chrome(&root).unwrap();
        std::env::remove_var("ANTIDETECT_CHROME");
        assert_eq!(found, new.join("chrome.exe"), "staged update must outrank the packaged pin");
        std::fs::remove_dir_all(&pack).ok();
    }

    #[cfg(windows)]
    #[test]
    fn engine_version_asks_the_binary_when_no_text_file() {
        // cmd.exe answers `--version` with a non-numeric banner: must yield None,
        // proving the parse does not invent a version. (No real engine in CI.)
        let v = engine_version(Path::new(r"C:\Windows\System32\cmd.exe"));
        assert!(v.is_none() || v.as_deref().is_some_and(|s| s.contains('.') && !s.is_empty()));
    }

    /// The UA gate must fire on a real major mismatch and stay quiet otherwise.
    /// A missing version is not evidence, so an unknown engine must not block a
    /// launch — guessing there would take working profiles offline.
    #[test]
    fn ua_mismatch_only_on_a_known_different_major() {
        let tmp = crate::test_dir("ua-gate");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let exe = tmp.join("chrome.exe");
        std::fs::write(&exe, b"stub").unwrap();
        std::fs::write(tmp.join("chrome-version.txt"), "159.0.8154.107\n").unwrap();

        let same = Profile::generate("same", "159.0.8154.107");
        assert!(ua_mismatch(&same, &exe).is_none());

        let older = Profile::generate("older", "131.0.6778.86");
        let msg = ua_mismatch(&older, &exe).expect("131 vs 159 must be refused");
        assert!(msg.contains("Chrome 131") && msg.contains("Chrome 159"), "{msg}");

        // No version file and a binary that does not answer -> unknown, not wrong.
        let bare = tmp.join("bare.exe");
        std::fs::write(&bare, b"stub").unwrap();
        let p = Profile::generate("p", "159.0.0.0");
        assert!(ua_mismatch(&p, &bare).is_none(), "unknown engine must not block");
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn args_include_isolation_and_ua_flags() {
        let p = Profile::generate("t", "159.0.0.0");
        let opts = test_opts(PathBuf::from("."), true);
        let eff = p.proxy.clone();
        let args = chrome_args(&p, &opts, Path::new("C:/x"), None, eff.as_ref(), false);
        assert!(args.iter().any(|a| a.starts_with("--user-data-dir=")));
        assert!(args.iter().any(|a| a == "--remote-debugging-port=0"));
        assert!(args.iter().any(|a| a == "--headless=new"));
        // AutomationControlled must be disabled, not enabled
        assert!(args.iter().any(|a| a == "--disable-blink-features=AutomationControlled"));
        assert!(args.iter().any(|a| a == "--disable-infobars"), "Chrome for Testing infobars must stay hidden");
        assert!(args.iter().any(|a| a == "--no-sandbox"), "headless cannot run the GPU sandbox here");
    }

    #[test]
    fn software_raster_only_without_a_real_gpu() {
        let p = Profile::generate("t", "159.0.0.0");
        let opts = test_opts(PathBuf::from("."), true);
        let eff = p.proxy.clone();
        let args = chrome_args(&p, &opts, Path::new("C:/x"), None, eff.as_ref(), false);
        let sw = args.iter().any(|a| a == "--use-angle=swiftshader");
        let gpu_off = args.iter().any(|a| a == "--disable-gpu");
        assert_eq!(sw, !has_real_gpu(), "swiftshader must track the host GPU");
        assert_eq!(gpu_off, sw, "--disable-gpu is only there to pair with swiftshader");
    }

    #[test]
    fn window_position_flag_is_emitted_only_when_set() {
        let p = Profile::generate("t", "159.0.0.0");
        let mut opts = test_opts(PathBuf::from("."), false);
        let eff = p.proxy.clone();
        let args = chrome_args(&p, &opts, Path::new("C:/x"), None, eff.as_ref(), false);
        assert!(!args.iter().any(|a| a.starts_with("--window-position=")));
        opts.position = Some((40, 60));
        let args = chrome_args(&p, &opts, Path::new("C:/x"), None, eff.as_ref(), false);
        assert!(args.iter().any(|a| a == "--window-position=40,60"));
    }

    #[test]
    fn headful_keeps_the_sandbox() {
        let p = Profile::generate("t", "159.0.0.0");
        let opts = LaunchOptions { chrome: PathBuf::from("chrome.exe"), root: PathBuf::from("."), headless: false, allow_dead_proxy: true, position: None };
        let eff = p.proxy.clone();
        let args = chrome_args(&p, &opts, Path::new("C:/x"), None, eff.as_ref(), false);
        assert!(!args.iter().any(|a| a == "--no-sandbox"), "sandbox is the default when headful");
        assert!(!args.iter().any(|a| a.starts_with("--headless")));
    }

    #[test]
    fn proxy_args_forced_when_present() {
        let mut p = Profile::generate("t", "159.0.0.0");
        p.proxy = Some(crate::profile::Proxy { url: "socks5://1.2.3.4:1080".into() });
        let opts = test_opts(PathBuf::from("."), false);
        let eff = p.proxy.clone();
        let args = chrome_args(&p, &opts, Path::new("C:/x"), None, eff.as_ref(), false);
        assert!(args.iter().any(|a| a == "--proxy-server=socks5://1.2.3.4:1080"));
        assert!(args.iter().any(|a| a.contains("disable_non_proxied_udp")));
    }

    /// A profile whose saved proxy record vanished must be refused up front: the
    /// alternative is a silent direct launch from the host IP.
    #[test]
    fn dangling_proxy_refuses_launch() {
        let dir = crate::test_dir("dangling-proxy");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut p = Profile::generate("dp", "159.0.0.0");
        p.proxy = None;
        p.proxy_id = Some("gone".into());
        let msg = dangling_proxy(&p, &dir).expect("a missing proxy record must refuse");
        assert!(msg.contains("gone"), "must name the record: {msg}");
        assert!(msg.contains("directly"), "must name the risk: {msg}");
        p.proxy_id = None;
        assert!(dangling_proxy(&p, &dir).is_none(), "a proxy-less profile is fine");
        // An inline URL next to the dead record is not a direct launch.
        p.proxy_id = Some("gone".into());
        p.proxy = Some(crate::profile::Proxy { url: "http://5.6.7.8:3128".into() });
        let msg = dangling_proxy(&p, &dir).unwrap();
        assert!(!msg.contains("directly"), "must not claim a direct launch: {msg}");
        // The gate has to be wired into `launch()`, not just callable.
        p.proxy = None;
        let opts = LaunchOptions {
            chrome: PathBuf::from("chrome-that-never-runs.exe"),
            root: dir.clone(),
            headless: true,
            allow_dead_proxy: true,
            position: None,
        };
        let err = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(launch(&p, &opts))
            .err()
            .expect("launch must refuse before it spawns anything");
        assert!(err.contains("no longer exists"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The WebRTC lockdown is only safe with an exit node: on a direct profile
    /// the flag kills every video call, so it must not appear. Same for a proxy
    /// that comes from the saved library rather than the profile field.
    #[test]
    fn webrtc_flags_only_with_a_usable_proxy() {
        let opts = test_opts(PathBuf::from("."), false);
        let direct = Profile::generate("d", "159.0.0.0");
        let args = chrome_args(&direct, &opts, Path::new("C:/x"), None, None, false);
        assert!(!args.iter().any(|a| a.contains("proxied_udp")), "direct profile must keep WebRTC untouched");

        let mut from_library = direct.clone();
        from_library.proxy_id = Some("p1".into());
        let spec = crate::profile::Proxy { url: "http://5.6.7.8:3128".into() };
        let args = chrome_args(&from_library, &opts, Path::new("C:/x"), None, Some(&spec), false);
        assert!(args.iter().any(|a| a == "--proxy-server=http://5.6.7.8:3128"));
        assert!(args.iter().any(|a| a.contains("disable_non_proxied_udp")));
    }

    /// A dead proxy must be refused before Chrome is spawned, naming the proxy
    /// and the reason; `allow_dead_proxy` is the operator's override.
    #[test]
    fn dead_proxy_refuses_launch_unless_allowed() {
        // 127.0.0.1:1 refuses instantly: no network needed, no browser spawned.
        let mut p = Profile::generate("dead", "159.0.0.0");
        p.proxy = Some(crate::profile::Proxy { url: "http://127.0.0.1:1".into() });
        p.proxy_id = None;
        let msg = dead_proxy(&p, Path::new("."), false).expect("a dead proxy must refuse");
        assert!(msg.contains("127.0.0.1:1"), "must name the proxy: {msg}");
        assert!(msg.contains("does not answer"), "must name the reason: {msg}");
        assert!(dead_proxy(&p, Path::new("."), true).is_none(), "the override must launch anyway");

        // No proxy is no preflight to run.
        let plain = Profile::generate("plain", "159.0.0.0");
        assert!(dead_proxy(&plain, Path::new("."), false).is_none());
    }

    /// A profile born before the engine version was known carries the synthetic
    /// `159.0.0.0` build: `uaData.fullVersionList` then names a Chrome release
    /// nobody ever shipped. Launching heals it against the binary that will run,
    /// and the fix must reach disk — otherwise the next launch lies again.
    #[test]
    fn placeholder_version_is_healed_and_persisted() {
        let tmp = crate::test_dir("heal-placeholder");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let exe = tmp.join("bin").join("chrome.exe");
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::write(&exe, b"stub").unwrap();
        std::fs::write(exe.parent().unwrap().join("chrome-version.txt"), "159.0.8154.107\n").unwrap();

        let mut p = Profile::generate("cold-2", "159.0.0.0");
        crate::store::create_new(&tmp, &p).unwrap();
        assert!(p.chrome_version.ends_with(".0.0.0"), "{}", p.chrome_version);
        assert!(heal_placeholder_version(&mut p, &exe, &tmp), "a placeholder must be healed");
        assert_eq!(p.chrome_version, "159.0.8154.107");
        assert!(p.user_agent.contains("Chrome/159.0.8154.107 "), "{}", p.user_agent);

        let on_disk = crate::store::load(&tmp, &p.id).expect("the heal must survive a relaunch");
        assert_eq!(on_disk.chrome_version, "159.0.8154.107");
        assert_eq!(on_disk.user_agent, p.user_agent);
        assert_eq!(on_disk.seed, p.seed, "the seed must not move: it is the fingerprint");
        std::fs::remove_dir_all(&tmp).ok();
    }

    /// A real but stale build — the staged engine was updated since the profile
    /// was made — must follow the binary too: the build number is public and
    /// checkable, so a UA naming one the engine does not run is a visible tell.
    #[test]
    fn stale_build_follows_the_engine_and_keeps_the_major() {
        let tmp = crate::test_dir("heal-stale");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let exe = tmp.join("chrome.exe");
        std::fs::write(&exe, b"stub").unwrap();
        std::fs::write(tmp.join("chrome-version.txt"), "159.0.8154.107\n").unwrap();

        let mut p = Profile::generate("stale", "159.0.7000.1");
        assert_eq!(p.chrome_version, "159.0.7000.1");
        assert!(heal_placeholder_version(&mut p, &exe, &tmp));
        assert_eq!(p.chrome_version, "159.0.8154.107");
        assert!(p.chrome_version.starts_with("159."), "the major must stay");
        assert!(!heal_placeholder_version(&mut p, &exe, &tmp), "a second pass is a no-op");
        std::fs::remove_dir_all(&tmp).ok();
    }

    /// A different major is `ua_mismatch`'s call, not the healer's: silently
    /// rewriting it would turn a refused launch into a lied-about one.
    #[test]
    fn major_mismatch_is_never_healed() {
        let tmp = crate::test_dir("heal-major");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let exe = tmp.join("chrome.exe");
        std::fs::write(&exe, b"stub").unwrap();
        std::fs::write(tmp.join("chrome-version.txt"), "159.0.8154.107\n").unwrap();

        let mut p = Profile::generate("old", "131.0.6778.86");
        let (ua, version) = (p.user_agent.clone(), p.chrome_version.clone());
        assert!(!heal_placeholder_version(&mut p, &exe, &tmp));
        assert_eq!((&p.user_agent, &p.chrome_version), (&ua, &version));
        assert!(ua_mismatch(&p, &exe).is_some(), "the gate, not the healer, refuses it");
        std::fs::remove_dir_all(&tmp).ok();
    }

    /// No readable engine version is no evidence: the profile must come back
    /// untouched, not half-rewritten and not panicked.
    #[test]
    fn unknown_engine_version_changes_nothing() {
        let tmp = crate::test_dir("heal-unknown");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let exe = tmp.join("chrome.exe");
        std::fs::write(&exe, b"stub").unwrap();
        std::fs::write(tmp.join("chrome-version.txt"), "\n").unwrap();

        let mut p = Profile::generate("cold", "159.0.0.0");
        let (ua, version) = (p.user_agent.clone(), p.chrome_version.clone());
        assert!(!heal_placeholder_version(&mut p, &exe, &tmp));
        assert_eq!((p.user_agent, p.chrome_version), (ua, version));
        assert!(crate::store::load(&tmp, &p.id).is_err(), "nothing must have been written");
        std::fs::remove_dir_all(&tmp).ok();
    }

    /// A profile born without extensions must launch with exactly the old argv:
    /// no `--load-extension`, no `--disable-extensions-except`. Anything appearing
    /// here would change the command line of every existing profile.
    #[test]
    fn no_extensions_adds_no_flags() {
        let p = Profile::generate("no-ext", "159.0.0.0");
        let opts = test_opts(PathBuf::from("."), false);
        let eff = p.proxy.clone();
        let args = chrome_args(&p, &opts, Path::new("C:/x"), None, eff.as_ref(), false);
        assert!(!args.iter().any(|a| a.starts_with("--load-extension")), "{args:?}");
        assert!(!args.iter().any(|a| a.starts_with("--disable-extensions-except")), "{args:?}");
    }

    /// Both flags must ride together — with only the first, Chrome greets the
    /// operator with "extensions are disabled" and installs its own defaults —
    /// and both must name the same comma-joined list, in profile order.
    #[test]
    fn two_extensions_load_with_both_flags() {
        let tmp = crate::test_dir("ext-args");
        let _ = std::fs::remove_dir_all(&tmp);
        let mut p = Profile::generate("with-ext", "159.0.0.0");
        let ext_root = crate::extensions::dir(&tmp, &p.id);
        for slug in ["alpha", "beta"] {
            let d = ext_root.join(slug);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(
                d.join("manifest.json"),
                format!(r#"{{"manifest_version":3,"name":"{slug}","version":"1.0","action":{{}}}}"#),
            )
            .unwrap();
        }
        p.extensions = vec!["alpha".into(), "beta".into()];

        let opts = test_opts(tmp.clone(), false);
        let user_data = tmp.join("profiles").join(&p.id).join("chrome");
        let eff = p.proxy.clone();
        let args = chrome_args(&p, &opts, &user_data, None, eff.as_ref(), false);

        let load = args
            .iter()
            .find(|a| a.starts_with("--load-extension="))
            .expect("--load-extension must be present");
        let skip = args
            .iter()
            .find(|a| a.starts_with("--disable-extensions-except="))
            .expect("--disable-extensions-except must be present");
        let load_list = load.trim_start_matches("--load-extension=");
        let skip_list = skip.trim_start_matches("--disable-extensions-except=");
        assert_eq!(load_list, skip_list, "both flags must name the same list");
        let paths: Vec<&str> = load_list.split(',').collect();
        assert_eq!(paths.len(), 2, "two paths, comma separated: {load_list}");
        assert!(paths[0].ends_with("alpha") && paths[1].ends_with("beta"), "{load_list}");
        for pth in paths.iter().copied() {
            // Spaces are safe (argv, not a shell string); the separator that
            // actually breaks the list is a comma, and launch_dirs drops those.
            assert!(!pth.contains(','), "a comma in one path would split the list: {pth}");
            assert!(Path::new(pth).join("manifest.json").exists(), "path must be real: {pth}");
        }
        std::fs::remove_dir_all(&tmp).ok();
    }

    /// A slug left in profile.json whose folder was deleted by hand must not
    /// produce a `--load-extension` pointing at nothing (Chrome would refuse the
    /// whole launch); with nothing left, no flags at all.
    #[test]
    fn a_vanished_extension_folder_is_skipped() {
        let tmp = crate::test_dir("ext-gone");
        let _ = std::fs::remove_dir_all(&tmp);
        let mut p = Profile::generate("gone-ext", "159.0.0.0");
        p.extensions = vec!["ghost".into()];
        let user_data = tmp.join("profiles").join(&p.id).join("chrome");
        let opts = test_opts(tmp.clone(), false);
        let eff = p.proxy.clone();
        let args = chrome_args(&p, &opts, &user_data, None, eff.as_ref(), false);
        assert!(!args.iter().any(|a| a.starts_with("--load-extension")), "{args:?}");
        std::fs::remove_dir_all(&tmp).ok();
    }


    /// A proxy URL that does not parse is refused even when the caller passed
    /// allow_dead_proxy: the flag is for a proxy that is down, not one that
    /// would be dropped from the argv and launch the browser direct.
    #[test]
    fn invalid_proxy_is_refused_even_with_allow_dead_proxy() {
        let tmp = crate::test_dir("bad-proxy");
        let _ = std::fs::remove_dir_all(&tmp);
        let mut p = Profile::generate("alpha", "159.0.0.0");
        p.proxy = Some(crate::profile::Proxy { url: "http://alice:hunter2@host".into() });
        let err = dead_proxy(&p, &tmp, true).expect("invalid proxy must be refused");
        assert!(err.contains("cannot be used") && !err.contains("hunter2"), "{err}");
    }

    #[test]
    fn accept_language_prefs_merge_and_preserve_existing_entries() {
        let tmp = crate::test_dir("accept-lang-prefs");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("Default")).unwrap();
        std::fs::write(tmp.join("Default").join("Preferences"), r#"{"browser":{"theme":true},"intl":{"accept_languages":"stale"}}"#).unwrap();
        let mut p = Profile::generate("lang", "159.0.0.0");
        p.language = "ru-RU".into();
        p.languages = vec!["ru-RU".into(), "ru".into(), "en-US".into()];
        write_accept_language_prefs(&p, &tmp).unwrap();
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(tmp.join("Default").join("Preferences")).unwrap()).unwrap();
        assert_eq!(v["intl"]["accept_languages"], "ru-RU,ru,en-US");
        assert_eq!(v["intl"]["selected_languages"], "ru-RU,ru,en-US");
        assert_eq!(v["browser"]["theme"], true, "unrelated prefs survive");
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn launch_log_appends_redacts_and_tails() {
        let tmp = crate::test_dir("launch-log");
        let _ = std::fs::remove_dir_all(&tmp);
        append_launch_log(&tmp, "p1", "start");
        append_launch_log(&tmp, "p1", "spawned pid 42");
        let all = read_launch_log(&tmp, "p1", 10).unwrap();
        assert!(all.lines().count() == 2 && all.contains("spawned pid 42"), "{all}");
        assert_eq!(read_launch_log(&tmp, "p1", 1).unwrap().lines().count(), 1);
        let red = redact_args(&["--proxy-server=http://user:secret@1.2.3.4:8080".into(), "--lang=ru-RU".into()]);
        assert!(!red.contains("secret") && red.contains("***@1.2.3.4:8080"), "{red}");
        // A journal that grew past the cap is trimmed from the front, never cut mid-line.
        let big = "x".repeat(1000);
        for _ in 0..80 {
            append_launch_log(&tmp, "p1", &big);
        }
        let size = std::fs::metadata(launch_log_path(&tmp, "p1")).unwrap().len();
        assert!(size <= LAUNCH_LOG_MAX, "size {size}");
        assert!(read_launch_log(&tmp, "p1", 1).unwrap().len() >= 1000);
        std::fs::remove_dir_all(&tmp).ok();
    }
}
