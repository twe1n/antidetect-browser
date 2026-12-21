//! Builds the injected payload and the CDP-level overrides for one profile.
//! Two layers on purpose: CDP overrides are native and undetectable; JS patches
//! cover what CDP cannot reach (canvas, WebGL, audio, rects, fonts).

use crate::profile::Profile;
use serde_json::{json, Value};

pub const STEALTH_JS: &str = include_str!("../js/stealth.js");

/// Expression evaluated in the page to read back what a script actually sees.
/// Used by `antidetect fingerprint` / `verify` and by the self-check.
pub const REPORT_JS: &str = r#"(async () => {
  const canvas = document.createElement('canvas');
  canvas.width = 220; canvas.height = 60;
  const ctx = canvas.getContext('2d');
  ctx.textBaseline = 'top';
  ctx.font = '14px Arial';
  ctx.fillStyle = '#f60';
  ctx.fillRect(0, 0, 100, 20);
  ctx.fillStyle = '#069';
  ctx.fillText('antidetect', 2, 15);

  let gl = null, glRenderer = null, glVendor = null;
  try {
    const c = document.createElement('canvas');
    gl = c.getContext('webgl');
    if (gl) {
      const dbg = gl.getExtension('WEBGL_debug_renderer_info');
      if (dbg) {
        glVendor = gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL);
        glRenderer = gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL);
      }
    }
  } catch (e) {}

  let audio = null;
  try {
    const ac = new OfflineAudioContext(1, 4410, 44100);
    const buf = ac.createBuffer(1, 4410, 44100);
    const d = buf.getChannelData(0);
    let sum = 0;
    for (let i = 0; i < d.length; i += 13) sum += Math.abs(d[i]);
    audio = sum;
  } catch (e) {}

  const rect = document.body ? document.body.getBoundingClientRect() : { x: 0, y: 0, width: 0, height: 0 };

  return {
    ua: navigator.userAgent,
    platform: navigator.platform,
    languages: navigator.languages,
    hardwareConcurrency: navigator.hardwareConcurrency,
    deviceMemory: navigator.deviceMemory,
    webdriver: navigator.webdriver,
    plugins: navigator.plugins.length,
    chrome: typeof window.chrome,
    screen: [screen.width, screen.height, screen.availWidth, screen.availHeight, screen.colorDepth, devicePixelRatio],
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    locale: Intl.DateTimeFormat().resolvedOptions().locale,
    webgl: { vendor: glVendor, renderer: glRenderer },
    canvasHash: (function () {
      const d = canvas.toDataURL();
      let h = 5381;
      for (let i = 0; i < d.length; i++) h = ((h * 33) ^ d.charCodeAt(i)) >>> 0;
      return h;
    })(),
    rectHash: (function () {
      const s = [rect.x, rect.y, rect.width, rect.height].join('|');
      let h = 5381;
      for (let i = 0; i < s.length; i++) h = ((h * 33) ^ s.charCodeAt(i)) >>> 0;
      return h;
    })(),
    audioHash: audio === null ? null : Math.round(audio * 1e12) | 0,
    fontCheck: {
      arial: document.fonts.check('12px Arial'),
      wingdings: document.fonts.check('12px Wingdings'),
      missing: document.fonts.check('12px DefinitelyNotInstalledFont'),
    },
  };
})()"#;

/// JSON config the JS payload reads, embedded as `window.__AD_CONFIG__`.
pub fn config(p: &Profile) -> Value {
    let dx = p.dx();
    json!({
        "seed": p.seed,
        "ua": p.user_agent,
        "platform": p.platform,
        "languages": p.languages,
        "hw": p.hardware_concurrency,
        // Chrome clamps navigator.deviceMemory to 8 (binary pow2 buckets up to
        // 8); a 16/32/64 GB profile must still answer 8, as real Chrome does.
        "mem": p.device_memory.min(8),
        "touchPoints": p.max_touch_points,
        "tz": p.timezone,
        "screen": {
            "width": p.screen.width,
            "height": p.screen.height,
            "availWidth": p.screen.avail_width,
            "availHeight": p.screen.avail_height,
            "colorDepth": p.screen.color_depth,
            "pixelRatio": p.screen.pixel_ratio,
        },
        "webgl": { "vendor": p.webgl.vendor, "renderer": p.webgl.renderer },
        // ANGLE/D3D11 caps, independent of the GPU model. Under-reporting them
        // is the software-renderer tell; see `devices::gl_limits`.
        "glLimits": crate::devices::gl_limits(),
        "fonts": p.fonts,
        "noise": {
            "canvas": p.noise.canvas,
            "audio": p.noise.audio,
            "webgl": p.noise.webgl,
            "fonts": p.noise.fonts,
            "webglMode": dx.webgl,
            "canvasMode": dx.canvas,
            "audioMode": dx.audio,
            "peerMode": dx.client_rects,
        },
        // Dolphin-compatible editor switches read by stealth.js.
        "doNotTrack": if dx.do_not_track { "1" } else { "" },
        "webgpu": dx.webgpu,
        "webglMode": dx.webgl,
        "glSpoof": dx.webgl_info != "real",
        "webrtcMode": dx.webrtc,
        "webrtcIp": dx.webrtc_ip,
        // Off/Real/Noise semantics for media enumeration: real = host list,
        // manual = the requested triple, anything else falls back to seed.
        "media": if dx.media_mode == "manual" {
            json!({ "audioIn": dx.audio_inputs, "audioOut": dx.audio_outputs, "videoIn": dx.video_inputs })
        } else if dx.media_mode == "real" { json!("real") } else { Value::Null },
    })
}

/// Browser chrome (tabs + address bar) eats ~140 CSS px on Windows 11.
pub fn viewport_height(p: &Profile) -> u32 {
    p.screen.avail_height.saturating_sub(140).max(400)
}

/// Chrome's own `userAgentMetadata`, derived from the profile UA so the
/// `Sec-CH-UA*` headers and `navigator.userAgentData` cannot disagree.
pub fn ua_metadata(p: &Profile) -> Value {
    let major = p
        .user_agent
        .split("Chrome/")
        .nth(1)
        .and_then(|rest| rest.split('.').next())
        .unwrap_or("159")
        .to_string();
    let full = p
        .user_agent
        .split("Chrome/")
        .nth(1)
        .map(|rest| rest.split(' ').next().unwrap_or("").to_string())
        .filter(|v| v.contains('.'))
        .unwrap_or_else(|| format!("{major}.0.0.0"));
    let grease = ["Not_A Brand", "Not.A/Brand", "Not A Brand"];
    let name = grease[major.parse::<usize>().unwrap_or(0) % grease.len()];
    let grease_ver = (major.parse::<usize>().unwrap_or(0) % 7).to_string();
    json!({
        "brands": [
            { "brand": name, "version": grease_ver },
            { "brand": "Chromium", "version": major },
            { "brand": "Google Chrome", "version": major },
        ],
        "fullVersionList": [
            { "brand": name, "version": grease_ver },
            { "brand": "Chromium", "version": full },
            { "brand": "Google Chrome", "version": full },
        ],
        "fullVersion": full,
        "platform": "Windows",
        "platformVersion": p.ua_platform_version,
        "architecture": "x86",
        "model": "",
        // A manually pinned UA is the operator's declared browser; keep the
        // hint payload internally consistent with it rather than the engine.
        "mobile": p.user_agent.contains("Mobile"),
        "bitness": "64",
        "wow64": p.dx().ua_mode == "manual" && p.user_agent.contains("WOW64"),
    })
}

/// The exact script installed via `Page.addScriptToEvaluateOnNewDocument`.
///
/// It also runs in workers (see `Cdp::setup_attached`), where `window` does not
/// exist — a `window.__AD_CONFIG__` preamble throws there and the whole payload
/// is skipped, leaving the worker on the native fingerprint. `globalThis` is the
/// one global that names the same object in both realms.
pub fn init_script(p: &Profile) -> String {
    format!(
        "globalThis.__AD_CONFIG__ = {};\n{}",
        serde_json::to_string(&config(p)).unwrap_or_else(|_| "{}".into()),
        STEALTH_JS
    )
}

/// The proxy exit's coordinates, when a check has measured them.
pub fn geo_point(root: &std::path::Path, p: &Profile) -> Option<(f64, f64)> {
    let id = p.proxy_id.as_ref()?;
    let spec = crate::proxies::get(root, id)?;
    match (spec.check.lat, spec.check.lon) {
        (Some(lat), Some(lon)) if spec.check.status == "ok" => Some((lat, lon)),
        _ => None,
    }
}

/// Ordered list of `(method, params)` to apply on the page session before load.
/// `geo` is the measured proxy exit (lat, lon); `None` leaves geolocation native.
pub fn cdp_overrides(p: &Profile, geo: Option<(f64, f64)>) -> Vec<(&'static str, Value)> {
    // addScript is first so it runs before page scripts of the target doc.
    let orientation = if p.screen.height > p.screen.width {
        "portraitPrimary"
    } else {
        "landscapePrimary"
    };
    let mut out = vec![
        (
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": init_script(p) }),
        ),
        (
            // userAgentMetadata is what carries Sec-CH-UA to the wire: without it
            // the JS-visible brands and the request headers disagree, which a
            // server sees instantly and the JS self-check cannot.
            "Emulation.setUserAgentOverride",
            json!({
                "userAgent": p.user_agent,
                "acceptLanguage": crate::profile::accept_language_header(&p.languages),
                "platform": p.platform,
                "userAgentMetadata": ua_metadata(p),
            }),
        ),
        ("Emulation.setTimezoneOverride", json!({ "timezoneId": p.timezone })),
        (
            "Emulation.setLocaleOverride",
            json!({ "locale": p.language }),
        ),
        (
            "Emulation.setHardwareConcurrencyOverride",
            json!({ "hardwareConcurrency": p.hardware_concurrency }),
        ),
        (
            // A viewport as tall as the whole screen is a headless hallmark: the
            // browser UI (tab strip + address bar, ~140px) has to be missing from it.
            "Emulation.setDeviceMetricsOverride",
            json!({
                "width": p.screen.avail_width,
                "height": viewport_height(p),
                "deviceScaleFactor": p.screen.pixel_ratio,
                "mobile": false,
                "screenWidth": p.screen.width,
                "screenHeight": p.screen.height,
                "screenOrientation": { "type": orientation, "angle": 0 },
            }),
        ),
    ];
    if p.dx().do_not_track {
        // Dolphin's DNT switch changes both navigator.doNotTrack and the
        // request header; a JS-only override would contradict the wire.
        // Network-level extra headers: Emulation has no such command and the
        // failed call aborts launch, so enable Network and use its method.
        out.push(("Network.enable", json!({})));
        out.push(("Network.setExtraHTTPHeaders", json!({ "headers": { "DNT": "1" } })));
    }
    if let Some((lat, lon)) = geo {
        // Coordinates only: the permission prompt stays real. Auto-granting
        // `Browser.grantPermissions` would teleport past a dialog every real
        // Chrome shows, and a site that asks is watching for exactly that.
        out.push((
            "Emulation.setGeolocationOverride",
            json!({ "latitude": lat, "longitude": lon, "accuracy": 30 }),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_runs_before_navigation() {
        let p = Profile::generate("t", "159.0.0.0");
        let list = cdp_overrides(&p, None);
        assert_eq!(list[0].0, "Page.addScriptToEvaluateOnNewDocument");
    }

    /// Geolocation is only overridden when a check measured the exit; an
    /// unchecked proxy must not pretend the operator's city is the proxy's.
    #[test]
    fn geolocation_needs_a_measured_exit() {
        let p = Profile::generate("t", "159.0.0.0");
        let none = cdp_overrides(&p, None);
        assert!(!none.iter().any(|(m, _)| *m == "Emulation.setGeolocationOverride"));
        let some = cdp_overrides(&p, Some((55.75, 37.61)));
        let call = some
            .into_iter()
            .find(|(m, _)| *m == "Emulation.setGeolocationOverride")
            .expect("measured exit must override geolocation");
        assert_eq!(call.1["latitude"], 55.75);
        assert_eq!(call.1["longitude"], 37.61);
    }

    #[test]
    fn config_carries_the_seed_and_tz() {
        let p = Profile::generate("t", "159.0.0.0");
        let cfg = config(&p);
        assert_eq!(cfg["seed"].as_u64().unwrap(), p.seed);
        assert_eq!(cfg["tz"].as_str().unwrap(), p.timezone);
        assert_eq!(cfg["screen"]["width"].as_u64().unwrap(), u64::from(p.screen.width));
    }

    #[test]
    fn report_js_is_self_invoking() {
        assert!(REPORT_JS.trim_start().starts_with("(async () =>"));
        assert!(REPORT_JS.trim_end().ends_with("})()"));
    }

    /// The JS-visible brands and the Sec-CH-UA headers come from one source, and
    /// both must agree with the UA string.
    #[test]
    fn ua_metadata_matches_the_ua_string() {
        let p = Profile::generate("t", "159.0.7204.169");
        let m = ua_metadata(&p);
        let full = m["fullVersion"].as_str().unwrap();
        assert_eq!(full, "159.0.7204.169");
        assert!(p.user_agent.contains(full), "{}", p.user_agent);
        let brands = m["brands"].as_array().unwrap();
        assert_eq!(brands.len(), 3);
        assert_eq!(brands[1]["brand"], "Chromium");
        assert_eq!(brands[1]["version"], "159");
        // Two brands must not share the full version: GREASE keeps its own.
        assert_eq!(brands[0]["version"], (159 % 7).to_string());
        assert_eq!(brands[2]["version"], "159");
    }

    /// A viewport as tall as the screen is the headless tell; it must never be
    /// emitted that way.
    #[test]
    fn viewport_is_shorter_than_the_screen() {
        let p = Profile::generate("t", "159.0.0.0");
        let vh = viewport_height(&p);
        assert!(vh < p.screen.avail_height, "{vh} vs {}", p.screen.avail_height);
        assert!(vh >= 400);
    }

    #[test]
    fn manual_portrait_screen_sets_portrait_orientation() {
        let mut p = Profile::generate("portrait", "159.0.0.0");
        p.apply_field("screen", "1080x1920@1").unwrap();
        let metrics = cdp_overrides(&p, None)
            .into_iter()
            .find(|(method, _)| *method == "Emulation.setDeviceMetricsOverride")
            .unwrap()
            .1;
        assert_eq!(metrics["screenOrientation"]["type"], "portraitPrimary");
        assert_eq!(metrics["screenOrientation"]["angle"], 0);
    }

    /// The payload must not leave the seed readable by page scripts.
    #[test]
    fn config_is_deleted_after_injection() {
        let p = Profile::generate("t", "159.0.0.0");
        let s = init_script(&p);
        assert!(s.contains("delete globalThis.__AD_CONFIG__"));
    }

    #[test]
    fn init_script_is_valid_js_preamble() {
        let p = Profile::generate("t", "159.0.0.0");
        let s = init_script(&p);
        assert!(s.starts_with("globalThis.__AD_CONFIG__ = {"));
        assert!(s.contains("function makeRng"));
    }
}
