//! Privacy self-check: launch the profile, measure what a page can actually
//! read, and grade each item. This is the feature that turns "trust me" into a
//! list of pass/warn/fail rows an operator can act on.
//!
//! Every check is real: the values come from the live browser through CDP, and
//! the network rows come from an actual request, not from the profile file.

use crate::fingerprint;
use crate::launch::{self, LaunchOptions};
use crate::profile::Profile;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Row {
    /// stable id: webdriver | ua_match | platform | timezone | locale | webrtc |
    /// canvas | fonts | hw | screen | proxy_exit | dns_leak
    pub id: String,
    pub label: String,
    /// pass | warn | fail | info
    pub status: String,
    /// What was measured, human-readable.
    pub detail: String,
}

/// Runs in the page: everything measurable without network, plus WebRTC probing.
const PROBE_JS: &str = r#"(async () => {
  const out = {
    // `webdriver` is missing entirely on a real Chrome in some builds, so a
    // bare undefined must not read as a pass: report presence separately.
    hasWebdriver: 'webdriver' in navigator,
    webdriver: navigator.webdriver,
    tzOffset: new Date().getTimezoneOffset(),
    ua: navigator.userAgent,
    platform: navigator.platform,
    // Client Hints: the platform here comes from a different code path than
    // navigator.platform, so detectors cross-check the two.
    uadPlatform: navigator.userAgentData ? navigator.userAgentData.platform : null,
    uadBrands: navigator.userAgentData && navigator.userAgentData.brands ? navigator.userAgentData.brands.length : null,
    hw: navigator.hardwareConcurrency,
    mem: navigator.deviceMemory,
    touch: navigator.maxTouchPoints,
    // The GL caps a software renderer reports are lower than any D3D11 one;
    // reading them catches a profile whose renderer lies about its GPU.
    glCaps: (() => {
      const gl = document.createElement('canvas').getContext('webgl');
      if (!gl) return null;
      return {
        maxTexture: gl.getParameter(gl.MAX_TEXTURE_SIZE),
        maxRenderbuffer: gl.getParameter(gl.MAX_RENDERBUFFER_SIZE),
      };
    })(),
    tz: Intl.DateTimeFormat().resolvedOptions().timeZone,
    locale: Intl.DateTimeFormat().resolvedOptions().locale,
    langs: navigator.languages,
    screen: [window.screen.width, window.screen.height, window.screen.availWidth, window.screen.availHeight, window.screen.colorDepth, devicePixelRatio],
    inner: [window.innerWidth, window.innerHeight, window.outerWidth, window.outerHeight],
    chromeObj: typeof window.chrome === 'object' && !!window.chrome.runtime,
    plugins: navigator.plugins.length,
    doNotTrack: navigator.doNotTrack,
    pdfViewerEnabled: navigator.pdfViewerEnabled,
    connType: navigator.connection ? navigator.connection.effectiveType : null,
    devices: null,
    voices: (typeof speechSynthesis !== 'undefined' && speechSynthesis.getVoices) ? speechSynthesis.getVoices().length : -1,
    canvas: null,
    canvas2: null,
    fonts: {},
    webrtc: null,
  };
  // canvas: same drawing twice must give the same hash *within* one profile and a
  // different one across profiles; two sessions under one profile must agree.
  function draw() {
    const c = document.createElement('canvas');
    c.width = 200; c.height = 50;
    const x = c.getContext('2d');
    x.textBaseline = 'top'; x.font = '14px Arial';
    x.fillStyle = '#123'; x.fillRect(0, 0, 80, 20);
    x.fillStyle = '#abc'; x.fillText('privacy-check', 2, 15);
    return c.toDataURL();
  }
  const h = (s) => { let v = 5381; for (let i = 0; i < s.length; i++) v = ((v * 33) ^ s.charCodeAt(i)) >>> 0; return v; };
  out.canvas = h(draw());
  out.canvas2 = h(draw());
  try {
    out.devices = navigator.mediaDevices && navigator.mediaDevices.enumerateDevices
      ? (await navigator.mediaDevices.enumerateDevices()).length : -1;
  } catch (e) { out.devices = -1; }
  // font enumeration: the classic handful a fingerprint script checks.
  for (const f of ['Arial', 'Verdana', 'Tahoma', 'Courier New', 'Georgia', 'Wingdings', 'Segoe UI', 'Calibri', 'Lucida Console', 'NoSuchFontXYZ']) {
    out.fonts[f] = document.fonts.check('12px ' + f);
  }
  // WebRTC: a public IP appearing here when a proxy is set is a hard leak.
  try {
    const pc = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.l.google.com:19302' }] });
    pc.createDataChannel('x');
    const found = new Set();
    pc.onicecandidate = (e) => {
      const c = e.candidate && e.candidate.candidate;
      if (!c) return;
      const m = c.split(' ')[4];
      if (m) found.add(m);
    };
    await pc.setLocalDescription(await pc.createOffer());
    await new Promise((r) => setTimeout(r, 1200));
    pc.close();
    out.webrtc = [...found];
  // A thrown probe stays `null`: an empty array is a *measurement* of zero
  // candidates, and grading must be able to tell the two apart.
  } catch (e) { out.webrtc = null; }
  return out;
})()"#;

/// Exit-IP probe: a top-level navigation, so no CORS can hide the answer. It
/// asks the same echo service the proxy checker uses, which makes the two
/// numbers comparable.
const IP_ECHO: &str = "https://api.ipify.org?format=json";

/// Fallback probe page when the IP echo is unreachable (a proxy that eats
/// api.ipify.org is normal). Any https origin will do — the probes read the
/// browser, not the page.
const FALLBACK_HTTPS: &str = "https://example.com/";

pub async fn run(p: &Profile, opts: LaunchOptions, expected_ip: Option<String>) -> Result<Vec<Row>, String> {
    let mut s = launch::launch(p, &opts).await?;
    // Real egress: navigate the tab and read what the outside world sees. This
    // is the only row that proves the proxy is doing its job end to end.
    //
    // Done *before* the probes on purpose: `navigator.userAgentData` only
    // exists in a secure context, and the launch page is about:blank, where
    // isSecureContext is false. Probing there reported "client hints absent"
    // for a browser that has them on every real https page.
    // Capture the wire headers of the egress request so the Accept-Language
    // header can be compared with navigator.languages (a classic tell).
    let _ = s.cdp.call(Some(&s.page_session), "Network.enable", json!({})).await;
    let egress = egress_ip(&mut s).await;
    let accept_lang = s
        .cdp
        .events
        .iter()
        .rev()
        .find_map(|e| {
            if e.get("method").and_then(Value::as_str) != Some("Network.requestWillBeSent") {
                return None;
            }
            let p = e.get("params")?;
            let url = p.get("request")?.get("url")?.as_str()?;
            if !url.starts_with("https://") && !url.starts_with("http://") {
                return None;
            }
            p.get("request")?.get("headers")?.get("Accept-Language")?.as_str().map(str::to_string)
        });
    if egress.is_none() {
        // The failed navigation left a Chrome error page in the frame: opaque
        // origin, isSecureContext false, document scripts skipped. Probing it
        // would report the profile's own hardening as broken instead.
        let page = if p.start_url.starts_with("https://") { p.start_url.as_str() } else { FALLBACK_HTTPS };
        let nav = s
            .cdp
            .call(Some(&s.page_session), "Page.navigate", json!({ "url": page }))
            .await;
        crate::sessions::kill_tree(s.child.id());
        let _ = s.child.wait();
        nav.map_err(|e| format!("no page to measure on: {page} did not load ({e}) — check the proxy"))?;
        return Err(format!("no page to measure on: the IP echo and {page} both failed — check the proxy"));
    }
    let out = wait_document(&mut s).await;
    let mut report = s.cdp.eval(Some(&s.page_session), fingerprint::REPORT_JS).await.unwrap_or(Value::Null);
    // The tab is set up before the first document exists, so a probe issued in
    // the gap can land in the stub about:blank context and read native values.
    // Wait for the real document, and once more if the two reads disagree.
    for _ in 0..10 {
        if report.get("ua").and_then(Value::as_str) == Some(p.user_agent.as_str()) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        report = s.cdp.eval(Some(&s.page_session), fingerprint::REPORT_JS).await.unwrap_or(Value::Null);
    }
    crate::sessions::kill_tree(s.child.id());
    let _ = s.child.wait();
    let out = out?;
    Ok(grade_with_headers(p, &out, &report, egress.as_deref(), expected_ip.as_deref(), accept_lang.as_deref()))
}

/// Blocks until the tab shows a real https document instead of the about:blank
/// stub the browser was launched with. Returns the probe result.
async fn wait_document(s: &mut launch::Session) -> Result<Value, String> {
    for _ in 0..40 {
        let state = s
            .cdp
            .eval(Some(&s.page_session), "[location.protocol, document.readyState, isSecureContext]")
            .await
            .ok()
            .and_then(|v| v.as_array().cloned());
        let ready = state
            .as_ref()
            .map(|a| {
                a.first().and_then(Value::as_str) == Some("https:")
                    && a.get(1).and_then(Value::as_str) == Some("complete")
                    && a.get(2).and_then(Value::as_bool) == Some(true)
            })
            .unwrap_or(false);
        if ready {
            return s.cdp.eval(Some(&s.page_session), PROBE_JS).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
    // No secure document to wait for; still probe, so the rows report what was
    // actually measured instead of the check silently disappearing.
    s.cdp.eval(Some(&s.page_session), PROBE_JS).await
}

async fn egress_ip(s: &mut launch::Session) -> Option<String> {
    s.cdp
        .call(Some(&s.page_session), "Page.navigate", json!({ "url": IP_ECHO }))
        .await
        .ok()?;
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        // "Execution context was destroyed" is normal right after a navigation
        // starts; polling through it is the point, so a failed read just retries.
        let Ok(v) = s
            .cdp
            .eval(Some(&s.page_session), "document.body ? document.body.innerText : ''")
            .await
        else {
            continue;
        };
        let text = v.as_str().unwrap_or("").trim().to_string();
        if let Ok(j) = serde_json::from_str::<Value>(&text) {
            if let Some(ip) = j.get("ip").and_then(Value::as_str) {
                return Some(ip.to_string());
            }
        } else if !text.is_empty() && text.parse::<std::net::IpAddr>().is_ok() {
            return Some(text);
        }
    }
    None
}

/// Addresses a WebRTC candidate may carry without naming the user: non-public
/// space on either family, plus host-scoped IPv6. Anything else — a public v4
/// *or* a public v6 — is a leak when the site could not already see it.
fn is_private_ip(ip: &str) -> bool {
    use std::net::IpAddr;
    let Ok(addr) = ip.parse::<IpAddr>() else {
        // mDNS (`a1b2.local`) and obfuscated candidates carry no address.
        return true;
    };
    match addr {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                // CGNAT: a mobile/ISP subscriber address, not a public leak.
                || (o[0] == 100 && (64..128).contains(&o[1]))
                // 198.18.0.0/15 benchmark space leaks out of some VPN clients.
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_ip(&v4.to_string());
            }
            let first = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || first & 0xfe00 == 0xfc00 // fc00::/7 unique-local
                || first & 0xffc0 == 0xfe80 // fe80::/10 link-local
        }
    }
}

/// `Date.getTimezoneOffset()` convention: minutes *behind* UTC, so Moscow (+3) is -180.
fn expected_offset_min(tz: &str) -> i64 {
    match tz {
        "Europe/Moscow" => -180,
        "Europe/Amsterdam" => -60,
        "Europe/Berlin" => -60,
        "Europe/London" => 0,
        "Asia/Novosibirsk" => -420,
        "Asia/Vladivostok" => -600,
        "America/New_York" => 300,
        "America/Los_Angeles" => 480,
        "Asia/Shanghai" => -480,
        _ => i64::MIN,
    }
}

/// Split out so the grading logic is testable without a browser.
///
/// `egress` is the IP the outside world saw from the launched browser, and
/// `expected_ip` is what the proxy checker recorded for the same exit. Both are
/// optional: the probe can fail without failing the whole check.
pub fn grade(p: &Profile, out: &Value, report: &Value, egress: Option<&str>, expected_ip: Option<&str>) -> Vec<Row> {
    grade_with_headers(p, out, report, egress, expected_ip, None)
}

pub fn grade_with_headers(p: &Profile, out: &Value, report: &Value, egress: Option<&str>, expected_ip: Option<&str>, accept_lang: Option<&str>) -> Vec<Row> {
    let mut rows = Vec::new();
    let s = |v: &Value, k: &str| v.get(k).cloned().unwrap_or(Value::Null);
    let str_of = |v: &Value| v.as_str().unwrap_or("").to_string();

    // 1. navigator.webdriver — the single most common tell.
    let wd = s(out, "webdriver");
    let has_wd = s(out, "hasWebdriver").as_bool().unwrap_or(false);
    // An absent probe object is no evidence, not a pass.
    let wd_ok = has_wd && (wd.is_null() || wd == Value::Bool(false));
    rows.push(Row {
        id: "webdriver".into(),
        label: "navigator.webdriver".into(),
        status: if wd_ok { "pass".into() } else if wd.is_null() && !has_wd { "warn".into() } else { "fail".into() },
        detail: format!("present={has_wd}, value={wd} (must be present and false/undefined)"),
    });

    // 2. UA as seen by JS vs. the profile's configured UA.
    let ua = str_of(&s(out, "ua"));
    rows.push(Row {
        id: "ua_match".into(),
        label: "User-Agent".into(),
        status: if ua == p.user_agent { "pass".into() } else { "warn".into() },
        detail: ua.clone(),
    });

    // 3. platform.
    let plat = str_of(&s(out, "platform"));
    rows.push(Row {
        id: "platform".into(),
        label: "navigator.platform".into(),
        status: if plat == p.platform { "pass".into() } else { "fail".into() },
        detail: plat,
    });

    // 4. Client Hints platform must agree with navigator.platform: a spoofed UA
    // platform and a native userAgentData that disagree is the loudest tell left.
    let uad = s(out, "uadPlatform");
    let want_platform = match p.platform.as_str() {
        p if p.starts_with("Win") => "Windows",
        p if p.starts_with("Mac") => "macOS",
        p if p.starts_with("Linux") => "Linux",
        _ => "",
    };
    let uad_platform = str_of(&uad);
    let brands = s(out, "uadBrands").as_u64().unwrap_or(0);
    rows.push(Row {
        id: "client_hints".into(),
        label: "Client Hints".into(),
        status: if uad.is_null() {
            "warn".into()
        } else if uad_platform == want_platform {
            "pass".into()
        } else {
            "fail".into()
        },
        detail: if uad.is_null() {
            "navigator.userAgentData absent (non-Chromium or hardened)".into()
        } else {
            format!("platform={uad_platform} (want {want_platform}), brands={brands}")
        },
    });

    // 5. hardware concurrency + memory.
    let hw = s(out, "hw").as_u64().unwrap_or(0);
    let mem = s(out, "mem").as_u64().unwrap_or(0);
    // A missing touch field is missing evidence, not zero.
    let touch_ok = s(out, "touch")
        .as_u64()
        .map(|t| t as u32 == p.max_touch_points)
        .unwrap_or(false);
    // deviceMemory is clamped by Chrome to 8, so grade against the clamped value.
    rows.push(Row {
        id: "hw".into(),
        label: "CPU / RAM".into(),
        status: if hw != 0
            && hw as u32 == p.hardware_concurrency
            && mem as u32 == p.device_memory.min(8)
            && touch_ok
        {
            "pass".into()
        } else {
            "warn".into()
        },
        detail: format!(
            "{hw} cores, {} GB, touch points {touch}",
            if mem == 0 { "n/a".to_string() } else { mem.to_string() },
            touch = s(out, "touch").as_u64().unwrap_or(0)
        ),
    });

    // 5. screen geometry.
    let screen = s(out, "screen");
    let num = |k: usize| screen.get(k).and_then(Value::as_u64).unwrap_or(0) as u32;
    let (sw, sh, aw, ah) = (num(0), num(1), num(2), num(3));
    let dpr = screen.get(5).and_then(Value::as_f64).unwrap_or(0.0);
    let inner = s(out, "inner");
    let ih = inner.get(1).and_then(Value::as_u64).unwrap_or(0) as u32;
    // A viewport as tall as the whole screen is a headless hallmark: the chrome
    // (tabs + address bar) has to take vertical space.
    let fits = ih == 0 || ih < ah;
    let screen_ok = sw == p.screen.width
        && sh == p.screen.height
        && aw == p.screen.avail_width
        && ah == p.screen.avail_height
        && (dpr - p.screen.pixel_ratio).abs() < 0.01
        && fits;
    // No geometry at all is missing evidence, not a failed spoof.
    let measured = sw != 0 || aw != 0;
    rows.push(Row {
        id: "screen".into(),
        label: "Screen".into(),
        status: if !measured { "warn".into() } else if screen_ok { "pass".into() } else { "fail".into() },
        detail: format!("{sw}x{sh} avail {aw}x{ah} @{dpr}x, viewport {ih}px{}",
            if fits { "" } else { " (viewport as tall as the screen!)" }),
    });

    // 6. timezone / locale.
    let tz = str_of(&s(out, "tz"));
    let off = s(out, "tzOffset").as_i64();
    // Intl can be spoofed in JS while the real clock offset stays intact; both
    // have to agree with the profile.
    let off_ok = match off {
        Some(min) => min == expected_offset_min(&p.timezone),
        None => false,
    };
    rows.push(Row {
        id: "timezone".into(),
        label: "Time zone".into(),
        status: if tz.is_empty() { "warn".into() } else if tz == p.timezone && off_ok { "pass".into() } else if tz == p.timezone { "warn".into() } else { "fail".into() },
        detail: format!("{tz}, clock offset {} min{}", off.map(|m| m.to_string()).unwrap_or_else(|| "?".into()),
            if off_ok { "" } else { " (mismatch — CDP override did not reach this frame)" }),
    });
    let loc = str_of(&s(out, "locale"));
    let want_loc = p.language.as_str();
    rows.push(Row {
        id: "locale".into(),
        label: "Locale / languages".into(),
        status: if loc.starts_with(want_loc) { "pass".into() } else { "warn".into() },
        detail: format!("{loc} · {:?}", s(out, "langs")),
    });

    // 7. chrome object + plugins: headless tells.
    let has_chrome = s(out, "chromeObj").as_bool().unwrap_or(false);
    let plugins = s(out, "plugins").as_u64().unwrap_or(0);
    rows.push(Row {
        id: "chrome".into(),
        label: "window.chrome / plugins".into(),
        status: if has_chrome && plugins > 0 { "pass".into() } else { "warn".into() },
        detail: format!("chrome={has_chrome}, plugins={plugins}"),
    });

    // 8. canvas: stable in-profile, non-zero noise.
    let c1 = s(out, "canvas").as_u64().unwrap_or(0);
    let c2 = s(out, "canvas2").as_u64().unwrap_or(0);
    rows.push(Row {
        id: "canvas".into(),
        label: "Canvas (stability)".into(),
        status: if c1 != 0 && c1 == c2 { "pass".into() } else { "fail".into() },
        detail: format!("hash {c1} / {c2} {}", if c1 == c2 { "(identical per read)" } else { "(unstable!)" }),
    });

    // 9. fonts: the pool is advertised and a bogus font must be absent.
    let fonts = s(out, "fonts");
    let has_arial = fonts.get("Arial").and_then(Value::as_bool).unwrap_or(false);
    let bogus = fonts.get("NoSuchFontXYZ").and_then(Value::as_bool).unwrap_or(true);
    let in_pool = p.fonts.iter().any(|f| f == "Arial");
    rows.push(Row {
        id: "fonts".into(),
        label: "Fonts".into(),
        status: if has_arial && !bogus { "pass".into() } else if !in_pool { "warn".into() } else { "fail".into() },
        detail: format!("Arial={has_arial}, bogus font visible={bogus}"),
    });

    // 10. WebRTC: a candidate is a leak only if it names an address the site
    // could not already see. Private/obfuscated candidates are noise, and the
    // profile's own egress IP is exactly what the HTTP request already showed —
    // flagging it would call every direct profile broken.
    //
    // A degraded probe (exception, or a key the page never filled in) is not
    // evidence of a clean profile: `[]` from a thrown probe used to read as
    // "no candidates exposed" and pass.
    let webrtc = s(out, "webrtc");
    let probed = webrtc.is_array();
    let ips: Vec<String> = webrtc.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
    // The saved exit may stand in for the egress only when nothing was measured:
    // otherwise a stale `check.ip` in proxies.json would excuse the very leak
    // this row exists to catch.
    let leaked: Vec<&String> = ips
        .iter()
        .filter(|ip| {
            !is_private_ip(ip)
                && Some(ip.as_str()) != egress
                && !(egress.is_none() && Some(ip.as_str()) == expected_ip)
        })
        .collect();
    // True when the only public candidate was excused by the saved exit record
    // rather than by a measured egress — the detail must not claim a measurement.
    let from_record = egress.is_none()
        && ips.iter().any(|ip| !is_private_ip(ip) && Some(ip.as_str()) == expected_ip);
    rows.push(Row {
        id: "webrtc".into(),
        label: "WebRTC candidates".into(),
        status: if !probed {
            "warn".into()
        } else if leaked.is_empty() {
            "pass".into()
        } else {
            "fail".into()
        },
        detail: if !probed {
            "probe did not report candidates — read the real values with the browserleaks page".into()
        } else if ips.is_empty() {
            "no candidates exposed".into()
        } else if leaked.is_empty() {
            if from_record {
                format!("{} (the profile's saved exit — egress was not measured here)", ips.join(", "))
            } else {
                format!("{} (private or the profile's own exit)", ips.join(", "))
            }
        } else {
            let exit = match (egress, expected_ip) {
                (Some(got), _) => format!("egress was {got}"),
                (None, Some(want)) => format!("proxy exit is {want} (not measured in this run)"),
                (None, None) => "egress not measured".to_string(),
            };
            format!(
                "leak: {} — {exit}",
                leaked.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "),
            )
        },
    });

    // 11. Read-back report agreement (stealth JS actually applied).
    let r_ua = report.get("ua").and_then(Value::as_str).unwrap_or("");
    rows.push(Row {
        id: "injection".into(),
        label: "Injection active".into(),
        status: if r_ua == p.user_agent { "pass".into() } else { "fail".into() },
        detail: if r_ua.is_empty() {
            "report unavailable".into()
        } else if r_ua == p.user_agent {
            "report UA matches profile: true".into()
        } else {
            format!("report UA is {r_ua}, profile says {}", p.user_agent)
        },
    });

    // 12. WebGL vendor/renderer agreement.
    let gl = report.get("webgl").cloned().unwrap_or(Value::Null);
    let gl_v = gl.get("vendor").and_then(Value::as_str).unwrap_or("");
    let gl_r = gl.get("renderer").and_then(Value::as_str).unwrap_or("");
    // The caps must match what any ANGLE/D3D11 build answers. A renderer string
    // claiming an RTX while the caps are swiftshader's is a software-renderer
    // tell: the page can see both numbers.
    let caps = s(out, "glCaps");
    let want_caps = crate::devices::gl_limits();
    let texture = caps.get("maxTexture").and_then(Value::as_u64).unwrap_or(0);
    let renderbuffer = caps.get("maxRenderbuffer").and_then(Value::as_u64).unwrap_or(0);
    let caps_ok = texture == want_caps["MAX_TEXTURE_SIZE"].as_u64().unwrap_or(16384)
        && renderbuffer == want_caps["MAX_RENDERBUFFER_SIZE"].as_u64().unwrap_or(16384);
    rows.push(Row {
        id: "webgl".into(),
        label: "WebGL".into(),
        status: if gl_v == p.webgl.vendor && gl_r == p.webgl.renderer && caps_ok {
            "pass".into()
        } else {
            "warn".into()
        },
        detail: format!("{gl_v} / {gl_r} · caps {texture}/{renderbuffer}"),
    });

    // 13. Egress: the IP the page really reached the internet from. Without a
    // proxy the browser should show the host's own address; with one it must
    // show the exit node, not the host.
    // A launch that reaches here has already been checked for a dangling
    // `proxy_id` (launch::launch refuses those), so the profile fields and the
    // effective proxy agree by now.
    let proxied = p.proxy.is_some() || p.proxy_id.is_some();
    let (status, detail) = match (egress, expected_ip) {
        (None, _) => ("warn", "egress probe did not answer (network or proxy blocked it)".to_string()),
        (Some(got), Some(want)) if got == want => ("pass", format!("{got} — matches the proxy exit")),
        (Some(got), Some(want)) => ("fail", format!("{got} — expected {want} (proxy exit)")),
        (Some(got), None) if proxied => ("warn", format!("{got} — no recorded exit to compare with; re-check the proxy")),
        (Some(got), None) => ("pass", format!("{got} — direct connection")),
    };
    rows.push(Row {
        id: "egress".into(),
        label: "Egress IP".into(),
        status: status.into(),
        detail: format!("{detail}{}", if proxied { " · proxied launch" } else { "" }),
    });

    // 14. Accept-Language header must agree with navigator.languages. Missing
    // capture is never a pass: it would hide a profile whose header leaks en-US
    // while its JS says otherwise.
    let js_primary = p.languages.first().cloned().unwrap_or_default();
    rows.push(match accept_lang {
        Some(hdr) => {
            let first = hdr.split(',').next().unwrap_or("").split(';').next().unwrap_or("").trim();
            let ok = !first.is_empty() && first.eq_ignore_ascii_case(&js_primary);
            Row {
                id: "accept_language".into(),
                label: "Accept-Language header".into(),
                status: if ok { "pass".into() } else { "fail".into() },
                detail: format!("{hdr} (JS primary {js_primary})"),
            }
        }
        None => Row {
            id: "accept_language".into(),
            label: "Accept-Language header".into(),
            status: "warn".into(),
            detail: format!("header not captured (JS primary {js_primary}) — could not compare"),
        },
    });

    // 15. media devices / speech voices / small desktop tells.
    let devices = s(out, "devices").as_i64().unwrap_or(-1);
    let voices = s(out, "voices").as_i64().unwrap_or(-1);
    let dnt = s(out, "doNotTrack");
    let pdf = s(out, "pdfViewerEnabled");
    rows.push(Row {
        id: "devices".into(),
        label: "mediaDevices / voices".into(),
        status: if devices > 0 && voices > 0 && dnt.is_null() && pdf.as_bool() == Some(true) {
            "pass".into()
        } else {
            "warn".into()
        },
        detail: format!("devices={devices}, voices={voices}, doNotTrack={dnt}, pdfViewer={pdf}"),
    });

    rows
}

/// Summary line for the UI header: how many rows of each verdict.
pub fn tally(rows: &[Row]) -> Value {
    let count = |s: &str| rows.iter().filter(|r| r.status == s).count();
    json!({
        "pass": count("pass"),
        "warn": count("warn"),
        "fail": count("fail"),
        "total": rows.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A page that reports exactly what a correctly-spoofed profile should see
    /// must grade all-pass; flipping webdriver to true must fail that one row.
    #[test]
    fn grades_a_clean_page_and_catches_webdriver() {
        let p = Profile::generate("chk", "159.0.0.0");
        let clean = json!({
            "hasWebdriver": true,
            "webdriver": false,
            "tzOffset": expected_offset_min(&p.timezone),
            "ua": p.user_agent,
            "platform": p.platform,
            "hw": p.hardware_concurrency,
            "mem": p.device_memory.min(8),
            "tz": p.timezone,
            "locale": p.language,
            "langs": p.languages,
            "screen": [p.screen.width, p.screen.height, p.screen.avail_width, p.screen.avail_height, p.screen.color_depth, p.screen.pixel_ratio],
            "inner": [p.screen.avail_width, p.screen.avail_height - 140, p.screen.width, p.screen.height],
            "chromeObj": true,
            "plugins": 5,
            "canvas": 1234u64,
            "canvas2": 1234u64,
            "fonts": { "Arial": true, "NoSuchFontXYZ": false },
            "webrtc": [],
        });
        let report = json!({
            "ua": p.user_agent,
            "webgl": { "vendor": p.webgl.vendor, "renderer": p.webgl.renderer },
        });
        let rows = grade(&p, &clean, &report, None, None);
        assert_eq!(rows.iter().filter(|r| r.status == "fail").count(), 0, "{rows:#?}");
        let t = tally(&rows);
        assert_eq!(t["fail"], 0);

        let mut dirty = clean.clone();
        dirty["webdriver"] = json!(true);
        let rows = grade(&p, &dirty, &report, None, None);
        assert_eq!(rows.iter().find(|r| r.id == "webdriver").unwrap().status, "fail");
    }

    /// The reviewer's exact complaint: an empty probe object used to grade PASS
    /// on webdriver, CPU/RAM, screen and timezone. It must not any more.
    #[test]
    fn missing_evidence_is_never_a_pass() {
        let p = Profile::generate("bare", "159.0.0.0");
        let empty = json!({});
        let report = json!({"ua": p.user_agent, "webgl": {"vendor": p.webgl.vendor, "renderer": p.webgl.renderer}});
        let rows = grade(&p, &empty, &report, None, None);
        for id in ["webdriver", "hw", "screen", "timezone"] {
            assert_eq!(rows.iter().find(|r| r.id == id).unwrap().status, "warn",
                "empty probe graded {id} as {} ", rows.iter().find(|r| r.id == id).unwrap().status);
        }
        // A present-but-undefined webdriver is the correct shape.
        let ok = json!({"hasWebdriver": true, "webdriver": null});
        assert_eq!(grade(&p, &ok, &report, None, None).iter().find(|r| r.id == "webdriver").unwrap().status, "pass");
    }

    /// A missing Accept-Language capture must warn rather than vanish, and a
    /// clamped deviceMemory (8 for a 32 GB machine) must still pass the hw row.
    #[test]
    fn missing_header_warns_and_memory_is_clamped() {
        let mut p = Profile::generate("hdr", "159.0.0.0");
        p.device_memory = 32;
        let report = json!({"ua": p.user_agent, "webgl": {"vendor": p.webgl.vendor, "renderer": p.webgl.renderer}});
        let mut out = json!({
            "hasWebdriver": true, "webdriver": false, "tzOffset": expected_offset_min(&p.timezone),
            "ua": p.user_agent, "platform": p.platform, "hw": p.hardware_concurrency,
            "mem": 8u64, "touch": p.max_touch_points, "tz": p.timezone, "locale": p.language, "langs": p.languages,
            "screen": [p.screen.width, p.screen.height, p.screen.avail_width, p.screen.avail_height, p.screen.color_depth, p.screen.pixel_ratio],
            "inner": [p.screen.avail_width, p.screen.avail_height - 140, p.screen.width, p.screen.height],
            "chromeObj": true, "plugins": 5, "canvas": 1, "canvas2": 1,
            "fonts": {"Arial": true, "NoSuchFontXYZ": false}, "webrtc": [],
        });
        let rows = grade_with_headers(&p, &out, &report, None, None, None);
        let hw = rows.iter().find(|r| r.id == "hw").unwrap();
        assert_eq!(hw.status, "pass", "8 GB probe matches clamped 32 GB profile: {}", hw.detail);
        let lang = rows.iter().find(|r| r.id == "accept_language").expect("row must exist without capture");
        assert_eq!(lang.status, "warn");
        // Without `touch` at all the hw row must not pass on a zero default.
        out.as_object_mut().unwrap().remove("touch");
        let rows = grade_with_headers(&p, &out, &report, None, None, None);
        assert_eq!(rows.iter().find(|r| r.id == "hw").unwrap().status, "warn");
    }

    /// Full-size viewport (headless hallmark) and a mismatched clock offset must
    /// both be caught even when the JS-visible values look right.
    #[test]
    fn screen_and_clock_are_cross_checked() {
        let p = Profile::generate("geo", "159.0.0.0");
        let report = json!({"ua": p.user_agent, "webgl": {"vendor": p.webgl.vendor, "renderer": p.webgl.renderer}});
        let base = json!({
            "hasWebdriver": true, "webdriver": false, "tzOffset": expected_offset_min(&p.timezone),
            "ua": p.user_agent, "platform": p.platform, "hw": p.hardware_concurrency,
            "mem": p.device_memory.min(8), "tz": p.timezone, "locale": p.language, "langs": p.languages,
            "screen": [p.screen.width, p.screen.height, p.screen.avail_width, p.screen.avail_height, p.screen.color_depth, p.screen.pixel_ratio],
            "inner": [p.screen.width, p.screen.height, p.screen.width, p.screen.height],
            "chromeObj": true, "plugins": 5, "canvas": 1, "canvas2": 1,
            "fonts": {"Arial": true, "NoSuchFontXYZ": false}, "webrtc": [],
        });
        assert_eq!(grade(&p, &base, &report, None, None).iter().find(|r| r.id == "screen").unwrap().status, "fail",
            "a viewport as tall as the screen must fail");

        let mut fixed = base.clone();
        fixed["inner"] = json!([p.screen.avail_width, p.screen.avail_height - 140, p.screen.width, p.screen.height]);
        assert_eq!(grade(&p, &fixed, &report, None, None).iter().find(|r| r.id == "screen").unwrap().status, "pass");

        let mut clock = fixed.clone();
        clock["tzOffset"] = json!(0);
        let tz_row = grade(&p, &clock, &report, None, None).into_iter().find(|r| r.id == "timezone").unwrap();
        assert_eq!(tz_row.status, "warn", "{}", tz_row.detail);
    }

    #[test]
    fn client_hints_platform_must_agree_with_navigator_platform() {
        let p = Profile::generate("ch", "159.0.0.0");
        let mut out = json!({
            "hasWebdriver": true, "webdriver": false, "tzOffset": expected_offset_min(&p.timezone),
            "ua": p.user_agent, "platform": p.platform, "hw": p.hardware_concurrency,
            "mem": p.device_memory.min(8), "tz": p.timezone, "locale": p.language, "langs": p.languages,
            "screen": [p.screen.width, p.screen.height, p.screen.avail_width, p.screen.avail_height, p.screen.color_depth, p.screen.pixel_ratio],
            "inner": [p.screen.avail_width, p.screen.avail_height - 140, p.screen.width, p.screen.height],
            "chromeObj": true, "plugins": 5, "canvas": 1, "canvas2": 1,
            "fonts": {"Arial": true, "NoSuchFontXYZ": false}, "webrtc": [],
        });
        let r = json!({"ua": p.user_agent, "webgl": {"vendor": p.webgl.vendor, "renderer": p.webgl.renderer}});
        let check = |p: &Profile, out: &Value| {
            grade(p, out, &r, None, None).into_iter().find(|x| x.id == "client_hints").unwrap()
        };
        // A Win32 profile -> userAgentData.platform must read "Windows".
        assert_eq!(check(&p, &out).status, "warn", "absent userAgentData is missing evidence");
        out["uadPlatform"] = json!("Windows");
        out["uadBrands"] = json!(3);
        assert_eq!(check(&p, &out).status, "pass");
        out["uadPlatform"] = json!("Linux");
        let bad = check(&p, &out);
        assert_eq!(bad.status, "fail");
        assert!(bad.detail.contains("Linux") && bad.detail.contains("Windows"), "{}", bad.detail);

        // The expectation follows the profile's platform, not the page's claim.
        let mut mac = Profile::generate("ch2", "159.0.0.0");
        mac.platform = "MacIntel".into();
        out["platform"] = json!("MacIntel");
        out["uadPlatform"] = json!("macOS");
        assert_eq!(check(&mac, &out).status, "pass");
        out["uadPlatform"] = json!("Windows");
        assert_eq!(check(&mac, &out).status, "fail");
    }

    /// WebRTC naming an address the site could not already see is a leak, proxy
    /// or not — a direct profile's real IP is exactly what a leak looks like.
    /// The profile's own measured egress and private/obfuscated candidates are not.
    #[test]
    fn webrtc_ip_fails_unless_it_is_the_measured_exit() {
        let p = Profile::generate("rtc", "159.0.0.0");
        let base = json!({
            "hasWebdriver": true, "webdriver": false, "tzOffset": expected_offset_min(&p.timezone),
            "ua": p.user_agent, "platform": p.platform,
            "hw": p.hardware_concurrency, "mem": p.device_memory.min(8), "tz": p.timezone,
            "locale": p.language, "langs": p.languages,
            "screen": [p.screen.width, p.screen.height, p.screen.avail_width, p.screen.avail_height, p.screen.color_depth, p.screen.pixel_ratio],
            "inner": [p.screen.avail_width, p.screen.avail_height - 140, p.screen.width, p.screen.height],
            "chromeObj": true, "plugins": 5, "canvas": 1, "canvas2": 1,
            "fonts": {"Arial": true, "NoSuchFontXYZ": false},
            "webrtc": ["203.0.113.9"],
        });
        let r = json!({"ua": p.user_agent, "webgl": {"vendor": p.webgl.vendor, "renderer": p.webgl.renderer}});
        let row = |out: &Value, egress: Option<&str>| {
            grade(&p, out, &r, egress, None).into_iter().find(|x| x.id == "webrtc").unwrap()
        };
        // Direct, and the candidate is not the measured exit: a leak either way.
        assert_eq!(row(&base, None).status, "fail");
        // The same address is fine when it *is* what the request went out as.
        assert_eq!(row(&base, Some("203.0.113.9")).status, "pass");
        // Private and mDNS candidates are noise, not leaks.
        let mut quiet = base.clone();
        quiet["webrtc"] = json!(["192.168.1.7", "a1b2.local"]);
        assert_eq!(row(&quiet, None).status, "pass");
        // Non-public space either family: CGNAT and benchmark v4, ULA/link-local
        // v6. A mobile-ISP subscriber address is not a leak.
        let mut carrier = base.clone();
        carrier["webrtc"] = json!(["100.64.0.7", "198.18.4.2", "fd12:3456::1", "fe80::1", "::1", "::ffff:192.168.0.9"]);
        assert_eq!(row(&carrier, None).status, "pass", "{}", row(&carrier, None).detail);
        // A public IPv6 candidate is a leak exactly like a public v4 one. This
        // used to be skipped by an IPv4-only parser.
        let mut v6 = base.clone();
        v6["webrtc"] = json!(["2a02:6b8::1"]);
        assert_eq!(row(&v6, None).status, "fail", "{}", row(&v6, None).detail);
        assert_eq!(row(&v6, Some("2a02:6b8::1")).status, "pass");
        // A probe that never ran (no key, or a thrown exception) is missing
        // evidence, not a clean profile. `null` is what PROBE_JS writes on a
        // throw; `[]` is a real measurement of zero candidates.
        let mut no_probe = base.clone();
        no_probe.as_object_mut().unwrap().remove("webrtc");
        assert_eq!(row(&no_probe, None).status, "warn");
        let mut threw = base.clone();
        threw["webrtc"] = Value::Null;
        assert_eq!(row(&threw, None).status, "warn", "a thrown probe must not read as clean");
        let mut zero = base.clone();
        zero["webrtc"] = json!([]);
        assert_eq!(row(&zero, None).status, "pass", "a measured zero candidates is a pass");
        // A stale saved exit must not excuse a candidate when the run measured a
        // different egress: that is exactly the leak.
        let mut stale = base.clone();
        stale["webrtc"] = json!(["203.0.113.9"]);
        assert_eq!(row(&stale, Some("198.51.100.7")).status, "fail", "{}", row(&stale, Some("198.51.100.7")).detail);
        assert_eq!(
            grade(&p, &stale, &r, None, Some("203.0.113.9"))
                .into_iter()
                .find(|x| x.id == "webrtc")
                .unwrap()
                .status,
            "pass",
            "with no measured egress the saved exit is the only evidence there is"
        );
        // A proxied profile leaking any other address is still a hard fail.
        let mut proxied = p.clone();
        proxied.proxy = Some(crate::profile::Proxy { url: "http://1.2.3.4:8080".into() });
        let row_p = grade(&proxied, &base, &r, Some("198.51.100.7"), Some("198.51.100.7"))
            .into_iter()
            .find(|x| x.id == "webrtc")
            .unwrap();
        assert_eq!(row_p.status, "fail");
        assert!(row_p.detail.contains("203.0.113.9"), "{}", row_p.detail);
        assert!(row_p.detail.contains("egress was 198.51.100.7"), "{}", row_p.detail);
    }

    #[test]
    fn egress_row_catches_a_proxy_that_does_not_match() {
        let p = Profile::generate("eg", "159.0.0.0");
        let out = json!({"webdriver": false, "ua": p.user_agent, "platform": p.platform,
            "hw": p.hardware_concurrency, "mem": p.device_memory.min(8), "tz": p.timezone,
            "locale": p.language, "langs": p.languages,
            "screen": [p.screen.width, p.screen.height, p.screen.avail_width, p.screen.avail_height, 1.0],
            "chromeObj": true, "plugins": 5, "canvas": 1, "canvas2": 1,
            "fonts": {"Arial": true, "NoSuchFontXYZ": false}, "webrtc": []});
        let r = json!({"ua": p.user_agent, "webgl": {"vendor": p.webgl.vendor, "renderer": p.webgl.renderer}});
        let row = |g: Option<&str>, e: Option<&str>| {
            grade(&p, &out, &r, g, e).into_iter().find(|x| x.id == "egress").unwrap()
        };
        assert_eq!(row(Some("1.1.1.1"), Some("1.1.1.1")).status, "pass");
        assert_eq!(row(Some("1.1.1.1"), Some("2.2.2.2")).status, "fail");
        assert_eq!(row(None, Some("2.2.2.2")).status, "warn");
    }
}
