//! Dolphin Anty-compatible profile settings.
//!
//! One serializable struct holds every switch shown in the Dolphin profile
//! editor. Most of them are enforced by the launcher/stealth payload; a few
//! browser-chrome-only switches (MAC address, device name, cloud sync, BP
//! substitution) are stored and shown for parity but cannot be changed through
//! stock Chrome/CDP. Nothing here contains a secret.

use crate::profile::Profile;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Dolphin {
    /// "win11" | "win10" (other OS choices are shown disabled in the UI).
    pub os: String,
    /// "auto" | "manual"
    pub ua_mode: String,
    /// Manual User-Agent string (empty while auto).
    pub ua: String,
    /// "off" | "real" | "disable_udp" | "altered" | "manual"
    pub webrtc: String,
    pub webrtc_ip: String,
    /// "off" | "real" | "noise"
    pub canvas: String,
    /// "off" | "real" | "noise"
    pub webgl: String,
    /// "real" | "manual"
    pub webgl_info: String,
    /// "auto" | "real" (timezone/locale/geolocation use the profile's fields)
    pub timezone_mode: String,
    pub language_mode: String,
    pub geolocation_mode: String,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    /// "real" | "manual"
    pub cpu_mode: String,
    pub memory_mode: String,
    /// "off" | "manual"
    pub mac_mode: String,
    pub mac_address: String,
    /// "off" | "manual"
    pub device_mode: String,
    pub device_name: String,
    /// "auto" | "manual"
    pub fonts_mode: String,
    /// "real" | "noise"
    pub audio: String,
    /// "real" | "noise" (client rectangles; noise is deterministic and tiny)
    pub client_rects: String,
    /// "real" | "manual"
    pub screen_mode: String,
    /// "real" | "manual"
    pub media_mode: String,
    pub audio_inputs: u32,
    pub audio_outputs: u32,
    pub video_inputs: u32,
    /// "real" | "protect"
    pub ports_mode: String,
    pub protected_ports: String,
    pub do_not_track: bool,
    pub webgpu: bool,
    pub cmd_switches: String,
    pub hide_profile_name: bool,
    /// "off" | "on" | "default"
    pub video_cookie_spoofing: String,
    /// "off" | "on" | "default"
    pub substitute_bp: String,
    /// "none" | "fb" | "google" | "tiktok" | "crypto" | "onlyfans"
    pub profile_type: String,
    pub sync_cloud: bool,
    /// Pasted cookie jar for a new profile (stored encrypted by store::save).
    pub cookies: String,
    /// Note highlight colour in the editor (presentation only).
    pub note_color: String,
}

impl Default for Dolphin {
    fn default() -> Self {
        Dolphin {
            os: "win11".into(),
            ua_mode: "auto".into(),
            ua: String::new(),
            webrtc: "altered".into(),
            webrtc_ip: String::new(),
            canvas: "noise".into(),
            webgl: "noise".into(),
            webgl_info: "manual".into(),
            timezone_mode: "auto".into(),
            language_mode: "auto".into(),
            geolocation_mode: "auto".into(),
            latitude: None,
            longitude: None,
            cpu_mode: "manual".into(),
            memory_mode: "manual".into(),
            mac_mode: "off".into(),
            mac_address: String::new(),
            device_mode: "off".into(),
            device_name: String::new(),
            fonts_mode: "auto".into(),
            audio: "noise".into(),
            client_rects: "real".into(),
            screen_mode: "manual".into(),
            media_mode: "manual".into(),
            audio_inputs: 1,
            audio_outputs: 1,
            video_inputs: 1,
            ports_mode: "real".into(),
            protected_ports: String::new(),
            do_not_track: false,
            webgpu: true,
            cmd_switches: String::new(),
            hide_profile_name: false,
            video_cookie_spoofing: "off".into(),
            substitute_bp: "off".into(),
            profile_type: "none".into(),
            sync_cloud: false,
            cookies: String::new(),
            note_color: "blue".into(),
        }
    }
}

impl Dolphin {
    /// Settings a legacy profile (no dolphin block yet) behaves as under the old
    /// noise switches. New profiles get the same defaults.
    pub fn for_profile(p: &Profile) -> Self {
        let mut d = Dolphin::default();
        d.canvas = if p.noise.canvas { "noise" } else { "real" }.into();
        d.audio = if p.noise.audio { "noise" } else { "real" }.into();
        d.webgl = if p.noise.webgl { "noise" } else { "real" }.into();
        d.os = if p.ua_platform_version.starts_with("10.") { "win10" } else { "win11" }.into();
        d.media_mode = "manual".into();
        let born = p.born();
        let manual_dev = p.device_overridden();
        d.screen_mode = if manual_dev { "manual" } else { "auto" }.into();
        d.cpu_mode = if manual_dev { "manual" } else { "auto" }.into();
        d.memory_mode = if manual_dev { "manual" } else { "auto" }.into();
        d.webgl_info = if manual_dev { "manual" } else { "auto" }.into();
        d.fonts_mode = "auto".into();
        let (loc_lang, _) = crate::profile::locale_for_geo(None, &p.timezone);
        d.timezone_mode = if p.timezone == born.tz && p.language == born.lang && p.languages == born.langs.iter().map(|s| s.to_string()).collect::<Vec<_>>() { "auto" } else if p.language == loc_lang { "manual" } else { "manual" }.into();
        d.language_mode = if p.language == born.lang && p.languages == born.langs.iter().map(|s| s.to_string()).collect::<Vec<_>>() { "auto" } else { "manual" }.into();
        d.webrtc = "altered".into();
        d.do_not_track = false;
        d
    }

    fn one_of(name: &str, v: &str, allowed: &[&str]) -> Result<(), String> {
        if allowed.contains(&v) { Ok(()) } else { Err(format!("invalid {name}: {v:?}")) }
    }

    /// Validate at the write boundary: values reach Chrome argv, CDP and page JS.
    pub fn validate(&self) -> Result<(), String> {
        Self::one_of("os", &self.os, &["win11", "win10"])?;
        Self::one_of("ua_mode", &self.ua_mode, &["auto", "manual"])?;
        Self::one_of("webrtc", &self.webrtc, &["off", "real", "disable_udp", "altered", "manual"])?;
        Self::one_of("canvas", &self.canvas, &["off", "real", "noise"])?;
        Self::one_of("webgl", &self.webgl, &["off", "real", "noise"])?;
        Self::one_of("webgl_info", &self.webgl_info, &["auto", "real", "manual"])?;
        Self::one_of("timezone_mode", &self.timezone_mode, &["auto", "manual"])?;
        Self::one_of("language_mode", &self.language_mode, &["auto", "manual"])?;
        Self::one_of("geolocation_mode", &self.geolocation_mode, &["auto", "manual"])?;
        Self::one_of("cpu_mode", &self.cpu_mode, &["auto", "real", "manual"])?;
        Self::one_of("memory_mode", &self.memory_mode, &["auto", "real", "manual"])?;
        Self::one_of("mac_mode", &self.mac_mode, &["off", "manual"])?;
        Self::one_of("device_mode", &self.device_mode, &["off", "manual"])?;
        Self::one_of("fonts_mode", &self.fonts_mode, &["auto", "manual"])?;
        Self::one_of("audio", &self.audio, &["real", "noise"])?;
        Self::one_of("client_rects", &self.client_rects, &["real", "noise"])?;
        Self::one_of("screen_mode", &self.screen_mode, &["auto", "real", "manual"])?;
        Self::one_of("media_mode", &self.media_mode, &["real", "manual"])?;
        Self::one_of("ports_mode", &self.ports_mode, &["real", "protect"])?;
        Self::one_of("video_cookie_spoofing", &self.video_cookie_spoofing, &["off", "on", "default"])?;
        Self::one_of("substitute_bp", &self.substitute_bp, &["off", "on", "default"])?;
        Self::one_of("profile_type", &self.profile_type, &["none", "fb", "google", "tiktok", "crypto", "onlyfans"])?;
        if self.ua_mode == "manual" {
            let u = self.ua.trim();
            if u.len() < 20 || u.len() > 512 || u.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
                return Err("manual User-Agent must be one line, 20..512 characters".into());
            }
        }
        if self.webrtc == "manual" && self.webrtc_ip.trim().is_empty() {
            return Err("WebRTC manual mode needs an IP address".into());
        }
        if self.webrtc_ip.len() > 128 || self.webrtc_ip.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err("invalid WebRTC IP".into());
        }
        if self.geolocation_mode == "manual" {
            let lat = self.latitude.ok_or("manual geolocation needs latitude")?;
            let lon = self.longitude.ok_or("manual geolocation needs longitude")?;
            if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
                return Err("latitude must be -90..90 and longitude -180..180".into());
            }
        }
        if self.mac_mode == "manual" {
            let parts: Vec<&str> = self.mac_address.trim().split(':').collect();
            let ok = parts.len() == 6 && parts.iter().all(|x| x.len() == 2 && x.chars().all(|c| c.is_ascii_hexdigit()));
            if !ok { return Err("MAC address must look like 5C:8D:1E:6A:77:76".into()); }
        }
        if self.device_mode == "manual" {
            let n = self.device_name.trim();
            if n.is_empty() || n.len() > 63 || !n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                return Err("device name must be 1..63 letters, digits or '-'".into());
            }
        }
        for (name, v) in [("audio_inputs", self.audio_inputs), ("audio_outputs", self.audio_outputs), ("video_inputs", self.video_inputs)] {
            if v > 16 { return Err(format!("{name} must be 0..16")); }
        }
        if self.ports_mode == "protect" {
            let bad = self.protected_ports.split(',').map(str::trim).filter(|s| !s.is_empty()).any(|s| {
                s.parse::<u16>().map(|p| p == 0).unwrap_or(true)
            });
            if bad { return Err("protected ports must be comma-separated numbers 1..65535".into()); }
        }
        if self.cmd_switches.len() > 4096 || self.cmd_switches.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
            return Err("command-line switches must be a single line without NUL".into());
        }
        // The switches reach Chrome argv directly: each token must look like a
        // switch and quotes must balance so a missing quote cannot merge flags.
        let mut quote: Option<char> = None;
        for c in self.cmd_switches.trim().chars() {
            match (quote, c) {
                (Some(q), c) if c == q => quote = None,
                (None, '"') | (None, '\'') => quote = Some(c),
                _ => {}
            }
        }
        if quote.is_some() { return Err("command-line switches have an unbalanced quote".into()); }
        // Tokens not starting with '-' are values of the preceding switch, so
        // the first token must be a switch and bare "--" / "-" are not allowed.
        let tokens = self.switches();
        if let Some(first) = tokens.first() {
            if !first.starts_with('-') || first == "-" || first == "--" {
                return Err("command-line switches must start with '-' or '--'".into());
            }
        }
        for pair in tokens.windows(2) {
            if !pair[1].starts_with('-') && !pair[0].starts_with('-') {
                return Err("command-line switch values must follow a switch".into());
            }
        }
        if self.hide_profile_name {
            // Stock Chrome has no switch to hide the taskbar/profile name; the
            // profile title is already kept out of the window title, so this is
            // a stored flag and does not alter argv.
        }
        if self.cookies.len() > 2_000_000 { return Err("cookie text is too large".into()); }
        if !self.cookies.trim().is_empty() {
            let v: Value = serde_json::from_str(&self.cookies).map_err(|_| "cookies must be valid JSON (an array, or {\"cookies\": [...]})")?;
            let items = match &v {
                Value::Array(a) => a,
                Value::Object(o) => o.get("cookies").and_then(Value::as_array).ok_or("cookies object needs a cookies array")?,
                _ => return Err("cookies must be an array or an object with a cookies array".into()),
            };
            if !items.iter().all(Value::is_object) { return Err("every cookie must be an object".into()); }
            if items.len() > 50_000 { return Err("cookie jar is limited to 50000 entries".into()); }
        }
        if !self.note_color.is_empty() && !["red", "orange", "yellow", "green", "blue", "purple"].contains(&self.note_color.as_str()) {
            return Err("invalid note color".into());
        }
        Ok(())
    }

    /// Extra Chrome switches from the editor. Quotes group an argument with
    /// spaces; an unbalanced quote or a switch-less token is rejected elsewhere.
    pub fn switches(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut cur = String::new();
        let mut quote: Option<char> = None;
        let mut has = false;
        for c in self.cmd_switches.trim().chars() {
            match (quote, c) {
                (Some(q), c) if c == q => { quote = None; has = true; }
                (Some(_), c) => { cur.push(c); has = true; }
                (None, '"') | (None, '\'') => { quote = Some(c); has = true; }
                (None, c) if c.is_whitespace() => {
                    if has || !cur.is_empty() { out.push(std::mem::take(&mut cur)); has = false; }
                }
                (None, c) => { cur.push(c); has = true; }
            }
        }
        if has || !cur.is_empty() { out.push(cur); }
        out.into_iter().filter(|s| !s.trim().is_empty()).collect()
    }

    /// Persist into the profile and synchronise the old noise switches so both
    /// views always describe one state.
    pub fn apply(&self, p: &mut Profile) -> Result<(), String> {
        let mut d = self.clone();
        d.cmd_switches = d.cmd_switches.trim().to_string();
        if d.ua_mode == "auto" { d.ua.clear(); }
        // Manual mode with no UA typed starts from the UA this profile already
        // sends; an explicit non-empty string is still validated at the boundary.
        if d.ua_mode == "manual" && d.ua.trim().is_empty() { d.ua = p.user_agent.clone(); }
        // Manual MAC / device name have no browser override, but the stored
        // surface must still be complete: switching to Manual without typing
        // one derives a stable locally-administered value from the seed.
        if d.mac_mode == "manual" && d.mac_address.trim().is_empty() {
            d.mac_address = seed_mac(p.seed);
        }
        if d.device_mode == "manual" && d.device_name.trim().is_empty() {
            d.device_name = seed_device_name(p.seed);
        }
        d.validate()?;
        p.noise.canvas = d.canvas == "noise";
        p.noise.audio = d.audio == "noise";
        p.noise.webgl = d.webgl == "noise";
        p.platform = "Win32".into();
        p.ua_platform_version = if d.os == "win10" { "10.0.0" } else { "15.0.0" }.into();
        if d.ua_mode == "manual" {
            p.user_agent = d.ua.trim().to_string();
        } else {
            // Auto: restore the engine-baked UA; generated UAs always derive from
            // chrome_version, so rebuilding is the one source of truth.
            p.user_agent = crate::profile::user_agent_for(&p.chrome_version);
        }
        // Language "Auto" with a manual timezone follows that timezone's
        // locale; a manual language choice is never overwritten.
        if d.timezone_mode == "manual" && d.language_mode == "auto" {
            let (lang, list) = crate::profile::locale_for_geo(None, &p.timezone);
            p.language = lang;
            p.languages = list;
        }
        // Auto modes return surfaces to what the profile was born with; a
        // manual value passed through the normal fields stays untouched.
        let born = p.born();
        if d.webgl_info != "manual" { p.webgl = born.webgl; }
        if d.fonts_mode == "auto" || p.fonts.is_empty() { p.fonts = born.fonts; }
        if d.screen_mode != "manual" { p.screen = born.screen; }
        if d.memory_mode != "manual" { p.device_memory = born.mem; }
        if d.cpu_mode == "auto" { p.hardware_concurrency = born.cores; }
        if d.mac_mode != "manual" { d.mac_address.clear(); }
        if d.device_mode != "manual" { d.device_name.clear(); }
        // CPU "Real" follows the host; "Manual" keeps the pinned core count set
        // through the hw field.
        if d.cpu_mode == "real" {
            p.hardware_concurrency = std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(p.hardware_concurrency).clamp(1, 128);
        }
        p.dolphin = Some(d);
        Ok(())
    }

    /// Variant for redacted_json: never hand pasted cookies to the webview.
    pub fn redacted(&self) -> Self {
        let mut d = self.clone();
        d.cookies.clear();
        d
    }
}

/// Stable unicast, locally-administered MAC for a seed (never a real vendor OUI).
fn seed_mac(seed: u64) -> String {
    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut bytes = [0u8; 6];
    for b in &mut bytes {
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        *b = ((z ^ (z >> 31)) & 0xff) as u8;
    }
    bytes[0] = (bytes[0] & 0xFE) | 0x02; // unicast + locally administered
    bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// Stable workstation-style name for a seed, e.g. DESKTOP-C6852BE9.
fn seed_device_name(seed: u64) -> String {
    let mut x = seed ^ 0xD1B5_4A32_D192_ED03;
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    format!("DESKTOP-{:07X}", (x ^ (x >> 31)) & 0x0FFF_FFFF)
}

/// Dolphin-compatible export/API view of a profile. Password is always masked
/// and pasted cookies are omitted: the clipboard is shared, so this mirrors
/// the existing Copy JSON redaction. Re-importable through importer.
pub fn export_json(p: &Profile) -> Value {
    let d = p.dx();
    let proxy = match p.proxy.as_ref().and_then(|x| x.parts()) {
        Some((scheme, host, port, Some(user), _)) => json!({ "type": scheme, "host": host, "port": port, "username": user, "password": "***" }),
        Some((scheme, host, port, _, _)) => json!({ "type": scheme, "host": host, "port": port }),
        None => json!({ "type": "none" }),
    };
    let fonts = p.fonts.clone();
    json!({
        "name": p.name,
        "notes": p.note,
        "tags": p.tags,
        "group": p.group,
        "start_url": p.start_url,
        "timezone": p.timezone,
        "language": p.language,
        // Never copy a cookie jar to the shared clipboard: exports omit it.
        "cookies": [],
        "cookies_omitted": !d.cookies.trim().is_empty(),
        "proxy": proxy,
        "fingerprint": {
            "os": d.os,
            "platform": if d.os == "win10" { "Windows 10" } else { "Windows 11" },
            "useragent": p.user_agent,
            "ua_mode": d.ua_mode,
            "cpu_mode": d.cpu_mode,
            "memory_mode": d.memory_mode,
            "screen_mode": d.screen_mode,
            "timezone_mode": d.timezone_mode,
            "language_mode": d.language_mode,
            "geolocation_mode": d.geolocation_mode,
            "webgl_info_mode": d.webgl_info,
            "screen": format!("{}x{}@{}", p.screen.width, p.screen.height, p.screen.pixel_ratio),
            "cpu": p.hardware_concurrency,
            "memory": p.device_memory,
            "mac_address": if d.mac_mode == "manual" { json!(d.mac_address) } else { Value::Null },
            "device_name": if d.device_mode == "manual" { json!(d.device_name) } else { Value::Null },
            "webrtc": d.webrtc,
            "webrtc_ip": d.webrtc_ip,
            "canvas": d.canvas,
            "audio": d.audio,
            "webgl": d.webgl,
            "webgl_info": { "manual": d.webgl_info == "manual", "vendor": p.webgl.vendor, "renderer": p.webgl.renderer },
            "webgpu": d.webgpu,
            "client_rects": d.client_rects,
            "timezone": p.timezone,
            "language": p.language,
            "languages": p.languages,
            "geolocation": if d.geolocation_mode == "manual" { json!({ "latitude": d.latitude, "longitude": d.longitude }) } else { json!("auto") },
            "fonts": fonts,
            "fonts_mode": d.fonts_mode,
            "media": if d.media_mode == "manual" { json!({ "audio_inputs": d.audio_inputs, "audio_outputs": d.audio_outputs, "video_inputs": d.video_inputs }) } else { json!(d.media_mode) },
            "ports": if d.ports_mode == "protect" { json!(d.protected_ports) } else { json!("real") },
            "do_not_track": d.do_not_track,
            "cmd_switches": d.cmd_switches,
            "hide_profile_name": d.hide_profile_name,
            "video_cookie_spoofing": d.video_cookie_spoofing,
            "substitute_bp": d.substitute_bp,
            "profile_type": d.profile_type,
            "note_color": d.note_color,
        }
    })
}

/// Shape shown in the GUI summary panel and copied by "Copy Dolphin view".
pub fn summary(p: &Profile) -> Value {
    let d = p.dx();
    json!({
        "name": p.name,
        "status": "READY",
        "platform": if d.os == "win10" { "Windows 10" } else { "Windows 11" },
        "userAgent": p.user_agent,
        "webRTC": d.webrtc,
        "canvas": d.canvas,
        "webGL": d.webgl,
        "webGPU": if d.webgpu { "Real" } else { "Off" },
        "clientRects": d.client_rects,
        "timezone": p.timezone,
        "language": p.language,
        "geolocation": d.geolocation_mode,
        "cpu": format!("{} cores", p.hardware_concurrency),
        "memory": format!("{} GB", p.device_memory),
        "macAddress": if d.mac_mode == "manual" { d.mac_address.clone() } else { "Off".into() },
        "deviceName": if d.device_mode == "manual" { d.device_name.clone() } else { "Off".into() },
        "audio": d.audio,
        "screen": format!("{}x{}", p.screen.width, p.screen.height),
        "mediaDevices": format!("{}/{}/{}", d.audio_inputs, d.audio_outputs, d.video_inputs),
        "doNotTrack": if d.do_not_track { "On" } else { "Off" },
        "ports": if d.ports_mode == "protect" { d.protected_ports.clone() } else { "Real".into() },
        "cmdSwitches": d.cmd_switches,
        "cookiesSet": !d.cookies.is_empty(),
        "notes": p.note,
        "noteColor": d.note_color,
        "tags": p.tags,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dolphin_defaults_roundtrip_and_validate() {
        let mut p = Profile::generate("dolphin-test", "159.0.0.0");
        assert!(matches!(p.dolphin, Some(ref d) if d.canvas == "noise"));
        let d = Dolphin { webrtc: "altered".into(), canvas: "noise".into(), webgl: "real".into(), audio: "real".into(), cmd_switches: "--flag-a \"two words\" --flag-b".into(), ..Default::default() };
        d.apply(&mut p).unwrap();
        assert!(p.noise.canvas && !p.noise.audio && !p.noise.webgl);
        assert_eq!(p.dx().webgl, "real");
        assert_eq!(p.dx().switches(), vec!["--flag-a", "two words", "--flag-b"]);
        let bad = Dolphin { cmd_switches: "ok\nevil".into(), ..Default::default() };
        assert!(bad.apply(&mut p).is_err());
        let bad_mac = Dolphin { mac_mode: "manual".into(), mac_address: "nope".into(), ..Default::default() };
        assert!(bad_mac.apply(&mut p).is_err());
        let bad_cookie = Dolphin { cookies: "not json".into(), ..Default::default() };
        assert!(bad_cookie.apply(&mut p).is_err());
        let good_cookie = Dolphin { cookies: r#"[{"name":"sid","value":"1","domain":".example.com"}]"#.into(), ..Default::default() };
        assert!(good_cookie.apply(&mut p).is_ok());
    }

    #[test]
    fn dolphin_export_roundtrips_through_importer_and_hides_secrets() {
        let root = crate::test_dir("dolphin-export");
        let _ = std::fs::remove_dir_all(&root);
        let mut p = Profile::generate("playhub", "159.0.0.0");
        p.note = "note text".into();
        p.tags = vec!["x".into()];
        let d = Dolphin {
            ua_mode: "manual".into(),
            ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36".into(),
            webrtc: "manual".into(), webrtc_ip: "203.0.113.9".into(),
            mac_mode: "manual".into(), mac_address: "5C:8D:1E:6A:77:76".into(),
            device_mode: "manual".into(), device_name: "DESKTOP-C6852BE9".into(),
            geolocation_mode: "manual".into(), latitude: Some(42.0), longitude: Some(43.0),
            protected_ports: "3389,5900".into(), ports_mode: "protect".into(),
            do_not_track: true, webgpu: false, cmd_switches: "--flag-a".into(),
            cpu_mode: "real".into(), memory_mode: "real".into(), screen_mode: "real".into(),
            timezone_mode: "manual".into(), language_mode: "auto".into(), webgl_info: "real".into(),
            cookies: r#"[{"name":"sid","value":"secret","domain":".example.com"}]"#.into(),
            ..Default::default()
        };
        d.apply(&mut p).unwrap();
        p.apply_field("proxy", "http://user:hunter2@198.51.100.7:8080").unwrap();
        crate::store::save(&root, &p).unwrap();
        let loaded = crate::store::load(&root, &p.id).unwrap();
        let v = export_json(&loaded);
        let raw = v.to_string();
        assert!(!raw.contains("hunter2") && !raw.contains("secret"), "export leaked a secret: {raw}");
        assert_eq!(v["fingerprint"]["mac_address"], "5C:8D:1E:6A:77:76");
        assert_eq!(v["fingerprint"]["webrtc"], "manual");
        assert_eq!(v["proxy"]["password"], "***");
        // Re-import into a second data root: fingerprint + geo + settings survive.
        let root2 = crate::test_dir("dolphin-export-2");
        let _ = std::fs::remove_dir_all(&root2);
        let mut v2 = v.clone();
        v2["proxy"]["password"] = json!("pw");
        let back = crate::importer::import_dolphin_item(&root2, &v2).unwrap();
        assert_eq!(back.dx().mac_address, "5C:8D:1E:6A:77:76");
        assert_eq!(back.dx().webrtc, "manual");
        assert_eq!(back.dx().webrtc_ip, "203.0.113.9");
        assert_eq!(back.dx().latitude, Some(42.0));
        assert!(back.dx().do_not_track && !back.dx().webgpu);
        assert_eq!(back.dx().protected_ports, "3389,5900");
        assert_eq!(back.timezone, loaded.timezone);
        assert_eq!(back.hardware_concurrency, loaded.hardware_concurrency);
        assert_eq!(back.user_agent, loaded.user_agent);
        assert!(back.proxy.is_some());
        // Auto/Real modes survive an export -> import cycle instead of silently
        // becoming Manual just because a concrete host value was written.
        let b = back.dx();
        assert!(b.cpu_mode == "real" && b.memory_mode == "real" && b.screen_mode == "real" && b.webgl_info == "real");
        assert!(b.timezone_mode == "manual" && b.language_mode == "auto");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&root2);
    }

    #[test]
    fn manual_ua_is_not_healed_and_auto_ua_derives_from_engine_version() {
        let mut p = Profile::generate("ua-gate", "159.0.0.0");
        let manual = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36";
        let d = Dolphin { ua_mode: "manual".into(), ua: manual.into(), webgpu: false, ..Default::default() };
        d.apply(&mut p).unwrap();
        assert_eq!(p.user_agent, manual);
        // Switching back to Auto restores the generated UA and leaves the seed alone.
        let seed = p.seed;
        let auto = Dolphin { ua_mode: "auto".into(), ..Default::default() };
        auto.apply(&mut p).unwrap();
        assert_eq!(p.user_agent, Profile::generate("ua-gate", &p.chrome_version).user_agent);
        assert_eq!(p.seed, seed);
        // Fingerprint config advertises the manual override and the WebGPU switch.
        p.apply_field("dolphin.ua_mode", "manual").unwrap();
        assert_eq!(p.user_agent, Profile::generate("ua-gate", "159.0.0.0").user_agent, "manual mode starts from the existing UA");
        p.apply_field("dolphin.ua", "").unwrap();
        assert_eq!(p.user_agent, Profile::generate("ua-gate", "159.0.0.0").user_agent, "empty manual UA keeps the current UA");
        p.apply_field("dolphin.ua", manual).unwrap();
        p.apply_field("dolphin.webgpu", "false").unwrap();
        let cfg = crate::fingerprint::config(&p);
        assert_eq!(cfg["doNotTrack"], "");
        assert_eq!(cfg["webgpu"], false);
        p.apply_field("dolphin.do_not_track", "true").unwrap();
        assert_eq!(crate::fingerprint::config(&p)["doNotTrack"], "1");
    }

    #[test]
    fn cookie_normalization_accepts_dolphin_and_browser_editor_shapes() {
        let now = 1_800_000_000.0;
        let arr = serde_json::json!([
            {"domain":".example.com","name":"sid","value":"1","path":"/","expirationDate": now + 3600.0, "httpOnly":true,"sameSite":"no_restriction"},
            {"url":"https://site.test/a","name":"t","value":"2","sameSite":"strict"},
            {"name":"missing-domain","value":"3"}
        ]);
        let items = arr.as_array().unwrap();
        assert!(crate::sessions::normalize_cookie(&items[0], now).is_some());
        let n = crate::sessions::normalize_cookie(&items[0], now).unwrap();
        assert_eq!(n["expires"], json!(now + 3600.0));
        assert_eq!(n["httpOnly"], json!(true));
        assert_eq!(n["sameSite"], json!("None"));
        let n2 = crate::sessions::normalize_cookie(&items[1], now).unwrap();
        assert_eq!(n2["domain"], json!("site.test"));
        assert_eq!(n2["sameSite"], json!("Strict"));
        assert!(crate::sessions::normalize_cookie(&items[2], now).is_none());
    }

    #[test]
    fn manual_ua_and_geo_land_on_profile() {
        let mut p = Profile::generate("ua", "159.0.0.0");
        let d = Dolphin { ua_mode: "manual".into(), ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36".into(), geolocation_mode: "manual".into(), latitude: Some(42.0), longitude: Some(43.0), ..Default::default() };
        d.apply(&mut p).unwrap();
        assert!(p.user_agent.contains("Chrome/150.0.0.0"));
        assert_eq!(p.dx().latitude, Some(42.0));
    }
}
