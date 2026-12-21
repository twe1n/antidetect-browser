use serde::{Deserialize, Serialize};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;

/// Small deterministic PRNG. SplitMix64 — one function, no `rand` dependency,
/// and *stable across releases*, which matters: the same profile must keep the
/// same fingerprint forever or sites see a different device every launch.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[(self.next_u64() % items.len() as u64) as usize]
    }

    pub fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + (self.next_u64() % (hi - lo + 1))
    }

    /// Sub-seed for an independent stream (e.g. one per fingerprint surface).
    pub fn derive(&mut self, salt: u64) -> u64 {
        self.next_u64() ^ salt.wrapping_mul(0xD6E8_FEB8_6659_FD93)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Screen {
    pub width: u32,
    pub height: u32,
    /// Usually height minus taskbar. Keep it plausible, not equal to height.
    pub avail_width: u32,
    pub avail_height: u32,
    pub color_depth: u32,
    pub pixel_ratio: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Webgl {
    pub vendor: String,
    pub renderer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Proxy {
    /// `http://user:pass@host:port` or `socks5://host:port`.
    pub url: String,
}

impl Proxy {
    /// Split into (scheme, host, port, user, pass) without pulling in a URL crate.
    pub fn parts(&self) -> Option<(String, String, u16, Option<String>, Option<String>)> {
        let (scheme, rest) = self.url.split_once("://")?;
        let (auth, hostport) = match rest.rsplit_once('@') {
            Some((a, hp)) => (Some(a), hp),
            None => (None, rest),
        };
        let (user, pass) = match auth {
            Some(a) => match a.split_once(':') {
                Some((u, p)) => (Some(u.to_string()), Some(p.to_string())),
                None => (Some(a.to_string()), None),
            },
            None => (None, None),
        };
        let (host, port) = hostport.rsplit_once(':')?;
        let port = port.parse::<u16>().ok()?;
        // Redact credentials for display.
        let _ = &scheme;
        Some((scheme.to_string(), host.to_string(), port, user, pass))
    }

    pub fn needs_relay(&self) -> bool {
        match self.parts() {
            // Credentials: Chrome cannot send Proxy-Authorization.
            Some((_, _, _, Some(_), _)) => true,
            // socks5h: Chrome has no remote-DNS SOCKS mode; the relay speaks it.
            Some((scheme, _, _, _, _)) => scheme.eq_ignore_ascii_case("socks5h"),
            None => false,
        }
    }
}

impl fmt::Display for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.parts() {
            Some((s, h, p, Some(_), _)) => write!(f, "{s}://***@{h}:{p}"),
            Some((s, h, p, None, _)) => write!(f, "{s}://{h}:{p}"),
            // Malformed URL: still never print whatever sits before '@' — a
            // half-parsed proxy (no port, bad scheme) must not leak the password
            // through display, the API or a bundle export.
            None => f.write_str(&redact_url(&self.url)),
        }
    }
}

/// Replace everything before the last '@' with `***`, keeping the scheme.
/// Works for shapes `parts()` rejects (missing port, unknown scheme).
pub fn redact_url(url: &str) -> String {
    let Some((_, hostport)) = url.rsplit_once('@') else {
        return url.to_string();
    };
    match url.split_once("://") {
        Some((scheme, _)) => format!("{scheme}://***@{hostport}"),
        None => format!("***@{hostport}"),
    }
}

/// The `Accept-Language` header Chrome would send for this language list: the
/// primary without a q, the rest descending 0.9, 0.8, … Chrome itself derives
/// it from `intl.accept_languages`; CDP's `acceptLanguage` override wants the
/// header form, and a profile without q-values is a thing real Chrome never
/// sends.
pub fn accept_language_header(languages: &[String]) -> String {
    languages
        .iter()
        .enumerate()
        .map(|(i, l)| {
            if i == 0 {
                l.clone()
            } else {
                format!("{l};q=0.{}", 10usize.saturating_sub(i).max(1))
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    /// Free-form labels shown in the UI; never used by the stealth layer.
    #[serde(default)]
    pub tags: Vec<String>,
    /// UI grouping ("Market Research", "Facebook", ...).
    #[serde(default)]
    pub group: String,
    /// Human note, e.g. which account lives in this profile.
    #[serde(default)]
    pub note: String,
    /// Master seed. Everything else is derived from it, so editing one at a time
    /// is impossible on purpose: a half-randomised profile is the loudest kind.
    pub seed: u64,
    /// Chrome major, e.g. "159.0.0.0". Must match the binary being launched.
    pub chrome_version: String,
    pub user_agent: String,
    pub ua_platform_version: String,
    pub platform: String,
    pub languages: Vec<String>,
    pub language: String,
    pub timezone: String,
    pub screen: Screen,
    pub hardware_concurrency: u32,
    pub device_memory: u32,
    /// `navigator.maxTouchPoints`. Must match the screen it was drawn with:
    /// a 1366×768 panel with touch reports 10, a 1440p desktop reports 0.
    #[serde(default)]
    pub max_touch_points: u32,
    pub webgl: Webgl,
    pub fonts: Vec<String>,
    /// Inline proxy URL. Kept for profiles created before the proxy library and
    /// for the CLI; when `proxy_id` is set the library entry wins.
    #[serde(default)]
    pub proxy: Option<Proxy>,
    /// Id of a record in `<root>/proxies.json`. Preferred over `proxy`.
    #[serde(default)]
    pub proxy_id: Option<String>,
    /// Per-surface canvas/audio/WebGL/rect noise. All on by default.
    #[serde(default)]
    pub noise: Noise,
    /// Dolphin Anty-compatible editor settings (Advanced mode). `None` on
    /// profiles created before this block existed; `dx()` supplies defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dolphin: Option<crate::dolphin::Dolphin>,
    /// Extra launch URLs opened as additional tabs. `start_url` is tab one.
    #[serde(default)]
    pub extra_urls: Vec<String>,
    /// Slugs of unpacked extensions under `profiles/<id>/extensions/`. Slugs, not
    /// paths: the profile folder is meant to be movable.
    #[serde(default)]
    pub extensions: Vec<String>,
    pub start_url: String,
    /// RFC 6238 shared secret (base32) for sites with 2FA. Stored
    /// DPAPI-encrypted in `profile.json` like the proxy password; empty = none.
    #[serde(default)]
    pub totp_secret: String,
    pub created_at: String,
}

/// Which randomisation layers are active. Sites that compare canvas renders
/// across two of our profiles with *different* seeds still see different output,
/// which is the point; these switches exist for debugging a broken login.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Noise {
    pub canvas: bool,
    pub audio: bool,
    pub webgl: bool,
    pub fonts: bool,
}

impl Default for Noise {
    fn default() -> Self {
        Noise { canvas: true, audio: true, webgl: true, fonts: true }
    }
}

const TZ_LOCALES: &[(&str, &str, &[&str])] = &[
    ("Europe/Moscow", "ru-RU", &["ru-RU", "ru", "en-US", "en"]),
    ("Europe/Berlin", "de-DE", &["de-DE", "de", "en-US", "en"]),
    ("Europe/London", "en-GB", &["en-GB", "en-US", "en"]),
    ("America/New_York", "en-US", &["en-US", "en"]),
    ("Asia/Tokyo", "ja-JP", &["ja-JP", "ja", "en-US", "en"]),
    ("Europe/Paris", "fr-FR", &["fr-FR", "fr", "en-US", "en"]),
    ("Asia/Almaty", "ru-KZ", &["ru-KZ", "ru", "kk", "en-US"]),
];

const FONT_POOL: &[&str] = &[
    "Arial", "Calibri", "Cambria", "Candara", "Comic Sans MS", "Consolas", "Constantia",
    "Corbel", "Courier New", "Georgia", "Impact", "Lucida Console", "Lucida Sans Unicode",
    "Malgun Gothic", "Microsoft Sans Serif", "Palatino Linotype", "Segoe UI", "Tahoma",
    "Times New Roman", "Trebuchet MS", "Verdana", "Wingdings",
];

/// The (language, languages) pair that matches a timezone, so a timezone edit
/// cannot leave the profile with a mismatched locale (a top-three tell).
pub fn locale_for(tz: &str) -> Option<(&'static str, &'static [&'static str])> {
    TZ_LOCALES.iter().find(|(z, _, _)| *z == tz).map(|(_, lang, langs)| (*lang, *langs))
}

/// Country code -> (language, languages). Used when a proxy's exit country is
/// known but its timezone is not one of the curated pairs; a profile whose exit
/// is in Germany must not report en-US.
const COUNTRY_LOCALES: &[(&str, &str, &[&str])] = &[
    ("RU", "ru-RU", &["ru-RU", "ru", "en-US", "en"]),
    ("KZ", "ru-KZ", &["ru-KZ", "ru", "kk", "en-US"]),
    ("BY", "ru-BY", &["ru-BY", "ru", "en-US"]),
    ("UA", "uk-UA", &["uk-UA", "uk", "ru", "en-US"]),
    ("DE", "de-DE", &["de-DE", "de", "en-US", "en"]),
    ("AT", "de-AT", &["de-AT", "de", "en-US"]),
    ("CH", "de-CH", &["de-CH", "de", "fr", "en-US"]),
    ("NL", "nl-NL", &["nl-NL", "nl", "en-US"]),
    ("GB", "en-GB", &["en-GB", "en-US", "en"]),
    ("IE", "en-IE", &["en-IE", "en-GB", "en"]),
    ("US", "en-US", &["en-US", "en"]),
    ("CA", "en-CA", &["en-CA", "en-US", "fr-CA"]),
    ("FR", "fr-FR", &["fr-FR", "fr", "en-US"]),
    ("BE", "fr-BE", &["fr-BE", "fr", "nl-BE", "en-US"]),
    ("ES", "es-ES", &["es-ES", "es", "en-US"]),
    ("IT", "it-IT", &["it-IT", "it", "en-US"]),
    ("PL", "pl-PL", &["pl-PL", "pl", "en-US"]),
    ("TR", "tr-TR", &["tr-TR", "tr", "en-US"]),
    ("SE", "sv-SE", &["sv-SE", "sv", "en-US"]),
    ("NO", "nb-NO", &["nb-NO", "nb", "en-US"]),
    ("DK", "da-DK", &["da-DK", "da", "en-US"]),
    ("FI", "fi-FI", &["fi-FI", "fi", "sv-FI", "en-US"]),
    ("JP", "ja-JP", &["ja-JP", "ja", "en-US"]),
    ("CN", "zh-CN", &["zh-CN", "zh", "en-US"]),
    ("HK", "zh-HK", &["zh-HK", "zh", "en-US"]),
    ("KR", "ko-KR", &["ko-KR", "ko", "en-US"]),
    ("IN", "en-IN", &["en-IN", "en-GB", "hi-IN"]),
    ("BR", "pt-BR", &["pt-BR", "pt", "en-US"]),
    ("PT", "pt-PT", &["pt-PT", "pt", "en-US"]),
    ("MX", "es-MX", &["es-MX", "es", "en-US"]),
    ("AR", "es-AR", &["es-AR", "es", "en-US"]),
    ("AE", "ar-AE", &["ar-AE", "ar", "en-US"]),
    ("IL", "he-IL", &["he-IL", "he", "en-US"]),
    ("ZA", "en-ZA", &["en-ZA", "en-GB"]),
    ("AU", "en-AU", &["en-AU", "en-GB", "en-US"]),
    ("SG", "en-SG", &["en-SG", "en-GB", "zh-CN"]),
    ("ID", "id-ID", &["id-ID", "id", "en-US"]),
    ("VN", "vi-VN", &["vi-VN", "vi", "en-US"]),
    ("TH", "th-TH", &["th-TH", "th", "en-US"]),
    ("CZ", "cs-CZ", &["cs-CZ", "cs", "en-US"]),
    ("HU", "hu-HU", &["hu-HU", "hu", "en-US"]),
    ("RO", "ro-RO", &["ro-RO", "ro", "en-US"]),
    ("GR", "el-GR", &["el-GR", "el", "en-US"]),
];

/// Locale for a proxy exit: country first (a proxy may exit in a country whose
/// timezone we have no curated pair for), then the timezone, then en-US.
pub fn locale_for_geo(country: Option<&str>, tz: &str) -> (String, Vec<String>) {
    if let Some((lang, langs)) = locale_for(tz) {
        return (lang.to_string(), langs.iter().map(|s| s.to_string()).collect());
    }
    if let Some(cc) = country.map(str::trim).filter(|c| c.len() == 2) {
        let cc = cc.to_ascii_uppercase();
        if let Some((_, lang, langs)) = COUNTRY_LOCALES.iter().find(|(c, _, _)| *c == cc) {
            return (lang.to_string(), langs.iter().map(|s| s.to_string()).collect());
        }
    }
    ("en-US".into(), vec!["en-US".into(), "en".into()])
}

/// Country code -> IANA timezone, used when a proxy check measured a country but
/// no clock. Mirrors COUNTRY_LOCALES so the clock and the locale never end up
/// from two different places.
const COUNTRY_TIMEZONES: &[(&str, &str)] = &[
    ("RU", "Europe/Moscow"),
    ("KZ", "Asia/Almaty"),
    ("BY", "Europe/Minsk"),
    ("UA", "Europe/Kyiv"),
    ("DE", "Europe/Berlin"),
    ("AT", "Europe/Vienna"),
    ("CH", "Europe/Zurich"),
    ("NL", "Europe/Amsterdam"),
    ("GB", "Europe/London"),
    ("IE", "Europe/Dublin"),
    ("US", "America/New_York"),
    ("CA", "America/Toronto"),
    ("FR", "Europe/Paris"),
    ("BE", "Europe/Brussels"),
    ("ES", "Europe/Madrid"),
    ("IT", "Europe/Rome"),
    ("PL", "Europe/Warsaw"),
    ("TR", "Europe/Istanbul"),
    ("SE", "Europe/Stockholm"),
    ("NO", "Europe/Oslo"),
    ("DK", "Europe/Copenhagen"),
    ("FI", "Europe/Helsinki"),
    ("JP", "Asia/Tokyo"),
    ("CN", "Asia/Shanghai"),
    ("HK", "Asia/Hong_Kong"),
    ("KR", "Asia/Seoul"),
    ("IN", "Asia/Kolkata"),
    ("BR", "America/Sao_Paulo"),
    ("PT", "Europe/Lisbon"),
    ("MX", "America/Mexico_City"),
    ("AR", "America/Argentina/Buenos_Aires"),
    ("AE", "Asia/Dubai"),
    ("IL", "Asia/Jerusalem"),
    ("ZA", "Africa/Johannesburg"),
    ("AU", "Australia/Sydney"),
    ("SG", "Asia/Singapore"),
    ("ID", "Asia/Jakarta"),
    ("VN", "Asia/Ho_Chi_Minh"),
    ("TH", "Asia/Bangkok"),
    ("CZ", "Europe/Prague"),
    ("HU", "Europe/Budapest"),
    ("RO", "Europe/Bucharest"),
    ("GR", "Europe/Athens"),
];

pub fn timezone_for_geo(country: Option<&str>) -> Option<String> {
    let cc = country.map(str::trim).filter(|c| c.len() == 2)?.to_ascii_uppercase();
    COUNTRY_TIMEZONES
        .iter()
        .find(|(c, _)| *c == cc)
        .map(|(_, tz)| tz.to_string())
}

/// Accept-list that pairs with one BCP-47 tag. Reuses the curated table so a
/// manual `language` edit cannot leave `navigator.languages` disagreeing with
/// `navigator.language` — a mismatch detectors read as automation.
pub fn languages_for_lang(lang: &str) -> Vec<String> {
    if let Some((_, _, langs)) = COUNTRY_LOCALES.iter().find(|(_, l, _)| *l == lang) {
        return langs.iter().map(|s| s.to_string()).collect();
    }
    let primary = lang.split('-').next().unwrap_or(lang);
    let mut out: Vec<String> = vec![lang.to_string()];
    if primary != lang {
        out.push(primary.to_string());
    }
    if primary != "en-US" && primary != "en" {
        out.push("en-US".to_string());
    }
    out
}

pub(crate) fn hash_str(s: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
}

fn parse_u32(v: &str, lo: u32, hi: u32, what: &str) -> Result<u32, String> {
    let n = v.parse::<u32>().map_err(|_| format!("{what} must be a number"))?;
    if n < lo || n > hi {
        return Err(format!("{what} must be between {lo} and {hi}"));
    }
    Ok(n)
}

/// `1920x1080` or `1920x1080@1.25`. Available area defaults to the screen minus
/// a taskbar, because "avail == screen" is itself a tell on desktop Chrome.
fn parse_screen(v: &str) -> Result<Screen, String> {
    let (geom, ratio) = match v.split_once('@') {
        Some((g, r)) => (g, Some(r)),
        None => (v, None),
    };
    let (w, h) = geom.split_once(['x', 'X']).ok_or("screen needs WIDTHxHEIGHT[@ratio]")?;
    let width = parse_u32(w.trim(), 800, 7680, "screen width")?;
    let height = parse_u32(h.trim(), 600, 4320, "screen height")?;
    let pixel_ratio = match ratio {
        Some(r) => {
            let f = r.trim().parse::<f64>().map_err(|_| "pixel ratio must be a number")?;
            if !(1.0..=3.0).contains(&f) {
                return Err("pixel ratio must be between 1 and 3".into());
            }
            f
        }
        None => 1.0,
    };
    let taskbar = 48 * (pixel_ratio as u32).max(1);
    Ok(Screen {
        width,
        height,
        avail_width: width,
        avail_height: height.saturating_sub(taskbar),
        color_depth: 24,
        pixel_ratio,
    })
}

pub fn slug(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
        .collect();
    // Ids become directory names; keep them short enough for any filesystem
    // component (and for the old 128-char cap), at a byte boundary (ASCII) and
    // without a trailing dash.
    let s = s.trim_matches('-');
    let s = if s.len() > 80 { &s[..80] } else { s };
    let s = s.trim_end_matches('-');
    if s.is_empty() {
        "profile".into()
    } else {
        s.to_string()
    }
}

/// A version string a real Chrome can print: at least three numeric
/// components. A bare major and the synthetic `159.0.0.0` are not one.
pub fn is_full_version(v: &str) -> bool {
    v.split('.').filter(|p| p.parse::<u64>().is_ok()).count() >= 3
}

/// The one place that builds the UA a profile claims. `navigator.userAgent` and
/// `uaData` are derived from it elsewhere, so a version edit must go through
/// here or the two disagree — which is the loudest possible tell.
pub fn user_agent_for(full: &str) -> String {
    format!(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{full} Safari/537.36"
    )
}

/// Everything a profile's seed decides about the machine it pretends to be.
/// Drawn in one fixed order so `generate` and `seed` replay identically — the
/// order *is* the contract, do not shuffle it.
pub(crate) struct Surfaces {
    pub(crate) tz: &'static str,
    pub(crate) lang: &'static str,
    pub(crate) langs: &'static [&'static str],
    pub(crate) screen: Screen,
    pub(crate) webgl: Webgl,
    pub(crate) cores: u32,
    pub(crate) mem: u32,
    /// Touchscreen laptops report 10 points; a desktop reports 0. This must be
    /// drawn with the screen, or a touchscreen panel appears on a desktop box.
    pub(crate) touch: u32,
    pub(crate) fonts: Vec<String>,
}

fn draw_surfaces(rng: &mut Rng) -> Surfaces {
    let (tz, lang, langs) = *rng.pick(TZ_LOCALES);
    // Screen, cores, memory and GPU are drawn as ONE row: picking them apart
    // produced boxes nobody owns ("24 cores, 8 GB, GTX 1060"), which is exactly
    // the contradiction a detector scores. See `devices.rs`.
    let device = *rng.pick(crate::devices::DEVICES);
    let (sw, sh, dpr) = device.screen;
    let (gpu_vendor, gpu_renderer) = device.gpu;
    let (cores, mem) = (device.cores, device.mem);
    let touch = if device.touch { 10 } else { 0 };
    // Taskbar takes roughly 40-48px on Windows 11 at 100%.
    let taskbar = 48 * (dpr as u32).max(1);

    let mut fonts: Vec<String> = FONT_POOL.iter().map(|s| s.to_string()).collect();
    // Randomly drop a few so profiles differ in font list, but keep the core set.
    fonts.retain(|f| {
        !matches!(f.as_str(), "Constantia" | "Corbel" | "Wingdings") || rng.next_u64() % 3 != 0
    });

    Surfaces {
        tz,
        lang,
        langs,
        screen: Screen {
            width: sw,
            height: sh,
            avail_width: sw,
            avail_height: sh - taskbar,
            color_depth: 24,
            pixel_ratio: dpr,
        },
        webgl: Webgl {
            vendor: gpu_vendor.to_string(),
            renderer: gpu_renderer.to_string(),
        },
        cores,
        mem,
        touch,
        fonts,
    }
}

impl Profile {
    /// Like `generate`, but for an explicit id: every seeded surface (and the
    /// seed itself) derives from `id`, while the display name stays `name`.
    /// Importers use this after de-duplicating ids, so two profiles with the
    /// same display name do not share one fingerprint.
    pub fn generate_with_id(id: &str, name: &str, chrome_version: &str) -> Self {
        let mut p = Profile::generate(id, chrome_version);
        p.id = id.to_string();
        p.name = name.to_string();
        p
    }

    pub fn generate(name: &str, chrome_version: &str) -> Self {
        let id = slug(name);
        let seed = hash_str(&format!("{id}:{}", chrome_version));
        let mut rng = Rng::new(seed);
        let s = draw_surfaces(&mut rng);
        let (tz, lang, langs) = (s.tz, s.lang, s.langs);
        let screen = s.screen;
        let webgl = s.webgl;
        let (cores, mem) = (s.cores, s.mem);
        let touch = s.touch;
        let fonts = s.fonts;

        let major = chrome_version
            .split('.')
            .next()
            .unwrap_or("159")
            .to_string();
        // `Chrome/159.0.0.0` is a known synthetic marker: real Chrome ships a full
        // build number. Take the binary's real version when the hint has one, and
        // only synthesize a plausible build when all we know is the major.
        let full = if is_full_version(chrome_version) {
            chrome_version.to_string()
        } else {
            let build = 6000 + rng.next_u64() % 2000;
            let patch = rng.next_u64() % 200;
            format!("{major}.0.{build}.{patch}")
        };
        let user_agent = user_agent_for(&full);

        Profile {
            id,
            name: name.to_string(),
            tags: Vec::new(),
            group: String::new(),
            note: String::new(),
            seed,
            chrome_version: full.clone(),
            user_agent,
            ua_platform_version: "15.0.0".into(),
            platform: "Win32".into(),
            language: lang.to_string(),
            languages: langs.iter().map(|s| s.to_string()).collect(),
            timezone: tz.to_string(),
            screen,
            hardware_concurrency: cores,
            device_memory: mem,
            max_touch_points: touch,
            webgl,
            fonts,
            proxy: None,
            proxy_id: None,
            noise: Noise::default(),
            dolphin: Some(crate::dolphin::Dolphin::default()),
            extra_urls: Vec::new(),
            extensions: Vec::new(),
            start_url: "about:blank".into(),
            totp_secret: String::new(),
            created_at: crate::proxies::now().to_string(),
        }
    }

    /// Re-point the version-baked surfaces at another *real* build, in place.
    /// Only `chrome_version` and the UA move: the seed keeps its value, so the
    /// screen, fonts and WebGL identity of the profile stay what they were.
    pub(crate) fn set_chrome_version(&mut self, full: &str) {
        self.chrome_version = full.to_string();
        self.user_agent = user_agent_for(full);
    }

    /// The device surfaces this profile was born with — what "auto" means.
    /// Replays the stored seed, not `(id, chrome_version)`: `set_chrome_version`
    /// repoints the version after an engine update but must never rotate the
    /// machine identity out from under the cookies.
    pub(crate) fn born(&self) -> Surfaces {
        draw_surfaces(&mut Rng::new(self.seed))
    }

    /// Undo every manual device override by re-deriving the hardware surfaces
    /// from the seed. Geo (timezone/locale) is left alone: it belongs to the
    /// proxy, not the seed.
    /// JSON safe to hand to a UI, API client or log: the fingerprint seed,
    /// TOTP seed and inline proxy credentials are omitted or replaced.
    /// `serde_json::Value` rather than a second struct so a new field can never
    /// be silently dropped from exports.
    pub fn redacted_json(&self) -> serde_json::Value {
        let mut v = serde_json::to_value(self).unwrap_or_default();
        if let Some(obj) = v.as_object_mut() {
            let has_totp = !self.totp_secret.is_empty();
            obj.remove("seed");
            obj.insert("totp_secret".into(), serde_json::Value::String(String::new()));
            obj.insert("totp".into(), serde_json::Value::Bool(has_totp));
            if let Some(proxy) = self.proxy.as_ref() {
                if let Some(po) = obj.get_mut("proxy").and_then(|x| x.as_object_mut()) {
                    po.insert("url".into(), serde_json::Value::String(proxy.to_string()));
                }
            }
            // Always present in redacted view so the UI never sees legacy gaps;
            // pasted cookies never leave the backend.
            let dx = self.dx();
            let mut dv = serde_json::to_value(dx.redacted()).unwrap_or_default();
            if let Some(m) = dv.as_object_mut() {
                m.insert("cookies_set".into(), serde_json::Value::Bool(!dx.cookies.trim().is_empty()));
            }
            obj.insert("dolphin".into(), dv);
        }
        v
    }

    /// Effective Dolphin editor settings: explicit block or legacy defaults.
    pub fn dx(&self) -> crate::dolphin::Dolphin {
        self.dolphin.clone().unwrap_or_else(|| crate::dolphin::Dolphin::for_profile(self))
    }

    pub fn reset_device_fingerprint(&mut self) {
        let fresh = self.born();
        self.screen = fresh.screen;
        self.hardware_concurrency = fresh.cores;
        self.device_memory = fresh.mem;
        self.max_touch_points = fresh.touch;
        self.webgl = fresh.webgl;
        self.fonts = fresh.fonts;
        if let Some(d) = self.dolphin.as_mut() {
            d.screen_mode = "auto".into();
            d.cpu_mode = "auto".into();
            d.memory_mode = "auto".into();
            d.webgl_info = "auto".into();
            d.fonts_mode = "auto".into();
        }
    }

    /// True when a device surface no longer matches what the seed would produce,
    /// i.e. the operator pinned something by hand.
    pub fn device_overridden(&self) -> bool {
        let fresh = self.born();
        self.screen != fresh.screen
            || self.hardware_concurrency != fresh.cores
            || self.device_memory != fresh.mem
            || self.max_touch_points != fresh.touch
            || self.webgl != fresh.webgl
            || self.fonts != fresh.fonts
    }


    pub fn user_data_dir(&self, root: &PathBuf) -> PathBuf {
        root.join("profiles").join(&self.id).join("chrome")
    }

    /// The proxy this launch must use: library record first, inline URL second.
    pub fn effective_proxy(&self, root: &std::path::Path) -> Option<Proxy> {
        if let Some(id) = &self.proxy_id {
            if let Some(spec) = crate::proxies::get(root, id) {
                return Some(Proxy { url: spec.url() });
            }
        }
        self.proxy.clone()
    }

    /// True when a proxy id points at a record that no longer exists, which the
    /// UI shows as "missing proxy" instead of silently going direct.
    pub fn proxy_dangling(&self, root: &std::path::Path) -> bool {
        self.proxy_id
            .as_ref()
            .is_some_and(|id| crate::proxies::get(root, id).is_none())
    }

    /// The one place that knows how a field name maps onto the profile, so the
    /// CLI and the GUI cannot drift apart. Empty string clears optional fields.
    pub fn apply_field(&mut self, field: &str, value: &str) -> Result<(), String> {
        let v = value.trim();
        match field {
            "proxy" => {
                // Same one-fact rule in the other direction: a raw URL replaces
                // the saved proxy rather than sitting next to it. A URL that does
                // not parse is refused here: accepted, it would later be dropped
                // from the argv and launch the browser direct.
                if v.is_empty() || v == "none" {
                    self.proxy = None;
                } else {
                    // Stored normalised (`scheme://user:pass@host:port`): that
                    // is the shape Proxy::parts and password encryption expect.
                    let url = crate::proxies::normalize_url(v)
                        .map_err(|e| format!("invalid proxy: {e}"))?;
                    self.proxy = Some(Proxy { url });
                }
                self.proxy_id = None;
            }
            "proxy_id" => {
                // proxy_id and proxy are two ways to say one thing. Whichever is
                // written last wins, and "none"/"" must actually mean direct —
                // otherwise clearing the pick leaves the old inline URL live and
                // the UI says "Direct" while traffic still leaves via the proxy.
                self.proxy_id = if v.is_empty() || v == "none" || v == "__inline" {
                    None
                } else {
                    Some(v.to_string())
                };
                if v != "__inline" {
                    self.proxy = None;
                }
            }
            "language" => {
                if v.is_empty() || v == "auto" {
                    let born = self.born();
                    self.language = born.lang.to_string();
                    self.languages = born.langs.iter().map(|s| s.to_string()).collect();
                } else {
                    self.language = v.to_string();
                    self.languages = languages_for_lang(&self.language);
                }
                if let Some(d) = self.dolphin.as_mut() {
                    d.language_mode = if v.is_empty() || v == "auto" { "auto".into() } else { "manual".into() };
                }
            }
            "start_url" => self.start_url = v.to_string(),
            "extra_urls" => {
                self.extra_urls = v
                    .split(['\n', ','])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            }
            "timezone" => {
                // "auto" hands geo back to the seed: the timezone it was born
                // with and the matching locale list (a proxy-aligned geo is an
                // override, this undoes it).
                if v == "auto" {
                    let born = self.born();
                    self.timezone = born.tz.to_string();
                    self.language = born.lang.to_string();
                    self.languages = born.langs.iter().map(|s| s.to_string()).collect();
                    if let Some(d) = self.dolphin.as_mut() { d.timezone_mode = "auto".into(); d.language_mode = "auto".into(); }
                    return Ok(());
                }
                // Timezone and locale are one fact on the wire: a Moscow clock
                // with a Kazakh locale is exactly the mismatch a detector hunts.
                // `set timezone` moves both; an explicit locale edit can still
                // override it afterwards.
                if v.is_empty() || v.len() > 64 || !v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'+' | b'-')) {
                    return Err(format!("invalid timezone: {v:?}"));
                }
                self.timezone = v.to_string();
                let langs = self.languages.clone();
                let auto = langs.is_empty() || langs[0] == self.language;
                let (lang, list) = locale_for_geo(None, v);
                if auto {
                    self.language = lang;
                    self.languages = list;
                }
                if let Some(d) = self.dolphin.as_mut() { d.timezone_mode = "manual".into(); }
            }
            "name" => self.name = v.to_string(),
            "group" => self.group = v.to_string(),
            "note" => self.note = v.to_string(),
            "tags" => {
                self.tags = v
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            }
            "noise" => {
                // "auto" restores the default (every surface on).
                if v == "auto" {
                    self.noise = Noise::default();
                    if let Some(d) = self.dolphin.as_mut() { d.canvas = "noise".into(); d.audio = "noise".into(); d.webgl = "noise".into(); }
                    return Ok(());
                }
                // "canvas,audio" enables exactly those; "none" disables all.
                self.noise = Noise {
                    canvas: false,
                    audio: false,
                    webgl: false,
                    fonts: false,
                };
                if v != "none" {
                    for part in v.split(',') {
                        match part.trim() {
                            "canvas" => self.noise.canvas = true,
                            "audio" => self.noise.audio = true,
                            "webgl" => self.noise.webgl = true,
                            "fonts" => self.noise.fonts = true,
                            // Kept as a no-op so old profiles/imports that list
                            // "rects" still parse without failing.
                            "rects" => {}
                            "" => {}
                            other => return Err(format!("unknown noise surface: {other}")),
                        }
                    }
                }
                if let Some(d) = self.dolphin.as_mut() {
                    d.canvas = if self.noise.canvas { "noise" } else { "real" }.into();
                    d.audio = if self.noise.audio { "noise" } else { "real" }.into();
                    d.webgl = if self.noise.webgl { "noise" } else { "real" }.into();
                }
            }
            // Manual fingerprint overrides. Dolphin lets an operator pin any
            // single surface; the values are plain strings so the UI needs no
            // schema, and every setter validates rather than storing nonsense.
            // "auto" hands the surface back to the seed.
            "screen" => {
                self.screen = if v == "auto" { self.born().screen } else { parse_screen(v)? };
                if let Some(d) = self.dolphin.as_mut() { d.screen_mode = if v == "auto" { "auto".into() } else { "manual".into() }; }
            }
            "hw" => {
                self.hardware_concurrency = if v == "auto" {
                    self.born().cores
                } else {
                    parse_u32(v, 1, 128, "cores")?
                };
                if let Some(d) = self.dolphin.as_mut() { d.cpu_mode = if v == "auto" { "auto".into() } else { "manual".into() }; }
            }
            "mem" => {
                self.device_memory = if v == "auto" {
                    self.born().mem
                } else {
                    parse_u32(v, 1, 512, "device memory")?
                };
                if let Some(d) = self.dolphin.as_mut() { d.memory_mode = if v == "auto" { "auto".into() } else { "manual".into() }; }
            }
            "webgl" => {
                if v == "auto" {
                    self.webgl = self.born().webgl;
                } else {
                    let (vendor, renderer) = v
                        .split_once('|')
                        .ok_or("webgl needs \"vendor|renderer\" or \"auto\"")?;
                    if vendor.trim().is_empty() || renderer.trim().is_empty() {
                        return Err("webgl vendor and renderer cannot be empty".into());
                    }
                    self.webgl = Webgl {
                        vendor: vendor.trim().to_string(),
                        renderer: renderer.trim().to_string(),
                    };
                }
                if let Some(d) = self.dolphin.as_mut() { d.webgl_info = if v == "auto" { "auto".into() } else { "manual".into() }; }
            }
            "totp" => {
                self.totp_secret = crate::totp::normalize(v)?.unwrap_or_default();
            }
            "dolphin" => {
                let d: crate::dolphin::Dolphin = serde_json::from_str(v)
                    .map_err(|e| format!("invalid dolphin settings: {e}"))?;
                d.apply(self)?;
            }
            "fonts" => {
                if v.is_empty() || v == "auto" {
                    self.fonts = self.born().fonts;
                    if let Some(d) = self.dolphin.as_mut() { d.fonts_mode = "auto".into(); }
                } else {
                    self.fonts = v
                        .split([',', ';', '\n'])
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect();
                    if let Some(d) = self.dolphin.as_mut() { d.fonts_mode = "manual".into(); }
                }
            }
            // Editor sub-fields that are plain profile values: `dolphin.<key>`
            // sets the Dolphin block on a fresh copy, validates and writes back.
            other if other.starts_with("dolphin.") => {
                let key = &other["dolphin.".len()..];
                let v_trim = v;
                let mut d = self.dx();
                let mut v = serde_json::to_value(&d).map_err(|e| e.to_string())?;
                let obj = v.as_object_mut().ok_or("dolphin settings")?;
                let slot = obj.get_mut(key).ok_or_else(|| format!("unknown dolphin field: {key}"))?;
                if slot.is_boolean() { *slot = serde_json::Value::Bool(matches!(v_trim, "1" | "true" | "on" | "yes")); }
                else if slot.is_u64() { *slot = serde_json::json!(v_trim.parse::<u64>().map_err(|_| format!("{key} must be a number"))?); }
                else if slot.is_i64() { *slot = serde_json::Value::Null; }
                else if slot.is_f64() { *slot = if v_trim.is_empty() { serde_json::Value::Null } else { serde_json::json!(v_trim.parse::<f64>().map_err(|_| format!("{key} must be a number"))?) }; }
                else if slot.is_null() { *slot = if v_trim.is_empty() { serde_json::Value::Null } else { serde_json::json!(v_trim.parse::<f64>().map_err(|_| format!("{key} must be a number"))?) }; }
                else { *slot = serde_json::Value::String(v_trim.to_string()); }
                d = serde_json::from_value(v).map_err(|e| e.to_string())?;
                d.apply(self)?;
            }
            other => {
                return Err(format!(
                    "unknown field: {other} (proxy|proxy_id|start_url|extra_urls|timezone|name|group|note|tags|noise|screen|hw|mem|webgl|totp)"
                ))
            }
        }
        Ok(())
    }
}

/// Static pick-lists for the GUI's profile form: curated timezone/locale pairs
/// and the device table, in `DEVICES` order, with readable labels. Pure data —
/// the GUI would otherwise have to duplicate both tables in JS.
pub fn ui_presets() -> serde_json::Value {
    fn gpu_short(renderer: &str) -> String {
        // "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 SUPER (0x000021C4) ... , D3D11)"
        // -> "GeForce GTX 1660 SUPER"; anything unexpected falls back to the
        // renderer as-is rather than guessing.
        let inner = renderer.strip_prefix("ANGLE (").and_then(|s| s.split_once(',')).map(|(_, r)| r.trim());
        let Some(mut name) = inner else {
            return renderer.to_string();
        };
        if let Some((head, _)) = name.rsplit_once(" (0x0000") {
            name = head;
        }
        name.strip_prefix("NVIDIA ").unwrap_or(name).to_string()
    }
    let timezones: Vec<serde_json::Value> = TZ_LOCALES
        .iter()
        .map(|(tz, lang, _)| serde_json::json!({ "tz": tz, "language": lang }))
        .collect();
    let mut seen = std::collections::HashSet::new();
    let mut devices = Vec::new();
    for d in crate::devices::DEVICES {
        let (w, h, dpr) = d.screen;
        // 1x is the common desktop case: show it as a plain resolution, only
        // print the ratio when it is not 1.
        let screen = if dpr == 1.0 { format!("{w}x{h}") } else { format!("{w}x{h}@{dpr}") };
        let webgl = format!("{}|{}", d.gpu.0, d.gpu.1);
        if !seen.insert((screen.clone(), d.cores, d.mem, webgl.clone())) {
            continue;
        }
        let screen_label = if dpr == 1.0 { format!("{w}x{h}") } else { format!("{w}x{h} @{dpr}x") };
        let label = format!(
            "{screen_label} · {} cores · {} GB · {}",
            d.cores,
            d.mem,
            gpu_short(d.gpu.1)
        );
        devices.push(serde_json::json!({
            "screen": screen,
            "hw": d.cores.to_string(),
            "mem": d.mem.to_string(),
            "webgl": webgl,
            "label": label,
        }));
    }
    serde_json::json!({ "timezones": timezones, "devices": devices })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_across_runs() {
        let a = Profile::generate("alpha", "159.0.0.0");
        let b = Profile::generate("alpha", "159.0.0.0");
        assert_eq!(a.seed, b.seed);
        assert_eq!(a.user_agent, b.user_agent);
        // No synthetic `.0.0.0` build: real Chrome always sends four parts.
        let build = a.user_agent.split("Chrome/").nth(1).unwrap().split(' ').next().unwrap();
        assert_eq!(build.split('.').count(), 4, "{}", a.user_agent);
        assert_eq!(a.screen, b.screen);
        assert_eq!(a.webgl, b.webgl);
    }

    /// The point of `devices.rs`: the four device surfaces must describe one
    /// real box. A profile with integrated graphics and a 64 GB workstation, or
    /// a touchscreen count that disagrees with the panel, is a detector's easiest
    /// win.
    #[test]
    fn hardware_surfaces_are_correlated() {
        for name in ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"] {
            let p = Profile::generate(name, "159.0.7204.169");
            let integrated = p.webgl.renderer.contains("UHD") || p.webgl.renderer.contains("Iris");
            if integrated {
                assert!(p.device_memory <= 16, "{name}: integrated GPU with {} GB", p.device_memory);
                assert!(p.hardware_concurrency <= 8, "{name}: integrated GPU with {} cores", p.hardware_concurrency);
            }
            if p.hardware_concurrency <= 2 {
                assert!(p.device_memory <= 8, "{name}: {} cores with {} GB", p.hardware_concurrency, p.device_memory);
            }
            // Touch points and the panel are drawn together.
            assert!(p.max_touch_points == 0 || p.max_touch_points == 10);
            assert!(p.webgl.renderer.contains("(0x0000"), "{name}: renderer without PCI id");
        }
    }

    #[test]
    fn different_names_differ() {
        let a = Profile::generate("alpha", "159.0.0.0");
        let b = Profile::generate("beta", "159.0.0.0");
        assert_ne!(a.seed, b.seed);
    }

    /// A manual override is what Dolphin calls "custom fingerprint"; it must
    /// land on exactly one field and reject nonsense instead of storing it.
    /// A timezone edit must drag the locale with it; a Moscow clock with a
    /// Kazakh accept-list is a top-three fingerprint tell.
    #[test]
    fn timezone_edit_realigns_locale() {
        let mut p = Profile::generate("alpha", "159.0.0.0");
        p.apply_field("timezone", "Europe/Moscow").unwrap();
        assert_eq!(p.timezone, "Europe/Moscow");
        assert_eq!(p.language, "ru-RU");
        assert_eq!(p.languages[0], "ru-RU");
    }

    /// ...but a locale the operator picked by hand is not theirs to overwrite.
    #[test]
    fn timezone_edit_keeps_a_manual_locale() {
        let mut p = Profile::generate("alpha", "159.0.0.0");
        p.apply_field("language", "de-DE").unwrap();
        p.apply_field("timezone", "Europe/Berlin").unwrap();
        assert_eq!(p.language, "de-DE");
    }

    /// A timezone lands in the command line and the CDP emulation call, so a
    /// path-traversal or control-character value has to be refused at the edit.
    #[test]
    fn timezone_edit_rejects_garbage() {
        let mut p = Profile::generate("alpha", "159.0.0.0");
        let before = p.timezone.clone();
        for bad in ["../../etc/passwd", "", "Europe/Moscow; rm -rf /", "Europe/ Moscow", "a\nb"] {
            assert!(p.apply_field("timezone", bad).is_err(), "accepted {bad:?}");
        }
        assert_eq!(p.timezone, before);
        p.apply_field("timezone", "America/Argentina/Buenos_Aires").unwrap();
        assert_eq!(p.timezone, "America/Argentina/Buenos_Aires");
        assert_eq!(p.timezone, "America/Argentina/Buenos_Aires");
    }

    /// "auto" for timezone means the seed's geo: the timezone it was born with
    /// and the matching locale list, not a fresh draw and not the last override.
    #[test]
    fn timezone_auto_restores_seed_geo() {
        let mut p = Profile::generate("alpha", "159.0.0.0");
        let fresh = Profile::generate("alpha", "159.0.0.0");
        let other = ["Europe/Moscow", "Asia/Tokyo", "America/New_York", "Europe/Berlin"]
            .into_iter()
            .find(|z| *z != fresh.timezone)
            .unwrap();
        p.apply_field("language", "de-DE").unwrap();
        p.apply_field("timezone", other).unwrap();
        p.apply_field("timezone", "auto").unwrap();
        assert_eq!(p.timezone, fresh.timezone);
        assert_eq!(p.language, fresh.language);
        assert_eq!(p.languages, fresh.languages);
    }

    /// "auto" for noise restores the default (all surfaces on); "none" still
    /// disables everything.
    #[test]
    fn noise_auto_resets_to_default() {
        let mut p = Profile::generate("alpha", "159.0.0.0");
        p.apply_field("noise", "canvas,audio").unwrap();
        assert!(!p.noise.webgl && p.noise.canvas && p.noise.audio);
        p.apply_field("noise", "auto").unwrap();
        assert_eq!(p.noise, Noise::default());
        p.apply_field("noise", "none").unwrap();
        assert!(!p.noise.canvas && !p.noise.fonts);
        p.apply_field("noise", "bogus").unwrap_err();
        assert_eq!(p.noise, Noise { canvas: false, audio: false, webgl: false, fonts: false });
    }

    /// A malformed proxy URL must not leak its password through Display, and
    /// must not be accepted into the profile at all (accepted, it would be
    /// silently dropped from the argv and the browser would launch direct).
    #[test]
    fn malformed_proxy_is_redacted_and_refused() {
        let bad = Proxy { url: "http://alice:hunter2@host".into() };
        let shown = bad.to_string();
        assert!(!shown.contains("hunter2") && !shown.contains("alice"), "{shown}");
        assert_eq!(shown, "http://***@host");
        let mut p = Profile::generate("alpha", "159.0.0.0");
        assert!(p.apply_field("proxy", "http://alice:hunter2@host").is_err());
        assert!(p.proxy.is_none());
        assert!(p.apply_field("proxy", "garbage").is_err());
        assert!(p.apply_field("proxy", "http://u:p@1.2.3.4:8080").is_ok());
    }

    /// Panel-style inline proxies (no scheme, colon-separated credentials) are
    /// accepted by the parser, so what gets stored must be the full URL launch
    /// code can actually use — otherwise Chrome silently goes direct.
    #[test]
    fn inline_proxy_formats_are_stored_as_usable_urls() {
        for (input, want) in [
            ("1.2.3.4:8080:alice:secret", "http://alice:secret@1.2.3.4:8080"),
            ("alice:secret@1.2.3.4:8080", "http://alice:secret@1.2.3.4:8080"),
            ("1.2.3.4:8080", "http://1.2.3.4:8080"),
            ("socks5://1.2.3.4:1080", "socks5://1.2.3.4:1080"),
            ("socks5://bob:pw@1.2.3.4:1080", "socks5://bob:pw@1.2.3.4:1080"),
            ("http://u:pa:ss@1.2.3.4:8080", "http://u:pa:ss@1.2.3.4:8080"),
        ] {
            let mut p = Profile::generate("alpha", "159.0.0.0");
            p.apply_field("proxy", input).unwrap_or_else(|e| panic!("{input}: {e}"));
            let url = p.proxy.as_ref().unwrap().url.clone();
            assert_eq!(url, want, "{input}");
            assert!(p.proxy.as_ref().unwrap().parts().is_some(), "{input} stored unusable: {url}");
        }
    }

    /// Values returned to the GUI and HTTP API never carry identity seeds or
    /// inline proxy passwords; the TOTP presence flag remains for the UI.
    #[test]
    fn redacted_json_hides_secrets_but_keeps_flags() {
        let mut p = Profile::generate("alpha", "159.0.0.0");
        p.apply_field("totp", "JBSWY3DPEHPK3PXP").unwrap();
        p.apply_field("proxy", "http://alice:hunter2@198.51.100.9:8080").unwrap();
        let v = p.redacted_json();
        assert!(v.get("seed").is_none());
        assert_eq!(v["totp_secret"], "");
        assert_eq!(v["totp"], true);
        assert_eq!(v["proxy"]["url"], "http://***@198.51.100.9:8080");
        let raw = serde_json::to_string(&v).unwrap();
        assert!(
            !raw.contains("JBSWY3DPEHPK3PXP") && !raw.contains("hunter2") && !raw.contains(&p.seed.to_string()),
            "{raw}"
        );
        // The in-memory profile keeps the real values.
        assert_eq!(p.totp_secret, "JBSWY3DPEHPK3PXP");
    }

    /// navigator.languages must always start with navigator.language.
    #[test]
    fn language_edit_builds_a_matching_accept_list() {
        let mut p = Profile::generate("alpha", "159.0.0.0");
        p.apply_field("language", "ja-JP").unwrap();
        assert_eq!(p.language, "ja-JP");
        assert_eq!(p.languages[0], "ja-JP");
        assert!(p.languages.iter().any(|l| l == "ja"), "primary subtag must be present");
        assert!(p.languages.iter().any(|l| l == "en-US"), "chrome always ships en-US");
    }

    /// Choosing "Direct" must actually clear the tunnel, and choosing a saved
    /// proxy must drop the inline URL — two fields, one fact.
    #[test]
    fn proxy_fields_are_mutually_exclusive() {
        let mut p = Profile::generate("alpha", "159.0.0.0");
        p.apply_field("proxy", "http://u:p@1.2.3.4:8080").unwrap();
        assert!(p.proxy.is_some() && p.proxy_id.is_none());

        p.apply_field("proxy_id", "px-1").unwrap();
        assert_eq!(p.proxy_id.as_deref(), Some("px-1"));
        assert!(p.proxy.is_none(), "saved proxy must drop the inline URL");

        p.apply_field("proxy", "http://u:p@9.9.9.9:1080").unwrap();
        assert!(p.proxy_id.is_none(), "inline must drop the saved proxy");

        p.apply_field("proxy_id", "none").unwrap();
        assert!(p.proxy.is_none() && p.proxy_id.is_none(), "Direct clears both");

        // "__inline" is the UI's "keep the raw URL as it is" sentinel.
        p.apply_field("proxy", "http://u:p@1.2.3.4:8080").unwrap();
        p.apply_field("proxy_id", "__inline").unwrap();
        assert!(p.proxy.is_some(), "__inline must not wipe the inline URL");
        assert!(p.proxy_id.is_none());
    }

    #[test]
    fn manual_overrides_validate() {
        let mut p = Profile::generate("alpha", "159.0.0.0");
        p.apply_field("screen", "1280x720@1.5").unwrap();
        assert_eq!((p.screen.width, p.screen.height, p.screen.pixel_ratio), (1280, 720, 1.5));
        assert!(p.screen.avail_height < p.screen.height, "avail must leave room for a taskbar");
        p.apply_field("hw", "6").unwrap();
        assert_eq!(p.hardware_concurrency, 6);
        p.apply_field("webgl", "Google Inc. (NVIDIA)|ANGLE (NVIDIA, GTX 1050)").unwrap();
        assert_eq!(p.webgl.renderer, "ANGLE (NVIDIA, GTX 1050)");

        assert!(p.apply_field("hw", "0").is_err());
        assert!(p.apply_field("hw", "9000").is_err());
        assert!(p.apply_field("screen", "wide").is_err());
        assert!(p.apply_field("screen", "1280x720@9").is_err());
        assert!(p.apply_field("webgl", "nvidia only").is_err());
        assert!(p.apply_field("bogus", "x").is_err());
    }

    /// A reset must land back on the seed's own values, not on a fresh random
    /// draw, and geo must survive it: timezone follows the proxy, not the seed.
    /// The engine heal is the trap here — it rewrites `chrome_version` while the
    /// stored seed stays put, so replaying `(id, version)` would hand back a
    /// different machine and rotate the identity under the cookies.
    #[test]
    fn device_reset_returns_to_the_seed() {
        let mut p = Profile::generate("alpha", "159.0.0.0");
        let born = (p.screen.clone(), p.hardware_concurrency, p.device_memory, p.webgl.clone());

        p.set_chrome_version("159.0.8154.107");
        assert!(!p.device_overridden(), "an engine update is not a device override");
        p.reset_device_fingerprint();
        assert_eq!((p.screen.clone(), p.hardware_concurrency, p.device_memory, p.webgl.clone()), born);

        p.apply_field("hw", "4").unwrap();
        p.apply_field("screen", "1920x1080@1").unwrap();
        p.apply_field("webgl", "Intel|ANGLE (Intel, UHD 620)").unwrap();
        p.apply_field("timezone", "Europe/Moscow").unwrap();
        assert!(p.device_overridden());

        p.reset_device_fingerprint();
        assert_eq!((p.screen.clone(), p.hardware_concurrency, p.device_memory, p.webgl.clone()), born);
        assert!(!p.device_overridden());
        assert_eq!(p.timezone, "Europe/Moscow", "geo belongs to the proxy, not the seed");

        // "auto" must agree with reset, surface by surface.
        p.apply_field("hw", "12").unwrap();
        p.apply_field("hw", "auto").unwrap();
        p.apply_field("mem", "auto").unwrap();
        p.apply_field("webgl", "auto").unwrap();
        p.apply_field("screen", "auto").unwrap();
        assert_eq!((p.screen.clone(), p.hardware_concurrency, p.device_memory, p.webgl.clone()), born);
    }

    #[test]
    fn ui_presets_shape() {
        let p = ui_presets();
        assert_eq!(p["timezones"].as_array().unwrap().len(), TZ_LOCALES.len());
        assert_eq!(p["timezones"][0]["tz"], "Europe/Moscow");
        assert_eq!(p["timezones"][0]["language"], "ru-RU");
        assert_eq!(p["devices"].as_array().unwrap().len(), crate::devices::DEVICES.len());
        let d = &p["devices"][0];
        assert_eq!(d["screen"], "1920x1080");
        assert_eq!(d["hw"], "8");
        assert_eq!(d["mem"], "16");
        assert_eq!(d["label"], "1920x1080 · 8 cores · 16 GB · GeForce GTX 1660 SUPER");
        assert!(d["webgl"].as_str().unwrap().contains('|'));
    }

    #[test]
    fn proxy_parsing() {
        let p = Proxy { url: "http://u:p@1.2.3.4:8080".into() };
        let (s, h, port, u, pw) = p.parts().unwrap();
        assert_eq!((s.as_str(), h.as_str(), port), ("http", "1.2.3.4", 8080));
        assert_eq!(u.unwrap(), "u");
        assert_eq!(pw.unwrap(), "p");
        assert!(p.needs_relay());
        assert_eq!(p.to_string(), "http://***@1.2.3.4:8080");
        let q = Proxy { url: "socks5://1.2.3.4:1080".into() };
        assert!(!q.needs_relay(), "plain socks5 without creds goes straight to Chrome");
        // socks5h means remote DNS, which Chrome cannot do — it needs the relay.
        assert!(Proxy { url: "socks5h://1.2.3.4:1080".into() }.needs_relay());
        assert!(Proxy { url: "socks5h://u:p@1.2.3.4:1080".into() }.needs_relay());
    }
}
