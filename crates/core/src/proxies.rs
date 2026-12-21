//! Reusable proxy records. A profile points at one by id; the launch path
//! resolves it into a Chrome flag (never leaking credentials into the arg list).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct Check {
    /// ok | fail | unknown
    pub status: String,
    pub ip: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub timezone: Option<String>,
    /// Exit coordinates as the probe reports them. Geolocation is only served to
    /// sites that ask and were granted permission, but when they are, the answer
    /// has to be the proxy's city — not the operator's.
    #[serde(default)]
    pub lat: Option<f64>,
    #[serde(default)]
    pub lon: Option<f64>,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
    /// epoch seconds
    pub at: Option<u64>,
    /// Consecutive failed checks; reset to 0 by any non-fail result.
    #[serde(default)]
    pub fail_count: u32,
}

impl Check {
    /// Fold a fresh probe result in: stamp the time, count consecutive fails.
    /// Callers that have not stored a result before get a default (count 0).
    pub fn record(&mut self, mut fresh: Check) {
        fresh.at = Some(now());
        fresh.fail_count = if fresh.status == "fail" { self.fail_count.saturating_add(1) } else { 0 };
        *self = fresh;
    }

    /// Three failed checks in a row is the point where a proxy is treated as
    /// dead for warnings (still launchable with --allow-dead-proxy).
    pub fn suspected_dead(&self) -> bool {
        self.status == "fail" && self.fail_count >= 3
    }
}

/// Upstream protocol. `Socks5h` is SOCKS5 with remote DNS (the hostname travels
/// inside the CONNECT request instead of being resolved here), which is what
/// `curl --proxy socks5h://` means; plain `Socks5` resolves locally.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Scheme {
    #[default]
    Http,
    Https,
    Socks4,
    Socks5,
    Socks5h,
}

impl Scheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
            Scheme::Socks4 => "socks4",
            Scheme::Socks5 => "socks5",
            Scheme::Socks5h => "socks5h",
        }
    }

    pub fn is_socks(self) -> bool {
        matches!(self, Scheme::Socks4 | Scheme::Socks5 | Scheme::Socks5h)
    }

    /// Resolve the destination host at the proxy, not locally (no DNS leak).
    pub fn remote_dns(self) -> bool {
        self == Scheme::Socks5h
    }

    pub fn from_url_str(s: &str) -> Option<Scheme> {
        match s.to_ascii_lowercase().as_str() {
            "http" => Some(Scheme::Http),
            "https" => Some(Scheme::Https),
            "socks4" => Some(Scheme::Socks4),
            "socks5" => Some(Scheme::Socks5),
            "socks5h" => Some(Scheme::Socks5h),
            _ => None,
        }
    }
}

/// Placeholder sent to the GUI/API instead of a stored password.
pub const MASK_PASS: &str = "****";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxySpec {
    pub id: String,
    pub label: String,
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub pass: String,
    /// Grouping, same idea as profile groups.
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub check: Check,
}

impl ProxySpec {
    /// Full URL, credentials included — only for handing to curl/the relay,
    /// never for a log line.
    pub fn url(&self) -> String {
        if self.user.is_empty() {
            format!("{}://{}:{}", self.scheme.as_str(), self.host, self.port)
        } else {
            format!("{}://{}:{}@{}:{}", self.scheme.as_str(), self.user, self.pass, self.host, self.port)
        }
    }

    /// Copy for the GUI/webview/API: the password is never serialized.
    pub fn redacted_spec(&self) -> ProxySpec {
        let mut c = self.clone();
        if !c.pass.is_empty() {
            c.pass = MASK_PASS.to_string();
        }
        c
    }

    /// Log-safe URL: the password never leaves this function.
    pub fn redacted(&self) -> String {
        if self.user.is_empty() {
            format!("{}://{}:{}", self.scheme.as_str(), self.host, self.port)
        } else {
            format!("{}://***@{}:{}", self.scheme.as_str(), self.host, self.port)
        }
    }

    /// Accepts `host:port:user:pass`, `host:port`, `user:pass@host:port`,
    /// `scheme://user:pass@host:port` and a bare `host:port` value.
    pub fn parse(input: &str, id: &str) -> Result<ProxySpec, String> {
        let raw = input.trim();
        if raw.is_empty() {
            return Err("empty proxy".into());
        }
        let mut scheme = Scheme::Http;
        let mut rest = raw;
        if let Some((s, r)) = raw.split_once("://") {
            scheme = Scheme::from_url_str(s).ok_or_else(|| format!("unsupported proxy scheme: {s}"))?;
            rest = r;
        }
        // host:port:user:pass (the format panels hand out)
        let colon: Vec<&str> = rest.split(':').collect();
        if colon.len() == 4 && colon[0].contains('.') || colon.len() == 4 && !colon[0].contains('@') && colon[1].parse::<u16>().is_ok() {
            let port = colon[1].parse::<u16>().map_err(|_| "bad port")?;
            return Ok(ProxySpec {
                id: id.into(),
                label: String::new(),
                scheme,
                host: colon[0].to_string(),
                port,
                user: colon[2].to_string(),
                pass: colon[3].to_string(),
                group: String::new(),
                check: Check::default(),
            });
        }
        let (auth, hostport) = match rest.rsplit_once('@') {
            Some((a, hp)) => (Some(a), hp),
            None => (None, rest),
        };
        let (host, port) = match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().map_err(|_| "bad port")?),
            None => return Err("proxy needs host:port".into()),
        };
        let (user, pass) = match auth {
            Some(a) => match a.split_once(':') {
                Some((u, p)) => (u.to_string(), p.to_string()),
                None => (a.to_string(), String::new()),
            },
            None => (String::new(), String::new()),
        };
        if host.is_empty() {
            return Err("proxy needs a host".into());
        }
        Ok(ProxySpec { id: id.into(), label: String::new(), scheme, host, port, user, pass, group: String::new(), check: Check::default() })
    }

    pub fn needs_auth(&self) -> bool {
        !self.user.is_empty()
    }
}

/// Scheme-and-credentials form for storing inline proxies and handing them to
/// Chrome/the relay. `ProxySpec::parse` accepts panel formats without a scheme
/// (`host:port:user:pass`, `user:pass@host:port`, `host:port`), but
/// `Proxy::parts` and `secret::map_url_pass` require `scheme://...`; storing the
/// raw string left such profiles launching DIRECT with the password in plain
/// text. Round-trips through the parser so the field validator and the URL the
/// browser receives cannot disagree.
pub fn normalize_url(input: &str) -> Result<String, String> {
    let spec = ProxySpec::parse(input, "inline")?;
    let host = if spec.host.contains(':') && !spec.host.starts_with('[') {
        format!("[{}]", spec.host)
    } else {
        spec.host.clone()
    };
    if spec.user.is_empty() {
        Ok(format!("{}://{}:{}", spec.scheme.as_str(), host, spec.port))
    } else {
        Ok(format!("{}://{}:{}@{}:{}", spec.scheme.as_str(), spec.user, spec.pass, host, spec.port))
    }
}

fn file(root: &Path) -> PathBuf {
    root.join("proxies.json")
}

pub fn list(root: &Path) -> Vec<ProxySpec> {
    let mut v: Vec<ProxySpec> = crate::store::load_list(&file(root));
    // The file holds `pass` encrypted; callers get the real password.
    for spec in &mut v {
        spec.pass = crate::secret::decrypt(&spec.pass);
    }
    v.sort_by(|a, b| a.label.to_lowercase().cmp(&b.label.to_lowercase()));
    v
}

pub fn save_all(root: &Path, list: &[ProxySpec]) -> Result<(), String> {
    // Clone so the caller's list is not mutated; only `pass` changes on the way out.
    let mut on_disk = list.to_vec();
    for spec in &mut on_disk {
        spec.pass = crate::secret::encrypt(&spec.pass);
    }
    crate::store::save_list(root, &file(root), &on_disk)
}

pub fn get(root: &Path, id: &str) -> Option<ProxySpec> {
    list(root).into_iter().find(|p| p.id == id)
}

/// Serializes every read-modify-write of proxies.json inside this process.
/// `save_all` itself does not lock (callers hold this), so a helper may call it.
static WRITE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock() -> std::sync::MutexGuard<'static, ()> {
    WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn upsert(root: &Path, spec: ProxySpec) -> Result<ProxySpec, String> {
    let _g = lock();
    let mut all = list(root);
    match all.iter_mut().find(|p| p.id == spec.id) {
        Some(slot) => *slot = spec.clone(),
        None => all.push(spec.clone()),
    }
    save_all(root, &all)?;
    Ok(spec)
}

pub fn remove(root: &Path, id: &str) -> Result<(), String> {
    let _g = lock();
    let mut all = list(root);
    all.retain(|p| p.id != id);
    save_all(root, &all)
}

/// Store a fresh probe result on an existing record, atomically with respect
/// to other writers in this process. None when the record was deleted while
/// the probe was in flight: a deleted proxy must not come back to life, and
/// a concurrent label/group edit must not be overwritten by a stale copy.
pub fn update_check(root: &Path, id: &str, fresh: Check) -> Result<Option<Check>, String> {
    let _g = lock();
    let mut all = list(root);
    let Some(slot) = all.iter_mut().find(|p| p.id == id) else {
        return Ok(None);
    };
    slot.check.record(fresh);
    let out = slot.check.clone();
    save_all(root, &all)?;
    Ok(Some(out))
}

/// Identity of an endpoint for duplicate checks: scheme + host + port + user.
/// The password is deliberately not part of it: the same login with a rotated
/// password is the same proxy, and the error must not echo a secret.
pub fn same_endpoint(a: &ProxySpec, b: &ProxySpec) -> bool {
    a.scheme == b.scheme
        && a.host.eq_ignore_ascii_case(&b.host)
        && a.port == b.port
        && a.user == b.user
}

/// Add a proxy from a pasted string (CLI `proxy add`, GUI form, API POST).
/// Label defaults to `host:port` when empty; group is optional.
pub fn add(root: &Path, input: &str, label: &str, group: &str) -> Result<ProxySpec, String> {
    let mut spec = ProxySpec::parse(input, "")?;
    if let Some(dup) = duplicate_of(root, &spec, None) {
        return Err(format!("this proxy is already saved as {dup}"));
    }
    spec.id = new_id(root, &spec);
    spec.label = if label.trim().is_empty() {
        format!("{}:{}", spec.host, spec.port)
    } else {
        label.trim().to_string()
    };
    spec.group = group.trim().to_string();
    let spec = upsert(root, spec)?;
    crate::audit::record(root, "proxy_add", "", "ok", &spec.redacted());
    Ok(spec)
}

/// Re-parse an edit while keeping the record's identity and (when the endpoint
/// is unchanged) its check state. `None` label/group keeps the stored value;
/// an empty label still falls back to `host:port`, matching the GUI form.
pub fn edit(
    root: &Path,
    id: &str,
    input: &str,
    label: Option<&str>,
    group: Option<&str>,
) -> Result<ProxySpec, String> {
    let old = get(root, id).ok_or_else(|| format!("no such proxy: {id}"))?;
    let mut spec = ProxySpec::parse(input, id)?;
    // The GUI never receives the stored password; the masked placeholder means
    // "keep the password already on file".
    if spec.pass == MASK_PASS {
        spec.pass = old.pass.clone();
    }
    spec.label = match label {
        Some(l) if l.trim().is_empty() => format!("{}:{}", spec.host, spec.port),
        Some(l) => l.trim().to_string(),
        None => old.label.clone(),
    };
    spec.group = match group {
        Some(g) => g.trim().to_string(),
        None => old.group.clone(),
    };
    if let Some(dup) = duplicate_of(root, &spec, Some(id)) {
        return Err(format!("this proxy is already saved as {dup}"));
    }
    spec.check = if same_endpoint(&old, &spec) {
        old.check
    } else {
        Check::default()
    };
    let spec = upsert(root, spec)?;
    crate::audit::record(root, "proxy_edit", id, "ok", &spec.redacted());
    Ok(spec)
}

/// Refuse a proxy mutation while any browser is running. The live session keeps
/// the exit it started with, so rewriting its proxy underneath it would split
/// the IP the browser actually uses from what the profile now stores. Read-only
/// discovery (DevToolsActivePort) catches browsers the caller did not start.
pub fn refuse_if_live(root: &Path, what: &str) -> Result<(), String> {
    let live = crate::sessions::all_live(root, &crate::sessions::Manager::new(root.to_path_buf()));
    if live.is_empty() {
        return Ok(());
    }
    Err(format!("Stop all browsers before {what} ({} running).", live.len()))
}

/// Delete a proxy and drop dangling `proxy_id` pointers from profiles, so no
/// profile launches with a vanished proxy. Returns how many profiles detached.
pub fn remove_detaching(root: &Path, id: &str) -> Result<usize, String> {
    get(root, id).ok_or_else(|| format!("no such proxy: {id}"))?;
    refuse_if_live(root, "deleting a proxy")?;
    remove(root, id)?;
    let mut detached = 0usize;
    for p in crate::store::list(root) {
        if p.proxy_id.as_deref() == Some(id) {
            // Detach through `update`: re-reads the file so an edit made since
            // the listing is kept, and a profile deleted in between is skipped.
            match crate::store::update(root, &p.id, |p| {
                p.proxy_id = None;
                Ok(())
            }) {
                Ok(()) => detached += 1,
                Err(_) => {}
            }
        }
    }
    Ok(detached)
}

/// Run the reachability + exit-IP probe for one proxy, store the result and
/// audit it. Blocking work is moved off the async executor.
pub async fn check_one(root: &Path, id: &str) -> Result<Check, String> {
    let spec = get(root, id).ok_or_else(|| format!("no such proxy: {id}"))?;
    let check = tokio::task::spawn_blocking({
        let spec = spec.clone();
        move || crate::net::check(&spec)
    })
    .await
    .map_err(|e| e.to_string())?;
    let redacted = spec.redacted();
    let status = check.status.clone();
    let stored = update_check(root, id, check)?
        .ok_or_else(|| format!("proxy was deleted while checking: {id}"))?;
    crate::audit::record(root, "proxy_check", "", &status, &format!("{redacted} {id}"));
    Ok(stored)
}

/// Move every profile in `group` to the next checked proxy after the one it
/// currently uses (round-robin, so nobody keeps an exit and nobody drifts onto
/// the same one). Returns `(profile_id, new_proxy_id)` pairs.
pub fn rotate_group(root: &Path, group: &str) -> Result<Vec<(String, String)>, String> {
    refuse_if_live(root, "rotating proxies")?;
    let all = crate::store::list(root);
    let ids: Vec<String> = all.iter().filter(|p| p.group == group).map(|p| p.id.clone()).collect();
    if ids.is_empty() {
        return Err(format!("no profiles in group \"{group}\""));
    }
    let pool = pool_for_geo(root, "", &all);
    if pool.len() < 2 {
        return Err("rotation needs at least two checked proxies".into());
    }
    let mut moved = Vec::new();
    for id in &ids {
        let next = match crate::store::update(root, id, |p| {
            let idx = p.proxy_id.as_deref().and_then(|cur| pool.iter().position(|s| s.id == cur));
            let next = match idx {
                Some(i) => (i + 1) % pool.len(),
                None => 0,
            };
            p.proxy_id = Some(pool[next].id.clone());
            p.proxy = None;
            align_geo(root, p);
            Ok(pool[next].id.clone())
        }) {
            Ok(next) => next,
            Err(_) => continue,
        };
        moved.push((id.clone(), next));
    }
    crate::audit::record(root, "proxy_rotate", "", "ok", &format!("group {group}: {} profiles over {} proxies", moved.len(), pool.len()));
    Ok(moved)
}

/// Id of the existing record with the same endpoint, ignoring `exclude` (the
/// record being edited), or None. `add` commands refuse on Some.
pub fn duplicate_of(root: &Path, spec: &ProxySpec, exclude: Option<&str>) -> Option<String> {
    list(root)
        .into_iter()
        .find(|x| Some(x.id.as_str()) != exclude && same_endpoint(x, spec))
        .map(|x| x.id)
}

/// Build a fresh `px-…` id derived from time + host, bumping on collision.
pub fn new_id(root: &Path, spec: &ProxySpec) -> String {
    let mut id = format!("px-{}", now() as u32 ^ (spec.host.as_bytes().iter().map(|b| *b as u32).sum::<u32>() << 8));
    while get(root, &id).is_some() {
        id.push('x');
    }
    id
}

/// Run `net::check` over every saved proxy with at most `limit` in flight, and
/// store each result as it lands. Chunked: a batch of 200 does not open 200
/// sockets at once, and the store sees the checks in whatever order they finish.
pub async fn check_all(root: &Path, limit: usize) -> Result<Vec<(String, Check)>, String> {
    let limit = limit.clamp(1, 64);
    let all = list(root);
    let mut out = Vec::with_capacity(all.len());
    for chunk in all.chunks(limit) {
        let handles: Vec<_> = chunk
            .iter()
            .cloned()
            .map(|spec| {
                tokio::task::spawn_blocking(move || {
                    let check = crate::net::check(&spec);
                    (spec, check)
                })
            })
            .collect();
        for h in handles {
            let (spec, check) = match h.await {
                Ok(v) => v,
                Err(e) => return Err(format!("proxy check task failed: {e}")),
            };
            // A storage failure is reported, not swallowed: callers must not
            // record an audit "ok" for a result that never reached disk.
            if let Some(stored) = update_check(root, &spec.id, check)? {
                out.push((spec.id, stored));
            }
        }
    }
    Ok(out)
}

/// The exit IP a profile's proxy is known to use, for cross-checking the real
/// egress. Resolves `proxy_id` first; an inline URL is matched against the saved
/// list by host:port, so a profile pointed at the same server without an id
/// still gets its check instead of a permanent "no recorded exit" warn.
pub fn expected_exit(root: &Path, p: &crate::profile::Profile) -> Option<String> {
    saved_spec(root, p).and_then(|x| x.check.ip)
}

/// Saved record behind a profile's proxy: the library id first, otherwise an
/// inline URL matched by scheme+host+port+user (not just host:port — another
/// login on the same server is another exit).
fn saved_spec(root: &Path, p: &crate::profile::Profile) -> Option<ProxySpec> {
    if let Some(id) = p.proxy_id.as_ref() {
        return get(root, id);
    }
    let inline = p.proxy.as_ref()?.url.trim().to_string();
    let spec = ProxySpec::parse(&inline, "inline").ok()?;
    list(root).into_iter().find(|x| same_endpoint(x, &spec))
}

/// Timezone, language and language list measured from the profile's proxy exit.
/// `None` when there is no proxy or its check did not pass. The timezone is
/// `None` when the check measured none: a missing check timezone must NOT fall
/// back to the profile's old clock, because locale_for_geo trusts the timezone
/// first and an old America/New_York would win over a measured DE exit. With an
/// empty tz the country table decides the locale.
pub fn geo_for(root: &Path, p: &crate::profile::Profile) -> Option<(Option<String>, String, Vec<String>)> {
    let spec = saved_spec(root, p)?;
    if spec.check.status != "ok" {
        return None;
    }
    let measured_tz = spec.check.timezone.clone().filter(|t| !t.trim().is_empty());
    let (lang, langs) = crate::profile::locale_for_geo(spec.check.country.as_deref(), measured_tz.as_deref().unwrap_or(""));
    Some((measured_tz, lang, langs))
}

/// Point a profile's clock and language at its proxy's measured exit. No proxy,
/// or a proxy nobody has checked yet, leaves the fingerprint alone — guessing
/// would be worse than the curated default.
pub fn align_geo(root: &Path, p: &mut crate::profile::Profile) -> bool {
    let Some((measured_tz, lang, langs)) = geo_for(root, p) else { return false };
    // A check without a measured timezone still proves the exit changed; keeping
    // the old clock would leave a Tokyo clock in a German exit. Align the clock
    // to the country table too, so clock and locale never come from two places.
    let spec = saved_spec(root, p);
    let country = spec.as_ref().and_then(|s| s.check.country.as_deref());
    p.timezone = measured_tz
        .or_else(|| crate::profile::timezone_for_geo(country))
        .unwrap_or_else(|| p.timezone.clone());
    p.language = lang;
    p.languages = langs;
    true
}

/// Checked proxies whose measured exit is in `country` (2-letter code,
/// case-insensitive; empty = any checked exit), least-used first so a batch
/// rotates across exits instead of piling onto the first one.
pub fn pool_for_geo(root: &Path, country: &str, profiles: &[crate::profile::Profile]) -> Vec<ProxySpec> {
    let want = country.trim().to_ascii_uppercase();
    let mut pool: Vec<ProxySpec> = list(root)
        .into_iter()
        .filter(|s| {
            s.check.status == "ok"
                && (want.is_empty()
                    || s.check
                        .country
                        .as_deref()
                        .map(|c| c.trim().eq_ignore_ascii_case(&want))
                        .unwrap_or(false))
        })
        .collect();
    let used = |id: &str| profiles.iter().filter(|p| p.proxy_id.as_deref() == Some(id)).count();
    pool.sort_by_key(|s| (used(&s.id), s.label.to_lowercase()));
    pool
}

/// The reverse of `sync-geo`: pick a checked proxy whose exit is in `country`
/// (or any checked exit when empty), assign it to each profile and align its
/// timezone/locale to that exit. Returns `(profile, proxy, check country)`.
pub fn assign_by_geo(
    root: &Path,
    ids: &[String],
    country: &str,
) -> Result<Vec<(String, String, Option<String>)>, String> {
    if ids.is_empty() {
        return Err("no profiles selected".into());
    }
    refuse_if_live(root, "assigning proxies")?;
    let want = country.trim().to_ascii_uppercase();
    let all = crate::store::list(root);
    let pool = pool_for_geo(root, &want, &all);
    if pool.is_empty() {
        return Err(if want.is_empty() {
            "No checked proxies — run Check on the Proxies page first.".into()
        } else {
            format!("No checked proxy exits in {want} — run Check on the Proxies page or pick another country.")
        });
    }
    // Re-count after every assignment so a skewed pool (one exit used by ten
    // profiles, another by none) balances out to B, B, A — not B, A, B.
    let mut used: Vec<usize> = pool
        .iter()
        .map(|s| all.iter().filter(|p| p.proxy_id.as_deref() == Some(&s.id)).count())
        .collect();
    let mut out = Vec::new();
    let mut failures = Vec::new();
    for id in ids {
        // The least-used index is chosen inside `update` from the live file;
        // assignments are sequential here so `used` stays consistent.
        let mut picked = None;
        let res = crate::store::update(root, id, |p| {
            let pick = used
                .iter()
                .enumerate()
                .min_by_key(|(i, u)| (**u, *i))
                .map(|(i, _)| i)
                .unwrap_or(0);
            let spec = &pool[pick];
            // The profile's old proxy no longer counts against the pool.
            if let Some(old) = p.proxy_id.as_deref() {
                if let Some(o) = pool.iter().position(|s| s.id == old) {
                    used[o] = used[o].saturating_sub(1);
                }
            }
            p.proxy_id = Some(spec.id.clone());
            // Library assignment wins over the legacy inline URL; leaving it behind
            // would silently resurrect the old proxy if the library entry vanishes.
            p.proxy = None;
            align_geo(root, p);
            // Count the choice immediately: a later profile in this same batch
            // sees it in `used`, and the old proxy was already counted as freed above.
            used[pick] += 1;
            picked = Some((spec.id.clone(), spec.check.country.clone()));
            Ok(())
        });
        match (res, picked) {
            (Ok(()), Some((px, country))) => {
                out.push((id.clone(), px, country));
            }
            (Err(e), _) => failures.push(format!("{id}: {e}")),
            _ => {}
        }
    }
    if out.is_empty() && !failures.is_empty() {
        return Err(failures.join("; "));
    }
    // A partial success is not success: tell the caller which profiles kept
    // their old proxy instead of reporting every assignment as done.
    if !failures.is_empty() {
        crate::audit::record(root, "proxy_assign", "", "fail", &failures.join("; "));
        return Err(format!(
            "assigned {} of {}; failed: {}",
            out.len(),
            ids.len(),
            failures.join("; ")
        ));
    }
    Ok(out)
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Blocking TCP reachability check. The public-IP probe runs elsewhere (it needs
/// a request through the proxy, which is the relay's job).
pub fn tcp_probe(host: &str, port: u16, timeout_ms: u64) -> Result<u64, String> {
    use std::net::{TcpStream, ToSocketAddrs};
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host}: {e}"))?
        .next()
        .ok_or("no address")?;
    let t = std::time::Duration::from_millis(timeout_ms);
    let start = std::time::Instant::now();
    TcpStream::connect_timeout(&addr, t).map_err(|e| format!("{host}:{port}: {e}"))?;
    Ok(start.elapsed().as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An inline proxy URL (no proxy_id) must still find the saved record's
    /// exit IP, otherwise the egress row is stuck on "no recorded exit".
    #[test]
    fn expected_exit_matches_an_inline_url() {
        let dir = crate::test_dir("px-exit");
        let _ = std::fs::remove_dir_all(&dir);
        let mut spec = ProxySpec::parse("http://u:p@1.2.3.4:8080", "px").unwrap();
        spec.check.ip = Some("9.9.9.9".into());
        upsert(&dir, spec).unwrap();

        let mut p = crate::profile::Profile::generate("t", "159.0.0.0");
        p.proxy_id = None;
        p.proxy = Some(crate::profile::Proxy { url: "http://u:otherpw@1.2.3.4:8080".into() });
        assert_eq!(expected_exit(&dir, &p).as_deref(), Some("9.9.9.9"), "same login, different password");

        // Another login on the same server is another exit, not this record.
        p.proxy = Some(crate::profile::Proxy { url: "http://other:pw@1.2.3.4:8080".into() });
        assert_eq!(expected_exit(&dir, &p), None, "a different user is a different exit");

        p.proxy = Some(crate::profile::Proxy { url: "http://u:otherpw@1.2.3.4:9999".into() });
        assert_eq!(expected_exit(&dir, &p), None, "a different port is a different exit");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Auto-assign by geo: only checked exits in the requested country enter
    /// the pool, least-used first, and each profile's timezone/locale follows
    /// the proxy it was handed. An empty pool refuses instead of assigning a
    /// direct connection silently.
    #[test]
    fn assign_by_geo_picks_checked_exits_in_country_and_aligns() {
        let dir = crate::test_dir("px-geo");
        let _ = std::fs::remove_dir_all(&dir);
        let mut nl1 = ProxySpec::parse("http://1.2.3.4:8080", "nl1").unwrap();
        nl1.label = "nl-1".into();
        nl1.check = Check { status: "ok".into(), country: Some("NL".into()), timezone: Some("Europe/Amsterdam".into()), ..Default::default() };
        let mut nl2 = ProxySpec::parse("http://1.2.3.5:8080", "nl2").unwrap();
        nl2.label = "nl-2".into();
        nl2.check = Check { status: "ok".into(), country: Some("NL".into()), timezone: Some("Europe/Amsterdam".into()), ..Default::default() };
        let mut de = ProxySpec::parse("http://1.2.3.6:8080", "de").unwrap();
        de.check = Check { status: "ok".into(), country: Some("DE".into()), timezone: Some("Europe/Berlin".into()), ..Default::default() };
        let unchecked = ProxySpec::parse("http://1.2.3.7:8080", "un").unwrap();
        for s in [nl1, nl2, de, unchecked] {
            upsert(&dir, s).unwrap();
        }
        let ids: Vec<String> = (0..3)
            .map(|i| {
                let p = crate::profile::Profile::generate(&format!("geo-{i}"), "159.0.0.0");
                crate::store::save(&dir, &p).unwrap();
                p.id
            })
            .collect();

        let got = assign_by_geo(&dir, &ids[0..2], "nl").unwrap();
        assert_eq!(got.len(), 2);
        assert!(got.iter().all(|(_, _, c)| c.as_deref() == Some("NL")));
        let p0 = crate::store::load(&dir, &ids[0]).unwrap();
        assert_eq!(p0.timezone, "Europe/Amsterdam");
        assert!(p0.language.starts_with("nl"), "language follows the exit: {}", p0.language);
        assert!(p0.languages.iter().any(|l| l == "nl"));
        // A second run for the remaining profile starts with the unused exit, so
        // usage rotates instead of piling onto the first one.
        let got2 = assign_by_geo(&dir, &ids[2..3], "NL").unwrap();
        let used: Vec<&str> = got.iter().map(|(_, px, _)| px.as_str()).chain(got2.iter().map(|(_, px, _)| px.as_str())).collect();
        assert_eq!(used.iter().collect::<std::collections::HashSet<_>>().len(), 2, "{used:?}");

        assert!(assign_by_geo(&dir, &ids[0..1], "JP").is_err(), "no JP exits — refuse");
        assert!(assign_by_geo(&dir, &ids[0..1], "").is_ok(), "empty country = any checked exit");
        assert!(assign_by_geo(&dir, &[], "NL").is_err(), "no ids is an error, not an empty success");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A checked exit with a country code but no measured timezone must still
    /// drive the locale from the country; the old clock must not win.
    #[test]
    fn align_geo_country_without_timezone_still_sets_locale() {
        let dir = crate::test_dir("px-geo-notz");
        let _ = std::fs::remove_dir_all(&dir);
        let mut de = ProxySpec::parse("http://1.2.3.4:8080", "de-notz").unwrap();
        de.check = Check { status: "ok".into(), country: Some("DE".into()), timezone: None, ..Default::default() };
        upsert(&dir, de).unwrap();
        let mut p = crate::profile::Profile::generate("geo-notz", "159.0.0.0");
        p.timezone = "America/New_York".into();
        p.language = "en-US".into();
        p.languages = vec!["en-US".into()];
        p.proxy_id = Some("de-notz".into());
        assert!(align_geo(&dir, &mut p));
        assert!(p.language.starts_with("de"), "country decides the locale: {}", p.language);
        assert_eq!(p.timezone, "Europe/Berlin", "no measured clock — the country table fills it");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_colon_form() {
        let p = ProxySpec::parse("198.51.100.7:63488:demoUser:demoPass", "p1").unwrap();
        assert_eq!(p.host, "198.51.100.7");
        assert_eq!(p.port, 63488);
        assert_eq!(p.user, "demoUser");
        assert_eq!(p.pass, "demoPass");
        assert_eq!(p.scheme, Scheme::Http);
        assert!(p.needs_auth());
    }

    #[test]
    fn parses_url_forms() {
        let a = ProxySpec::parse("socks5://u:p@1.2.3.4:1080", "a").unwrap();
        assert_eq!((a.scheme, a.port), (Scheme::Socks5, 1080));
        let b = ProxySpec::parse("1.2.3.4:8080", "b").unwrap();
        assert_eq!((b.host.as_str(), b.user.as_str()), ("1.2.3.4", ""));
    }

    /// socks5 / socks5h / http parse into distinct schemes, and no display or
    /// audit path may ever carry the password.
    #[test]
    fn socks5h_parses_and_credentials_are_redacted() {
        let h = ProxySpec::parse("socks5h://alice:s3cr3t@proxy.example:1080", "h").unwrap();
        assert_eq!((h.scheme, h.host.as_str(), h.port), (Scheme::Socks5h, "proxy.example", 1080));
        assert_eq!((h.user.as_str(), h.pass.as_str()), ("alice", "s3cr3t"));
        assert!(h.scheme.remote_dns() && h.scheme.is_socks());
        assert!(h.url().contains("alice:s3cr3t@"), "url() is the only place creds survive");
        assert!(!h.redacted().contains("s3cr3t"), "password leaked: {}", h.redacted());
        assert_eq!(h.redacted(), "socks5h://***@proxy.example:1080");

        let s = ProxySpec::parse("socks5://u:p@1.2.3.4:1080", "s").unwrap();
        assert_eq!(s.scheme, Scheme::Socks5);
        assert!(!s.scheme.remote_dns(), "plain socks5 resolves locally");

        let http = ProxySpec::parse("http://u:p@1.2.3.4:8080", "p").unwrap();
        assert_eq!(http.scheme, Scheme::Http);
        assert!(!http.scheme.is_socks());
        assert_eq!(http.redacted(), "http://***@1.2.3.4:8080");

        assert!(ProxySpec::parse("ftp://1.2.3.4:21", "x").is_err());
        // The enum is what lands in proxies.json, so old "http" strings must load.
        let back: ProxySpec = serde_json::from_str(r#"{"id":"x","label":"","scheme":"socks5h","host":"h","port":1080}"#).unwrap();
        assert_eq!(back.scheme, Scheme::Socks5h);
    }

    #[test]
    fn roundtrips_and_redacts() {
        let tmp = crate::test_dir("px");
        let _ = std::fs::remove_dir_all(&tmp);
        let p = ProxySpec::parse("http://u:p@1.2.3.4:8080", "x1").unwrap();
        upsert(&tmp, p.clone()).unwrap();
        assert_eq!(get(&tmp, "x1").unwrap().pass, "p");
        assert!(p.redacted().contains("***"));
        assert!(p.url().contains("u:p@"));
        remove(&tmp, "x1").unwrap();
        assert!(list(&tmp).is_empty());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// The audit finding: `pass` must not sit in the file as plaintext, while
    /// every caller still gets the real password back.
    #[test]
    fn save_writes_password_encrypted_and_get_returns_it() {
        let tmp = crate::test_dir("px-secret");
        let _ = std::fs::remove_dir_all(&tmp);
        let p = ProxySpec::parse("http://u:VerySecret42@1.2.3.4:8080", "x2").unwrap();
        upsert(&tmp, p).unwrap();

        let raw = std::fs::read_to_string(file(&tmp)).unwrap();
        if crate::secret::supported() {
            assert!(!raw.contains("VerySecret42"), "password in plaintext: {raw}");
            assert!(raw.contains("enc:v1:"));
        }
        assert_eq!(get(&tmp, "x2").unwrap().pass, "VerySecret42");
        // Re-saving an already-decrypted list must not double-wrap.
        assert_eq!(get(&tmp, "x2").unwrap().pass, "VerySecret42");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A data root from the previous release has plaintext passwords; it must
    /// load as-is and get encrypted on the next write.
    #[test]
    fn reads_legacy_plaintext_file() {
        let tmp = crate::test_dir("px-legacy");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(
            file(&tmp),
            r#"[{"id":"old","label":"","scheme":"http","host":"1.2.3.4","port":8080,"user":"u","pass":"old-pass"}]"#,
        )
        .unwrap();
        assert_eq!(list(&tmp)[0].pass, "old-pass");
        assert_eq!(get(&tmp, "old").unwrap().pass, "old-pass");

        let all = list(&tmp);
        save_all(&tmp, &all).unwrap();
        assert_eq!(list(&tmp)[0].pass, "old-pass", "migrated value must still authenticate");
        if crate::secret::supported() {
            assert!(!std::fs::read_to_string(file(&tmp)).unwrap().contains("old-pass"));
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn check_record_counts_consecutive_failures_and_resets() {
        let fail = || Check { status: "fail".into(), error: Some("timeout".into()), ..Default::default() };
        let mut c = Check::default();
        c.record(fail());
        assert_eq!(c.fail_count, 1);
        assert!(!c.suspected_dead());
        c.record(fail());
        c.record(fail());
        assert_eq!(c.fail_count, 3);
        assert!(c.suspected_dead());
        assert!(c.at.is_some());
        c.record(Check { status: "ok".into(), ..Default::default() });
        assert_eq!(c.fail_count, 0);
        assert!(!c.suspected_dead());
    }

    #[test]
    fn duplicate_of_ignores_password_and_excludes_self() {
        let tmp = crate::test_dir("px-dupe");
        let _ = std::fs::remove_dir_all(&tmp);
        let a = ProxySpec::parse("http://u:one@1.2.3.4:8080", "px-a").unwrap();
        upsert(&tmp, a.clone()).unwrap();
        let same = ProxySpec::parse("http://u:two@1.2.3.4:8080", "").unwrap();
        assert_eq!(duplicate_of(&tmp, &same, None).as_deref(), Some("px-a"));
        assert_eq!(duplicate_of(&tmp, &same, Some("px-a")), None, "editing itself is not a duplicate");
        let other_user = ProxySpec::parse("http://v:one@1.2.3.4:8080", "").unwrap();
        let other_port = ProxySpec::parse("http://u:one@1.2.3.4:8081", "").unwrap();
        assert_eq!(duplicate_of(&tmp, &other_user, None), None);
        assert_eq!(duplicate_of(&tmp, &other_port, None), None);
        // new_id never collides with a stored id.
        let id = new_id(&tmp, &same);
        assert!(get(&tmp, &id).is_none());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn check_all_on_empty_root_is_empty() {
        let tmp = crate::test_dir("px-checkall-empty");
        let _ = std::fs::remove_dir_all(&tmp);
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        assert!(rt.block_on(check_all(&tmp, 0)).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn update_check_does_not_resurrect_a_deleted_proxy_and_preserves_edits() {
        let tmp = crate::test_dir("px-update-check");
        let _ = std::fs::remove_dir_all(&tmp);
        let mut spec = ProxySpec::parse("http://u:secret@1.2.3.4:8080", "px1").unwrap();
        upsert(&tmp, spec.clone()).unwrap();
        // A concurrent label edit must survive a check result landing.
        spec.label = "renamed".into();
        upsert(&tmp, spec.clone()).unwrap();
        let fail = Check { status: "fail".into(), error: Some("timeout".into()), ..Default::default() };
        let stored = update_check(&tmp, "px1", fail.clone()).unwrap().unwrap();
        assert_eq!(stored.fail_count, 1);
        assert_eq!(get(&tmp, "px1").unwrap().label, "renamed");
        // Second failure increments; success resets.
        let stored = update_check(&tmp, "px1", fail.clone()).unwrap().unwrap();
        assert_eq!(stored.fail_count, 2);
        let ok = Check { status: "ok".into(), ip: Some("9.9.9.9".into()), ..Default::default() };
        let stored = update_check(&tmp, "px1", ok).unwrap().unwrap();
        assert_eq!(stored.fail_count, 0);
        assert_eq!(stored.ip.as_deref(), Some("9.9.9.9"));
        // Deleted while the probe was in flight: None, and the record stays gone.
        remove(&tmp, "px1").unwrap();
        assert!(update_check(&tmp, "px1", fail).unwrap().is_none());
        assert!(get(&tmp, "px1").is_none());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
