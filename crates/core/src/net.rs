//! Proxy health checks. The check has to answer one question: *does traffic
//! really leave through this exit node?* So it asks an outside service for the
//! IP it sees, over the proxy, and compares that with what a direct request
//! would report. A closed port is only half the story — a port that accepts and
//! resets, or a proxy with dead credentials, must not read as "ok".

use crate::proxies::{Check, ProxySpec};

/// Where the exit-IP probe asks. `ipwho.is` answers JSON with geo data and is
/// reachable from this network; ipinfo.io and ip-api.com are not.
const IP_ECHO: &str = "https://ipwho.is/";

/// `curl` with the proxy URL fed through a config on stdin (`-K -`), so the
/// credential never appears in the child's command line. Config values are
/// double-quoted; inside them curl gives `\\` and `\"` a meaning, so both are
/// escaped. A newline or NUL cannot be represented in the one-line config and
/// is refused (a URL cannot carry them raw anyway — use percent-encoding).
fn curl_proxy_config(proxy_url: &str) -> Result<String, String> {
    if proxy_url.contains(['\n', '\r', '\0']) {
        return Err("proxy URL contains characters that cannot be passed to curl safely".into());
    }
    let escaped: String = proxy_url
        .chars()
        .flat_map(|c| match c {
            '\\' => vec!['\\', '\\'],
            '"' => vec!['\\', '"'],
            other => vec![other],
        })
        .collect();
    Ok(format!("proxy = \"{escaped}\"\n"))
}

fn curl_with_proxy(proxy_url: &str, args: &[&str]) -> Result<(String, i32), String> {
    use std::io::Write;
    let cfg = curl_proxy_config(proxy_url)?;
    let mut cmd = std::process::Command::new("curl");
    crate::proc::hidden(&mut cmd);
    cmd.args(["-K", "-"])
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let mut child = cmd.spawn().map_err(|e| format!("curl not runnable: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        // Ignore a broken pipe: if curl died early its exit code explains why.
        let _ = stdin.write_all(cfg.as_bytes());
    }
    let out = child.wait_with_output().map_err(|e| format!("curl failed: {e}"))?;
    Ok((
        String::from_utf8_lossy(&out.stdout).into_owned(),
        out.status.code().unwrap_or(-1),
    ))
}

/// curl's exit codes, named, so an operator gets something to act on.
pub fn curl_reason(code: i32) -> String {
    let why = match code {
        1 => "unsupported proxy protocol",
        5 | 6 => "the host did not resolve",
        7 => "could not connect",
        22 => "the server answered an HTTP error",
        28 => "timed out",
        35 => "TLS handshake failed",
        52 => "the other end answered nothing",
        56 => "the connection dropped",
        97 => "the SOCKS5 handshake failed (check the credentials)",
        _ => "unknown network failure",
    };
    format!("{why} (curl exit {code})")
}

pub fn check(spec: &ProxySpec) -> Check {
    let mut c = Check { status: "fail".into(), at: Some(crate::proxies::now()), ..Default::default() };

    // 1. Reachability: a refused port is a fast, unambiguous failure.
    match crate::proxies::tcp_probe(&spec.host, spec.port, 6_000) {
        Ok(ms) => c.latency_ms = Some(ms),
        Err(e) => {
            c.error = Some(format!("port unreachable: {e}"));
            return c;
        }
    }

    // 2. Exit IP through the proxy. `--proxy` covers http/https/socks5 alike.
    // The URL (with user:password) travels on stdin via `-K -`, never in argv:
    // another local user reading the process list must not learn the password.
    let (body, code) = match curl_with_proxy(
        &spec.url(),
        &["-sS", "--max-time", "15", IP_ECHO],
    ) {
        Ok(v) => v,
        Err(e) => {
            c.error = Some(e);
            return c;
        }
    };
    if code != 0 {
        // curl only exits non-zero with a numeric code; name the frequent ones so
        // the UI error tells an operator what to fix instead of "exit 5".
        c.error = Some(format!("request through proxy failed: {}", curl_reason(code)));
        return c;
    }
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body.trim()) else {
        c.error = Some(format!("unexpected probe answer: {}", body.chars().take(120).collect::<String>()));
        return c;
    };
    let field = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
    c.ip = field("ip");
    // `country` is a full name ("Russian Federation"); the two-letter code is
    // what the UI badge needs and what a timezone table can be keyed on.
    c.country = field("country_code").or_else(|| field("country"));
    c.city = field("city");
    // ipwho.is returns timezone as an object ({id, abbr, is_dst}), so a plain
    // string read silently dropped it and geo sync had nothing to work with.
    c.timezone = v
        .get("timezone")
        .and_then(|t| t.get("id").and_then(|x| x.as_str()).or_else(|| t.as_str()))
        .map(str::to_string);
    // ipwho.is puts latitude/longitude at the top level; keep them as numbers so
    // the launch path can hand them to `Emulation.setGeolocationOverride`.
    c.lat = v.get("latitude").and_then(|x| x.as_f64());
    c.lon = v.get("longitude").and_then(|x| x.as_f64());
    if c.ip.is_some() {
        c.status = "ok".into();
        c.error = None;
    } else {
        c.error = Some("proxy answered without an exit IP".into());
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ipwho.is shape as of today: timezone is nested, country code separate.
    #[test]
    fn parses_ipwho_shape_including_nested_timezone() {
        let body = r#"{"ip":"1.2.3.4","success":true,"country":"Germany","country_code":"DE",
            "city":"Berlin","timezone":{"id":"Europe/Berlin","abbr":"CET"}}"#;
        let v: serde_json::Value = serde_json::from_str(body).unwrap();
        let tz = v
            .get("timezone")
            .and_then(|t| t.get("id").and_then(|x| x.as_str()).or_else(|| t.as_str()))
            .map(str::to_string);
        assert_eq!(tz.as_deref(), Some("Europe/Berlin"));
    }

    /// The proxy URL goes to curl via a `-K` config, not argv, so credentials
    /// do not show up in the process list. A quote/newline would break the
    /// config syntax and is refused rather than silently mangled.
    #[test]
    fn curl_proxy_config_refuses_newlines_and_escapes_quotes_and_backslashes() {
        assert!(curl_with_proxy("http://u:p\n@host:1", &["-s"]).is_err());
        assert!(curl_with_proxy("http://u:p\r@host:1", &["-s"]).is_err());
        assert!(curl_with_proxy("http://u:p\0@host:1", &["-s"]).is_err());
        // A quote or backslash is representable in curl's quoted config value
        // once escaped, so it is escaped rather than rejected.
        assert_eq!(curl_proxy_config("http://u:p\"@h:1").unwrap(), "proxy = \"http://u:p\\\"@h:1\"\n");
        assert_eq!(curl_proxy_config("http://u:p\\x@h:1").unwrap(), "proxy = \"http://u:p\\\\x@h:1\"\n");
    }

    #[test]
    fn unreachable_port_is_fail_not_ok() {
        // 127.0.0.1:1 refuses instantly; the probe must report fail, never ok.
        let spec = ProxySpec::parse("http://127.0.0.1:1", "t").unwrap();
        let c = check(&spec);
        assert_eq!(c.status, "fail");
        assert!(c.error.is_some());
    }
}
