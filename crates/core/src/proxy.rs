//! Local relay for *credentialed* proxies.
//!
//! Chrome refuses to take proxy credentials from the command line, so for
//! `user:pass@host:port` we listen on localhost, take Chrome's plain HTTP proxy
//! traffic, authenticate upstream ourselves and tunnel.
//!
//! Always an HTTP proxy on the Chrome side (`--proxy-server=http://127.0.0.1:N`),
//! regardless of what the upstream speaks: HTTP absolute-form / CONNECT, or a
//! SOCKS5 tunnel we open on Chrome's behalf.
//!
//! Scope: plaintext HTTP requests in absolute-form and HTTPS via CONNECT, which
//! is what Chrome actually emits. TLS interception is out of scope by design.

use std::io::{Read, Write};
use std::net::ToSocketAddrs;
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

pub struct Relay {
    pub port: u16,
    /// Always `http`: Chrome talks HTTP to us; the upstream protocol is ours.
    pub scheme: String,
}

struct Upstream {
    scheme: crate::proxies::Scheme,
    host: String,
    port: u16,
    token: Option<String>,
}

/// Start a relay and return the local port. One listener per upstream URL is
/// reused for the life of the process: repeated launches (including failed
/// ones) must not pile up listener threads holding proxy credentials.
pub fn start(upstream_url: &str) -> Result<Relay, String> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static RELAYS: OnceLock<Mutex<HashMap<String, u16>>> = OnceLock::new();
    let relays = RELAYS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(port) = relays.lock().ok().and_then(|m| m.get(upstream_url).copied()) {
        return Ok(Relay { port, scheme: "http".into() });
    }
    let parsed = crate::proxies::ProxySpec::parse(upstream_url, "relay")?;
    if parsed.scheme == crate::proxies::Scheme::Https {
        return Err("authenticated HTTPS proxies are unsupported by the local relay; credentials would be sent without TLS".into());
    }
    let token = match (parsed.user.as_str(), parsed.pass.as_str()) {
        ("", _) => None,
        (u, p) => Some(crate::secret::b64_encode(format!("{u}:{p}").as_bytes())),
    };
    let upstream = Arc::new(Upstream {
        scheme: parsed.scheme,
        host: parsed.host,
        port: parsed.port,
        token,
    });

    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("relay bind: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();

    // Re-check under the lock: a concurrent launch may have started the same
    // relay first; the duplicate listener is dropped when `listener` goes out
    // of scope (the accept thread never started for it, since we bind before
    // spawning and lock before binding).
    {
        let mut m = relays.lock().map_err(|_| "relay cache poisoned".to_string())?;
        if let Some(existing) = m.get(upstream_url) {
            return Ok(Relay { port: *existing, scheme: "http".into() });
        }
        m.insert(upstream_url.to_string(), port);
    }
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let up = Arc::clone(&upstream);
            std::thread::spawn(move || {
                if let Err(e) = handle(conn, &up) {
                    crate::launch::trace(&format!("relay: {e}"));
                }
            });
        }
    });
    Ok(Relay { port, scheme: "http".into() })
}

/// Client request heads can carry big cookies; 64 KiB is generous.
const MAX_CLIENT_HEAD: usize = 65536;
/// A hostile proxy must not make us buffer forever on an answer head.
const MAX_UPSTREAM_HEAD: usize = 8192;

/// Read through the blank line. Returns `(head including \r\n\r\n, bytes after it)`,
/// or `None` if the peer closed first. `cap` bounds the buffer so neither side can
/// make us grow it forever; exceeding it is a protocol error, not a hang.
fn read_head(s: &mut TcpStream, cap: usize) -> std::io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut buf = [0u8; 2048];
    let mut data = Vec::new();
    loop {
        let n = s.read(&mut buf)?;
        if n == 0 {
            return Ok(None);
        }
        data.extend_from_slice(&buf[..n]);
        if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let end = i + 4;
            let rest = data.split_off(end);
            return Ok(Some((data, rest)));
        }
        if data.len() > cap {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("head exceeded {cap} bytes"),
            ));
        }
    }
}

/// Tell Chrome the tunnel is not coming and drop the connection.
fn bad_gateway(client: &mut TcpStream, why: &str) -> std::io::Result<()> {
    crate::launch::trace(&format!("relay: {why}"));
    client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
    Ok(())
}

fn handle(mut client: TcpStream, up: &Upstream) -> std::io::Result<()> {
    // Read the request head (up to the blank line) without eating the body.
    // A single read can carry bytes past the blank line; those come back as the
    // second element and are forwarded raw — from_utf8_lossy would replace every
    // non-UTF-8 byte (a protobuf upload, a photo) with U+FFFD.
    let Some((head, body_prefix)) = read_head(&mut client, MAX_CLIENT_HEAD)? else {
        return Ok(());
    };
    let head_str = String::from_utf8_lossy(&head).into_owned();
    let is_connect = head_str.starts_with("CONNECT");
    let target = request_target(&head_str, is_connect)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "no target host"))?;

    let socks = up.scheme.is_socks();
    let timeout = std::time::Duration::from_secs(20);
    let upstream_sock = || -> std::io::Result<TcpStream> {
        let s = TcpStream::connect_timeout(
            &(up.host.as_str(), up.port).to_socket_addrs()?.next().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "proxy host did not resolve")
            })?,
            timeout,
        )?;
        s.set_read_timeout(Some(timeout))?;
        s.set_write_timeout(Some(timeout))?;
        Ok(s)
    };
    let mut server = if socks {
        let s = upstream_sock()?;
        if up.scheme == crate::proxies::Scheme::Socks4 {
            socks4_connect(s, up.token.as_deref(), &target.0, target.1)?
        } else {
            socks_connect(
                s,
                up.token.as_deref(),
                &target.0,
                target.1,
                up.scheme.remote_dns(),
            )?
        }
    } else {
        let mut s = upstream_sock()?;
        write_http_upstream(&mut s, &head_str, is_connect, up.token.as_deref(), up.scheme.as_str())?;
        if is_connect {
            // The upstream HTTP proxy answers CONNECT with its own status head: a
            // 407/502/dead proxy must reach Chrome as a 502, not leave the tab
            // hanging on a tunnel that was never opened.
            let Some((reply, leftover)) = read_head(&mut s, MAX_UPSTREAM_HEAD)? else {
                return bad_gateway(&mut client, "upstream closed before answering CONNECT");
            };
            let status = String::from_utf8_lossy(&reply).lines().next().unwrap_or("").to_string();
            if !status.starts_with("HTTP/1.0 200") && !status.starts_with("HTTP/1.1 200") {
                return bad_gateway(&mut client, &format!("upstream refused: {status}"));
            }
            client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")?;
            // Bytes the upstream sent past its head are tunnel payload already.
            if !leftover.is_empty() {
                client.write_all(&leftover)?;
            }
        }
        s
    };
    if socks {
        if is_connect {
            // The tunnel is open; tell Chrome it succeeded, then just pump bytes.
            client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")?;
        } else {
            // Plain HTTP through a SOCKS tunnel still needs origin-form.
            write_http_upstream(&mut server, &head_str, false, None, up.scheme.as_str())?;
        }
    }
    // Body bytes read along with the head go out only after the head did.
    if !body_prefix.is_empty() {
        server.write_all(&body_prefix)?;
    }

    // The 20 s connect/handshake timeouts must not outlive the handshake: a
    // keep-alive tunnel can legitimately sit idle longer (a page left open,
    // an SSE stream between events) and a read timeout here would kill it.
    server.set_read_timeout(None)?;
    server.set_write_timeout(None)?;

    // Bidirectional pump.
    let mut c2 = client.try_clone()?;
    let mut s2 = server.try_clone()?;
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut client, &mut s2);
        let _ = s2.shutdown(std::net::Shutdown::Write);
    });
    let _ = std::io::copy(&mut server, &mut c2);
    let _ = c2.shutdown(std::net::Shutdown::Write);
    Ok(())
}

/// `(host, port)` the client wants: CONNECT authority, else the Host header.
fn request_target(head: &str, is_connect: bool) -> Option<(String, u16)> {
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    if is_connect {
        let authority = first.split_whitespace().nth(1)?;
        return split_authority(authority, 443);
    }
    for line in lines {
        let (k, v) = line.split_once(':')?;
        if k.eq_ignore_ascii_case("host") {
            return split_authority(v.trim(), 80);
        }
    }
    None
}

fn split_authority(s: &str, default_port: u16) -> Option<(String, u16)> {
    // `[v6]:port` — brackets are URL syntax, not part of the address; leaving
    // them on makes `parse::<Ipv6Addr>()` fail and sends a bogus domain to an
    // upstream SOCKS proxy.
    if let Some(rest) = s.strip_prefix('[') {
        let (h, tail) = rest.split_once(']')?;
        return match tail.strip_prefix(':') {
            Some(p) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
                Some((h.to_string(), p.parse().ok()?))
            }
            None | Some("") => Some((h.to_string(), default_port)),
            _ => None,
        };
    }
    match s.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
            Some((h.to_string(), p.parse().ok()?))
        }
        _ => Some((s.to_string(), default_port)),
    }
}

/// Rewrite Chrome's request for the upstream HTTP proxy: strip the absolute URL
/// and inject our credentials once at the head.
fn write_http_upstream(
    server: &mut TcpStream,
    head: &str,
    is_connect: bool,
    token: Option<&str>,
    scheme: &str,
) -> std::io::Result<()> {
    let mut out = if is_connect {
        head.to_string()
    } else {
        let first_end = head.find("\r\n").unwrap_or(head.len());
        let (first, rest) = head.split_at(first_end);
        let mut parts = first.split(' ');
        let method = parts.next().unwrap_or("GET");
        let mut uri = parts.next().unwrap_or("/").to_string();
        for prefix in [format!("{scheme}://"), "http://".to_string(), "https://".to_string()] {
            if let Some(rest_uri) = uri.strip_prefix(&prefix) {
                uri = match rest_uri.find('/') {
                    Some(i) => rest_uri[i..].to_string(),
                    None => "/".to_string(),
                };
            }
        }
        format!(
            "{method} {uri} {}\r\n{}",
            parts.next().unwrap_or("HTTP/1.1"),
            rest.trim_start_matches("\r\n")
        )
    };
    if let Some(t) = token {
        // Insert right before the terminating blank line.
        let idx = out.find("\r\n\r\n").unwrap_or(out.len());
        out.insert_str(idx, &format!("\r\nProxy-Authorization: Basic {t}"));
    }
    server.write_all(out.as_bytes())
}

/// SOCKS5 connect (no-auth or RFC 1929 user/pass), returning the live tunnel.
///
/// `remote_dns` decides who resolves the destination: true sends the name to the
/// proxy (ATYP 0x03, the `socks5h` contract — no DNS leak), false resolves here
/// and sends an address literal.
fn socks_connect(
    mut s: TcpStream,
    token: Option<&str>,
    dest_host: &str,
    dest_port: u16,
    remote_dns: bool,
) -> std::io::Result<TcpStream> {
    let bad = |m: &str| std::io::Error::new(std::io::ErrorKind::Other, m.to_string());
    let methods: &[u8] = if token.is_some() { &[0x00, 0x02] } else { &[0x00] };
    let mut greet = vec![0x05, methods.len() as u8];
    greet.extend_from_slice(methods);
    s.write_all(&greet)?;

    let mut reply = [0u8; 2];
    s.read_exact(&mut reply)?;
    if reply[0] != 0x05 {
        return Err(bad("socks5 greeting: not a SOCKS5 proxy"));
    }
    match reply[1] {
        0x00 => {}
        0x02 => {
            // RFC 1929: VER, ULEN, UNAME, PLEN, PASSWD — from base64 `user:pass`.
            let decoded = crate::secret::b64_decode(token.unwrap_or("")).ok_or_else(|| bad("socks5: malformed credentials"))?;
            let text = String::from_utf8_lossy(&decoded).into_owned();
            let (u, p) = text.split_once(':').unwrap_or((text.as_str(), ""));
            // RFC 1929 lengths are one byte each. Truncating `as u8` would send
            // a different username/password than the user configured.
            if u.len() > 255 || p.len() > 255 {
                return Err(bad("socks5: username or password longer than 255 bytes"));
            }
            let mut auth = vec![0x01, u.len() as u8];
            auth.extend_from_slice(u.as_bytes());
            auth.push(p.len() as u8);
            auth.extend_from_slice(p.as_bytes());
            s.write_all(&auth)?;
            let mut ar = [0u8; 2];
            s.read_exact(&mut ar)?;
            if ar[1] != 0x00 {
                return Err(bad("socks5 authentication rejected"));
            }
        }
        0xff => return Err(bad("socks5: no acceptable auth method")),
        other => return Err(bad(&format!("socks5: method {other}"))),
    }

    // CONNECT dest: IPv4 / IPv6 literal, or a hostname (ATYP 0x03).
    let mut req = vec![0x05, 0x01, 0x00];
    if !remote_dns {
        // socks5 (not socks5h): the classic contract is that the client resolves.
        // An unparsable literal is thus a lookup, and failing it here beats asking
        // the proxy to resolve a name the operator asked us to resolve.
        if let Ok(ip) = dest_host.parse::<std::net::Ipv4Addr>() {
            req.push(0x01);
            req.extend_from_slice(&ip.octets());
        } else if let Ok(ip) = dest_host.parse::<std::net::Ipv6Addr>() {
            req.push(0x04);
            req.extend_from_slice(&ip.octets());
        } else {
            let ip = (dest_host, dest_port)
                .to_socket_addrs()?
                .next()
                .ok_or_else(|| bad(&format!("socks5: {dest_host} did not resolve locally")))?;
            match ip.ip() {
                std::net::IpAddr::V4(v4) => {
                    req.push(0x01);
                    req.extend_from_slice(&v4.octets());
                }
                std::net::IpAddr::V6(v6) => {
                    req.push(0x04);
                    req.extend_from_slice(&v6.octets());
                }
            }
        }
    } else if let Ok(ip) = dest_host.parse::<std::net::Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = dest_host.parse::<std::net::Ipv6Addr>() {
        req.push(0x04);
        req.extend_from_slice(&ip.octets());
    } else {
        if dest_host.len() > 255 {
            return Err(bad("socks5h: domain name longer than 255 bytes"));
        }
        req.push(0x03);
        req.push(dest_host.len() as u8);
        req.extend_from_slice(dest_host.as_bytes());
    }
    req.extend_from_slice(&dest_port.to_be_bytes());
    s.write_all(&req)?;

    let mut resp = [0u8; 4];
    s.read_exact(&mut resp)?;
    if resp[0] != 0x05 || resp[1] != 0x00 {
        return Err(bad(&format!("socks5 connect {dest_host}:{dest_port} -> {}", resp[1])));
    }
    // Drain the bound address so the tunnel starts at payload bytes.
    match resp[3] {
        0x01 => {
            let mut a = [0u8; 4 + 2];
            s.read_exact(&mut a)?;
        }
        0x04 => {
            let mut a = [0u8; 16 + 2];
            s.read_exact(&mut a)?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l)?;
            let mut a = vec![0u8; l[0] as usize + 2];
            s.read_exact(&mut a)?;
        }
        _ => return Err(bad("socks5: bad bound address type")),
    }
    Ok(s)
}

/// SOCKS4 connect (CONNECT command, userid from the base64 `user:pass` token,
/// password is not part of SOCKS4). The destination is resolved locally: classic
/// SOCKS4 only carries an IPv4 literal, and `socks4` is the local-DNS scheme.
fn socks4_connect(
    mut s: TcpStream,
    token: Option<&str>,
    dest_host: &str,
    dest_port: u16,
) -> std::io::Result<TcpStream> {
    let bad = |m: &str| std::io::Error::new(std::io::ErrorKind::Other, m.to_string());
    let userid = match token {
        Some(t) => {
            let text = String::from_utf8_lossy(&crate::secret::b64_decode(t).ok_or_else(|| bad("socks4: malformed credentials"))?).into_owned();
            text.split_once(':').map(|(u, _)| u.to_string()).unwrap_or(text)
        }
        None => String::new(),
    };
    let ip: std::net::Ipv4Addr = match dest_host.parse() {
        Ok(ip) => ip,
        Err(_) => (dest_host, dest_port)
            .to_socket_addrs()?
            .find_map(|a| match a.ip() {
                std::net::IpAddr::V4(v4) => Some(v4),
                std::net::IpAddr::V6(_) => None,
            })
            .ok_or_else(|| bad(&format!("socks4: {dest_host} has no IPv4 address")))?,
    };
    let mut req = vec![0x04, 0x01];
    req.extend_from_slice(&dest_port.to_be_bytes());
    req.extend_from_slice(&ip.octets());
    req.extend_from_slice(userid.as_bytes());
    req.push(0x00);
    s.write_all(&req)?;
    let mut resp = [0u8; 8];
    s.read_exact(&mut resp)?;
    // 0x5a = request granted. The reply's VN is 0 (some servers echo 4).
    if resp[1] != 0x5a {
        return Err(bad(&format!("socks4 connect {dest_host}:{dest_port} -> code {}", resp[1])));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticated_https_proxy_is_rejected_before_connecting() {
        let err = start("https://synthetic-user:synthetic-pass@example.invalid:8443")
            .err()
            .unwrap();
        assert!(err.contains("without TLS"), "{err}");
    }

    #[test]
    fn bracketed_ipv6_authority_is_unwrapped() {
        assert_eq!(split_authority("[2001:db8::1]:8443", 443), Some(("2001:db8::1".into(), 8443)));
        assert_eq!(split_authority("[2001:db8::1]", 443), Some(("2001:db8::1".into(), 443)));
        assert_eq!(split_authority("example.com:8080", 443), Some(("example.com".into(), 8080)));
        assert_eq!(split_authority("example.com", 443), Some(("example.com".into(), 443)));
        assert_eq!(request_target("CONNECT [::1]:443 HTTP/1.1\r\n\r\n", true), Some(("::1".into(), 443)));
        assert_eq!(split_authority("[::1]:bad", 443), None);
    }

    #[test]
    fn socks5_rejects_credentials_that_do_not_fit_the_length_byte() {
        use std::io::{Read, Write};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut c, _)) = listener.accept() {
                let mut g = [0u8; 2];
                let _ = c.read_exact(&mut g);
                let mut m = vec![0u8; g[1] as usize];
                let _ = c.read_exact(&mut m);
                let _ = c.write_all(&[0x05, 0x02]);
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        });
        let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let long = format!("{}:pw", "u".repeat(256));
        let token = crate::secret::b64_encode(long.as_bytes());
        let err = socks_connect(s, Some(&token), "example.com", 443, true).unwrap_err();
        assert!(err.to_string().contains("255"), "{err}");
    }

    #[test]
    fn target_from_connect_and_host_header() {
        assert_eq!(
            request_target("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n", true),
            Some(("example.com".into(), 443))
        );
        assert_eq!(
            request_target("GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n", false),
            Some(("example.com".into(), 80))
        );
    }

    /// A fake SOCKS5 server that requires user/pass, then echoes bytes. Proves
    /// the relay's handshake is on the wire, not just in our heads.
    #[test]
    fn relay_tunnels_through_authenticated_socks5() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socks_port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut c = conn;
                    let mut g = [0u8; 2];
                    c.read_exact(&mut g).unwrap();
                    let mut m = vec![0u8; g[1] as usize];
                    c.read_exact(&mut m).unwrap();
                    assert!(m.contains(&0x02), "client must offer user/pass");
                    c.write_all(&[0x05, 0x02]).unwrap();
                    let mut v = [0u8; 2];
                    c.read_exact(&mut v).unwrap();
                    let mut u = vec![0u8; v[1] as usize];
                    c.read_exact(&mut u).unwrap();
                    let mut pl = [0u8; 1];
                    c.read_exact(&mut pl).unwrap();
                    let mut p = vec![0u8; pl[0] as usize];
                    c.read_exact(&mut p).unwrap();
                    assert_eq!(u, b"demoUser");
                    assert_eq!(p, b"demoPass");
                    c.write_all(&[0x01, 0x00]).unwrap();
                    let mut r = [0u8; 4];
                    c.read_exact(&mut r).unwrap();
                    assert_eq!(r[1], 0x01); // CONNECT
                    let mut rest = vec![0u8; if r[3] == 0x01 { 4 + 2 } else { 256 }];
                    let n = c.read(&mut rest).unwrap_or(0);
                    let _ = n;
                    c.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90]).unwrap();
                    // Echo everything, which is how the test client verifies the tunnel.
                    let mut b = [0u8; 1024];
                    loop {
                        match c.read(&mut b) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if c.write_all(&b[..n]).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let relay = start(&format!("socks5://demoUser:demoPass@127.0.0.1:{socks_port}")).unwrap();
        assert_eq!(relay.scheme, "http");
        let mut c = TcpStream::connect(("127.0.0.1", relay.port)).unwrap();
        c.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        c.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .unwrap();
        let mut head = [0u8; 39];
        c.read_exact(&mut head).unwrap();
        assert!(String::from_utf8_lossy(&head).contains("200"));
        c.write_all(b"ping").unwrap();
        let mut echo = [0u8; 4];
        c.read_exact(&mut echo).unwrap();
        assert_eq!(&echo, b"ping");
    }

    /// A fake SOCKS4 server: checks the CONNECT bytes (userid included) and echoes.
    #[test]
    fn relay_tunnels_through_socks4() {
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let tx = tx.clone();
                std::thread::spawn(move || {
                    let mut c = conn;
                    let mut head = [0u8; 8];
                    c.read_exact(&mut head).unwrap();
                    let mut uid = Vec::new();
                    let mut b = [0u8; 1];
                    loop {
                        c.read_exact(&mut b).unwrap();
                        if b[0] == 0 {
                            break;
                        }
                        uid.push(b[0]);
                    }
                    let mut req = head.to_vec();
                    req.extend_from_slice(&uid);
                    let _ = tx.send(req);
                    c.write_all(&[0x00, 0x5a, 0, 0, 127, 0, 0, 1]).unwrap();
                    let mut buf = [0u8; 64];
                    while let Ok(n) = c.read(&mut buf) {
                        if n == 0 || c.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let relay = start(&format!("socks4://alice:secret@127.0.0.1:{port}")).unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", relay.port)).unwrap();
        c.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        c.write_all(b"CONNECT 1.2.3.4:443 HTTP/1.1\r\nHost: 1.2.3.4:443\r\n\r\n").unwrap();
        let req = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        assert_eq!(&req[..2], &[0x04, 0x01]);
        assert_eq!(&req[2..4], &443u16.to_be_bytes());
        assert_eq!(&req[4..8], &[1, 2, 3, 4]);
        assert_eq!(&req[8..], b"alice");
        let mut head = [0u8; 39];
        c.read_exact(&mut head).unwrap();
        assert!(String::from_utf8_lossy(&head).contains("200"));
        c.write_all(b"ping").unwrap();
        let mut echo = [0u8; 4];
        c.read_exact(&mut echo).unwrap();
        assert_eq!(&echo, b"ping");
    }

    /// socks5h must ship the *hostname* inside the CONNECT (ATYP 0x03) so the
    /// proxy resolves it — no DNS leak. A fake server reports what it received.
    #[test]
    fn socks5h_asks_the_proxy_to_resolve() {
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socks_port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let tx = tx.clone();
                std::thread::spawn(move || {
                    let mut c = conn;
                    let mut g = [0u8; 2];
                    c.read_exact(&mut g).unwrap();
                    let mut m = vec![0u8; g[1] as usize];
                    c.read_exact(&mut m).unwrap();
                    c.write_all(&[0x05, 0x00]).unwrap(); // no auth
                    let mut r = [0u8; 4];
                    c.read_exact(&mut r).unwrap();
                    let mut tail = Vec::new();
                    if r[3] == 0x03 {
                        let mut l = [0u8; 1];
                        c.read_exact(&mut l).unwrap();
                        let mut name = vec![0u8; l[0] as usize + 2];
                        c.read_exact(&mut name).unwrap();
                        tail.push(l[0]);
                        tail.extend_from_slice(&name);
                    }
                    let mut req = r.to_vec();
                    req.extend_from_slice(&tail);
                    let _ = tx.send(req);
                    c.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90]).unwrap();
                    let mut b = [0u8; 64];
                    while let Ok(n) = c.read(&mut b) {
                        if n == 0 || c.write_all(&b[..n]).is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let relay = start(&format!("socks5h://127.0.0.1:{socks_port}")).unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", relay.port)).unwrap();
        c.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        c.write_all(b"CONNECT not-a-real-host.invalid:443 HTTP/1.1\r\nHost: not-a-real-host.invalid\r\n\r\n")
            .unwrap();
        let req = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        assert_eq!(req[3], 0x03, "socks5h must use ATYP=domain, got {req:?}");
        assert_eq!(req[4] as usize, "not-a-real-host.invalid".len());
        assert_eq!(&req[5..5 + req[4] as usize], b"not-a-real-host.invalid");
        assert_eq!(&req[5 + req[4] as usize..], 443u16.to_be_bytes());
    }

    /// A plain HTTP upstream proxy that refuses CONNECT (407). The relay must
    /// hand Chrome a 502 instead of silently leaving the tab hung.
    #[test]
    fn upstream_connect_refusal_becomes_502() {
        // `answer` decides what the fake upstream proxy replies to CONNECT.
        let fake = |answer: &'static [u8]| -> u16 {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            std::thread::spawn(move || {
                for conn in listener.incoming().flatten() {
                    let mut c = conn;
                    let mut head = Vec::new();
                    let mut b = [0u8; 512];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match c.read(&mut b) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&b[..n]),
                        }
                    }
                    c.write_all(answer).unwrap();
                    // Hold the socket open so the relay cannot mistake EOF for the
                    // answer it is waiting for.
                    std::thread::sleep(std::time::Duration::from_millis(300));
                }
            });
            port
        };

        let relay = start(&format!("http://u:p@127.0.0.1:{}", fake(
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n"
        )))
        .unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", relay.port)).unwrap();
        c.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        c.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n").unwrap();
        let mut reply = Vec::new();
        // The 502 closes the connection, so read to EOF.
        let mut b = [0u8; 512];
        while let Ok(n) = c.read(&mut b) {
            if n == 0 {
                break;
            }
            reply.extend_from_slice(&b[..n]);
        }
        let text = String::from_utf8_lossy(&reply);
        assert!(text.starts_with("HTTP/1.1 502"), "got {text:?}");
        assert!(!text.contains("200 Connection established"), "must not fake a tunnel: {text:?}");

        // A 200 upstream tunnel with payload glued to the head: those bytes must
        // reach the client, not be dropped with the head buffer.
        let relay = start(&format!("http://u:p@127.0.0.1:{}", fake(
            b"HTTP/1.1 200 Connection established\r\n\r\nHELLO"
        )))
        .unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", relay.port)).unwrap();
        c.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        c.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n").unwrap();
        let mut buf = Vec::new();
        let mut b = [0u8; 256];
        while !buf.windows(5).any(|w| w == b"HELLO") {
            match c.read(&mut b) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&b[..n]),
            }
        }
        assert!(buf.starts_with(b"HTTP/1.1 200 Connection established"), "{:?}", String::from_utf8_lossy(&buf));
        assert!(buf.ends_with(b"HELLO"), "buffered bytes past the head must be forwarded: {:?}", String::from_utf8_lossy(&buf));
    }

    /// The head reader caps how much either side can make us buffer.
    #[test]
    fn head_reader_caps_runaway_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.write_all(&vec![b'x'; 16 * 1024]);
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        });
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let err = read_head(&mut s, MAX_UPSTREAM_HEAD).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }
}
