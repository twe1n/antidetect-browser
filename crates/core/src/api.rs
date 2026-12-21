//! Local automation API. Opt-in, bound to 127.0.0.1, guarded by the token in
//! settings. Hand-rolled HTTP/1.1 on purpose: one dependency less, and the
//! surface is four endpoints — a framework would be more code than this.

use crate::settings::Settings;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub struct Api {
    /// Port actually bound (0 in settings means "pick one").
    pub port: u16,
    /// Current token, shared with the GUI so `rotate token` takes effect on
    /// the already-running server instead of only after a restart.
    pub token: std::sync::Arc<std::sync::RwLock<String>>,
    /// Fire to make `serve`'s accept loop exit and release the port.
    pub stop: Arc<tokio::sync::Notify>,
}

fn find_header(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_string())
    })
}

/// `Content-Length` body read, with a hard cap so a bad client can't eat RAM.
async fn read_body(stream: &mut tokio::net::TcpStream, head: &str, leftover: &[u8]) -> Result<String, String> {
    let len = find_header(head, "content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if len == 0 {
        return Ok(String::new());
    }
    if len > 8 * 1024 * 1024 {
        return Err("body too large".into());
    }
    let mut buf = vec![0u8; len];
    // Bytes read past the blank line already belong to the body: clients on
    // loopback send head and body in one packet, and read_head consumes both.
    let pre = leftover.len().min(len);
    buf[..pre].copy_from_slice(&leftover[..pre]);
    if pre < len {
        stream.read_exact(&mut buf[pre..]).await.map_err(|e| e.to_string())?;
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn respond(status: u16, body: Value) -> String {
    let text = body.to_string();
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        _ => "OK",
    };
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    )
}

/// Route table. `handler` gets (method, path segments, body) and returns
/// (status, json). Kept as a closure so the caller owns state.
pub type Reply<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, String>> + Send + 'a>>;

/// Cap on simultaneous connections: the API is loopback-only and used by one
/// automation script at a time; a stuck client must not spawn tasks forever.
const MAX_CONN: usize = 64;
/// Cap on request head bytes (method line + headers).
const MAX_HEAD: usize = 32 * 1024;

pub async fn serve<F>(
    settings: Settings,
    token: Arc<std::sync::RwLock<String>>,
    handler: F,
) -> Result<Api, String>
where
    F: for<'a> Fn(&'a str, &'a [String], &'a Value) -> Reply<'a> + Send + Sync + 'static,
{
    let listener = TcpListener::bind(("127.0.0.1", settings.api_port))
        .await
        .map_err(|e| format!("api bind :{}: {e}", settings.api_port))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let handler = Arc::new(handler);
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONN));
    let cell = Arc::clone(&token);
    let stop = Arc::new(tokio::sync::Notify::new());
    let stop_loop = Arc::clone(&stop);

    tokio::spawn(async move {
        loop {
            let (mut stream, _peer) = tokio::select! {
                _ = stop_loop.notified() => break,
                r = listener.accept() => match r {
                    Ok(x) => x,
                    Err(_) => break,
                },
            };
            let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else { continue };
            let token = Arc::clone(&cell);
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let _permit = permit;
                // Bounded read: a slow or stuck client releases the slot after
                // 10 s, and the head is read until the blank line, not just one
                // 8 KB chunk (which truncated long headers and split requests).
                let (head, leftover) = match tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    read_head(&mut stream),
                )
                .await
                {
                    Ok(Ok(h)) => h,
                    Ok(Err(e)) => {
                        let status = if e.contains("too large") { 431 } else { 400 };
                        let _ = stream
                            .write_all(respond(status, json!({ "error": e })).as_bytes())
                            .await;
                        return;
                    }
                    Err(_) => return,
                };
                let Some(first) = head.lines().next() else { return };
                let parts: Vec<&str> = first.split_whitespace().collect();
                let (method, path) = match parts.as_slice() {
                    [m, p, _] => (*m, *p),
                    _ => return,
                };
                let current = token.read().map(|t| t.clone()).unwrap_or_default();
                let (status, body) = if !authorized(&head, &current) {
                    (401, json!({ "error": "unauthorized: send X-API-Key" }))
                } else if path == "/health" {
                    (200, json!({ "ok": true, "version": env!("CARGO_PKG_VERSION") }))
                } else if let Some(rest) = path.strip_prefix("/api/v1/") {
                    // Query params (e.g. /audit?kind=launch&limit=20) are folded
                    // into the body object, so handlers read one JSON shape
                    // regardless of whether the input came from GET or POST.
                    let (pth, query) = match rest.split_once('?') {
                        Some((p, q)) => (p, q),
                        None => (rest, ""),
                    };
                    let segs: Vec<String> =
                        pth.split('/').filter(|s| !s.is_empty()).map(str::to_string).collect();
                    // A segment containing a separator or NUL (from an encoded
                    // path) must not reach handlers; answer 400 like bad input.
                    if let Some(bad) = segs.iter().find(|s| s.contains(['/', '\\', '\0'])) {
                        let _ = stream
                            .write_all(respond(400, json!({ "error": format!("bad path segment {bad:?}") })).as_bytes())
                            .await;
                        return;
                    }
                    // A profile id reaches handlers that touch disk before
                    // store::load (port files, launch logs, extensions), so the
                    // allowlist is enforced here too, not just by each handler.
                    if segs.first().map(String::as_str) == Some("profiles") && segs.len() >= 2 {
                        if let Err(e) = crate::store::valid_id(&segs[1]) {
                            let _ = stream
                                .write_all(respond(400, json!({ "error": e })).as_bytes())
                                .await;
                            return;
                        }
                    }
                    // Bound the body read too: declared Content-Length with a
                    // stalled sender must not pin a connection slot forever.
                    let mut body = match tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        read_body(&mut stream, &head, &leftover),
                    )
                    .await
                    {
                        Ok(Ok(b)) => serde_json::from_str::<Value>(&b).unwrap_or(Value::Null),
                        Ok(Err(e)) => {
                            let _ = stream.write_all(respond(400, json!({ "error": e })).as_bytes()).await;
                            return;
                        }
                        Err(_) => return,
                    };
                    if !query.is_empty() {
                        if !body.is_object() {
                            body = json!({});
                        }
                        for pair in query.split('&') {
                            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                            if let Some(obj) = body.as_object_mut() {
                                let key = percent_decode(k);
                                // A JSON body wins over the query string, and its
                                // values keep their types. Query values are text,
                                // so parse the two boolean literals; anything else
                                // stays a string.
                                let raw = percent_decode(v);
                                let val = match raw.as_str() {
                                    "true" => Value::Bool(true),
                                    "false" => Value::Bool(false),
                                    _ => Value::String(raw),
                                };
                                obj.entry(key).or_insert(val);
                            }
                        }
                    }
                    match handler(method, &segs, &body).await {
                        Ok(v) => (200, v),
                        Err(e) => (400, json!({ "error": e })),
                    }
                } else {
                    (404, json!({ "error": "no such endpoint" }))
                };
                let _ = stream.write_all(respond(status, body).as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    Ok(Api { port, token, stop })
}

/// A token cell seeded from the settings file. Shared between the running API
/// and the GUI so rotation is live.
pub fn token_cell(initial: &str) -> Arc<std::sync::RwLock<String>> {
    Arc::new(std::sync::RwLock::new(initial.to_string()))
}

/// Read the request head up to the blank line, with a hard byte cap. Returns the
/// decoded head (without trimming anything handlers depend on).
async fn read_head(stream: &mut tokio::net::TcpStream) -> Result<(String, Vec<u8>), String> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        // Look for the end of the head in what we already have; read more until
        // then. The terminator only counts when it ends at or before MAX_HEAD,
        // and the read is clamped so a client cannot push past the cap.
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            if pos + 4 <= MAX_HEAD {
                let rest = buf[pos + 4..].to_vec();
                return Ok((String::from_utf8_lossy(&buf[..pos + 4]).into_owned(), rest));
            }
            return Err("request head too large".into());
        }
        if buf.len() >= MAX_HEAD {
            return Err("request head too large".into());
        }
        let room = (MAX_HEAD + 3 - buf.len()).min(chunk.len());
        let n = stream.read(&mut chunk[..room]).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("connection closed before end of head".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Decode `%XX` and `+` in a query key/value. Invalid escapes stay literal.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => match std::str::from_utf8(&b[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok())
            {
                Some(byte) => {
                    out.push(byte);
                    i += 3;
                }
                None => {
                    out.push(b[i]);
                    i += 1;
                }
            },
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn authorized(head: &str, token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    if let Some(v) = find_header(head, "x-api-key") {
        if token_eq(&v, token) {
            return true;
        }
    }
    if let Some(v) = find_header(head, "authorization") {
        if let Some(rest) = v.strip_prefix("Bearer ") {
            if token_eq(rest.trim(), token) {
                return true;
            }
        }
    }
    false
}

/// Constant-time token comparison: compare every byte of the longer string,
/// folding the difference, so timing does not reveal a matching prefix.
fn token_eq(given: &str, expected: &str) -> bool {
    let (a, b) = (given.as_bytes(), expected.as_bytes());
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        diff |= (a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0)) as usize;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The API is how an operator automates launches, so the wire has to be real:
    /// bind an ephemeral port, send a raw request, get JSON back.
    #[tokio::test]
    async fn serves_async_routes_and_refuses_unauthenticated_calls() {
        let mut s = Settings::default();
        s.api_port = 0;
        s.api_token = "tok".into();
        let cell = token_cell("tok");
        let api = serve(s, cell, |method, segs, _body| {
            Box::pin(async move {
                Ok(json!({ "method": method, "path": segs.join("/") }))
            })
        })
        .await
        .unwrap();

        async fn hit(port: u16, head: &str) -> String {
            let mut st = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            st.write_all(head.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            st.read_to_end(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        }

        let ok = hit(
            api.port,
            "GET /api/v1/profiles/abc HTTP/1.1\r\nHost: x\r\nX-API-Key: tok\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
        assert!(ok.contains("profiles\\/abc") || ok.contains("profiles/abc"), "{ok}");

        let denied = hit(api.port, "GET /api/v1/profiles HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await;
        assert!(denied.starts_with("HTTP/1.1 401"), "{denied}");
    }

    #[test]
    fn auth_accepts_both_header_shapes_and_rejects_others() {
        let t = "abc123";
        assert!(authorized("GET / HTTP/1.1\r\nX-API-Key: abc123\r\n", t));
        assert!(authorized("GET / HTTP/1.1\r\nAuthorization: Bearer abc123\r\n", t));
        assert!(!authorized("GET / HTTP/1.1\r\nX-API-Key: nope\r\n", t));
        assert!(!authorized("GET / HTTP/1.1\r\n", t));
        // An empty token must never authorize: that would open the API to all.
        assert!(!authorized("GET / HTTP/1.1\r\nX-API-Key: \r\n", ""));
    }

    /// Rotation must reach the already-running server: the cell is read per
    /// request, so an old token stops working and the new one starts at once.
    #[tokio::test]
    async fn rotating_the_token_takes_effect_on_the_running_server() {
        let mut s = Settings::default();
        s.api_port = 0;
        s.api_token = "old".into();
        let cell = token_cell("old");
        let api = serve(s, Arc::clone(&cell), |_m, _s, _b| {
            Box::pin(async move { Ok(json!({ "ok": true })) })
        })
        .await
        .unwrap();
        async fn hit(port: u16, tok: &str) -> String {
            let mut st = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let req = format!("GET /api/v1/profiles HTTP/1.1\r\nHost: x\r\nX-API-Key: {tok}\r\nConnection: close\r\n\r\n");
            st.write_all(req.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            st.read_to_end(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        }
        assert!(hit(api.port, "old").await.starts_with("HTTP/1.1 200"));
        *cell.write().unwrap() = "new".into();
        assert!(hit(api.port, "old").await.starts_with("HTTP/1.1 401"), "old token must stop working");
        assert!(hit(api.port, "new").await.starts_with("HTTP/1.1 200"), "new token must work without restart");
    }

    /// A head split across TCP writes (and longer than one read chunk) must
    /// still parse instead of being truncated.
    #[tokio::test]
    async fn head_split_across_writes_is_reassembled() {
        let mut s = Settings::default();
        s.api_port = 0;
        s.api_token = "tok".into();
        let api = serve(s, token_cell("tok"), |_m, _s, _b| {
            Box::pin(async move { Ok(json!({ "ok": true })) })
        })
        .await
        .unwrap();
        let mut st = tokio::net::TcpStream::connect(("127.0.0.1", api.port)).await.unwrap();
        st.write_all(b"GET /api/v1/profiles HTTP/1.1\r\nHost: x\r\n").await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        st.write_all(b"X-API-Key: tok\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut buf = Vec::new();
        st.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    }

    /// Ids are used as folder names below the data root, so a malformed id in
    /// the URL must be refused at the wire (400) before any route handler can
    /// turn it into a path like `profiles/../settings.json`.
    #[tokio::test]
    async fn refuses_invalid_profile_ids_and_oversized_heads() {
        let mut s = Settings::default();
        s.api_port = 0;
        s.api_token = "tok".into();
        let api = serve(s, token_cell("tok"), |_m, segs, _b| {
            Box::pin(async move { Ok(json!({ "segs": segs })) })
        })
        .await
        .unwrap();
        async fn hit(port: u16, head: &str) -> String {
            let mut st = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            st.write_all(head.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            let _ = st.read_to_end(&mut buf).await;
            String::from_utf8_lossy(&buf).into_owned()
        }
        for id in ["..", ".", "CON", "bad%2Aid", "trail."] {
            let out = hit(
                api.port,
                &format!("GET /api/v1/profiles/{id} HTTP/1.1\r\nHost: x\r\nX-API-Key: tok\r\nConnection: close\r\n\r\n"),
            )
            .await;
            assert!(out.starts_with("HTTP/1.1 400"), "{id}: {out}");
        }
        let huge = format!(
            "GET /api/v1/profiles HTTP/1.1\r\nHost: x\r\nX-Filler: {}\r\n\r\n",
            "a".repeat(40_000)
        );
        // Windows may RST a connection with unread bytes, discarding the 431;
        // either way the oversized head must never reach a handler (no 2xx).
        let out = hit(api.port, &huge).await;
        assert!(!out.starts_with("HTTP/1.1 2"), "{out}");
        assert!(out.is_empty() || out.starts_with("HTTP/1.1 431"), "{out}");
    }

    /// A client that sends head and body in one write (curl, browsers, most
    /// HTTP libraries on loopback) must get its JSON through, not hang for
    /// the body timeout because the body was eaten along with the head.
    #[tokio::test]
    async fn body_sent_in_the_same_packet_as_the_head_reaches_the_handler() {
        let mut s = Settings::default();
        s.api_port = 0;
        s.api_token = "tok".into();
        let api = serve(s, token_cell("tok"), |_m, _segs, body| {
            let seen = body.get("name").cloned().unwrap_or(Value::Null);
            Box::pin(async move { Ok(json!({ "name": seen })) })
        })
        .await
        .unwrap();
        let payload = r#"{"name":"loop"}"#;
        let req = format!(
            "POST /api/v1/profiles/new HTTP/1.1\r\nHost: x\r\nX-API-Key: tok\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        let mut st = tokio::net::TcpStream::connect(("127.0.0.1", api.port)).await.unwrap();
        st.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(3), st.read_to_end(&mut buf))
            .await
            .expect("server answered instead of timing out")
            .unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
        assert!(text.contains(r#"{"name":"loop"}"#), "{text}");
    }

    #[tokio::test]
    async fn body_split_across_writes_after_the_head_is_still_read() {
        let mut s = Settings::default();
        s.api_port = 0;
        s.api_token = "tok".into();
        let api = serve(s, token_cell("tok"), |_m, _segs, body| {
            Box::pin(async move { Ok(json!({ "name": body.get("name") })) })
        })
        .await
        .unwrap();
        let mut st = tokio::net::TcpStream::connect(("127.0.0.1", api.port)).await.unwrap();
        st.write_all(b"POST /api/v1/x HTTP/1.1\r\nHost: x\r\nX-API-Key: tok\r\nContent-Length: 16\r\nConnection: close\r\n\r\n{\"na").await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        st.write_all(b"me\":\"split\"}").await.unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(3), st.read_to_end(&mut buf))
            .await
            .expect("server answered instead of timing out")
            .unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
        assert!(text.contains(r#""name":"split""#), "{text}");
    }

    #[test]
    fn percent_decode_handles_escapes_and_plus() {
        assert_eq!(super::percent_decode("launch%20ok"), "launch ok");
        assert_eq!(super::percent_decode("a+b"), "a b");
        assert_eq!(super::percent_decode("bad%zz%"), "bad%zz%");
        assert_eq!(super::percent_decode("%D0%BF"), "п");
    }
}
