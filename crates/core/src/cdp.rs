//! Minimal CDP client: one WebSocket, request/response by id, flat session mode.
//! No CDP crate — we only need ~6 methods.

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio_tungstenite::{tungstenite::Message, MaybeTlsStream, WebSocketStream};

pub struct Cdp {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    next_id: u64,
    /// Events that arrived while waiting for a response.
    pub events: Vec<Value>,
    /// Script pushed into every auto-attached worker target. Workers are a real
    /// hole: they run in their own JS realm, so a page's `new Worker(blob)` reads
    /// the *native* navigator unless the payload is injected here too.
    pub worker_script: Option<String>,
    /// Proxy exit coordinates for `Emulation.setGeolocationOverride`, set once
    /// by the launch path and applied to every tab it configures.
    pub geo: Option<(f64, f64)>,
}

impl Cdp {
    pub async fn connect(ws_url: &str) -> Result<Self, String> {
        let (ws, _) = tokio_tungstenite::connect_async(ws_url)
            .await
            .map_err(|e| format!("ws connect: {e}"))?;
        Ok(Cdp { ws, next_id: 1, events: Vec::new(), worker_script: None, geo: None })
    }

    /// Send one CDP command and wait for its reply. `session` targets an attached
    /// page in flat mode; `None` addresses the browser itself.
    ///
    /// Bounded, because a wedged browser otherwise hangs the caller forever.
    pub async fn call(&mut self, session: Option<&str>, method: &str, params: Value) -> Result<Value, String> {
        match tokio::time::timeout(
            std::time::Duration::from_secs(30),
            self.call_inner(session, method, params),
        )
        .await
        {
            Ok(r) => r,
            Err(_) => Err(format!("{method}: no answer in 30s")),
        }
    }

    async fn call_inner(&mut self, session: Option<&str>, method: &str, params: Value) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        let mut msg = json!({ "id": id, "method": method, "params": params });
        if let Some(s) = session {
            msg["sessionId"] = json!(s);
        }
        self.ws
            .send(Message::Text(msg.to_string()))
            .await
            .map_err(|e| format!("{method} send: {e}"))?;

        loop {
            let frame = match self.ws.next().await {
                Some(Ok(f)) => f,
                Some(Err(e)) => return Err(format!("{method}: {e}")),
                None => return Err(format!("{method}: socket closed")),
            };
            let text = match frame {
                Message::Text(t) => t,
                Message::Binary(b) => String::from_utf8_lossy(&b).into_owned(),
                Message::Close(_) => return Err(format!("{method}: closed")),
                _ => continue,
            };
            if text.trim().is_empty() {
                continue;
            }
            let v: Value = match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if v.get("id").and_then(Value::as_u64) != Some(id) {
                if let ("Target.attachedToTarget", Some(p)) =
                    (v.get("method").and_then(Value::as_str).unwrap_or(""), v.get("params"))
                {
                    let sid = p.get("sessionId").and_then(Value::as_str).unwrap_or("");
                    let kind = p
                        .get("targetInfo")
                        .and_then(|t| t.get("type"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if !sid.is_empty() {
                        self.setup_attached(sid, kind).await;
                    }
                }
                if v.get("method").is_some() {
                    self.events.push(v);
                }
                continue;
            }
            if let Some(err) = v.get("error") {
                return Err(format!("{method}: {err}"));
            }
            return Ok(v.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    /// Configure a target Chrome auto-attached to us. Workers get the payload
    /// evaluated directly (they have no document to hook), iframes get it as a
    /// new-document script; both then run un-paused.
    async fn setup_attached(&mut self, sid: &str, kind: &str) {
        if kind == "worker" || kind == "shared_worker" || kind == "service_worker" {
            if let Some(script) = self.worker_script.clone() {
                let _ = self
                    .send_only(sid, "Runtime.evaluate", &json!({ "expression": script }))
                    .await;
            }
        } else {
            let _ = self.send_only(sid, "Page.enable", &json!({})).await;
            if let Some(script) = self.worker_script.clone() {
                let _ = self
                    .send_only(sid, "Page.addScriptToEvaluateOnNewDocument", &json!({ "source": script }))
                    .await;
            }
        }
        let _ = self.send_only(sid, "Runtime.runIfWaitingForDebugger", &json!({})).await;
    }

    /// Fire-and-forget: the reply is ignored (it has a different id).
    async fn send_only(&mut self, session: &str, method: &str, params: &Value) -> Result<(), String> {
        let id = self.next_id;
        self.next_id += 1;
        let msg = json!({ "id": id, "method": method, "params": params, "sessionId": session });
        self.ws
            .send(Message::Text(msg.to_string()))
            .await
            .map_err(|e| format!("{method} send: {e}"))
    }

    /// `Runtime.evaluate` returning a JSON value; `awaitPromise` on by default so
    /// injected async stubs resolve.
    pub async fn eval(&mut self, session: Option<&str>, expr: &str) -> Result<Value, String> {
        let r = self
            .call(
                session,
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": true, "awaitPromise": true }),
            )
            .await?;
        if let Some(exc) = r.get("exceptionDetails") {
            return Err(format!("eval exception: {exc}"));
        }
        Ok(r.get("result").and_then(|x| x.get("value")).cloned().unwrap_or(Value::Null))
    }
}

/// Build the browser WebSocket URL from the port and the path on line 2 of
/// `DevToolsActivePort` (e.g. `/devtools/browser/<uuid>`).
pub fn ws_url(port: u16, path: &str) -> String {
    let path = path.trim();
    if path.starts_with('/') { format!("ws://127.0.0.1:{port}{path}") } else { format!("ws://127.0.0.1:{port}/{path}") }
}

fn ws_map() -> &'static std::sync::Mutex<std::collections::HashMap<u16, String>> {
    static MAP: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<u16, String>>> =
        std::sync::OnceLock::new();
    MAP.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Remember the WebSocket URL of a live port, discovered from
/// `DevToolsActivePort` by whichever caller read the file first. This replaces
/// the HTTP `/json/version` probe: every session entry point already resolves
/// the profile's port file, so the URL is known without asking Chrome.
pub fn remember_ws(port: u16, ws: String) {
    if let Ok(mut m) = ws_map().lock() {
        m.insert(port, ws);
    }
}

/// Wait until the CDP port accepts a TCP connection, then return its browser
/// WebSocket URL. The URL comes from `remember_ws`; if nobody registered the
/// port, fail instead of probing HTTP.
pub async fn wait_for_browser(port: u16, timeout_ms: u64) -> Result<String, String> {
    let start = std::time::Instant::now();
    loop {
        let ws = ws_map().lock().ok().and_then(|m| m.get(&port).cloned());
        if let Some(ws) = ws {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                return Ok(ws);
            }
        }
        if start.elapsed().as_millis() > u128::from(timeout_ms) {
            return Err(format!("no CDP answer on port {port}"));
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_ws_url_with_or_without_leading_slash() {
        assert_eq!(ws_url(9222, "/devtools/browser/abc"), "ws://127.0.0.1:9222/devtools/browser/abc");
        assert_eq!(ws_url(9222, "devtools/browser/abc\n"), "ws://127.0.0.1:9222/devtools/browser/abc");
    }
}
