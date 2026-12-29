//! Simulated smart TV: a fake CDP endpoint for E2E tests and demos.
//!
//! Speaks enough CDP to exercise CDPInterceptor end to end: `/json/list`
//! discovery, `Browser.getVersion`, `Network.enable` with
//! `Network.requestWillBeSent`/`responseReceived`/`loadingFinished` events
//! (plus `Network.getResponseBody`), `Fetch.enable` with request/response
//! stage `Fetch.requestPaused` when patterns match, `Fetch.getResponseBody`,
//! continue/fulfill/fail, and a legacy mode where Fetch is unavailable and
//! `Network.requestIntercepted` is used instead (old TV engines). With no
//! interception enabled the scripted calls still run and are merely
//! observed via Network events, like a real TV with the default rule set.
//! The simulated app makes scripted backend calls; what it finally receives
//! is recorded so tests can assert on it.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;

#[derive(Debug, Clone)]
pub struct SimulatorConfig {
    pub flavour: String,
    pub legacy_only: bool,
    /// v0.4.4: `Fetch.enable` returns ok but `Fetch.requestPaused` is
    /// never emitted (the LG 2022 / webOS 4.6 silent-Fetch behaviour);
    /// legacy Network interception still works.
    pub fetch_silent: bool,
    /// Report this Chrome major in Browser.getVersion / user agent
    /// (e.g. 53 for webOS 4.6) instead of the flavour default.
    pub chrome_major: Option<u32>,
}

impl Default for SimulatorConfig {
    fn default() -> Self {
        Self {
            flavour: "webos".into(),
            legacy_only: false,
            fetch_silent: false,
            chrome_major: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct AppOutcome {
    pub method: String,
    pub url: String,
    pub kind: String,
    pub status: Option<u16>,
    pub body: Option<String>,
    pub error: Option<String>,
    /// Response headers the simulated app received (fulfilled responses).
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Default)]
struct SimState {
    outcomes: Vec<AppOutcome>,
    network_enabled: bool,
    fetch_enabled: bool,
    legacy_enabled: bool,
    patterns: Vec<Value>,
    legacy_patterns: Vec<Value>,
    response_bodies: std::collections::HashMap<String, String>,
    run_requested: bool,
    custom_calls: std::collections::VecDeque<(String, String, Option<String>, Option<String>)>,
    /// v0.6.4 test hook: drop the CDP socket under the client.
    close_requested: bool,
    connected: bool,
    commands: Vec<String>,
}

pub struct Simulator {
    pub port: u16,
    state: Arc<Mutex<SimState>>,
    config: SimulatorConfig,
    _task: tokio::task::JoinHandle<()>,
}

impl Simulator {
    pub async fn start(config: SimulatorConfig) -> std::io::Result<Self> {
        Self::start_on(0, config).await
    }

    pub async fn start_on(port: u16, config: SimulatorConfig) -> std::io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", port)).await?;
        let port = listener.local_addr()?.port();
        let state = Arc::new(Mutex::new(SimState::default()));
        let task_state = state.clone();
        let task_config = config.clone();
        let task = tokio::spawn(async move {
            #[allow(clippy::while_let_loop)]
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        let state = task_state.clone();
                        let config = task_config.clone();
                        tokio::spawn(async move {
                            handle_connection(stream, port, state, config).await;
                        });
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            port,
            state,
            config,
            _task: task,
        })
    }

    pub fn discovery_url(&self) -> String {
        format!("http://127.0.0.1:{}/json/list", self.port)
    }
    pub fn ws_url(&self) -> String {
        format!("ws://127.0.0.1:{}/devtools/page/sim-1", self.port)
    }
    pub fn flavour(&self) -> &str {
        &self.config.flavour
    }
    pub fn run_app_traffic(&self) {
        self.state.lock().expect("sim lock").run_requested = true;
    }
    /// Queue one custom app call (any method/URL/body) for E2E tests.
    pub fn run_call(&self, method: &str, url: &str, body: Option<&str>) {
        self.run_typed_call(method, url, body, None);
    }
    /// Queue one custom app call with a CDP resource type (Image/Font/…).
    pub fn run_typed_call(
        &self,
        method: &str,
        url: &str,
        body: Option<&str>,
        resource_type: Option<&str>,
    ) {
        self.state
            .lock()
            .expect("sim lock")
            .custom_calls
            .push_back((
                method.into(),
                url.into(),
                body.map(str::to_owned),
                resource_type.map(str::to_owned),
            ));
    }
    /// v0.6.4: kill the CDP WebSocket like a TV app restart / socket drop.
    pub fn drop_connection(&self) {
        self.state.lock().expect("sim lock").close_requested = true;
    }
    pub fn outcomes(&self) -> Vec<AppOutcome> {
        self.state.lock().expect("sim lock").outcomes.clone()
    }
    pub fn commands(&self) -> Vec<String> {
        self.state.lock().expect("sim lock").commands.clone()
    }
    pub fn is_connected(&self) -> bool {
        self.state.lock().expect("sim lock").connected
    }
    pub async fn wait_for_outcomes(
        &self,
        count: usize,
        timeout: std::time::Duration,
    ) -> Vec<AppOutcome> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let outcomes = self.outcomes();
            if outcomes.len() >= count || tokio::time::Instant::now() > deadline {
                return outcomes;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    }
}

fn backend_with(
    method: &str,
    url: &str,
    request_body: Option<&str>,
    request_headers: &BTreeMap<String, String>,
) -> (u16, String) {
    if url.starts_with("file://")
        || url.contains(".png")
        || url.contains(".woff")
        || url.contains(".mp4")
    {
        return (200, "BINARY-BODY-SHOULD-NOT-BE-FETCHED".into());
    }
    if url.contains("/api/echo") {
        return (
            200,
            json!({
                "method": method,
                "url": url,
                "body": request_body,
                "headers": request_headers,
            })
            .to_string(),
        );
    }
    if url.contains("/identity-v2/v2/login/codes/") {
        return (200, r#"{"code":"real-code","status":"ok"}"#.into());
    }
    if url.contains("/api/unavailable") {
        return (503, r#"{"error":"unavailable"}"#.into());
    }
    if url.contains("/api/catalog") {
        (
            200,
            r#"{"items":[{"id":1,"title":"Film One"},{"id":2,"title":"Film Two"}],"total":2}"#
                .into(),
        )
    } else if url.contains("/api/login") {
        (
            200,
            r#"{"token":"real-token","user":{"name":"Kilany","premium":false}}"#.into(),
        )
    } else if url.contains("/api/profile") {
        (
            200,
            r#"{"name":"Kilany","premium":false,"limits":{"screens":1}}"#.into(),
        )
    } else if url.contains("/api/flaky") {
        (200, r#"{"ok":true}"#.into())
    } else if method == "POST" {
        (201, r#"{"created":true}"#.into())
    } else {
        (404, r#"{"error":"not_found"}"#.into())
    }
}

fn scripted_calls() -> Vec<(String, String, Option<String>, Option<String>)> {
    vec![
        (
            "GET".into(),
            "https://api.example.com/api/catalog?limit=10".into(),
            None,
            None,
        ),
        (
            "POST".into(),
            "https://api.example.com/api/login".into(),
            Some(r#"{"username":"kilany","password":"hunter2"}"#.into()),
            None,
        ),
        (
            "GET".into(),
            "https://api.example.com/api/profile".into(),
            None,
            None,
        ),
        (
            "GET".into(),
            "https://api.example.com/api/flaky".into(),
            None,
            None,
        ),
        (
            "GET".into(),
            "https://api.example.com/api/flaky".into(),
            None,
            None,
        ),
        (
            "GET".into(),
            "https://api.example.com/api/flaky".into(),
            None,
            None,
        ),
    ]
}

fn browser_product(config: &SimulatorConfig) -> String {
    if let Some(major) = config.chrome_major {
        return format!("Chrome/{major}.0.2785.0 (simulated {})", config.flavour);
    }
    match config.flavour.as_str() {
        "tizen" => "Chrome/120.0.6099.0 (simulated Tizen)".into(),
        "chromium" => "Chrome/131.0.6778.0 (simulated Chromium)".into(),
        _ => "Chrome/108.0.5359.0 (simulated webOS)".into(),
    }
}

fn user_agent(config: &SimulatorConfig) -> String {
    let major = config
        .chrome_major
        .unwrap_or(match config.flavour.as_str() {
            "tizen" => 120,
            "chromium" => 131,
            _ => 108,
        });
    format!(
        "Mozilla/5.0 (SMART-TV; Linux; Tizen) AppleWebKit/537.36 Chrome/{major}.0.2785.0 Safari/537.36 SimulatedTV/1.0 {}",
        config.flavour
    )
}

async fn handle_connection(
    mut stream: TcpStream,
    port: u16,
    state: Arc<Mutex<SimState>>,
    config: SimulatorConfig,
) {
    let mut buf = [0u8; 4096];
    let n = match stream.peek(&mut buf).await {
        Ok(n) => n,
        Err(_) => return,
    };
    let head = String::from_utf8_lossy(&buf[..n]).into_owned();
    if head.to_ascii_lowercase().contains("upgrade: websocket") {
        handle_ws(stream, state, config).await;
        return;
    }
    let mut request = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                request.extend_from_slice(&chunk[..n]);
                if request.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(_) => return,
        }
    }
    let request = String::from_utf8_lossy(&request).into_owned();
    let path = request.split_whitespace().nth(1).unwrap_or("/").to_owned();
    let (status, body) = if path.starts_with("/json/list") || path == "/json" {
        (
            200,
            json!([
                {
                    "id": "sim-1", "type": "page",
                    "title": format!("Simulated {} app", config.flavour),
                    "url": "https://tv.example.com/app",
                    "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/page/sim-1")
                },
                {
                    "id": "sim-2", "type": "page",
                    "title": "Second tab (simulated)",
                    "url": "https://tv.example.com/settings",
                    "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/page/sim-2")
                }
            ])
            .to_string(),
        )
    } else if path.starts_with("/json/version") {
        (
            200,
            json!({
                "Browser": browser_product(&config),
                "Protocol-Version": "1.3",
                "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/browser/sim")
            })
            .to_string(),
        )
    } else if path.starts_with("/simulator/run") {
        state.lock().expect("sim lock").run_requested = true;
        (200, json!({"ok": true}).to_string())
    } else if path.starts_with("/simulator/state") {
        let s = state.lock().expect("sim lock");
        (
            200,
            json!({
                "connected": s.connected,
                "network_enabled": s.network_enabled,
                "fetch_enabled": s.fetch_enabled,
                "legacy_enabled": s.legacy_enabled,
                "outcomes": s.outcomes,
                "commands": s.commands,
            })
            .to_string(),
        )
    } else {
        (404, json!({"error": "not found"}).to_string())
    };
    let response = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
}

type WsStream = tokio_tungstenite::WebSocketStream<TcpStream>;

async fn send_json(ws: &mut WsStream, value: Value) -> bool {
    ws.send(Message::Text(value.to_string().into()))
        .await
        .is_ok()
}

async fn handle_command(
    ws: &mut WsStream,
    state: &Arc<Mutex<SimState>>,
    config: &SimulatorConfig,
    value: &Value,
) {
    let id = value.get("id").cloned().unwrap_or(Value::Null);
    let method = value
        .get("method")
        .and_then(|m| m.as_str())
        .unwrap_or_default();
    let params = value.get("params").cloned().unwrap_or(Value::Null);
    state
        .lock()
        .expect("sim lock")
        .commands
        .push(method.to_owned());
    let reply = match method {
        "Page.captureScreenshot" => json!({"id": id, "result": {
            // 1x1 transparent PNG.
            "data": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII="
        }}),
        "Target.getTargets" => json!({"id": id, "result": {"targetInfos": [
            {"targetId": "sim-1", "type": "page", "title": "Simulated app", "url": "https://tv.example.com/app"},
            {"targetId": "sim-2", "type": "page", "title": "Second tab (simulated)", "url": "https://tv.example.com/settings"}
        ]}}),
        "Browser.getVersion" => json!({"id": id, "result": {
            "product": browser_product(config),
            "protocolVersion": "1.3",
            "userAgent": user_agent(config),
        }}),
        "Runtime.evaluate" => {
            let expression = params
                .get("expression")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            if expression.contains("navigator.userAgent") {
                json!({"id": id, "result": {"result": {
                    "type": "string", "value": user_agent(config)
                }}})
            } else {
                json!({"id": id, "result": {"result": {"type": "undefined"}}})
            }
        }
        "Network.getResponseBodyForInterception" => {
            let interception_id = params
                .get("interceptionId")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            match state
                .lock()
                .expect("sim lock")
                .response_bodies
                .get(interception_id)
                .cloned()
            {
                Some(body) => {
                    json!({"id": id, "result": {"body": body, "base64Encoded": false}})
                }
                None => json!({"id": id, "error": {
                    "code": -32000, "message": "No resource with given identifier found"
                }}),
            }
        }
        "Fetch.enable" => {
            if config.legacy_only {
                json!({"id": id, "error": {"code": -32601, "message": "'Fetch.enable' wasn't found"}})
            } else {
                let mut s = state.lock().expect("sim lock");
                s.fetch_enabled = true;
                s.patterns = params
                    .get("patterns")
                    .and_then(|p| p.as_array())
                    .cloned()
                    .unwrap_or_default();
                json!({"id": id, "result": {}})
            }
        }
        "Fetch.disable" => {
            let mut s = state.lock().expect("sim lock");
            s.fetch_enabled = false;
            s.patterns.clear();
            json!({"id": id, "result": {}})
        }
        "Network.enable" => {
            state.lock().expect("sim lock").network_enabled = true;
            json!({"id": id, "result": {}})
        }
        "Network.disable" => {
            state.lock().expect("sim lock").network_enabled = false;
            json!({"id": id, "result": {}})
        }
        "Network.getResponseBody" => {
            let request_id = params
                .get("requestId")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            match state
                .lock()
                .expect("sim lock")
                .response_bodies
                .get(request_id)
                .cloned()
            {
                Some(body) => {
                    json!({"id": id, "result": {"body": body, "base64Encoded": false}})
                }
                None => json!({"id": id, "error": {
                    "code": -32000, "message": "No resource with given identifier found"
                }}),
            }
        }
        "Network.setRequestInterception" => {
            let mut s = state.lock().expect("sim lock");
            s.legacy_patterns = params
                .get("patterns")
                .and_then(|p| p.as_array())
                .cloned()
                .unwrap_or_default();
            s.legacy_enabled = !s.legacy_patterns.is_empty();
            json!({"id": id, "result": {}})
        }
        _ => json!({"id": id, "result": {}}),
    };
    send_json(ws, reply).await;
}

async fn handle_ws(stream: TcpStream, state: Arc<Mutex<SimState>>, config: SimulatorConfig) {
    let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
        return;
    };
    state.lock().expect("sim lock").connected = true;
    let mut counter = 0u64;
    loop {
        if state.lock().expect("sim lock").close_requested {
            state.lock().expect("sim lock").close_requested = false;
            let _ = ws.send(Message::Close(None)).await;
            break;
        }
        let (run, custom) = {
            let mut s = state.lock().expect("sim lock");
            // Calls run as soon as the Network domain is on, even with no
            // interception at all (the default rule set on a real TV).
            let ready = s.network_enabled || s.fetch_enabled || s.legacy_enabled;
            let run = s.run_requested && ready;
            if run {
                s.run_requested = false;
            }
            let custom = if ready {
                s.custom_calls.drain(..).collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            (run, custom)
        };
        if run || !custom.is_empty() {
            let calls = if custom.is_empty() {
                scripted_calls()
            } else {
                custom
            };
            // WebSocket + console flavour for the viewers.
            send_json(
                &mut ws,
                json!({"method": "Network.webSocketCreated", "params": {
                    "requestId": "sim-ws-1", "url": "wss://api.example.com/live"
                }}),
            )
            .await;
            send_json(&mut ws, json!({"method": "Network.webSocketFrameSent", "params": {
                "requestId": "sim-ws-1", "response": {"opcode": 1, "payloadData": "{\"type\":\"ping\"}"}
            }})).await;
            send_json(&mut ws, json!({"method": "Network.webSocketFrameReceived", "params": {
                "requestId": "sim-ws-1", "response": {"opcode": 1, "payloadData": "{\"type\":\"pong\"}"}
            }})).await;
            send_json(
                &mut ws,
                json!({"method": "Runtime.consoleAPICalled", "params": {
                    "type": "log", "args": [{"type": "string", "value": "Simulated app booted"}]
                }}),
            )
            .await;
            for (method, url, body, resource_type) in calls {
                counter += 1;
                match simulate_call(
                    &mut ws,
                    &state,
                    &config,
                    counter,
                    &method,
                    &url,
                    body.as_deref(),
                    resource_type.as_deref().unwrap_or("Fetch"),
                )
                .await
                {
                    Some(outcome) => state.lock().expect("sim lock").outcomes.push(outcome),
                    None => {
                        state.lock().expect("sim lock").connected = false;
                        return;
                    }
                }
            }
            continue;
        }
        match tokio::time::timeout(std::time::Duration::from_millis(100), ws.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => {
                if let Ok(value) = serde_json::from_str::<Value>(&text) {
                    handle_command(&mut ws, &state, &config, &value).await;
                }
            }
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) => break,
            Ok(Some(Err(_))) => break,
            _ => {}
        }
    }
    state.lock().expect("sim lock").connected = false;
}

async fn wait_resolution(
    ws: &mut WsStream,
    state: &Arc<Mutex<SimState>>,
    config: &SimulatorConfig,
    mut answer: impl FnMut(&str, &Value) -> Option<Value>,
) -> Option<(String, Value)> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        if state.lock().expect("sim lock").close_requested {
            state.lock().expect("sim lock").close_requested = false;
            let _ = ws.send(Message::Close(None)).await;
            return None;
        }
        if tokio::time::Instant::now() > deadline {
            return None;
        }
        match tokio::time::timeout(std::time::Duration::from_millis(100), ws.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => {
                let Ok(value) = serde_json::from_str::<Value>(&text) else {
                    continue;
                };
                let method = value
                    .get("method")
                    .and_then(|m| m.as_str())
                    .unwrap_or_default()
                    .to_owned();
                let id = value.get("id").cloned().unwrap_or(Value::Null);
                let params = value.get("params").cloned().unwrap_or(Value::Null);
                if let Some(result) = answer(&method, &params) {
                    send_json(ws, json!({"id": id, "result": result})).await;
                    continue;
                }
                match method.as_str() {
                    "Fetch.continueRequest"
                    | "Fetch.continueResponse"
                    | "Fetch.fulfillRequest"
                    | "Fetch.failRequest"
                    | "Network.continueInterceptedRequest" => {
                        send_json(ws, json!({"id": id, "result": {}})).await;
                        return Some((method, params));
                    }
                    _ => handle_command(ws, state, config, &value).await,
                }
            }
            // 100ms poll tick (close/deadline checks above), not a failure.
            Err(_) => continue,
            _ => return None,
        }
    }
}

fn pattern_matches(patterns: &[Value], url: &str, stage: &str) -> bool {
    if patterns.is_empty() {
        return true;
    }
    patterns.iter().any(|p| {
        let pattern = p.get("urlPattern").and_then(|v| v.as_str()).unwrap_or("*");
        let pstage = p
            .get("requestStage")
            .or_else(|| p.get("interceptionStage"))
            .and_then(|v| v.as_str())
            .unwrap_or("Request");
        if pstage != stage {
            return false;
        }
        let needle = pattern.trim_matches('*');
        needle.is_empty() || url.contains(needle)
    })
}

fn fulfilled_outcome(method: &str, url: &str, params: &Value) -> AppOutcome {
    let status = params
        .get("responseCode")
        .and_then(|v| v.as_u64())
        .map(|s| s as u16);
    let body = params
        .get("body")
        .and_then(|v| v.as_str())
        .and_then(|b| BASE64.decode(b).ok())
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
    AppOutcome {
        method: method.into(),
        url: url.into(),
        kind: "response".into(),
        status,
        body,
        error: None,
        headers: params
            .get("responseHeaders")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|h| {
                        Some((
                            h.get("name")?.as_str()?.to_ascii_lowercase(),
                            h.get("value")?.as_str()?.to_owned(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default(),
    }
}

fn network_timestamp() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

async fn emit_request_will_be_sent(
    ws: &mut WsStream,
    request_id: &str,
    method: &str,
    url: &str,
    headers: &BTreeMap<String, String>,
    body: Option<&str>,
    resource_type: &str,
) {
    send_json(
        ws,
        json!({"method": "Network.requestWillBeSent", "params": {
            "requestId": request_id,
            "loaderId": "sim-loader",
            "documentURL": "https://tv.example.com/app",
            "request": {"url": url, "method": method, "headers": headers, "postData": body},
            "timestamp": network_timestamp(),
            "type": resource_type,
        }}),
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn emit_response_received(
    ws: &mut WsStream,
    state: &Arc<Mutex<SimState>>,
    request_id: &str,
    url: &str,
    status: u16,
    headers: &BTreeMap<String, String>,
    body: &str,
    resource_type: &str,
) {
    state
        .lock()
        .expect("sim lock")
        .response_bodies
        .insert(request_id.to_owned(), body.to_owned());
    send_json(
        ws,
        json!({"method": "Network.responseReceived", "params": {
            "requestId": request_id,
            "loaderId": "sim-loader",
            "timestamp": network_timestamp(),
            "type": resource_type,
            "response": {
                "url": url, "status": status, "statusText": "",
                "headers": headers, "mimeType": "application/json",
            },
        }}),
    )
    .await;
}

async fn emit_loading_finished(ws: &mut WsStream, request_id: &str, body: &str) {
    send_json(
        ws,
        json!({"method": "Network.loadingFinished", "params": {
            "requestId": request_id,
            "timestamp": network_timestamp(),
            "encodedDataLength": body.len(),
        }}),
    )
    .await;
}

async fn emit_loading_failed(ws: &mut WsStream, request_id: &str, error: &str) {
    send_json(
        ws,
        json!({"method": "Network.loadingFailed", "params": {
            "requestId": request_id,
            "timestamp": network_timestamp(),
            "type": "Fetch",
            "errorText": error,
        }}),
    )
    .await;
}

fn backend_response_headers(body: &str) -> BTreeMap<String, String> {
    [
        ("content-type".into(), "application/json".into()),
        ("content-length".into(), body.len().to_string()),
        (
            "set-cookie".into(),
            "session=sim-session; Path=/; HttpOnly".into(),
        ),
    ]
    .into_iter()
    .collect()
}

fn raw_outcome(method: &str, url: &str, raw_b64: &str) -> AppOutcome {
    let decoded = BASE64.decode(raw_b64).unwrap_or_default();
    let text = String::from_utf8_lossy(&decoded).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok());
    let (head, body) = match text.split_once("\r\n\r\n") {
        Some((head, body)) => (head.to_owned(), Some(body.to_owned())),
        None => (text.clone(), None),
    };
    let headers = head
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    AppOutcome {
        method: method.into(),
        url: url.into(),
        kind: "response".into(),
        status,
        body,
        error: None,
        headers,
    }
}

#[allow(clippy::too_many_arguments)]
async fn simulate_call(
    ws: &mut WsStream,
    state: &Arc<Mutex<SimState>>,
    config: &SimulatorConfig,
    counter: u64,
    method: &str,
    url: &str,
    body: Option<&str>,
    resource_type: &str,
) -> Option<AppOutcome> {
    let request_id = format!("sim-req-{counter}");
    let (network_enabled, fetch_enabled, legacy, patterns, legacy_patterns) = {
        let s = state.lock().expect("sim lock");
        (
            s.network_enabled,
            s.fetch_enabled,
            s.legacy_enabled && (!s.fetch_enabled || config.fetch_silent),
            s.patterns.clone(),
            s.legacy_patterns.clone(),
        )
    };
    let headers: BTreeMap<String, String> = [
        ("authorization".into(), "Bearer app-token".into()),
        ("content-type".into(), "application/json".into()),
    ]
    .into_iter()
    .collect();

    if network_enabled {
        emit_request_will_be_sent(ws, &request_id, method, url, &headers, body, resource_type)
            .await;
    }

    if legacy
        && (pattern_matches(&legacy_patterns, url, "Request")
            || pattern_matches(&legacy_patterns, url, "HeadersReceived"))
    {
        let mut params = json!({});
        if pattern_matches(&legacy_patterns, url, "Request") {
            send_json(
                ws,
                json!({"method": "Network.requestIntercepted", "params": {
                    "interceptionId": request_id,
                    "request": {"method": method, "url": url, "headers": headers, "postData": body},
                    "resourceType": "Fetch",
                    "isNavigationRequest": false
                }}),
            )
            .await;
            let (_, resolution_params) = wait_resolution(ws, state, config, |_, _| None).await?;
            params = resolution_params;
        }
        if let Some(error) = params.get("errorReason").and_then(|v| v.as_str()) {
            let error = error.to_owned();
            if network_enabled {
                emit_loading_failed(ws, &request_id, &error).await;
            }
            return Some(AppOutcome {
                method: method.into(),
                url: url.into(),
                kind: "error".into(),
                status: None,
                body: None,
                error: Some(error),
                headers: BTreeMap::new(),
            });
        }
        if let Some(raw) = params.get("rawResponse").and_then(|v| v.as_str()) {
            let outcome = raw_outcome(method, url, raw);
            if network_enabled {
                if let (Some(status), Some(body)) = (outcome.status, &outcome.body) {
                    emit_response_received(
                        ws,
                        state,
                        &request_id,
                        url,
                        status,
                        &outcome.headers,
                        body,
                        resource_type,
                    )
                    .await;
                    emit_loading_finished(ws, &request_id, body).await;
                }
            }
            return Some(outcome);
        }
        let effective_url = params
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or(url)
            .to_owned();
        let effective_method = params
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or(method)
            .to_owned();
        let effective_body = params
            .get("postData")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .or_else(|| body.map(str::to_owned));
        let (status, body) = backend_with(
            &effective_method,
            &effective_url,
            effective_body.as_deref(),
            &headers,
        );
        let response_headers = backend_response_headers(&body);
        if network_enabled {
            emit_response_received(
                ws,
                state,
                &request_id,
                url,
                status,
                &response_headers,
                &body,
                resource_type,
            )
            .await;
        }
        // HeadersReceived stage: pause with the real status/headers; the
        // client may fetch the body via getResponseBodyForInterception
        // and answer with a rebuilt rawResponse.
        if pattern_matches(&legacy_patterns, url, "HeadersReceived") {
            state
                .lock()
                .expect("sim lock")
                .response_bodies
                .insert(request_id.clone(), body.clone());
            send_json(
                ws,
                json!({"method": "Network.requestIntercepted", "params": {
                    "interceptionId": request_id,
                    "request": {"method": method, "url": url, "headers": headers, "postData": body},
                    "resourceType": "Fetch",
                    "isNavigationRequest": false,
                    "responseStatusCode": status,
                    "responseHeaders": response_headers,
                }}),
            )
            .await;
            let body_for_answer = body.clone();
            let (_, params) = wait_resolution(ws, state, config, move |m, _| {
                if m == "Network.getResponseBodyForInterception" {
                    Some(json!({"body": body_for_answer, "base64Encoded": false}))
                } else {
                    None
                }
            })
            .await?;
            if let Some(error) = params.get("errorReason").and_then(|v| v.as_str()) {
                let error = error.to_owned();
                if network_enabled {
                    emit_loading_failed(ws, &request_id, &error).await;
                }
                return Some(AppOutcome {
                    method: method.into(),
                    url: url.into(),
                    kind: "error".into(),
                    status: None,
                    body: None,
                    error: Some(error),
                    headers: BTreeMap::new(),
                });
            }
            if let Some(raw) = params.get("rawResponse").and_then(|v| v.as_str()) {
                let outcome = raw_outcome(method, url, raw);
                if network_enabled {
                    emit_loading_finished(
                        ws,
                        &request_id,
                        outcome.body.as_deref().unwrap_or_default(),
                    )
                    .await;
                }
                return Some(outcome);
            }
        }
        if network_enabled {
            emit_loading_finished(ws, &request_id, &body).await;
        }
        return Some(AppOutcome {
            method: method.into(),
            url: url.into(),
            kind: "response".into(),
            status: Some(status),
            body: Some(body),
            error: None,
            headers: BTreeMap::new(),
        });
    }

    if fetch_enabled && !config.fetch_silent && pattern_matches(&patterns, url, "Request") {
        send_json(
            ws,
            json!({"method": "Fetch.requestPaused", "params": {
                "requestId": request_id,
                "request": {"method": method, "url": url, "headers": headers, "postData": body},
                "resourceType": "Fetch"
            }}),
        )
        .await;
        let (resolution, params) = wait_resolution(ws, state, config, |_, _| None).await?;
        match resolution.as_str() {
            "Fetch.failRequest" => {
                let error = params
                    .get("errorReason")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned);
                if network_enabled {
                    emit_loading_failed(ws, &request_id, error.as_deref().unwrap_or("Failed"))
                        .await;
                }
                return Some(AppOutcome {
                    method: method.into(),
                    url: url.into(),
                    kind: "error".into(),
                    status: None,
                    body: None,
                    error,
                    headers: BTreeMap::new(),
                });
            }
            "Fetch.fulfillRequest" => {
                let outcome = fulfilled_outcome(method, url, &params);
                if network_enabled {
                    if let (Some(status), Some(body)) = (outcome.status, &outcome.body) {
                        emit_response_received(
                            ws,
                            state,
                            &request_id,
                            url,
                            status,
                            &outcome.headers,
                            body,
                            resource_type,
                        )
                        .await;
                        emit_loading_finished(ws, &request_id, body).await;
                    }
                }
                return Some(outcome);
            }
            _ => {
                let effective_url = params
                    .get("url")
                    .and_then(|v| v.as_str())
                    .unwrap_or(url)
                    .to_owned();
                let effective_method = params
                    .get("method")
                    .and_then(|v| v.as_str())
                    .unwrap_or(method)
                    .to_owned();
                let effective_body = params
                    .get("postData")
                    .and_then(|v| v.as_str())
                    .and_then(|b| BASE64.decode(b).ok())
                    .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                    .or_else(|| body.map(str::to_owned));
                let effective_headers: BTreeMap<String, String> = params
                    .get("headers")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|h| {
                                Some((
                                    h.get("name")?.as_str()?.to_ascii_lowercase(),
                                    h.get("value")?.as_str()?.to_owned(),
                                ))
                            })
                            .collect()
                    })
                    .unwrap_or_else(|| headers.clone());
                return finish_with_backend(
                    ws,
                    state,
                    config,
                    &request_id,
                    &effective_method,
                    url,
                    &effective_url,
                    effective_body.as_deref(),
                    &effective_headers,
                    fetch_enabled,
                    &patterns,
                    network_enabled,
                    resource_type,
                )
                .await;
            }
        }
    }
    finish_with_backend(
        ws,
        state,
        config,
        &request_id,
        method,
        url,
        url,
        body,
        &headers,
        fetch_enabled,
        &patterns,
        network_enabled,
        resource_type,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn finish_with_backend(
    ws: &mut WsStream,
    state: &Arc<Mutex<SimState>>,
    config: &SimulatorConfig,
    request_id: &str,
    method: &str,
    url: &str,
    effective_url: &str,
    request_body: Option<&str>,
    request_headers: &BTreeMap<String, String>,
    fetch_enabled: bool,
    patterns: &[Value],
    network_enabled: bool,
    resource_type: &str,
) -> Option<AppOutcome> {
    let (status, body) = backend_with(method, effective_url, request_body, request_headers);
    if network_enabled {
        emit_response_received(
            ws,
            state,
            request_id,
            url,
            status,
            &backend_response_headers(&body),
            &body,
            resource_type,
        )
        .await;
    }
    if fetch_enabled && !config.fetch_silent && pattern_matches(patterns, url, "Response") {
        send_json(
            ws,
            json!({"method": "Fetch.requestPaused", "params": {
                "requestId": request_id,
                "request": {"method": method, "url": url, "headers": {}},
                "resourceType": "Fetch",
                "responseStatusCode": status,
                "responseHeaders": [
                    {"name": "content-type", "value": "application/json"},
                    {"name": "content-length", "value": body.len().to_string()},
                    {"name": "set-cookie", "value": "session=sim-session; Path=/; HttpOnly"}
                ]
            }}),
        )
        .await;
        let body_for_answer = body.clone();
        let (resolution, params) = wait_resolution(ws, state, config, move |m, _| {
            if m == "Fetch.getResponseBody" {
                Some(json!({"body": body_for_answer, "base64Encoded": false}))
            } else {
                None
            }
        })
        .await?;
        let outcome = match resolution.as_str() {
            "Fetch.fulfillRequest" => fulfilled_outcome(method, url, &params),
            "Fetch.failRequest" => AppOutcome {
                method: method.into(),
                url: url.into(),
                kind: "error".into(),
                status: None,
                body: None,
                error: params
                    .get("errorReason")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned),
                headers: BTreeMap::new(),
            },
            _ => AppOutcome {
                method: method.into(),
                url: url.into(),
                kind: "response".into(),
                status: Some(status),
                body: Some(body.clone()),
                error: None,
                headers: BTreeMap::new(),
            },
        };
        if network_enabled {
            if outcome.kind == "error" {
                emit_loading_failed(ws, request_id, outcome.error.as_deref().unwrap_or("Failed"))
                    .await;
            } else {
                emit_loading_finished(ws, request_id, outcome.body.as_deref().unwrap_or(&body))
                    .await;
            }
        }
        return Some(outcome);
    }
    if network_enabled {
        emit_loading_finished(ws, request_id, &body).await;
    }
    Some(AppOutcome {
        method: method.into(),
        url: url.into(),
        kind: "response".into(),
        status: Some(status),
        body: Some(body),
        error: None,
        headers: BTreeMap::new(),
    })
}
