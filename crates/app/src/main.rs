//! CDPInterceptor binary: embedded GUI server + CLI/headless mode.
//!
//! One self-contained executable. Serves the GUI on 127.0.0.1 with a per-run
//! token; no account, no cloud, no telemetry.

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Query, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
mod servlet;

use cdp_interceptor_core::{
    builtin_ruleset, connect as cdp_connect, export_snippets, fetch_remote, flow_filter_help,
    graphql_view, hex_view, multipart_summary, parse_cookies, parse_form, render_template,
    status_presets, structure_groups, throttle_presets, validate_json_schema, Action, Breakpoints,
    Capabilities, Engine, FlowFilter, RequestView, Resolution, Rule, RuleSet, SessionFile,
    SessionHandle, TemplateContext, ToolSettings, TrafficEntry,
};
use cdp_interceptor_device::{browser, connect_chromium, tizen, webos, ConnectedDevice, Target};
use cdp_interceptor_simulator::{Simulator, SimulatorConfig};
use clap::{Parser, Subcommand};
use serde::Deserialize;
use serde_json::{json, Value};
use servlet::{ServletConfig, ServletHandle};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;

const INDEX_HTML: &str = include_str!("../assets/index.html");
const APP_CSS: &str = include_str!("../assets/app.css");
const APP_JS: &str = include_str!("../assets/app.js");

#[derive(Parser)]
#[command(
    name = "cdp-interceptor",
    version,
    about = "Pause, edit, mock and fail backend responses over CDP — no proxy CA required"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Start the GUI (default).
    Serve {
        /// Port on 127.0.0.1 (0 picks a free port).
        #[arg(long, default_value_t = 7317)]
        port: u16,
        /// Do not open the browser automatically.
        #[arg(long)]
        no_open: bool,
    },
    /// Run without the GUI, for automation and CI.
    Headless {
        /// CDP WebSocket URL of the target.
        #[arg(long)]
        cdp_url: Option<String>,
        /// Use the built-in simulated TV instead of a real target.
        #[arg(long)]
        simulator: bool,
        /// Rules/scenarios JSON file.
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Seconds to run before exiting.
        #[arg(long, default_value_t = 30)]
        duration: u64,
    },
    /// Validate a rules/scenarios JSON file.
    Validate { file: PathBuf },
}

struct ActiveConnection {
    handle: SessionHandle,
    _device: ConnectedDevice,
    platform: String,
    label: String,
    capabilities: Capabilities,
    targets: Vec<Target>,
    browser_endpoint: Option<(String, u16)>,
}

struct AppState {
    engine: Arc<Engine>,
    connection: Mutex<Option<ActiveConnection>>,
    simulator: Mutex<Option<Simulator>>,
    servlet: Mutex<Option<ServletHandle>>,
    token: String,
    status_message: std::sync::Mutex<Option<String>>,
}

impl AppState {
    fn state_json(
        &self,
        connection: &Option<ActiveConnection>,
        servlet: &Option<ServletHandle>,
    ) -> Value {
        let rules = self.engine.rules.read().expect("rules lock").clone();
        let traffic = self.engine.traffic.lock().expect("traffic lock").clone();
        json!({
            "connection": match connection {
                Some(c) => json!({
                    "status": "connected",
                    "platform": c.platform,
                    "label": c.label,
                    "target_label": self.engine.target_label.read().expect("label lock").clone(),
                    "message": self.status_message.lock().expect("msg lock").clone(),
                }),
                None => json!({
                    "status": "disconnected",
                    "platform": null,
                    "label": null,
                    "message": self.status_message.lock().expect("msg lock").clone(),
                }),
            },
            "capabilities": match connection {
                Some(c) => json!({
                    "fetch": c.capabilities.fetch,
                    "legacy_network": c.capabilities.legacy_network,
                    "browser_version": c.capabilities.browser_version,
                }),
                None => json!({"fetch": false, "legacy_network": false, "browser_version": null}),
            },
            "targets": match connection {
                Some(c) => serde_json::to_value(&c.targets).unwrap_or(json!([])),
                None => json!([]),
            },
            "traffic": traffic,
            "rules": rules.rules,
            "scenarios": rules.scenarios,
            "breakpoints": *self.engine.breakpoints.read().expect("bp lock"),
            "paused": self.engine.paused_list(),
            "rule_stats": self.engine.rule_stats(),
            "status_presets": status_presets(),
            "servlet": servlet_status_json(self, servlet),
            "tools": *self.engine.tools.read().expect("tools lock"),
            "websocket_frames": self.engine.websocket_frames.lock().expect("ws lock").clone(),
            "console_logs": self.engine.console_logs.lock().expect("console lock").clone(),
            "structure": structure_groups(&traffic),
            "filter_help": flow_filter_help(),
            "throttle_presets": throttle_presets(),
        })
    }
}

fn servlet_status_json(state: &AppState, servlet: &Option<ServletHandle>) -> Value {
    let routes: Vec<Value> = {
        let rules = state.engine.rules.read().expect("rules lock");
        rules
            .candidates()
            .iter()
            .map(|r| {
                json!({
                    "method": if r.matcher.methods.is_empty() { "ANY".to_owned() } else { r.matcher.methods.join(", ") },
                    "pattern": if !r.matcher.path_glob.is_empty() {
                        r.matcher.path_glob.clone()
                    } else if !r.matcher.path_contains.is_empty() {
                        format!("*{}*", r.matcher.path_contains)
                    } else {
                        "*".to_owned()
                    },
                    "rule": r.name,
                })
            })
            .collect()
    };
    match servlet {
        Some(handle) => json!({
            "running": true,
            "lan": handle.config.lan,
            "port": handle.config.port,
            "token_required": !handle.config.token.is_empty(),
            "urls": handle.urls(),
            "routes": routes,
            "log": handle.log.lock().expect("servlet log lock").clone(),
        }),
        None => json!({
            "running": false,
            "lan": false,
            "port": 7318,
            "token_required": false,
            "urls": [],
            "routes": routes,
            "log": [],
        }),
    }
}

fn rules_file() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .or_else(|| std::env::var_os("APPDATA").map(PathBuf::from))?;
    Some(base.join("cdp-interceptor").join("rules.json"))
}

fn load_rules() -> RuleSet {
    if let Some(path) = rules_file() {
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(set) = serde_json::from_str::<RuleSet>(&text) {
                return set;
            }
        }
    }
    builtin_ruleset()
}

fn save_rules(set: &RuleSet) {
    if let Some(path) = rules_file() {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(text) = serde_json::to_string_pretty(set) {
            let _ = std::fs::write(path, text);
        }
    }
}

fn make_token() -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    std::time::SystemTime::now().hash(&mut hasher);
    std::process::id().hash(&mut hasher);
    format!("{:016x}{:016x}", hasher.finish(), {
        let mut h2 = DefaultHasher::new();
        hasher.finish().hash(&mut h2);
        h2.finish()
    })
}

fn authorized(state: &AppState, headers: &HeaderMap, query: &HashMap<String, String>) -> bool {
    // Origin check: only our own loopback GUI may drive the API.
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        if !(origin.starts_with("http://127.0.0.1") || origin.starts_with("http://localhost")) {
            return false;
        }
    }
    let header_token = headers.get("x-token").and_then(|v| v.to_str().ok());
    header_token == Some(state.token.as_str())
        || query.get("token").map(|t| t.as_str()) == Some(state.token.as_str())
}

fn unauthorized() -> Response {
    (StatusCode::UNAUTHORIZED, Json(json!({"ok": false, "message": "Missing or wrong token. Open the GUI from the link printed when CDPInterceptor started."}))).into_response()
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ConnectRequest {
    platform: String,
    host: String,
    passphrase: String,
    app_id: String,
    cdp_url: String,
    #[serde(default)]
    browser_id: String,
    #[serde(default)]
    browser_path: String,
    #[serde(default)]
    start_url: String,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    target_id: String,
}

async fn api_state(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let connection = state.connection.lock().await;
    let servlet = state.servlet.lock().await;
    Json(state.state_json(&connection, &servlet)).into_response()
}

async fn api_connect(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<ConnectRequest>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    // Disconnect any previous session first.
    {
        let mut connection = state.connection.lock().await;
        if let Some(old) = connection.take() {
            old.handle.disconnect().await;
        }
    }
    let result: Result<ActiveConnection, String> = async {
        let (device, platform) = match req.platform.as_str() {
            "simulator" => {
                let sim = Simulator::start(SimulatorConfig::default())
                    .await
                    .map_err(|e| e.to_string())?;
                let port = sim.port;
                *state.simulator.lock().await = Some(sim);
                let mut device = connect_chromium("127.0.0.1", port)
                    .await
                    .map_err(|e| e.to_string())?;
                device.label = "Built-in simulator (simulated webOS TV)".into();
                (device, "simulator".to_owned())
            }
            "webos" => {
                if req.host.trim().is_empty() {
                    return Err(
                        "Enter the TV's IP address (shown in the Developer Mode app).".into(),
                    );
                }
                if req.passphrase.trim().is_empty() {
                    return Err("Enter the passphrase shown in the Developer Mode app.".into());
                }
                let device = webos::connect_webos(req.host.trim(), req.passphrase.trim())
                    .await
                    .map_err(|e| e.to_string())?;
                (device, "webos".to_owned())
            }
            "tizen" => {
                if req.host.trim().is_empty() {
                    return Err("Enter the TV's IP address.".into());
                }
                let app_id = if req.app_id.trim().is_empty() {
                    None
                } else {
                    Some(req.app_id.trim())
                };
                let device = tizen::connect_tizen(req.host.trim(), app_id)
                    .await
                    .map_err(|e| e.to_string())?;
                (device, "tizen".to_owned())
            }
            "local-browser" => {
                if !req.browser_id.trim().is_empty() || !req.browser_path.trim().is_empty() {
                    let device = browser::launch_browser(
                        req.browser_id.trim(),
                        Some(req.browser_path.trim()),
                        req.start_url.trim(),
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    (device, "local-browser".to_owned())
                } else {
                    let host = if req.host.trim().is_empty() {
                        "127.0.0.1"
                    } else {
                        req.host.trim()
                    };
                    let port = req.port.unwrap_or(9222);
                    let device = browser::attach_browser(host, port, Some(req.target_id.trim()))
                        .await
                        .map_err(|e| e.to_string())?;
                    (device, "local-browser".to_owned())
                }
            }
            "chromium" => {
                if req.cdp_url.trim().starts_with("ws://")
                    || req.cdp_url.trim().starts_with("wss://")
                {
                    // Direct CDP WebSocket URL.
                    let device = ConnectedDevice::new(
                        req.cdp_url.trim().to_owned(),
                        "Chromium (manual CDP URL)".into(),
                        Vec::new(),
                        (),
                    );
                    (device, "chromium".to_owned())
                } else if req.cdp_url.trim().starts_with("http://") {
                    // Discovery endpoint such as http://127.0.0.1:9222
                    let authority = req
                        .cdp_url
                        .trim()
                        .trim_start_matches("http://")
                        .trim_end_matches('/');
                    let (host, port) = match authority.rsplit_once(':') {
                        Some((h, p)) if p.parse::<u16>().is_ok() => {
                            (h.to_owned(), p.parse::<u16>().unwrap())
                        }
                        _ => (authority.to_owned(), 9222),
                    };
                    let device = connect_chromium(&host, port)
                        .await
                        .map_err(|e| e.to_string())?;
                    (device, "chromium".to_owned())
                } else {
                    let host = if req.host.trim().is_empty() {
                        "127.0.0.1"
                    } else {
                        req.host.trim()
                    };
                    let (host, port) = match host.rsplit_once(':') {
                        Some((h, p)) if p.parse::<u16>().is_ok() => {
                            (h.to_owned(), p.parse::<u16>().unwrap())
                        }
                        _ => (host.to_owned(), 9222),
                    };
                    let device = connect_chromium(&host, port)
                        .await
                        .map_err(|e| e.to_string())?;
                    (device, "chromium".to_owned())
                }
            }
            other => return Err(format!("Unknown platform '{other}'.")),
        };
        let label = device.label.clone();
        let targets = device.targets.clone();
        *state.engine.target_label.write().expect("label lock") = label.clone();
        let browser_endpoint = if req.platform == "local-browser" || req.platform == "chromium" {
            let host = if req.host.trim().is_empty() {
                "127.0.0.1".to_owned()
            } else {
                req.host.trim().to_owned()
            };
            Some((host, req.port.unwrap_or(9222)))
        } else {
            None
        };
        let handle = cdp_connect(&device.ws_url, state.engine.clone())
            .await
            .map_err(|e| e.to_string())?;
        let capabilities = handle.capabilities.clone();
        Ok(ActiveConnection {
            handle,
            _device: device,
            platform,
            label,
            capabilities,
            targets,
            browser_endpoint,
        })
    }
    .await;

    match result {
        Ok(connection) => {
            let label = connection.label.clone();
            let is_simulator = connection.platform == "simulator";
            *state.connection.lock().await = Some(connection);
            *state.status_message.lock().expect("msg lock") =
                Some(format!("Connected to {label}."));
            state.engine.notify();
            if is_simulator {
                // Make the demo lively: the simulated app calls its backend.
                if let Some(sim) = state.simulator.lock().await.as_ref() {
                    sim.run_app_traffic();
                }
            }
            Json(json!({"ok": true, "message": format!("Connected to {label}.")})).into_response()
        }
        Err(message) => {
            *state.status_message.lock().expect("msg lock") = Some(message.clone());
            state.engine.notify();
            (
                StatusCode::BAD_REQUEST,
                Json(json!({"ok": false, "message": message})),
            )
                .into_response()
        }
    }
}

async fn api_disconnect(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let mut connection = state.connection.lock().await;
    if let Some(old) = connection.take() {
        old.handle.disconnect().await;
    }
    *state.status_message.lock().expect("msg lock") = Some("Disconnected.".into());
    state.engine.notify();
    Json(json!({"ok": true})).into_response()
}

async fn refresh(state: &AppState) {
    let connection = state.connection.lock().await;
    if let Some(c) = connection.as_ref() {
        c.handle.refresh_patterns().await;
    }
    state.engine.notify();
}

#[derive(Deserialize)]
struct RulesRequest {
    rules: Vec<cdp_interceptor_core::Rule>,
}

async fn api_rules(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<RulesRequest>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    {
        let mut set = state.engine.rules.write().expect("rules lock");
        set.rules = req.rules;
        save_rules(&set);
    }
    refresh(&state).await;
    Json(json!({"ok": true})).into_response()
}

#[derive(Deserialize)]
struct ScenarioToggle {
    id: String,
    enabled: bool,
}

async fn api_scenario_toggle(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<ScenarioToggle>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    {
        let mut set = state.engine.rules.write().expect("rules lock");
        if let Some(s) = set.scenarios.iter_mut().find(|s| s.id == req.id) {
            s.enabled = req.enabled;
        }
        save_rules(&set);
    }
    refresh(&state).await;
    Json(json!({"ok": true})).into_response()
}

async fn api_breakpoints(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<Breakpoints>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    *state.engine.breakpoints.write().expect("bp lock") = req;
    refresh(&state).await;
    Json(json!({"ok": true})).into_response()
}

#[derive(Deserialize)]
struct ResolveRequest {
    id: String,
    #[serde(flatten)]
    resolution: Resolution,
}

async fn api_paused_resolve(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<ResolveRequest>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let ok = state.engine.resolve_paused(&req.id, req.resolution);
    Json(json!({"ok": ok})).into_response()
}

async fn api_traffic_clear(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    state.engine.clear_traffic();
    Json(json!({"ok": true})).into_response()
}

async fn api_simulator_run(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    if let Some(sim) = state.simulator.lock().await.as_ref() {
        sim.run_app_traffic();
        return Json(json!({"ok": true})).into_response();
    }
    (StatusCode::BAD_REQUEST, Json(json!({"ok": false, "message": "Simulator is not running. Connect to the simulator first."}))).into_response()
}

async fn api_export_rules(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let set = state.engine.rules.read().expect("rules lock").clone();
    let body = serde_json::to_string_pretty(&set).unwrap_or_default();
    (
        [
            (header::CONTENT_TYPE, "application/json"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"cdp-interceptor-rules.json\"",
            ),
        ],
        body,
    )
        .into_response()
}

async fn api_import_rules(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(mut set): Json<RuleSet>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    // Imported scripts never auto-run: a human must re-enable each one.
    for rule in &mut set.rules {
        rule.script_enabled = false;
    }
    let problems = set.validate();
    if !problems.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "message": problems.join("\n")})),
        )
            .into_response();
    }
    {
        let mut current = state.engine.rules.write().expect("rules lock");
        *current = set;
        save_rules(&current);
    }
    refresh(&state).await;
    Json(json!({"ok": true})).into_response()
}

async fn api_export_har(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let traffic = state.engine.traffic.lock().expect("traffic lock").clone();
    let entries: Vec<Value> = traffic
        .iter()
        .map(|e| {
            json!({
                "startedDateTime": e.started_at,
                "time": e.duration_ms.unwrap_or(0),
                "request": {
                    "method": e.method,
                    "url": e.url,
                    "headers": e.request_headers.iter().map(|(k, v)| json!({"name": k, "value": v})).collect::<Vec<_>>(),
                    "postData": e.request_body.as_ref().map(|b| json!({"text": b})),
                },
                "response": {
                    "status": e.status.unwrap_or(0),
                    "headers": e.response_headers.iter().map(|(k, v)| json!({"name": k, "value": v})).collect::<Vec<_>>(),
                    "content": {"text": e.response_body.clone().unwrap_or_default()},
                },
                "comment": e.action_taken.clone().unwrap_or_default(),
            })
        })
        .collect();
    let har = json!({"log": {"version": "1.2", "creator": {"name": "CDPInterceptor", "version": env!("CARGO_PKG_VERSION")}, "entries": entries}});
    (
        [
            (header::CONTENT_TYPE, "application/json"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"cdp-interceptor.har\"",
            ),
        ],
        serde_json::to_string_pretty(&har).unwrap_or_default(),
    )
        .into_response()
}

async fn api_events(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    ws: WebSocketUpgrade,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    ws.on_upgrade(move |socket| events_socket(socket, state))
}

async fn events_socket(mut socket: WebSocket, state: Arc<AppState>) {
    let mut changes = state.engine.changes.subscribe();
    // Send initial state immediately.
    {
        let connection = state.connection.lock().await;
        let servlet = state.servlet.lock().await;
        let msg =
            json!({"type": "state", "state": state.state_json(&connection, &servlet)}).to_string();
        if socket.send(Message::Text(msg.into())).await.is_err() {
            return;
        }
    }
    loop {
        tokio::select! {
            changed = changes.recv() => {
                if changed.is_err() {
                    // Lagged: resync with a fresh snapshot.
                }
                let connection = state.connection.lock().await;
                let servlet = state.servlet.lock().await;
                let msg = json!({"type": "state", "state": state.state_json(&connection, &servlet)}).to_string();
                if socket.send(Message::Text(msg.into())).await.is_err() {
                    break;
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RuleTestRequest {
    rule: Option<Rule>,
    traffic_id: Option<u64>,
}

/// Rule test bench: explain a draft rule against a captured request (or the
/// most recent one) and preview what it would do, before enabling it.
async fn api_rules_test(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<RuleTestRequest>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let Some(rule) = req.rule else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "message": "Send a draft rule to test."})),
        )
            .into_response();
    };
    let traffic = state.engine.traffic.lock().expect("traffic lock").clone();
    let sample = req
        .traffic_id
        .and_then(|id| traffic.iter().find(|t| t.id == id).cloned())
        .or_else(|| traffic.last().cloned());
    let view = match &sample {
        Some(entry) => RequestView {
            method: entry.method.clone(),
            url: entry.url.clone(),
            headers: entry.request_headers.clone(),
            body: entry.request_body.clone(),
            resource_type: entry.resource_type.clone(),
            response_status: entry.status,
            response_headers: entry.response_headers.clone(),
        },
        None => RequestView {
            method: "GET".into(),
            url: "https://api.example.com/api/catalog?limit=10&country=GB".into(),
            ..Default::default()
        },
    };
    let checks = rule.matcher.explain(&view);
    let matched = checks.iter().all(|c| c.ok);
    let captures = rule.matcher.captures(&view);
    let traffic_matches = traffic
        .iter()
        .filter(|entry| {
            rule.matcher.matches(&RequestView {
                method: entry.method.clone(),
                url: entry.url.clone(),
                headers: entry.request_headers.clone(),
                body: entry.request_body.clone(),
                resource_type: entry.resource_type.clone(),
                response_status: entry.status,
                response_headers: entry.response_headers.clone(),
            })
        })
        .count();
    let tctx = TemplateContext::from_request(&view, captures.clone());
    let preview_body = match &rule.action {
        Action::ReplaceResponse { body, .. } => Some(render_template(body, &tctx)),
        Action::ModifyResponse { body, .. } => body.as_ref().map(|b| render_template(b, &tctx)),
        _ => None,
    };
    Json(json!({
        "ok": true,
        "matched": matched,
        "checks": checks,
        "captures": captures,
        "traffic_matches": traffic_matches,
        "traffic_total": traffic.len(),
        "sample_url": view.url,
        "preview": {
            "action": rule.action.label(),
            "stage": rule.action.stage(),
            "mode": format!("{:?}", rule.mode),
            "original_body": sample.as_ref().and_then(|e| e.original_response_body.clone().or_else(|| e.response_body.clone())),
            "modified_body": preview_body,
            "body": preview_body,
        },
        "problems": rule.matcher.validate(),
    }))
    .into_response()
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RegexTestRequest {
    pattern: String,
    sample: String,
}

async fn api_regex_test(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<RegexTestRequest>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    match regex::Regex::new(&req.pattern) {
        Ok(re) => {
            let matches: Vec<String> = re
                .find_iter(&req.sample)
                .take(20)
                .map(|m| m.as_str().to_owned())
                .collect();
            let mut captures = serde_json::Map::new();
            if let Some(caps) = re.captures(&req.sample) {
                for name in re.capture_names().flatten() {
                    if let Some(m) = caps.name(name) {
                        captures.insert(name.to_owned(), json!(m.as_str()));
                    }
                }
            }
            Json(json!({
                "ok": true,
                "valid": true,
                "error": null,
                "matches": matches,
                "captures": captures,
            }))
            .into_response()
        }
        Err(e) => Json(json!({
            "ok": true,
            "valid": false,
            "error": e.to_string(),
            "matches": [],
            "captures": {},
        }))
        .into_response(),
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ReplayRequest {
    traffic_id: Option<u64>,
    method: Option<String>,
    url: Option<String>,
    headers: std::collections::BTreeMap<String, String>,
    body: Option<String>,
}

/// Replay a captured request server-side and report what came back.
async fn api_replay(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<ReplayRequest>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let (method, url, mut req_headers, body) = if let Some(id) = req.traffic_id {
        let traffic = state.engine.traffic.lock().expect("traffic lock");
        match traffic.iter().find(|t| t.id == id) {
            Some(entry) => (
                entry.method.clone(),
                entry.url.clone(),
                entry
                    .request_headers
                    .iter()
                    .filter(|(_, v)| !v.contains("redacted"))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                entry.request_body.clone(),
            ),
            None => return (
                StatusCode::NOT_FOUND,
                Json(json!({"ok": false, "message": "That traffic entry is no longer available."})),
            )
                .into_response(),
        }
    } else {
        (
            req.method.clone().unwrap_or_else(|| "GET".into()),
            req.url.clone().unwrap_or_default(),
            req.headers.clone(),
            req.body.clone(),
        )
    };
    if url.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "message": "Nothing to replay: no URL."})),
        )
            .into_response();
    }
    req_headers.retain(|k, _| {
        !["host", "content-length", "connection"].contains(&k.to_ascii_lowercase().as_str())
    });
    match fetch_remote(&method, &url, &req_headers, body.as_deref(), 15_000).await {
        Ok((status, resp_headers, resp_body)) => Json(json!({
            "ok": true,
            "status": status,
            "headers": resp_headers,
            "body": resp_body,
            "error": null,
        }))
        .into_response(),
        Err(e) => Json(json!({
            "ok": false,
            "status": null,
            "body": null,
            "error": e,
        }))
        .into_response(),
    }
}

/// Import a HAR file as disabled draft rules (one per entry), tagged and
/// foldered so they are easy to review before enabling.
async fn api_import_har(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(har): Json<Value>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let entries = har
        .get("log")
        .and_then(|l| l.get("entries"))
        .and_then(|e| e.as_array())
        .cloned()
        .unwrap_or_default();
    if entries.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "message": "That file has no HAR entries (log.entries)."})),
        )
            .into_response();
    }
    let mut added = 0usize;
    {
        let mut set = state.engine.rules.write().expect("rules lock");
        for (index, entry) in entries.iter().enumerate() {
            let request = entry.get("request").cloned().unwrap_or(Value::Null);
            let response = entry.get("response").cloned().unwrap_or(Value::Null);
            let method = request
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("GET")
                .to_owned();
            let url = request
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned();
            let path = url::Url::parse(&url)
                .map(|u| u.path().to_owned())
                .unwrap_or_else(|_| url.clone());
            let status = response
                .get("status")
                .and_then(|v| v.as_u64())
                .unwrap_or(200) as u16;
            let body = response
                .get("content")
                .and_then(|c| c.get("text"))
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned();
            let mut resp_headers = std::collections::BTreeMap::new();
            if let Some(arr) = response.get("headers").and_then(|h| h.as_array()) {
                for h in arr {
                    if let (Some(name), Some(value)) = (
                        h.get("name").and_then(|v| v.as_str()),
                        h.get("value").and_then(|v| v.as_str()),
                    ) {
                        if !["content-length", "content-encoding", "set-cookie"]
                            .contains(&name.to_ascii_lowercase().as_str())
                        {
                            resp_headers.insert(name.to_owned(), value.to_owned());
                        }
                    }
                }
            }
            set.rules.push(Rule {
                id: format!("har-import-{}-{}", index, path.replace('/', "-")),
                name: format!("HAR: {method} {path}"),
                enabled: false,
                tags: vec!["har-import".into()],
                folder: "HAR import".into(),
                matcher: cdp_interceptor_core::Matcher {
                    methods: vec![method],
                    path_contains: path,
                    ..Default::default()
                },
                action: Action::ReplaceResponse {
                    status,
                    headers: resp_headers,
                    body,
                    header_ops: Vec::new(),
                },
                ..Default::default()
            });
            added += 1;
        }
        save_rules(&set);
    }
    refresh(&state).await;
    Json(json!({"ok": true, "added": added})).into_response()
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ResetCountersRequest {
    rule_id: Option<String>,
}

async fn api_reset_counters(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<ResetCountersRequest>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    state.engine.reset_counters(req.rule_id.as_deref());
    Json(json!({"ok": true})).into_response()
}

async fn api_servlet(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(config): Json<ServletConfig>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let mut slot = state.servlet.lock().await;
    if let Some(old) = slot.take() {
        old.stop();
    }
    if !config.enabled {
        state.engine.notify();
        return Json(json!({"ok": true, "servlet": servlet_status_json(&state, &None)}))
            .into_response();
    }
    match servlet::start(state.engine.clone(), config).await {
        Ok(handle) => {
            let urls = handle.urls();
            *slot = Some(handle);
            state.engine.notify();
            Json(json!({
                "ok": true,
                "message": format!("API servlet running at {}", urls.join(" and ")),
                "servlet": servlet_status_json(&state, &slot),
            }))
            .into_response()
        }
        Err(message) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "message": message})),
        )
            .into_response(),
    }
}

async fn api_servlet_clear_log(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    if let Some(handle) = state.servlet.lock().await.as_ref() {
        handle.log.lock().expect("servlet log lock").clear();
    }
    state.engine.notify();
    Json(json!({"ok": true})).into_response()
}

// ------------------------------------------------------------- v0.3 APIs

async fn api_browsers(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    Json(json!({
        "ok": true,
        "browsers": browser::detect_browsers(),
        "presets": [
            {"id": "tv-1080p", "label": "TV 1920×1080", "width": 1920, "height": 1080},
            {"id": "tv-4k", "label": "TV 3840×2160 (4K)", "width": 3840, "height": 2160},
            {"id": "tv-720p", "label": "TV 1280×720", "width": 1280, "height": 720},
            {"id": "desktop", "label": "Desktop 1440×900", "width": 1440, "height": 900},
            {"id": "tablet", "label": "Tablet 1024×768", "width": 1024, "height": 768},
            {"id": "phone", "label": "Phone 390×844", "width": 390, "height": 844}
        ],
        "throttle_presets": throttle_presets(),
    }))
    .into_response()
}

async fn api_targets(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let host = query.get("host").map(|s| s.as_str()).unwrap_or("127.0.0.1");
    let port = query
        .get("port")
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(9222);
    match browser::list_targets(host, port).await {
        Ok(targets) => Json(json!({"ok": true, "targets": targets})).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "message": format!("No browser debugging endpoint at {host}:{port} ({e}). Launch a browser from here, or start yours with --remote-debugging-port={port} and a separate --user-data-dir.")})),
        )
            .into_response(),
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct BrowserCommand {
    command: String,
    url: String,
    width: Option<u32>,
    height: Option<u32>,
    user_agent: String,
    enabled: Option<bool>,
    target_id: String,
}

async fn api_browser_command(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<BrowserCommand>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let mut connection = state.connection.lock().await;
    let Some(active) = connection.as_mut() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "message": "Connect to a browser or TV first."})),
        )
            .into_response();
    };
    let result: Result<Value, String> = async {
        match req.command.as_str() {
            "navigate" => {
                if req.url.trim().is_empty() {
                    return Err("Enter a URL to navigate to.".into());
                }
                active.handle.call_cdp("Page.navigate", json!({"url": req.url.trim()})).await?;
                Ok(json!({"message": format!("Navigated to {}", req.url.trim())}))
            }
            "reload" => {
                active.handle.call_cdp("Page.reload", json!({"ignoreCache": false})).await?;
                Ok(json!({"message": "Reloaded."}))
            }
            "reload_ignore_cache" => {
                active.handle.call_cdp("Page.reload", json!({"ignoreCache": true})).await?;
                Ok(json!({"message": "Reloaded ignoring cache."}))
            }
            "screenshot" => {
                let shot = active
                    .handle
                    .call_cdp("Page.captureScreenshot", json!({"format": "png"}))
                    .await?;
                let data = shot.get("data").and_then(|v| v.as_str()).unwrap_or_default();
                Ok(json!({"data_url": format!("data:image/png;base64,{data}"), "message": "Screenshot captured."}))
            }
            "clear_cache" => {
                active.handle.call_cdp("Network.clearBrowserCache", json!({})).await?;
                Ok(json!({"message": "Browser cache cleared."}))
            }
            "clear_cookies" => {
                active.handle.call_cdp("Network.clearBrowserCookies", json!({})).await?;
                Ok(json!({"message": "Cookies cleared."}))
            }
            "set_cache_disabled" => {
                let enabled = req.enabled.unwrap_or(true);
                active
                    .handle
                    .call_cdp("Network.setCacheDisabled", json!({"cacheDisabled": enabled}))
                    .await?;
                Ok(json!({"message": if enabled { "Cache disabled." } else { "Cache enabled." }}))
            }
            "set_user_agent" => {
                active
                    .handle
                    .call_cdp("Emulation.setUserAgentOverride", json!({"userAgent": req.user_agent}))
                    .await?;
                Ok(json!({"message": "User-agent override applied (reload to see it)."}))
            }
            "set_device_metrics" => {
                let width = req.width.unwrap_or(1920);
                let height = req.height.unwrap_or(1080);
                active
                    .handle
                    .call_cdp(
                        "Emulation.setDeviceMetricsOverride",
                        json!({"width": width, "height": height, "deviceScaleFactor": 1, "mobile": false}),
                    )
                    .await?;
                Ok(json!({"message": format!("Emulating {width}×{height} — as the TV sees it.")}))
            }
            "clear_device_metrics" => {
                active.handle.call_cdp("Emulation.clearDeviceMetricsOverride", json!({})).await?;
                Ok(json!({"message": "Device metrics cleared."}))
            }
            "list_targets" => {
                let (host, port) = active
                    .browser_endpoint
                    .clone()
                    .ok_or_else(|| "Tab listing needs a local browser endpoint.".to_owned())?;
                let targets = browser::list_targets(&host, port).await.map_err(|e| e.to_string())?;
                active.targets = targets.clone();
                Ok(json!({"targets": targets}))
            }
            "attach_target" => {
                let (host, port) = active
                    .browser_endpoint
                    .clone()
                    .ok_or_else(|| "Tab switching needs a local browser endpoint.".to_owned())?;
                let device = browser::attach_browser(&host, port, Some(req.target_id.trim()))
                    .await
                    .map_err(|e| e.to_string())?;
                let label = device.label.clone();
                let targets = device.targets.clone();
                let handle = cdp_connect(&device.ws_url, state.engine.clone())
                    .await
                    .map_err(|e| e.to_string())?;
                let capabilities = handle.capabilities.clone();
                let old = std::mem::replace(
                    active,
                    ActiveConnection {
                        handle,
                        _device: device,
                        platform: "local-browser".into(),
                        label: label.clone(),
                        capabilities,
                        targets: targets.clone(),
                        browser_endpoint: Some((host, port)),
                    },
                );
                old.handle.disconnect().await;
                *state.engine.target_label.write().expect("label lock") = label.clone();
                Ok(json!({"message": format!("Attached to {label}."), "targets": targets}))
            }
            other => Err(format!("Unknown browser command '{other}'.")),
        }
    }
    .await;
    state.engine.notify();
    match result {
        Ok(extra) => {
            let mut body = json!({"ok": true});
            if let (Some(obj), Some(extra_obj)) = (body.as_object_mut(), extra.as_object()) {
                for (k, v) in extra_obj {
                    obj.insert(k.clone(), v.clone());
                }
            }
            Json(body).into_response()
        }
        Err(message) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "message": message})),
        )
            .into_response(),
    }
}

async fn api_tools(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(settings): Json<ToolSettings>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    *state.engine.tools.write().expect("tools lock") = settings;
    refresh(&state).await;
    Json(json!({"ok": true})).into_response()
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AnnotateRequest {
    id: u64,
    marked: Option<bool>,
    note: Option<String>,
}

async fn api_traffic_annotate(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<AnnotateRequest>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let ok = state.engine.annotate_traffic(req.id, req.marked, req.note);
    Json(json!({"ok": ok})).into_response()
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct FilterTestRequest {
    expression: String,
}

async fn api_filter_test(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<FilterTestRequest>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    match FlowFilter::parse(&req.expression) {
        Ok(filter) => {
            let traffic = state.engine.traffic.lock().expect("traffic lock").clone();
            let matches: Vec<u64> = traffic
                .iter()
                .filter(|e| filter.matches(e))
                .map(|e| e.id)
                .collect();
            Json(json!({"ok": true, "error": null, "count": matches.len(), "matches": matches}))
                .into_response()
        }
        Err(error) => {
            Json(json!({"ok": false, "error": error, "count": 0, "matches": []})).into_response()
        }
    }
}

async fn api_session_export(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let session = state.engine.session_file();
    (
        [
            (header::CONTENT_TYPE, "application/json"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"cdp-interceptor-session.json\"",
            ),
        ],
        serde_json::to_string_pretty(&session).unwrap_or_default(),
    )
        .into_response()
}

async fn api_session_import(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(mut session): Json<SessionFile>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    for rule in &mut session.rules.rules {
        rule.script_enabled = false;
    }
    let count = session.traffic.len();
    state.engine.load_session(session);
    refresh(&state).await;
    Json(json!({"ok": true, "message": format!("Session loaded ({count} flows). Scripts were left disabled for safety.")})).into_response()
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ComposeRequest {
    method: String,
    url: String,
    headers: std::collections::BTreeMap<String, String>,
    body: Option<String>,
    repeat: Option<u32>,
    interval_ms: Option<u64>,
}

/// Compose a brand-new request (or edit-and-replay / repeat a captured one).
async fn api_compose(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<ComposeRequest>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    if req.url.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "message": "Enter a URL for the composed request."})),
        )
            .into_response();
    }
    let method = if req.method.trim().is_empty() {
        "GET".to_owned()
    } else {
        req.method.trim().to_ascii_uppercase()
    };
    let repeat = req.repeat.unwrap_or(1).clamp(1, 100);
    let interval = req.interval_ms.unwrap_or(0).min(60_000);
    let mut results = Vec::new();
    for i in 0..repeat {
        if i > 0 && interval > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(interval)).await;
        }
        let started = std::time::Instant::now();
        let outcome = fetch_remote(
            &method,
            req.url.trim(),
            &req.headers,
            req.body.as_deref(),
            30_000,
        )
        .await;
        let duration = started.elapsed().as_millis() as u64;
        let (status, resp_headers, resp_body, error) = match &outcome {
            Ok((status, headers, body)) => {
                (Some(*status), headers.clone(), Some(body.clone()), None)
            }
            Err(e) => (None, Default::default(), None, Some(e.clone())),
        };
        let parsed = url::Url::parse(req.url.trim()).ok();
        state.engine.record_external(TrafficEntry {
            id: 0,
            started_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            method: method.clone(),
            url: req.url.trim().to_owned(),
            host: parsed
                .as_ref()
                .and_then(|u| u.host_str())
                .unwrap_or_default()
                .to_owned(),
            path: parsed
                .as_ref()
                .map(|u| u.path().to_owned())
                .unwrap_or_default(),
            status,
            resource_type: Some("Compose".into()),
            duration_ms: Some(duration),
            matched_rule: None,
            action_taken: Some(if repeat > 1 {
                format!("composed (repeat {}/{repeat})", i + 1)
            } else {
                "composed".into()
            }),
            request_headers: req.headers.clone(),
            request_body: req.body.clone(),
            response_headers: resp_headers,
            response_body: resp_body.clone(),
            original_response_body: None,
            stage_badges: Vec::new(),
            error: error.clone(),
            marked: false,
            note: String::new(),
            target_label: "Compose".into(),
            websocket: false,
        });
        results.push(
            json!({"status": status, "body": resp_body, "error": error, "duration_ms": duration}),
        );
    }
    Json(json!({"ok": true, "results": results})).into_response()
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct TrafficIdRequest {
    traffic_id: u64,
    schema: Value,
}

async fn api_export_snippets(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<TrafficIdRequest>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let traffic = state.engine.traffic.lock().expect("traffic lock").clone();
    match traffic.iter().find(|t| t.id == req.traffic_id) {
        Some(entry) => {
            let mut body = export_snippets(entry);
            body["ok"] = json!(true);
            Json(body).into_response()
        }
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({"ok": false, "message": "That traffic entry is no longer available."})),
        )
            .into_response(),
    }
}

async fn api_validate_schema(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<TrafficIdRequest>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let traffic = state.engine.traffic.lock().expect("traffic lock").clone();
    let Some(entry) = traffic.iter().find(|t| t.id == req.traffic_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"ok": false, "message": "That traffic entry is no longer available."})),
        )
            .into_response();
    };
    let body = entry.response_body.clone().unwrap_or_default();
    match serde_json::from_str::<Value>(&body) {
        Ok(instance) => {
            let errors = validate_json_schema(&req.schema, &instance);
            Json(json!({"ok": true, "valid": errors.is_empty(), "errors": errors})).into_response()
        }
        Err(e) => Json(
            json!({"ok": true, "valid": false, "errors": [format!("Response is not JSON: {e}")]}),
        )
        .into_response(),
    }
}

async fn api_viewers(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<TrafficIdRequest>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let traffic = state.engine.traffic.lock().expect("traffic lock").clone();
    let Some(entry) = traffic.iter().find(|t| t.id == req.traffic_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"ok": false, "message": "That traffic entry is no longer available."})),
        )
            .into_response();
    };
    let req_body = entry.request_body.clone().unwrap_or_default();
    let resp_body = entry.response_body.clone().unwrap_or_default();
    let content_type = entry
        .request_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    use base64::Engine as _;
    Json(json!({
        "ok": true,
        "form": parse_form(&req_body),
        "multipart": multipart_summary(&content_type, &req_body),
        "cookies": entry.request_headers.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
            .map(|(_, v)| parse_cookies(v))
            .unwrap_or_default(),
        "graphql": graphql_view(&req_body),
        "hex": hex_view(&resp_body, 4096),
        "base64": base64::engine::general_purpose::STANDARD.encode(resp_body.as_bytes()),
    }))
    .into_response()
}

fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route(
            "/",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                    INDEX_HTML,
                )
            }),
        )
        .route(
            "/app.css",
            get(|| async { ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], APP_CSS) }),
        )
        .route(
            "/app.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    APP_JS,
                )
            }),
        )
        .route("/api/state", get(api_state))
        .route("/api/connect", post(api_connect))
        .route("/api/disconnect", post(api_disconnect))
        .route("/api/rules", post(api_rules))
        .route("/api/scenarios/toggle", post(api_scenario_toggle))
        .route("/api/breakpoints", post(api_breakpoints))
        .route("/api/paused/resolve", post(api_paused_resolve))
        .route("/api/traffic/clear", post(api_traffic_clear))
        .route("/api/simulator/run", post(api_simulator_run))
        .route("/api/export/rules", get(api_export_rules))
        .route("/api/import/rules", post(api_import_rules))
        .route("/api/export/har", get(api_export_har))
        .route("/api/rules/test", post(api_rules_test))
        .route("/api/regex/test", post(api_regex_test))
        .route("/api/replay", post(api_replay))
        .route("/api/import/har", post(api_import_har))
        .route("/api/rules/reset-counters", post(api_reset_counters))
        .route("/api/servlet", post(api_servlet))
        .route("/api/servlet/clear-log", post(api_servlet_clear_log))
        .route("/api/events", get(api_events))
        .route("/api/browsers", get(api_browsers))
        .route("/api/targets", get(api_targets))
        .route("/api/browser/command", post(api_browser_command))
        .route("/api/tools", post(api_tools))
        .route("/api/traffic/annotate", post(api_traffic_annotate))
        .route("/api/filter/test", post(api_filter_test))
        .route("/api/session/export", get(api_session_export))
        .route("/api/session/import", post(api_session_import))
        .route("/api/compose", post(api_compose))
        .route("/api/export/snippets", post(api_export_snippets))
        .route("/api/validate-schema", post(api_validate_schema))
        .route("/api/viewers", post(api_viewers))
        .with_state(state)
}

fn open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
}

async fn serve(port: u16, no_open: bool) {
    let state = Arc::new(AppState {
        engine: Engine::new(load_rules()),
        connection: Mutex::new(None),
        simulator: Mutex::new(None),
        servlet: Mutex::new(None),
        token: make_token(),
        status_message: std::sync::Mutex::new(None),
    });
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind GUI port");
    let actual_port = listener.local_addr().expect("local addr").port();
    let url = format!("http://127.0.0.1:{actual_port}/?token={}", state.token);
    println!("CDPInterceptor is running.");
    println!("Open the GUI: {url}");
    println!("Press Ctrl+C to stop. The GUI only listens on this computer (127.0.0.1).");
    if !no_open {
        open_browser(&url);
    }
    axum::serve(listener, router(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .expect("serve GUI");
}

async fn headless(
    cdp_url: Option<String>,
    simulator: bool,
    rules: Option<PathBuf>,
    duration: u64,
) -> i32 {
    let ruleset = match &rules {
        Some(path) => match std::fs::read_to_string(path)
            .map_err(|e| e.to_string())
            .and_then(|text| serde_json::from_str::<RuleSet>(&text).map_err(|e| e.to_string()))
        {
            Ok(set) => set,
            Err(e) => {
                eprintln!("Could not load rules: {e}");
                return 2;
            }
        },
        None => builtin_ruleset(),
    };
    let problems = ruleset.validate();
    if !problems.is_empty() {
        for p in &problems {
            eprintln!("Rule problem: {p}");
        }
        return 2;
    }
    let engine = Engine::new(ruleset);
    let mut sim_guard = None;
    let ws_url = if simulator {
        match Simulator::start(SimulatorConfig::default()).await {
            Ok(sim) => {
                let url = sim.ws_url();
                sim_guard = Some(sim);
                url
            }
            Err(e) => {
                eprintln!("Could not start simulator: {e}");
                return 2;
            }
        }
    } else {
        match cdp_url {
            Some(url) => url,
            None => {
                eprintln!("Headless mode needs --cdp-url or --simulator.");
                return 2;
            }
        }
    };
    let handle = match cdp_connect(&ws_url, engine.clone()).await {
        Ok(handle) => handle,
        Err(e) => {
            eprintln!("Could not connect: {e}");
            return 1;
        }
    };
    println!(
        "Connected (Fetch: {}, legacy Network: {}, browser: {}). Running for {duration}s…",
        handle.capabilities.fetch,
        handle.capabilities.legacy_network,
        handle
            .capabilities
            .browser_version
            .as_deref()
            .unwrap_or("unknown")
    );
    if let Some(sim) = &sim_guard {
        sim.run_app_traffic();
    }
    tokio::time::sleep(std::time::Duration::from_secs(duration)).await;
    let traffic = engine.traffic.lock().expect("traffic lock").clone();
    for entry in &traffic {
        println!(
            "{} {} -> {} [{}]",
            entry.method,
            entry.url,
            entry
                .status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "-".into()),
            entry.action_taken.as_deref().unwrap_or("passed")
        );
    }
    if let Some(sim) = &sim_guard {
        for outcome in sim.outcomes() {
            println!(
                "app received: {} {} kind={} status={:?} error={:?}",
                outcome.method, outcome.url, outcome.kind, outcome.status, outcome.error
            );
        }
    }
    handle.disconnect().await;
    0
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match cli.command {
        None => serve(7317, false).await,
        Some(Command::Serve { port, no_open }) => serve(port, no_open).await,
        Some(Command::Headless {
            cdp_url,
            simulator,
            rules,
            duration,
        }) => {
            std::process::exit(headless(cdp_url, simulator, rules, duration).await);
        }
        Some(Command::Validate { file }) => {
            let text = match std::fs::read_to_string(&file) {
                Ok(text) => text,
                Err(e) => {
                    eprintln!("Could not read {}: {e}", file.display());
                    std::process::exit(2);
                }
            };
            match serde_json::from_str::<RuleSet>(&text) {
                Ok(set) => {
                    let problems = set.validate();
                    if problems.is_empty() {
                        println!(
                            "{} is valid: {} scenario(s), {} rule(s).",
                            file.display(),
                            set.scenarios.len(),
                            set.rules.len()
                        );
                    } else {
                        for p in &problems {
                            eprintln!("Problem: {p}");
                        }
                        std::process::exit(1);
                    }
                }
                Err(e) => {
                    eprintln!("{} is not valid rules JSON: {e}", file.display());
                    std::process::exit(1);
                }
            }
        }
    }
}
