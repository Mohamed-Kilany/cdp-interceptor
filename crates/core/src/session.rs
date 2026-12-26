//! CDP interception session.
//!
//! Connects to a target's CDP WebSocket, enables Fetch-domain interception
//! (falling back to legacy Network interception on old engines), and resolves
//! every paused request exactly once: by rule, by manual breakpoint, or by
//! watchdog. A crashed or disconnected GUI must never freeze the TV app.

use crate::patch::{patch_json_body, redact_headers, rewrite_headers};
use crate::rules::{
    apply_find_replace, apply_header_ops, Action, HeaderOp, RequestView, Rule, RuleMode, RuleSet,
};
use crate::template::{render_template, TemplateContext};
use crate::tools::{run_script, tool_header_edits, SessionFile, ToolSettings};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, oneshot};
use tokio_tungstenite::tungstenite::Message;

const MAX_TRAFFIC: usize = 1000;
const MAX_BODY_CHARS: usize = 200_000;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Breakpoints {
    pub request: bool,
    pub response: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficEntry {
    pub id: u64,
    pub started_at: u64,
    pub method: String,
    pub url: String,
    pub host: String,
    pub path: String,
    pub status: Option<u16>,
    pub resource_type: Option<String>,
    pub duration_ms: Option<u64>,
    pub matched_rule: Option<String>,
    pub action_taken: Option<String>,
    pub request_headers: BTreeMap<String, String>,
    pub request_body: Option<String>,
    pub response_headers: BTreeMap<String, String>,
    pub response_body: Option<String>,
    /// Backend body before modification, for the diff viewer.
    pub original_response_body: Option<String>,
    /// Which stages changed something: "request" and/or "response".
    pub stage_badges: Vec<String>,
    pub error: Option<String>,
    // --- v0.3 ---
    #[serde(default)]
    pub marked: bool,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub target_label: String,
    #[serde(default)]
    pub websocket: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebSocketFrame {
    pub at_ms: u64,
    pub direction: String,
    pub opcode: i64,
    pub payload: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsoleLog {
    pub at_ms: u64,
    pub level: String,
    pub text: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PausedInfo {
    pub id: String,
    pub stage: String,
    pub method: String,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: Option<String>,
    pub status: Option<u16>,
    /// Rule that caused this breakpoint, when it was a per-rule breakpoint.
    pub rule_name: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Resolution {
    /// "continue", "fail" or "fulfill".
    pub action: String,
    pub method: Option<String>,
    pub url: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub body: Option<String>,
    pub status: Option<u16>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Capabilities {
    pub fetch: bool,
    pub legacy_network: bool,
    pub browser_version: Option<String>,
}

/// Live per-rule counters shown in the GUI (hits, budget remaining).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleStats {
    pub seen: u64,
    pub intercepted: u64,
    pub breaks: u64,
    pub last_hit_at: Option<u64>,
    pub remaining: Option<u64>,
}

#[derive(Debug, Default)]
struct RuleStatsInner {
    seen: u64,
    intercepted: u64,
    breaks: u64,
    last_hit_at: Option<u64>,
    first_seen: Option<Instant>,
}

struct PausedHandle {
    info: PausedInfo,
    resolve_tx: Option<oneshot::Sender<Resolution>>,
}

/// Shared engine state used by the session, the API server and the CLI.
pub struct Engine {
    pub rules: RwLock<RuleSet>,
    pub breakpoints: RwLock<Breakpoints>,
    pub traffic: Mutex<Vec<TrafficEntry>>,
    paused: Mutex<HashMap<String, PausedHandle>>,
    stats: Mutex<HashMap<String, RuleStatsInner>>,
    pub watchdog: Duration,
    pub changes: broadcast::Sender<()>,
    next_traffic_id: AtomicU64,
    pub tools: RwLock<ToolSettings>,
    pub websocket_frames: Mutex<Vec<WebSocketFrame>>,
    pub console_logs: Mutex<Vec<ConsoleLog>>,
    pub target_label: RwLock<String>,
    sticky: Mutex<StickyStore>,
}

#[derive(Default)]
struct StickyStore {
    authorization: Option<String>,
    cookie: Option<String>,
}

impl Engine {
    pub fn new(rules: RuleSet) -> Arc<Self> {
        let (changes, _) = broadcast::channel(64);
        Arc::new(Self {
            rules: RwLock::new(rules),
            breakpoints: RwLock::new(Breakpoints::default()),
            traffic: Mutex::new(Vec::new()),
            paused: Mutex::new(HashMap::new()),
            stats: Mutex::new(HashMap::new()),
            watchdog: Duration::from_secs(120),
            changes,
            next_traffic_id: AtomicU64::new(1),
            tools: RwLock::new(ToolSettings::default()),
            websocket_frames: Mutex::new(Vec::new()),
            console_logs: Mutex::new(Vec::new()),
            target_label: RwLock::new(String::new()),
            sticky: Mutex::new(StickyStore::default()),
        })
    }

    pub fn notify(&self) {
        let _ = self.changes.send(());
    }

    pub fn paused_list(&self) -> Vec<PausedInfo> {
        self.paused
            .lock()
            .expect("paused lock")
            .values()
            .map(|h| h.info.clone())
            .collect()
    }

    /// Resolve a manually paused request. Returns false when the id is
    /// unknown or was already resolved (exactly-once).
    pub fn resolve_paused(&self, id: &str, resolution: Resolution) -> bool {
        let handle = self.paused.lock().expect("paused lock").remove(id);
        match handle {
            Some(mut h) => match h.resolve_tx.take() {
                Some(tx) => tx.send(resolution).is_ok(),
                None => false,
            },
            None => false,
        }
    }

    pub fn clear_traffic(&self) {
        self.traffic.lock().expect("traffic lock").clear();
        self.notify();
    }

    /// Snapshot of per-rule counters, with remaining budget computed.
    pub fn rule_stats(&self) -> BTreeMap<String, RuleStats> {
        let rules = self.rules.read().expect("rules lock");
        let stats = self.stats.lock().expect("stats lock");
        stats
            .iter()
            .map(|(id, inner)| {
                let remaining = rules
                    .rules
                    .iter()
                    .find(|r| &r.id == id)
                    .and_then(|r| r.cutoff.max_hits)
                    .map(|max| max.saturating_sub(inner.intercepted));
                (
                    id.clone(),
                    RuleStats {
                        seen: inner.seen,
                        intercepted: inner.intercepted,
                        breaks: inner.breaks,
                        last_hit_at: inner.last_hit_at,
                        remaining,
                    },
                )
            })
            .collect()
    }

    pub fn reset_counters(&self, rule_id: Option<&str>) {
        let mut stats = self.stats.lock().expect("stats lock");
        match rule_id {
            Some(id) => {
                stats.remove(id);
            }
            None => stats.clear(),
        }
        drop(stats);
        self.notify();
    }

    /// Record a composed/replayed request in traffic; returns its id.
    pub fn record_external(&self, mut entry: TrafficEntry) -> u64 {
        entry.id = self.next_traffic_id.fetch_add(1, Ordering::SeqCst);
        let id = entry.id;
        self.record(entry);
        id
    }

    pub fn annotate_traffic(&self, id: u64, marked: Option<bool>, note: Option<String>) -> bool {
        let mut traffic = self.traffic.lock().expect("traffic lock");
        let Some(entry) = traffic.iter_mut().find(|e| e.id == id) else {
            return false;
        };
        if let Some(marked) = marked {
            entry.marked = marked;
        }
        if let Some(note) = note {
            entry.note = note;
        }
        drop(traffic);
        self.notify();
        true
    }

    pub fn session_file(&self) -> SessionFile {
        SessionFile {
            version: 1,
            saved_at_ms: now_ms(),
            rules: self.rules.read().expect("rules lock").clone(),
            traffic: self.traffic.lock().expect("traffic lock").clone(),
            tools: self.tools.read().expect("tools lock").clone(),
        }
    }

    pub fn load_session(&self, session: SessionFile) {
        *self.rules.write().expect("rules lock") = session.rules;
        *self.traffic.lock().expect("traffic lock") = session.traffic;
        *self.tools.write().expect("tools lock") = session.tools;
        self.notify();
    }

    fn persist_mirror(&self) {
        let tools = self.tools.read().expect("tools lock").clone();
        if tools.mirror_dir.is_empty() && tools.autosave_session_path.is_empty() {
            return;
        }
        let session = self.session_file();
        if !tools.autosave_session_path.is_empty() {
            if let Ok(text) = serde_json::to_string_pretty(&session) {
                let _ = std::fs::write(&tools.autosave_session_path, text);
            }
        }
        if !tools.mirror_dir.is_empty() {
            let dir = std::path::Path::new(&tools.mirror_dir);
            if std::fs::create_dir_all(dir).is_ok() {
                let entries: Vec<Value> = session.traffic.iter().map(|e| json!({
                    "startedDateTime": e.started_at, "time": e.duration_ms.unwrap_or(0),
                    "request": {"method": e.method, "url": e.url,
                        "headers": e.request_headers.iter().map(|(k,v)| json!({"name":k,"value":v})).collect::<Vec<_>>(),
                        "postData": e.request_body.as_ref().map(|b| json!({"text": b}))},
                    "response": {"status": e.status.unwrap_or(0),
                        "headers": e.response_headers.iter().map(|(k,v)| json!({"name":k,"value":v})).collect::<Vec<_>>(),
                        "content": {"text": e.response_body.clone().unwrap_or_default()}},
                    "comment": e.note,
                })).collect();
                let har = json!({"log": {"version": "1.2",
                    "creator": {"name": "CDPInterceptor mirror", "version": env!("CARGO_PKG_VERSION")},
                    "entries": entries}});
                if let Ok(text) = serde_json::to_string_pretty(&har) {
                    let _ = std::fs::write(dir.join("cdp-interceptor-mirror.har"), text);
                }
            }
        }
    }

    /// Claim one interception for a matched rule, applying its cut-off
    /// (budget, skip-first, every-Nth, probability, TTL). Returns the
    /// 1-based intercepted-hit number (for sequences), or None when the
    /// cut-off says this call passes through.
    pub fn claim_rule(&self, rule: &Rule) -> Option<u64> {
        let mut stats = self.stats.lock().expect("stats lock");
        let inner = stats.entry(rule.id.clone()).or_default();
        inner.seen += 1;
        let first = *inner.first_seen.get_or_insert_with(Instant::now);
        let age = first.elapsed().as_secs();
        let roll = ((now_ms() ^ (inner.seen.wrapping_mul(0x9E37_79B9))) % 100) as u32;
        if !rule.cutoff.allows(inner.seen, inner.intercepted, roll, age) {
            return None;
        }
        inner.intercepted += 1;
        inner.last_hit_at = Some(now_ms());
        Some(inner.intercepted)
    }

    /// Record a per-rule breakpoint; false when break_limit is exhausted.
    fn claim_break(&self, rule: &Rule) -> bool {
        let mut stats = self.stats.lock().expect("stats lock");
        let inner = stats.entry(rule.id.clone()).or_default();
        if let Some(limit) = rule.break_limit {
            if inner.breaks >= limit {
                return false;
            }
        }
        inner.breaks += 1;
        inner.last_hit_at = Some(now_ms());
        true
    }

    fn record(&self, entry: TrafficEntry) {
        let mut traffic = self.traffic.lock().expect("traffic lock");
        traffic.push(entry);
        if traffic.len() > MAX_TRAFFIC {
            let excess = traffic.len() - MAX_TRAFFIC;
            traffic.drain(..excess);
        }
        drop(traffic);
        self.persist_mirror();
        self.notify();
    }

    fn update_traffic<F: FnOnce(&mut TrafficEntry)>(&self, id: u64, f: F) {
        let mut traffic = self.traffic.lock().expect("traffic lock");
        if let Some(entry) = traffic.iter_mut().find(|e| e.id == id) {
            f(entry);
        }
        drop(traffic);
        self.persist_mirror();
        self.notify();
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("could not connect to the CDP endpoint: {0}")]
    Connect(String),
    #[error("the target does not support Fetch or legacy Network interception")]
    NoInterception,
    #[error("CDP error: {0}")]
    Cdp(String),
}

type PendingActions = Arc<Mutex<HashMap<String, (Rule, Action, u64, BTreeMap<String, String>)>>>;
type TrafficIds = Arc<Mutex<HashMap<String, u64>>>;
type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, String>>>>>;

struct CdpClient {
    sink: tokio::sync::Mutex<
        futures_util::stream::SplitSink<
            tokio_tungstenite::WebSocketStream<
                tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
            >,
            Message,
        >,
    >,
    pending: Pending,
    next_id: AtomicU64,
}

impl CdpClient {
    async fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let (tx, rx) = oneshot::channel();
        self.pending.lock().expect("pending lock").insert(id, tx);
        let msg = json!({"id": id, "method": method, "params": params}).to_string();
        {
            let mut sink = self.sink.lock().await;
            sink.send(Message::Text(msg.into()))
                .await
                .map_err(|e| e.to_string())?;
        }
        match tokio::time::timeout(Duration::from_secs(15), rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err("CDP connection closed".into()),
            Err(_) => {
                self.pending.lock().expect("pending lock").remove(&id);
                Err(format!("timed out waiting for {method}"))
            }
        }
    }
}

pub struct SessionHandle {
    client: Arc<CdpClient>,
    pub capabilities: Capabilities,
    legacy: bool,
    engine: Arc<Engine>,
    reader: tokio::task::JoinHandle<()>,
}

impl SessionHandle {
    /// Raw CDP call for browser controls (navigate, screenshot, emulation…).
    pub async fn call_cdp(&self, method: &str, params: Value) -> Result<Value, String> {
        self.client.call(method, params).await
    }

    /// Re-apply interception patterns after rules/breakpoints change.
    pub async fn refresh_patterns(&self) {
        let _ = enable_interception(&self.client, &self.engine, self.legacy).await;
    }

    pub async fn disconnect(self) {
        // Resolve anything manually paused so the app is never left hanging,
        // then disable interception before closing.
        let ids: Vec<String> = self
            .engine
            .paused_list()
            .iter()
            .map(|p| p.id.clone())
            .collect();
        for id in ids {
            self.engine.resolve_paused(
                &id,
                Resolution {
                    action: "continue".into(),
                    ..Default::default()
                },
            );
        }
        if self.legacy {
            let _ = self
                .client
                .call("Network.setRequestInterception", json!({"patterns": []}))
                .await;
        } else {
            let _ = self.client.call("Fetch.disable", json!({})).await;
        }
        self.reader.abort();
    }
}

fn fetch_patterns(engine: &Engine) -> Vec<Value> {
    let rules = engine.rules.read().expect("rules lock");
    let breakpoints = *engine.breakpoints.read().expect("breakpoints lock");
    let hosts = if engine.tools.read().expect("tools lock").any_request_tool() {
        None
    } else {
        rules.intercept_hosts()
    };
    let mut url_patterns: Vec<String> = match &hosts {
        // Narrow patterns: only hosts some enabled rule cares about.
        Some(hosts) if !hosts.is_empty() && !breakpoints.request && !breakpoints.response => {
            hosts.iter().map(|h| format!("*{h}*")).collect()
        }
        _ => vec!["*".to_owned()],
    };
    url_patterns.sort();
    url_patterns.dedup();
    let mut patterns = Vec::new();
    for pattern in url_patterns {
        patterns.push(json!({"urlPattern": pattern, "requestStage": "Request"}));
        patterns.push(json!({"urlPattern": pattern, "requestStage": "Response"}));
    }
    patterns
}

async fn enable_interception(
    client: &CdpClient,
    engine: &Engine,
    legacy: bool,
) -> Result<(), String> {
    if legacy {
        client
            .call(
                "Network.setRequestInterception",
                json!({"patterns": [
                    {"urlPattern": "*", "interceptionStage": "Request"},
                    {"urlPattern": "*", "interceptionStage": "HeadersReceived"}
                ]}),
            )
            .await?;
    } else {
        client
            .call("Fetch.enable", json!({"patterns": fetch_patterns(engine)}))
            .await?;
    }
    Ok(())
}

/// Connect to a CDP WebSocket endpoint and start intercepting.
pub async fn connect(ws_url: &str, engine: Arc<Engine>) -> Result<SessionHandle, SessionError> {
    let (stream, _) = tokio_tungstenite::connect_async(ws_url)
        .await
        .map_err(|e| SessionError::Connect(e.to_string()))?;
    let (sink, mut read) = stream.split();
    let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
    let client = Arc::new(CdpClient {
        sink: tokio::sync::Mutex::new(sink),
        pending: pending.clone(),
        next_id: AtomicU64::new(0),
    });

    // Event channel from reader to dispatcher.
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel::<(String, Value)>();
    let reader_pending = pending.clone();
    let reader = tokio::spawn(async move {
        while let Some(Ok(message)) = read.next().await {
            let text = match message {
                Message::Text(t) => t.to_string(),
                Message::Binary(b) => String::from_utf8_lossy(&b).into_owned(),
                Message::Close(_) => break,
                _ => continue,
            };
            let Ok(value) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            if let Some(id) = value.get("id").and_then(|v| v.as_u64()) {
                if let Some(tx) = reader_pending.lock().expect("pending lock").remove(&id) {
                    let result = if let Some(error) = value.get("error") {
                        Err(error
                            .get("message")
                            .and_then(|m| m.as_str())
                            .unwrap_or("unknown CDP error")
                            .to_owned())
                    } else {
                        Ok(value.get("result").cloned().unwrap_or(Value::Null))
                    };
                    let _ = tx.send(result);
                }
            } else if let Some(method) = value.get("method").and_then(|m| m.as_str()) {
                let params = value.get("params").cloned().unwrap_or(Value::Null);
                let _ = event_tx.send((method.to_owned(), params));
            }
        }
        // Connection closed: fail all pending calls.
        let mut map = reader_pending.lock().expect("pending lock");
        for (_, tx) in map.drain() {
            let _ = tx.send(Err("CDP connection closed".into()));
        }
    });

    // Capability probing: version, then Fetch, then legacy Network.
    let mut capabilities = Capabilities::default();
    if let Ok(version) = client.call("Browser.getVersion", json!({})).await {
        capabilities.browser_version = version
            .get("product")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
    }
    let _ = client.call("Network.enable", json!({})).await;
    let _ = client.call("Runtime.enable", json!({})).await;
    let _ = client.call("Log.enable", json!({})).await;
    let _ = client.call("Page.enable", json!({})).await;
    let legacy = match enable_interception(&client, &engine, false).await {
        Ok(()) => {
            capabilities.fetch = true;
            false
        }
        Err(_) => match enable_interception(&client, &engine, true).await {
            Ok(()) => {
                capabilities.legacy_network = true;
                true
            }
            Err(_) => {
                reader.abort();
                return Err(SessionError::NoInterception);
            }
        },
    };

    // Dispatcher: one task per paused request so a slow rule or a manual
    // breakpoint never blocks other traffic.
    let dispatch_client = client.clone();
    let dispatch_engine = engine.clone();
    tokio::spawn(async move {
        // Actions decided at request stage that must be applied at response
        // stage, keyed by CDP request id.
        let pending_actions: PendingActions = Arc::new(Mutex::new(HashMap::new()));
        let traffic_ids: TrafficIds = Arc::new(Mutex::new(HashMap::new()));
        while let Some((method, params)) = event_rx.recv().await {
            match method.as_str() {
                "Fetch.requestPaused" => {
                    let client = dispatch_client.clone();
                    let engine = dispatch_engine.clone();
                    let pending_actions = pending_actions.clone();
                    let traffic_ids = traffic_ids.clone();
                    tokio::spawn(async move {
                        handle_fetch_paused(client, engine, pending_actions, traffic_ids, params)
                            .await;
                    });
                }
                "Network.requestIntercepted" => {
                    let client = dispatch_client.clone();
                    let engine = dispatch_engine.clone();
                    tokio::spawn(async move {
                        handle_legacy_intercepted(client, engine, params).await;
                    });
                }
                "Network.webSocketCreated" => {
                    dispatch_engine
                        .websocket_frames
                        .lock()
                        .expect("ws lock")
                        .push(WebSocketFrame {
                            at_ms: now_ms(),
                            direction: "created".into(),
                            opcode: 0,
                            payload: String::new(),
                            url: params
                                .get("url")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default()
                                .to_owned(),
                        });
                    dispatch_engine.notify();
                }
                "Network.webSocketFrameSent" | "Network.webSocketFrameReceived" => {
                    let frame = params.get("response").cloned().unwrap_or(Value::Null);
                    let mut frames = dispatch_engine.websocket_frames.lock().expect("ws lock");
                    frames.push(WebSocketFrame {
                        at_ms: now_ms(),
                        direction: if method.ends_with("Sent") {
                            "sent".into()
                        } else {
                            "received".into()
                        },
                        opcode: frame.get("opcode").and_then(|v| v.as_i64()).unwrap_or(1),
                        payload: truncate(
                            frame
                                .get("payloadData")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default(),
                        ),
                        url: String::new(),
                    });
                    if frames.len() > 500 {
                        let excess = frames.len() - 500;
                        frames.drain(..excess);
                    }
                    drop(frames);
                    dispatch_engine.notify();
                }
                "Runtime.consoleAPICalled" => {
                    let args = params
                        .get("args")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    let text = args
                        .iter()
                        .map(|a| {
                            a.get("value")
                                .map(|v| match v {
                                    Value::String(s) => s.clone(),
                                    other => other.to_string(),
                                })
                                .or_else(|| {
                                    a.get("description")
                                        .and_then(|d| d.as_str())
                                        .map(str::to_owned)
                                })
                                .unwrap_or_default()
                        })
                        .collect::<Vec<_>>()
                        .join(" ");
                    let mut logs = dispatch_engine.console_logs.lock().expect("console lock");
                    logs.push(ConsoleLog {
                        at_ms: now_ms(),
                        level: params
                            .get("type")
                            .and_then(|v| v.as_str())
                            .unwrap_or("log")
                            .to_owned(),
                        text,
                        source: "console".into(),
                    });
                    if logs.len() > 500 {
                        let excess = logs.len() - 500;
                        logs.drain(..excess);
                    }
                    drop(logs);
                    dispatch_engine.notify();
                }
                "Log.entryAdded" => {
                    let entry = params.get("entry").cloned().unwrap_or(Value::Null);
                    let mut logs = dispatch_engine.console_logs.lock().expect("console lock");
                    logs.push(ConsoleLog {
                        at_ms: now_ms(),
                        level: entry
                            .get("level")
                            .and_then(|v| v.as_str())
                            .unwrap_or("info")
                            .to_owned(),
                        text: entry
                            .get("text")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .to_owned(),
                        source: entry
                            .get("source")
                            .and_then(|v| v.as_str())
                            .unwrap_or("log")
                            .to_owned(),
                    });
                    if logs.len() > 500 {
                        let excess = logs.len() - 500;
                        logs.drain(..excess);
                    }
                    drop(logs);
                    dispatch_engine.notify();
                }
                _ => {}
            }
        }
    });

    Ok(SessionHandle {
        client,
        capabilities,
        legacy,
        engine,
        reader,
    })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn truncate(body: &str) -> String {
    if body.chars().count() > MAX_BODY_CHARS {
        let mut s: String = body.chars().take(MAX_BODY_CHARS).collect();
        s.push_str("\n… truncated …");
        s
    } else {
        body.to_owned()
    }
}

fn headers_from_json(value: Option<&Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(obj) = value.and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), s.to_owned());
            }
        }
    }
    out
}

fn header_entries(headers: &BTreeMap<String, String>) -> Value {
    Value::Array(
        headers
            .iter()
            .map(|(k, v)| json!({"name": k, "value": v}))
            .collect(),
    )
}

struct PausedContext {
    request_id: String,
    view: RequestView,
    stage: &'static str,
    status: Option<u16>,
    response_headers: BTreeMap<String, String>,
}

async fn handle_fetch_paused(
    client: Arc<CdpClient>,
    engine: Arc<Engine>,
    pending_actions: PendingActions,
    traffic_ids: TrafficIds,
    params: Value,
) {
    let request_id = params
        .get("requestId")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned();
    let request = params.get("request").cloned().unwrap_or(Value::Null);
    let view = RequestView {
        method: request
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or("GET")
            .to_owned(),
        url: request
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_owned(),
        headers: headers_from_json(request.get("headers")),
        body: request
            .get("postData")
            .and_then(|v| v.as_str())
            .map(str::to_owned),
        resource_type: params
            .get("resourceType")
            .and_then(|v| v.as_str())
            .map(str::to_owned),
        response_status: None,
        response_headers: BTreeMap::new(),
    };
    let status = params
        .get("responseStatusCode")
        .and_then(|v| v.as_u64())
        .map(|s| s as u16);
    let stage = if status.is_some() || params.get("responseErrorReason").is_some() {
        "response"
    } else {
        "request"
    };
    let response_headers: BTreeMap<String, String> = params
        .get("responseHeaders")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|h| {
                    Some((
                        h.get("name")?.as_str()?.to_owned(),
                        h.get("value")?.as_str()?.to_owned(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    let mut view = view;
    view.response_status = status;
    view.response_headers = response_headers.clone();
    let ctx = PausedContext {
        request_id,
        view,
        stage,
        status,
        response_headers,
    };
    resolve_fetch(&client, &engine, &pending_actions, &traffic_ids, ctx).await;
}

async fn resolve_fetch(
    client: &CdpClient,
    engine: &Arc<Engine>,
    pending_actions: &PendingActions,
    traffic_ids: &TrafficIds,
    ctx: PausedContext,
) {
    let started = Instant::now();
    // Decide: stored response-stage action, fresh rule match, or breakpoint.
    let stored = if ctx.stage == "response" {
        pending_actions
            .lock()
            .expect("pending actions")
            .remove(&ctx.request_id)
    } else {
        None
    };
    let (rule, action, traffic_id, captures) = match stored {
        Some((rule, action, traffic_id, captures)) => {
            (Some(rule), Some(action), traffic_id, captures)
        }
        None => {
            // Fresh match. At response stage only rules with response-status
            // conditions (or a response breakpoint) are considered, so a
            // request-stage rule never fires twice for one call.
            let matched = {
                let rules = engine.rules.read().expect("rules lock");
                rules
                    .candidates()
                    .into_iter()
                    .filter(|r| {
                        ctx.stage == "request"
                            || !r.matcher.response_statuses.is_empty()
                            || !r.matcher.response_status_classes.is_empty()
                            || r.mode == RuleMode::BreakpointResponse
                            || r.mode == RuleMode::BreakpointBoth
                    })
                    .find(|r| r.matcher.matches(&ctx.view))
                    .cloned()
            };
            // Apply the interception cut-off: budget / skip / every-Nth /
            // probability / TTL. A cut-off call passes through untouched.
            let claimed = matched.as_ref().and_then(|rule| {
                engine
                    .claim_rule(rule)
                    .map(|hit| (rule.clone(), rule.action.resolve(hit)))
            });
            let traffic_id = if ctx.stage == "response" {
                traffic_ids
                    .lock()
                    .expect("traffic ids")
                    .remove(&ctx.request_id)
                    .unwrap_or_else(|| engine.next_traffic_id.fetch_add(1, Ordering::SeqCst))
            } else {
                let id = engine.next_traffic_id.fetch_add(1, Ordering::SeqCst);
                traffic_ids
                    .lock()
                    .expect("traffic ids")
                    .insert(ctx.request_id.clone(), id);
                id
            };
            if ctx.stage == "request" {
                engine.record(TrafficEntry {
                    id: traffic_id,
                    started_at: now_ms(),
                    method: ctx.view.method.clone(),
                    url: ctx.view.url.clone(),
                    host: ctx.view.host(),
                    path: ctx.view.path(),
                    status: None,
                    resource_type: ctx.view.resource_type.clone(),
                    duration_ms: None,
                    matched_rule: claimed.as_ref().map(|(r, _)| r.name.clone()),
                    action_taken: None,
                    request_headers: redact_headers(&ctx.view.headers),
                    request_body: ctx.view.body.as_deref().map(truncate),
                    response_headers: BTreeMap::new(),
                    response_body: None,
                    original_response_body: None,
                    stage_badges: Vec::new(),
                    error: None,
                    marked: false,
                    note: String::new(),
                    target_label: engine.target_label.read().expect("label lock").clone(),
                    websocket: ctx
                        .view
                        .headers
                        .keys()
                        .any(|k| k.eq_ignore_ascii_case("upgrade")),
                });
            }
            match claimed {
                Some((rule, action)) => {
                    let captures = rule.matcher.captures(&ctx.view);
                    (Some(rule), Some(action), traffic_id, captures)
                }
                None => (None, None, traffic_id, BTreeMap::new()),
            }
        }
    };

    // --- v0.3 global tools (Charles/mitmproxy style) ---
    let tools = engine.tools.read().expect("tools lock").clone();
    // Sticky capture: remember auth/cookies seen, re-apply when missing.
    {
        let mut sticky = engine.sticky.lock().expect("sticky lock");
        for (k, v) in &ctx.view.headers {
            if k.eq_ignore_ascii_case("authorization") {
                sticky.authorization = Some(v.clone());
            }
            if k.eq_ignore_ascii_case("cookie") {
                sticky.cookie = Some(v.clone());
            }
        }
        if ctx.stage == "response" {
            for (k, v) in &ctx.response_headers {
                if k.eq_ignore_ascii_case("set-cookie") {
                    if let Some((name, value)) = v.split(';').next().and_then(|p| p.split_once('='))
                    {
                        sticky.cookie = Some(format!("{}={}", name.trim(), value.trim()));
                    }
                }
            }
        }
    }
    let mut tool_edits: Option<Resolution> = None;
    if ctx.stage == "request" && tools.any_request_tool() {
        if let Some(status) = tools.blocked_status(&ctx.view.url, &ctx.view.host()) {
            if status == 0 {
                let _ = client
                    .call(
                        "Fetch.failRequest",
                        json!({"requestId": ctx.request_id, "errorReason": "BlockedByClient"}),
                    )
                    .await;
                finish_traffic(
                    engine,
                    traffic_id,
                    &ctx,
                    Some("blocked (block list)".into()),
                    started,
                    Some("BlockedByClient".into()),
                );
            } else {
                let body = json!({"error": "blocked", "message": "Blocked by CDPInterceptor block/allow list."}).to_string();
                let headers = rewrite_headers(
                    &[("content-type".into(), "application/json".into())]
                        .into_iter()
                        .collect(),
                    &BTreeMap::new(),
                    &[],
                    true,
                );
                let _ = fulfill(client, &ctx, status, &headers, &body).await;
                engine.update_traffic(traffic_id, |e| {
                    e.status = Some(status);
                    e.response_body = Some(body.clone());
                    e.action_taken = Some("blocked (block list)".into());
                    e.duration_ms = Some(started.elapsed().as_millis() as u64);
                });
            }
            return;
        }
        if tools.throttle.should_fail(now_ms() ^ traffic_id) {
            let _ = client
                .call(
                    "Fetch.failRequest",
                    json!({"requestId": ctx.request_id, "errorReason": "ConnectionFailed"}),
                )
                .await;
            finish_traffic(
                engine,
                traffic_id,
                &ctx,
                Some("failed (throttle reliability)".into()),
                started,
                Some("ConnectionFailed".into()),
            );
            return;
        }
        let throttle_delay = tools.throttle.delay_for(
            ctx.view.body.as_deref().map(|b| b.len()).unwrap_or(0),
            now_ms(),
        );
        if throttle_delay > 0 {
            tokio::time::sleep(Duration::from_millis(throttle_delay)).await;
        }
        let mut headers = tool_header_edits(&tools, &ctx.view.headers);
        {
            let sticky = engine.sticky.lock().expect("sticky lock");
            if tools.sticky_auth {
                if let Some(auth) = &sticky.authorization {
                    headers
                        .entry("authorization".into())
                        .or_insert_with(|| auth.clone());
                }
            }
            if tools.sticky_cookies && !tools.block_cookies {
                if let Some(cookie) = &sticky.cookie {
                    headers
                        .entry("cookie".into())
                        .or_insert_with(|| cookie.clone());
                }
            }
        }
        let mapped_url = tools.map_host(&ctx.view.url);
        if headers != ctx.view.headers || mapped_url.is_some() {
            tool_edits = Some(Resolution {
                action: "continue".into(),
                url: mapped_url,
                headers,
                ..Default::default()
            });
        }
    }

    // Manual breakpoint: global toggles, or this rule's breakpoint mode
    // (conditional on the matcher, optionally limited by break_limit).
    let breakpoints = *engine.breakpoints.read().expect("breakpoints lock");
    let global_manual = (ctx.stage == "request" && breakpoints.request)
        || (ctx.stage == "response" && breakpoints.response);
    let rule_manual = rule
        .as_ref()
        .map(|r| r.mode.breaks_at(ctx.stage) && engine.claim_break(r))
        .unwrap_or(false);
    if global_manual || rule_manual {
        // Keep any response-stage pipeline step for after the breakpoint.
        if ctx.stage == "request" {
            if let (Some(rule), Some(action)) = (&rule, &action) {
                if action.needs_response_stage() {
                    pending_actions.lock().expect("pending actions").insert(
                        ctx.request_id.clone(),
                        (rule.clone(), action.clone(), traffic_id, captures.clone()),
                    );
                }
            }
        }
        manual_resolution(
            client,
            engine,
            &ctx,
            traffic_id,
            started,
            rule.as_ref().map(|r| r.name.clone()),
        )
        .await;
        return;
    }

    let Some(rule) = rule else {
        let label = tool_edits
            .as_ref()
            .map(|_| "passed (global tools applied)".to_owned());
        continue_fetch(client, &ctx, tool_edits.as_ref()).await;
        finish_traffic(engine, traffic_id, &ctx, label, started, None);
        return;
    };
    let action = action.unwrap_or(Action::Pass);
    let tctx = TemplateContext::from_request(&ctx.view, captures.clone());

    // Pipeline: request step now, response step stored for the second pause.
    if let Action::Pipeline { request, response } = &action {
        if ctx.stage == "request" {
            if let Some(response_action) = response {
                pending_actions.lock().expect("pending actions").insert(
                    ctx.request_id.clone(),
                    (
                        rule.clone(),
                        (**response_action).clone(),
                        traffic_id,
                        captures.clone(),
                    ),
                );
            }
            match request {
                Some(request_action) => {
                    delay_for_rule(&rule).await;
                    let outcome = apply_action(
                        client,
                        engine,
                        &ctx,
                        request_action,
                        &tctx,
                        traffic_id,
                        Some(&rule),
                        tool_edits.as_ref(),
                    )
                    .await;
                    if outcome.continued {
                        // Response step still pending; traffic finishes later.
                        engine.update_traffic(traffic_id, |entry| {
                            entry.action_taken = Some(outcome.label.clone());
                            entry.stage_badges = outcome.stage_badges.clone();
                        });
                    } else {
                        pending_actions
                            .lock()
                            .expect("pending actions")
                            .remove(&ctx.request_id);
                        finish_with_outcome(engine, traffic_id, &ctx, outcome, started);
                    }
                }
                None => {
                    continue_fetch(client, &ctx, None).await;
                }
            }
            return;
        }
    }

    if ctx.stage == "request"
        && (action.needs_response_stage()
            || (rule.script_enabled
                && (rule.script_stage == "response" || rule.script_stage == "both")
                && matches!(action, Action::Pass)))
    {
        // Let it reach the backend; we will pause again at response stage.
        pending_actions
            .lock()
            .expect("pending actions")
            .insert(ctx.request_id.clone(), (rule, action, traffic_id, captures));
        continue_fetch(client, &ctx, None).await;
        return;
    }

    delay_for_rule(&rule).await;
    let outcome = apply_action(
        client,
        engine,
        &ctx,
        &action,
        &tctx,
        traffic_id,
        Some(&rule),
        tool_edits.as_ref(),
    )
    .await;
    finish_with_outcome(engine, traffic_id, &ctx, outcome, started);
}

async fn delay_for_rule(rule: &Rule) {
    let mut delay = rule.delay_ms;
    if rule.delay_jitter_ms > 0 {
        delay += now_ms() % (rule.delay_jitter_ms + 1);
    }
    if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay.min(60_000))).await;
    }
}

/// Result of applying an action, for traffic recording.
struct Outcome {
    label: String,
    status: Option<u16>,
    response_body: Option<String>,
    original_response_body: Option<String>,
    stage_badges: Vec<String>,
    error: Option<String>,
    /// True when the request was continued toward the backend.
    continued: bool,
}

impl Outcome {
    fn continued(label: &str) -> Self {
        Self {
            label: label.into(),
            status: None,
            response_body: None,
            original_response_body: None,
            stage_badges: vec!["request".into()],
            error: None,
            continued: true,
        }
    }
    fn answered(label: &str, status: u16, body: &str) -> Self {
        Self {
            label: label.into(),
            status: Some(status),
            response_body: Some(truncate(body)),
            original_response_body: None,
            stage_badges: vec!["request".into()],
            error: None,
            continued: false,
        }
    }
}

fn finish_with_outcome(
    engine: &Engine,
    traffic_id: u64,
    ctx: &PausedContext,
    outcome: Outcome,
    started: Instant,
) {
    engine.update_traffic(traffic_id, |entry| {
        if outcome.status.is_some() {
            entry.status = outcome.status;
        } else if ctx.stage == "response" {
            entry.status = ctx.status;
        }
        if ctx.stage == "response" {
            entry.response_headers = redact_headers(&ctx.response_headers);
        }
        entry.action_taken = Some(outcome.label.clone());
        if outcome.response_body.is_some() {
            entry.response_body = outcome.response_body.clone();
        }
        if outcome.original_response_body.is_some() {
            entry.original_response_body = outcome.original_response_body.clone();
        }
        for badge in &outcome.stage_badges {
            if !entry.stage_badges.contains(badge) {
                entry.stage_badges.push(badge.clone());
            }
        }
        entry.duration_ms = Some(started.elapsed().as_millis() as u64);
        if outcome.error.is_some() {
            entry.error = outcome.error.clone();
        }
    });
}

fn finish_traffic(
    engine: &Engine,
    traffic_id: u64,
    ctx: &PausedContext,
    action_taken: Option<String>,
    started: Instant,
    error: Option<String>,
) {
    engine.update_traffic(traffic_id, |entry| {
        if ctx.stage == "response" {
            entry.status = ctx.status;
            entry.response_headers = redact_headers(&ctx.response_headers);
        }
        if action_taken.is_some() {
            entry.action_taken = action_taken;
        }
        entry.duration_ms = Some(started.elapsed().as_millis() as u64);
        if error.is_some() {
            entry.error = error;
        }
    });
}

fn render_map(map: &BTreeMap<String, String>, tctx: &TemplateContext) -> BTreeMap<String, String> {
    map.iter()
        .map(|(k, v)| (k.clone(), render_template(v, tctx)))
        .collect()
}

fn render_ops(ops: &[HeaderOp], tctx: &TemplateContext) -> Vec<HeaderOp> {
    ops.iter()
        .map(|op| HeaderOp {
            value: render_template(&op.value, tctx),
            ..op.clone()
        })
        .collect()
}

fn content_type_for(path: &std::path::Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "json" => "application/json",
        "html" | "htm" => "text/html",
        "xml" => "application/xml",
        "txt" => "text/plain",
        "css" => "text/css",
        "js" | "mjs" => "text/javascript",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "svg" => "image/svg+xml",
        "webp" => "image/webp",
        _ => "application/octet-stream",
    }
}

async fn continue_fetch(client: &CdpClient, ctx: &PausedContext, edits: Option<&Resolution>) {
    if ctx.stage == "response" {
        let _ = client
            .call(
                "Fetch.continueResponse",
                json!({"requestId": ctx.request_id}),
            )
            .await;
        return;
    }
    let mut params = json!({"requestId": ctx.request_id});
    if let Some(edits) = edits {
        if let Some(method) = &edits.method {
            params["method"] = json!(method);
        }
        if let Some(url) = &edits.url {
            params["url"] = json!(url);
        }
        if !edits.headers.is_empty() {
            params["headers"] = header_entries(&edits.headers);
        }
        if let Some(body) = &edits.body {
            params["postData"] = json!(BASE64.encode(body));
        }
    }
    let _ = client.call("Fetch.continueRequest", params).await;
}

async fn fulfill(
    client: &CdpClient,
    ctx: &PausedContext,
    status: u16,
    headers: &BTreeMap<String, String>,
    body: &str,
) -> Result<(), String> {
    client
        .call(
            "Fetch.fulfillRequest",
            json!({
                "requestId": ctx.request_id,
                "responseCode": status,
                "responseHeaders": header_entries(headers),
                "body": BASE64.encode(body),
            }),
        )
        .await
        .map(|_| ())
}

async fn fetch_response_body(client: &CdpClient, request_id: &str) -> Result<String, String> {
    let result = client
        .call("Fetch.getResponseBody", json!({"requestId": request_id}))
        .await?;
    let body = result
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if result
        .get("base64Encoded")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        let bytes = BASE64.decode(body).map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    } else {
        Ok(body.to_owned())
    }
}

#[allow(clippy::too_many_arguments)]
async fn apply_action(
    client: &CdpClient,
    _engine: &Arc<Engine>,
    ctx: &PausedContext,
    action: &Action,
    tctx: &TemplateContext,
    _traffic_id: u64,
    rule: Option<&Rule>,
    tool_edits: Option<&Resolution>,
) -> Outcome {
    match action {
        Action::Pass => {
            if ctx.stage == "response" {
                if let Some(rule) = rule.filter(|r| {
                    r.script_enabled && (r.script_stage == "response" || r.script_stage == "both")
                }) {
                    let script = rule.script.clone();
                    let method = ctx.view.method.clone();
                    let url = ctx.view.url.clone();
                    return transform_response(client, ctx, tctx, move |status, headers, body| {
                        let out =
                            run_script(&script, &method, &url, Some(status), headers, Some(body))?;
                        Ok((
                            out.status.unwrap_or(status),
                            if out.headers.is_empty() {
                                headers.clone()
                            } else {
                                out.headers
                            },
                            out.body.unwrap_or_else(|| body.to_owned()),
                        ))
                    })
                    .await;
                }
                continue_fetch(client, ctx, None).await;
                let mut outcome = Outcome::continued("passed");
                outcome.stage_badges = vec!["response".into()];
                return outcome;
            }
            let mut edits = tool_edits.cloned();
            if let Some(rule) = rule.filter(|r| {
                r.script_enabled && (r.script_stage == "request" || r.script_stage == "both")
            }) {
                match run_script(
                    &rule.script,
                    &ctx.view.method,
                    &ctx.view.url,
                    None,
                    &ctx.view.headers,
                    ctx.view.body.as_deref(),
                ) {
                    Ok(out) => {
                        let base = edits.get_or_insert_with(|| Resolution {
                            action: "continue".into(),
                            headers: ctx.view.headers.clone(),
                            ..Default::default()
                        });
                        if out.method.is_some() {
                            base.method = out.method;
                        }
                        if out.url.is_some() {
                            base.url = out.url;
                        }
                        if !out.headers.is_empty() {
                            base.headers = out.headers;
                        }
                        if out.body.is_some() {
                            base.body = out.body;
                        }
                    }
                    Err(e) => {
                        continue_fetch(client, ctx, edits.as_ref()).await;
                        let mut outcome = Outcome::continued("passed (script error)");
                        outcome.error = Some(e);
                        return outcome;
                    }
                }
            }
            let label = if edits.is_some() {
                "passed (tools/script applied)"
            } else {
                "passed"
            };
            continue_fetch(client, ctx, edits.as_ref()).await;
            Outcome::continued(label)
        }
        Action::ModifyRequest {
            method,
            url,
            headers,
            body,
            remove_headers,
            header_ops,
            find_replace,
            body_file,
            set_query,
            remove_query,
        } => {
            let base_headers = tool_edits.map(|e| &e.headers).unwrap_or(&ctx.view.headers);
            let merged = apply_header_ops(
                base_headers,
                &render_map(headers, tctx),
                remove_headers,
                &render_ops(header_ops, tctx),
            );
            let mut new_url = url
                .as_ref()
                .map(|u| render_template(u, tctx))
                .or_else(|| tool_edits.and_then(|e| e.url.clone()));
            if !set_query.is_empty() || !remove_query.is_empty() {
                let base = new_url.clone().unwrap_or_else(|| ctx.view.url.clone());
                if let Ok(mut parsed) = url::Url::parse(&base) {
                    let kept: Vec<(String, String)> = parsed
                        .query_pairs()
                        .filter(|(name, _)| {
                            !remove_query.iter().any(|r| r.eq_ignore_ascii_case(name))
                                && !set_query.keys().any(|k| k.eq_ignore_ascii_case(name))
                        })
                        .map(|(k, v)| (k.into_owned(), v.into_owned()))
                        .collect();
                    {
                        let mut pairs = parsed.query_pairs_mut();
                        pairs.clear();
                        for (k, v) in &kept {
                            pairs.append_pair(k, v);
                        }
                        for (k, v) in set_query {
                            pairs.append_pair(k, &render_template(v, tctx));
                        }
                    }
                    new_url = Some(parsed.to_string());
                }
            }
            let mut new_body = body.as_ref().map(|b| render_template(b, tctx));
            if let Some(path) = body_file {
                match tokio::fs::read_to_string(path).await {
                    Ok(text) => new_body = Some(render_template(&text, tctx)),
                    Err(e) => {
                        let mut outcome = Outcome::continued("request body file missing");
                        outcome.error = Some(format!(
                            "Could not read request body file '{path}': {e}. Original body sent."
                        ));
                        continue_fetch(client, ctx, None).await;
                        return outcome;
                    }
                }
            }
            if !find_replace.is_empty() {
                let base = new_body
                    .clone()
                    .unwrap_or_else(|| ctx.view.body.clone().unwrap_or_default());
                new_body = Some(apply_find_replace(&base, find_replace));
            }
            let edits = Resolution {
                action: "continue".into(),
                method: method.clone(),
                url: new_url,
                headers: merged,
                body: new_body,
                status: None,
            };
            continue_fetch(client, ctx, Some(&edits)).await;
            Outcome::continued("request modified")
        }
        Action::Redirect { url } => {
            let edits = Resolution {
                action: "continue".into(),
                url: Some(render_template(url, tctx)),
                ..Default::default()
            };
            continue_fetch(client, ctx, Some(&edits)).await;
            Outcome::continued("redirected")
        }
        Action::ReplaceResponse {
            status,
            headers,
            body,
            header_ops,
        } => {
            let body = render_template(body, tctx);
            let headers = apply_header_ops(
                &BTreeMap::new(),
                &render_map(headers, tctx),
                &[],
                &render_ops(header_ops, tctx),
            );
            let headers = rewrite_headers(&headers, &BTreeMap::new(), &[], true);
            match fulfill(client, ctx, *status, &headers, &body).await {
                Ok(()) => Outcome::answered("response replaced", *status, &body),
                Err(e) => error_outcome("response replaced", e),
            }
        }
        Action::LocalFile {
            path,
            status,
            headers,
            header_ops,
            content_type,
            template,
        } => {
            // Re-read on every hit: editing the file is picked up live.
            match tokio::fs::read(path).await {
                Ok(bytes) => {
                    let mut body = String::from_utf8_lossy(&bytes).into_owned();
                    if *template {
                        body = render_template(&body, tctx);
                    }
                    let mut hdrs = apply_header_ops(
                        &BTreeMap::new(),
                        &render_map(headers, tctx),
                        &[],
                        &render_ops(header_ops, tctx),
                    );
                    hdrs.entry("content-type".into()).or_insert_with(|| {
                        content_type.clone().unwrap_or_else(|| {
                            content_type_for(std::path::Path::new(path)).to_owned()
                        })
                    });
                    let hdrs = rewrite_headers(&hdrs, &BTreeMap::new(), &[], true);
                    match fulfill(client, ctx, *status, &hdrs, &body).await {
                        Ok(()) => Outcome::answered("served from local file", *status, &body),
                        Err(e) => error_outcome("served from local file", e),
                    }
                }
                Err(e) => {
                    let body = serde_json::json!({
                        "error": "local_file_missing",
                        "message": format!("CDPInterceptor could not read the mapped file '{path}': {e}")
                    })
                    .to_string();
                    let headers = rewrite_headers(
                        &[("content-type".into(), "application/json".into())]
                            .into_iter()
                            .collect(),
                        &BTreeMap::new(),
                        &[],
                        true,
                    );
                    let _ = fulfill(client, ctx, 502, &headers, &body).await;
                    let mut outcome = Outcome::answered("local file missing", 502, &body);
                    outcome.error = Some(format!("Local file '{path}' could not be read: {e}"));
                    outcome
                }
            }
        }
        Action::LocalDirectory {
            dir,
            status,
            headers,
        } => {
            // URL path -> file under dir, with traversal protection.
            let mut file_path = std::path::PathBuf::from(dir);
            for segment in ctx.view.path().split('/') {
                if segment.is_empty() || segment == "." || segment == ".." {
                    continue;
                }
                file_path.push(segment);
            }
            if file_path.is_dir() {
                file_path.push("index.html");
            }
            match tokio::fs::read(&file_path).await {
                Ok(bytes) => {
                    let body = String::from_utf8_lossy(&bytes).into_owned();
                    let mut hdrs = render_map(headers, tctx);
                    hdrs.entry("content-type".into())
                        .or_insert_with(|| content_type_for(&file_path).to_owned());
                    let hdrs = rewrite_headers(&hdrs, &BTreeMap::new(), &[], true);
                    match fulfill(client, ctx, *status, &hdrs, &body).await {
                        Ok(()) => Outcome::answered("served from local folder", *status, &body),
                        Err(e) => error_outcome("served from local folder", e),
                    }
                }
                Err(e) => {
                    let body = serde_json::json!({
                        "error": "local_file_not_found",
                        "message": format!("No file for {} under '{dir}': {e}", ctx.view.path())
                    })
                    .to_string();
                    let headers = rewrite_headers(
                        &[("content-type".into(), "application/json".into())]
                            .into_iter()
                            .collect(),
                        &BTreeMap::new(),
                        &[],
                        true,
                    );
                    let _ = fulfill(client, ctx, 404, &headers, &body).await;
                    let mut outcome = Outcome::answered("local file not found", 404, &body);
                    outcome.error = Some(format!(
                        "Directory mapping: {} not found under '{dir}'",
                        ctx.view.path()
                    ));
                    outcome
                }
            }
        }
        Action::RemoteMap {
            base_url,
            url_template,
            forward_method,
            forward_headers,
            forward_body,
            timeout_ms,
            fallback,
            fallback_status,
            fallback_body,
        } => {
            let target = match (url_template, base_url) {
                (Some(template), _) if !template.is_empty() => render_template(template, tctx),
                (_, Some(base)) => {
                    let base = render_template(base, tctx);
                    let query = ctx.view.query();
                    format!(
                        "{}{}{}",
                        base.trim_end_matches('/'),
                        ctx.view.path(),
                        if query.is_empty() {
                            String::new()
                        } else {
                            format!("?{query}")
                        }
                    )
                }
                _ => ctx.view.url.clone(),
            };
            let method = if *forward_method {
                ctx.view.method.clone()
            } else {
                "GET".to_owned()
            };
            let mut request_headers = BTreeMap::new();
            if *forward_headers {
                for (k, v) in &ctx.view.headers {
                    let lower = k.to_ascii_lowercase();
                    if ["host", "content-length", "connection"].contains(&lower.as_str()) {
                        continue;
                    }
                    request_headers.insert(k.clone(), v.clone());
                }
            }
            let request_body = if *forward_body {
                ctx.view.body.clone()
            } else {
                None
            };
            match fetch_remote(
                &method,
                &target,
                &request_headers,
                request_body.as_deref(),
                *timeout_ms,
            )
            .await
            {
                Ok((status, headers, body)) => {
                    let headers = rewrite_headers(&headers, &BTreeMap::new(), &[], true);
                    match fulfill(client, ctx, status, &headers, &body).await {
                        Ok(()) => {
                            let mut outcome =
                                Outcome::answered("mapped to remote API", status, &body);
                            outcome.label = format!("mapped to remote API ({target})");
                            outcome
                        }
                        Err(e) => error_outcome("mapped to remote API", e),
                    }
                }
                Err(e) => match fallback.as_str() {
                    "pass_original" => {
                        continue_fetch(client, ctx, None).await;
                        let mut outcome =
                            Outcome::continued("remote mapping failed; original passed");
                        outcome.error = Some(format!(
                            "Remote mapping to {target} failed ({e}); original request passed through."
                        ));
                        outcome
                    }
                    "local" => {
                        let body = render_template(fallback_body, tctx);
                        let headers = rewrite_headers(
                            &[("content-type".into(), "application/json".into())]
                                .into_iter()
                                .collect(),
                            &BTreeMap::new(),
                            &[],
                            true,
                        );
                        let _ = fulfill(client, ctx, *fallback_status, &headers, &body).await;
                        let mut outcome = Outcome::answered(
                            "remote mapping failed; local fallback served",
                            *fallback_status,
                            &body,
                        );
                        outcome.error = Some(format!("Remote mapping to {target} failed: {e}"));
                        outcome
                    }
                    _ => {
                        let _ = client
                            .call(
                                "Fetch.failRequest",
                                json!({"requestId": ctx.request_id, "errorReason": "ConnectionFailed"}),
                            )
                            .await;
                        let mut outcome = Outcome::answered("remote mapping failed", 0, "");
                        outcome.status = None;
                        outcome.response_body = None;
                        outcome.error = Some(format!("Remote mapping to {target} failed: {e}"));
                        outcome
                    }
                },
            }
        }
        Action::Fail { error_reason } => {
            let result = client
                .call(
                    "Fetch.failRequest",
                    json!({"requestId": ctx.request_id, "errorReason": error_reason}),
                )
                .await;
            match result {
                Ok(_) => {
                    let mut outcome = Outcome::answered("failed", 0, "");
                    outcome.status = None;
                    outcome.response_body = None;
                    outcome.error = Some(error_reason.clone());
                    outcome
                }
                Err(e) => error_outcome("failed", e),
            }
        }
        // Response-stage actions.
        Action::PatchJson { ops } => {
            transform_response_scripted(
                client,
                ctx,
                |status, headers, body| {
                    let patched = patch_json_body(body, ops).map_err(|e| e.to_string())?;
                    Ok((status, headers.clone(), patched))
                },
                rule,
            )
            .await
        }
        Action::SetStatus { status } => {
            let status = *status;
            transform_response_scripted(
                client,
                ctx,
                move |_, headers, body| Ok((status, headers.clone(), body.to_owned())),
                rule,
            )
            .await
        }
        Action::SetHeaders {
            headers,
            remove,
            header_ops,
        } => {
            let headers = render_map(headers, tctx);
            let remove = remove.clone();
            let header_ops = render_ops(header_ops, tctx);
            transform_response_scripted(
                client,
                ctx,
                move |status, base, body| {
                    Ok((
                        status,
                        apply_header_ops(base, &headers, &remove, &header_ops),
                        body.to_owned(),
                    ))
                },
                rule,
            )
            .await
        }
        Action::ModifyResponse {
            status,
            headers,
            remove_headers,
            header_ops,
            body,
            patch_ops,
            find_replace,
        } => {
            let new_status = *status;
            let headers = render_map(headers, tctx);
            let remove_headers = remove_headers.clone();
            let header_ops = render_ops(header_ops, tctx);
            let new_body = body.as_ref().map(|b| render_template(b, tctx));
            let patch_ops = patch_ops.clone();
            let find_replace = find_replace.clone();
            transform_response_scripted(
                client,
                ctx,
                move |old_status, base, old_body| {
                    let mut body = new_body.clone().unwrap_or_else(|| old_body.to_owned());
                    if !patch_ops.is_empty() {
                        body = patch_json_body(&body, &patch_ops).map_err(|e| e.to_string())?;
                    }
                    if !find_replace.is_empty() {
                        body = apply_find_replace(&body, &find_replace);
                    }
                    Ok((
                        new_status.unwrap_or(old_status),
                        apply_header_ops(base, &headers, &remove_headers, &header_ops),
                        body,
                    ))
                },
                rule,
            )
            .await
        }
        Action::Pipeline { .. } | Action::Sequence { .. } => {
            // Pipelines/sequences are resolved before this point.
            continue_fetch(client, ctx, None).await;
            Outcome::continued("passed")
        }
    }
}

fn error_outcome(label: &str, error: String) -> Outcome {
    let mut outcome = Outcome::answered(label, 0, "");
    outcome.status = None;
    outcome.response_body = None;
    outcome.error = Some(error);
    outcome
}

/// Fetch the real response body, transform status/headers/body, fulfil with
/// the result, and record original vs modified for the diff viewer.
async fn transform_response<F>(
    client: &CdpClient,
    ctx: &PausedContext,
    _tctx: &TemplateContext,
    transform: F,
) -> Outcome
where
    F: FnOnce(
        u16,
        &BTreeMap<String, String>,
        &str,
    ) -> Result<(u16, BTreeMap<String, String>, String), String>,
{
    transform_response_scripted(client, ctx, transform, None).await
}

async fn transform_response_scripted<F>(
    client: &CdpClient,
    ctx: &PausedContext,
    transform: F,
    script_rule: Option<&Rule>,
) -> Outcome
where
    F: FnOnce(
        u16,
        &BTreeMap<String, String>,
        &str,
    ) -> Result<(u16, BTreeMap<String, String>, String), String>,
{
    let original_body = match fetch_response_body(client, &ctx.request_id).await {
        Ok(body) => body,
        Err(e) => {
            continue_fetch(client, ctx, None).await;
            let mut outcome = Outcome::continued("response passed (body unavailable)");
            outcome.stage_badges = vec!["response".into()];
            outcome.error = Some(format!("Could not read response body: {e}"));
            return outcome;
        }
    };
    let old_status = ctx.status.unwrap_or(200);
    let transformed = transform(old_status, &ctx.response_headers, &original_body).and_then(
        |(status, headers, body)| {
            if let Some(rule) = script_rule.filter(|r| {
                r.script_enabled && (r.script_stage == "response" || r.script_stage == "both")
            }) {
                let out = run_script(
                    &rule.script,
                    &ctx.view.method,
                    &ctx.view.url,
                    Some(status),
                    &headers,
                    Some(&body),
                )?;
                Ok((
                    out.status.unwrap_or(status),
                    if out.headers.is_empty() {
                        headers
                    } else {
                        out.headers
                    },
                    out.body.unwrap_or(body),
                ))
            } else {
                Ok((status, headers, body))
            }
        },
    );
    match transformed {
        Ok((status, headers, body)) => {
            let headers = rewrite_headers(&headers, &BTreeMap::new(), &[], true);
            match fulfill(client, ctx, status, &headers, &body).await {
                Ok(()) => Outcome {
                    label: "response modified".into(),
                    status: Some(status),
                    response_body: Some(truncate(&body)),
                    original_response_body: Some(truncate(&original_body)),
                    stage_badges: vec!["response".into()],
                    error: None,
                    continued: false,
                },
                Err(e) => error_outcome("response modified", e),
            }
        }
        Err(e) => {
            // A broken patch must not break the app: pass the original.
            let headers = rewrite_headers(&ctx.response_headers, &BTreeMap::new(), &[], true);
            let _ = fulfill(client, ctx, old_status, &headers, &original_body).await;
            Outcome {
                label: "response modification failed; original served".into(),
                status: Some(old_status),
                response_body: Some(truncate(&original_body)),
                original_response_body: Some(truncate(&original_body)),
                stage_badges: vec!["response".into()],
                error: Some(e),
                continued: false,
            }
        }
    }
}

/// Server-side HTTP fetch for remote mapping (rustls HTTPS, no CA/CORS
/// concerns for the TV). Also used by replay and the servlet.
pub async fn fetch_remote(
    method: &str,
    url: &str,
    headers: &BTreeMap<String, String>,
    body: Option<&str>,
    timeout_ms: u64,
) -> Result<(u16, BTreeMap<String, String>, String), String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(timeout_ms.clamp(1, 120_000)))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .map_err(|e| e.to_string())?;
    let method = reqwest::Method::from_bytes(method.as_bytes()).unwrap_or(reqwest::Method::GET);
    let mut request = client.request(method, url);
    for (k, v) in headers {
        request = request.header(k, v);
    }
    if let Some(body) = body {
        request = request.body(body.to_owned());
    }
    let response = request.send().await.map_err(|e| e.to_string())?;
    let status = response.status().as_u16();
    let mut out_headers = BTreeMap::new();
    for (k, v) in response.headers() {
        if let Ok(v) = v.to_str() {
            out_headers.insert(k.as_str().to_owned(), v.to_owned());
        }
    }
    let body = response.text().await.map_err(|e| e.to_string())?;
    Ok((status, out_headers, body))
}

async fn manual_resolution(
    client: &CdpClient,
    engine: &Arc<Engine>,
    ctx: &PausedContext,
    traffic_id: u64,
    started: Instant,
    rule_name: Option<String>,
) {
    // At response stage, fetch the body so the user can see/edit it. If that
    // fails (redirects etc.), still offer continue/fail.
    let body = if ctx.stage == "response" {
        fetch_response_body(client, &ctx.request_id).await.ok()
    } else {
        ctx.view.body.clone()
    };
    let (tx, rx) = oneshot::channel::<Resolution>();
    let info = PausedInfo {
        id: ctx.request_id.clone(),
        stage: ctx.stage.to_owned(),
        method: ctx.view.method.clone(),
        url: ctx.view.url.clone(),
        headers: if ctx.stage == "response" {
            redact_headers(&ctx.response_headers)
        } else {
            redact_headers(&ctx.view.headers)
        },
        body: body.as_deref().map(truncate),
        status: ctx.status,
        rule_name,
    };
    engine.paused.lock().expect("paused lock").insert(
        ctx.request_id.clone(),
        PausedHandle {
            info,
            resolve_tx: Some(tx),
        },
    );
    engine.notify();

    // Watchdog: never leave the app paused forever.
    let resolution = match tokio::time::timeout(engine.watchdog, rx).await {
        Ok(Ok(resolution)) => resolution,
        _ => {
            engine
                .paused
                .lock()
                .expect("paused lock")
                .remove(&ctx.request_id);
            Resolution {
                action: "continue".into(),
                ..Default::default()
            }
        }
    };
    engine.notify();

    let label = match resolution.action.as_str() {
        "fail" => {
            let _ = client
                .call(
                    "Fetch.failRequest",
                    json!({"requestId": ctx.request_id, "errorReason": "Aborted"}),
                )
                .await;
            "failed at breakpoint"
        }
        "fulfill" => {
            let status = resolution.status.or(ctx.status).unwrap_or(200);
            let headers = if resolution.headers.is_empty() {
                rewrite_headers(&ctx.response_headers, &BTreeMap::new(), &[], true)
            } else {
                resolution.headers.clone()
            };
            let body = resolution
                .body
                .clone()
                .unwrap_or_else(|| body.clone().unwrap_or_default());
            let _ = fulfill(client, ctx, status, &headers, &body).await;
            "fulfilled at breakpoint"
        }
        _ => {
            continue_fetch(client, ctx, Some(&resolution)).await;
            "continued at breakpoint"
        }
    };
    engine.update_traffic(traffic_id, |entry| {
        if !entry.stage_badges.contains(&ctx.stage.to_owned()) {
            entry.stage_badges.push(ctx.stage.to_owned());
        }
        if ctx.stage == "response" {
            entry.response_body = body.as_deref().map(truncate);
        }
    });
    finish_traffic(
        engine,
        traffic_id,
        ctx,
        Some(label.to_owned()),
        started,
        None,
    );
}

/// Legacy Network interception for engines without the Fetch domain.
/// Request-stage edits and synthetic responses are supported; response-stage
/// patching is best-effort via rawResponse.
async fn handle_legacy_intercepted(client: Arc<CdpClient>, engine: Arc<Engine>, params: Value) {
    let interception_id = params
        .get("interceptionId")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned();
    let request = params.get("request").cloned().unwrap_or(Value::Null);
    let view = RequestView {
        method: request
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or("GET")
            .to_owned(),
        url: request
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_owned(),
        headers: headers_from_json(request.get("headers")),
        body: request
            .get("postData")
            .and_then(|v| v.as_str())
            .map(str::to_owned),
        resource_type: params
            .get("resourceType")
            .and_then(|v| v.as_str())
            .map(str::to_owned),
        response_status: params
            .get("responseStatusCode")
            .and_then(|v| v.as_u64())
            .map(|s| s as u16),
        response_headers: BTreeMap::new(),
    };
    let is_response = params.get("responseStatusCode").is_some();
    let traffic_id = engine.next_traffic_id.fetch_add(1, Ordering::SeqCst);
    if !is_response {
        engine.record(TrafficEntry {
            id: traffic_id,
            started_at: now_ms(),
            method: view.method.clone(),
            url: view.url.clone(),
            host: view.host(),
            path: view.path(),
            status: None,
            resource_type: view.resource_type.clone(),
            duration_ms: None,
            matched_rule: None,
            action_taken: None,
            request_headers: redact_headers(&view.headers),
            request_body: view.body.as_deref().map(truncate),
            response_headers: BTreeMap::new(),
            response_body: None,
            original_response_body: None,
            stage_badges: Vec::new(),
            error: None,
            marked: false,
            note: String::new(),
            target_label: engine.target_label.read().expect("label lock").clone(),
            websocket: false,
        });
    }
    let matched = {
        let rules = engine.rules.read().expect("rules lock");
        rules.first_match(&view).cloned()
    };
    let mut params_out = json!({"interceptionId": interception_id});
    let mut label = "passed (legacy)".to_owned();
    if let Some(rule) = matched {
        delay_for_rule(&rule).await;
        let Some(hit) = engine.claim_rule(&rule) else {
            let _ = client
                .call("Network.continueInterceptedRequest", params_out)
                .await;
            engine.update_traffic(traffic_id, |entry| {
                entry.action_taken = Some("passed (cut-off reached, legacy)".into());
            });
            return;
        };
        let action = rule.action.resolve(hit);
        let tctx = TemplateContext::from_request(&view, rule.matcher.captures(&view));
        label = format!("{} (legacy)", action.label());
        match action {
            Action::Fail { error_reason } => {
                params_out["errorReason"] = json!(error_reason);
            }
            Action::ReplaceResponse {
                status,
                headers,
                body,
                header_ops,
            } => {
                let body = render_template(&body, &tctx);
                let headers = apply_header_ops(
                    &BTreeMap::new(),
                    &render_map(&headers, &tctx),
                    &[],
                    &render_ops(&header_ops, &tctx),
                );
                let mut raw = format!("HTTP/1.1 {status} OK\r\n");
                for (k, v) in &headers {
                    raw.push_str(&format!("{k}: {v}\r\n"));
                }
                raw.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
                params_out["rawResponse"] = json!(BASE64.encode(raw));
            }
            Action::LocalFile { path, status, .. } => {
                let body = tokio::fs::read_to_string(&path).await.unwrap_or_else(|e| {
                    json!({"error": "local_file_missing", "message": e.to_string()}).to_string()
                });
                let raw = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: {}\r\nContent-Length: {}\r\n\r\n{body}",
                    content_type_for(std::path::Path::new(&path)),
                    body.len()
                );
                params_out["rawResponse"] = json!(BASE64.encode(raw));
            }
            Action::RemoteMap {
                base_url,
                url_template,
                timeout_ms,
                ..
            } => {
                let target = match (&url_template, &base_url) {
                    (Some(t), _) if !t.is_empty() => render_template(t, &tctx),
                    (_, Some(base)) => format!(
                        "{}{}",
                        render_template(base, &tctx).trim_end_matches('/'),
                        view.path()
                    ),
                    _ => view.url.clone(),
                };
                if let Ok((status, headers, body)) = fetch_remote(
                    &view.method,
                    &target,
                    &BTreeMap::new(),
                    view.body.as_deref(),
                    timeout_ms,
                )
                .await
                {
                    let mut raw = format!("HTTP/1.1 {status} OK\r\n");
                    for (k, v) in &headers {
                        if !k.eq_ignore_ascii_case("content-length") {
                            raw.push_str(&format!("{k}: {v}\r\n"));
                        }
                    }
                    raw.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
                    params_out["rawResponse"] = json!(BASE64.encode(raw));
                }
            }
            Action::ModifyRequest {
                method,
                url,
                headers,
                body,
                remove_headers,
                header_ops,
                find_replace,
                ..
            } => {
                if let Some(method) = method {
                    params_out["method"] = json!(method);
                }
                if let Some(url) = url {
                    params_out["url"] = json!(render_template(&url, &tctx));
                }
                let merged = apply_header_ops(
                    &view.headers,
                    &render_map(&headers, &tctx),
                    &remove_headers,
                    &render_ops(&header_ops, &tctx),
                );
                params_out["headers"] = json!(merged);
                let body = body
                    .map(|b| render_template(&b, &tctx))
                    .or_else(|| view.body.clone());
                if let Some(body) = body {
                    params_out["postData"] = json!(apply_find_replace(&body, &find_replace));
                }
            }
            Action::Redirect { url } => {
                params_out["url"] = json!(render_template(&url, &tctx));
            }
            _ => {}
        }
    }
    let _ = client
        .call("Network.continueInterceptedRequest", params_out)
        .await;
    engine.update_traffic(traffic_id, |entry| {
        entry.action_taken = Some(label);
        if is_response {
            entry.status = params
                .get("responseStatusCode")
                .and_then(|v| v.as_u64())
                .map(|s| s as u16);
        }
    });
}
