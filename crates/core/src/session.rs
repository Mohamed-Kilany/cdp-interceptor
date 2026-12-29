//! CDP interception session.
//!
//! Connects to a target's CDP WebSocket, enables Fetch-domain interception
//! (falling back to legacy Network interception on old engines), and resolves
//! every paused request exactly once: by rule, by manual breakpoint, or by
//! watchdog. A crashed or disconnected GUI must never freeze the TV app.

use crate::patch::{patch_json_body, redact_headers, rewrite_headers};
use crate::rules::{
    apply_find_replace, apply_header_ops, glob_matches, Action, HeaderOp, RequestView, Rule,
    RuleMode, RuleSet,
};
use crate::template::{render_template, TemplateContext};
use crate::tools::{run_script, tool_header_edits, SessionFile, ToolSettings};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
    /// Chrome major parsed from `Browser.getVersion` product / user agent.
    pub chrome_major: Option<u32>,
    pub user_agent: Option<String>,
}

/// Live interception diagnostics (v0.4.4). `Fetch.enable` succeeding is not
/// proof interception works — old engines (webOS 4.6 / Chrome ~53) can
/// accept it and never emit `Fetch.requestPaused`. `verified` only turns
/// true once a real interception event for the active mode has been seen.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct InterceptionDiagnostics {
    /// "fetch", "legacy" or "none" (nothing currently being intercepted).
    pub mode: String,
    /// Current engine preference, even when mode is "none" (no patterns).
    pub legacy: bool,
    pub verified: bool,
    pub active_patterns: Vec<String>,
    pub last_refresh_error: Option<String>,
    /// v0.6.4: the CDP WebSocket died under us (TV slept / app restarted /
    /// socket dropped). The app must report disconnected, not "connected",
    /// and the user must reconnect — nothing is being captured any more.
    #[serde(default)]
    pub connection_closed: bool,
    /// Plain-language note for the GUI banner when `connection_closed`.
    #[serde(default)]
    pub connection_note: Option<String>,
    pub fetch_events: u64,
    pub legacy_events: u64,
    /// Network-observed requests that matched an enabled rule / active
    /// pattern while Fetch was unverified (the watchdog trigger count).
    pub matching_observed: u64,
    pub fallback_reason: Option<String>,
    /// Why enabled rules are not armed (e.g. their scenario is off).
    pub inactive_reason: Option<String>,
    pub chrome_major: Option<u32>,
    pub browser_version: Option<String>,
    pub user_agent: Option<String>,
}

impl Default for InterceptionDiagnostics {
    fn default() -> Self {
        Self {
            mode: "none".into(),
            legacy: false,
            verified: false,
            active_patterns: Vec::new(),
            last_refresh_error: None,
            connection_closed: false,
            connection_note: None,
            fetch_events: 0,
            legacy_events: 0,
            matching_observed: 0,
            fallback_reason: None,
            inactive_reason: None,
            chrome_major: None,
            browser_version: None,
            user_agent: None,
        }
    }
}

/// Parse the Chrome major version from a product string
/// (`Chrome/53.0.2785.0 ...`) or a user agent (`... Chrome/53.0.2785.0 ...`).
pub fn parse_chrome_major(text: &str) -> Option<u32> {
    for marker in ["Chrome/", "Chromium/", "CriOS/"] {
        if let Some(rest) = text.split(marker).nth(1) {
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(major) = digits.parse::<u32>() {
                return Some(major);
            }
        }
    }
    None
}

/// Live per-rule counters shown in the GUI (hits, budget remaining).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleStats {
    pub seen: u64,
    pub intercepted: u64,
    pub breaks: u64,
    pub last_hit_at: Option<u64>,
    /// Last time a matching request was seen, intercepted or merely
    /// observed passing (e.g. the Fetch-silent watchdog trigger).
    pub last_match_at: Option<u64>,
    pub remaining: Option<u64>,
}

#[derive(Debug, Default)]
struct RuleStatsInner {
    seen: u64,
    intercepted: u64,
    breaks: u64,
    last_hit_at: Option<u64>,
    last_match_at: Option<u64>,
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
    pub interception: Mutex<InterceptionDiagnostics>,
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
            interception: Mutex::new(InterceptionDiagnostics::default()),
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

    /// Resolve every manually paused request with "continue" (disconnect /
    /// connection death). Exactly-once: entries are removed from the map
    /// atomically, so a racing GUI resolve or watchdog for the same id
    /// finds nothing and cannot double-resolve. Returns how many fired.
    pub fn resolve_all_paused_continue(&self) -> usize {
        let handles: Vec<PausedHandle> = self
            .paused
            .lock()
            .expect("paused lock")
            .drain()
            .map(|(_, h)| h)
            .collect();
        let mut fired = 0;
        for mut handle in handles {
            if let Some(tx) = handle.resolve_tx.take() {
                if tx
                    .send(Resolution {
                        action: "continue".into(),
                        ..Default::default()
                    })
                    .is_ok()
                {
                    fired += 1;
                }
            }
        }
        if fired > 0 {
            self.notify();
        }
        fired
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
                        last_match_at: inner.last_match_at,
                        remaining,
                    },
                )
            })
            .collect()
    }

    pub fn diagnostics(&self) -> InterceptionDiagnostics {
        self.interception.lock().expect("interception lock").clone()
    }

    fn update_diagnostics<F: FnOnce(&mut InterceptionDiagnostics)>(&self, f: F) {
        {
            let mut diag = self.interception.lock().expect("interception lock");
            f(&mut diag);
        }
        self.notify();
    }

    /// Record a matching request that was only observed (not intercepted):
    /// seen + last-match move, intercepted does not.
    pub fn note_rule_seen(&self, rule: &Rule) {
        let mut stats = self.stats.lock().expect("stats lock");
        let inner = stats.entry(rule.id.clone()).or_default();
        inner.seen += 1;
        inner.last_match_at = Some(now_ms());
        inner.first_seen.get_or_insert_with(Instant::now);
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
        inner.last_match_at = inner.last_hit_at;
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
/// One Network-domain request being observed, keyed by CDP request id.
/// Kept while Fetch is unverified too, so the watchdog can prove a
/// matching request passed without a Fetch event, and so a Fetch pause
/// for the same call merges into this entry instead of duplicating it.
#[derive(Clone)]
struct ObservedEntry {
    traffic_id: u64,
    started: Instant,
    view: RequestView,
    /// Watchdog already counted/acted on this request.
    counted: bool,
}
type ObservedTraffic = Arc<Mutex<HashMap<String, ObservedEntry>>>;
type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, String>>>>>;

/// Hard cap on any single CDP call. A TV that stops answering (socket
/// half-open, app frozen) must never hang a pending call — and every
/// task queued behind it — forever.
const CDP_CALL_TIMEOUT: Duration = Duration::from_secs(15);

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
    /// Set by the reader task when the socket ends, and by `disconnect`.
    /// Calls fail fast instead of writing into a dead socket and waiting
    /// out the timeout (the Samsung bench: Fetch.disable + legacy both
    /// reported "Trying to work with closed connection" while the GUI
    /// still said connected).
    closed: Arc<AtomicBool>,
    call_timeout: Duration,
}

/// Await one CDP response with a hard timeout; on expiry the pending
/// entry is removed so a late reply cannot leak or resolve a reused id.
async fn await_call_response(
    method: &str,
    timeout: Duration,
    rx: oneshot::Receiver<Result<Value, String>>,
    pending: &Pending,
    id: u64,
) -> Result<Value, String> {
    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(
            "CDP connection closed while waiting for a response — reconnect to resume capture"
                .into(),
        ),
        Err(_) => {
            pending.lock().expect("pending lock").remove(&id);
            Err(format!(
                "timed out after {}s waiting for CDP {method} response — the TV stopped answering; reconnect to resume capture",
                timeout.as_secs()
            ))
        }
    }
}

impl CdpClient {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Mark closed and fail every pending call immediately.
    fn mark_closed(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let mut map = self.pending.lock().expect("pending lock");
        for (_, tx) in map.drain() {
            let _ = tx.send(Err(
                "CDP connection closed — reconnect to resume capture".into()
            ));
        }
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        if self.is_closed() {
            return Err(format!(
                "CDP connection is closed; {method} was not sent — reconnect to resume capture"
            ));
        }
        let id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let (tx, rx) = oneshot::channel();
        self.pending.lock().expect("pending lock").insert(id, tx);
        let msg = json!({"id": id, "method": method, "params": params}).to_string();
        {
            let mut sink = self.sink.lock().await;
            if let Err(e) = sink.send(Message::Text(msg.into())).await {
                self.pending.lock().expect("pending lock").remove(&id);
                self.closed.store(true, Ordering::SeqCst);
                return Err(format!(
                    "CDP connection closed while sending {method}: {e} — reconnect to resume capture"
                ));
            }
        }
        await_call_response(method, self.call_timeout, rx, &self.pending, id).await
    }
}

pub struct SessionHandle {
    client: Arc<CdpClient>,
    pub capabilities: Capabilities,
    /// Shared/mutable: the runtime watchdog may switch Fetch -> legacy
    /// mid-session, and refresh/disconnect must use the current mode.
    legacy: Arc<AtomicBool>,
    engine: Arc<Engine>,
    reader: tokio::task::JoinHandle<()>,
}

impl SessionHandle {
    /// Raw CDP call for browser controls (navigate, screenshot, emulation…).
    pub async fn call_cdp(&self, method: &str, params: Value) -> Result<Value, String> {
        self.client.call(method, params).await
    }

    pub fn is_legacy(&self) -> bool {
        self.legacy.load(Ordering::SeqCst)
    }

    /// True once the CDP socket has ended (reader task exit, send
    /// failure, or disconnect). The app reports disconnected when this
    /// is set, even though the handle object still exists.
    pub fn is_closed(&self) -> bool {
        self.client.is_closed()
    }

    /// Re-apply interception patterns after rules/breakpoints change.
    /// Errors are surfaced in diagnostics; a Fetch refresh error falls
    /// back to legacy automatically.
    pub async fn refresh_patterns(&self) {
        let _ = enable_interception(&self.client, &self.engine, &self.legacy).await;
    }

    pub async fn disconnect(self) {
        // Resolve anything manually paused so the app is never left hanging
        // (exactly-once), then disable interception before closing. On an
        // already-dead socket skip the disable calls entirely — they only
        // produced the misleading double error on the Samsung bench.
        self.engine.resolve_all_paused_continue();
        if !self.is_closed() {
            if self.is_legacy() {
                let _ = self
                    .client
                    .call("Network.setRequestInterception", json!({"patterns": []}))
                    .await;
            } else {
                let _ = self.client.call("Fetch.disable", json!({})).await;
            }
        }
        self.client.mark_closed();
        self.engine.update_diagnostics(|d| {
            d.mode = "none".into();
            d.active_patterns.clear();
            d.verified = false;
        });
        self.reader.abort();
    }
}

/// URL patterns worth pausing for. Empty means "intercept nothing": no
/// enabled candidate rules, no global breakpoints and no request tools.
/// Callers must then disable interception outright — `Fetch.enable` with an
/// empty pattern list means "intercept everything" in CDP, which is how a
/// fresh connection used to pause every request on the TV.
fn fetch_patterns(engine: &Engine) -> Vec<Value> {
    let rules = engine.rules.read().expect("rules lock");
    let breakpoints = *engine.breakpoints.read().expect("breakpoints lock");
    let tools_active = engine.tools.read().expect("tools lock").any_request_tool();
    if rules.candidates().is_empty()
        && !breakpoints.request
        && !breakpoints.response
        && !tools_active
    {
        return Vec::new();
    }
    let hosts = if tools_active {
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

/// Legacy Network patterns mirroring `fetch_patterns` (empty = intercept
/// nothing, which `Network.setRequestInterception` expresses directly).
fn legacy_patterns(engine: &Engine) -> Vec<Value> {
    fetch_patterns(engine)
        .iter()
        .map(|pattern| {
            let stage = match pattern.get("requestStage").and_then(|v| v.as_str()) {
                Some("Response") => "HeadersReceived",
                _ => "Request",
            };
            json!({
                "urlPattern": pattern.get("urlPattern").cloned().unwrap_or(json!("*")),
                "interceptionStage": stage,
            })
        })
        .collect()
}

/// Human-readable active pattern list for diagnostics/GUI.
fn pattern_strings(patterns: &[Value]) -> Vec<String> {
    patterns
        .iter()
        .map(|p| {
            let url = p.get("urlPattern").and_then(|v| v.as_str()).unwrap_or("*");
            let stage = p
                .get("requestStage")
                .or_else(|| p.get("interceptionStage"))
                .and_then(|v| v.as_str())
                .unwrap_or("Request");
            format!("{url} ({stage})")
        })
        .collect()
}

/// Does `url` match any of these CDP urlPatterns? (`*` = any run, as CDP.)
fn url_matches_patterns(patterns: &[Value], url: &str) -> bool {
    patterns.iter().any(|p| {
        let pattern = p.get("urlPattern").and_then(|v| v.as_str()).unwrap_or("*");
        glob_matches(pattern, url)
    })
}

fn record_applied(engine: &Engine, legacy: bool, patterns: &[Value]) {
    engine.update_diagnostics(|d| {
        d.legacy = legacy;
        d.mode = if patterns.is_empty() {
            "none".into()
        } else if legacy {
            "legacy".into()
        } else {
            "fetch".into()
        };
        // Verified means a real event for this mode was seen; switching
        // mode re-derives it from the event counters.
        d.verified = if patterns.is_empty() {
            false
        } else if legacy {
            d.legacy_events > 0
        } else {
            d.fetch_events > 0
        };
        d.active_patterns = pattern_strings(patterns);
        let inactive = {
            let rules = engine.rules.read().expect("rules lock");
            rules
                .enabled_but_inactive()
                .iter()
                .map(|r| {
                    format!(
                        "'{}' (scenario '{}' is off)",
                        r.name,
                        rules.scenario_name(r).unwrap_or("missing")
                    )
                })
                .collect::<Vec<_>>()
        };
        d.inactive_reason = if inactive.is_empty() {
            None
        } else {
            Some(format!(
                "Enabled rule(s) not armed: {}. Switch the scenario on in Scenarios, or re-enable the rule to turn its scenario on.",
                inactive.join(", ")
            ))
        };
    });
}

/// Switch to legacy Network interception now (watchdog / refresh error /
/// old engine). Records the reason; errors land in diagnostics.
async fn fallback_to_legacy(
    client: &CdpClient,
    engine: &Engine,
    legacy_flag: &Arc<AtomicBool>,
    reason: String,
) -> Result<(), String> {
    legacy_flag.store(true, Ordering::SeqCst);
    engine.update_diagnostics(|d| {
        d.legacy = true;
        d.fallback_reason = Some(reason);
    });
    let _ = client.call("Fetch.disable", json!({})).await;
    let patterns = legacy_patterns(engine);
    match client
        .call(
            "Network.setRequestInterception",
            json!({"patterns": patterns}),
        )
        .await
    {
        Ok(_) => {
            record_applied(engine, true, &legacy_patterns(engine));
            Ok(())
        }
        Err(e) => {
            engine.update_diagnostics(|d| {
                d.last_refresh_error =
                    Some(format!("legacy Network.setRequestInterception failed: {e}"));
                d.mode = "none".into();
                d.active_patterns.clear();
            });
            Err(e)
        }
    }
}

/// Apply the current interception patterns. With nothing to intercept this
/// disables Fetch (never `Fetch.enable` with empty patterns: CDP reads that
/// as "intercept all") or clears legacy patterns, so traffic flows untouched
/// and is merely observed via Network events. A Fetch error falls back to
/// legacy and is surfaced in diagnostics instead of being swallowed.
async fn enable_interception(
    client: &CdpClient,
    engine: &Engine,
    legacy_flag: &Arc<AtomicBool>,
) -> Result<(), String> {
    if client.is_closed() {
        // Dead socket: do not attempt Fetch then legacy against it (that
        // double error masked the real problem on the Samsung bench).
        let note = "CDP connection closed — reconnect to resume capture".to_owned();
        engine.update_diagnostics(|d| {
            d.connection_closed = true;
            d.connection_note = Some(note.clone());
            d.last_refresh_error = Some(note.clone());
            d.mode = "none".into();
            d.active_patterns.clear();
            d.verified = false;
        });
        return Err(note);
    }
    if legacy_flag.load(Ordering::SeqCst) {
        let patterns = legacy_patterns(engine);
        return match client
            .call(
                "Network.setRequestInterception",
                json!({"patterns": patterns}),
            )
            .await
        {
            Ok(_) => {
                record_applied(engine, true, &legacy_patterns(engine));
                Ok(())
            }
            Err(e) => {
                engine.update_diagnostics(|d| {
                    d.last_refresh_error =
                        Some(format!("legacy Network.setRequestInterception failed: {e}"));
                });
                Err(e)
            }
        };
    }
    let patterns = fetch_patterns(engine);
    let result = if patterns.is_empty() {
        client.call("Fetch.disable", json!({})).await
    } else {
        client
            .call("Fetch.enable", json!({"patterns": patterns}))
            .await
    };
    match result {
        Ok(_) => {
            record_applied(engine, false, &fetch_patterns(engine));
            Ok(())
        }
        Err(e) => {
            engine.update_diagnostics(|d| {
                d.last_refresh_error = Some(format!("Fetch refresh failed: {e}"));
            });
            fallback_to_legacy(
                client,
                engine,
                legacy_flag,
                format!(
                    "Fetch.enable/refresh failed ({e}); switched to legacy Network interception"
                ),
            )
            .await
        }
    }
}

/// Pattern that can never match a real request, used to probe whether the
/// target supports Fetch / legacy interception even when there is currently
/// nothing to intercept (so `enable_interception` would only disable).
/// NOTE (v0.4.4): a successful probe is NOT proof interception works —
/// old engines accept Fetch.enable and then never pause anything. That is
/// why connect() prefers legacy on Chrome < 59 and the runtime watchdog
/// watches for matching traffic passing an unverified Fetch.
const PROBE_PATTERN: &str = "https://cdp-interceptor-probe.invalid/*";

async fn probe_interception(client: &CdpClient, legacy: bool) -> Result<(), String> {
    if legacy {
        client
            .call(
                "Network.setRequestInterception",
                json!({"patterns": [
                    {"urlPattern": PROBE_PATTERN, "interceptionStage": "Request"}
                ]}),
            )
            .await?;
    } else {
        client
            .call(
                "Fetch.enable",
                json!({"patterns": [
                    {"urlPattern": PROBE_PATTERN, "requestStage": "Request"}
                ]}),
            )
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
    let closed = Arc::new(AtomicBool::new(false));
    let client = Arc::new(CdpClient {
        sink: tokio::sync::Mutex::new(sink),
        pending: pending.clone(),
        next_id: AtomicU64::new(0),
        closed: closed.clone(),
        call_timeout: CDP_CALL_TIMEOUT,
    });

    // Event channel from reader to dispatcher.
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel::<(String, Value)>();
    let reader_pending = pending.clone();
    let reader_closed = closed.clone();
    let reader_engine = engine.clone();
    let reader = tokio::spawn(async move {
        let mut close_reason = "the TV closed the CDP socket".to_owned();
        loop {
            let message = match read.next().await {
                Some(Ok(message)) => message,
                Some(Err(e)) => {
                    close_reason = format!("CDP socket error: {e}");
                    break;
                }
                None => break,
            };
            let text = match message {
                Message::Text(t) => t.to_string(),
                Message::Binary(b) => String::from_utf8_lossy(&b).into_owned(),
                Message::Close(frame) => {
                    if let Some(frame) = frame {
                        if !frame.reason.is_empty() {
                            close_reason =
                                format!("the TV closed the CDP socket ({})", frame.reason);
                        }
                    }
                    break;
                }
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
        // v0.6.4 session-death handling: flag closed FIRST so new calls
        // fail fast, fail pending calls, release anything manually paused
        // exactly once, and publish diagnostics so state/GUI stop claiming
        // "connected / live" while nothing is being captured.
        reader_closed.store(true, Ordering::SeqCst);
        {
            let mut map = reader_pending.lock().expect("pending lock");
            for (_, tx) in map.drain() {
                let _ = tx.send(Err(
                    "CDP connection closed — reconnect to resume capture".into()
                ));
            }
        }
        reader_engine.resolve_all_paused_continue();
        let note = format!(
            "CDP connection closed ({close_reason}) — capture stopped; reconnect to resume"
        );
        reader_engine.update_diagnostics(|d| {
            d.connection_closed = true;
            d.connection_note = Some(note.clone());
            d.last_refresh_error = Some(note);
            d.mode = "none".into();
            d.active_patterns.clear();
            d.verified = false;
        });
    });

    // Capability verification (v0.4.4): Fetch.enable succeeding is not
    // proof — the LG 2022 / webOS 4.6 engine (Chrome ~53, predating the
    // Fetch domain in Chrome 59) accepted it and never paused anything,
    // while Network observation kept recording real 200s. So: parse the
    // Chrome major and prefer legacy directly on old engines; on newer
    // ones probe Fetch but stay "unverified" until a real
    // Fetch.requestPaused arrives (the dispatcher watchdog falls back to
    // legacy if matching traffic passes without one).
    let mut capabilities = Capabilities::default();
    let _ = client.call("Network.enable", json!({})).await;
    let _ = client.call("Runtime.enable", json!({})).await;
    let _ = client.call("Log.enable", json!({})).await;
    let _ = client.call("Page.enable", json!({})).await;
    if let Ok(version) = client.call("Browser.getVersion", json!({})).await {
        capabilities.browser_version = version
            .get("product")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        capabilities.user_agent = version
            .get("userAgent")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
    }
    capabilities.chrome_major = capabilities
        .browser_version
        .as_deref()
        .and_then(parse_chrome_major)
        .or_else(|| {
            capabilities
                .user_agent
                .as_deref()
                .and_then(parse_chrome_major)
        });
    if capabilities.chrome_major.is_none() {
        // Some TV engines report no usable product string; ask the page.
        if let Ok(result) = client
            .call(
                "Runtime.evaluate",
                json!({"expression": "navigator.userAgent", "returnByValue": true}),
            )
            .await
        {
            if let Some(ua) = result
                .get("result")
                .and_then(|r| r.get("value"))
                .and_then(|v| v.as_str())
            {
                capabilities.user_agent = Some(ua.to_owned());
                capabilities.chrome_major = parse_chrome_major(ua);
            }
        }
    }
    let already_closed = closed.load(Ordering::SeqCst);
    engine.update_diagnostics(|d| {
        *d = InterceptionDiagnostics {
            chrome_major: capabilities.chrome_major,
            browser_version: capabilities.browser_version.clone(),
            user_agent: capabilities.user_agent.clone(),
            // A socket that died during probing stays reported as closed;
            // the reset must not resurrect a "connected" session.
            connection_closed: already_closed,
            connection_note: if already_closed {
                Some(
                    "CDP connection closed during connect — capture stopped; reconnect to resume"
                        .into(),
                )
            } else {
                None
            },
            ..InterceptionDiagnostics::default()
        };
    });
    let legacy_flag = Arc::new(AtomicBool::new(false));
    let old_chrome = capabilities.chrome_major.is_some_and(|major| major < 59);
    // Probe with an impossible pattern first: with the default (empty) rule
    // set there is nothing to intercept, and merely disabling would not
    // prove the target supports interception at all. Then apply the real
    // patterns (which disables interception again when nothing to pause).
    if old_chrome {
        let major = capabilities.chrome_major.unwrap_or(0);
        match probe_interception(&client, true).await {
            Ok(()) => {
                capabilities.legacy_network = true;
                legacy_flag.store(true, Ordering::SeqCst);
                engine.update_diagnostics(|d| {
                    d.fallback_reason = Some(format!(
                        "Chrome {major} predates the Fetch domain (Chrome 59); using legacy Network interception directly"
                    ));
                });
                let _ = enable_interception(&client, &engine, &legacy_flag).await;
            }
            Err(legacy_err) => {
                // Legacy refused too: try Fetch as a last resort.
                match probe_interception(&client, false).await {
                    Ok(()) => {
                        capabilities.fetch = true;
                        engine.update_diagnostics(|d| {
                            d.last_refresh_error = Some(format!(
                                "legacy probe failed on Chrome {major}: {legacy_err}"
                            ));
                        });
                        let _ = enable_interception(&client, &engine, &legacy_flag).await;
                    }
                    Err(_) => {
                        reader.abort();
                        return Err(SessionError::NoInterception);
                    }
                }
            }
        }
    } else {
        match probe_interception(&client, false).await {
            Ok(()) => {
                capabilities.fetch = true;
                // May itself fall back to legacy on a refresh error.
                let _ = enable_interception(&client, &engine, &legacy_flag).await;
                if legacy_flag.load(Ordering::SeqCst) {
                    capabilities.legacy_network = true;
                }
            }
            Err(fetch_err) => match probe_interception(&client, true).await {
                Ok(()) => {
                    capabilities.legacy_network = true;
                    legacy_flag.store(true, Ordering::SeqCst);
                    engine.update_diagnostics(|d| {
                        d.last_refresh_error =
                            Some(format!("Fetch.enable probe failed: {fetch_err}"));
                        d.fallback_reason = Some(format!(
                            "Fetch.enable failed ({fetch_err}); using legacy Network interception"
                        ));
                    });
                    let _ = enable_interception(&client, &engine, &legacy_flag).await;
                }
                Err(_) => {
                    reader.abort();
                    return Err(SessionError::NoInterception);
                }
            },
        }
    }

    // v0.4.5: arm unconditionally from whatever rules/breakpoints/tools
    // already exist at connect time. The probe branches above call
    // enable_interception, but a pre-existing enabled rule must never
    // depend on a later rule-change refresh to become active.
    let _ = enable_interception(&client, &engine, &legacy_flag).await;
    if legacy_flag.load(Ordering::SeqCst) {
        capabilities.legacy_network = true;
    }

    // Dispatcher: one task per paused request so a slow rule or a manual
    // breakpoint never blocks other traffic.
    let dispatch_client = client.clone();
    let dispatch_engine = engine.clone();
    let dispatch_legacy = legacy_flag.clone();
    tokio::spawn(async move {
        // Actions decided at request stage that must be applied at response
        // stage, keyed by CDP request id.
        let pending_actions: PendingActions = Arc::new(Mutex::new(HashMap::new()));
        let traffic_ids: TrafficIds = Arc::new(Mutex::new(HashMap::new()));
        let legacy_pending: PendingActions = Arc::new(Mutex::new(HashMap::new()));
        let legacy_traffic_ids: TrafficIds = Arc::new(Mutex::new(HashMap::new()));
        let observed: ObservedTraffic = Arc::new(Mutex::new(HashMap::new()));
        // v0.6.4: cap concurrent Network.getResponseBody calls. A TV app
        // start fires dozens of assets at once; unbounded body fetches
        // saturated the single CDP socket, inflated durations to the 15s
        // call timeout, and bloated state JSON with binary bodies.
        let body_fetch_semaphore = Arc::new(tokio::sync::Semaphore::new(4));
        while let Some((method, params)) = event_rx.recv().await {
            match method.as_str() {
                "Fetch.requestPaused" => {
                    // A real pause: Fetch is now verified, watchdog disarms.
                    dispatch_engine.update_diagnostics(|d| {
                        d.fetch_events += 1;
                        if d.mode == "fetch" {
                            d.verified = true;
                        }
                    });
                    let client = dispatch_client.clone();
                    let engine = dispatch_engine.clone();
                    let pending_actions = pending_actions.clone();
                    let traffic_ids = traffic_ids.clone();
                    let observed = observed.clone();
                    tokio::spawn(async move {
                        handle_fetch_paused(
                            client,
                            engine,
                            pending_actions,
                            traffic_ids,
                            observed,
                            params,
                        )
                        .await;
                    });
                }
                "Network.requestIntercepted" => {
                    dispatch_engine.update_diagnostics(|d| {
                        d.legacy_events += 1;
                        if d.mode == "legacy" {
                            d.verified = true;
                        }
                    });
                    let client = dispatch_client.clone();
                    let engine = dispatch_engine.clone();
                    let legacy_pending = legacy_pending.clone();
                    let legacy_traffic_ids = legacy_traffic_ids.clone();
                    let observed = observed.clone();
                    tokio::spawn(async move {
                        handle_legacy_intercepted(
                            client,
                            engine,
                            legacy_pending,
                            legacy_traffic_ids,
                            observed,
                            params,
                        )
                        .await;
                    });
                }
                // Traffic capture without interception: when nothing is
                // being paused (default rule set), observe Network events
                // so the traffic log still fills. Also observed while
                // Fetch is active-but-unverified, so the watchdog can
                // catch matching traffic passing a silent Fetch (the
                // Fetch handler merges into the observed entry, so still
                // exactly one entry per call).
                "Network.requestWillBeSent" => {
                    observe_request(&dispatch_engine, &observed, &params);
                }
                "Network.responseReceived" => {
                    observe_response(&dispatch_engine, &observed, &params);
                    // Headers arrived with no Fetch pause for a matching
                    // request: Fetch is silent. Await the legacy switch
                    // inline so it lands before later events are handled.
                    watchdog_check(
                        &dispatch_client,
                        &dispatch_engine,
                        &dispatch_legacy,
                        &observed,
                        &params,
                    )
                    .await;
                }
                "Network.loadingFinished" => {
                    let client = dispatch_client.clone();
                    let engine = dispatch_engine.clone();
                    let legacy_flag = dispatch_legacy.clone();
                    let observed = observed.clone();
                    let body_fetch_semaphore = body_fetch_semaphore.clone();
                    tokio::spawn(async move {
                        observe_finished(
                            client,
                            engine,
                            legacy_flag,
                            observed,
                            body_fetch_semaphore,
                            params,
                        )
                        .await;
                    });
                }
                "Network.loadingFailed" => {
                    watchdog_check(
                        &dispatch_client,
                        &dispatch_engine,
                        &dispatch_legacy,
                        &observed,
                        &params,
                    )
                    .await;
                    observe_failed(&dispatch_engine, &observed, &params);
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
        legacy: legacy_flag,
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
    /// Traffic entry already recorded by Network observation for this
    /// same call (while Fetch was unverified); merge, never duplicate.
    observed_traffic_id: Option<u64>,
}

/// Record a Network-domain request that is not (yet) being intercepted.
/// Observed when interception is inactive, and while Fetch is active but
/// unverified (watchdog + merge target). Skipped once interception is
/// verified/active in legacy mode, where the handlers record entries.
fn observe_request(engine: &Arc<Engine>, observed: &ObservedTraffic, params: &Value) {
    if !fetch_patterns(engine).is_empty() {
        let diag = engine.diagnostics();
        if !((diag.mode == "fetch" && !diag.verified) || diag.mode == "none") {
            return;
        }
    }
    let request_id = params
        .get("requestId")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned();
    if request_id.is_empty() {
        return;
    }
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
            .get("type")
            .and_then(|v| v.as_str())
            .map(str::to_owned),
        response_status: None,
        response_headers: BTreeMap::new(),
    };
    let traffic_id = engine.next_traffic_id.fetch_add(1, Ordering::SeqCst);
    // A redirect reuses the request id: the previous hop stays in the log
    // as-is and this hop gets its own entry.
    observed.lock().expect("observed lock").insert(
        request_id,
        ObservedEntry {
            traffic_id,
            started: Instant::now(),
            view: view.clone(),
            counted: false,
        },
    );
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
        action_taken: Some("passed (not intercepted)".into()),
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
        websocket: view.resource_type.as_deref() == Some("WebSocket")
            || view
                .headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case("upgrade")),
    });
}

fn observe_response(engine: &Arc<Engine>, observed: &ObservedTraffic, params: &Value) {
    let Some(request_id) = params.get("requestId").and_then(|v| v.as_str()) else {
        return;
    };
    let response = params.get("response").cloned().unwrap_or(Value::Null);
    let status = response
        .get("status")
        .and_then(|v| v.as_u64())
        .map(|s| s as u16);
    let headers = headers_from_json(response.get("headers"));
    let traffic_id = {
        let mut map = observed.lock().expect("observed lock");
        let Some(entry) = map.get_mut(request_id) else {
            return;
        };
        entry.view.response_status = status;
        entry.view.response_headers = headers.clone();
        // responseReceived carries the authoritative resource type; keep
        // it on the view so body-fetch eligibility sees Image/Font/Media
        // even when requestWillBeSent omitted the type.
        if let Some(resource_type) = params.get("type").and_then(|v| v.as_str()) {
            entry.view.resource_type = Some(resource_type.to_owned());
        }
        entry.traffic_id
    };
    engine.update_traffic(traffic_id, |entry| {
        if status.is_some() {
            entry.status = status;
        }
        if !headers.is_empty() {
            entry.response_headers = redact_headers(&headers);
        }
        if entry.resource_type.is_none() {
            entry.resource_type = params
                .get("type")
                .and_then(|v| v.as_str())
                .map(str::to_owned);
        }
    });
}

/// Runtime watchdog (v0.4.4): patterns are active, Fetch has never paused
/// anything (unverified), and a Network-observed request matching an
/// enabled rule — or any active pattern — has reached response/failure
/// without a Fetch event. That proves Fetch is silent on this engine:
/// switch to legacy immediately so subsequent matching requests intercept.
/// The observed entry is labelled (not duplicated) and rule seen-counters
/// move without claiming an interception.
async fn watchdog_check(
    client: &Arc<CdpClient>,
    engine: &Arc<Engine>,
    legacy_flag: &Arc<AtomicBool>,
    observed: &ObservedTraffic,
    params: &Value,
) {
    if legacy_flag.load(Ordering::SeqCst) {
        return;
    }
    let diag = engine.diagnostics();
    if diag.verified || diag.fetch_events > 0 {
        return;
    }
    if diag.mode != "fetch" && diag.mode != "none" {
        return;
    }
    let patterns = fetch_patterns(engine);
    if patterns.is_empty() {
        return;
    }
    let Some(request_id) = params.get("requestId").and_then(|v| v.as_str()) else {
        return;
    };
    let entry = {
        let mut map = observed.lock().expect("observed lock");
        let Some(entry) = map.get_mut(request_id) else {
            return;
        };
        if entry.counted {
            return;
        }
        entry.counted = true;
        entry.clone()
    };
    // Fetch never pauses WebSockets or non-HTTP URLs; those passing is
    // not evidence of a silent Fetch.
    if entry.view.resource_type.as_deref() == Some("WebSocket")
        || !(entry.view.url.starts_with("http://") || entry.view.url.starts_with("https://"))
    {
        return;
    }
    let matched_rule = {
        let rules = engine.rules.read().expect("rules lock");
        rules.first_match(&entry.view).cloned()
    };
    if matched_rule.is_none() && !url_matches_patterns(&patterns, &entry.view.url) {
        return;
    }
    engine.update_diagnostics(|d| {
        d.matching_observed += 1;
    });
    if let Some(rule) = &matched_rule {
        engine.note_rule_seen(rule);
    }
    if diag.mode == "none" {
        // Enabled rules exist but nothing was armed (connect-time race /
        // refresh missed). Arm now; next matching request intercepts.
        let _ = enable_interception(client, engine, legacy_flag).await;
        engine.update_traffic(entry.traffic_id, |traffic| {
            if let Some(rule) = &matched_rule {
                traffic.matched_rule = Some(rule.name.clone());
            }
            traffic.action_taken =
                Some("passed (not intercepted — interception was not armed; armed now)".into());
        });
        return;
    }
    let reason = format!(
        "Fetch silent: {} {} matched {} but completed without Fetch.requestPaused; switched to legacy Network interception",
        entry.view.method,
        entry.view.url,
        matched_rule
            .as_ref()
            .map(|r| format!("rule '{}'", r.name))
            .unwrap_or_else(|| "an active interception pattern".into())
    );
    let result = fallback_to_legacy(client, engine, legacy_flag, reason).await;
    let label = match &result {
        Ok(()) => "passed (not intercepted — Fetch silent; switched to legacy)".to_owned(),
        Err(e) => format!("passed (not intercepted — Fetch silent; legacy fallback failed: {e})"),
    };
    engine.update_traffic(entry.traffic_id, |traffic| {
        if let Some(rule) = &matched_rule {
            traffic.matched_rule = Some(rule.name.clone());
        }
        traffic.action_taken = Some(label);
    });
}

/// Should an observed (not intercepted) response body be fetched at all?
/// Text/JSON APIs yes; binary assets and local files no. Fetching every
/// start asset saturated the CDP socket on the Samsung bench, inflated
/// durations to the call timeout, and bloated state JSON to megabytes
/// of lossy-decoded binary nobody can read.
fn should_fetch_observed_body(view: &RequestView) -> bool {
    // Only http(s) has a fetchable, useful body; file:// app assets,
    // data:/blob: and extension resources are skipped outright.
    if !(view.url.starts_with("http://") || view.url.starts_with("https://")) {
        return false;
    }
    if let Some(resource_type) = view.resource_type.as_deref() {
        if ["image", "font", "media", "websocket"]
            .iter()
            .any(|t| resource_type.eq_ignore_ascii_case(t))
        {
            return false;
        }
    }
    // Binary content types even when the resource type is missing/XHR.
    if let Some(content_type) = view
        .response_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.to_ascii_lowercase())
    {
        const BINARY_PREFIXES: [&str; 8] = [
            "image/",
            "font/",
            "video/",
            "audio/",
            "application/octet-stream",
            "application/pdf",
            "application/zip",
            "application/font",
        ];
        if BINARY_PREFIXES.iter().any(|p| content_type.starts_with(p)) {
            return false;
        }
    }
    true
}

/// Loading finished: best-effort response body via Network.getResponseBody
/// for text/JSON only, concurrency-capped (some resource types / old
/// engines refuse; the entry still completes). Duration is stamped at
/// finish time, before any body fetch, so queueing never inflates it.
async fn observe_finished(
    client: Arc<CdpClient>,
    engine: Arc<Engine>,
    legacy_flag: Arc<AtomicBool>,
    observed: ObservedTraffic,
    body_fetch_semaphore: Arc<tokio::sync::Semaphore>,
    params: Value,
) {
    // A matching request that finished without responseReceived reaching
    // the watchdog first still proves a silent Fetch.
    watchdog_check(&client, &engine, &legacy_flag, &observed, &params).await;
    let request_id = params
        .get("requestId")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned();
    let Some(entry) = observed.lock().expect("observed lock").remove(&request_id) else {
        return;
    };
    let (traffic_id, started) = (entry.traffic_id, entry.started);
    let duration_ms = started.elapsed().as_millis() as u64;
    engine.update_traffic(traffic_id, |entry| {
        if entry.duration_ms.is_none() {
            entry.duration_ms = Some(duration_ms);
        }
    });
    if !should_fetch_observed_body(&entry.view) || client.is_closed() {
        return;
    }
    // Bounded queue: if four fetches are already in flight for a while,
    // skip this body rather than pile onto a busy TV socket.
    let Ok(Ok(_permit)) =
        tokio::time::timeout(Duration::from_secs(5), body_fetch_semaphore.acquire()).await
    else {
        return;
    };
    let body = match client
        .call("Network.getResponseBody", json!({"requestId": request_id}))
        .await
    {
        Ok(result) => {
            let raw = result
                .get("body")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            if result
                .get("base64Encoded")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                // Base64 that is not valid UTF-8 is binary; storing a
                // lossy decode only bloats state. Text APIs stay.
                BASE64
                    .decode(raw)
                    .ok()
                    .and_then(|bytes| String::from_utf8(bytes).ok())
                    .filter(|s| !s.is_empty())
            } else if raw.is_empty() {
                None
            } else {
                Some(raw.to_owned())
            }
        }
        Err(_) => None,
    };
    if let Some(body) = &body {
        engine.update_traffic(traffic_id, |entry| {
            // Do not overwrite a body a Fetch/legacy handler already set
            // on a merged entry.
            if entry.response_body.is_none() {
                entry.response_body = Some(truncate(body));
            }
        });
    }
}

fn observe_failed(engine: &Arc<Engine>, observed: &ObservedTraffic, params: &Value) {
    let Some(request_id) = params.get("requestId").and_then(|v| v.as_str()) else {
        return;
    };
    let Some(entry) = observed.lock().expect("observed lock").remove(request_id) else {
        return;
    };
    let error = params
        .get("errorText")
        .and_then(|v| v.as_str())
        .unwrap_or("loading failed")
        .to_owned();
    engine.update_traffic(entry.traffic_id, |traffic| {
        if traffic.error.is_none() {
            traffic.error = Some(error);
        }
        if traffic.duration_ms.is_none() {
            traffic.duration_ms = Some(entry.started.elapsed().as_millis() as u64);
        }
    });
}

async fn handle_fetch_paused(
    client: Arc<CdpClient>,
    engine: Arc<Engine>,
    pending_actions: PendingActions,
    traffic_ids: TrafficIds,
    observed: ObservedTraffic,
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
    let network_id = params
        .get("networkId")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let observed_traffic_id = {
        let mut map = observed.lock().expect("observed lock");
        network_id
            .as_deref()
            .and_then(|id| map.remove(id))
            .or_else(|| map.remove(&request_id))
            .map(|entry| entry.traffic_id)
    };
    let ctx = PausedContext {
        request_id,
        view,
        stage,
        status,
        response_headers,
        observed_traffic_id,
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
                    .or(ctx.observed_traffic_id)
                    .unwrap_or_else(|| engine.next_traffic_id.fetch_add(1, Ordering::SeqCst))
            } else {
                let id = ctx
                    .observed_traffic_id
                    .unwrap_or_else(|| engine.next_traffic_id.fetch_add(1, Ordering::SeqCst));
                traffic_ids
                    .lock()
                    .expect("traffic ids")
                    .insert(ctx.request_id.clone(), id);
                id
            };
            if ctx.stage == "request" && ctx.observed_traffic_id.is_some() {
                // Merge into the Network-observed entry for this call.
                let matched_name = claimed.as_ref().map(|(r, _)| r.name.clone());
                engine.update_traffic(traffic_id, |entry| {
                    entry.matched_rule = matched_name;
                    entry.action_taken = None;
                });
            } else if ctx.stage == "request" {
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

/// Legacy Network interception for engines without the Fetch domain
/// (Chrome < 59, e.g. webOS 4.6). Request-stage edits and synthetic
/// responses via `rawResponse`; response-stage actions
/// (PatchJson/SetStatus/SetHeaders/ModifyResponse) run at
/// HeadersReceived using `Network.getResponseBodyForInterception` plus a
/// rebuilt raw response carrying the new status/headers/body.
fn legacy_response_headers(params: &Value) -> BTreeMap<String, String> {
    match params.get("responseHeaders") {
        Some(Value::Object(_)) => headers_from_json(params.get("responseHeaders")),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|h| {
                Some((
                    h.get("name")?.as_str()?.to_owned(),
                    h.get("value")?.as_str()?.to_owned(),
                ))
            })
            .collect(),
        _ => BTreeMap::new(),
    }
}

fn raw_response(status: u16, headers: &BTreeMap<String, String>, body: &str) -> String {
    let headers = rewrite_headers(headers, &BTreeMap::new(), &[], true);
    let mut raw = format!("HTTP/1.1 {status} OK\r\n");
    for (k, v) in &headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    raw
}

struct LegacyOutcome {
    label: String,
    status: Option<u16>,
    body: Option<String>,
    error: Option<String>,
    continued: bool,
}

impl LegacyOutcome {
    fn continued(label: &str) -> Self {
        Self {
            label: label.into(),
            status: None,
            body: None,
            error: None,
            continued: true,
        }
    }
    fn answered(label: &str, status: u16, body: &str) -> Self {
        Self {
            label: label.into(),
            status: Some(status),
            body: Some(truncate(body)),
            error: None,
            continued: false,
        }
    }
}

/// Apply a request-stage action on legacy interception, filling
/// `params_out` for `Network.continueInterceptedRequest`.
async fn apply_legacy_request_action(
    view: &RequestView,
    action: &Action,
    tctx: &TemplateContext,
    params_out: &mut Value,
) -> LegacyOutcome {
    match action {
        Action::Pass => LegacyOutcome::continued("passed"),
        Action::Fail { error_reason } => {
            params_out["errorReason"] = json!(error_reason);
            let mut outcome = LegacyOutcome::answered("failed", 0, "");
            outcome.status = None;
            outcome.body = None;
            outcome.error = Some(error_reason.clone());
            outcome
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
            params_out["rawResponse"] =
                json!(BASE64.encode(raw_response(*status, &headers, &body)));
            LegacyOutcome::answered("response replaced", *status, &body)
        }
        Action::LocalFile {
            path,
            status,
            headers,
            header_ops,
            content_type,
            template,
        } => match tokio::fs::read_to_string(path).await {
            Ok(text) => {
                let body = if *template {
                    render_template(&text, tctx)
                } else {
                    text
                };
                let mut hdrs = apply_header_ops(
                    &BTreeMap::new(),
                    &render_map(headers, tctx),
                    &[],
                    &render_ops(header_ops, tctx),
                );
                hdrs.entry("content-type".into()).or_insert_with(|| {
                    content_type
                        .clone()
                        .unwrap_or_else(|| content_type_for(std::path::Path::new(path)).to_owned())
                });
                params_out["rawResponse"] =
                    json!(BASE64.encode(raw_response(*status, &hdrs, &body)));
                LegacyOutcome::answered("served from local file", *status, &body)
            }
            Err(e) => {
                let body = json!({"error": "local_file_missing",
                    "message": format!("CDPInterceptor could not read the mapped file '{path}': {e}")})
                .to_string();
                let hdrs: BTreeMap<String, String> =
                    [("content-type".into(), "application/json".into())]
                        .into_iter()
                        .collect();
                params_out["rawResponse"] = json!(BASE64.encode(raw_response(502, &hdrs, &body)));
                let mut outcome = LegacyOutcome::answered("local file missing", 502, &body);
                outcome.error = Some(format!("Local file '{path}' could not be read: {e}"));
                outcome
            }
        },
        Action::LocalDirectory {
            dir,
            status,
            headers,
        } => {
            let mut file_path = std::path::PathBuf::from(dir);
            for segment in view.path().split('/') {
                if segment.is_empty() || segment == "." || segment == ".." {
                    continue;
                }
                file_path.push(segment);
            }
            if file_path.is_dir() {
                file_path.push("index.html");
            }
            match tokio::fs::read_to_string(&file_path).await {
                Ok(body) => {
                    let mut hdrs = render_map(headers, tctx);
                    hdrs.entry("content-type".into())
                        .or_insert_with(|| content_type_for(&file_path).to_owned());
                    params_out["rawResponse"] =
                        json!(BASE64.encode(raw_response(*status, &hdrs, &body)));
                    LegacyOutcome::answered("served from local folder", *status, &body)
                }
                Err(e) => {
                    let body = json!({"error": "local_file_not_found",
                        "message": format!("No file for {} under '{dir}': {e}", view.path())})
                    .to_string();
                    let hdrs: BTreeMap<String, String> =
                        [("content-type".into(), "application/json".into())]
                            .into_iter()
                            .collect();
                    params_out["rawResponse"] =
                        json!(BASE64.encode(raw_response(404, &hdrs, &body)));
                    let mut outcome = LegacyOutcome::answered("local file not found", 404, &body);
                    outcome.error = Some(format!(
                        "Directory mapping: {} not found under '{dir}'",
                        view.path()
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
                (Some(t), _) if !t.is_empty() => render_template(t, tctx),
                (_, Some(base)) => {
                    let query = view.query();
                    format!(
                        "{}{}{}",
                        render_template(base, tctx).trim_end_matches('/'),
                        view.path(),
                        if query.is_empty() {
                            String::new()
                        } else {
                            format!("?{query}")
                        }
                    )
                }
                _ => view.url.clone(),
            };
            let method = if *forward_method {
                view.method.clone()
            } else {
                "GET".into()
            };
            let mut req_headers = BTreeMap::new();
            if *forward_headers {
                for (k, v) in &view.headers {
                    if !["host", "content-length", "connection"]
                        .contains(&k.to_ascii_lowercase().as_str())
                    {
                        req_headers.insert(k.clone(), v.clone());
                    }
                }
            }
            let req_body = if *forward_body {
                view.body.as_deref()
            } else {
                None
            };
            match fetch_remote(&method, &target, &req_headers, req_body, *timeout_ms).await {
                Ok((status, headers, body)) => {
                    params_out["rawResponse"] =
                        json!(BASE64.encode(raw_response(status, &headers, &body)));
                    let mut outcome =
                        LegacyOutcome::answered("mapped to remote API", status, &body);
                    outcome.label = format!("mapped to remote API ({target})");
                    outcome
                }
                Err(e) => match fallback.as_str() {
                    "pass_original" => {
                        let mut outcome =
                            LegacyOutcome::continued("remote mapping failed; original passed");
                        outcome.error = Some(format!("Remote mapping to {target} failed ({e})"));
                        outcome
                    }
                    "local" => {
                        let body = render_template(fallback_body, tctx);
                        let hdrs: BTreeMap<String, String> =
                            [("content-type".into(), "application/json".into())]
                                .into_iter()
                                .collect();
                        params_out["rawResponse"] =
                            json!(BASE64.encode(raw_response(*fallback_status, &hdrs, &body)));
                        let mut outcome = LegacyOutcome::answered(
                            "remote mapping failed; local fallback served",
                            *fallback_status,
                            &body,
                        );
                        outcome.error = Some(format!("Remote mapping to {target} failed: {e}"));
                        outcome
                    }
                    _ => {
                        params_out["errorReason"] = json!("ConnectionFailed");
                        let mut outcome = LegacyOutcome::answered("remote mapping failed", 0, "");
                        outcome.status = None;
                        outcome.body = None;
                        outcome.error = Some(format!("Remote mapping to {target} failed: {e}"));
                        outcome
                    }
                },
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
            body_file,
            set_query,
            remove_query,
        } => {
            if let Some(method) = method {
                params_out["method"] = json!(method);
            }
            let mut new_url = url.as_ref().map(|u| render_template(u, tctx));
            if !set_query.is_empty() || !remove_query.is_empty() {
                let base = new_url.clone().unwrap_or_else(|| view.url.clone());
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
            if let Some(url) = new_url {
                params_out["url"] = json!(url);
            }
            let merged = apply_header_ops(
                &view.headers,
                &render_map(headers, tctx),
                remove_headers,
                &render_ops(header_ops, tctx),
            );
            params_out["headers"] = json!(merged);
            let mut new_body = body.as_ref().map(|b| render_template(b, tctx));
            if let Some(path) = body_file {
                if let Ok(text) = tokio::fs::read_to_string(path).await {
                    new_body = Some(render_template(&text, tctx));
                }
            }
            let body = new_body.or_else(|| view.body.clone());
            if let Some(body) = body {
                params_out["postData"] = json!(apply_find_replace(&body, find_replace));
            }
            LegacyOutcome::continued("request modified")
        }
        Action::Redirect { url } => {
            params_out["url"] = json!(render_template(url, tctx));
            LegacyOutcome::continued("redirected")
        }
        // Response-stage actions are deferred to HeadersReceived by the
        // caller; pipelines/sequences are resolved before this point.
        _ => LegacyOutcome::continued("passed"),
    }
}

/// Transform a real backend response for a legacy response-stage action.
fn transform_legacy_response(
    action: &Action,
    tctx: &TemplateContext,
    status: u16,
    headers: &BTreeMap<String, String>,
    body: &str,
) -> Result<(u16, BTreeMap<String, String>, String), String> {
    match action {
        Action::Pass => Ok((status, headers.clone(), body.to_owned())),
        Action::PatchJson { ops } => Ok((
            status,
            headers.clone(),
            patch_json_body(body, ops).map_err(|e| e.to_string())?,
        )),
        Action::SetStatus { status: new } => Ok((*new, headers.clone(), body.to_owned())),
        Action::SetHeaders {
            headers: set,
            remove,
            header_ops,
        } => Ok((
            status,
            apply_header_ops(
                headers,
                &render_map(set, tctx),
                remove,
                &render_ops(header_ops, tctx),
            ),
            body.to_owned(),
        )),
        Action::ModifyResponse {
            status: new_status,
            headers: set,
            remove_headers,
            header_ops,
            body: new_body,
            patch_ops,
            find_replace,
        } => {
            let mut body = new_body
                .as_ref()
                .map(|b| render_template(b, tctx))
                .unwrap_or_else(|| body.to_owned());
            if !patch_ops.is_empty() {
                body = patch_json_body(&body, patch_ops).map_err(|e| e.to_string())?;
            }
            if !find_replace.is_empty() {
                body = apply_find_replace(&body, find_replace);
            }
            Ok((
                new_status.unwrap_or(status),
                apply_header_ops(
                    headers,
                    &render_map(set, tctx),
                    remove_headers,
                    &render_ops(header_ops, tctx),
                ),
                body,
            ))
        }
        Action::ReplaceResponse {
            status: new_status,
            headers: set,
            body: new_body,
            header_ops,
        } => Ok((
            *new_status,
            apply_header_ops(
                &BTreeMap::new(),
                &render_map(set, tctx),
                &[],
                &render_ops(header_ops, tctx),
            ),
            render_template(new_body, tctx),
        )),
        other => Err(format!(
            "action '{}' cannot run at the legacy response stage",
            other.label()
        )),
    }
}

/// Hold a legacy-intercepted request at a manual breakpoint until the GUI
/// resolves it (watchdog auto-continues, exactly like Fetch mode).
async fn legacy_manual_resolution(
    engine: &Arc<Engine>,
    interception_id: &str,
    stage: &str,
    view: &RequestView,
    status: Option<u16>,
    response_headers: &BTreeMap<String, String>,
    rule_name: Option<String>,
) -> Resolution {
    let (tx, rx) = oneshot::channel::<Resolution>();
    let info = PausedInfo {
        id: interception_id.to_owned(),
        stage: stage.to_owned(),
        method: view.method.clone(),
        url: view.url.clone(),
        headers: if stage == "response" {
            redact_headers(response_headers)
        } else {
            redact_headers(&view.headers)
        },
        body: view.body.as_deref().map(truncate),
        status,
        rule_name,
    };
    engine.paused.lock().expect("paused lock").insert(
        interception_id.to_owned(),
        PausedHandle {
            info,
            resolve_tx: Some(tx),
        },
    );
    engine.notify();
    let resolution = match tokio::time::timeout(engine.watchdog, rx).await {
        Ok(Ok(resolution)) => resolution,
        _ => {
            engine
                .paused
                .lock()
                .expect("paused lock")
                .remove(interception_id);
            Resolution {
                action: "continue".into(),
                ..Default::default()
            }
        }
    };
    engine.notify();
    resolution
}

#[allow(clippy::too_many_arguments)]
async fn handle_legacy_intercepted(
    client: Arc<CdpClient>,
    engine: Arc<Engine>,
    pending_actions: PendingActions,
    traffic_ids: TrafficIds,
    observed: ObservedTraffic,
    params: Value,
) {
    let interception_id = params
        .get("interceptionId")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned();
    let request = params.get("request").cloned().unwrap_or(Value::Null);
    let response_status = params
        .get("responseStatusCode")
        .and_then(|v| v.as_u64())
        .map(|s| s as u16);
    let is_response = response_status.is_some();
    let response_headers = legacy_response_headers(&params);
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
        response_status,
        response_headers: response_headers.clone(),
    };
    // Merge into a Network-observed entry for the same call if one exists
    // (simulator / engines where the ids line up); never duplicate.
    let observed_traffic_id = observed
        .lock()
        .expect("observed lock")
        .remove(&interception_id)
        .map(|entry| entry.traffic_id);
    let traffic_id = if is_response {
        traffic_ids
            .lock()
            .expect("traffic ids")
            .remove(&interception_id)
            .or(observed_traffic_id)
            .unwrap_or_else(|| engine.next_traffic_id.fetch_add(1, Ordering::SeqCst))
    } else {
        let id = observed_traffic_id
            .unwrap_or_else(|| engine.next_traffic_id.fetch_add(1, Ordering::SeqCst));
        traffic_ids
            .lock()
            .expect("traffic ids")
            .insert(interception_id.clone(), id);
        id
    };
    let already_recorded = observed_traffic_id.is_some()
        || engine
            .traffic
            .lock()
            .expect("traffic lock")
            .iter()
            .any(|e| e.id == traffic_id);
    if !already_recorded {
        engine.record(TrafficEntry {
            id: traffic_id,
            started_at: now_ms(),
            method: view.method.clone(),
            url: view.url.clone(),
            host: view.host(),
            path: view.path(),
            status: response_status,
            resource_type: view.resource_type.clone(),
            duration_ms: None,
            matched_rule: None,
            action_taken: None,
            request_headers: redact_headers(&view.headers),
            request_body: view.body.as_deref().map(truncate),
            response_headers: redact_headers(&response_headers),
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

    // Stored response-stage action (claimed at request stage), or a fresh
    // match. At HeadersReceived only response-relevant rules match fresh,
    // so a request-stage rule never fires twice for one call.
    let stored = if is_response {
        pending_actions
            .lock()
            .expect("pending actions")
            .remove(&interception_id)
    } else {
        None
    };
    let (rule, action, captures) = match stored {
        Some((rule, action, _tid, captures)) => (Some(rule), Some(action), captures),
        None => {
            let matched = {
                let rules = engine.rules.read().expect("rules lock");
                rules
                    .candidates()
                    .into_iter()
                    .filter(|r| {
                        !is_response
                            || !r.matcher.response_statuses.is_empty()
                            || !r.matcher.response_status_classes.is_empty()
                            || r.action.needs_response_stage()
                    })
                    .find(|r| r.matcher.matches(&view))
                    .cloned()
            };
            match matched {
                None => (None, None, BTreeMap::new()),
                Some(rule) => {
                    delay_for_rule(&rule).await;
                    match engine.claim_rule(&rule) {
                        None => {
                            let _ = client
                                .call(
                                    "Network.continueInterceptedRequest",
                                    json!({"interceptionId": interception_id}),
                                )
                                .await;
                            let name = rule.name.clone();
                            engine.update_traffic(traffic_id, |entry| {
                                entry.matched_rule = Some(name);
                                entry.action_taken =
                                    Some("passed (cut-off reached, legacy)".into());
                                if is_response {
                                    entry.status = response_status;
                                }
                            });
                            return;
                        }
                        Some(hit) => {
                            let captures = rule.matcher.captures(&view);
                            let action = rule.action.resolve(hit);
                            (Some(rule), Some(action), captures)
                        }
                    }
                }
            }
        }
    };

    // Manual breakpoints must work in legacy mode too (found on the LG
    // 2022 bench 2026-12-28: global breakpoint armed legacy patterns but
    // requests were never held). Pause, then fall through to the rule
    // action on continue; fail/fulfill resolve here.
    let stage = if is_response { "response" } else { "request" };
    let breakpoints = *engine.breakpoints.read().expect("breakpoints lock");
    let global_manual = (stage == "request" && breakpoints.request)
        || (stage == "response" && breakpoints.response);
    let rule_manual = rule
        .as_ref()
        .map(|r| r.mode.breaks_at(stage) && engine.claim_break(r))
        .unwrap_or(false);
    if global_manual || rule_manual {
        let resolution = legacy_manual_resolution(
            &engine,
            &interception_id,
            stage,
            &view,
            response_status,
            &response_headers,
            rule.as_ref().map(|r| r.name.clone()),
        )
        .await;
        match resolution.action.as_str() {
            "fail" => {
                let _ = client
                    .call(
                        "Network.continueInterceptedRequest",
                        json!({"interceptionId": interception_id, "errorReason": "Aborted"}),
                    )
                    .await;
                engine.update_traffic(traffic_id, |entry| {
                    entry.action_taken = Some("failed at breakpoint (legacy)".into());
                });
                return;
            }
            "fulfill" => {
                let status = resolution.status.unwrap_or(200);
                let body = resolution.body.clone().unwrap_or_default();
                let raw = raw_response(status, &resolution.headers, &body);
                let _ = client
                    .call(
                        "Network.continueInterceptedRequest",
                        json!({"interceptionId": interception_id, "rawResponse": BASE64.encode(raw.as_bytes())}),
                    )
                    .await;
                engine.update_traffic(traffic_id, |entry| {
                    entry.status = Some(status);
                    entry.response_body = Some(truncate(&body));
                    entry.action_taken = Some("fulfilled at breakpoint (legacy)".into());
                });
                return;
            }
            _ => {
                if rule.is_none() {
                    let mut out = json!({"interceptionId": interception_id});
                    if !resolution.headers.is_empty() {
                        out["headers"] = json!(resolution.headers);
                    }
                    if let Some(url) = &resolution.url {
                        out["url"] = json!(url);
                    }
                    if let Some(method) = &resolution.method {
                        out["method"] = json!(method);
                    }
                    if let Some(body) = &resolution.body {
                        out["postData"] = json!(body);
                    }
                    let _ = client.call("Network.continueInterceptedRequest", out).await;
                    engine.update_traffic(traffic_id, |entry| {
                        entry.action_taken = Some("continued at breakpoint (legacy)".into());
                        if is_response {
                            entry.status = response_status;
                        }
                    });
                    return;
                }
                // Rule present: fall through and apply its action.
            }
        }
    }

    let mut params_out = json!({"interceptionId": interception_id});
    let Some(rule) = rule else {
        let _ = client
            .call("Network.continueInterceptedRequest", params_out)
            .await;
        engine.update_traffic(traffic_id, |entry| {
            if entry.action_taken.is_none()
                || entry.action_taken.as_deref() == Some("passed (not intercepted)")
            {
                entry.action_taken = Some("passed (legacy)".into());
            }
            if is_response {
                entry.status = response_status;
                if !response_headers.is_empty() {
                    entry.response_headers = redact_headers(&response_headers);
                }
            }
        });
        return;
    };
    let action = action.unwrap_or(Action::Pass);
    let tctx = TemplateContext::from_request(&view, captures.clone());
    let rule_name = rule.name.clone();

    if !is_response {
        // Pipeline: request step now, response step stored for
        // HeadersReceived. Pure response actions defer entirely.
        let (request_action, response_action) = match &action {
            Action::Pipeline { request, response } => {
                (request.as_deref().cloned(), response.as_deref().cloned())
            }
            other if other.needs_response_stage() => (None, Some(other.clone())),
            other => (Some(other.clone()), None),
        };
        if let Some(response_action) = response_action {
            pending_actions.lock().expect("pending actions").insert(
                interception_id.clone(),
                (rule.clone(), response_action, traffic_id, captures),
            );
        }
        let outcome = match &request_action {
            Some(request_action) => {
                apply_legacy_request_action(&view, request_action, &tctx, &mut params_out).await
            }
            None => LegacyOutcome::continued("awaiting response"),
        };
        if !outcome.continued {
            pending_actions
                .lock()
                .expect("pending actions")
                .remove(&interception_id);
            traffic_ids
                .lock()
                .expect("traffic ids")
                .remove(&interception_id);
        }
        let label = if outcome.continued
            && pending_actions
                .lock()
                .expect("pending")
                .contains_key(&interception_id)
        {
            format!("{} (legacy, awaiting response)", action.label())
        } else {
            format!("{} (legacy)", outcome.label)
        };
        let _ = client
            .call("Network.continueInterceptedRequest", params_out)
            .await;
        engine.update_traffic(traffic_id, |entry| {
            entry.matched_rule = Some(rule_name);
            entry.action_taken = Some(label);
            if outcome.status.is_some() {
                entry.status = outcome.status;
            }
            if outcome.body.is_some() {
                entry.response_body = outcome.body.clone();
            }
            if outcome.error.is_some() {
                entry.error = outcome.error.clone();
            }
            if !entry.stage_badges.contains(&"request".to_owned()) {
                entry.stage_badges.push("request".into());
            }
        });
        return;
    }

    // HeadersReceived: fetch the real body, transform, rebuild raw.
    let old_status = response_status.unwrap_or(200);
    let body_result = client
        .call(
            "Network.getResponseBodyForInterception",
            json!({"interceptionId": interception_id}),
        )
        .await
        .and_then(|result| {
            let raw = result
                .get("body")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned();
            if result
                .get("base64Encoded")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                BASE64
                    .decode(&raw)
                    .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                    .map_err(|e| e.to_string())
            } else {
                Ok(raw)
            }
        });
    let original_body = match body_result {
        Ok(body) => body,
        Err(e) => {
            // No body, no rebuild: pass the original, labelled clearly.
            let _ = client
                .call("Network.continueInterceptedRequest", params_out)
                .await;
            engine.update_traffic(traffic_id, |entry| {
                entry.matched_rule = Some(rule_name);
                entry.action_taken = Some(format!(
                    "{} (legacy — body unavailable, original passed)",
                    action.label()
                ));
                entry.status = Some(old_status);
                entry.response_headers = redact_headers(&response_headers);
                entry.error = Some(format!(
                    "Network.getResponseBodyForInterception failed: {e}"
                ));
                if !entry.stage_badges.contains(&"response".to_owned()) {
                    entry.stage_badges.push("response".into());
                }
            });
            return;
        }
    };
    let transformed = transform_legacy_response(
        &action,
        &tctx,
        old_status,
        &response_headers,
        &original_body,
    )
    .and_then(|(status, headers, body)| {
        if rule.script_enabled && (rule.script_stage == "response" || rule.script_stage == "both") {
            let out = run_script(
                &rule.script,
                &view.method,
                &view.url,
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
    });
    match transformed {
        Ok((status, headers, body)) => {
            params_out["rawResponse"] = json!(BASE64.encode(raw_response(status, &headers, &body)));
            let _ = client
                .call("Network.continueInterceptedRequest", params_out)
                .await;
            engine.update_traffic(traffic_id, |entry| {
                entry.matched_rule = Some(rule_name);
                entry.action_taken = Some(format!("{} (legacy)", action.label()));
                entry.status = Some(status);
                entry.response_headers = redact_headers(&headers);
                entry.response_body = Some(truncate(&body));
                entry.original_response_body = Some(truncate(&original_body));
                if !entry.stage_badges.contains(&"response".to_owned()) {
                    entry.stage_badges.push("response".into());
                }
            });
        }
        Err(e) => {
            let _ = client
                .call("Network.continueInterceptedRequest", params_out)
                .await;
            engine.update_traffic(traffic_id, |entry| {
                entry.matched_rule = Some(rule_name);
                entry.action_taken = Some(format!(
                    "{} failed; original served (legacy)",
                    action.label()
                ));
                entry.status = Some(old_status);
                entry.response_headers = redact_headers(&response_headers);
                entry.response_body = Some(truncate(&original_body));
                entry.original_response_body = Some(truncate(&original_body));
                entry.error = Some(e);
                if !entry.stage_badges.contains(&"response".to_owned()) {
                    entry.stage_badges.push("response".into());
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{builtin_ruleset, Matcher};

    fn url_patterns(patterns: &[Value]) -> Vec<&str> {
        patterns
            .iter()
            .filter_map(|p| p.get("urlPattern").and_then(|v| v.as_str()))
            .collect()
    }

    #[test]
    fn fetch_patterns_empty_by_default() {
        // Regression (v0.4.3): a fresh connection paused every request
        // because "no rules" fell through to urlPattern "*".
        let engine = Engine::new(RuleSet::default());
        assert!(fetch_patterns(&engine).is_empty());
        assert!(legacy_patterns(&engine).is_empty());
        // Built-in example scenarios ship disabled, so they intercept
        // nothing until the user turns one on.
        let engine = Engine::new(builtin_ruleset());
        assert!(builtin_ruleset().candidates().is_empty());
        assert!(fetch_patterns(&engine).is_empty());
    }

    #[test]
    fn fetch_patterns_narrow_with_host_rule() {
        let rule = Rule {
            id: "host-rule".into(),
            name: "host-rule".into(),
            matcher: Matcher {
                host_contains: "api.example.com".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let engine = Engine::new(RuleSet {
            version: 3,
            scenarios: Vec::new(),
            rules: vec![rule],
        });
        let patterns = fetch_patterns(&engine);
        assert_eq!(patterns.len(), 2, "request + response stage: {patterns:?}");
        assert!(url_patterns(&patterns)
            .iter()
            .all(|p| *p == "*api.example.com*"));
        let legacy = legacy_patterns(&engine);
        assert_eq!(legacy.len(), 2);
        assert_eq!(legacy[0]["interceptionStage"], json!("Request"));
        assert_eq!(legacy[1]["interceptionStage"], json!("HeadersReceived"));
    }

    #[test]
    fn parse_chrome_major_from_product_and_user_agent() {
        assert_eq!(parse_chrome_major("Chrome/53.0.2785.0"), Some(53));
        assert_eq!(
            parse_chrome_major(
                "Mozilla/5.0 (SMART-TV) AppleWebKit/537.36 Chrome/53.0.2785.0 Safari/537.36"
            ),
            Some(53)
        );
        assert_eq!(parse_chrome_major("Chrome/108.0.5359.0 (webOS)"), Some(108));
        assert_eq!(parse_chrome_major("SimulatedTV/1.0 webos"), None);
    }

    #[test]
    fn host_path_wildcard_rule_matches_intigral_login_codes() {
        // The exact real-TV rule that never fired on webOS 4.6 (v0.4.4).
        let rule = Rule {
            id: "login-codes".into(),
            name: "login codes malformed".into(),
            matcher: Matcher {
                methods: vec!["GET".into()],
                host_contains: "stg-micro-api.intigral-ott.net".into(),
                path_glob: "/identity-v2/v2/login/codes/*".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let view = RequestView {
            method: "GET".into(),
            url: "https://stg-micro-api.intigral-ott.net/identity-v2/v2/login/codes/abc".into(),
            ..Default::default()
        };
        assert!(
            rule.matcher.matches(&view),
            "{:?}",
            rule.matcher.explain(&view)
        );
        let engine = Engine::new(RuleSet {
            version: 3,
            scenarios: Vec::new(),
            rules: vec![rule],
        });
        let patterns = fetch_patterns(&engine);
        assert!(
            url_patterns(&patterns)
                .iter()
                .all(|p| *p == "*stg-micro-api.intigral-ott.net*"),
            "{patterns:?}"
        );
        assert!(url_matches_patterns(&patterns, &view.url));
        assert!(url_matches_patterns(&legacy_patterns(&engine), &view.url));
        assert!(!url_matches_patterns(
            &patterns,
            "https://api.example.com/api/catalog"
        ));
    }

    #[test]
    fn legacy_response_transforms_patch_status_headers() {
        let tctx = TemplateContext::from_request(&RequestView::default(), BTreeMap::new());
        let headers: BTreeMap<String, String> =
            [("content-type".into(), "application/json".into())]
                .into_iter()
                .collect();
        let body = r#"{"premium":false}"#;
        let (status, _, patched) = transform_legacy_response(
            &Action::PatchJson {
                ops: vec![crate::rules::PatchOp {
                    op: "set".into(),
                    path: "$.premium".into(),
                    value: json!(true),
                }],
            },
            &tctx,
            200,
            &headers,
            body,
        )
        .unwrap();
        assert_eq!(status, 200);
        assert!(patched.contains("\"premium\":true"), "{patched}");
        let (status, _, _) = transform_legacy_response(
            &Action::SetStatus { status: 503 },
            &tctx,
            200,
            &headers,
            body,
        )
        .unwrap();
        assert_eq!(status, 503);
        let (_, headers, _) = transform_legacy_response(
            &Action::SetHeaders {
                headers: [("x-legacy".into(), "yes".into())].into_iter().collect(),
                remove: Vec::new(),
                header_ops: Vec::new(),
            },
            &tctx,
            200,
            &headers,
            body,
        )
        .unwrap();
        assert_eq!(headers.get("x-legacy").map(String::as_str), Some("yes"));
        // Raw rebuild carries status + headers + correct length.
        let raw = raw_response(201, &headers, &patched);
        assert!(raw.starts_with("HTTP/1.1 201 OK\r\n"), "{raw}");
        assert!(raw.contains("x-legacy: yes\r\n"), "{raw}");
        assert!(
            raw.contains(&format!("Content-Length: {}\r\n", patched.len())),
            "{raw}"
        );
    }

    #[test]
    fn observed_body_fetch_skips_binary_and_local_assets() {
        let view = |url: &str, resource_type: Option<&str>, ct: Option<&str>| RequestView {
            method: "GET".into(),
            url: url.into(),
            resource_type: resource_type.map(str::to_owned),
            response_headers: ct
                .map(|c| [("content-type".into(), c.into())].into_iter().collect())
                .unwrap_or_default(),
            ..Default::default()
        };
        // Text/JSON APIs are kept.
        assert!(should_fetch_observed_body(&view(
            "https://api.example.com/api/catalog",
            Some("Fetch"),
            Some("application/json")
        )));
        assert!(should_fetch_observed_body(&view(
            "https://cdn.example.com/app.js",
            Some("Script"),
            Some("text/javascript")
        )));
        // Binary resource types are skipped even with a JSON-ish header.
        for resource_type in ["Image", "Font", "Media", "image"] {
            assert!(
                !should_fetch_observed_body(&view(
                    "https://cdn.example.com/asset.bin",
                    Some(resource_type),
                    Some("application/json")
                )),
                "{resource_type}"
            );
        }
        // Local app assets and non-http schemes are skipped.
        assert!(!should_fetch_observed_body(&view(
            "file:///opt/usr/apps/abc/res/index.html",
            Some("Document"),
            Some("text/html")
        )));
        assert!(!should_fetch_observed_body(&view(
            "data:image/png;base64,AAAA",
            Some("Image"),
            None
        )));
        // Binary content type under an XHR type is skipped.
        assert!(!should_fetch_observed_body(&view(
            "https://cdn.example.com/poster",
            Some("XHR"),
            Some("image/jpeg")
        )));
    }

    #[tokio::test]
    async fn cdp_call_timeout_is_clear_and_cleans_pending() {
        let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
        let (tx, rx) = oneshot::channel::<Result<Value, String>>();
        pending.lock().unwrap().insert(7, tx);
        let err = await_call_response(
            "Network.getResponseBody",
            Duration::from_millis(50),
            rx,
            &pending,
            7,
        )
        .await
        .unwrap_err();
        assert!(err.contains("timed out"), "{err}");
        assert!(err.contains("Network.getResponseBody"), "{err}");
        assert!(pending.lock().unwrap().is_empty(), "pending entry leaked");
    }

    #[test]
    fn resolve_all_paused_continue_is_exactly_once() {
        let engine = Engine::new(RuleSet::default());
        let (tx, mut rx) = oneshot::channel::<Resolution>();
        engine.paused.lock().unwrap().insert(
            "p1".into(),
            PausedHandle {
                info: PausedInfo {
                    id: "p1".into(),
                    stage: "request".into(),
                    method: "GET".into(),
                    url: "https://api.example.com/".into(),
                    headers: BTreeMap::new(),
                    body: None,
                    status: None,
                    rule_name: None,
                },
                resolve_tx: Some(tx),
            },
        );
        assert_eq!(engine.resolve_all_paused_continue(), 1);
        assert_eq!(rx.try_recv().unwrap().action, "continue");
        // Second sweep and a late GUI resolve both find nothing.
        assert_eq!(engine.resolve_all_paused_continue(), 0);
        assert!(!engine.resolve_paused(
            "p1",
            Resolution {
                action: "fail".into(),
                ..Default::default()
            }
        ));
        assert!(engine.paused_list().is_empty());
    }

    #[test]
    fn fetch_patterns_star_with_breakpoint_or_tool() {
        let engine = Engine::new(RuleSet::default());
        engine.breakpoints.write().expect("bp lock").request = true;
        let patterns = fetch_patterns(&engine);
        assert_eq!(patterns.len(), 2);
        assert!(url_patterns(&patterns).iter().all(|p| *p == "*"));

        let engine = Engine::new(RuleSet::default());
        engine.tools.write().expect("tools lock").no_cache = true;
        let patterns = fetch_patterns(&engine);
        assert_eq!(patterns.len(), 2);
        assert!(url_patterns(&patterns).iter().all(|p| *p == "*"));
    }
}
