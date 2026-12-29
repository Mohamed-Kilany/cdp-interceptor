//! CDPInterceptor binary: embedded GUI server + CLI/headless mode.
//!
//! One self-contained executable. Serves the GUI on 127.0.0.1 with a per-run
//! token; no account, no cloud, no telemetry.
#![recursion_limit = "256"]

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        DefaultBodyLimit, Query, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
mod mcp;
mod servlet;

use cdp_interceptor_core::{
    builtin_ruleset, connect as cdp_connect, export_snippets, fetch_remote, flow_filter_help,
    graphql_view, hex_view, multipart_summary, parse_cookies, parse_form, render_template,
    status_presets, structure_groups, throttle_presets, validate_json_schema, Action, Breakpoints,
    Capabilities, Engine, FlowFilter, RequestView, Resolution, Rule, RuleSet, SessionFile,
    SessionHandle, TemplateContext, ToolSettings, TrafficEntry,
};
use cdp_interceptor_device::{
    browser, connect_chromium, package, store, tizen, tizen_sign, webos, ConnectedDevice, Progress,
    Target,
};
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
    /// Enable the built-in simulator (test/demo only; hidden otherwise).
    /// Equivalent to CDP_INTERCEPTOR_SIMULATOR=1.
    #[arg(long, global = true)]
    simulator: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

fn simulator_enabled(flag: bool) -> bool {
    flag || std::env::var("CDP_INTERCEPTOR_SIMULATOR")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

#[derive(Subcommand)]
enum Command {
    /// Start the GUI (default).
    Serve {
        /// Port on 127.0.0.1 (0 picks a free port).
        #[arg(long, default_value_t = 60000)]
        port: u16,
        /// Do not open the browser automatically.
        #[arg(long)]
        no_open: bool,
    },
    /// Connect to a TV (optionally installing a package), then serve the GUI.
    Connect {
        /// TV IP address / host (not needed with --device).
        #[arg(long)]
        host: Option<String>,
        /// webos or tizen (inferred from --device/--package when omitted).
        #[arg(long)]
        platform: Option<String>,
        /// webOS Developer Mode passphrase.
        #[arg(long)]
        passphrase: Option<String>,
        /// .ipk (webOS) or .wgt (Tizen) package to sign/install/launch.
        #[arg(long)]
        package: Option<PathBuf>,
        /// Installed app id to launch instead of a package.
        #[arg(long)]
        app_id: Option<String>,
        /// Saved device name or id (see `devices`).
        #[arg(long)]
        device: Option<String>,
        /// Name to save this TV under.
        #[arg(long)]
        name: Option<String>,
        /// Tizen signing profile name (see GUI Settings).
        #[arg(long)]
        tizen_profile: Option<String>,
        /// Do not save/update the saved-device entry.
        #[arg(long)]
        no_save: bool,
        /// Always (re)install the provided package, even if the same
        /// version is already on the TV.
        #[arg(long)]
        force_reinstall: bool,
        /// GUI port on 127.0.0.1 (0 picks a free port).
        #[arg(long, default_value_t = 60000)]
        port: u16,
        /// Do not open the browser automatically.
        #[arg(long)]
        no_open: bool,
    },
    /// List saved devices (passphrases are never printed).
    Devices,
    /// Inspect a .ipk/.wgt package and print its app id/title/version.
    InspectPackage { path: PathBuf },
    /// Run without the GUI, for automation and CI.
    Headless {
        /// CDP WebSocket URL of the target.
        #[arg(long)]
        cdp_url: Option<String>,
        /// Rules/scenarios JSON file.
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Seconds to run before exiting.
        #[arg(long, default_value_t = 30)]
        duration: u64,
    },
    /// Validate a rules/scenarios JSON file.
    Validate { file: PathBuf },
    /// MCP server over stdio for AI agents (JSON-RPC 2.0).
    /// Talks to the running GUI server via session.json; see docs/mcp.md.
    Mcp {
        /// Also start the GUI server in-process (quietly) if needed.
        #[arg(long)]
        start: bool,
        /// GUI port when --start is used (0 picks a free port).
        #[arg(long, default_value_t = 60000)]
        port: u16,
    },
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

#[derive(Clone)]
struct ProgressState {
    stage: String,
    message: String,
    active: bool,
}

struct AppState {
    engine: Arc<Engine>,
    connection: Mutex<Option<ActiveConnection>>,
    simulator: Mutex<Option<Simulator>>,
    servlet: Mutex<Option<ServletHandle>>,
    token: String,
    status_message: std::sync::Mutex<Option<String>>,
    simulator_enabled: bool,
    progress: std::sync::Mutex<ProgressState>,
    print_progress: bool,
    devices_cache: std::sync::Mutex<Option<Vec<Value>>>,
}

impl AppState {
    fn set_progress(&self, stage: &str, message: &str, active: bool) {
        *self.progress.lock().expect("progress lock") = ProgressState {
            stage: stage.to_owned(),
            message: message.to_owned(),
            active,
        };
        if self.print_progress {
            println!("[{stage}] {message}");
        }
        self.engine.notify();
    }

    fn progress_callback(self: &Arc<Self>) -> Progress {
        let state = self.clone();
        Arc::new(move |stage: &str, message: &str| {
            state.set_progress(stage, message, true);
        })
    }

    fn invalidate_devices(&self) {
        *self.devices_cache.lock().expect("devices cache lock") = None;
    }

    fn redacted_devices(&self) -> Vec<Value> {
        if let Some(cached) = self
            .devices_cache
            .lock()
            .expect("devices cache lock")
            .clone()
        {
            return cached;
        }
        let devices: Vec<Value> = load_store().devices.iter().map(redacted_device).collect();
        *self.devices_cache.lock().expect("devices cache lock") = Some(devices.clone());
        devices
    }
}

fn redacted_device(d: &store::DeviceProfile) -> Value {
    json!({
        "id": d.id,
        "name": d.name,
        "platform": d.platform,
        "host": d.host,
        "has_passphrase": d.passphrase.as_deref().is_some_and(|p| !p.is_empty()),
        "app_id": d.app_id,
        "tizen_duid": d.tizen_duid,
        "tizen_profile": d.tizen_profile,
        "last_used_unix": d.last_used_unix,
    })
}

/// Best-effort store load for read paths (state, connect): a corrupt or
/// unreadable devices file must never take the GUI down.
fn load_store() -> store::Store {
    store::Store::load().unwrap_or_default()
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn platform_name(p: &package::Platform) -> &'static str {
    match p {
        package::Platform::WebOs => "webos",
        package::Platform::Tizen => "tizen",
    }
}

fn package_json(info: &package::PackageInfo) -> Value {
    json!({
        "platform": platform_name(&info.platform),
        "app_id": info.app_id,
        "package_id": info.package_id,
        "title": info.title,
        "version": info.version,
        "file_name": info.file_name,
    })
}

fn decode_base64(data: &str, what: &str) -> Result<Vec<u8>, String> {
    use base64::Engine as _;
    let cleaned: String = data.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(cleaned)
        .map_err(|e| format!("{what} was not valid base64: {e}"))
}

impl AppState {
    fn state_json(
        &self,
        connection: &Option<ActiveConnection>,
        servlet: &Option<ServletHandle>,
    ) -> Value {
        let rules = self.engine.rules.read().expect("rules lock").clone();
        let traffic = self.engine.traffic.lock().expect("traffic lock").clone();
        let interception = self.engine.diagnostics();
        json!({
            // v0.6.4: a handle whose CDP socket died is disconnected, not
            // connected — the Samsung bench showed "connected / live"
            // while capture had silently stopped. `closed` lets the GUI
            // say "connection closed — reconnect" instead of a plain
            // never-connected state.
            "connection": match connection {
                Some(c) if c.handle.is_closed() => json!({
                    "status": "disconnected",
                    "closed": true,
                    "platform": c.platform,
                    "label": c.label,
                    "target_label": self.engine.target_label.read().expect("label lock").clone(),
                    "message": interception.connection_note.clone()
                        .or_else(|| self.status_message.lock().expect("msg lock").clone()),
                }),
                Some(c) => json!({
                    "status": "connected",
                    "closed": false,
                    "platform": c.platform,
                    "label": c.label,
                    "target_label": self.engine.target_label.read().expect("label lock").clone(),
                    "message": self.status_message.lock().expect("msg lock").clone(),
                }),
                None => json!({
                    "status": "disconnected",
                    "closed": false,
                    "platform": null,
                    "label": null,
                    "message": self.status_message.lock().expect("msg lock").clone(),
                }),
            },
            "capabilities": match connection {
                Some(c) => json!({
                    "fetch": c.capabilities.fetch && !interception.legacy,
                    "legacy_network": c.capabilities.legacy_network || interception.legacy,
                    "browser_version": c.capabilities.browser_version,
                    "chrome_major": c.capabilities.chrome_major,
                    "user_agent": c.capabilities.user_agent,
                }),
                None => json!({"fetch": false, "legacy_network": false, "browser_version": null, "chrome_major": null, "user_agent": null}),
            },
            // v0.4.4 interception diagnostics: active mode, verified,
            // patterns, refresh error, event counts, fallback reason.
            "interception": interception,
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
            "devices": self.redacted_devices(),
            "progress": {
                "stage": self.progress.lock().expect("progress lock").stage,
                "message": self.progress.lock().expect("progress lock").message,
                "active": self.progress.lock().expect("progress lock").active,
            },
            "working_dir": store::working_dir().display().to_string(),
            "simulator_enabled": self.simulator_enabled,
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
            "port": 60001,
            "token_required": false,
            "urls": [],
            "routes": routes,
            "log": [],
        }),
    }
}

/// Rules live in the working directory (`~/.cdp-interceptor`, or
/// `CDP_INTERCEPTOR_HOME`) beside `devices.json`, so every launch that
/// shares the tool store sees the same rules. Before v0.5.2 they were
/// kept in the OS config directory (`%APPDATA%` / `~/.config`), which
/// is per Windows account: a server started under one account saved
/// rules another account's launch could not see.
fn rules_file() -> PathBuf {
    store::working_dir().join("rules.json")
}

/// Pre-v0.5.2 location, read once for migration.
fn legacy_rules_file() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .or_else(|| std::env::var_os("APPDATA").map(PathBuf::from))?;
    Some(base.join("cdp-interceptor").join("rules.json"))
}

fn load_rules() -> RuleSet {
    load_rules_from(&rules_file(), legacy_rules_file().as_deref())
}

fn load_rules_from(path: &std::path::Path, legacy: Option<&std::path::Path>) -> RuleSet {
    match std::fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str::<RuleSet>(&text) {
            Ok(set) => return set,
            Err(e) => {
                // Never silently discard a rules file we cannot parse:
                // keep it aside so the next save cannot overwrite it.
                let backup = path.with_extension(format!("json.corrupt-{}", now_unix()));
                eprintln!(
                    "Saved rules '{}' are not valid JSON ({e}); keeping a copy at '{}' and starting from the built-in rules.",
                    path.display(),
                    backup.display()
                );
                let _ = std::fs::rename(path, &backup);
            }
        },
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            eprintln!("Could not read saved rules '{}': {e}", path.display());
        }
        Err(_) => {}
    }
    // One-time migration from the pre-v0.5.2 OS-config location.
    if let Some(legacy) = legacy {
        if legacy != path {
            if let Ok(text) = std::fs::read_to_string(legacy) {
                if let Ok(set) = serde_json::from_str::<RuleSet>(&text) {
                    save_rules_to(path, &set);
                    return set;
                }
            }
        }
    }
    builtin_ruleset()
}

fn save_rules(set: &RuleSet) {
    save_rules_to(&rules_file(), set);
}

/// Atomic save (temp file + rename) so a crash mid-write cannot
/// truncate the only copy of the user's rules.
fn save_rules_to(path: &std::path::Path, set: &RuleSet) {
    let Some(parent) = path.parent() else {
        return;
    };
    if let Err(e) = std::fs::create_dir_all(parent) {
        eprintln!(
            "Could not create working directory '{}': {e}",
            parent.display()
        );
        return;
    }
    let text = match serde_json::to_string_pretty(set) {
        Ok(text) => text,
        Err(e) => {
            eprintln!("Could not serialise rules: {e}");
            return;
        }
    };
    let tmp = parent.join(format!(".rules.json.tmp-{}", std::process::id()));
    if let Err(e) = std::fs::write(&tmp, text).and_then(|()| std::fs::rename(&tmp, path)) {
        let _ = std::fs::remove_file(&tmp);
        eprintln!("Could not save rules to '{}': {e}", path.display());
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
    error_response(StatusCode::UNAUTHORIZED, "unauthorized", "Missing or wrong token. Read the token from session.json in the working directory, or open the GUI from the link printed when CDPInterceptor started.")
}

/// Structured API error: stable machine-readable `error` code plus a
/// human `message`. Agents should branch on `error`/status, not prose.
fn error_response(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({"ok": false, "error": code, "message": message.into()})),
    )
        .into_response()
}

#[derive(Deserialize, Default, Clone)]
#[serde(default)]
struct PackagePayload {
    file_name: String,
    data_base64: String,
}

#[derive(Deserialize, Default, Clone)]
#[serde(default)]
struct ConnectRequest {
    platform: String,
    host: String,
    passphrase: String,
    app_id: String,
    cdp_url: String,
    device_id: Option<String>,
    package: Option<PackagePayload>,
    save_device: Option<bool>,
    #[serde(default)]
    force_reinstall: bool,
    device_name: Option<String>,
    tizen_profile: Option<String>,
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

/// Resolve saved-device fields into a connect request. Returns the saved
/// profile (if any) so callers can preserve its passphrase/duid on save.
fn resolve_saved_device(req: &mut ConnectRequest) -> Result<Option<store::DeviceProfile>, String> {
    let Some(device_id) = req
        .device_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let store = load_store();
    let saved = store
        .get(device_id)
        .cloned()
        .ok_or_else(|| format!("Saved device '{device_id}' was not found."))?;
    if req.platform.trim().is_empty() {
        req.platform = saved.platform.clone();
    }
    if req.host.trim().is_empty() {
        req.host = saved.host.clone();
    }
    if req.passphrase.trim().is_empty() {
        if let Some(pass) = &saved.passphrase {
            req.passphrase = pass.clone();
        }
    }
    if req.app_id.trim().is_empty() {
        if let Some(app_id) = &saved.app_id {
            req.app_id = app_id.clone();
        }
    }
    if req
        .tizen_profile
        .as_deref()
        .is_none_or(|s| s.trim().is_empty())
    {
        req.tizen_profile = saved.tizen_profile.clone();
    }
    if req
        .device_name
        .as_deref()
        .is_none_or(|s| s.trim().is_empty())
    {
        req.device_name = Some(saved.name.clone());
    }
    Ok(Some(saved))
}

/// Persist/update the saved-device entry. Called *before* connecting (so
/// the save checkbox is honoured even when the connect then fails) and
/// again after success (to record DUID/last-used). Best-effort: a store
/// failure never fails the connection itself.
fn save_device_entry(
    state: &AppState,
    req: &ConnectRequest,
    saved: &Option<store::DeviceProfile>,
    platform: &str,
    package_app_id: Option<&str>,
    tizen_duid: Option<String>,
) {
    if req.save_device == Some(false) {
        return;
    }
    if !matches!(platform, "webos" | "tizen" | "chromium") || req.host.trim().is_empty() {
        return;
    }
    let mut store = load_store();
    // Reuse the entry for the same TV instead of piling up duplicates.
    let existing = saved.clone().or_else(|| {
        store
            .devices
            .iter()
            .find(|d| d.platform == platform && d.host == req.host.trim())
            .cloned()
    });
    let name = req
        .device_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| existing.as_ref().map(|d| d.name.clone()))
        .unwrap_or_else(|| {
            format!(
                "{} {}",
                match platform {
                    "webos" => "LG webOS TV",
                    "tizen" => "Samsung Tizen TV",
                    _ => "Chromium",
                },
                req.host.trim()
            )
        });
    let profile = store::DeviceProfile {
        id: existing.as_ref().map(|d| d.id.clone()).unwrap_or_default(),
        name,
        platform: platform.to_owned(),
        host: req.host.trim().to_owned(),
        passphrase: if req.passphrase.trim().is_empty() {
            existing.as_ref().and_then(|d| d.passphrase.clone())
        } else {
            Some(req.passphrase.trim().to_owned())
        },
        app_id: package_app_id
            .map(str::to_owned)
            .or_else(|| {
                let app_id = req.app_id.trim();
                (!app_id.is_empty()).then(|| app_id.to_owned())
            })
            .or_else(|| existing.as_ref().and_then(|d| d.app_id.clone())),
        tizen_duid: tizen_duid.or_else(|| existing.as_ref().and_then(|d| d.tizen_duid.clone())),
        tizen_profile: req
            .tizen_profile
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| existing.as_ref().and_then(|d| d.tizen_profile.clone())),
        last_used_unix: Some(now_unix()),
    };
    let _ = store.upsert(profile);
    let _ = store.save();
    state.invalidate_devices();
}

/// Shared connect flow for the GUI API and the `connect` CLI subcommand.
/// Reports live stages through `state.progress` (checking ->
/// signing/installing -> launching -> connecting -> live).
async fn perform_connect(state: &Arc<AppState>, mut req: ConnectRequest) -> Result<String, String> {
    // Disconnect any previous session first.
    {
        let mut connection = state.connection.lock().await;
        if let Some(old) = connection.take() {
            old.handle.disconnect().await;
        }
    }
    let result = perform_connect_inner(state, &mut req).await;
    match &result {
        Ok(label) => {
            state.set_progress("live", &format!("Connected to {label}."), false);
            *state.status_message.lock().expect("msg lock") =
                Some(format!("Connected to {label}."));
        }
        Err(message) => {
            state.set_progress("error", message, false);
            *state.status_message.lock().expect("msg lock") = Some(message.clone());
        }
    }
    state.engine.notify();
    result
}

async fn perform_connect_inner(
    state: &Arc<AppState>,
    req: &mut ConnectRequest,
) -> Result<String, String> {
    state.set_progress("checking", "Checking the device details…", true);
    let saved = resolve_saved_device(req)?;
    let progress = state.progress_callback();
    let mut package_app_id: Option<String> = None;
    let mut tizen_duid: Option<String> = None;

    // Decode + inspect a package up front so platform mismatches fail fast.
    let package_bytes: Option<(String, Vec<u8>, package::PackageInfo)> = match &req.package {
        Some(payload) if !payload.data_base64.trim().is_empty() => {
            let bytes = decode_base64(&payload.data_base64, "The package")?;
            let info = package::inspect_package_bytes(&payload.file_name, &bytes)
                .map_err(|e| e.to_string())?;
            let pkg_platform = platform_name(&info.platform);
            if !req.platform.trim().is_empty() && req.platform.trim() != pkg_platform {
                return Err(format!(
                    "That package is for {} but the selected device is {}. Pick a matching TV or package.",
                    if pkg_platform == "webos" { "LG webOS (.ipk)" } else { "Samsung Tizen (.wgt)" },
                    req.platform.trim()
                ));
            }
            req.platform = pkg_platform.to_owned();
            package_app_id = Some(info.app_id.clone());
            state.set_progress(
                "checking",
                &format!(
                    "Package {} ({}) looks good.",
                    info.title
                        .as_deref()
                        .filter(|t| !t.is_empty())
                        .unwrap_or(&info.app_id),
                    info.app_id
                ),
                true,
            );
            Some((payload.file_name.clone(), bytes, info))
        }
        _ => None,
    };

    if req.platform.trim().is_empty() && !req.host.trim().is_empty() {
        // Manual IP-only connect (e.g. CLI without --platform): assume webOS,
        // the platform that needs the passphrase the caller supplied.
        req.platform = "webos".to_owned();
    }
    // Honour the save checkbox up front: the device must be remembered
    // even if the connection below fails.
    {
        let platform = req.platform.trim().to_owned();
        save_device_entry(
            state,
            req,
            &saved,
            &platform,
            package_app_id.as_deref(),
            None,
        );
    }
    let (device, platform): (ConnectedDevice, String) = match req.platform.trim() {
        "simulator" => {
            if !state.simulator_enabled {
                return Err(
                    "The simulator is disabled. Start CDPInterceptor with --simulator (or CDP_INTERCEPTOR_SIMULATOR=1) to enable it."
                        .into(),
                );
            }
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
                return Err("Enter the TV's IP address (shown in the Developer Mode app).".into());
            }
            if req.passphrase.trim().is_empty()
                && !cdp_interceptor_device::store::has_cached_webos_key(req.host.trim())
            {
                return Err("Enter the passphrase shown in the Developer Mode app (needed only the first time; afterwards the TV key is cached).".into());
            }
            let host = req.host.trim();
            let pass = req.passphrase.trim();
            let device = if let Some((file_name, bytes, _)) = &package_bytes {
                state.set_progress("installing", "Installing the package on the TV…", true);
                webos::connect_package(host, pass, file_name, bytes, req.force_reinstall, &progress)
                    .await
                    .map_err(|e| e.to_string())?
            } else if !req.app_id.trim().is_empty() {
                state.set_progress("launching", "Launching the app on the TV…", true);
                webos::connect_installed_app(host, pass, req.app_id.trim(), &progress)
                    .await
                    .map_err(|e| e.to_string())?
            } else {
                state.set_progress("connecting", "Connecting to the TV…", true);
                webos::connect_webos(host, pass)
                    .await
                    .map_err(|e| e.to_string())?
            };
            (device, "webos".to_owned())
        }
        "tizen" => {
            if req.host.trim().is_empty() {
                return Err("Enter the TV's IP address.".into());
            }
            let host = req.host.trim();
            let device = if let Some((file_name, bytes, _)) = &package_bytes {
                state.set_progress(
                    "signing",
                    "Signing and installing the package on the TV…",
                    true,
                );
                let profile_name = req
                    .tizen_profile
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let (device, duid) = tizen::connect_package(
                    host,
                    file_name,
                    bytes,
                    profile_name,
                    req.force_reinstall,
                    &progress,
                )
                .await
                .map_err(|e| e.to_string())?;
                tizen_duid = Some(duid);
                device
            } else if !req.app_id.trim().is_empty() {
                state.set_progress("launching", "Launching the app on the TV…", true);
                tizen::connect_installed_app(host, req.app_id.trim(), &progress)
                    .await
                    .map_err(|e| e.to_string())?
            } else {
                state.set_progress("connecting", "Connecting to the TV…", true);
                tizen::connect_tizen(host, None)
                    .await
                    .map_err(|e| e.to_string())?
            };
            (device, "tizen".to_owned())
        }
        "local-browser" => {
            state.set_progress("connecting", "Connecting to the local browser…", true);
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
            state.set_progress("connecting", "Connecting to Chromium…", true);
            if req.cdp_url.trim().starts_with("ws://") || req.cdp_url.trim().starts_with("wss://") {
                let device = ConnectedDevice::new(
                    req.cdp_url.trim().to_owned(),
                    "Chromium (manual CDP URL)".into(),
                    Vec::new(),
                    (),
                );
                (device, "chromium".to_owned())
            } else if req.cdp_url.trim().starts_with("http://") {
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
        "" => return Err("Choose a platform (webOS, Tizen or Chromium) first.".into()),
        other => return Err(format!("Unknown platform '{other}'.")),
    };

    let label = device.label.clone();
    let targets = device.targets.clone();
    *state.engine.target_label.write().expect("label lock") = label.clone();
    let browser_endpoint = if platform == "local-browser" || platform == "chromium" {
        let host = if req.host.trim().is_empty() {
            "127.0.0.1".to_owned()
        } else {
            req.host.trim().to_owned()
        };
        Some((host, req.port.unwrap_or(9222)))
    } else {
        None
    };
    state.set_progress("connecting", "Opening the debugging session…", true);
    let handle = cdp_connect(&device.ws_url, state.engine.clone())
        .await
        .map_err(|e| e.to_string())?;
    let capabilities = handle.capabilities.clone();
    let is_simulator = platform == "simulator";
    *state.connection.lock().await = Some(ActiveConnection {
        handle,
        _device: device,
        platform: platform.clone(),
        label: label.clone(),
        capabilities,
        targets,
        browser_endpoint,
    });
    save_device_entry(
        state,
        req,
        &saved,
        &platform,
        package_app_id.as_deref(),
        tizen_duid,
    );
    if is_simulator {
        if let Some(sim) = state.simulator.lock().await.as_ref() {
            sim.run_app_traffic();
        }
    }
    Ok(label)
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
    match perform_connect(&state, req).await {
        Ok(label) => {
            Json(json!({"ok": true, "message": format!("Connected to {label}.")})).into_response()
        }
        Err(message) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "message": message})),
        )
            .into_response(),
    }
}

// ------------------------------------------------- v0.4 devices/packages

fn bad_request(message: String) -> Response {
    error_response(StatusCode::BAD_REQUEST, "bad_request", message)
}

async fn api_devices_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    Json(json!({
        "ok": true,
        "devices": state.redacted_devices(),
        "working_dir": store::working_dir().display().to_string(),
    }))
    .into_response()
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct DeviceUpsertRequest {
    id: Option<String>,
    name: String,
    platform: String,
    host: String,
    passphrase: Option<String>,
    app_id: Option<String>,
    tizen_profile: Option<String>,
}

async fn api_devices_upsert(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<DeviceUpsertRequest>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let platform = req.platform.trim();
    if !matches!(platform, "webos" | "tizen" | "chromium") {
        return bad_request("Platform must be webos, tizen or chromium.".into());
    }
    if req.host.trim().is_empty() {
        return bad_request("Enter the TV's IP address / host.".into());
    }
    let mut store = match store::Store::load() {
        Ok(store) => store,
        Err(e) => return bad_request(e.to_string()),
    };
    let existing = req
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|id| store.get(id).cloned());
    let profile = store::DeviceProfile {
        id: existing.as_ref().map(|d| d.id.clone()).unwrap_or_default(),
        name: if req.name.trim().is_empty() {
            existing
                .as_ref()
                .map(|d| d.name.clone())
                .unwrap_or_else(|| format!("{platform} {}", req.host.trim()))
        } else {
            req.name.trim().to_owned()
        },
        platform: platform.to_owned(),
        host: req.host.trim().to_owned(),
        // Empty passphrase on edit keeps the stored one.
        passphrase: match req.passphrase.as_deref().map(str::trim) {
            Some(pass) if !pass.is_empty() => Some(pass.to_owned()),
            _ => existing.as_ref().and_then(|d| d.passphrase.clone()),
        },
        app_id: req
            .app_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| existing.as_ref().and_then(|d| d.app_id.clone())),
        tizen_duid: existing.as_ref().and_then(|d| d.tizen_duid.clone()),
        tizen_profile: req
            .tizen_profile
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| existing.as_ref().and_then(|d| d.tizen_profile.clone())),
        last_used_unix: existing.as_ref().and_then(|d| d.last_used_unix),
    };
    let saved = store.upsert(profile);
    let _ = store.save();
    state.invalidate_devices();
    state.engine.notify();
    Json(json!({"ok": true, "device": redacted_device(&saved)})).into_response()
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct DeviceDeleteRequest {
    id: String,
}

async fn api_devices_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<DeviceDeleteRequest>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let mut store = match store::Store::load() {
        Ok(store) => store,
        Err(e) => return bad_request(e.to_string()),
    };
    let deleted = store.delete(req.id.trim());
    let _ = store.save();
    state.invalidate_devices();
    state.engine.notify();
    Json(json!({"ok": true, "deleted": deleted})).into_response()
}

async fn api_package_inspect(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<PackagePayload>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let bytes = match decode_base64(&req.data_base64, "The package") {
        Ok(bytes) => bytes,
        Err(message) => return bad_request(message),
    };
    match package::inspect_package_bytes(&req.file_name, &bytes) {
        Ok(info) => Json(json!({"ok": true, "package": package_json(&info)})).into_response(),
        Err(e) => bad_request(e.to_string()),
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AppsListRequest {
    device_id: Option<String>,
    platform: String,
    host: String,
    passphrase: String,
}

async fn api_apps_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<AppsListRequest>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let mut connect_req = ConnectRequest {
        platform: req.platform,
        host: req.host,
        passphrase: req.passphrase,
        device_id: req.device_id,
        ..Default::default()
    };
    if let Err(message) = resolve_saved_device(&mut connect_req) {
        return bad_request(message);
    }
    if connect_req.host.trim().is_empty() {
        return bad_request("Enter the TV's IP address first.".into());
    }
    let host = connect_req.host.trim();
    let apps = match connect_req.platform.trim() {
        "webos" => {
            if connect_req.passphrase.trim().is_empty() {
                return bad_request("Enter the passphrase shown in the Developer Mode app.".into());
            }
            webos::list_installed_apps(host, connect_req.passphrase.trim()).await
        }
        "tizen" => tizen::list_installed_apps(host).await,
        _ => return bad_request("Installed apps can be listed for webOS and Tizen TVs.".into()),
    };
    match apps {
        Ok(apps) => Json(json!({
            "ok": true,
            "apps": apps.iter().map(|a| json!({
                "id": a.id, "title": a.title, "version": a.version,
            })).collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(e) => bad_request(e.to_string()),
    }
}

async fn api_tizen_profiles_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    Json(json!({"ok": true, "profiles": tizen_sign::list_profiles()})).into_response()
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct TizenProfileImportRequest {
    name: String,
    author_p12_base64: String,
    author_password: String,
    distributor_p12_base64: String,
    distributor_password: String,
}

async fn api_tizen_profiles_import(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<TizenProfileImportRequest>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    if req.name.trim().is_empty() {
        return bad_request("Give the signing profile a name.".into());
    }
    let author = match decode_base64(&req.author_p12_base64, "The author certificate") {
        Ok(bytes) => bytes,
        Err(message) => return bad_request(message),
    };
    let distributor =
        match decode_base64(&req.distributor_p12_base64, "The distributor certificate") {
            Ok(bytes) => bytes,
            Err(message) => return bad_request(message),
        };
    match tizen_sign::import_profile(
        req.name.trim(),
        &author,
        &req.author_password,
        &distributor,
        &req.distributor_password,
    ) {
        Ok(()) => Json(json!({
            "ok": true,
            "message": format!("Signing profile '{}' imported.", req.name.trim()),
            "profiles": tizen_sign::list_profiles(),
        }))
        .into_response(),
        Err(e) => bad_request(e.to_string()),
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct TizenProfileDeleteRequest {
    name: String,
}

async fn api_tizen_profiles_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<TizenProfileDeleteRequest>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let _ = tizen_sign::delete_profile(req.name.trim());
    let profiles = tizen_sign::list_profiles();
    let deleted = !profiles.iter().any(|p| p == req.name.trim());
    Json(json!({"ok": true, "deleted": deleted, "profiles": profiles})).into_response()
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
    state.set_progress("", "", false);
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
        match set.scenarios.iter_mut().find(|s| s.id == req.id) {
            Some(s) => s.enabled = req.enabled,
            None => {
                return error_response(
                    StatusCode::NOT_FOUND,
                    "scenario_not_found",
                    format!("No scenario with id '{}'.", req.id),
                )
            }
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
    if state.engine.resolve_paused(&req.id, req.resolution) {
        Json(json!({"ok": true})).into_response()
    } else {
        error_response(
            StatusCode::NOT_FOUND,
            "paused_not_found",
            format!(
                "No paused request with id '{}' (already resolved or timed out).",
                req.id
            ),
        )
    }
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
    if !state.simulator_enabled {
        return bad_request("The simulator is disabled. Start CDPInterceptor with --simulator (or CDP_INTERCEPTOR_SIMULATOR=1) to enable it.".into());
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

// ------------------------------------------------- v0.6.5 agent API
//
// Additive, agent-facing surface on top of the GUI API: health,
// OpenAPI discovery, paginated/filtered traffic, single-rule upsert.
// Everything stays loopback + token (health excepted: it reveals only
// version/connection status, so agents can probe liveness).

async fn api_health(State(state): State<Arc<AppState>>) -> Response {
    let connection = state.connection.lock().await;
    let (status, platform, label) = match connection.as_ref() {
        Some(c) if c.handle.is_closed() => (
            "disconnected",
            Some(c.platform.clone()),
            Some(c.label.clone()),
        ),
        Some(c) => ("connected", Some(c.platform.clone()), Some(c.label.clone())),
        None => ("disconnected", None, None),
    };
    Json(json!({
        "ok": true,
        "service": "cdp-interceptor",
        "version": env!("CARGO_PKG_VERSION"),
        "api_version": 1,
        "connection": {"status": status, "platform": platform, "label": label},
        "traffic_count": state.engine.traffic.lock().expect("traffic lock").len(),
        "paused_count": state.engine.paused_list().len(),
        "simulator_enabled": state.simulator_enabled,
        "docs": "/api/openapi.json",
    }))
    .into_response()
}

fn openapi_json() -> Value {
    let ok = json!({"description": "OK", "content": {"application/json": {"schema": {"type": "object", "properties": {"ok": {"type": "boolean"}}}}}});
    let err = json!({"description": "Structured error", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}});
    let path = |summary: &str, body: Option<Value>| {
        let mut op = json!({"summary": summary, "responses": {"200": ok.clone(), "400": err.clone(), "401": err.clone(), "404": err.clone()}});
        if let Some(schema) = body {
            op["requestBody"] =
                json!({"required": true, "content": {"application/json": {"schema": schema}}});
        }
        op
    };
    let obj = json!({"type": "object"});
    json!({
        "openapi": "3.1.0",
        "info": {"title": "CDPInterceptor local API", "version": env!("CARGO_PKG_VERSION"),
            "description": "Loopback-only. Auth: X-Token header (or ?token= for WebSocket/downloads). Token discovery: session.json in the working directory (~/.cdp-interceptor), the GUI link printed at startup, or CDP_INTERCEPTOR_TOKEN env. Errors: {ok:false,error:<code>,message:<text>}. Full guide: docs/agent-api.md."},
        "servers": [{"url": "http://127.0.0.1:60000"}],
        "components": {"securitySchemes": {"token": {"type": "apiKey", "in": "header", "name": "X-Token"}},
            "schemas": {"Error": {"type": "object", "properties": {"ok": {"type": "boolean"}, "error": {"type": "string"}, "message": {"type": "string"}}}}},
        "security": [{"token": []}],
        "paths": {
            "/api/health": {"get": path("Liveness + version + connection status (no auth)", None)},
            "/api/openapi.json": {"get": path("This document", None)},
            "/api/state": {"get": path("Full snapshot: connection, capabilities, interception diagnostics, traffic (all, with bodies), rules, scenarios, breakpoints, paused, devices, progress. Large; prefer /api/traffic for polling.", None)},
            "/api/traffic": {"get": path("Paginated/filtered traffic. Query: since_id, limit (default 100, max 1000), host, method, status, q (url substring), include_bodies=true.", None)},
            "/api/traffic/{id}": {"get": path("One traffic entry by numeric id, with bodies.", None)},
            "/api/events": {"get": path("WebSocket: pushes {type:state,state:<full snapshot>} on every change. Auth via ?token=.", None)},
            "/api/connect": {"post": path("Connect: {platform: webos|tizen|chromium|local-browser|simulator, host, passphrase, app_id, device_id, package:{file_name,data_base64}, save_device, force_reinstall, device_name, tizen_profile, cdp_url}. Blocks until connected or failed; progress stages in /api/state.", Some(obj.clone()))},
            "/api/disconnect": {"post": path("Disconnect current session.", Some(obj.clone()))},
            "/api/devices": {"get": path("Saved devices (passphrases redacted).", None), "post": path("Upsert saved device.", Some(obj.clone()))},
            "/api/devices/delete": {"post": path("Delete saved device {id}.", Some(obj.clone()))},
            "/api/package/inspect": {"post": path("Inspect .ipk/.wgt {file_name,data_base64} -> app_id/title/version/platform.", Some(obj.clone()))},
            "/api/apps/list": {"post": path("List installed apps {platform,host,...}.", Some(obj.clone()))},
            "/api/tizen/profiles": {"get": path("List imported Tizen signing profiles (no secrets).", None)},
            "/api/tizen/profiles/import": {"post": path("Import author+distributor .p12 profile (base64 + passwords; human step).", Some(obj.clone()))},
            "/api/tizen/profiles/delete": {"post": path("Delete signing profile {name}.", Some(obj.clone()))},
            "/api/rules": {"get": path("List rules + scenarios + rule_stats.", None), "post": path("Replace ALL rules {rules:[...]} (GUI semantics; prefer upsert).", Some(obj.clone()))},
            "/api/rules/upsert": {"post": path("Create/update ONE rule {rule:{...}}; validates; returns rule + inactive_reason if scenario off.", Some(obj.clone()))},
            "/api/rules/delete": {"post": path("Delete one rule {id}.", Some(obj.clone()))},
            "/api/rules/test": {"post": path("Explain draft rule vs captured request.", Some(obj.clone()))},
            "/api/rules/reset-counters": {"post": path("Reset hit/seen/intercepted counters.", Some(obj.clone()))},
            "/api/scenarios/toggle": {"post": path("Toggle scenario {id,enabled}; 404 if unknown.", Some(obj.clone()))},
            "/api/breakpoints": {"get": path("Current breakpoint settings.", None), "post": path("Set breakpoints {pause_request,pause_response,...}.", Some(obj.clone()))},
            "/api/paused/resolve": {"post": path("Resolve paused request {id, kind: continue|fail|fulfill, ...}; 404 if gone.", Some(obj.clone()))},
            "/api/traffic/clear": {"post": path("Clear captured traffic.", Some(obj.clone()))},
            "/api/traffic/annotate": {"post": path("Mark/note a traffic entry.", Some(obj.clone()))},
            "/api/export/har": {"get": path("Export traffic as HAR 1.2.", None)},
            "/api/import/har": {"post": path("Import HAR as traffic.", Some(obj.clone()))},
            "/api/export/rules": {"get": path("Export rules+scenarios JSON (schema: docs/rules.schema.json).", None)},
            "/api/import/rules": {"post": path("Import rules+scenarios JSON (scripts forced off).", Some(obj.clone()))},
            "/api/session/export": {"get": path("Export session (traffic+rules).", None)},
            "/api/session/import": {"post": path("Import session.", Some(obj.clone()))},
            "/api/replay": {"post": path("Replay a captured request.", Some(obj.clone()))},
            "/api/compose": {"post": path("Compose/send a request.", Some(obj.clone()))},
            "/api/filter/test": {"post": path("Test flow-filter expression against traffic.", Some(obj.clone()))},
            "/api/regex/test": {"post": path("Test regex.", Some(obj.clone()))},
            "/api/validate-schema": {"post": path("Validate JSON against schema.", Some(obj.clone()))},
            "/api/viewers": {"post": path("Form/multipart/cookie/GraphQL/hex views of a traffic entry.", Some(obj.clone()))},
            "/api/export/snippets": {"post": path("Export request as code snippets.", Some(obj.clone()))},
            "/api/tools": {"post": path("Set tool settings (throttling etc.).", Some(obj.clone()))},
            "/api/servlet": {"post": path("Start/stop mock API servlet.", Some(obj.clone()))},
            "/api/browsers": {"get": path("Detected local browsers.", None)},
            "/api/targets": {"get": path("CDP targets of connected browser.", None)},
            "/api/browser/command": {"post": path("Browser control command.", Some(obj.clone()))},
            "/api/simulator/run": {"post": path("Re-run simulator traffic (debug builds only).", Some(obj.clone()))}
        }
    })
}

async fn api_openapi(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    Json(openapi_json()).into_response()
}

fn traffic_summary(e: &TrafficEntry, include_bodies: bool) -> Value {
    let mut v = json!({
        "id": e.id, "started_at": e.started_at, "method": e.method, "url": e.url,
        "host": e.host, "path": e.path, "status": e.status,
        "resource_type": e.resource_type, "duration_ms": e.duration_ms,
        "matched_rule": e.matched_rule, "action_taken": e.action_taken,
        "stage_badges": e.stage_badges, "error": e.error,
        "marked": e.marked, "note": e.note, "websocket": e.websocket,
        "request_headers": e.request_headers, "response_headers": e.response_headers,
        "has_request_body": e.request_body.is_some(),
        "has_response_body": e.response_body.is_some(),
    });
    if include_bodies {
        v["request_body"] = json!(e.request_body);
        v["response_body"] = json!(e.response_body);
        v["original_response_body"] = json!(e.original_response_body);
    }
    v
}

async fn api_traffic_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let since_id: u64 = query
        .get("since_id")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let limit: usize = query
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(100)
        .clamp(1, 1000);
    let include_bodies = query
        .get("include_bodies")
        .is_some_and(|v| v == "true" || v == "1");
    let host = query.get("host").map(|v| v.to_lowercase());
    let method = query.get("method").map(|v| v.to_uppercase());
    let status: Option<u16> = query.get("status").and_then(|v| v.parse().ok());
    let q = query.get("q").map(|v| v.to_lowercase());
    let traffic = state.engine.traffic.lock().expect("traffic lock").clone();
    let total = traffic.len();
    let filtered: Vec<&TrafficEntry> = traffic
        .iter()
        .filter(|e| {
            e.id > since_id
                && host
                    .as_ref()
                    .is_none_or(|h| e.host.to_lowercase().contains(h))
                && method.as_ref().is_none_or(|m| &e.method == m)
                && status.is_none_or(|s| e.status == Some(s))
                && q.as_ref()
                    .is_none_or(|needle| e.url.to_lowercase().contains(needle))
        })
        .collect();
    let page: Vec<Value> = filtered
        .iter()
        .take(limit)
        .map(|e| traffic_summary(e, include_bodies))
        .collect();
    let next_since_id = page
        .last()
        .and_then(|v| v["id"].as_u64())
        .unwrap_or(since_id);
    Json(json!({
        "ok": true, "total": total, "matched": filtered.len(),
        "returned": page.len(), "next_since_id": next_since_id,
        "traffic": page,
    }))
    .into_response()
}

async fn api_traffic_one(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    axum::extract::Path(id): axum::extract::Path<u64>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let traffic = state.engine.traffic.lock().expect("traffic lock").clone();
    match traffic.iter().find(|e| e.id == id) {
        Some(e) => Json(json!({"ok": true, "entry": traffic_summary(e, true)})).into_response(),
        None => error_response(
            StatusCode::NOT_FOUND,
            "traffic_not_found",
            format!("No traffic entry with id {id}."),
        ),
    }
}

async fn api_rules_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    let set = state.engine.rules.read().expect("rules lock").clone();
    Json(
        json!({"ok": true, "rules": set.rules, "scenarios": set.scenarios,
        "rule_stats": state.engine.rule_stats(),
        "interception": state.engine.diagnostics()}),
    )
    .into_response()
}

#[derive(Deserialize)]
struct RuleUpsertRequest {
    rule: Rule,
}

async fn api_rules_upsert(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(mut req): Json<RuleUpsertRequest>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    if req.rule.id.trim().is_empty() {
        req.rule.id = format!("rule-{}", now_unix());
    }
    // Scripts never auto-run from an API upsert; human re-enables in GUI.
    let script_was_enabled = req.rule.script_enabled;
    if script_was_enabled {
        req.rule.script_enabled = false;
    }
    let inactive_reason = {
        let mut set = state.engine.rules.write().expect("rules lock");
        let probe = RuleSet {
            version: set.version,
            rules: vec![req.rule.clone()],
            scenarios: set.scenarios.clone(),
        };
        let problems = probe.validate();
        if !problems.is_empty() {
            return error_response(StatusCode::BAD_REQUEST, "invalid_rule", problems.join("\n"));
        }
        let inactive = req.rule.scenario_id.as_ref().and_then(|sid| {
            set.scenarios
                .iter()
                .find(|s| &s.id == sid && !s.enabled)
                .map(|s| format!("scenario '{}' is OFF, rule inactive until enabled", s.name))
        });
        match set.rules.iter_mut().find(|r| r.id == req.rule.id) {
            Some(existing) => *existing = req.rule.clone(),
            None => set.rules.push(req.rule.clone()),
        }
        save_rules(&set);
        inactive
    };
    refresh(&state).await;
    Json(
        json!({"ok": true, "rule": req.rule, "inactive_reason": inactive_reason,
        "script_disabled": script_was_enabled}),
    )
    .into_response()
}

#[derive(Deserialize)]
struct RuleDeleteRequest {
    id: String,
}

async fn api_rules_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<RuleDeleteRequest>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    {
        let mut set = state.engine.rules.write().expect("rules lock");
        let before = set.rules.len();
        set.rules.retain(|r| r.id != req.id);
        if set.rules.len() == before {
            return error_response(
                StatusCode::NOT_FOUND,
                "rule_not_found",
                format!("No rule with id '{}'.", req.id),
            );
        }
        save_rules(&set);
    }
    refresh(&state).await;
    Json(json!({"ok": true})).into_response()
}

async fn api_breakpoints_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !authorized(&state, &headers, &query) {
        return unauthorized();
    }
    Json(json!({"ok": true,
        "breakpoints": *state.engine.breakpoints.read().expect("bp lock"),
        "paused": state.engine.paused_list()}))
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
        .route("/api/health", get(api_health))
        .route("/api/openapi.json", get(api_openapi))
        .route("/api/state", get(api_state))
        .route("/api/traffic", get(api_traffic_list))
        .route("/api/traffic/{id}", get(api_traffic_one))
        .route("/api/connect", post(api_connect))
        .route(
            "/api/devices",
            get(api_devices_list).post(api_devices_upsert),
        )
        .route("/api/devices/delete", post(api_devices_delete))
        .route("/api/package/inspect", post(api_package_inspect))
        .route("/api/apps/list", post(api_apps_list))
        .route("/api/tizen/profiles", get(api_tizen_profiles_list))
        .route(
            "/api/tizen/profiles/import",
            post(api_tizen_profiles_import),
        )
        .route(
            "/api/tizen/profiles/delete",
            post(api_tizen_profiles_delete),
        )
        .route("/api/disconnect", post(api_disconnect))
        .route("/api/rules", get(api_rules_list).post(api_rules))
        .route("/api/rules/upsert", post(api_rules_upsert))
        .route("/api/rules/delete", post(api_rules_delete))
        .route("/api/scenarios/toggle", post(api_scenario_toggle))
        .route(
            "/api/breakpoints",
            get(api_breakpoints_get).post(api_breakpoints),
        )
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
        // App packages (.ipk/.wgt) arrive base64-encoded and can be big.
        .layer(DefaultBodyLimit::max(512 * 1024 * 1024))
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

async fn serve(port: u16, no_open: bool, simulator: bool, preconnect: Option<ConnectRequest>) {
    serve_quiet(port, no_open, simulator, preconnect, false).await
}

async fn serve_quiet(
    port: u16,
    no_open: bool,
    simulator: bool,
    preconnect: Option<ConnectRequest>,
    quiet: bool,
) {
    let state = Arc::new(AppState {
        engine: Engine::new(load_rules()),
        connection: Mutex::new(None),
        simulator: Mutex::new(None),
        servlet: Mutex::new(None),
        token: std::env::var("CDP_INTERCEPTOR_TOKEN")
            .ok()
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(make_token),
        status_message: std::sync::Mutex::new(None),
        simulator_enabled: simulator,
        progress: std::sync::Mutex::new(ProgressState {
            stage: String::new(),
            message: String::new(),
            active: false,
        }),
        print_progress: preconnect.is_some(),
        devices_cache: std::sync::Mutex::new(None),
    });
    if let Some(req) = preconnect {
        match perform_connect(&state, req).await {
            Ok(label) => println!("Connected to {label}."),
            Err(message) => {
                eprintln!("Could not connect: {message}");
                eprintln!("The GUI will still open so you can fix the details there.");
            }
        }
    }
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind GUI port");
    let actual_port = listener.local_addr().expect("local addr").port();
    let url = format!("http://127.0.0.1:{actual_port}/?token={}", state.token);
    // Agent discovery: session.json in the working directory (same
    // trust boundary as devices.json/rules.json; loopback only).
    {
        let dir = store::working_dir();
        let _ = std::fs::create_dir_all(&dir);
        let session = json!({
            "service": "cdp-interceptor", "version": env!("CARGO_PKG_VERSION"),
            "port": actual_port, "url": format!("http://127.0.0.1:{actual_port}/"),
            "token": state.token, "pid": std::process::id(),
            "started_unix": now_unix(), "health": "/api/health", "openapi": "/api/openapi.json",
        });
        let _ = std::fs::write(dir.join("session.json"), session.to_string());
    }
    if quiet {
        // MCP --start: stdout belongs to JSON-RPC; log to stderr.
        eprintln!(
            "CDPInterceptor GUI server running on http://127.0.0.1:{actual_port}/ (MCP mode)"
        );
    } else {
        println!("CDPInterceptor is running.");
        println!("Open the GUI: {url}");
        println!("Press Ctrl+C to stop. The GUI only listens on this computer (127.0.0.1).");
    }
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
                eprintln!(
                    "Headless mode needs --cdp-url (or --simulator for the built-in simulator)."
                );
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
    let simulator = simulator_enabled(cli.simulator);
    match cli.command {
        None => serve(60000, false, simulator, None).await,
        Some(Command::Serve { port, no_open }) => serve(port, no_open, simulator, None).await,
        Some(Command::Connect {
            host,
            platform,
            passphrase,
            package,
            app_id,
            device,
            name,
            tizen_profile,
            no_save,
            force_reinstall,
            port,
            no_open,
        }) => {
            // Resolve --device by saved name or id.
            let device_id = device.as_ref().map(|wanted| {
                let store = load_store();
                store
                    .devices
                    .iter()
                    .find(|d| &d.id == wanted || d.name.eq_ignore_ascii_case(wanted))
                    .map(|d| d.id.clone())
                    .unwrap_or_else(|| wanted.clone())
            });
            let package = match package {
                Some(path) => {
                    let file_name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "package".into());
                    match std::fs::read(&path) {
                        Ok(bytes) => {
                            use base64::Engine as _;
                            Some(PackagePayload {
                                file_name,
                                data_base64: base64::engine::general_purpose::STANDARD
                                    .encode(bytes),
                            })
                        }
                        Err(e) => {
                            eprintln!("Could not read {}: {e}", path.display());
                            std::process::exit(2);
                        }
                    }
                }
                None => None,
            };
            let req = ConnectRequest {
                platform: platform.unwrap_or_default(),
                host: host.unwrap_or_default(),
                passphrase: passphrase.unwrap_or_default(),
                app_id: app_id.unwrap_or_default(),
                device_id,
                package,
                save_device: Some(!no_save),
                force_reinstall,
                device_name: name,
                tizen_profile,
                ..Default::default()
            };
            serve(port, no_open, simulator, Some(req)).await;
        }
        Some(Command::Devices) => {
            let store = load_store();
            if store.devices.is_empty() {
                println!("No saved devices yet. Connect to a TV once and it will be saved here.");
                println!("Working directory: {}", store::working_dir().display());
                return;
            }
            for d in &store.devices {
                println!(
                    "{}\t{}\t{}\t{}\tapp={}\tlast_used={}",
                    d.name,
                    d.platform,
                    d.host,
                    d.id,
                    d.app_id.as_deref().unwrap_or("-"),
                    d.last_used_unix
                        .map(|t| t.to_string())
                        .unwrap_or_else(|| "-".into())
                );
            }
            println!("Working directory: {}", store::working_dir().display());
        }
        Some(Command::InspectPackage { path }) => {
            let file_name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "package".into());
            let bytes = match std::fs::read(&path) {
                Ok(bytes) => bytes,
                Err(e) => {
                    eprintln!("Could not read {}: {e}", path.display());
                    std::process::exit(2);
                }
            };
            match package::inspect_package_bytes(&file_name, &bytes) {
                Ok(info) => {
                    println!("platform:   {}", platform_name(&info.platform));
                    println!("app_id:     {}", info.app_id);
                    println!("package_id: {}", info.package_id.as_deref().unwrap_or("-"));
                    println!("title:      {}", info.title.as_deref().unwrap_or("-"));
                    println!("version:    {}", info.version.as_deref().unwrap_or("-"));
                    println!("file_name:  {}", info.file_name);
                }
                Err(e) => {
                    eprintln!("Could not inspect {}: {e}", path.display());
                    std::process::exit(1);
                }
            }
        }
        Some(Command::Headless {
            cdp_url,
            rules,
            duration,
        }) => {
            std::process::exit(headless(cdp_url, simulator, rules, duration).await);
        }
        Some(Command::Mcp { start, port }) => {
            if start {
                // GUI server in-process, quietly: stdout is JSON-RPC.
                tokio::spawn(serve_quiet(port, true, simulator, None, true));
                // Wait until session.json points at a live server.
                for _ in 0..100 {
                    if reqwest::get(format!("http://127.0.0.1:{port}/api/health"))
                        .await
                        .is_ok_and(|r| r.status().is_success())
                    {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
            mcp::run().await;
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

#[cfg(test)]
mod agent_api_tests {
    use super::*;

    #[test]
    fn openapi_covers_agent_surface() {
        let doc = openapi_json();
        assert_eq!(doc["openapi"], "3.1.0");
        for p in [
            "/api/health",
            "/api/traffic",
            "/api/rules/upsert",
            "/api/connect",
            "/api/paused/resolve",
            "/api/export/har",
        ] {
            assert!(doc["paths"].get(p).is_some(), "missing {p}");
        }
    }
}

#[cfg(test)]
mod rules_persistence_tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "cdp-interceptor-rules-test-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn rules_round_trip_through_working_dir_file() {
        let dir = temp_dir("round-trip");
        let path = dir.join("rules.json");
        let mut set = builtin_ruleset();
        set.rules.clear();
        save_rules_to(&path, &set);
        let loaded = load_rules_from(&path, None);
        assert_eq!(loaded.rules.len(), 0);
        assert_eq!(loaded.scenarios.len(), set.scenarios.len());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_rules_migrate_once() {
        let dir = temp_dir("legacy");
        let legacy = dir.join("legacy").join("rules.json");
        let path = dir.join("home").join("rules.json");
        let mut set = builtin_ruleset();
        set.rules.clear();
        save_rules_to(&legacy, &set);
        let loaded = load_rules_from(&path, Some(&legacy));
        assert_eq!(loaded.rules.len(), 0);
        assert!(path.exists(), "migration writes the new location");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_rules_are_kept_aside_not_overwritten() {
        let dir = temp_dir("corrupt");
        let path = dir.join("rules.json");
        std::fs::write(&path, "{not json").expect("write corrupt");
        let loaded = load_rules_from(&path, None);
        assert_eq!(loaded.rules.len(), builtin_ruleset().rules.len());
        assert!(!path.exists(), "corrupt file moved aside");
        let kept: Vec<_> = std::fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(kept.len(), 1, "corrupt copy preserved");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
