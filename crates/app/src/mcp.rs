//! MCP (Model Context Protocol) server over stdio — v0.7.0.
//!
//! `cdp-interceptor mcp` speaks JSON-RPC 2.0 on stdin/stdout so AI
//! agents can drive the tool through a small, ergonomic tool surface
//! instead of the full 44-path HTTP API. It is a thin client of the
//! running GUI server: discovery and auth reuse `session.json` in the
//! working directory (same trust boundary as the agent API — loopback
//! only, per-run token). With `--start` it first launches the GUI
//! server in-process (quietly; stdout belongs to JSON-RPC).
//!
//! No new dependencies: serde_json + reqwest (already in the binary)
//! and a hand-rolled JSON-RPC loop. Protocol versions negotiated:
//! 2025-06-18, 2025-03-26, 2024-11-05.

use cdp_interceptor_device::store;
use serde_json::{json, Value};
use std::io::{BufRead, Write};

const SUPPORTED_PROTOCOLS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];

#[derive(Clone)]
struct ServerInfo {
    base: String,
    token: String,
}

/// Discover the running GUI server. Env overrides win
/// (`CDP_INTERCEPTOR_URL` / `CDP_INTERCEPTOR_TOKEN`); otherwise read
/// `session.json` fresh on every call so a restarted server (new
/// token/port) is picked up without restarting the MCP process.
fn discover() -> Result<ServerInfo, String> {
    if let Ok(url) = std::env::var("CDP_INTERCEPTOR_URL") {
        if !url.trim().is_empty() {
            return Ok(ServerInfo {
                base: url.trim_end_matches('/').to_owned(),
                token: std::env::var("CDP_INTERCEPTOR_TOKEN").unwrap_or_default(),
            });
        }
    }
    let path = store::working_dir().join("session.json");
    let text = std::fs::read_to_string(&path).map_err(|_| {
        format!(
            "CDPInterceptor server not found (no {}). Start it with \
             `cdp-interceptor serve --no-open`, or launch this MCP server \
             with `--start` to run the GUI server in-process.",
            path.display()
        )
    })?;
    let session: Value =
        serde_json::from_str(&text).map_err(|e| format!("session.json is not valid JSON: {e}"))?;
    let port = session["port"]
        .as_u64()
        .ok_or("session.json has no port; restart CDPInterceptor")?;
    let token = session["token"].as_str().unwrap_or_default().to_owned();
    Ok(ServerInfo {
        base: format!("http://127.0.0.1:{port}"),
        token,
    })
}

struct Client {
    http: reqwest::Client,
}

impl Client {
    fn new() -> Self {
        Client {
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(600))
                .build()
                .expect("http client"),
        }
    }

    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, ToolError> {
        let info = discover().map_err(|m| ToolError::new("server_not_running", m))?;
        let url = format!("{}{}", info.base, path);
        let mut req = self.http.request(method, &url);
        if !info.token.is_empty() {
            req = req.header("X-Token", &info.token);
        }
        if let Some(body) = body {
            req = req
                .header("Content-Type", "application/json")
                .body(body.to_string());
        }
        let resp = req.send().await.map_err(|e| {
            ToolError::new(
                "server_unreachable",
                format!(
                    "Could not reach CDPInterceptor at {} ({e}). Is `cdp-interceptor serve` \
                     still running? session.json may be stale after a restart.",
                    info.base
                ),
            )
        })?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        let value: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({"raw": text}));
        if status.is_success() {
            Ok(value)
        } else {
            let code = value["error"].as_str().unwrap_or("http_error").to_owned();
            let message = value["message"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| format!("HTTP {status}: {text}"));
            Err(ToolError::new(&code, message))
        }
    }

    async fn get(&self, path: &str) -> Result<Value, ToolError> {
        self.call(reqwest::Method::GET, path, None).await
    }

    async fn post(&self, path: &str, body: Value) -> Result<Value, ToolError> {
        self.call(reqwest::Method::POST, path, Some(body)).await
    }
}

#[derive(Debug)]
struct ToolError {
    code: String,
    message: String,
}

impl ToolError {
    fn new(code: &str, message: impl Into<String>) -> Self {
        ToolError {
            code: code.to_owned(),
            message: message.into(),
        }
    }
}

fn arg_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// Trim the full /api/state snapshot to an agent-sized summary: no
/// traffic bodies, no presets, counts instead of lists where a
/// dedicated tool exists.
fn summarise_state(state: &Value) -> Value {
    let traffic = state["traffic"].as_array().cloned().unwrap_or_default();
    let recent: Vec<Value> = traffic
        .iter()
        .rev()
        .take(10)
        .map(|e| {
            json!({
                "id": e["id"], "method": e["method"], "url": e["url"],
                "status": e["status"], "matched_rule": e["matched_rule"],
                "action_taken": e["action_taken"], "error": e["error"],
            })
        })
        .collect();
    json!({
        "connection": state["connection"],
        "capabilities": state["capabilities"],
        "interception": state["interception"],
        "progress": state["progress"],
        "traffic_count": traffic.len(),
        "recent_traffic": recent,
        "rules": state["rules"].as_array().map(|r| r.iter().map(|rule| json!({
            "id": rule["id"], "name": rule["name"], "enabled": rule["enabled"],
            "scenario_id": rule["scenario_id"],
        })).collect::<Vec<_>>()).unwrap_or_default(),
        "scenarios": state["scenarios"],
        "breakpoints": state["breakpoints"],
        "paused_count": state["paused"].as_array().map(|p| p.len()).unwrap_or(0),
        "devices": state["devices"],
        "simulator_enabled": state["simulator_enabled"],
        "working_dir": state["working_dir"],
    })
}

async fn call_tool(client: &Client, name: &str, args: &Value) -> Result<Value, ToolError> {
    match name {
        "health" => client.get("/api/health").await,
        "state_summary" => {
            let state = client.get("/api/state").await?;
            Ok(summarise_state(&state))
        }
        "diagnostics" => {
            let state = client.get("/api/state").await?;
            Ok(json!({
                "connection": state["connection"],
                "capabilities": state["capabilities"],
                "interception": state["interception"],
                "progress": state["progress"],
                "breakpoints": state["breakpoints"],
                "paused": state["paused"],
                "rule_stats": state["rule_stats"],
                "simulator_enabled": state["simulator_enabled"],
                "working_dir": state["working_dir"],
            }))
        }
        "list_devices" => client.get("/api/devices").await,
        "connect_device" => {
            // Pass the agent's fields straight to /api/connect; the
            // server resolves saved-device fields and validates.
            let mut body = json!({});
            for key in [
                "device_id",
                "platform",
                "host",
                "passphrase",
                "app_id",
                "cdp_url",
                "device_name",
                "tizen_profile",
                "save_device",
                "force_reinstall",
            ] {
                if let Some(v) = args.get(key) {
                    if !v.is_null() {
                        body[key] = v.clone();
                    }
                }
            }
            if body.as_object().is_some_and(|o| o.is_empty()) {
                return Err(ToolError::new(
                    "invalid_params",
                    "connect_device needs device_id (saved TV) or platform+host \
                     (platform: webos|tizen|chromium|local-browser|simulator).",
                ));
            }
            client.post("/api/connect", body).await
        }
        "connect_package" => {
            let mut body = json!({});
            for key in [
                "device_id",
                "platform",
                "host",
                "passphrase",
                "device_name",
                "tizen_profile",
                "save_device",
                "force_reinstall",
            ] {
                if let Some(v) = args.get(key) {
                    if !v.is_null() {
                        body[key] = v.clone();
                    }
                }
            }
            // Same-machine agents pass a path; remote-shaped callers may
            // pass base64. Path wins when both are present.
            if let Some(path) = arg_str(args, "package_path") {
                let bytes = std::fs::read(path).map_err(|e| {
                    ToolError::new("package_unreadable", format!("Could not read {path}: {e}"))
                })?;
                use base64::Engine as _;
                let file_name = std::path::Path::new(path)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "package".into());
                body["package"] = json!({
                    "file_name": file_name,
                    "data_base64": base64::engine::general_purpose::STANDARD.encode(bytes),
                });
            } else if let Some(pkg) = args.get("package") {
                body["package"] = pkg.clone();
            } else {
                return Err(ToolError::new(
                    "invalid_params",
                    "connect_package needs package_path (local .ipk/.wgt) or \
                     package {file_name, data_base64}.",
                ));
            }
            client.post("/api/connect", body).await
        }
        "disconnect" => client.post("/api/disconnect", json!({})).await,
        "traffic_query" => {
            let mut query: Vec<String> = Vec::new();
            for key in ["since_id", "limit", "host", "method", "status", "q"] {
                if let Some(v) = args.get(key) {
                    if v.is_null() {
                        continue;
                    }
                    let raw = match v {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    query.push(format!("{key}={}", urlencoding(&raw)));
                }
            }
            if args["include_bodies"].as_bool() == Some(true) {
                query.push("include_bodies=true".into());
            }
            let path = if query.is_empty() {
                "/api/traffic".to_owned()
            } else {
                format!("/api/traffic?{}", query.join("&"))
            };
            client.get(&path).await
        }
        "traffic_get" => {
            let id = args["id"]
                .as_u64()
                .ok_or_else(|| ToolError::new("invalid_params", "traffic_get needs numeric id"))?;
            client.get(&format!("/api/traffic/{id}")).await
        }
        "traffic_clear" => client.post("/api/traffic/clear", json!({})).await,
        "rules_list" => client.get("/api/rules").await,
        "rule_upsert" => {
            let rule = args.get("rule").cloned().ok_or_else(|| {
                ToolError::new(
                    "invalid_params",
                    "rule_upsert needs {rule: {...}}; schema: docs/rules.schema.json",
                )
            })?;
            client
                .post("/api/rules/upsert", json!({ "rule": rule }))
                .await
        }
        "rule_delete" => {
            let id = arg_str(args, "id")
                .ok_or_else(|| ToolError::new("invalid_params", "rule_delete needs id"))?;
            client.post("/api/rules/delete", json!({ "id": id })).await
        }
        "scenario_toggle" => {
            let id = arg_str(args, "id")
                .ok_or_else(|| ToolError::new("invalid_params", "scenario_toggle needs id"))?;
            let enabled = args["enabled"].as_bool().ok_or_else(|| {
                ToolError::new("invalid_params", "scenario_toggle needs enabled (bool)")
            })?;
            client
                .post(
                    "/api/scenarios/toggle",
                    json!({ "id": id, "enabled": enabled }),
                )
                .await
        }
        "breakpoints_get" => client.get("/api/breakpoints").await,
        "breakpoints_set" => {
            let body = json!({
                "request": args["request"].as_bool().unwrap_or(false),
                "response": args["response"].as_bool().unwrap_or(false),
            });
            client.post("/api/breakpoints", body).await
        }
        "paused_list" => {
            let state = client.get("/api/state").await?;
            Ok(json!({ "paused": state["paused"] }))
        }
        "paused_resolve" => {
            if arg_str(args, "id").is_none() || arg_str(args, "kind").is_none() {
                return Err(ToolError::new(
                    "invalid_params",
                    "paused_resolve needs id and kind (continue|fail|fulfill)",
                ));
            }
            client.post("/api/paused/resolve", args.clone()).await
        }
        "export_har" => {
            let har = client.get("/api/export/har").await?;
            let entries = har["log"]["entries"]
                .as_array()
                .map(|e| e.len())
                .unwrap_or(0);
            if let Some(path) = arg_str(args, "path") {
                let text = serde_json::to_string_pretty(&har).unwrap_or_default();
                std::fs::write(path, &text).map_err(|e| {
                    ToolError::new("export_failed", format!("Could not write {path}: {e}"))
                })?;
                Ok(json!({ "ok": true, "path": path, "entries": entries, "bytes": text.len() }))
            } else {
                // Inline only when small; HAR with bodies grows fast and
                // would flood the agent's context.
                let text = har.to_string();
                if text.len() <= 200_000 {
                    Ok(json!({ "ok": true, "entries": entries, "har": har }))
                } else {
                    Ok(json!({
                        "ok": true, "entries": entries, "bytes": text.len(),
                        "note": "HAR too large to return inline; call export_har with a path to write it to disk.",
                    }))
                }
            }
        }
        other => Err(ToolError::new(
            "unknown_tool",
            format!("No tool named '{other}'. Call tools/list."),
        )),
    }
}

fn urlencoding(raw: &str) -> String {
    let mut out = String::new();
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn schema(properties: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false,
    })
}

fn tool(
    name: &str,
    description: &str,
    input_schema: Value,
    read_only: bool,
    destructive: bool,
) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema,
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
            "idempotentHint": read_only,
            "openWorldHint": false,
        },
    })
}

fn tools_list() -> Value {
    let empty = schema(json!({}), &[]);
    let str_prop = |desc: &str| json!({ "type": "string", "description": desc });
    let bool_prop = |desc: &str| json!({ "type": "boolean", "description": desc });
    json!([
        tool("health", "Liveness, version and connection status of the CDPInterceptor server.", empty.clone(), true, false),
        tool("state_summary", "Compact snapshot: connection, interception mode/diagnostics, traffic count + 10 most recent, rules, scenarios, breakpoints, paused count, saved devices. Start here.", empty.clone(), true, false),
        tool("diagnostics", "Interception diagnostics: mode (fetch/legacy/none), capabilities, progress stage, breakpoint settings, paused requests, per-rule hit/seen/intercepted counters.", empty.clone(), true, false),
        tool("list_devices", "Saved TVs/browsers (passphrases redacted). Use device_id with connect_device.", empty.clone(), true, false),
        tool("connect_device", "Connect to a saved device (device_id) or a TV by platform+host (webos|tizen|chromium|local-browser|simulator). Blocks until connected/failed; package install can take a while. webOS first connect needs the Developer Mode passphrase (ask the human; afterwards the key is cached).",
            schema(json!({
                "device_id": str_prop("Saved device id from list_devices"),
                "platform": str_prop("webos | tizen | chromium | local-browser | simulator"),
                "host": str_prop("TV IP/host (not needed with device_id)"),
                "passphrase": str_prop("webOS Developer Mode passphrase, first connect only"),
                "app_id": str_prop("Installed app id to launch"),
                "cdp_url": str_prop("Direct CDP WebSocket URL (chromium)"),
                "device_name": str_prop("Name to save this device under"),
                "tizen_profile": str_prop("Imported Tizen signing profile name"),
                "save_device": bool_prop("Save/update saved-device entry (default true)"),
                "force_reinstall": bool_prop("Always reinstall package"),
            }), &[]), false, false),
        tool("connect_package", "Package-first flow: inspect .ipk/.wgt, install if needed (Tizen: re-sign with imported profile + device DUID), launch, attach CDP. Identify the TV with device_id or platform+host. Tizen profile import is a human step in the GUI (Settings) — if signing fails for a missing profile, ask the human.",
            schema(json!({
                "package_path": str_prop("Local path to .ipk (webOS) or .wgt (Tizen) on this machine"),
                "package": { "type": "object", "description": "Alternative to package_path: {file_name, data_base64}",
                    "properties": { "file_name": {"type":"string"}, "data_base64": {"type":"string"} },
                    "required": ["file_name", "data_base64"] },
                "device_id": str_prop("Saved device id"),
                "platform": str_prop("webos | tizen (inferred from package when omitted)"),
                "host": str_prop("TV IP/host"),
                "passphrase": str_prop("webOS passphrase, first connect only"),
                "device_name": str_prop("Name to save this device under"),
                "tizen_profile": str_prop("Imported Tizen signing profile name"),
                "save_device": bool_prop("Save/update saved-device entry (default true)"),
                "force_reinstall": bool_prop("Always reinstall even if same version installed"),
            }), &[]), false, false),
        tool("disconnect", "Disconnect the current session. Paused requests are released exactly once.", empty.clone(), false, false),
        tool("traffic_query", "Paginated/filtered captured traffic (summaries, no bodies unless include_bodies). Pass next_since_id back as since_id to poll for new entries.",
            schema(json!({
                "since_id": { "type": "integer", "description": "Only entries with id greater than this" },
                "limit": { "type": "integer", "description": "Max entries (default 100, max 1000)" },
                "host": str_prop("Host substring filter"),
                "method": str_prop("HTTP method filter, e.g. GET"),
                "status": { "type": "integer", "description": "HTTP status filter" },
                "q": str_prop("URL substring filter"),
                "include_bodies": bool_prop("Include request/response bodies (large)"),
            }), &[]), true, false),
        tool("traffic_get", "One traffic entry by numeric id, with headers and bodies.",
            schema(json!({ "id": { "type": "integer", "description": "Traffic entry id" } }), &["id"]), true, false),
        tool("traffic_clear", "Clear captured traffic. Traffic ids reset.", empty.clone(), false, true),
        tool("rules_list", "All rules + scenarios + per-rule counters (hits/seen/intercepted) and inactive reasons.", empty.clone(), true, false),
        tool("rule_upsert", "Create or update ONE rule (validated). Rule shape: {id, name, enabled, priority, scenario_id, match:{methods, host_contains, path_contains|path_glob, ...}, action:{type: pass|modify_request|redirect|replace_response|patch_json|set_status|set_headers|fail|sequence, ...}}. Full schema: docs/rules.schema.json. Scripts are forced off via API. Returns inactive_reason when the rule's scenario is off — enabling a rule does not help until its scenario is on (scenario_toggle).",
            schema(json!({ "rule": { "type": "object", "description": "The rule object" } }), &["rule"]), false, false),
        tool("rule_delete", "Delete one rule by id.",
            schema(json!({ "id": str_prop("Rule id") }), &["id"]), false, true),
        tool("scenario_toggle", "Enable/disable a scenario group. Rules in a disabled scenario are inactive even when enabled.",
            schema(json!({ "id": str_prop("Scenario id"), "enabled": bool_prop("On/off") }), &["id", "enabled"]), false, false),
        tool("breakpoints_get", "Current global breakpoint settings {request, response}.", empty.clone(), true, false),
        tool("breakpoints_set", "Set global breakpoints: pause every matching-stage request/response for manual resolution (watchdog auto-continues). Prefer narrow rules for targeted pausing.",
            schema(json!({ "request": bool_prop("Pause outgoing requests"), "response": bool_prop("Pause incoming responses") }), &[]), false, false),
        tool("paused_list", "Requests currently held at a breakpoint, with ids for paused_resolve.", empty.clone(), true, false),
        tool("paused_resolve", "Resolve a paused request exactly once. kind: continue (optionally with edited headers/body/status), fail, or fulfill (synthetic response). Extra fields pass through to the API.",
            schema(json!({
                "id": str_prop("Paused request id from paused_list"),
                "kind": str_prop("continue | fail | fulfill"),
            }), &["id", "kind"]), false, false),
        tool("export_har", "Export captured traffic as HAR 1.2. Give a path to write the file (recommended); without a path the HAR returns inline only when small.",
            schema(json!({ "path": str_prop("Local file path to write, e.g. session.har") }), &[]), false, false),
    ])
}

fn resources_list() -> Value {
    json!([
        { "uri": "cdp://state", "name": "State summary", "description": "Compact connection/interception/traffic/rules snapshot", "mimeType": "application/json" },
        { "uri": "cdp://traffic/recent", "name": "Recent traffic", "description": "50 most recent traffic summaries", "mimeType": "application/json" },
        { "uri": "cdp://rules", "name": "Rules and scenarios", "description": "Rules, scenarios and counters", "mimeType": "application/json" },
        { "uri": "cdp://devices", "name": "Saved devices", "description": "Saved TVs/browsers, passphrases redacted", "mimeType": "application/json" },
    ])
}

async fn read_resource(client: &Client, uri: &str) -> Result<Value, ToolError> {
    let value = match uri {
        "cdp://state" => call_tool(client, "state_summary", &json!({})).await?,
        "cdp://traffic/recent" => {
            call_tool(client, "traffic_query", &json!({ "limit": 50 })).await?
        }
        "cdp://rules" => call_tool(client, "rules_list", &json!({})).await?,
        "cdp://devices" => call_tool(client, "list_devices", &json!({})).await?,
        other => {
            return Err(ToolError::new(
                "resource_not_found",
                format!("No resource '{other}'. Call resources/list."),
            ))
        }
    };
    Ok(json!({
        "contents": [{
            "uri": uri,
            "mimeType": "application/json",
            "text": serde_json::to_string_pretty(&value).unwrap_or_default(),
        }]
    }))
}

fn result(id: &Value, value: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": value })
}

fn rpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn tool_result(value: Value) -> Value {
    // Text mirrors structuredContent for clients that only render text;
    // cap the mirror so a huge payload cannot flood the context twice.
    let mut text = serde_json::to_string_pretty(&value).unwrap_or_default();
    if text.len() > 50_000 {
        text.truncate(50_000);
        text.push_str("\n…[truncated in text mirror; full data in structuredContent]");
    }
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": value,
        "isError": false,
    })
}

fn tool_error_result(err: &ToolError) -> Value {
    json!({
        "content": [{ "type": "text", "text": format!("{}: {}", err.code, err.message) }],
        "structuredContent": { "ok": false, "error": err.code, "message": err.message },
        "isError": true,
    })
}

/// Handle one JSON-RPC message. Returns None for notifications.
async fn handle(client: &Client, msg: &Value) -> Option<Value> {
    let id = msg.get("id").cloned();
    let method = msg["method"].as_str().unwrap_or_default();
    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));
    // Notifications (no id) never get a response.
    let id = id?;
    Some(match method {
        "initialize" => {
            let requested = params["protocolVersion"].as_str().unwrap_or_default();
            let negotiated = if SUPPORTED_PROTOCOLS.contains(&requested) {
                requested
            } else {
                SUPPORTED_PROTOCOLS[0]
            };
            result(
                &id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "listChanged": false },
                    },
                    "serverInfo": {
                        "name": "cdp-interceptor",
                        "title": "CDPInterceptor",
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                    "instructions": "Drive CDPInterceptor (CDP request interception for webOS/Tizen TV apps and local browsers). Start with health/state_summary. Connect with connect_device or connect_package, poll traffic_query with since_id, mock with rule_upsert + scenario_toggle. Rules in a disabled scenario are inactive. Tizen signing-profile import and first-time webOS passphrase are human steps — ask, never guess.",
                }),
            )
        }
        "ping" => result(&id, json!({})),
        "tools/list" => result(&id, json!({ "tools": tools_list() })),
        "tools/call" => {
            let name = params["name"].as_str().unwrap_or_default();
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match call_tool(client, name, &args).await {
                Ok(value) => result(&id, tool_result(value)),
                Err(err) => result(&id, tool_error_result(&err)),
            }
        }
        "resources/list" => result(&id, json!({ "resources": resources_list() })),
        "resources/read" => {
            let uri = params["uri"].as_str().unwrap_or_default();
            match read_resource(client, uri).await {
                Ok(value) => result(&id, value),
                Err(err) => rpc_error(&id, -32002, &format!("{}: {}", err.code, err.message)),
            }
        }
        "prompts/list" => result(&id, json!({ "prompts": [] })),
        other => rpc_error(&id, -32601, &format!("Method not found: {other}")),
    })
}

/// Run the stdio MCP loop until stdin closes.
pub async fn run() {
    let client = Client::new();
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Value>(line) {
            Ok(msg) => handle(&client, &msg).await,
            Err(e) => Some(rpc_error(
                &Value::Null,
                -32700,
                &format!("Parse error: {e}"),
            )),
        };
        if let Some(response) = response {
            let _ = writeln!(stdout, "{response}");
            let _ = stdout.flush();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn initialize_negotiates_protocol() {
        let client = Client::new();
        let resp = handle(
            &client,
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize",
                    "params":{"protocolVersion":"2024-11-05","capabilities":{},
                              "clientInfo":{"name":"t","version":"0"}}}),
        )
        .await
        .expect("response");
        assert_eq!(resp["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(resp["result"]["serverInfo"]["name"], "cdp-interceptor");

        let resp = handle(
            &client,
            &json!({"jsonrpc":"2.0","id":2,"method":"initialize",
                    "params":{"protocolVersion":"1999-01-01"}}),
        )
        .await
        .expect("response");
        assert_eq!(resp["result"]["protocolVersion"], SUPPORTED_PROTOCOLS[0]);
    }

    #[tokio::test]
    async fn notifications_get_no_response_and_unknown_method_errors() {
        let client = Client::new();
        assert!(handle(
            &client,
            &json!({"jsonrpc":"2.0","method":"notifications/initialized"})
        )
        .await
        .is_none());
        let resp = handle(
            &client,
            &json!({"jsonrpc":"2.0","id":9,"method":"nope/nope"}),
        )
        .await
        .expect("response");
        assert_eq!(resp["error"]["code"], -32601);
    }

    #[test]
    fn tools_list_is_agent_sized_with_schemas() {
        let tools = tools_list();
        let names: Vec<&str> = tools
            .as_array()
            .expect("array")
            .iter()
            .map(|t| t["name"].as_str().expect("name"))
            .collect();
        assert_eq!(names.len(), 19);
        for expected in [
            "health",
            "state_summary",
            "connect_device",
            "connect_package",
            "traffic_query",
            "rule_upsert",
            "scenario_toggle",
            "paused_resolve",
            "export_har",
            "diagnostics",
        ] {
            assert!(names.contains(&expected), "missing tool {expected}");
        }
        for t in tools.as_array().expect("array") {
            assert_eq!(t["inputSchema"]["type"], "object");
            assert!(t["description"].as_str().is_some_and(|d| d.len() > 20));
        }
    }

    #[test]
    fn state_summary_drops_bodies() {
        let state = json!({
            "connection": {"status": "connected"},
            "traffic": [{"id": 1, "method": "GET", "url": "https://x", "status": 200,
                         "response_body": "secret-body"}],
            "rules": [{"id": "r1", "name": "R", "enabled": true, "scenario_id": null}],
            "scenarios": [], "paused": [], "devices": [],
        });
        let summary = summarise_state(&state);
        assert_eq!(summary["traffic_count"], 1);
        assert!(!summary.to_string().contains("secret-body"));
    }
}
