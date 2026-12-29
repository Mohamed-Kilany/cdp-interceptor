//! Built-in mock API server ("servlet").
//!
//! Serves rule/scenario responses over plain HTTP so it can be the target of
//! a remote-mapping rule, or be pointed at directly via the machine's LAN IP
//! (for example from a TV app build whose API base URL can be changed).
//! Off by default. LAN binding is an explicit opt-in with an optional access
//! token; the GUI itself always stays loopback-only with its per-run token.

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    Router,
};
use cdp_interceptor_core::{
    apply_find_replace, apply_header_ops, fetch_remote, patch_json_body, render_template, Action,
    Engine, RequestView, TemplateContext,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServletConfig {
    pub enabled: bool,
    /// Bind 0.0.0.0 (reachable from the LAN) instead of 127.0.0.1.
    pub lan: bool,
    pub port: u16,
    /// Optional shared token; callers send `x-servlet-token` or `?token=`.
    pub token: String,
}

impl Default for ServletConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            lan: false,
            port: 60001,
            token: String::new(),
        }
    }
}

pub struct ServletHandle {
    pub config: ServletConfig,
    pub log: Arc<Mutex<Vec<serde_json::Value>>>,
    task: tokio::task::JoinHandle<()>,
}

impl ServletHandle {
    pub fn stop(self) {
        self.task.abort();
    }
    pub fn urls(&self) -> Vec<String> {
        let mut urls = vec![format!("http://127.0.0.1:{}", self.config.port)];
        if self.config.lan {
            if let Some(ip) = lan_ip() {
                urls.push(format!("http://{ip}:{}", self.config.port));
            }
        }
        urls
    }
}

/// Best-effort LAN address of this machine (no packets are sent).
pub fn lan_ip() -> Option<String> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    socket.local_addr().ok().map(|addr| addr.ip().to_string())
}

struct ServletState {
    engine: Arc<Engine>,
    token: String,
    log: Arc<Mutex<Vec<serde_json::Value>>>,
}

pub async fn start(engine: Arc<Engine>, config: ServletConfig) -> Result<ServletHandle, String> {
    let log = Arc::new(Mutex::new(Vec::new()));
    let state = Arc::new(ServletState {
        engine,
        token: config.token.clone(),
        log: log.clone(),
    });
    let router = Router::new().fallback(handle).with_state(state);
    let host = if config.lan { "0.0.0.0" } else { "127.0.0.1" };
    let listener = tokio::net::TcpListener::bind((host, config.port))
        .await
        .map_err(|e| {
            format!(
                "Could not start the API servlet on {host}:{}: {e}",
                config.port
            )
        })?;
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    Ok(ServletHandle { config, log, task })
}

async fn handle(
    State(state): State<Arc<ServletState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.token.is_empty() {
        let header_token = headers
            .get("x-servlet-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        let query_token = uri
            .query()
            .and_then(|q| {
                url::form_urlencoded::parse(q.as_bytes())
                    .find(|(k, _)| k == "token")
                    .map(|(_, v)| v.into_owned())
            })
            .unwrap_or_default();
        if header_token != state.token && query_token != state.token {
            return (
                StatusCode::UNAUTHORIZED,
                axum::Json(json!({"error": "unauthorized", "message": "Send the servlet token as x-servlet-token header or ?token="})),
            )
                .into_response();
        }
    }
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    let url = format!(
        "http://{host}{}",
        uri.path_and_query().map(|p| p.as_str()).unwrap_or("/")
    );
    let mut header_map = BTreeMap::new();
    for (k, v) in headers.iter() {
        if let Ok(v) = v.to_str() {
            header_map.insert(k.as_str().to_owned(), v.to_owned());
        }
    }
    let view = RequestView {
        method: method.to_string(),
        url: url.clone(),
        headers: header_map,
        body: if body.is_empty() {
            None
        } else {
            Some(String::from_utf8_lossy(&body).into_owned())
        },
        ..Default::default()
    };
    let (status, resp_headers, resp_body, rule_name) = serve(&state.engine, &view).await;
    {
        let mut log = state.log.lock().expect("servlet log lock");
        log.push(json!({
            "at": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            "method": view.method,
            "path": uri.path(),
            "status": status,
            "rule": rule_name,
        }));
        if log.len() > 200 {
            let excess = log.len() - 200;
            log.drain(..excess);
        }
    }
    state.engine.notify();
    let mut response = Response::builder().status(status);
    for (k, v) in &resp_headers {
        if !k.eq_ignore_ascii_case("content-length") {
            response = response.header(k, v);
        }
    }
    response
        .body(axum::body::Body::from(resp_body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Match the request against enabled rules and produce a response.
/// Shared by the servlet; returns (status, headers, body, rule name).
pub async fn serve(
    engine: &Arc<Engine>,
    view: &RequestView,
) -> (u16, BTreeMap<String, String>, String, Option<String>) {
    let matched = {
        let rules = engine.rules.read().expect("rules lock");
        rules
            .candidates()
            .into_iter()
            .find(|r| r.matcher.matches(view))
            .cloned()
    };
    let Some(rule) = matched else {
        return (
            404,
            json_headers(),
            json!({
                "error": "no_route",
                "message": "No enabled CDPInterceptor rule matches this request. Enable a scenario or add a rule whose matcher fits this path.",
                "method": view.method,
                "path": view.path(),
            })
            .to_string(),
            None,
        );
    };
    let Some(hit) = engine.claim_rule(&rule) else {
        return (
            404,
            json_headers(),
            json!({"error": "cutoff_reached", "message": format!("Rule '{}' has reached its interception cut-off.", rule.name)})
                .to_string(),
            Some(rule.name.clone()),
        );
    };
    let action = rule.action.resolve(hit);
    let tctx = TemplateContext::from_request(view, rule.matcher.captures(view));
    let (status, headers, body) = action_response(engine, view, &action, &tctx).await;
    (status, headers, body, Some(rule.name))
}

fn json_headers() -> BTreeMap<String, String> {
    [("content-type".into(), "application/json".into())]
        .into_iter()
        .collect()
}

async fn action_response(
    engine: &Arc<Engine>,
    view: &RequestView,
    action: &Action,
    tctx: &TemplateContext,
) -> (u16, BTreeMap<String, String>, String) {
    match action {
        Action::ReplaceResponse {
            status,
            headers,
            body,
            header_ops,
        } => (
            *status,
            apply_header_ops(
                &BTreeMap::new(),
                &render_headers(headers, tctx),
                &[],
                header_ops,
            ),
            render_template(body, tctx),
        ),
        Action::LocalFile {
            path,
            status,
            headers,
            header_ops,
            content_type,
            template,
        } => match tokio::fs::read_to_string(path).await {
            Ok(text) => {
                let mut hdrs = apply_header_ops(
                    &BTreeMap::new(),
                    &render_headers(headers, tctx),
                    &[],
                    header_ops,
                );
                hdrs.entry("content-type".into()).or_insert_with(|| {
                    content_type
                        .clone()
                        .unwrap_or_else(|| "application/json".into())
                });
                (
                    *status,
                    hdrs,
                    if *template {
                        render_template(&text, tctx)
                    } else {
                        text
                    },
                )
            }
            Err(e) => (
                502,
                json_headers(),
                json!({"error": "local_file_missing", "message": format!("Could not read '{path}': {e}")})
                    .to_string(),
            ),
        },
        Action::LocalDirectory { dir, status, headers } => {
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
                Ok(text) => (*status, render_headers(headers, tctx), text),
                Err(e) => (
                    404,
                    json_headers(),
                    json!({"error": "local_file_not_found", "message": e.to_string()}).to_string(),
                ),
            }
        }
        Action::RemoteMap {
            base_url,
            url_template,
            timeout_ms,
            fallback_status,
            fallback_body,
            ..
        } => {
            let target = match (url_template, base_url) {
                (Some(t), _) if !t.is_empty() => render_template(t, tctx),
                (_, Some(base)) => format!(
                    "{}{}",
                    render_template(base, tctx).trim_end_matches('/'),
                    view.path()
                ),
                _ => view.url.clone(),
            };
            match fetch_remote(
                &view.method,
                &target,
                &BTreeMap::new(),
                view.body.as_deref(),
                *timeout_ms,
            )
            .await
            {
                Ok(result) => result,
                Err(e) => (
                    *fallback_status,
                    json_headers(),
                    if fallback_body.is_empty() {
                        json!({"error": "remote_failed", "message": e}).to_string()
                    } else {
                        render_template(fallback_body, tctx)
                    },
                ),
            }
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
            let mut text = body
                .as_ref()
                .map(|b| render_template(b, tctx))
                .unwrap_or_else(|| "{}".into());
            if !patch_ops.is_empty() {
                if let Ok(patched) = patch_json_body(&text, patch_ops) {
                    text = patched;
                }
            }
            if !find_replace.is_empty() {
                text = apply_find_replace(&text, find_replace);
            }
            (
                status.unwrap_or(200),
                apply_header_ops(
                    &json_headers(),
                    &render_headers(headers, tctx),
                    remove_headers,
                    header_ops,
                ),
                text,
            )
        }
        Action::PatchJson { ops } => {
            let text = patch_json_body("{}", ops).unwrap_or_else(|_| "{}".into());
            (200, json_headers(), text)
        }
        Action::SetStatus { status } => (*status, json_headers(), "{}".into()),
        Action::SetHeaders {
            headers,
            remove,
            header_ops,
        } => (
            200,
            apply_header_ops(
                &json_headers(),
                &render_headers(headers, tctx),
                remove,
                header_ops,
            ),
            "{}".into(),
        ),
        Action::Fail { error_reason } => (
            502,
            json_headers(),
            json!({"error": "simulated_failure", "reason": error_reason}).to_string(),
        ),
        Action::Pipeline { response, .. } => match response {
            Some(inner) => Box::pin(action_response(engine, view, inner, tctx)).await,
            None => (200, json_headers(), "{}".into()),
        },
        Action::Sequence { steps } => match steps.first() {
            Some(first) => Box::pin(action_response(engine, view, first, tctx)).await,
            None => (200, json_headers(), "{}".into()),
        },
        Action::Pass | Action::ModifyRequest { .. } | Action::Redirect { .. } => (
            404,
            json_headers(),
            json!({"error": "no_route", "message": "The matched rule does not produce a response (it passes/modifies/redirects), so the servlet has nothing to serve."})
                .to_string(),
        ),
    }
}

fn render_headers(
    headers: &BTreeMap<String, String>,
    tctx: &TemplateContext,
) -> BTreeMap<String, String> {
    headers
        .iter()
        .map(|(k, v)| (k.clone(), render_template(v, tctx)))
        .collect()
}
