//! Self-contained device connection layer.
//!
//! No ares CLI, no Tizen Studio, no Node: the protocols are implemented
//! in-process, adapted from Kilany's `impresario` (read-only reference).
//! - Chromium: plain HTTP discovery at `/json/list`.
//! - LG webOS: fetch the Developer Mode key from `http://<tv>:9991/webos_rsa`,
//!   SSH as `prisoner@<tv>:9922` (russh, legacy algorithms for old TVs),
//!   forward the inspector port 9998 over `direct-tcpip` channels.
//! - Samsung Tizen: native SDB wire protocol over TCP 26101 — connect,
//!   shell verbs (`0 vd_applist`, `0 debug <app>`), CDP port forwarding.

pub mod browser;
pub mod package;
pub mod store;
pub mod tizen;
pub mod tizen_sign;
pub mod webos;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, thiserror::Error)]
pub enum DeviceError {
    #[error("{0}")]
    Message(String),
    #[error("network error: {0}")]
    Io(#[from] std::io::Error),
}

impl DeviceError {
    pub fn msg(s: impl Into<String>) -> Self {
        DeviceError::Message(s.into())
    }
}

pub type Result<T> = std::result::Result<T, DeviceError>;

/// Progress callback for long device operations: `(stage, message)` where
/// stage is a short machine-readable tag ("checking", "installing",
/// "launching", "connecting", "live", …) and message is human-readable.
pub type Progress = std::sync::Arc<dyn Fn(&str, &str) + Send + Sync>;

/// A progress callback that discards everything.
pub fn progress_noop() -> Progress {
    std::sync::Arc::new(|_, _| {})
}

/// One app installed on a TV, as reported by the TV itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledApp {
    pub id: String,
    pub title: String,
    pub version: String,
    /// Install location reported by the TV (webOS `folderPath`), empty when
    /// unknown. Developer Mode installs live under `/media/developer/`;
    /// store builds live elsewhere and cannot be inspected.
    #[serde(default)]
    pub path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Target {
    pub id: String,
    pub title: String,
    pub url: String,
    pub ws_url: String,
    #[serde(default)]
    pub target_type: String,
}

/// A live device connection. Keep it alive while the CDP session runs;
/// dropping it closes tunnels/forwards.
pub struct ConnectedDevice {
    pub ws_url: String,
    pub label: String,
    pub targets: Vec<Target>,
    _guard: Box<dyn std::any::Any + Send>,
}

impl ConnectedDevice {
    pub fn new(
        ws_url: String,
        label: String,
        targets: Vec<Target>,
        guard: impl std::any::Any + Send,
    ) -> Self {
        Self {
            ws_url,
            label,
            targets,
            _guard: Box::new(guard),
        }
    }
}

/// Minimal HTTP/1.1 GET for discovery endpoints and the webOS key server.
/// Deliberately tiny: no HTTP client dependency, no TLS (these are LAN
/// developer endpoints that only speak plain HTTP).
pub async fn http_get(host: &str, port: u16, path: &str) -> Result<String> {
    let probe = http_probe(host, port, path, std::time::Duration::from_secs(10))
        .await
        .map_err(|e| DeviceError::msg(format!("{host}:{port}{path}: {e}")))?;
    if probe.status != 200 {
        return Err(DeviceError::msg(format!(
            "{host}:{port} answered HTTP {} for {path}.",
            probe.status
        )));
    }
    Ok(probe.body)
}

/// One HTTP probe result: status line code plus (dechunked) body.
#[derive(Debug, Clone)]
pub struct HttpProbe {
    pub status: u16,
    pub body: String,
}

/// Classify a probe failure in one short phrase for diagnostics:
/// "connection refused", "timed out after 1.5s", …
pub fn classify_probe_error(error: &std::io::Error) -> String {
    use std::io::ErrorKind;
    match error.kind() {
        ErrorKind::ConnectionRefused => "connection refused".to_string(),
        ErrorKind::ConnectionReset => "connection reset".to_string(),
        ErrorKind::ConnectionAborted => "connection aborted".to_string(),
        ErrorKind::TimedOut => "timed out".to_string(),
        ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable => {
            "host unreachable".to_string()
        }
        _ => format!("{error}"),
    }
}

/// HTTP GET with a caller-chosen timeout, returning the status instead of
/// failing on non-200. Errors are short diagnostic phrases (see
/// [`classify_probe_error`]), suitable for showing the user.
pub async fn http_probe(
    host: &str,
    port: u16,
    path: &str,
    timeout: std::time::Duration,
) -> std::result::Result<HttpProbe, String> {
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect((host, port)))
        .await
        .map_err(|_| format!("timed out after {:.1}s connecting", timeout.as_secs_f64()))?
        .map_err(|e| classify_probe_error(&e))?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nAccept: */*\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| classify_probe_error(&e))?;
    // Read incrementally and stop as soon as a complete response has
    // arrived. Some servers (the webOS inspector on :9998, verified on a
    // real LG 2022) keep the socket open despite `Connection: close`, so
    // `read_to_end` would sit on a complete response until the timeout
    // discards it.
    let deadline = tokio::time::Instant::now() + timeout;
    let mut raw: Vec<u8> = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        if let Some(probe) = parse_http_response(&raw, false) {
            return Ok(probe);
        }
        if raw.len() > 4 * 1024 * 1024 {
            return Err("response too large".to_string());
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            // A complete/parseable response that arrived just as the
            // budget ran out is still a response.
            if let Some(probe) = parse_http_response(&raw, true) {
                return Ok(probe);
            }
            return Err(format!(
                "timed out after {:.1}s reading",
                timeout.as_secs_f64()
            ));
        }
        match tokio::time::timeout(remaining, stream.read(&mut buf)).await {
            Err(_) => {
                if let Some(probe) = parse_http_response(&raw, true) {
                    return Ok(probe);
                }
                return Err(format!(
                    "timed out after {:.1}s reading",
                    timeout.as_secs_f64()
                ));
            }
            Ok(Err(e)) => {
                if let Some(probe) = parse_http_response(&raw, true) {
                    return Ok(probe);
                }
                return Err(classify_probe_error(&e));
            }
            Ok(Ok(0)) => {
                // Connection closed: whatever arrived is the response.
                if raw.is_empty() {
                    return Err("closed without answering".to_string());
                }
                return parse_http_response(&raw, true)
                    .ok_or_else(|| "answered, but not HTTP".to_string());
            }
            Ok(Ok(n)) => raw.extend_from_slice(&buf[..n]),
        }
    }
}

/// Parse an HTTP response from the bytes received so far. Returns `Some`
/// only when the response is complete: headers plus a full
/// `Content-Length` body, a chunked body with its terminating chunk, or
/// (with `allow_partial`, for close/timeout) headers plus whatever body
/// arrived. A response with neither length nor chunking is only complete
/// on close, hence `allow_partial`.
fn parse_http_response(raw: &[u8], allow_partial: bool) -> Option<HttpProbe> {
    let head_end = find_subslice(raw, b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status == 0 {
        return None;
    }
    let body = &raw[head_end + 4..];
    let head_lower = head.to_ascii_lowercase();
    if head_lower.contains("transfer-encoding: chunked") {
        return match dechunk_bytes(body) {
            Some(bytes) => Some(HttpProbe {
                status,
                body: String::from_utf8_lossy(&bytes).into_owned(),
            }),
            None if allow_partial => Some(HttpProbe {
                status,
                body: dechunk(&String::from_utf8_lossy(body)),
            }),
            None => None,
        };
    }
    let content_length = head_lower.lines().find_map(|line| {
        line.strip_prefix("content-length:")
            .and_then(|v| v.trim().parse::<usize>().ok())
    });
    match content_length {
        Some(len) if body.len() >= len => Some(HttpProbe {
            status,
            body: String::from_utf8_lossy(&body[..len]).into_owned(),
        }),
        Some(_) if !allow_partial => None,
        _ if allow_partial => Some(HttpProbe {
            status,
            body: String::from_utf8_lossy(body).into_owned(),
        }),
        _ => None,
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Byte-exact chunked decoding; `None` until the terminating zero chunk
/// (and its final CRLF / trailers) has fully arrived.
fn dechunk_bytes(body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let line_end = find_subslice(rest, b"\r\n")?;
        let size_line = String::from_utf8_lossy(&rest[..line_end]);
        let size = usize::from_str_radix(size_line.trim().split(';').next()?.trim(), 16).ok()?;
        let after = &rest[line_end + 2..];
        if size == 0 {
            // Terminating chunk: complete once the trailer section ends
            // with a blank line (immediately, in the common case).
            if after.starts_with(b"\r\n") || find_subslice(after, b"\r\n\r\n").is_some() {
                return Some(out);
            }
            return None;
        }
        if after.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&after[..size]);
        rest = after[size..].strip_prefix(b"\r\n")?;
    }
}

/// Probe a direct WebSocket handshake at `ws://host:port/path` without
/// keeping the connection: sends an HTTP Upgrade request and checks for
/// `101 Switching Protocols`. Returns a short diagnostic phrase.
pub async fn ws_handshake_probe(
    host: &str,
    port: u16,
    path: &str,
    timeout: std::time::Duration,
) -> std::result::Result<(), String> {
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect((host, port)))
        .await
        .map_err(|_| format!("timed out after {:.1}s connecting", timeout.as_secs_f64()))?
        .map_err(|e| classify_probe_error(&e))?;
    // Fixed sample key from RFC 6455; this is a probe, not a session.
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| classify_probe_error(&e))?;
    // Incremental: a handshake head may arrive split across reads, and a
    // 101 response keeps the socket open, so never wait for close.
    let deadline = tokio::time::Instant::now() + timeout;
    let mut raw: Vec<u8> = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if find_subslice(&raw, b"\r\n\r\n").is_some() || raw.len() > 64 * 1024 {
            break;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, stream.read(&mut buf)).await {
            Err(_) => break,
            Ok(Err(e)) => {
                if raw.is_empty() {
                    return Err(classify_probe_error(&e));
                }
                break;
            }
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => raw.extend_from_slice(&buf[..n]),
        }
    }
    if raw.is_empty() {
        return Err(format!(
            "timed out after {:.1}s reading",
            timeout.as_secs_f64()
        ));
    }
    parse_ws_handshake_response(&String::from_utf8_lossy(&raw))
}

/// Interpret the head of a WebSocket upgrade response.
pub fn parse_ws_handshake_response(head: &str) -> std::result::Result<(), String> {
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status == 101 {
        Ok(())
    } else if status == 0 {
        Err("answered, but not a WebSocket handshake".to_string())
    } else {
        Err(format!("HTTP {status} (no WebSocket upgrade)"))
    }
}

/// Extract debuggable targets from an inspector root listing. Older webOS
/// inspectors serve an HTML index (or plain text) linking
/// `/devtools/page/<id>` and/or `ws://…` URLs instead of `/json/list`.
pub fn parse_root_listing(body: &str, host: &str, port: u16) -> Vec<Target> {
    // A JSON target list at the root parses the same as /json/list.
    if let Ok(targets) = parse_targets(body, host, port) {
        if !targets.is_empty() {
            return targets;
        }
    }
    let mut targets: Vec<Target> = Vec::new();
    let push = |path: &str, targets: &mut Vec<Target>| {
        let ws_url = format!("ws://{host}:{port}{path}");
        if targets.iter().any(|t: &Target| t.ws_url == ws_url) {
            return;
        }
        let id = path.rsplit('/').next().unwrap_or_default().to_string();
        targets.push(Target {
            id,
            title: String::new(),
            url: String::new(),
            ws_url,
            target_type: "page".to_string(),
        });
    };
    for token in
        body.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '(' | ')'))
    {
        let token = token.trim_end_matches([',', ';']);
        // webOS root listing links look like
        // /devtools/inspector.html?ws=<tv>:9998/devtools/page/<id>
        // The CDP socket is ws://<tv>:9998/devtools/page/<id>.
        if let Some((_, ws_param)) = token.split_once("ws=") {
            let ws_param = ws_param.trim_end_matches(['&', '"', '\'']);
            if let Some((_, path)) = ws_param.split_once('/') {
                push(&format!("/{path}"), &mut targets);
                continue;
            }
        }
        if let Some(rest) = token.strip_prefix("ws://") {
            if let Some((_, path)) = rest.split_once('/') {
                push(&format!("/{path}"), &mut targets);
            } else {
                push("/", &mut targets);
            }
        } else if token.contains("/devtools/page/") || token.contains("/devtools/inspector") {
            let start = token.find('/').unwrap_or(0);
            push(&token[start..], &mut targets);
        }
    }
    targets
}

/// Pick the target belonging to `app_id` (matched against target id, title
/// or URL) when identifiable; otherwise the most app-like target.
pub fn pick_target_for_app(targets: &[Target], app_id: &str) -> Option<Target> {
    if !app_id.is_empty() {
        if let Some(target) = targets
            .iter()
            .find(|t| t.id.contains(app_id) || t.title.contains(app_id) || t.url.contains(app_id))
        {
            return Some(target.clone());
        }
    }
    pick_target(targets)
}

fn dechunk(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    while let Some((size_line, after)) = rest.split_once("\r\n") {
        let Ok(size) = usize::from_str_radix(size_line.trim(), 16) else {
            break;
        };
        if size == 0 {
            break;
        }
        let chunk: String = after.chars().take(size).collect();
        out.push_str(&chunk);
        let consumed: usize = after.chars().take(size).map(|c| c.len_utf8()).sum();
        rest = after[consumed..]
            .strip_prefix("\r\n")
            .unwrap_or(&after[consumed..]);
    }
    out
}

/// Discover debuggable targets at `http://host:port/json/list`.
pub async fn discover_targets(host: &str, port: u16) -> Result<Vec<Target>> {
    let body = http_get(host, port, "/json/list").await?;
    parse_targets(&body, host, port)
}

pub fn parse_targets(body: &str, host: &str, port: u16) -> Result<Vec<Target>> {
    let value: serde_json::Value = serde_json::from_str(body)
        .map_err(|e| DeviceError::msg(format!("Discovery response was not JSON: {e}")))?;
    let mut targets = Vec::new();
    if let Some(items) = value.as_array() {
        for item in items {
            let Some(ws) = item.get("webSocketDebuggerUrl").and_then(|v| v.as_str()) else {
                continue;
            };
            // Rewrite the authority to the host:port we actually reached
            // (TVs report 127.0.0.1 or a stale address).
            let ws_url = rewrite_ws_authority(ws, host, port);
            targets.push(Target {
                id: item
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_owned(),
                title: item
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Untitled app")
                    .to_owned(),
                url: item
                    .get("url")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_owned(),
                ws_url,
                target_type: item
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("page")
                    .to_owned(),
            });
        }
    }
    Ok(targets)
}

pub fn rewrite_ws_authority(ws_url: &str, host: &str, port: u16) -> String {
    if let Some(rest) = ws_url.strip_prefix("ws://") {
        if let Some((_, path)) = rest.split_once('/') {
            return format!("ws://{host}:{port}/{path}");
        }
    }
    ws_url.to_owned()
}

/// Connect to a plain Chromium endpoint (desktop Chrome, simulator, or a
/// manually forwarded TV inspector port).
pub async fn connect_chromium(host: &str, port: u16) -> Result<ConnectedDevice> {
    let targets = discover_targets(host, port).await?;
    let first = targets.first().ok_or_else(|| {
        DeviceError::msg("No debuggable app found. Open the app on the device, then try again.")
    })?;
    Ok(ConnectedDevice::new(
        first.ws_url.clone(),
        format!("Chromium at {host}:{port}"),
        targets,
        (),
    ))
}

/// Pick the most app-like target (first page with a URL).
pub fn pick_target(targets: &[Target]) -> Option<Target> {
    targets
        .iter()
        .find(|t| !t.url.is_empty())
        .or_else(|| targets.first())
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrite_authority() {
        assert_eq!(
            rewrite_ws_authority("ws://127.0.0.1:9998/devtools/page/1", "192.168.1.5", 19998),
            "ws://192.168.1.5:19998/devtools/page/1"
        );
    }

    #[test]
    fn parse_discovery() {
        let body = r#"[{"id":"1","type":"page","title":"App","url":"https://x","webSocketDebuggerUrl":"ws://127.0.0.1:9998/devtools/page/1"}]"#;
        let targets = parse_targets(body, "127.0.0.1", 19998).unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].ws_url, "ws://127.0.0.1:19998/devtools/page/1");
    }

    #[test]
    fn root_listing_html_and_ws_urls() {
        // Verified on a real LG 2022: GET http://<tv>:9998/ lists
        // "Inspectable WebContents" with inspector.html?ws= links.
        let html = r#"<html><body><h1>Inspectable WebContents</h1>
        <a href="/devtools/inspector.html?ws=192.168.93.15:9998/devtools/page/777532D8DD21C02601074012BB87D29D">stc tv</a>
        <a href="/devtools/page/ABC">direct</a> ws://127.0.0.1:9998/devtools/page/XYZ</body></html>"#;
        let targets = parse_root_listing(html, "127.0.0.1", 54321);
        assert!(targets
            .iter()
            .any(|t| t.ws_url == "ws://127.0.0.1:54321/devtools/page/ABC"));
        assert!(targets
            .iter()
            .any(|t| t.ws_url == "ws://127.0.0.1:54321/devtools/page/XYZ"));
        // JSON at root still parses as a target list.
        let json = r#"[{"id":"1","title":"A","url":"https://x","webSocketDebuggerUrl":"ws://127.0.0.1:9998/devtools/page/1"}]"#;
        assert_eq!(parse_root_listing(json, "127.0.0.1", 9).len(), 1);
        assert!(parse_root_listing("<html>hello</html>", "127.0.0.1", 9).is_empty());
    }

    #[test]
    fn ws_handshake_parsing() {
        assert!(parse_ws_handshake_response(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"
        )
        .is_ok());
        assert_eq!(
            parse_ws_handshake_response("HTTP/1.1 404 Not Found\r\n\r\n").unwrap_err(),
            "HTTP 404 (no WebSocket upgrade)"
        );
        assert!(parse_ws_handshake_response("garbage").is_err());
    }

    #[test]
    fn pick_target_prefers_matching_app() {
        let mk = |id: &str, title: &str, url: &str| Target {
            id: id.into(),
            title: title.into(),
            url: url.into(),
            ws_url: format!("ws://127.0.0.1:9/{id}"),
            target_type: "page".into(),
        };
        let targets = vec![
            mk("1", "Home", "https://home"),
            mk(
                "2",
                "stc tv",
                "file:///media/developer/apps/com.example.app/index.html",
            ),
        ];
        assert_eq!(
            pick_target_for_app(&targets, "com.example.app").unwrap().id,
            "2"
        );
        assert_eq!(pick_target_for_app(&targets, "com.absent").unwrap().id, "1");
        assert_eq!(pick_target_for_app(&targets, "").unwrap().id, "1");
    }

    #[test]
    fn dechunk_works() {
        assert_eq!(
            dechunk("5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"),
            "hello world"
        );
    }
    /// Serve one canned response, then hold the socket open like the
    /// webOS inspector does despite `Connection: close`.
    async fn serve_then_hold(response: &'static [u8]) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 1024];
            let _ = stream.read(&mut req).await;
            stream.write_all(response).await.unwrap();
            // Hold open well past the probe timeout.
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        });
        port
    }

    #[tokio::test]
    async fn http_probe_content_length_socket_held_open() {
        let port = serve_then_hold(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello",
        )
        .await;
        let started = std::time::Instant::now();
        let probe = http_probe(
            "127.0.0.1",
            port,
            "/json/list",
            std::time::Duration::from_secs(4),
        )
        .await
        .unwrap();
        assert_eq!(probe.status, 200);
        assert_eq!(probe.body, "hello");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "must not wait for close/timeout: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn http_probe_chunked_socket_held_open() {
        let port = serve_then_hold(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
        )
        .await;
        let started = std::time::Instant::now();
        let probe = http_probe("127.0.0.1", port, "/", std::time::Duration::from_secs(4))
            .await
            .unwrap();
        assert_eq!(probe.body, "hello world");
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    #[tokio::test]
    async fn http_probe_close_delimited_body() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 1024];
            let _ = stream.read(&mut req).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\n\r\nclose-delimited")
                .await
                .unwrap();
            // Drop closes the socket: body ends here.
        });
        let probe = http_probe("127.0.0.1", port, "/", std::time::Duration::from_secs(4))
            .await
            .unwrap();
        assert_eq!(probe.status, 200);
        assert_eq!(probe.body, "close-delimited");
    }
}
