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
pub mod tizen;
pub mod webos;

use serde::Serialize;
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
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        TcpStream::connect((host, port)),
    )
    .await
    .map_err(|_| {
        DeviceError::msg(format!(
            "Timed out connecting to {host}:{port}. Check the TV is on, Developer Mode is enabled, and both devices are on the same network."
        ))
    })??;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nAccept: */*\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    let mut raw = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        stream.read_to_end(&mut raw),
    )
    .await
    .map_err(|_| DeviceError::msg(format!("Timed out reading from {host}:{port}.")))??;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| DeviceError::msg(format!("Unexpected response from {host}:{port}.")))?;
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status != 200 {
        return Err(DeviceError::msg(format!(
            "{host}:{port} answered HTTP {status} for {path}."
        )));
    }
    // Handle chunked transfer encoding minimally.
    if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        return Ok(dechunk(body));
    }
    Ok(body.to_owned())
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
    fn dechunk_works() {
        assert_eq!(
            dechunk("5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"),
            "hello world"
        );
    }
}
