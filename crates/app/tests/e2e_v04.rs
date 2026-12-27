//! v0.4 E2E tests: simulator gating (hidden unless --simulator /
//! CDP_INTERCEPTOR_SIMULATOR=1) and saved-device CRUD with passphrase
//! redaction, against the real binary and its HTTP API.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Server {
    child: Child,
    port: u16,
    token: String,
    home: std::path::PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

fn start_server(extra_args: &[&str], simulator_env: bool) -> Server {
    let home = std::env::temp_dir().join(format!(
        "cdp-interceptor-v04-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cdp-interceptor"));
    cmd.args(["serve", "--port", "0", "--no-open"])
        .args(extra_args)
        .env("CDP_INTERCEPTOR_HOME", &home)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if simulator_env {
        cmd.env("CDP_INTERCEPTOR_SIMULATOR", "1");
    } else {
        cmd.env_remove("CDP_INTERCEPTOR_SIMULATOR");
    }
    let mut child = cmd.spawn().expect("spawn cdp-interceptor");
    let stdout = child.stdout.take().expect("stdout");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    let (mut port, mut token) = (0u16, String::new());
    while Instant::now() < deadline {
        let line = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("server prints its GUI URL");
        if let Some(url) = line.strip_prefix("Open the GUI: ") {
            // http://127.0.0.1:<port>/?token=<token>
            let authority = url.trim_start_matches("http://127.0.0.1:");
            let (p, rest) = authority.split_once('/').expect("url shape");
            port = p.parse().expect("port");
            token = rest.trim_start_matches("?token=").trim().to_owned();
            break;
        }
    }
    assert!(
        port != 0 && !token.is_empty(),
        "server did not report a URL"
    );
    Server {
        child,
        port,
        token,
        home,
    }
}

impl Server {
    fn http(&self, method: &str, path: &str, body: Option<&Value>) -> (u16, Value, String) {
        let payload = body.map(|b| b.to_string()).unwrap_or_default();
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Token: {}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.token,
            payload.len(),
            payload
        );
        stream.write_all(request.as_bytes()).unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).unwrap();
        let status: u16 = raw
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let body_text = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
        // Responses may be chunked; our JSON bodies are small and axum sets
        // content-length for Json, so a direct parse is expected to work.
        let value: Value = serde_json::from_str(body_text).unwrap_or(Value::Null);
        (status, value, raw)
    }
}

#[test]
fn simulator_gated_off_and_devices_crud_redacts_passphrase() {
    let server = start_server(&[], false);

    let (status, state, _) = server.http("GET", "/api/state", None);
    assert_eq!(status, 200);
    assert_eq!(state["simulator_enabled"], json!(false));
    assert_eq!(state["devices"], json!([]));
    assert_eq!(
        state["working_dir"],
        json!(server.home.display().to_string())
    );
    assert_eq!(state["progress"]["active"], json!(false));

    // Simulator platform is refused while gated off.
    let (status, body, _) = server.http(
        "POST",
        "/api/connect",
        Some(&json!({"platform": "simulator"})),
    );
    assert_eq!(status, 400, "simulator connect must be gated: {body}");

    // Create a saved device; the passphrase must never come back.
    let (status, body, raw) = server.http(
        "POST",
        "/api/devices",
        Some(&json!({
            "name": "Living room TV",
            "platform": "webos",
            "host": "192.168.1.50",
            "passphrase": "s3cret-passphrase"
        })),
    );
    assert_eq!(status, 200, "{body}");
    assert!(
        !raw.contains("s3cret-passphrase"),
        "passphrase leaked: {raw}"
    );
    let device = &body["device"];
    assert_eq!(device["has_passphrase"], json!(true));
    assert!(device.get("passphrase").is_none());
    let id = device["id"].as_str().expect("device id").to_owned();
    assert!(!id.is_empty());

    let (status, body, raw) = server.http("GET", "/api/devices", None);
    assert_eq!(status, 200);
    assert!(!raw.contains("s3cret-passphrase"));
    assert_eq!(body["devices"].as_array().map(|d| d.len()), Some(1));

    // Edit with an empty passphrase keeps the stored one.
    let (status, body, raw) = server.http(
        "POST",
        "/api/devices",
        Some(&json!({
            "id": id,
            "name": "Renamed TV",
            "platform": "webos",
            "host": "192.168.1.51",
            "passphrase": ""
        })),
    );
    assert_eq!(status, 200, "{body}");
    assert!(!raw.contains("s3cret-passphrase"));
    assert_eq!(body["device"]["name"], json!("Renamed TV"));
    assert_eq!(body["device"]["has_passphrase"], json!(true));

    // State carries the redacted list too.
    let (_, state, raw) = server.http("GET", "/api/state", None);
    assert!(!raw.contains("s3cret-passphrase"));
    assert_eq!(state["devices"][0]["name"], json!("Renamed TV"));

    // Garbage package inspect is a clean 400, profiles start empty.
    let (status, _, _) = server.http(
        "POST",
        "/api/package/inspect",
        Some(&json!({"file_name": "app.ipk", "data_base64": "aGVsbG8="})),
    );
    assert_eq!(status, 400);
    let (status, body, _) = server.http("GET", "/api/tizen/profiles", None);
    assert_eq!(status, 200);
    assert_eq!(body["profiles"], json!([]));

    // Delete removes it.
    let (status, body, _) = server.http("POST", "/api/devices/delete", Some(&json!({"id": id})));
    assert_eq!(status, 200);
    assert_eq!(body["deleted"], json!(true));
    let (_, body, _) = server.http("GET", "/api/devices", None);
    assert_eq!(body["devices"], json!([]));
}

#[test]
fn simulator_enabled_via_env_or_flag_connects() {
    for (args, env) in [(&[][..], true), (&["--simulator"][..], false)] {
        let server = start_server(args, env);
        let (status, state, _) = server.http("GET", "/api/state", None);
        assert_eq!(status, 200);
        assert_eq!(state["simulator_enabled"], json!(true));

        let (status, body, _) = server.http(
            "POST",
            "/api/connect",
            Some(&json!({"platform": "simulator", "save_device": false})),
        );
        assert_eq!(status, 200, "simulator connect failed: {body}");

        let (_, state, _) = server.http("GET", "/api/state", None);
        assert_eq!(state["connection"]["status"], json!("connected"));
        assert_eq!(state["connection"]["platform"], json!("simulator"));
        assert_eq!(state["progress"]["stage"], json!("live"));
        assert_eq!(state["progress"]["active"], json!(false));

        let (status, _, _) = server.http("POST", "/api/disconnect", Some(&json!({})));
        assert_eq!(status, 200);
    }
}
