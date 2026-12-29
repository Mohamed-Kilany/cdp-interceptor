//! MCP end-to-end: spawn the real binary as GUI server (simulator)
//! plus `mcp` stdio server, drive JSON-RPC like an agent would.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};

fn binary() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_cdp-interceptor"))
}

struct McpClient {
    child: Child,
    stdin: std::process::ChildStdin,
    stdout: BufReader<std::process::ChildStdout>,
    next_id: u64,
}

impl McpClient {
    fn spawn(home: &std::path::Path) -> Self {
        let mut child = Command::new(binary())
            .arg("mcp")
            .env("CDP_INTERCEPTOR_HOME", home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mcp");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        McpClient {
            child,
            stdin,
            stdout,
            next_id: 1,
        }
    }

    fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let msg = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        writeln!(self.stdin, "{msg}").expect("write rpc");
        self.stdin.flush().expect("flush rpc");
        let mut line = String::new();
        self.stdout.read_line(&mut line).expect("read rpc");
        let resp: Value = serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("bad JSON-RPC response {line:?}: {e}"));
        assert_eq!(resp["id"], id, "response id mismatch: {resp}");
        resp
    }

    fn notify(&mut self, method: &str) {
        let msg = json!({"jsonrpc": "2.0", "method": method});
        writeln!(self.stdin, "{msg}").expect("write notify");
        self.stdin.flush().expect("flush notify");
    }

    fn tool(&mut self, name: &str, arguments: Value) -> Value {
        let resp = self.call("tools/call", json!({"name": name, "arguments": arguments}));
        resp["result"].clone()
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn mcp_agent_workflow_against_simulator() {
    let home = std::env::temp_dir().join(format!("cdp-interceptor-mcp-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).expect("home dir");

    // GUI server with simulator on a free port; session.json in home.
    let mut server = Command::new(binary())
        .args(["--simulator", "serve", "--port", "0", "--no-open"])
        .env("CDP_INTERCEPTOR_HOME", &home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn server");
    // Wait for session.json.
    let session_path = home.join("session.json");
    for _ in 0..100 {
        if session_path.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(session_path.exists(), "server wrote session.json");

    let mut mcp = McpClient::spawn(&home);

    // initialize + negotiation
    let resp = mcp.call(
        "initialize",
        json!({"protocolVersion": "2025-03-26", "capabilities": {},
               "clientInfo": {"name": "e2e", "version": "0"}}),
    );
    assert_eq!(resp["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(resp["result"]["serverInfo"]["name"], "cdp-interceptor");
    mcp.notify("notifications/initialized");

    // tools/list
    let resp = mcp.call("tools/list", json!({}));
    let tools = resp["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 19);
    assert!(tools.iter().any(|t| t["name"] == "connect_package"));

    // health + state before connect
    let health = mcp.tool("health", json!({}));
    assert_eq!(health["isError"], false);
    assert_eq!(
        health["structuredContent"]["connection"]["status"],
        "disconnected"
    );

    // connect to simulator, traffic flows
    let connected = mcp.tool("connect_device", json!({"platform": "simulator"}));
    assert_eq!(connected["isError"], false, "connect: {connected}");
    std::thread::sleep(std::time::Duration::from_millis(800));
    let traffic = mcp.tool("traffic_query", json!({"limit": 50}));
    assert_eq!(traffic["isError"], false);
    let entries = traffic["structuredContent"]["traffic"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(!entries.is_empty(), "simulator traffic captured: {traffic}");
    let first_id = entries[0]["id"].as_u64().expect("entry id");
    let one = mcp.tool("traffic_get", json!({"id": first_id}));
    assert_eq!(one["isError"], false);

    // rule upsert + scenario toggle + delete
    let upsert = mcp.tool(
        "rule_upsert",
        json!({"rule": {
            "id": "mcp-e2e-rule", "name": "MCP e2e", "enabled": true,
            "priority": 10, "scenario_id": null,
            "match": {"methods": ["GET"], "host_contains": "api.example.com",
                      "path_contains": "/catalog"},
            "action": {"type": "replace_response", "status": 200,
                       "headers": {"Content-Type": "application/json"},
                       "body": "{\"items\":[]}"}
        }}),
    );
    assert_eq!(upsert["isError"], false, "upsert: {upsert}");
    let rules = mcp.tool("rules_list", json!({}));
    assert!(rules["structuredContent"]
        .to_string()
        .contains("mcp-e2e-rule"));
    let deleted = mcp.tool("rule_delete", json!({"id": "mcp-e2e-rule"}));
    assert_eq!(deleted["isError"], false);
    // deleting again is a structured tool error, not a crash
    let again = mcp.tool("rule_delete", json!({"id": "mcp-e2e-rule"}));
    assert_eq!(again["isError"], true);
    assert!(again["structuredContent"]["error"].is_string());

    // breakpoints + paused list
    let bp = mcp.tool(
        "breakpoints_set",
        json!({"request": false, "response": false}),
    );
    assert_eq!(bp["isError"], false);
    let paused = mcp.tool("paused_list", json!({}));
    assert_eq!(paused["isError"], false);

    // resources
    let resp = mcp.call("resources/list", json!({}));
    assert_eq!(
        resp["result"]["resources"]
            .as_array()
            .expect("resources")
            .len(),
        4
    );
    let resp = mcp.call("resources/read", json!({"uri": "cdp://state"}));
    assert!(resp["result"]["contents"][0]["text"]
        .as_str()
        .is_some_and(|t| t.contains("connection")));

    // export HAR to disk
    let har_path = home.join("out.har");
    let exported = mcp.tool("export_har", json!({"path": har_path.to_string_lossy()}));
    assert_eq!(exported["isError"], false, "export: {exported}");
    assert!(har_path.exists());

    // diagnostics + disconnect
    let diag = mcp.tool("diagnostics", json!({}));
    assert_eq!(diag["isError"], false);
    let disc = mcp.tool("disconnect", json!({}));
    assert_eq!(disc["isError"], false);

    drop(mcp);
    let _ = server.kill();
    let _ = server.wait();
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn mcp_without_server_reports_clear_error() {
    let home = std::env::temp_dir().join(format!(
        "cdp-interceptor-mcp-noserver-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).expect("home dir");
    let mut mcp = McpClient::spawn(&home);
    let resp = mcp.call(
        "initialize",
        json!({"protocolVersion": "2025-06-18", "capabilities": {},
               "clientInfo": {"name": "e2e", "version": "0"}}),
    );
    assert_eq!(resp["result"]["protocolVersion"], "2025-06-18");
    let health = mcp.tool("health", json!({}));
    assert_eq!(health["isError"], true);
    assert_eq!(health["structuredContent"]["error"], "server_not_running");
    assert!(health["structuredContent"]["message"]
        .as_str()
        .is_some_and(|m| m.contains("--start")));
    drop(mcp);
    let _ = std::fs::remove_dir_all(&home);
}
