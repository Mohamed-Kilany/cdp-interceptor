//! v0.2 E2E tests: structured matching, cut-offs, header rows, JSON
//! pipeline, breakpoint modes, local/remote mapping and the API servlet,
//! all against the simulated TV.

use cdp_interceptor_core::{
    connect, fetch_remote, Action, Cutoff, Engine, HeaderOp, Matcher, PatchOp, QueryParamMatcher,
    Resolution, Rule, RuleMode, RuleSet,
};
use cdp_interceptor_simulator::{Simulator, SimulatorConfig};
use serde_json::json;
use std::collections::BTreeMap;
use std::time::Duration;

fn rule(id: &str, matcher: Matcher, action: Action) -> Rule {
    Rule {
        id: id.into(),
        name: id.into(),
        matcher,
        action,
        ..Default::default()
    }
}

fn path_matcher(path: &str) -> Matcher {
    Matcher {
        path_contains: path.into(),
        ..Default::default()
    }
}

fn replace(status: u16, body: &str) -> Action {
    Action::ReplaceResponse {
        status,
        headers: [("content-type".into(), "application/json".into())]
            .into_iter()
            .collect(),
        body: body.into(),
        header_ops: Vec::new(),
    }
}

async fn setup(
    rules: Vec<Rule>,
) -> (
    Simulator,
    std::sync::Arc<Engine>,
    cdp_interceptor_core::SessionHandle,
) {
    let sim = Simulator::start(SimulatorConfig::default()).await.unwrap();
    let engine = Engine::new(RuleSet {
        version: 2,
        scenarios: Vec::new(),
        rules,
    });
    let handle = connect(&sim.ws_url(), engine.clone()).await.unwrap();
    (sim, engine, handle)
}

#[tokio::test]
async fn query_order_matching_and_cutoff_budget() {
    let mut r = rule(
        "catalog-gb",
        Matcher {
            path_contains: "/api/catalog".into(),
            query_params: vec![
                QueryParamMatcher {
                    name: "country".into(),
                    value: "GB".into(),
                    mode: "exact".into(),
                },
                QueryParamMatcher {
                    name: "limit".into(),
                    value: "10".into(),
                    mode: "exact".into(),
                },
            ],
            query_mode: "exact".into(),
            query_ignore: vec!["_ts".into(), "sig".into()],
            ..Default::default()
        },
        replace(200, r#"{"items":[],"total":0,"mapped":true}"#),
    );
    r.cutoff = Cutoff {
        max_hits: Some(2),
        ..Default::default()
    };
    let (sim, engine, handle) = setup(vec![r]).await;
    // Parameter order differs each time; volatile params are ignored.
    sim.run_call(
        "GET",
        "https://api.example.com/api/catalog?limit=10&country=GB&_ts=1",
        None,
    );
    sim.run_call(
        "GET",
        "https://api.example.com/api/catalog?sig=abc&country=GB&limit=10",
        None,
    );
    // Budget exhausted: third call passes through to the real backend.
    sim.run_call(
        "GET",
        "https://api.example.com/api/catalog?country=GB&limit=10&_ts=3",
        None,
    );
    // Different country: never matches.
    sim.run_call(
        "GET",
        "https://api.example.com/api/catalog?country=FR&limit=10",
        None,
    );
    let outcomes = sim.wait_for_outcomes(4, Duration::from_secs(10)).await;
    assert_eq!(outcomes.len(), 4, "{outcomes:?}");
    assert!(outcomes[0].body.as_deref().unwrap().contains("mapped"));
    assert!(outcomes[1].body.as_deref().unwrap().contains("mapped"));
    assert!(outcomes[2].body.as_deref().unwrap().contains("\"total\":2"));
    assert!(outcomes[3].body.as_deref().unwrap().contains("\"total\":2"));
    let stats = engine.rule_stats();
    assert_eq!(stats["catalog-gb"].intercepted, 2);
    assert_eq!(stats["catalog-gb"].remaining, Some(0));
    handle.disconnect().await;
}

#[tokio::test]
async fn header_rows_query_rewrite_and_response_modification() {
    let modify_req = rule(
        "echo-headers",
        path_matcher("/api/echo"),
        Action::ModifyRequest {
            method: None,
            url: None,
            headers: BTreeMap::new(),
            body: None,
            remove_headers: vec!["authorization".into()],
            header_ops: vec![
                HeaderOp {
                    name: "x-test-mode".into(),
                    value: "on".into(),
                    enabled: true,
                    op: "set".into(),
                },
                HeaderOp {
                    name: "x-disabled".into(),
                    value: "no".into(),
                    enabled: false,
                    op: "set".into(),
                },
            ],
            find_replace: Vec::new(),
            body_file: None,
            set_query: [("country".into(), "GB".into())].into_iter().collect(),
            remove_query: vec!["_ts".into()],
        },
    );
    let modify_resp = rule(
        "profile-401",
        Matcher {
            url_regex: r"/api/profile".into(),
            ..Default::default()
        },
        Action::ModifyResponse {
            status: Some(401),
            headers: BTreeMap::new(),
            remove_headers: Vec::new(),
            header_ops: vec![HeaderOp {
                name: "retry-after".into(),
                value: "30".into(),
                enabled: true,
                op: "set".into(),
            }],
            body: Some(r#"{"error":"expired","path":"{{path}}"}"#.into()),
            patch_ops: Vec::new(),
            find_replace: Vec::new(),
        },
    );
    let (sim, _engine, handle) = setup(vec![modify_req, modify_resp]).await;
    sim.run_call("GET", "https://api.example.com/api/echo?_ts=9", None);
    sim.run_call("GET", "https://api.example.com/api/profile", None);
    let outcomes = sim.wait_for_outcomes(2, Duration::from_secs(10)).await;
    assert_eq!(outcomes.len(), 2, "{outcomes:?}");
    let echo: serde_json::Value =
        serde_json::from_str(outcomes[0].body.as_deref().unwrap()).unwrap();
    assert_eq!(echo["headers"]["x-test-mode"], json!("on"));
    assert!(echo["headers"].get("authorization").is_none());
    assert!(echo["headers"].get("x-disabled").is_none());
    assert!(echo["url"].as_str().unwrap().contains("country=GB"));
    assert!(!echo["url"].as_str().unwrap().contains("_ts"));
    assert_eq!(outcomes[1].status, Some(401));
    assert_eq!(
        outcomes[1].headers.get("retry-after").map(|s| s.as_str()),
        Some("30")
    );
    assert!(outcomes[1]
        .body
        .as_deref()
        .unwrap()
        .contains("/api/profile"));
    handle.disconnect().await;
}

#[tokio::test]
async fn pipeline_request_and_response_stages_with_json_wildcard() {
    let pipeline = rule(
        "pipeline",
        path_matcher("/api/catalog"),
        Action::Pipeline {
            request: Some(Box::new(Action::ModifyRequest {
                method: None,
                url: None,
                headers: BTreeMap::new(),
                body: None,
                remove_headers: Vec::new(),
                header_ops: Vec::new(),
                find_replace: Vec::new(),
                body_file: None,
                set_query: [("limit".into(), "1".into())].into_iter().collect(),
                remove_query: Vec::new(),
            })),
            response: Some(Box::new(Action::ModifyResponse {
                status: Some(202),
                headers: BTreeMap::new(),
                remove_headers: Vec::new(),
                header_ops: Vec::new(),
                body: None,
                patch_ops: vec![PatchOp {
                    op: "set".into(),
                    path: "$.items[*].title".into(),
                    value: json!("Patched"),
                }],
                find_replace: Vec::new(),
            })),
        },
    );
    let (sim, engine, handle) = setup(vec![pipeline]).await;
    sim.run_call("GET", "https://api.example.com/api/catalog", None);
    let outcomes = sim.wait_for_outcomes(1, Duration::from_secs(10)).await;
    assert_eq!(outcomes[0].status, Some(202));
    let body: serde_json::Value =
        serde_json::from_str(outcomes[0].body.as_deref().unwrap()).unwrap();
    assert_eq!(body["items"][0]["title"], json!("Patched"));
    assert_eq!(body["items"][1]["title"], json!("Patched"));
    let traffic = engine.traffic.lock().unwrap().clone();
    assert!(traffic[0].stage_badges.contains(&"response".to_owned()));
    assert!(traffic[0]
        .original_response_body
        .as_deref()
        .unwrap()
        .contains("Film One"));
    handle.disconnect().await;
}

#[tokio::test]
async fn response_status_matcher_recovers_5xx() {
    let recover = rule(
        "recover-5xx",
        Matcher {
            path_contains: "/api/unavailable".into(),
            response_status_classes: vec![5],
            ..Default::default()
        },
        replace(200, r#"{"recovered":true}"#),
    );
    let (sim, _engine, handle) = setup(vec![recover]).await;
    sim.run_call("GET", "https://api.example.com/api/unavailable", None);
    let outcomes = sim.wait_for_outcomes(1, Duration::from_secs(10)).await;
    // ReplaceResponse at response stage fulfils with the recovery body.
    assert_eq!(outcomes[0].status, Some(200), "{outcomes:?}");
    assert!(outcomes[0].body.as_deref().unwrap().contains("recovered"));
    handle.disconnect().await;
}

#[tokio::test]
async fn local_file_mapping_reloads_and_reports_missing() {
    let dir = std::env::temp_dir().join(format!("cdpi-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("catalog.json");
    std::fs::write(&file, r#"{"items":[],"version":1}"#).unwrap();
    let local = rule(
        "local-catalog",
        path_matcher("/api/catalog"),
        Action::LocalFile {
            path: file.to_string_lossy().into_owned(),
            status: 200,
            headers: BTreeMap::new(),
            header_ops: Vec::new(),
            content_type: None,
            template: false,
        },
    );
    let (sim, _engine, handle) = setup(vec![local]).await;
    sim.run_call("GET", "https://api.example.com/api/catalog", None);
    let outcomes = sim.wait_for_outcomes(1, Duration::from_secs(10)).await;
    assert!(outcomes[0]
        .body
        .as_deref()
        .unwrap()
        .contains("\"version\":1"));
    assert_eq!(
        outcomes[0].headers.get("content-type").map(|s| s.as_str()),
        Some("application/json")
    );
    // Edit on disk: next hit serves the new contents without restarting.
    std::fs::write(&file, r#"{"items":[],"version":2}"#).unwrap();
    sim.run_call("GET", "https://api.example.com/api/catalog", None);
    let outcomes = sim.wait_for_outcomes(2, Duration::from_secs(10)).await;
    assert!(outcomes[1]
        .body
        .as_deref()
        .unwrap()
        .contains("\"version\":2"));
    // Delete: clear 502 error state instead of a hang.
    std::fs::remove_file(&file).unwrap();
    sim.run_call("GET", "https://api.example.com/api/catalog", None);
    let outcomes = sim.wait_for_outcomes(3, Duration::from_secs(10)).await;
    assert_eq!(outcomes[2].status, Some(502));
    assert!(outcomes[2]
        .body
        .as_deref()
        .unwrap()
        .contains("local_file_missing"));
    handle.disconnect().await;
}

async fn spawn_upstream(body: &'static str) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    port
}

#[tokio::test]
async fn remote_mapping_and_fallback() {
    let upstream = spawn_upstream(r#"{"from":"staging"}"#).await;
    let remote = rule(
        "remote-catalog",
        path_matcher("/api/catalog"),
        Action::RemoteMap {
            base_url: Some(format!("http://127.0.0.1:{upstream}")),
            url_template: None,
            forward_method: true,
            forward_headers: true,
            forward_body: true,
            timeout_ms: 5000,
            fallback: "fail".into(),
            fallback_status: 502,
            fallback_body: String::new(),
        },
    );
    // Nothing listening on port 1: fallback passes the original through.
    let fallback = rule(
        "remote-profile",
        path_matcher("/api/profile"),
        Action::RemoteMap {
            base_url: Some("http://127.0.0.1:1".into()),
            url_template: None,
            forward_method: true,
            forward_headers: false,
            forward_body: false,
            timeout_ms: 1000,
            fallback: "pass_original".into(),
            fallback_status: 502,
            fallback_body: String::new(),
        },
    );
    let (sim, _engine, handle) = setup(vec![remote, fallback]).await;
    sim.run_call("GET", "https://api.example.com/api/catalog?limit=10", None);
    sim.run_call("GET", "https://api.example.com/api/profile", None);
    let outcomes = sim.wait_for_outcomes(2, Duration::from_secs(15)).await;
    assert_eq!(outcomes.len(), 2, "{outcomes:?}");
    assert!(outcomes[0].body.as_deref().unwrap().contains("staging"));
    assert!(outcomes[1].body.as_deref().unwrap().contains("Kilany"));
    handle.disconnect().await;
}

#[tokio::test]
async fn per_rule_breakpoint_mode_with_limit() {
    let mut bp = rule("break-catalog", path_matcher("/api/catalog"), Action::Pass);
    bp.mode = RuleMode::BreakpointRequest;
    bp.break_limit = Some(1);
    let (sim, engine, handle) = setup(vec![bp]).await;
    sim.run_call("GET", "https://api.example.com/api/catalog", None);
    // Wait for the pause, then fulfil with an edited response.
    let mut paused_id = None;
    for _ in 0..100 {
        let paused = engine.paused_list();
        if let Some(first) = paused.first() {
            paused_id = Some(first.id.clone());
            assert_eq!(first.rule_name.as_deref(), Some("break-catalog"));
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let paused_id = paused_id.expect("request should pause at the rule breakpoint");
    assert!(engine.resolve_paused(
        &paused_id,
        Resolution {
            action: "fulfill".into(),
            status: Some(200),
            body: Some(r#"{"edited":true}"#.into()),
            ..Default::default()
        },
    ));
    let outcomes = sim.wait_for_outcomes(1, Duration::from_secs(10)).await;
    assert!(outcomes[0].body.as_deref().unwrap().contains("edited"));
    // Break limit exhausted: second call flows without pausing.
    sim.run_call("GET", "https://api.example.com/api/catalog", None);
    let outcomes = sim.wait_for_outcomes(2, Duration::from_secs(10)).await;
    assert!(outcomes[1].body.as_deref().unwrap().contains("\"total\":2"));
    assert!(engine.paused_list().is_empty());
    handle.disconnect().await;
}

#[tokio::test]
async fn templating_with_regex_captures() {
    let templated = rule(
        "user-template",
        Matcher {
            url_regex: r"/api/users/(?<id>\d+)".into(),
            ..Default::default()
        },
        replace(
            200,
            r#"{"id":"{{capture.id}}","method":"{{method}}","country":"{{query.country}}"}"#,
        ),
    );
    let (sim, _engine, handle) = setup(vec![templated]).await;
    sim.run_call(
        "GET",
        "https://api.example.com/api/users/42?country=GB",
        None,
    );
    let outcomes = sim.wait_for_outcomes(1, Duration::from_secs(10)).await;
    let body = outcomes[0].body.as_deref().unwrap();
    assert!(body.contains("\"id\":\"42\""), "{body}");
    assert!(body.contains("\"country\":\"GB\""), "{body}");
    handle.disconnect().await;
}

/// Full binary test: GUI API + servlet serving + remote mapping pointing at
/// the servlet, exactly as a tester would use it.
#[tokio::test]
async fn servlet_serves_and_remote_mapping_points_at_it() {
    use std::io::{BufRead, BufReader};
    let home = std::env::temp_dir().join(format!("cdpi-home-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_cdp-interceptor"))
        .args(["serve", "--port", "0", "--no-open"])
        .env("HOME", &home)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if line.contains("token=") {
                let _ = tx.send(line);
                break;
            }
        }
    });
    let line = rx
        .recv_timeout(Duration::from_secs(15))
        .expect("GUI URL printed");
    let gui_url = line
        .split_whitespace()
        .find(|w| w.starts_with("http://"))
        .unwrap()
        .to_owned();
    let (base, token) = gui_url.split_once("/?token=").unwrap();
    let auth: BTreeMap<String, String> = [
        ("x-token".into(), token.to_owned()),
        ("content-type".into(), "application/json".into()),
    ]
    .into_iter()
    .collect();

    // Install a rule the servlet will serve.
    let ruleset = json!({
        "version": 2,
        "scenarios": [],
        "rules": [{
            "id": "servlet-catalog",
            "name": "Servlet catalogue",
            "enabled": true,
            "match": {"path_contains": "/api/catalog"},
            "action": {"type": "replace_response", "status": 200,
                       "headers": {"content-type": "application/json"},
                       "body": "{\"items\":[],\"from\":\"servlet\"}"}
        }]
    });
    let (status, _, _) = fetch_remote(
        "POST",
        &format!("{base}/api/import/rules"),
        &auth,
        Some(&ruleset.to_string()),
        5000,
    )
    .await
    .unwrap();
    assert_eq!(status, 200);

    // Pick a free servlet port and enable it (loopback; LAN is opt-in).
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let servlet_port = free.local_addr().unwrap().port();
    drop(free);
    let (status, _, body) = fetch_remote(
        "POST",
        &format!("{base}/api/servlet"),
        &auth,
        Some(
            &json!({"enabled": true, "lan": false, "port": servlet_port, "token": ""}).to_string(),
        ),
        5000,
    )
    .await
    .unwrap();
    assert_eq!(status, 200, "{body}");

    // The servlet serves the rule response directly.
    let (status, _, body) = fetch_remote(
        "GET",
        &format!("http://127.0.0.1:{servlet_port}/api/catalog"),
        &BTreeMap::new(),
        None,
        5000,
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert!(body.contains("servlet"), "{body}");

    // And a remote-mapping rule can point at the servlet.
    let remote = rule(
        "to-servlet",
        path_matcher("/api/catalog"),
        Action::RemoteMap {
            base_url: Some(format!("http://127.0.0.1:{servlet_port}")),
            url_template: None,
            forward_method: true,
            forward_headers: false,
            forward_body: false,
            timeout_ms: 5000,
            fallback: "fail".into(),
            fallback_status: 502,
            fallback_body: String::new(),
        },
    );
    let (sim, _engine, handle) = setup(vec![remote]).await;
    sim.run_call("GET", "https://api.example.com/api/catalog", None);
    let outcomes = sim.wait_for_outcomes(1, Duration::from_secs(10)).await;
    assert!(outcomes[0].body.as_deref().unwrap().contains("servlet"));
    handle.disconnect().await;
    let _ = child.kill();
    let _ = child.wait();
}
