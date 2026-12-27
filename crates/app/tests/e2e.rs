//! End-to-end tests: real CDP session engine against the simulated TV.

use cdp_interceptor_core::{
    builtin_ruleset, connect, Action, Breakpoints, Engine, Matcher, PatchOp, Resolution, Rule,
    RuleSet,
};
use cdp_interceptor_simulator::{Simulator, SimulatorConfig};
use serde_json::json;
use std::collections::BTreeMap;
use std::time::Duration;

fn rule(id: &str, path: &str, action: Action) -> Rule {
    Rule {
        id: id.into(),
        name: id.into(),
        matcher: Matcher {
            path_contains: path.into(),
            ..Default::default()
        },
        action,
        ..Default::default()
    }
}

#[tokio::test]
async fn replace_patch_sequence_and_pass() {
    let sim = Simulator::start(SimulatorConfig::default()).await.unwrap();
    let rules = RuleSet {
        version: 1,
        scenarios: Vec::new(),
        rules: vec![
            rule(
                "empty-catalog",
                "/api/catalog",
                Action::ReplaceResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: r#"{"items":[],"total":0}"#.into(),
                    header_ops: Vec::new(),
                },
            ),
            rule(
                "premium-profile",
                "/api/profile",
                Action::PatchJson {
                    ops: vec![
                        PatchOp {
                            op: "set".into(),
                            path: "$.premium".into(),
                            value: json!(true),
                        },
                        PatchOp {
                            op: "set".into(),
                            path: "$.limits.screens".into(),
                            value: json!(4),
                        },
                    ],
                },
            ),
            rule(
                "flaky",
                "/api/flaky",
                Action::Sequence {
                    steps: vec![
                        Action::ReplaceResponse {
                            status: 500,
                            headers: BTreeMap::new(),
                            body: "{}".into(),
                            header_ops: Vec::new(),
                        },
                        Action::ReplaceResponse {
                            status: 500,
                            headers: BTreeMap::new(),
                            body: "{}".into(),
                            header_ops: Vec::new(),
                        },
                        Action::Pass,
                    ],
                },
            ),
        ],
    };
    let engine = Engine::new(rules);
    let handle = connect(&sim.ws_url(), engine.clone()).await.unwrap();
    assert!(handle.capabilities.fetch);
    sim.run_app_traffic();
    let outcomes = sim.wait_for_outcomes(6, Duration::from_secs(10)).await;
    assert_eq!(outcomes.len(), 6, "outcomes: {outcomes:?}");

    // Catalog replaced.
    assert_eq!(outcomes[0].status, Some(200));
    assert!(outcomes[0].body.as_deref().unwrap().contains("\"total\":0"));
    // Login passed through untouched.
    assert!(outcomes[1].body.as_deref().unwrap().contains("real-token"));
    // Profile patched at response stage.
    let profile: serde_json::Value =
        serde_json::from_str(outcomes[2].body.as_deref().unwrap()).unwrap();
    assert_eq!(profile["premium"], json!(true));
    assert_eq!(profile["limits"]["screens"], json!(4));
    assert_eq!(profile["name"], json!("Kilany"));
    // Flaky sequence: 500, 500, 200.
    assert_eq!(outcomes[3].status, Some(500));
    assert_eq!(outcomes[4].status, Some(500));
    assert_eq!(outcomes[5].status, Some(200));

    // Traffic recorded with redacted authorization.
    let traffic = engine.traffic.lock().unwrap().clone();
    assert_eq!(traffic.len(), 6);
    assert!(traffic.iter().all(|t| {
        t.request_headers
            .get("authorization")
            .map(|v| v.contains("redacted"))
            .unwrap_or(true)
    }));
    handle.disconnect().await;
}

#[tokio::test]
async fn fail_and_status_and_delay() {
    let sim = Simulator::start(SimulatorConfig {
        flavour: "tizen".into(),
        legacy_only: false,
        ..Default::default()
    })
    .await
    .unwrap();
    let mut slow = rule(
        "slow-login",
        "/api/login",
        Action::SetStatus { status: 503 },
    );
    slow.delay_ms = 300;
    let rules = RuleSet {
        version: 1,
        scenarios: Vec::new(),
        rules: vec![
            rule(
                "offline-catalog",
                "/api/catalog",
                Action::Fail {
                    error_reason: "InternetDisconnected".into(),
                },
            ),
            slow,
        ],
    };
    let engine = Engine::new(rules);
    let handle = connect(&sim.ws_url(), engine.clone()).await.unwrap();
    let started = std::time::Instant::now();
    sim.run_app_traffic();
    let outcomes = sim.wait_for_outcomes(6, Duration::from_secs(10)).await;
    assert_eq!(outcomes.len(), 6);
    assert_eq!(outcomes[0].kind, "error");
    assert_eq!(outcomes[0].error.as_deref(), Some("InternetDisconnected"));
    assert_eq!(outcomes[1].status, Some(503));
    assert!(started.elapsed() >= Duration::from_millis(300));
    handle.disconnect().await;
}

#[tokio::test]
async fn manual_breakpoint_edit_and_continue() {
    let sim = Simulator::start(SimulatorConfig::default()).await.unwrap();
    let engine = Engine::new(RuleSet::default());
    *engine.breakpoints.write().unwrap() = Breakpoints {
        request: true,
        response: false,
    };
    let handle = connect(&sim.ws_url(), engine.clone()).await.unwrap();
    sim.run_app_traffic();
    // Resolve each paused request as it appears; fulfill the catalog call.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while sim.outcomes().len() < 6 && tokio::time::Instant::now() < deadline {
        for paused in engine.paused_list() {
            if paused.url.contains("/api/catalog") {
                engine.resolve_paused(
                    &paused.id,
                    Resolution {
                        action: "fulfill".into(),
                        status: Some(418),
                        body: Some(r#"{"teapot":true}"#.into()),
                        ..Default::default()
                    },
                );
            } else {
                engine.resolve_paused(
                    &paused.id,
                    Resolution {
                        action: "continue".into(),
                        ..Default::default()
                    },
                );
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let outcomes = sim.outcomes();
    assert_eq!(outcomes.len(), 6, "outcomes: {outcomes:?}");
    assert_eq!(outcomes[0].status, Some(418));
    assert!(outcomes[0].body.as_deref().unwrap().contains("teapot"));
    handle.disconnect().await;
}

#[tokio::test]
async fn legacy_network_fallback() {
    let sim = Simulator::start(SimulatorConfig {
        flavour: "webos".into(),
        legacy_only: true,
        ..Default::default()
    })
    .await
    .unwrap();
    let rules = RuleSet {
        version: 1,
        scenarios: Vec::new(),
        rules: vec![rule(
            "empty-catalog",
            "/api/catalog",
            Action::ReplaceResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: r#"{"items":[],"total":0}"#.into(),
                header_ops: Vec::new(),
            },
        )],
    };
    let engine = Engine::new(rules);
    let handle = connect(&sim.ws_url(), engine.clone()).await.unwrap();
    assert!(!handle.capabilities.fetch);
    assert!(handle.capabilities.legacy_network);
    sim.run_app_traffic();
    let outcomes = sim.wait_for_outcomes(6, Duration::from_secs(10)).await;
    assert_eq!(outcomes.len(), 6, "outcomes: {outcomes:?}");
    assert!(outcomes[0].body.as_deref().unwrap().contains("\"total\":0"));
    assert!(outcomes[1].body.as_deref().unwrap().contains("real-token"));
    handle.disconnect().await;
}

#[tokio::test]
async fn builtin_scenarios_gate_rules() {
    let sim = Simulator::start(SimulatorConfig::default()).await.unwrap();
    let mut set = builtin_ruleset();
    set.scenarios
        .iter_mut()
        .find(|s| s.id == "expired-token")
        .unwrap()
        .enabled = true;
    let engine = Engine::new(set);
    let handle = connect(&sim.ws_url(), engine.clone()).await.unwrap();
    sim.run_app_traffic();
    let outcomes = sim.wait_for_outcomes(6, Duration::from_secs(10)).await;
    assert_eq!(outcomes.len(), 6);
    // Catalog has no /api/ in path? It does: /api/catalog -> 401.
    assert!(outcomes.iter().all(|o| o.status == Some(401)));
    handle.disconnect().await;
}

#[tokio::test]
async fn discovery_via_device_layer() {
    let sim = Simulator::start(SimulatorConfig::default()).await.unwrap();
    let device = cdp_interceptor_device::connect_chromium("127.0.0.1", sim.port)
        .await
        .unwrap();
    assert_eq!(device.targets.len(), 2); // app tab + second tab (v0.3)
    assert!(device.ws_url.contains("/devtools/page/sim-1"));
}
