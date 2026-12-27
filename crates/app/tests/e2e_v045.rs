//! v0.4.5 regression tests, from the LG 2022 bench after v0.4.4:
//! reconnecting a saved device captured traffic, but diagnostics showed
//! Chrome 87, mode "none", no active patterns, and Kilany's pre-existing
//! enabled rule at hits/seen/intercepted 0. The rule was enabled while
//! its scenario ("Malformed JSON") was off, so candidates() was empty
//! and nothing armed — with no explanation anywhere. Fixes: connect
//! arms unconditionally from existing rules, diagnostics name enabled-
//! but-inactive rules, the GUI turns a rule's scenario on when the rule
//! is explicitly enabled, and the watchdog also covers mode "none".

use cdp_interceptor_core::{connect, Action, Engine, Matcher, Rule, RuleSet, Scenario};
use cdp_interceptor_simulator::{Simulator, SimulatorConfig};
use std::time::Duration;

const LOGIN_URL: &str = "https://stg-micro-api.intigral-ott.net/identity-v2/v2/login/codes/abc";
const MALFORMED: &str = "{malformed json,,,";

fn login_codes_rule() -> Rule {
    Rule {
        id: "login-codes".into(),
        name: "login codes malformed".into(),
        matcher: Matcher {
            methods: vec!["GET".into()],
            host_contains: "stg-micro-api.intigral-ott.net".into(),
            path_glob: "/identity-v2/v2/login/codes/*".into(),
            ..Default::default()
        },
        action: Action::ReplaceResponse {
            status: 200,
            headers: [("content-type".into(), "application/json".into())]
                .into_iter()
                .collect(),
            body: MALFORMED.into(),
            header_ops: Vec::new(),
        },
        ..Default::default()
    }
}

async fn wait_for<F: Fn() -> bool>(what: &str, check: F) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !check() {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn pre_enabled_rule_arms_on_connect_and_fires_first_request() {
    // Chrome 87 like the real TV; rule exists BEFORE connect, no toggle.
    let sim = Simulator::start(SimulatorConfig {
        chrome_major: Some(87),
        ..Default::default()
    })
    .await
    .unwrap();
    let engine = Engine::new(RuleSet {
        rules: vec![login_codes_rule()],
        ..Default::default()
    });
    let handle = connect(&sim.ws_url(), engine.clone()).await.unwrap();
    let diag = engine.diagnostics();
    assert_eq!(diag.chrome_major, Some(87), "{diag:?}");
    assert_eq!(diag.mode, "fetch", "armed at connect: {diag:?}");
    assert!(
        diag.active_patterns
            .iter()
            .any(|p| p.contains("stg-micro-api.intigral-ott.net")),
        "{diag:?}"
    );
    assert!(diag.inactive_reason.is_none(), "{diag:?}");

    sim.run_call("GET", LOGIN_URL, None);
    let outcomes = sim.wait_for_outcomes(1, Duration::from_secs(10)).await;
    assert_eq!(outcomes[0].body.as_deref(), Some(MALFORMED));
    wait_for("stats", || {
        engine
            .rule_stats()
            .get("login-codes")
            .map(|s| (s.seen, s.intercepted))
            == Some((1, 1))
    })
    .await;
    handle.disconnect().await;
}

#[tokio::test]
async fn enabled_rule_with_scenario_off_is_named_in_diagnostics() {
    let sim = Simulator::start(SimulatorConfig {
        chrome_major: Some(87),
        ..Default::default()
    })
    .await
    .unwrap();
    let mut rule = login_codes_rule();
    rule.scenario_id = Some("malformed-json".into());
    let engine = Engine::new(RuleSet {
        scenarios: vec![Scenario {
            id: "malformed-json".into(),
            name: "Malformed JSON".into(),
            description: String::new(),
            enabled: false,
        }],
        rules: vec![rule],
        ..Default::default()
    });
    let handle = connect(&sim.ws_url(), engine.clone()).await.unwrap();
    let diag = engine.diagnostics();
    assert_eq!(diag.mode, "none", "{diag:?}");
    assert!(diag.active_patterns.is_empty(), "{diag:?}");
    let reason = diag.inactive_reason.clone().unwrap_or_default();
    assert!(
        reason.contains("login codes malformed") && reason.contains("Malformed JSON"),
        "{diag:?}"
    );

    // Switching the scenario on + refresh arms it (GUI toggle path).
    engine.rules.write().unwrap().scenarios[0].enabled = true;
    handle.refresh_patterns().await;
    let diag = engine.diagnostics();
    assert_eq!(diag.mode, "fetch", "{diag:?}");
    assert!(diag.inactive_reason.is_none(), "{diag:?}");
    sim.run_call("GET", LOGIN_URL, None);
    let outcomes = sim.wait_for_outcomes(1, Duration::from_secs(10)).await;
    assert_eq!(outcomes[0].body.as_deref(), Some(MALFORMED));
    handle.disconnect().await;
}

#[tokio::test]
async fn fetch_silent_chrome87_pre_enabled_rule_watchdog_seen_and_legacy() {
    let sim = Simulator::start(SimulatorConfig {
        fetch_silent: true,
        chrome_major: Some(87),
        ..Default::default()
    })
    .await
    .unwrap();
    let engine = Engine::new(RuleSet {
        rules: vec![login_codes_rule()],
        ..Default::default()
    });
    let handle = connect(&sim.ws_url(), engine.clone()).await.unwrap();
    assert_eq!(engine.diagnostics().mode, "fetch");

    sim.run_call("GET", LOGIN_URL, None);
    let outcomes = sim.wait_for_outcomes(1, Duration::from_secs(10)).await;
    assert!(
        outcomes[0]
            .body
            .as_deref()
            .unwrap_or_default()
            .contains("real-code"),
        "first call passes observed: {outcomes:?}"
    );
    wait_for("watchdog legacy + seen", || {
        engine.diagnostics().mode == "legacy"
            && engine.rule_stats().get("login-codes").map(|s| s.seen) == Some(1)
    })
    .await;
    assert_eq!(engine.diagnostics().matching_observed, 1);

    sim.run_call("GET", LOGIN_URL, None);
    let outcomes = sim.wait_for_outcomes(2, Duration::from_secs(10)).await;
    assert_eq!(outcomes[1].body.as_deref(), Some(MALFORMED));
    handle.disconnect().await;
}
