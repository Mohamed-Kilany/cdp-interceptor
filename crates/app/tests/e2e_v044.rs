//! v0.4.4 regression tests, from the real LG 2022 / webOS 4.6 bench:
//! traffic was captured via Network observation, but an enabled rule
//! (GET stg-micro-api.intigral-ott.net /identity-v2/v2/login/codes/* ->
//! ReplaceResponse malformed JSON) never fired and real 200s kept flowing.
//! Root cause: the old engine (Chrome ~53) accepted `Fetch.enable` and
//! never emitted `Fetch.requestPaused`; treating enable-success as proof
//! was a false positive. Fixes: Chrome < 59 goes straight to legacy, a
//! runtime watchdog falls back to legacy when matching traffic passes an
//! unverified Fetch, and diagnostics expose mode/verified/patterns/errors.

use cdp_interceptor_core::{
    connect, glob_matches, Action, Engine, Matcher, PatchOp, RequestView, Rule, RuleSet,
    TrafficEntry,
};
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

async fn enable_rule_after_connect(
    engine: &Engine,
    handle: &cdp_interceptor_core::SessionHandle,
    rule: Rule,
) {
    engine.rules.write().unwrap().rules = vec![rule];
    handle.refresh_patterns().await;
}

async fn wait_for<F: Fn() -> bool>(what: &str, check: F) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !check() {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn traffic(engine: &Engine) -> Vec<TrafficEntry> {
    engine.traffic.lock().unwrap().clone()
}

#[test]
fn host_path_wildcard_matcher_matches_intigral_login_codes() {
    let rule = login_codes_rule();
    let view = RequestView {
        method: "GET".into(),
        url: LOGIN_URL.into(),
        ..Default::default()
    };
    assert!(
        rule.matcher.matches(&view),
        "{:?}",
        rule.matcher.explain(&view)
    );
    // The host-narrowed CDP urlPattern fetch_patterns derives for it.
    assert!(glob_matches("*stg-micro-api.intigral-ott.net*", LOGIN_URL));
    assert!(!glob_matches(
        "*stg-micro-api.intigral-ott.net*",
        "https://api.example.com/api/catalog"
    ));
}

#[tokio::test]
async fn rule_enabled_after_connect_fires_in_fetch_mode() {
    let sim = Simulator::start(SimulatorConfig::default()).await.unwrap();
    let engine = Engine::new(RuleSet::default());
    let handle = connect(&sim.ws_url(), engine.clone()).await.unwrap();
    assert_eq!(engine.diagnostics().mode, "none");

    enable_rule_after_connect(&engine, &handle, login_codes_rule()).await;
    let diag = engine.diagnostics();
    assert_eq!(diag.mode, "fetch", "{diag:?}");
    assert!(!diag.verified, "no Fetch event seen yet: {diag:?}");
    assert!(
        diag.active_patterns
            .iter()
            .any(|p| p.contains("stg-micro-api.intigral-ott.net")),
        "{diag:?}"
    );

    sim.run_call("GET", LOGIN_URL, None);
    let outcomes = sim.wait_for_outcomes(1, Duration::from_secs(10)).await;
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].status, Some(200));
    assert_eq!(outcomes[0].body.as_deref(), Some(MALFORMED));

    wait_for("traffic recorded", || {
        traffic(&engine)
            .iter()
            .any(|e| e.action_taken.as_deref() == Some("response replaced"))
    })
    .await;
    let entries = traffic(&engine);
    assert_eq!(entries.len(), 1, "no duplicate observed+fetch entries");
    assert_eq!(
        entries[0].matched_rule.as_deref(),
        Some("login codes malformed")
    );
    assert_eq!(
        entries[0].action_taken.as_deref(),
        Some("response replaced")
    );
    let stats = &engine.rule_stats()["login-codes"];
    assert_eq!((stats.seen, stats.intercepted), (1, 1));
    assert!(stats.last_hit_at.is_some());
    let diag = engine.diagnostics();
    assert!(diag.verified && diag.fetch_events >= 1, "{diag:?}");
    handle.disconnect().await;
}

#[tokio::test]
async fn fetch_silent_falls_back_to_legacy_and_next_call_is_replaced() {
    // Fetch.enable returns ok, Fetch.requestPaused never arrives — the
    // exact webOS 4.6 behaviour. First matching call passes observed,
    // the watchdog switches to legacy, the next call is intercepted.
    let sim = Simulator::start(SimulatorConfig {
        fetch_silent: true,
        ..Default::default()
    })
    .await
    .unwrap();
    let engine = Engine::new(RuleSet::default());
    let handle = connect(&sim.ws_url(), engine.clone()).await.unwrap();
    assert!(handle.capabilities.fetch, "probe falsely 'proves' Fetch");
    enable_rule_after_connect(&engine, &handle, login_codes_rule()).await;
    assert_eq!(engine.diagnostics().mode, "fetch");

    sim.run_call("GET", LOGIN_URL, None);
    let outcomes = sim.wait_for_outcomes(1, Duration::from_secs(10)).await;
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].status, Some(200), "real backend answer");
    assert!(
        outcomes[0].body.as_deref().unwrap().contains("real-code"),
        "{outcomes:?}"
    );

    wait_for("watchdog fallback to legacy", || {
        engine.diagnostics().mode == "legacy"
    })
    .await;
    let diag = engine.diagnostics();
    assert!(handle.is_legacy(), "shared legacy flag must flip");
    assert_eq!(diag.fetch_events, 0, "{diag:?}");
    assert_eq!(diag.matching_observed, 1, "{diag:?}");
    assert!(
        diag.fallback_reason
            .as_deref()
            .unwrap_or_default()
            .contains("Fetch silent"),
        "{diag:?}"
    );
    let entries = traffic(&engine);
    assert_eq!(entries.len(), 1, "observed entry labelled, not duplicated");
    assert_eq!(
        entries[0].matched_rule.as_deref(),
        Some("login codes malformed")
    );
    assert!(
        entries[0]
            .action_taken
            .as_deref()
            .unwrap_or_default()
            .contains("Fetch silent"),
        "{entries:?}"
    );
    let stats = &engine.rule_stats()["login-codes"];
    assert_eq!(
        (stats.seen, stats.intercepted),
        (1, 0),
        "seen but not intercepted yet"
    );
    assert!(stats.last_match_at.is_some() && stats.last_hit_at.is_none());

    // Next matching call must intercept via legacy.
    sim.run_call("GET", LOGIN_URL, None);
    let outcomes = sim.wait_for_outcomes(2, Duration::from_secs(10)).await;
    assert_eq!(outcomes.len(), 2);
    assert_eq!(outcomes[1].status, Some(200));
    assert_eq!(outcomes[1].body.as_deref(), Some(MALFORMED));

    wait_for("legacy traffic recorded", || {
        traffic(&engine).len() == 2
            && traffic(&engine)[1]
                .action_taken
                .as_deref()
                .unwrap_or_default()
                .contains("response replaced")
    })
    .await;
    let entries = traffic(&engine);
    assert_eq!(entries.len(), 2, "one entry per call across fallback");
    assert_eq!(
        entries[1].matched_rule.as_deref(),
        Some("login codes malformed")
    );
    assert!(
        entries[1]
            .action_taken
            .as_deref()
            .unwrap_or_default()
            .contains("response replaced"),
        "{entries:?}"
    );
    let stats = &engine.rule_stats()["login-codes"];
    assert_eq!((stats.seen, stats.intercepted), (2, 1));
    assert!(stats.last_hit_at.is_some());
    let diag = engine.diagnostics();
    assert_eq!(diag.mode, "legacy");
    assert!(diag.verified && diag.legacy_events >= 1, "{diag:?}");
    handle.disconnect().await;
}

#[tokio::test]
async fn legacy_only_rule_fires() {
    let sim = Simulator::start(SimulatorConfig {
        legacy_only: true,
        ..Default::default()
    })
    .await
    .unwrap();
    let engine = Engine::new(RuleSet::default());
    let handle = connect(&sim.ws_url(), engine.clone()).await.unwrap();
    assert!(!handle.capabilities.fetch);
    assert!(handle.capabilities.legacy_network);
    assert!(handle.is_legacy());
    assert!(
        engine
            .diagnostics()
            .fallback_reason
            .as_deref()
            .unwrap_or_default()
            .contains("Fetch.enable failed"),
        "{:?}",
        engine.diagnostics()
    );

    enable_rule_after_connect(&engine, &handle, login_codes_rule()).await;
    assert_eq!(engine.diagnostics().mode, "legacy");

    sim.run_call("GET", LOGIN_URL, None);
    let outcomes = sim.wait_for_outcomes(1, Duration::from_secs(10)).await;
    assert_eq!(outcomes[0].body.as_deref(), Some(MALFORMED));
    wait_for("legacy traffic", || {
        traffic(&engine)
            .iter()
            .any(|e| e.action_taken.as_deref() == Some("response replaced (legacy)"))
    })
    .await;
    let entries = traffic(&engine);
    assert_eq!(
        entries[0].matched_rule.as_deref(),
        Some("login codes malformed")
    );
    assert_eq!(
        entries[0].action_taken.as_deref(),
        Some("response replaced (legacy)")
    );
    let stats = &engine.rule_stats()["login-codes"];
    assert_eq!((stats.seen, stats.intercepted), (1, 1));
    handle.disconnect().await;
}

#[tokio::test]
async fn old_chrome_goes_straight_to_legacy() {
    // Chrome 53 predates the Fetch domain: never even try Fetch, even
    // though this simulator would have answered Fetch.enable.
    let sim = Simulator::start(SimulatorConfig {
        chrome_major: Some(53),
        fetch_silent: true,
        ..Default::default()
    })
    .await
    .unwrap();
    let engine = Engine::new(RuleSet {
        version: 3,
        scenarios: Vec::new(),
        rules: vec![login_codes_rule()],
    });
    let handle = connect(&sim.ws_url(), engine.clone()).await.unwrap();
    assert_eq!(handle.capabilities.chrome_major, Some(53));
    assert!(handle.is_legacy());
    let diag = engine.diagnostics();
    assert_eq!(diag.mode, "legacy", "{diag:?}");
    assert!(
        diag.fallback_reason
            .as_deref()
            .unwrap_or_default()
            .contains("Chrome 53"),
        "{diag:?}"
    );
    assert!(
        !sim.commands().iter().any(|c| c == "Fetch.enable"),
        "Fetch must not be probed on Chrome 53: {:?}",
        sim.commands()
    );

    // First call already intercepts — no sacrificed first request.
    sim.run_call("GET", LOGIN_URL, None);
    let outcomes = sim.wait_for_outcomes(1, Duration::from_secs(10)).await;
    assert_eq!(outcomes[0].body.as_deref(), Some(MALFORMED));
    handle.disconnect().await;
}

#[tokio::test]
async fn legacy_response_stage_modify_status_headers_and_patch() {
    // PatchJson/SetStatus/SetHeaders/ModifyResponse on legacy
    // HeadersReceived via getResponseBodyForInterception + raw rebuild.
    let sim = Simulator::start(SimulatorConfig {
        legacy_only: true,
        ..Default::default()
    })
    .await
    .unwrap();
    let rule = Rule {
        id: "profile-premium".into(),
        name: "profile premium".into(),
        matcher: Matcher {
            methods: vec!["GET".into()],
            host_contains: "api.example.com".into(),
            path_contains: "/api/profile".into(),
            ..Default::default()
        },
        action: Action::ModifyResponse {
            status: Some(201),
            headers: [("x-legacy".into(), "yes".into())].into_iter().collect(),
            remove_headers: Vec::new(),
            header_ops: Vec::new(),
            body: None,
            patch_ops: vec![PatchOp {
                op: "set".into(),
                path: "$.premium".into(),
                value: serde_json::json!(true),
            }],
            find_replace: Vec::new(),
        },
        ..Default::default()
    };
    let engine = Engine::new(RuleSet {
        version: 3,
        scenarios: Vec::new(),
        rules: vec![rule],
    });
    let handle = connect(&sim.ws_url(), engine.clone()).await.unwrap();
    sim.run_call("GET", "https://api.example.com/api/profile", None);
    let outcomes = sim.wait_for_outcomes(1, Duration::from_secs(10)).await;
    assert_eq!(outcomes[0].status, Some(201), "{outcomes:?}");
    assert_eq!(
        outcomes[0].headers.get("x-legacy").map(String::as_str),
        Some("yes")
    );
    let body: serde_json::Value =
        serde_json::from_str(outcomes[0].body.as_deref().unwrap()).unwrap();
    assert_eq!(body["premium"], serde_json::json!(true));

    wait_for("legacy response traffic", || {
        traffic(&engine)
            .iter()
            .any(|e| e.action_taken.as_deref() == Some("response modified (legacy)"))
    })
    .await;
    let entries = traffic(&engine);
    assert_eq!(
        entries.len(),
        1,
        "request+response stages merge: {entries:?}"
    );
    assert_eq!(entries[0].matched_rule.as_deref(), Some("profile premium"));
    assert_eq!(entries[0].status, Some(201));
    assert!(entries[0]
        .original_response_body
        .as_deref()
        .unwrap_or_default()
        .contains("\"premium\":false"));
    let stats = &engine.rule_stats()["profile-premium"];
    assert_eq!(
        (stats.seen, stats.intercepted),
        (1, 1),
        "claimed once, not per stage"
    );
    handle.disconnect().await;
}
