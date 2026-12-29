//! v0.6.4 regression tests, from the 2026-12-28 Samsung QA55Q60DAUXZN
//! (Tizen 8, Chrome 108) bench: the first session captured 37 start
//! assets, then the CDP socket died — yet GUI/API still said
//! connected/live while APIs had stopped. Also, unbounded
//! Network.getResponseBody fetches for every asset saturated the socket,
//! inflated durations to ~15s, and bloated state JSON to 4.3 MB.

use cdp_interceptor_core::{connect, Engine, RuleSet, TrafficEntry};
use cdp_interceptor_simulator::{Simulator, SimulatorConfig};
use std::time::Duration;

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

#[tokio::test]
async fn closed_session_is_reported_and_paused_released_exactly_once() {
    let sim = Simulator::start(SimulatorConfig::default()).await.unwrap();
    let engine = Engine::new(RuleSet::default());
    let handle = connect(&sim.ws_url(), engine.clone()).await.unwrap();
    assert!(!handle.is_closed());
    assert!(!engine.diagnostics().connection_closed);

    // Hold one request at a manual breakpoint, then kill the socket
    // under it — the paused request must be released, not left hanging.
    engine.breakpoints.write().unwrap().request = true;
    handle.refresh_patterns().await;
    sim.run_call("GET", "https://api.example.com/api/catalog", None);
    wait_for("request paused at breakpoint", || {
        engine.paused_list().len() == 1
    })
    .await;

    sim.drop_connection();
    wait_for("session reported closed", || handle.is_closed()).await;
    wait_for("paused released on close", || {
        engine.paused_list().is_empty()
    })
    .await;

    let diag = engine.diagnostics();
    assert!(diag.connection_closed, "{diag:?}");
    assert_eq!(diag.mode, "none", "{diag:?}");
    assert!(diag.active_patterns.is_empty(), "{diag:?}");
    assert!(
        diag.connection_note
            .as_deref()
            .unwrap_or_default()
            .contains("reconnect"),
        "{diag:?}"
    );
    assert!(
        diag.last_refresh_error
            .as_deref()
            .unwrap_or_default()
            .contains("closed"),
        "{diag:?}"
    );

    // Further calls fail fast and clearly instead of hanging or writing
    // into the dead socket; refresh does not attempt Fetch-then-legacy.
    let err = handle
        .call_cdp("Fetch.disable", serde_json::json!({}))
        .await
        .unwrap_err();
    assert!(err.contains("closed"), "{err}");
    handle.refresh_patterns().await;
    assert_eq!(engine.diagnostics().mode, "none");

    handle.disconnect().await;
}

#[tokio::test]
async fn binary_and_file_bodies_are_not_fetched_but_json_is() {
    let sim = Simulator::start(SimulatorConfig::default()).await.unwrap();
    let engine = Engine::new(RuleSet::default());
    let handle = connect(&sim.ws_url(), engine.clone()).await.unwrap();

    sim.run_typed_call(
        "GET",
        "https://cdn.example.com/poster.png",
        None,
        Some("Image"),
    );
    sim.run_typed_call(
        "GET",
        "https://cdn.example.com/font.woff2",
        None,
        Some("Font"),
    );
    sim.run_typed_call(
        "GET",
        "https://cdn.example.com/intro.mp4",
        None,
        Some("Media"),
    );
    sim.run_typed_call(
        "GET",
        "file:///opt/usr/apps/app/res/index.html",
        None,
        Some("Document"),
    );
    sim.run_typed_call(
        "GET",
        "https://api.example.com/api/catalog",
        None,
        Some("Fetch"),
    );

    let outcomes = sim.wait_for_outcomes(5, Duration::from_secs(10)).await;
    assert_eq!(outcomes.len(), 5, "{outcomes:?}");
    wait_for("all entries finished with JSON body", || {
        let entries = traffic(&engine);
        entries.len() == 5
            && entries.iter().all(|e| e.duration_ms.is_some())
            && entries
                .iter()
                .any(|e| e.url.contains("/api/catalog") && e.response_body.is_some())
    })
    .await;
    // Give any wrongly-queued body fetch a chance to land.
    tokio::time::sleep(Duration::from_millis(400)).await;

    let entries = traffic(&engine);
    for entry in &entries {
        if entry.url.contains("/api/catalog") {
            assert!(
                entry
                    .response_body
                    .as_deref()
                    .unwrap_or_default()
                    .contains("Film One"),
                "{entry:?}"
            );
        } else {
            assert!(
                entry.response_body.is_none(),
                "binary/file body must not be fetched: {entry:?}"
            );
        }
    }
    let body_fetches = sim
        .commands()
        .iter()
        .filter(|c| c.as_str() == "Network.getResponseBody")
        .count();
    assert_eq!(body_fetches, 1, "only the JSON API body is fetched");
    handle.disconnect().await;
}
