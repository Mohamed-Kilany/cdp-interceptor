//! v0.4.3 regression tests, from the first real-TV connection (LG 2022,
//! 2026-12-27): with the default rule set every request was paused, and the
//! "Demo mode." / "A request is paused" banners showed permanently.
//!
//! - No enabled rules/breakpoints/tools => interception disabled outright
//!   (never `Fetch.enable` with empty patterns, which CDP reads as
//!   "intercept all"); requests complete unpaused and traffic is captured
//!   by observing Network events instead.
//! - Enabling a global breakpoint re-enables interception and pauses;
//!   disabling it returns to pass-through capture.
//! - The GUI stylesheet's `[hidden]` rule must beat `display:flex`
//!   component rules so hidden banners/badges actually hide.

use cdp_interceptor_core::{connect, Breakpoints, Engine, Resolution, RuleSet};
use cdp_interceptor_simulator::{Simulator, SimulatorConfig};
use std::time::Duration;

async fn wait_for_traffic(
    engine: &Engine,
    count: usize,
) -> Vec<cdp_interceptor_core::TrafficEntry> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let traffic = engine.traffic.lock().unwrap().clone();
        // Wait for observed bodies too: Network.getResponseBody completes
        // async. (Intercepted entries may legitimately have no body.)
        if traffic.len() >= count
            && traffic.iter().all(|t| {
                t.duration_ms.is_some()
                    && (t.action_taken.as_deref() != Some("passed (not intercepted)")
                        || t.response_body.is_some())
            })
        {
            return traffic;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "traffic did not complete: {traffic:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn default_config_passes_through_and_captures_via_network() {
    let sim = Simulator::start(SimulatorConfig::default()).await.unwrap();
    let engine = Engine::new(RuleSet::default());
    let handle = connect(&sim.ws_url(), engine.clone()).await.unwrap();
    assert!(handle.capabilities.fetch, "probe must still detect Fetch");
    // Capability probe ran, then interception was disabled (nothing to
    // pause) rather than enabled with empty/"*" patterns.
    let commands = sim.commands();
    assert!(
        commands.iter().any(|c| c == "Network.enable"),
        "{commands:?}"
    );
    assert!(commands.iter().any(|c| c == "Fetch.enable"), "{commands:?}");
    assert!(
        commands.iter().any(|c| c == "Fetch.disable"),
        "{commands:?}"
    );

    sim.run_app_traffic();
    let outcomes = sim.wait_for_outcomes(6, Duration::from_secs(10)).await;
    assert_eq!(outcomes.len(), 6, "outcomes: {outcomes:?}");
    assert!(outcomes
        .iter()
        .all(|o| o.kind == "response" && o.status == Some(200)));
    assert!(
        engine.paused_list().is_empty(),
        "nothing may pause by default"
    );

    let traffic = wait_for_traffic(&engine, 6).await;
    assert_eq!(traffic.len(), 6, "one entry per call, no duplicates");
    assert!(traffic
        .iter()
        .all(|t| t.action_taken.as_deref() == Some("passed (not intercepted)")));
    assert!(traffic.iter().all(|t| t.matched_rule.is_none()));
    let catalog = traffic
        .iter()
        .find(|t| t.url.contains("/api/catalog"))
        .expect("catalog captured");
    assert_eq!(catalog.status, Some(200));
    assert!(catalog
        .response_body
        .as_deref()
        .unwrap()
        .contains("Film One"));
    // Headers redacted exactly like the interception path.
    assert!(traffic.iter().all(|t| {
        t.request_headers
            .get("authorization")
            .map(|v| v.contains("redacted"))
            .unwrap_or(true)
    }));
    assert!(traffic.iter().all(|t| {
        t.response_headers
            .get("set-cookie")
            .map(|v| v.contains("redacted"))
            .unwrap_or(true)
    }));
    handle.disconnect().await;
}

#[tokio::test]
async fn legacy_default_config_passes_through_and_captures_via_network() {
    let sim = Simulator::start(SimulatorConfig {
        flavour: "webos".into(),
        legacy_only: true,
        ..Default::default()
    })
    .await
    .unwrap();
    let engine = Engine::new(RuleSet::default());
    let handle = connect(&sim.ws_url(), engine.clone()).await.unwrap();
    assert!(!handle.capabilities.fetch);
    assert!(
        handle.capabilities.legacy_network,
        "legacy probe must detect support"
    );

    sim.run_app_traffic();
    let outcomes = sim.wait_for_outcomes(6, Duration::from_secs(10)).await;
    assert_eq!(outcomes.len(), 6, "outcomes: {outcomes:?}");
    assert!(outcomes.iter().all(|o| o.kind == "response"));
    assert!(engine.paused_list().is_empty());
    let traffic = wait_for_traffic(&engine, 6).await;
    assert_eq!(traffic.len(), 6);
    assert!(traffic
        .iter()
        .all(|t| t.action_taken.as_deref() == Some("passed (not intercepted)")));
    handle.disconnect().await;
}

#[tokio::test]
async fn enabling_global_breakpoint_pauses_then_disabling_restores_passthrough() {
    let sim = Simulator::start(SimulatorConfig::default()).await.unwrap();
    let engine = Engine::new(RuleSet::default());
    let handle = connect(&sim.ws_url(), engine.clone()).await.unwrap();

    // Turn the global request breakpoint on after connecting: patterns
    // must refresh from "disabled" to "*" and the next call must pause.
    *engine.breakpoints.write().unwrap() = Breakpoints {
        request: true,
        response: false,
    };
    handle.refresh_patterns().await;
    sim.run_call("GET", "https://api.example.com/api/catalog", None);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let paused = loop {
        let paused = engine.paused_list();
        if !paused.is_empty() {
            break paused;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "request never paused"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert_eq!(paused.len(), 1);
    assert!(paused[0].url.contains("/api/catalog"));
    assert!(
        sim.outcomes().is_empty(),
        "call must be held at the breakpoint"
    );

    assert!(engine.resolve_paused(
        &paused[0].id,
        Resolution {
            action: "continue".into(),
            ..Default::default()
        },
    ));
    let outcomes = sim.wait_for_outcomes(1, Duration::from_secs(10)).await;
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].status, Some(200));
    assert!(engine.paused_list().is_empty());

    // Turn it back off: interception disables again and the next call
    // flows through, captured via Network observation.
    *engine.breakpoints.write().unwrap() = Breakpoints::default();
    handle.refresh_patterns().await;
    sim.run_call("GET", "https://api.example.com/api/profile", None);
    let outcomes = sim.wait_for_outcomes(2, Duration::from_secs(10)).await;
    assert_eq!(outcomes.len(), 2);
    assert!(engine.paused_list().is_empty());

    let traffic = wait_for_traffic(&engine, 2).await;
    assert_eq!(traffic.len(), 2, "no duplicate entries across mode switch");
    let profile = traffic
        .iter()
        .find(|t| t.url.contains("/api/profile"))
        .expect("profile captured");
    assert_eq!(
        profile.action_taken.as_deref(),
        Some("passed (not intercepted)")
    );
    handle.disconnect().await;
}

#[test]
fn hidden_attribute_beats_component_display_rules() {
    // Regression: `.demo-banner, .paused-alert { display:flex }` overrode
    // the UA `[hidden]{display:none}`, so both banners were always visible
    // even though the JS toggled `hidden` correctly.
    let css = include_str!("../assets/app.css");
    assert!(
        css.contains("[hidden] { display: none !important; }"),
        "app.css must carry a global [hidden] rule"
    );
    // The global rule must come before the banner component rule it guards
    // (with !important order is belt-and-braces, but keep it obvious).
    let hidden_at = css.find("[hidden]").unwrap();
    let banner_at = css.find(".demo-banner").unwrap();
    assert!(hidden_at < banner_at);
    // Both banners start hidden in the markup; JS reveals them only when
    // demo mode is on / a request is actually paused.
    let html = include_str!("../assets/index.html");
    assert!(html.contains(r#"id="demo-banner" role="alert" hidden"#));
    assert!(html.contains(r#"id="paused-alert" role="alert" hidden"#));
}

#[tokio::test]
async fn legacy_global_breakpoint_pauses_and_continues() {
    // Regression from the LG 2022 bench 2026-12-28: in legacy mode the
    // global breakpoint armed "*" patterns but handle_legacy_intercepted
    // never held requests, so nothing ever paused on the TV.
    let sim = Simulator::start(SimulatorConfig {
        flavour: "webos".into(),
        legacy_only: true,
        ..Default::default()
    })
    .await
    .unwrap();
    let engine = Engine::new(RuleSet::default());
    let handle = connect(&sim.ws_url(), engine.clone()).await.unwrap();
    *engine.breakpoints.write().unwrap() = Breakpoints {
        request: true,
        response: false,
    };
    handle.refresh_patterns().await;
    sim.run_call("GET", "https://api.example.com/api/catalog", None);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let paused = loop {
        let paused = engine.paused_list();
        if !paused.is_empty() {
            break paused;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "legacy request never paused"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert!(paused[0].url.contains("/api/catalog"));
    assert!(sim.outcomes().is_empty(), "call must be held");
    assert!(engine.resolve_paused(
        &paused[0].id,
        Resolution {
            action: "continue".into(),
            ..Default::default()
        },
    ));
    let outcomes = sim.wait_for_outcomes(1, Duration::from_secs(10)).await;
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].status, Some(200));
    handle.disconnect().await;
}
