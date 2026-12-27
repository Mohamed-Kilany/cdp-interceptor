//! v0.3 E2E tests: local-browser attach/controls, Charles/mitmproxy-style
//! global tools, flow filters, sessions, scripting, websocket/console
//! capture and mirror/autosave — against the simulated device.

use cdp_interceptor_core::{
    connect, structure_groups, Action, Engine, FlowFilter, HostMapping, Matcher, Rule, RuleSet,
    Throttle, ToolSettings,
};
use cdp_interceptor_device::browser;
use cdp_interceptor_simulator::{Simulator, SimulatorConfig};
use serde_json::json;
use std::time::{Duration, Instant};

async fn setup(
    flavour: &str,
    rules: Vec<Rule>,
) -> (
    Simulator,
    std::sync::Arc<Engine>,
    cdp_interceptor_core::SessionHandle,
) {
    let sim = Simulator::start(SimulatorConfig {
        flavour: flavour.into(),
        legacy_only: false,
        ..Default::default()
    })
    .await
    .unwrap();
    let engine = Engine::new(RuleSet {
        version: 3,
        scenarios: Vec::new(),
        rules,
    });
    *engine.target_label.write().unwrap() = format!("Simulated {flavour}");
    let handle = connect(&sim.ws_url(), engine.clone()).await.unwrap();
    (sim, engine, handle)
}

#[tokio::test]
async fn local_browser_attach_tabs_and_controls() {
    let sim = Simulator::start(SimulatorConfig {
        flavour: "chromium".into(),
        legacy_only: false,
        ..Default::default()
    })
    .await
    .unwrap();
    // Tab picker data.
    let targets = browser::list_targets("127.0.0.1", sim.port).await.unwrap();
    assert_eq!(targets.len(), 2);
    assert_eq!(targets[1].title, "Second tab (simulated)");
    // Attach to a specific tab.
    let device = browser::attach_browser("127.0.0.1", sim.port, Some("sim-2"))
        .await
        .unwrap();
    assert!(device.label.contains("Second tab"));
    let engine = Engine::new(RuleSet::default());
    *engine.target_label.write().unwrap() = device.label.clone();
    let handle = connect(&device.ws_url, engine.clone()).await.unwrap();
    // Browser controls ride the same CDP session.
    handle
        .call_cdp("Page.navigate", json!({"url": "https://example.com/app"}))
        .await
        .unwrap();
    handle
        .call_cdp("Page.reload", json!({"ignoreCache": true}))
        .await
        .unwrap();
    let shot = handle
        .call_cdp("Page.captureScreenshot", json!({"format": "png"}))
        .await
        .unwrap();
    assert!(shot["data"].as_str().unwrap().len() > 20);
    handle
        .call_cdp(
            "Emulation.setDeviceMetricsOverride",
            json!({"width": 3840, "height": 2160, "deviceScaleFactor": 1, "mobile": false}),
        )
        .await
        .unwrap();
    handle
        .call_cdp("Network.clearBrowserCache", json!({}))
        .await
        .unwrap();
    handle
        .call_cdp("Network.setCacheDisabled", json!({"cacheDisabled": true}))
        .await
        .unwrap();
    sim.run_call("GET", "https://api.example.com/api/catalog", None);
    let outcomes = sim.wait_for_outcomes(1, Duration::from_secs(10)).await;
    assert_eq!(outcomes.len(), 1);
    let traffic = engine.traffic.lock().unwrap().clone();
    assert_eq!(traffic[0].target_label, device.label);
    let commands = sim.commands();
    for expected in [
        "Page.navigate",
        "Page.reload",
        "Page.captureScreenshot",
        "Emulation.setDeviceMetricsOverride",
        "Network.clearBrowserCache",
    ] {
        assert!(
            commands.iter().any(|c| c == expected),
            "missing {expected}: {commands:?}"
        );
    }
    handle.disconnect().await;
}

#[tokio::test]
async fn block_allow_anticache_anticomp_sticky_and_host_mapping() {
    let (sim, engine, handle) = setup("webos", vec![]).await;
    {
        let mut tools = engine.tools.write().unwrap();
        *tools = ToolSettings {
            block_list: vec![cdp_interceptor_core::BlockRule {
                id: "ads".into(),
                pattern: "*.ads.example.com".into(),
                status: 403,
                enabled: true,
            }],
            no_cache: true,
            anticomp: true,
            sticky_cookies: true,
            host_mappings: vec![HostMapping {
                from: "api.example.com".into(),
                to: "staging.example.com".into(),
                enabled: true,
            }],
            ..Default::default()
        };
    }
    handle.refresh_patterns().await;
    // Login sets a cookie; echo should then carry it (sticky), plus
    // anticache/anticomp headers, on the mapped host.
    sim.run_call("POST", "https://api.example.com/api/login", Some("{}"));
    sim.run_call("GET", "https://api.example.com/api/echo", None);
    sim.run_call("GET", "https://tracker.ads.example.com/beacon", None);
    let outcomes = sim.wait_for_outcomes(3, Duration::from_secs(10)).await;
    assert_eq!(outcomes.len(), 3, "{outcomes:?}");
    let echo = outcomes[1].body.as_deref().unwrap();
    assert!(echo.contains("staging.example.com"), "{echo}");
    assert!(echo.contains("session=sim-session"), "{echo}");
    assert!(echo.contains("identity"), "{echo}");
    assert!(echo.contains("no-cache"), "{echo}");
    assert_eq!(outcomes[2].status, Some(403));
    handle.disconnect().await;
}

#[tokio::test]
async fn throttling_latency_and_reliability() {
    let (sim, engine, handle) = setup("webos", vec![]).await;
    {
        let mut tools = engine.tools.write().unwrap();
        tools.throttle = Throttle {
            enabled: true,
            latency_ms: 300,
            ..Default::default()
        };
    }
    handle.refresh_patterns().await;
    let started = Instant::now();
    sim.run_call("GET", "https://api.example.com/api/catalog", None);
    let outcomes = sim.wait_for_outcomes(1, Duration::from_secs(10)).await;
    assert_eq!(outcomes.len(), 1);
    assert!(
        started.elapsed() >= Duration::from_millis(280),
        "throttle delay not applied"
    );
    {
        let mut tools = engine.tools.write().unwrap();
        tools.throttle.latency_ms = 0;
        tools.throttle.reliability_percent = 0;
    }
    sim.run_call("GET", "https://api.example.com/api/catalog", None);
    let outcomes = sim.wait_for_outcomes(2, Duration::from_secs(10)).await;
    assert_eq!(outcomes[1].kind, "error");
    handle.disconnect().await;
}

#[tokio::test]
async fn scripted_rule_transforms_response() {
    let mut rule = Rule {
        id: "scripted".into(),
        name: "scripted".into(),
        matcher: Matcher {
            path_contains: "/api/profile".into(),
            ..Default::default()
        },
        action: Action::Pass,
        ..Default::default()
    };
    rule.script_enabled = true;
    rule.script_stage = "response".into();
    rule.script =
        "headers[\"x-scripted\"] = \"yes\"; body = \"{\\\"premium\\\":true}\"; status = 201;"
            .into();
    let (sim, _engine, handle) = setup("webos", vec![rule]).await;
    sim.run_call("GET", "https://api.example.com/api/profile", None);
    let outcomes = sim.wait_for_outcomes(1, Duration::from_secs(10)).await;
    assert_eq!(outcomes[0].status, Some(201));
    assert!(outcomes[0].body.as_deref().unwrap().contains("premium"));
    assert_eq!(
        outcomes[0].headers.get("x-scripted").map(|s| s.as_str()),
        Some("yes")
    );
    handle.disconnect().await;
}

#[tokio::test]
async fn websocket_console_filter_structure_session_and_mirror() {
    let (sim, engine, handle) = setup("chromium", vec![]).await;
    let dir = std::env::temp_dir().join(format!("cdpi-v03-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    {
        let mut tools = engine.tools.write().unwrap();
        tools.mirror_dir = dir.to_string_lossy().into_owned();
        tools.autosave_session_path = dir.join("autosave.json").to_string_lossy().into_owned();
    }
    sim.run_app_traffic();
    let outcomes = sim.wait_for_outcomes(6, Duration::from_secs(10)).await;
    assert_eq!(outcomes.len(), 6);
    // Give dispatcher a moment to record frames/console.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let frames = engine.websocket_frames.lock().unwrap().clone();
    assert!(
        frames.iter().any(|f| f.payload.contains("pong")),
        "{frames:?}"
    );
    let logs = engine.console_logs.lock().unwrap().clone();
    assert!(logs.iter().any(|l| l.text.contains("booted")), "{logs:?}");

    let traffic = engine.traffic.lock().unwrap().clone();
    assert_eq!(traffic.len(), 6);
    // Flow filter + structure grouping.
    let filter = FlowFilter::parse("~m POST ~u login").unwrap();
    assert_eq!(traffic.iter().filter(|e| filter.matches(e)).count(), 1);
    let groups = structure_groups(&traffic);
    assert_eq!(groups[0]["host"], "api.example.com");
    // Mark + note, then session round-trip.
    let first_id = traffic[0].id;
    assert!(engine.annotate_traffic(first_id, Some(true), Some("look here".into())));
    let session = engine.session_file();
    let engine2 = Engine::new(RuleSet::default());
    engine2.load_session(session);
    let restored = engine2.traffic.lock().unwrap().clone();
    assert_eq!(restored.len(), 6);
    assert!(restored[0].marked);
    assert_eq!(restored[0].note, "look here");
    // Mirror + autosave written.
    assert!(dir.join("cdp-interceptor-mirror.har").exists());
    assert!(dir.join("autosave.json").exists());
    let _ = std::fs::remove_dir_all(&dir);
    handle.disconnect().await;
}
