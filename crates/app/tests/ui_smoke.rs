//! UI smoke tests: Charles Proxy arrangement — one icon toolbar (no rail,
//! no title bar), Structure tree with focused/other hosts, Sequence table
//! over details, dense inspector, status bar. No slogans.
const HTML: &str = include_str!("../assets/index.html");
const CSS: &str = include_str!("../assets/app.css");
const JS: &str = include_str!("../assets/app.js");

#[test]
fn shell_one_toolbar_no_rail_no_title_bar() {
    for id in [
        "pause-all-btn",
        "theme-toggle",
        "toast-stack",
        "live-tail-toggle",
        "connection-pill",
        "package-drop",
        "home-devices",
        "rules-list",
        "paused-list",
        "toolbar-repeat",
        "compose-open-btn",
        "export-har-btn",
        "clear-traffic-btn",
    ] {
        assert!(HTML.contains(id), "missing #{id}");
    }
    for view in [
        "home",
        "traffic",
        "rules",
        "scenarios",
        "breakpoints",
        "tools",
        "settings",
    ] {
        assert!(
            HTML.contains(&format!("data-view=\"{view}\"")),
            "missing toolbar view {view}"
        );
    }
    // The web-app chrome is gone: no sidebar rail, no title bar, no badges.
    for gone in [
        "class=\"sidebar\"",
        "side-nav",
        "class=\"topbar\"",
        "nav-badge",
        "mode-pill",
        "Try the simulator",
    ] {
        assert!(!HTML.contains(gone), "old chrome still present: {gone}");
    }
    assert!(HTML.contains("main-toolbar"), "one slim toolbar");
    assert!(HTML.contains("data-theme=\"light\""), "light default");
    // Toolbar buttons are icon-only with tooltips.
    assert!(HTML.contains("title=\"Traffic\""));
    assert!(HTML.contains("title=\"Clear session\""));
    assert!(HTML.contains("title=\"Breakpoints — pause every request\""));
    // Help content lives in Settings, warnings stay visible.
    assert!(HTML.contains("How it works"));
    assert!(HTML.contains("Troubleshooting"));
    assert!(HTML.contains("Security warning"));
    for slogan in [
        "TV traffic, under your control",
        "view-subtitle",
        "New here?",
        "Runs locally · works offline",
        "one click to connect",
        "Decide what happens to matching requests",
        "ready-made trouble",
        "class=\"hint\"",
        "section-sub",
        "sidebar-tip",
    ] {
        assert!(!HTML.contains(slogan), "slogan still present: {slogan}");
        assert!(!JS.contains(slogan), "slogan still in JS: {slogan}");
    }
}

#[test]
fn css_design_system_and_hidden_guard() {
    assert!(CSS.contains("[hidden] { display: none !important; }"));
    assert!(CSS.contains("html[data-theme=\"dark\"]"));
    assert!(CSS.contains(".toast-stack"));
    assert!(CSS.contains("@media(max-width:900px)"));
    assert!(CSS.contains("prefers-reduced-motion"));
    // Charles layer stays flat: no gradients/glow after the v0.9 marker.
    let v09 = CSS
        .rsplit("v0.9 — Charles Proxy arrangement")
        .next()
        .unwrap_or("");
    assert!(
        !v09.contains("linear-gradient") && !v09.contains("radial-gradient"),
        "v0.9 layer must stay flat"
    );
    assert!(!v09.contains("backdrop-filter"), "no glass blur");
}

#[test]
fn js_ux_layer_present() {
    assert!(JS.contains("cdpToast"));
    assert!(JS.contains("pause-all-btn"));
    assert!(JS.contains("ArrowDown"));
}

#[test]
fn charles_structure_focused_other_hosts() {
    for id in [
        "mode-tabs",
        "structure-pane",
        "structure-tree",
        "sequence-pane",
        "filter-bar",
        "focussed-only",
        "traffic-splitter",
        "context-menu",
        "status-bar",
        "sb-counts",
        "sb-last",
        "sb-live",
        "sb-breakpoints",
    ] {
        assert!(HTML.contains(id), "missing #{id}");
    }
    // Structure | Sequence tabs, Focussed checkbox next to the filter.
    assert!(HTML.contains("data-traffic-mode=\"structure\""));
    assert!(HTML.contains("data-traffic-mode=\"sequence\""));
    assert!(HTML.contains("Focussed"));
    // Focused / Other Hosts grouping, base-URL hosts, path-labelled leaves.
    assert!(JS.contains("renderStructureTree"));
    assert!(JS.contains("\"Focused\""));
    assert!(JS.contains("\"Other Hosts\""));
    assert!(JS.contains("baseUrlOf"));
    assert!(JS.contains("leafLabel"));
    assert!(JS.contains("data-focus-host"));
    assert!(JS.contains("toggleFocusHost"));
    assert!(JS.contains("cdp-focused-hosts"), "focused hosts persist");
    assert!(JS.contains("cdp-focussed-only"));
    // Right-click context menu with Focus Host.
    assert!(JS.contains("openContextMenu"));
    assert!(JS.contains("Focus Host"));
    assert!(JS.contains("contextmenu"));
    // Host selection shows a host overview; never label the simulator.
    assert!(JS.contains("aggregateOverview"));
    assert!(JS.contains("selectNode"));
    assert!(
        JS.contains("/simulator/i"),
        "simulator label suppressed in chrome"
    );
    assert!(CSS.contains(".tree-row"));
    assert!(CSS.contains(".focus-star"));
    assert!(CSS.contains(".context-menu"));
}

#[test]
fn charles_sequence_columns_and_inspector_tabs() {
    // Charles sequence columns, in order.
    let cols = [
        "Code", "Method", "Host", "Path", "Start", "Duration", "Size", "Status",
    ];
    let mut at = 0;
    for col in cols {
        let found = HTML[at..]
            .find(&format!(">{col}<"))
            .unwrap_or_else(|| panic!("sequence column {col} missing or out of order"));
        at += found;
    }
    // Inspector: Overview | Request | Response | Summary, no big buttons.
    for tab in ["overview", "request", "response", "summary"] {
        assert!(
            HTML.contains(&format!("data-inspector-tab=\"{tab}\"")),
            "missing inspector tab {tab}"
        );
    }
    assert!(
        !HTML.contains("btn--primary btn--small\" id=\"detail-create-rule\""),
        "big blue Create rule button gone"
    );
    assert!(JS.contains("overviewTable"));
    assert!(JS.contains("statusText"));
    assert!(JS.contains("formatStart"));
    // Grid arrangement: structure tree left, sequence table over details.
    assert!(CSS.contains("grid-template-areas:\"tabs splitter detail\""));
    assert!(CSS.contains("\"seq\" \"filter\" \"splitter\" \"detail\""));
    assert!(CSS.contains(".filter-bar"));
    assert!(CSS.contains(".inspector-tabs"));
    assert!(CSS.contains(".status-bar"));
    assert!(JS.contains("applyTrafficMode"));
    assert!(JS.contains("setTrafficMode"));
    assert!(JS.contains("cdp-traffic-mode"));
    assert!(JS.contains("cdp-split-ratio"));
}

#[test]
fn structure_leaf_request_over_response_stack() {
    // Structure + request leaf: Request pane over Response pane, both
    // visible, compact overview strip, draggable splitter, Summary swaps.
    assert!(HTML.contains("data-inspector-tab=\"stack\""));
    assert!(HTML.contains("Request / Response"));
    for needle in [
        "function stackHtml",
        "function messagePaneHtml",
        "overview-strip",
        "data-msg-pane",
        "data-pane-tab",
        "data-pane-panel",
        "stack-splitter",
        "cdp-stack-split",
        "detail-mark-strip",
        "\"Headers\"",
        "\"Body\"",
        "\"JSON\"",
        "\"Raw\"",
    ] {
        assert!(JS.contains(needle), "stack JS missing {needle}");
    }
    // Stack only in Structure mode; Sequence keeps Overview/Request/
    // Response/Summary tabs below the table.
    assert!(JS.contains("stackAvailable"));
    assert!(CSS.contains(".insp-stack"));
    assert!(CSS.contains(
        ".traffic-layout[data-mode=\"structure\"][data-inspector=\"stack\"] .insp-stack"
    ));
    assert!(CSS.contains(".msg-pane"));
    assert!(CSS.contains(".msg-head"));
    assert!(CSS.contains(".overview-strip"));
    assert!(CSS.contains(".stack-splitter{cursor:row-resize"));
    // Summary keeps overview, star & note, schema validator and diff.
    assert!(JS.contains("annotateHtml(item)"));
    assert!(JS.contains("schemaValidatorHtml(item)"));
    assert!(JS.contains("trafficDiffHtml(item)"));
}
