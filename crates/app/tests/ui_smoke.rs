//! UI smoke tests: compact icon-rail shell, no slogans, enterprise design.
const HTML: &str = include_str!("../assets/index.html");
const CSS: &str = include_str!("../assets/app.css");
const JS: &str = include_str!("../assets/app.js");

#[test]
fn shell_has_topbar_nav_and_views() {
    for id in [
        "mode-pill",
        "pause-all-btn",
        "theme-toggle",
        "toast-stack",
        "live-tail-toggle",
        "connection-pill",
        "badge-paused",
        "package-drop",
        "home-devices",
        "rules-list",
        "paused-list",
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
            "missing nav {view}"
        );
    }
    assert!(
        HTML.contains("data-theme=\"light\""),
        "light enterprise default"
    );
    assert!(
        !HTML.contains("Try the simulator"),
        "simulator must stay hidden"
    );
}

#[test]
fn css_design_system_and_hidden_guard() {
    assert!(CSS.contains("[hidden] { display: none !important; }"));
    assert!(CSS.contains("html[data-theme=\"dark\"]"));
    assert!(CSS.contains(".toast-stack"));
    assert!(CSS.contains("@media(max-width:900px)"));
    assert!(CSS.contains("prefers-reduced-motion"));
}

#[test]
fn js_ux_layer_present() {
    assert!(JS.contains("cdpToast"));
    assert!(JS.contains("pause-all-btn"));
    assert!(JS.contains("ArrowDown"));
}

#[test]
fn compact_icon_rail_no_slogans() {
    // Icon-only nav: every nav item carries a tooltip + accessible label,
    // labels are visually hidden, badges overlay the icon.
    assert!(HTML.contains("class=\"nav-label\""));
    assert!(HTML.contains("title=\"Traffic\""));
    assert!(HTML.contains("aria-label=\"Breakpoints\""));
    assert!(CSS.contains("grid-template-columns:56px"));
    assert!(CSS.contains(".nav-item::after"));
    assert!(CSS.contains(".nav-label{position:absolute"));
    assert!(CSS.contains(".hint{display:none}"));
    // No slogans / subtitles / explanatory blurbs in the shell.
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
    // Help content lives in Settings, warnings stay visible.
    assert!(HTML.contains("How it works"));
    assert!(HTML.contains("Troubleshooting"));
    assert!(HTML.contains("Security warning"));
}

#[test]
fn enterprise_charles_jira_design() {
    // Charles: structure tree pane + sequence + status bar in the shell.
    for id in [
        "structure-pane",
        "structure-tree",
        "sequence-pane",
        "traffic-splitter",
        "status-bar",
        "sb-counts",
    ] {
        assert!(HTML.contains(id), "missing #{id}");
    }
    assert!(JS.contains("renderStructureTree"));
    assert!(JS.contains("data-traffic-mode"));
    assert!(JS.contains("setTrafficMode"));
    assert!(HTML.contains("data-inspector-tab"));
    // Jira/Atlassian: flat, 3px radius, #0052CC primary, lozenges.
    assert!(CSS.contains("--accent:#0052CC"));
    assert!(CSS.contains("--radius:3px"));
    assert!(CSS.contains(".tree-node"));
    assert!(CSS.contains(".status-bar"));
    // No AI-made tells in the v0.6 layer: it must not reintroduce gradients.
    let v06 = CSS
        .rsplit("v0.6.0 — enterprise design")
        .next()
        .unwrap_or("");
    assert!(
        !v06.contains("linear-gradient") && !v06.contains("radial-gradient"),
        "v0.6 layer must stay flat"
    );
    assert!(!v06.contains("backdrop-filter:blur"), "no glass blur");
}

#[test]
fn charles_exclusive_mode_switch() {
    // v0.6.1: Structure and Sequence are exclusive, inspector gets the room.
    assert!(HTML.contains("mode-switch"));
    assert!(HTML.contains("data-traffic-mode=\"structure\""));
    assert!(HTML.contains("data-traffic-mode=\"sequence\""));
    assert!(!HTML.contains("structure-toggle"), "old pane toggle gone");
    assert!(JS.contains("applyTrafficMode"));
    assert!(JS.contains("cdp-traffic-mode"));
    assert!(JS.contains("cdp-split-ratio"));
    assert!(CSS.contains("--traffic-left"));
    assert!(CSS.contains(".inspector-tabs"));
    assert!(CSS.contains(".tree-leaf"));
}
