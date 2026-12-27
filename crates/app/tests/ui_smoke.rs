//! v0.5.1 UI smoke tests: compact icon-rail shell, no slogans.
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
    assert!(HTML.contains("data-theme=\"dark\""), "dark-first");
    assert!(
        !HTML.contains("Try the simulator"),
        "simulator must stay hidden"
    );
}

#[test]
fn css_design_system_and_hidden_guard() {
    assert!(CSS.contains("[hidden] { display: none !important; }"));
    assert!(CSS.contains("html[data-theme=\"light\"]"));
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
