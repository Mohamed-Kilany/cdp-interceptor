//! CDPInterceptor core: rule engine and CDP interception session.

pub mod patch;
pub mod rules;
pub mod session;
pub mod template;
pub mod tools;

pub use patch::{patch_json_body, redact_headers, rewrite_headers};
pub use rules::{
    apply_find_replace, apply_header_ops, builtin_ruleset, glob_matches, status_presets, Action,
    Cutoff, FindReplace, HeaderMatcher, HeaderOp, MatchCheck, Matcher, PatchOp, QueryParamMatcher,
    RequestView, Rule, RuleMode, RuleSet, Scenario, StatusPreset,
};
pub use session::{
    connect, fetch_remote, parse_chrome_major, Breakpoints, Capabilities, ConsoleLog, Engine,
    InterceptionDiagnostics, PausedInfo, Resolution, RuleStats, SessionError, SessionHandle,
    TrafficEntry, WebSocketFrame,
};
pub use template::{render_template, TemplateContext};
pub use tools::{
    export_snippets, flow_filter_help, graphql_view, hex_view, multipart_summary, parse_cookies,
    parse_form, pattern_matches, run_script, structure_groups, throttle_presets, tool_header_edits,
    validate_json_schema, BlockRule, FlowFilter, HostMapping, SavedFilter, ScriptOutcome,
    SessionFile, Throttle, ThrottlePreset, ToolSettings,
};
