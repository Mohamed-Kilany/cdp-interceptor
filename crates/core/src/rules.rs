//! Rule engine: matchers, actions, scenarios, cut-offs and sequences.
//!
//! Rules are plain JSON so they can live in Git, be shared as scenario packs and
//! be edited by hand. Imported rules are data only — they never execute code.
//! Rule JSON is backward compatible: every v0.2 field is optional with a
//! sensible default, so v0.1 rule files load unchanged.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

/// A request as seen by the matcher (request stage or response stage).
#[derive(Debug, Clone, Default)]
pub struct RequestView {
    pub method: String,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: Option<String>,
    pub resource_type: Option<String>,
    /// Set at response stage, for response-status matching.
    pub response_status: Option<u16>,
    pub response_headers: BTreeMap<String, String>,
}

impl RequestView {
    pub fn host(&self) -> String {
        url::Url::parse(&self.url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_default()
    }
    pub fn path(&self) -> String {
        url::Url::parse(&self.url)
            .map(|u| u.path().to_owned())
            .unwrap_or_default()
    }
    pub fn query(&self) -> String {
        url::Url::parse(&self.url)
            .ok()
            .and_then(|u| u.query().map(str::to_owned))
            .unwrap_or_default()
    }
    /// Query parameters as decoded name/value pairs, duplicates preserved,
    /// in the order they appeared. Matching compares them as a set, so
    /// parameter order never matters.
    pub fn query_pairs(&self) -> Vec<(String, String)> {
        match url::Url::parse(&self.url) {
            Ok(u) => u
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect(),
            Err(_) => Vec::new(),
        }
    }
    pub fn content_type(&self) -> String {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }
    /// GraphQL operation name from a JSON body (`operationName`) or a
    /// `query`/`mutation` document, when present.
    pub fn graphql_operation(&self) -> Option<String> {
        let body = self.body.as_ref()?;
        let value: serde_json::Value = serde_json::from_str(body).ok()?;
        if let Some(name) = value.get("operationName").and_then(|v| v.as_str()) {
            if !name.is_empty() {
                return Some(name.to_owned());
            }
        }
        let query = value.get("query").and_then(|v| v.as_str())?;
        for keyword in ["query", "mutation", "subscription"] {
            if let Some(rest) = query.trim_start().strip_prefix(keyword) {
                let name: String = rest
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                if !name.is_empty() {
                    return Some(name);
                }
            }
        }
        None
    }
}

/// One structured query-parameter condition. Order in the URL never matters.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct QueryParamMatcher {
    pub name: String,
    pub value: String,
    /// "exact" (default), "contains", "regex" or "any" (present, any value).
    pub mode: String,
}

impl Default for QueryParamMatcher {
    fn default() -> Self {
        Self {
            name: String::new(),
            value: String::new(),
            mode: "exact".into(),
        }
    }
}

/// One header condition (request headers; response headers at response stage
/// are also consulted).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct HeaderMatcher {
    pub name: String,
    pub value: String,
    /// "contains" (default), "exact", "regex" or "any" (present, any value).
    pub mode: String,
}

impl Default for HeaderMatcher {
    fn default() -> Self {
        Self {
            name: String::new(),
            value: String::new(),
            mode: "contains".into(),
        }
    }
}

fn de_status_classes<'de, D>(deserializer: D) -> Result<Vec<u16>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let values = Vec::<serde_json::Value>::deserialize(deserializer)?;
    Ok(values
        .iter()
        .filter_map(|v| match v {
            serde_json::Value::Number(n) => n.as_u64().map(|n| n as u16),
            serde_json::Value::String(s) => {
                s.trim().trim_end_matches(['x', 'X']).parse::<u16>().ok()
            }
            _ => None,
        })
        .collect())
}

fn value_matches(mode: &str, expected: &str, actual: &str) -> bool {
    match mode {
        "any" => true,
        "contains" => actual.contains(expected),
        "regex" => regex::Regex::new(expected)
            .map(|re| re.is_match(actual))
            .unwrap_or(false),
        _ => actual == expected,
    }
}

/// Convert a glob (`*` = any run, `?` = one character) to an anchored regex.
pub fn glob_matches(pattern: &str, value: &str) -> bool {
    let mut re = String::from("(?i)^");
    for ch in pattern.chars() {
        match ch {
            '*' => re.push_str(".*"),
            '?' => re.push('.'),
            c => re.push_str(&regex::escape(&c.to_string())),
        }
    }
    re.push('$');
    regex::Regex::new(&re)
        .map(|r| r.is_match(value))
        .unwrap_or(false)
}

/// One matcher check, for the "why did this rule match / not match" view.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MatchCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

/// All fields are optional; an empty matcher matches everything.
/// Every non-empty field must match (logical AND).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Matcher {
    pub methods: Vec<String>,
    pub host_contains: String,
    pub path_contains: String,
    pub url_regex: String,
    pub query_contains: String,
    pub header_name: String,
    pub header_value_contains: String,
    pub body_contains: String,
    pub graphql_operation: String,
    pub resource_types: Vec<String>,
    // --- v0.2 structured matching ---
    /// Glob for the host, e.g. `*.example.com`.
    pub host_glob: String,
    /// Glob for the path, e.g. `/api/v*/users/*`.
    pub path_glob: String,
    /// Structured query conditions; parameter order is ignored.
    pub query_params: Vec<QueryParamMatcher>,
    /// "subset" (default): listed params must be present, extras allowed.
    /// "exact": after removing `query_ignore`, the parameter set must equal
    /// the listed conditions.
    pub query_mode: String,
    /// Volatile parameters (timestamps, signatures, cache-busters) removed
    /// before query matching.
    pub query_ignore: Vec<String>,
    pub header_matchers: Vec<HeaderMatcher>,
    pub body_regex: String,
    pub content_type_contains: String,
    /// Response-stage only: exact status codes, e.g. [401, 403].
    pub response_statuses: Vec<u16>,
    /// Response-stage only: status classes, e.g. [5] for any 5xx.
    /// Accepts 5, "5" or "5xx" in JSON.
    #[serde(deserialize_with = "de_status_classes")]
    pub response_status_classes: Vec<u16>,
}

impl Matcher {
    pub fn matches(&self, req: &RequestView) -> bool {
        self.explain(req).iter().all(|c| c.ok)
    }

    /// Every condition with its verdict, so the GUI can explain a match
    /// (or a near-miss) in plain language.
    pub fn explain(&self, req: &RequestView) -> Vec<MatchCheck> {
        let mut checks = Vec::new();
        let mut push = |name: &str, ok: bool, detail: String| {
            checks.push(MatchCheck {
                name: name.to_owned(),
                ok,
                detail,
            })
        };
        if !self.methods.is_empty() {
            let ok = self
                .methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(&req.method));
            push(
                "Method",
                ok,
                format!(
                    "request is {}, rule wants {}",
                    req.method,
                    self.methods.join(" or ")
                ),
            );
        }
        if !self.host_contains.is_empty() {
            let host = req.host();
            let ok = host
                .to_ascii_lowercase()
                .contains(&self.host_contains.to_ascii_lowercase());
            push("Host contains", ok, format!("host is {host}"));
        }
        if !self.host_glob.is_empty() {
            let host = req.host();
            push(
                "Host pattern",
                glob_matches(&self.host_glob, &host),
                format!("host {host} against {}", self.host_glob),
            );
        }
        if !self.path_contains.is_empty() {
            let path = req.path();
            push(
                "Path contains",
                path.contains(&self.path_contains),
                format!("path is {path}"),
            );
        }
        if !self.path_glob.is_empty() {
            let path = req.path();
            push(
                "Path pattern",
                glob_matches(&self.path_glob, &path),
                format!("path {path} against {}", self.path_glob),
            );
        }
        if !self.query_contains.is_empty() {
            let query = req.query();
            push(
                "Query contains",
                query.contains(&self.query_contains),
                format!("query is {query}"),
            );
        }
        if !self.query_params.is_empty() || self.query_mode == "exact" {
            let pairs: Vec<(String, String)> = req
                .query_pairs()
                .into_iter()
                .filter(|(name, _)| {
                    !self
                        .query_ignore
                        .iter()
                        .any(|ignored| ignored.eq_ignore_ascii_case(name))
                })
                .collect();
            for cond in &self.query_params {
                if cond.name.is_empty() {
                    continue;
                }
                let values: Vec<&str> = pairs
                    .iter()
                    .filter(|(name, _)| name.eq_ignore_ascii_case(&cond.name))
                    .map(|(_, v)| v.as_str())
                    .collect();
                let ok = values
                    .iter()
                    .any(|v| value_matches(&cond.mode, &cond.value, v));
                push(
                    &format!("Query ?{}", cond.name),
                    ok,
                    if values.is_empty() {
                        format!("parameter {} is missing (order is ignored)", cond.name)
                    } else {
                        format!(
                            "{}={} ({} match, order ignored)",
                            cond.name,
                            values.join(", "),
                            cond.mode
                        )
                    },
                );
            }
            if self.query_mode == "exact" {
                let wanted: Vec<String> = self
                    .query_params
                    .iter()
                    .filter(|c| !c.name.is_empty())
                    .map(|c| c.name.to_ascii_lowercase())
                    .collect();
                let mut actual: Vec<String> =
                    pairs.iter().map(|(n, _)| n.to_ascii_lowercase()).collect();
                let mut wanted_sorted = wanted.clone();
                actual.sort();
                wanted_sorted.sort();
                actual.dedup();
                wanted_sorted.dedup();
                push(
                    "Query exact set",
                    actual == wanted_sorted,
                    format!(
                        "parameters are [{}], rule wants exactly [{}] (ignored: {})",
                        actual.join(", "),
                        wanted_sorted.join(", "),
                        if self.query_ignore.is_empty() {
                            "none".to_owned()
                        } else {
                            self.query_ignore.join(", ")
                        }
                    ),
                );
            }
        }
        if !self.url_regex.is_empty() {
            match regex::Regex::new(&self.url_regex) {
                Ok(re) => push(
                    "URL regex",
                    re.is_match(&req.url),
                    format!("{} against /{}/", req.url, self.url_regex),
                ),
                Err(e) => push("URL regex", false, format!("invalid regex: {e}")),
            }
        }
        if !self.header_name.is_empty() {
            let found = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(&self.header_name))
                .map(|(_, v)| v.clone());
            let ok = match &found {
                None => false,
                Some(value) => {
                    self.header_value_contains.is_empty()
                        || value.contains(&self.header_value_contains)
                }
            };
            push(
                &format!("Header {}", self.header_name),
                ok,
                match found {
                    Some(v) => format!("{}: {v}", self.header_name),
                    None => format!("header {} is missing", self.header_name),
                },
            );
        }
        for cond in &self.header_matchers {
            if cond.name.is_empty() {
                continue;
            }
            let found = req
                .headers
                .iter()
                .chain(req.response_headers.iter())
                .find(|(k, _)| k.eq_ignore_ascii_case(&cond.name))
                .map(|(_, v)| v.clone());
            let ok = found
                .as_ref()
                .map(|v| value_matches(&cond.mode, &cond.value, v))
                .unwrap_or(false);
            push(
                &format!("Header {}", cond.name),
                ok,
                match found {
                    Some(v) => format!("{}: {v} ({} match)", cond.name, cond.mode),
                    None => format!("header {} is missing", cond.name),
                },
            );
        }
        if !self.content_type_contains.is_empty() {
            let ct = req.content_type();
            push(
                "Content-Type",
                ct.to_ascii_lowercase()
                    .contains(&self.content_type_contains.to_ascii_lowercase()),
                format!("content-type is {ct}"),
            );
        }
        if !self.body_contains.is_empty() {
            let ok = req
                .body
                .as_ref()
                .map(|b| b.contains(&self.body_contains))
                .unwrap_or(false);
            push("Body contains", ok, "request body text search".into());
        }
        if !self.body_regex.is_empty() {
            let ok = match (regex::Regex::new(&self.body_regex), &req.body) {
                (Ok(re), Some(body)) => re.is_match(body),
                _ => false,
            };
            push(
                "Body regex",
                ok,
                format!("body against /{}/", self.body_regex),
            );
        }
        if !self.graphql_operation.is_empty() {
            let op = req.graphql_operation();
            push(
                "GraphQL operation",
                op.as_deref() == Some(self.graphql_operation.as_str()),
                format!("operation is {}", op.as_deref().unwrap_or("(none found)")),
            );
        }
        if !self.resource_types.is_empty() {
            let ok = req
                .resource_type
                .as_ref()
                .map(|rt| {
                    self.resource_types
                        .iter()
                        .any(|t| t.eq_ignore_ascii_case(rt))
                })
                .unwrap_or(false);
            push(
                "Resource type",
                ok,
                format!(
                    "type is {}",
                    req.resource_type.as_deref().unwrap_or("(unknown)")
                ),
            );
        }
        if !self.response_statuses.is_empty() || !self.response_status_classes.is_empty() {
            let ok = match req.response_status {
                Some(status) => {
                    self.response_statuses.contains(&status)
                        || self.response_status_classes.contains(&(status / 100))
                }
                None => false,
            };
            push(
                "Response status",
                ok,
                match req.response_status {
                    Some(s) => format!("backend answered {s}"),
                    None => "no response yet (response-stage condition)".into(),
                },
            );
        }
        checks
    }

    /// Named capture groups from the URL/body regexes, for `{{capture.name}}`
    /// template variables in rewrites.
    pub fn captures(&self, req: &RequestView) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        let mut collect = |pattern: &str, text: &str| {
            if pattern.is_empty() {
                return;
            }
            if let Ok(re) = regex::Regex::new(pattern) {
                if let Some(caps) = re.captures(text) {
                    for name in re.capture_names().flatten() {
                        if let Some(m) = caps.name(name) {
                            out.insert(name.to_owned(), m.as_str().to_owned());
                        }
                    }
                }
            }
        };
        collect(&self.url_regex, &req.url);
        if let Some(body) = &req.body {
            collect(&self.body_regex, body);
        }
        out
    }

    /// Human-readable validation problems, empty when valid.
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        for (label, pattern) in [
            ("URL pattern", &self.url_regex),
            ("Body pattern", &self.body_regex),
        ] {
            if !pattern.is_empty() {
                if let Err(e) = regex::Regex::new(pattern) {
                    problems.push(format!("{label} is not a valid regular expression: {e}"));
                }
            }
        }
        for cond in &self.query_params {
            if cond.mode == "regex" && regex::Regex::new(&cond.value).is_err() {
                problems.push(format!(
                    "Query parameter {} has an invalid regex value",
                    cond.name
                ));
            }
        }
        for cond in &self.header_matchers {
            if cond.mode == "regex" && regex::Regex::new(&cond.value).is_err() {
                problems.push(format!("Header {} has an invalid regex value", cond.name));
            }
        }
        problems
    }
}

/// One JSON patch operation against a real backend response body.
/// Paths look like `$.user.name`, `$.items[0].price`, `$` for the root.
/// Also supports JSONPath-style `$.items[*].price` (every element) and
/// `$.items[-1]` (last element).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PatchOp {
    /// "set", "remove", "merge" (deep-merge object), "append" (push to array)
    /// or "rename" (value is the new key name, as a JSON string).
    pub op: String,
    pub path: String,
    #[serde(default)]
    pub value: serde_json::Value,
}

/// One per-header edit row. Disabled rows are kept in the rule but skipped,
/// so a tester can toggle a header change without deleting it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct HeaderOp {
    pub name: String,
    pub value: String,
    pub enabled: bool,
    /// "set" (default) or "remove".
    pub op: String,
}

impl Default for HeaderOp {
    fn default() -> Self {
        Self {
            name: String::new(),
            value: String::new(),
            enabled: true,
            op: "set".into(),
        }
    }
}

/// Apply header rows (and a plain set-map / remove-list for compatibility)
/// to a header map, case-insensitively.
pub fn apply_header_ops(
    base: &BTreeMap<String, String>,
    set_map: &BTreeMap<String, String>,
    remove: &[String],
    ops: &[HeaderOp],
) -> BTreeMap<String, String> {
    let mut out = base.clone();
    let set_one = |out: &mut BTreeMap<String, String>, name: &str, value: &str| {
        out.retain(|k, _| !k.eq_ignore_ascii_case(name));
        out.insert(name.to_owned(), value.to_owned());
    };
    for name in remove {
        out.retain(|k, _| !k.eq_ignore_ascii_case(name));
    }
    for (k, v) in set_map {
        set_one(&mut out, k, v);
    }
    for op in ops {
        if !op.enabled || op.name.is_empty() {
            continue;
        }
        if op.op == "remove" {
            out.retain(|k, _| !k.eq_ignore_ascii_case(&op.name));
        } else {
            set_one(&mut out, &op.name, &op.value);
        }
    }
    out
}

/// One body find-and-replace step (plain text or regex; `$1` group
/// references work in regex replacements).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct FindReplace {
    pub find: String,
    pub replace: String,
    pub regex: bool,
    pub enabled: bool,
}

impl Default for FindReplace {
    fn default() -> Self {
        Self {
            find: String::new(),
            replace: String::new(),
            regex: false,
            enabled: true,
        }
    }
}

pub fn apply_find_replace(body: &str, steps: &[FindReplace]) -> String {
    let mut out = body.to_owned();
    for step in steps {
        if !step.enabled || step.find.is_empty() {
            continue;
        }
        if step.regex {
            if let Ok(re) = regex::Regex::new(&step.find) {
                out = re.replace_all(&out, step.replace.as_str()).into_owned();
            }
        } else {
            out = out.replace(&step.find, &step.replace);
        }
    }
    out
}

/// What to do with a matched request. Request-stage actions run before the
/// request reaches the backend; response-stage actions run on the real
/// backend response. A pipeline combines one of each in a single rule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Action {
    /// Let it through untouched.
    Pass,
    /// Change the outgoing request, then let it continue. (Request stage.)
    ModifyRequest {
        #[serde(default)]
        method: Option<String>,
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default)]
        body: Option<String>,
        #[serde(default)]
        remove_headers: Vec<String>,
        #[serde(default)]
        header_ops: Vec<HeaderOp>,
        #[serde(default)]
        find_replace: Vec<FindReplace>,
        /// Read the request body from this local file on every hit.
        #[serde(default)]
        body_file: Option<String>,
        #[serde(default)]
        set_query: BTreeMap<String, String>,
        #[serde(default)]
        remove_query: Vec<String>,
    },
    /// Send the request to a different URL instead. (Request stage.)
    Redirect { url: String },
    /// Answer immediately with a synthetic response; backend is never called.
    ReplaceResponse {
        #[serde(default = "default_status")]
        status: u16,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default)]
        body: String,
        #[serde(default)]
        header_ops: Vec<HeaderOp>,
    },
    /// Let the real response arrive, then patch its JSON body. (Response stage.)
    PatchJson { ops: Vec<PatchOp> },
    /// Let the real response arrive, then change only its status code.
    SetStatus { status: u16 },
    /// Let the real response arrive, then set/remove headers.
    SetHeaders {
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default)]
        remove: Vec<String>,
        #[serde(default)]
        header_ops: Vec<HeaderOp>,
    },
    /// Unified response-stage modification: status, per-header rows, body
    /// replacement, JSON patch ops and find-and-replace, in one place.
    ModifyResponse {
        #[serde(default)]
        status: Option<u16>,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default)]
        remove_headers: Vec<String>,
        #[serde(default)]
        header_ops: Vec<HeaderOp>,
        #[serde(default)]
        body: Option<String>,
        #[serde(default)]
        patch_ops: Vec<PatchOp>,
        #[serde(default)]
        find_replace: Vec<FindReplace>,
    },
    /// Local mapping: answer with the contents of a local file, re-read on
    /// every hit so edits on disk are picked up live (watch-and-reload).
    LocalFile {
        path: String,
        #[serde(default = "default_status")]
        status: u16,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default)]
        header_ops: Vec<HeaderOp>,
        /// Overrides content-type inference from the file extension.
        #[serde(default)]
        content_type: Option<String>,
        /// Render {{template}} variables in the file contents.
        #[serde(default)]
        template: bool,
    },
    /// Directory mapping: URL path -> file under a chosen folder.
    LocalDirectory {
        dir: String,
        #[serde(default = "default_status")]
        status: u16,
        #[serde(default)]
        headers: BTreeMap<String, String>,
    },
    /// Remote mapping: fetch another API server-side (the TV never needs
    /// CORS or CA trust for the mapped target) and answer with its response.
    RemoteMap {
        /// e.g. `http://192.168.1.20:8080` — path and query are preserved.
        #[serde(default)]
        base_url: Option<String>,
        /// Full URL template, e.g. `https://staging.example.com{{path}}?{{query.country}}`.
        #[serde(default)]
        url_template: Option<String>,
        #[serde(default = "default_true")]
        forward_method: bool,
        #[serde(default = "default_true")]
        forward_headers: bool,
        #[serde(default = "default_true")]
        forward_body: bool,
        #[serde(default = "default_timeout_ms")]
        timeout_ms: u64,
        /// "fail", "pass_original" or "local".
        #[serde(default = "default_fallback")]
        fallback: String,
        #[serde(default = "default_fallback_status")]
        fallback_status: u16,
        #[serde(default)]
        fallback_body: String,
    },
    /// Fail the request as if the network did. `error_reason` is a CDP
    /// ErrorReason such as Failed, Aborted, TimedOut, AccessDenied,
    /// ConnectionClosed, ConnectionReset, ConnectionRefused,
    /// ConnectionAborted, ConnectionFailed, NameNotResolved, InternetDisconnected.
    Fail {
        #[serde(default = "default_error_reason")]
        error_reason: String,
    },
    /// Request-stage action followed by a response-stage action, one rule.
    Pipeline {
        #[serde(default)]
        request: Option<Box<Action>>,
        #[serde(default)]
        response: Option<Box<Action>>,
    },
    /// Run a different step on each hit; after the last step, keep using it.
    /// Classic use: 500, 500, then let it succeed.
    Sequence { steps: Vec<Action> },
}

fn default_status() -> u16 {
    200
}
fn default_error_reason() -> String {
    "Failed".to_owned()
}
fn default_true() -> bool {
    true
}
fn default_timeout_ms() -> u64 {
    10_000
}
fn default_fallback() -> String {
    "fail".to_owned()
}
fn default_fallback_status() -> u16 {
    502
}

impl Action {
    /// True when the action needs the real backend response first.
    pub fn needs_response_stage(&self) -> bool {
        match self {
            Action::PatchJson { .. }
            | Action::SetStatus { .. }
            | Action::SetHeaders { .. }
            | Action::ModifyResponse { .. } => true,
            Action::Pipeline { response, .. } => response.is_some(),
            Action::Sequence { steps } => steps.iter().any(|s| s.needs_response_stage()),
            _ => false,
        }
    }

    /// "request", "response" or "both" — for GUI stage badges.
    pub fn stage(&self) -> &'static str {
        match self {
            Action::ModifyRequest { .. } | Action::Redirect { .. } => "request",
            Action::PatchJson { .. }
            | Action::SetStatus { .. }
            | Action::SetHeaders { .. }
            | Action::ModifyResponse { .. } => "response",
            Action::Pipeline { request, response } => match (request.is_some(), response.is_some())
            {
                (true, true) => "both",
                (true, false) => "request",
                _ => "response",
            },
            Action::Sequence { steps } => {
                let req = steps.iter().any(|s| s.stage() != "response");
                let resp = steps.iter().any(|s| s.needs_response_stage());
                if req && resp {
                    "both"
                } else if resp {
                    "response"
                } else {
                    "request"
                }
            }
            _ => "request",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Action::Pass => "passed",
            Action::ModifyRequest { .. } => "request modified",
            Action::Redirect { .. } => "redirected",
            Action::ReplaceResponse { .. } => "response replaced",
            Action::PatchJson { .. } => "JSON patched",
            Action::SetStatus { .. } => "status changed",
            Action::SetHeaders { .. } => "headers changed",
            Action::ModifyResponse { .. } => "response modified",
            Action::LocalFile { .. } => "served from local file",
            Action::LocalDirectory { .. } => "served from local folder",
            Action::RemoteMap { .. } => "mapped to remote API",
            Action::Fail { .. } => "failed",
            Action::Pipeline { .. } => "request + response pipeline",
            Action::Sequence { .. } => "sequence step",
        }
    }

    /// Resolve a sequence to the concrete step for this hit number (1-based).
    pub fn resolve(&self, hit: u64) -> Action {
        match self {
            Action::Sequence { steps } if !steps.is_empty() => {
                let idx = ((hit.max(1) - 1) as usize).min(steps.len() - 1);
                steps[idx].resolve(hit)
            }
            other => other.clone(),
        }
    }

    pub fn validate(&self, problems: &mut Vec<String>) {
        match self {
            Action::Sequence { steps } => {
                if steps.is_empty() {
                    problems.push("sequence has no steps".into());
                }
                for step in steps {
                    step.validate(problems);
                }
            }
            Action::Pipeline { request, response } => {
                if request.is_none() && response.is_none() {
                    problems.push("pipeline has neither a request nor a response step".into());
                }
                if let Some(r) = request {
                    r.validate(problems);
                }
                if let Some(r) = response {
                    r.validate(problems);
                }
            }
            Action::RemoteMap {
                base_url,
                url_template,
                timeout_ms,
                ..
            } => {
                if base_url.as_deref().unwrap_or("").is_empty()
                    && url_template.as_deref().unwrap_or("").is_empty()
                {
                    problems.push("remote mapping needs a base URL or a URL template".into());
                }
                if *timeout_ms == 0 || *timeout_ms > 120_000 {
                    problems.push("remote mapping timeout must be 1ms–120s".into());
                }
            }
            Action::LocalFile { path, .. } if path.trim().is_empty() => {
                problems.push("local file mapping needs a file path".into());
            }
            Action::LocalDirectory { dir, .. } if dir.trim().is_empty() => {
                problems.push("directory mapping needs a folder path".into());
            }
            Action::ModifyRequest { find_replace, .. }
            | Action::ModifyResponse { find_replace, .. } => {
                for step in find_replace {
                    if step.regex && regex::Regex::new(&step.find).is_err() {
                        problems.push(format!(
                            "find-and-replace pattern '{}' is not a valid regex",
                            step.find
                        ));
                    }
                }
            }
            _ => {}
        }
    }
}

/// Interception cut-off / scheduling for a rule: how many calls it may
/// intercept, and when. All limits combine (AND).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Cutoff {
    /// Stop intercepting after this many hits (then pass through).
    pub max_hits: Option<u64>,
    /// Let the first N matching calls pass untouched.
    pub skip_first: u64,
    /// Intercept only every Nth matching call (0 or 1 = every call).
    pub every_nth: u64,
    /// Intercept with this probability, 0–100.
    pub probability_percent: u32,
    /// Rule expires this many seconds after it first matches.
    pub ttl_seconds: Option<u64>,
}

impl Default for Cutoff {
    fn default() -> Self {
        Self {
            max_hits: None,
            skip_first: 0,
            every_nth: 0,
            probability_percent: 100,
            ttl_seconds: None,
        }
    }
}

impl Cutoff {
    /// Pure decision, for testing. `seen` is the 1-based count of matching
    /// calls including this one; `intercepted` is how many were intercepted
    /// before this one; `roll` is 0–99 for probability; `age_seconds` is
    /// time since the rule first matched.
    pub fn allows(&self, seen: u64, intercepted: u64, roll: u32, age_seconds: u64) -> bool {
        if seen <= self.skip_first {
            return false;
        }
        if let Some(max) = self.max_hits {
            if intercepted >= max {
                return false;
            }
        }
        if self.every_nth > 1 {
            let eligible = seen - self.skip_first;
            if eligible % self.every_nth != 0 {
                return false;
            }
        }
        if roll >= self.probability_percent.min(100) {
            return false;
        }
        if let Some(ttl) = self.ttl_seconds {
            if age_seconds > ttl {
                return false;
            }
        }
        true
    }

    pub fn is_unlimited(&self) -> bool {
        self.max_hits.is_none()
            && self.skip_first == 0
            && self.every_nth <= 1
            && self.probability_percent >= 100
            && self.ttl_seconds.is_none()
    }
}

/// Automatic rewrite vs manual breakpoint, per rule.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum RuleMode {
    #[default]
    Auto,
    BreakpointRequest,
    BreakpointResponse,
    BreakpointBoth,
}

impl RuleMode {
    pub fn breaks_at(&self, stage: &str) -> bool {
        match self {
            RuleMode::Auto => false,
            RuleMode::BreakpointRequest => stage == "request",
            RuleMode::BreakpointResponse => stage == "response",
            RuleMode::BreakpointBoth => true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    /// Lower runs first.
    pub priority: i32,
    pub scenario_id: Option<String>,
    /// Artificial delay before the action is applied (milliseconds, capped).
    pub delay_ms: u64,
    #[serde(rename = "match")]
    pub matcher: Matcher,
    pub action: Action,
    // --- v0.2 ---
    pub tags: Vec<String>,
    pub folder: String,
    pub mode: RuleMode,
    /// Break at most this many times (None = every match).
    pub break_limit: Option<u64>,
    pub cutoff: Cutoff,
    /// Random extra delay, 0..=jitter, for latency realism.
    pub delay_jitter_ms: u64,
    // --- v0.3: sandboxed scripting, OFF by default, explicit opt-in ---
    pub script_enabled: bool,
    pub script: String,
    /// "request", "response" or "both".
    pub script_stage: String,
}

impl Default for Rule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            priority: 100,
            scenario_id: None,
            delay_ms: 0,
            matcher: Matcher::default(),
            action: Action::Pass,
            tags: Vec::new(),
            folder: String::new(),
            mode: RuleMode::Auto,
            break_limit: None,
            cutoff: Cutoff::default(),
            delay_jitter_ms: 0,
            script_enabled: false,
            script: String::new(),
            script_stage: "response".into(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Scenario {
    pub id: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
}

/// A versioned, shareable set of rules and scenarios.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct RuleSet {
    pub version: u32,
    pub scenarios: Vec<Scenario>,
    pub rules: Vec<Rule>,
}

impl Default for RuleSet {
    fn default() -> Self {
        Self {
            version: 3,
            scenarios: Vec::new(),
            rules: Vec::new(),
        }
    }
}

impl RuleSet {
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        for rule in &self.rules {
            for p in rule.matcher.validate() {
                problems.push(format!("Rule '{}': {p}", rule.name));
            }
            let mut action_problems = Vec::new();
            rule.action.validate(&mut action_problems);
            for p in action_problems {
                problems.push(format!("Rule '{}': {p}", rule.name));
            }
            if rule.delay_ms > 60_000 {
                problems.push(format!(
                    "Rule '{}': delay is capped at 60 seconds",
                    rule.name
                ));
            }
            if rule.script_enabled {
                if let Err(e) = crate::tools::validate_script(&rule.script) {
                    problems.push(format!(
                        "Rule '{}': script does not compile: {e}",
                        rule.name
                    ));
                }
            }
            if rule.cutoff.probability_percent > 100 {
                problems.push(format!("Rule '{}': probability must be 0–100%", rule.name));
            }
        }
        problems
    }

    /// Rules the user enabled that can never fire because their scenario
    /// is off (or missing). v0.4.5 bench trap: the rule list showed the
    /// rule enabled with a "Malformed JSON" chip, but candidates() was
    /// empty, so connect armed nothing and mode stayed "none".
    pub fn enabled_but_inactive(&self) -> Vec<&Rule> {
        self.rules
            .iter()
            .filter(|r| r.enabled && !self.scenario_enabled(r))
            .collect()
    }

    pub fn scenario_name(&self, rule: &Rule) -> Option<&str> {
        rule.scenario_id.as_deref().and_then(|id| {
            self.scenarios
                .iter()
                .find(|s| s.id == id)
                .map(|s| s.name.as_str())
        })
    }

    fn scenario_enabled(&self, rule: &Rule) -> bool {
        match &rule.scenario_id {
            None => true,
            Some(id) => self
                .scenarios
                .iter()
                .find(|s| &s.id == id)
                .map(|s| s.enabled)
                .unwrap_or(false),
        }
    }

    /// Enabled, scenario-on rules in priority order (cut-off applied by the
    /// session, which owns the counters).
    pub fn candidates(&self) -> Vec<&Rule> {
        let mut candidates: Vec<&Rule> = self
            .rules
            .iter()
            .filter(|r| r.enabled && self.scenario_enabled(r))
            .collect();
        candidates.sort_by_key(|r| r.priority);
        candidates
    }

    /// First enabled rule (by priority) whose scenario is on and matcher hits.
    pub fn first_match<'a>(&'a self, req: &RequestView) -> Option<&'a Rule> {
        self.candidates()
            .into_iter()
            .find(|r| r.matcher.matches(req))
    }

    /// Host patterns worth intercepting, so Fetch patterns stay narrow.
    /// Returns None when some enabled rule could match any host.
    pub fn intercept_hosts(&self) -> Option<Vec<String>> {
        let mut hosts = Vec::new();
        for rule in self.candidates() {
            if rule.matcher.host_contains.is_empty() && rule.matcher.host_glob.is_empty() {
                return None;
            }
            if !rule.matcher.host_contains.is_empty() {
                hosts.push(rule.matcher.host_contains.clone());
            } else {
                // Glob host: intercept on its literal tail, matcher refines.
                let tail = rule
                    .matcher
                    .host_glob
                    .trim_start_matches('*')
                    .trim_start_matches('.')
                    .to_owned();
                if tail.is_empty() || tail.contains('*') {
                    return None;
                }
                hosts.push(tail);
            }
        }
        Some(hosts)
    }
}

/// Per-rule hit counters, used by sequences. Keyed by rule id.
#[derive(Debug, Default)]
pub struct HitCounters {
    counters: std::sync::Mutex<std::collections::HashMap<String, AtomicU64>>,
}

impl HitCounters {
    pub fn next_hit(&self, rule_id: &str) -> u64 {
        let mut map = self.counters.lock().expect("hit counter lock");
        let counter = map.entry(rule_id.to_owned()).or_default();
        counter.fetch_add(1, Ordering::SeqCst) + 1
    }
    pub fn reset(&self) {
        self.counters.lock().expect("hit counter lock").clear();
    }
}

/// A plain-language HTTP status preset for the GUI picker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusPreset {
    pub status: u16,
    pub label: String,
    pub explanation: String,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

pub fn status_presets() -> Vec<StatusPreset> {
    let json = |body: &str| {
        (
            [("content-type".into(), "application/json".into())]
                .into_iter()
                .collect::<BTreeMap<String, String>>(),
            body.to_owned(),
        )
    };
    let mk = |status: u16, label: &str, explanation: &str, headers, body| StatusPreset {
        status,
        label: label.into(),
        explanation: explanation.into(),
        headers,
        body,
    };
    let (h, b) = json("{\"error\":\"token_expired\",\"message\":\"Session expired\"}");
    let (h2, b2) = json("{\"error\":\"forbidden\"}");
    let (h3, b3) = json("{\"error\":\"not_found\"}");
    let (mut h4, b4) = json("{\"error\":\"rate_limited\"}");
    h4.insert("retry-after".into(), "30".into());
    let (h5, b5) = json("{\"error\":\"internal\"}");
    let (h6, b6) = json("{\"error\":\"bad_gateway\"}");
    let (mut h7, b7) = json("{\"error\":\"maintenance\",\"message\":\"Back soon\"}");
    h7.insert("retry-after".into(), "300".into());
    let (h8, b8) = json("{\"items\":[],\"total\":0}");
    vec![
        mk(
            401,
            "401 — Expired session",
            "The app should treat the user as signed out and show a login screen.",
            h,
            b,
        ),
        mk(
            403,
            "403 — Forbidden",
            "Signed in, but not allowed. Check subscription/permission handling.",
            h2,
            b2,
        ),
        mk(
            404,
            "404 — Not found",
            "The content does not exist. Check empty-state and error screens.",
            h3,
            b3,
        ),
        mk(
            429,
            "429 — Rate limited",
            "Too many calls; Retry-After: 30 tells the app to back off.",
            h4,
            b4,
        ),
        mk(
            500,
            "500 — Server error",
            "Backend crashed. The app should show a friendly error, not a blank screen.",
            h5,
            b5,
        ),
        mk(
            502,
            "502 — Bad gateway",
            "An upstream service failed. Similar handling to 500, different message.",
            h6,
            b6,
        ),
        mk(
            503,
            "503 — Maintenance",
            "Planned downtime with Retry-After: 300. Check the maintenance screen.",
            h7,
            b7,
        ),
        mk(
            204,
            "204 — Empty success",
            "Success with no body at all. Catches parsers that assume JSON.",
            BTreeMap::new(),
            String::new(),
        ),
        mk(
            200,
            "200 — Empty list",
            "Success with an empty collection. Check the empty state.",
            h8,
            b8,
        ),
        mk(
            304,
            "304 — Not modified",
            "Cache is still valid; no body. Check caching behaviour.",
            BTreeMap::new(),
            String::new(),
        ),
    ]
}

/// Built-in example scenarios so a first-time user sees the idea immediately.
pub fn builtin_ruleset() -> RuleSet {
    let scenario = |id: &str, name: &str, description: &str| Scenario {
        id: id.into(),
        name: name.into(),
        description: description.into(),
        enabled: false,
    };
    let api_rule = |id: &str, name: &str, scenario_id: &str, action: Action| Rule {
        id: id.into(),
        name: name.into(),
        scenario_id: Some(scenario_id.into()),
        matcher: Matcher {
            path_contains: "/api/".into(),
            ..Default::default()
        },
        action,
        ..Default::default()
    };
    let replace = |status: u16, body: &str| Action::ReplaceResponse {
        status,
        headers: [("content-type".into(), "application/json".into())]
            .into_iter()
            .collect(),
        body: body.into(),
        header_ops: Vec::new(),
    };
    RuleSet {
        version: 3,
        scenarios: vec![
            scenario("empty-catalogue", "Empty catalogue", "Catalogue endpoints return an empty list."),
            scenario("flaky-backend", "Flaky backend", "First two calls fail with 500, then the backend recovers."),
            scenario("expired-token", "Expired token", "API calls answer 401 as if the session expired."),
            scenario("slow-network", "Slow network", "Every API call takes about three extra seconds, with jitter."),
            scenario("offline", "Offline", "API calls fail as if the TV lost its internet connection."),
            scenario("malformed-json", "Malformed JSON", "API calls return broken JSON. Does the app survive it?"),
            scenario("maintenance", "Maintenance window", "API calls answer 503 with Retry-After."),
            scenario("rate-limited", "Rate limited", "API calls answer 429 with Retry-After: 30."),
            scenario("graphql-errors", "GraphQL errors", "GraphQL calls return an errors array with partial data."),
        ],
        rules: vec![
            Rule {
                id: "empty-catalogue-rule".into(),
                name: "Empty catalogue response".into(),
                scenario_id: Some("empty-catalogue".into()),
                matcher: Matcher {
                    path_contains: "catalog".into(),
                    ..Default::default()
                },
                action: replace(200, "{\"items\":[],\"total\":0}"),
                ..Default::default()
            },
            api_rule(
                "flaky-backend-rule",
                "500 twice, then succeed",
                "flaky-backend",
                Action::Sequence {
                    steps: vec![
                        replace(500, "{\"error\":\"internal\"}"),
                        replace(500, "{\"error\":\"internal\"}"),
                        Action::Pass,
                    ],
                },
            ),
            api_rule(
                "expired-token-rule",
                "401 Unauthorized",
                "expired-token",
                replace(401, "{\"error\":\"token_expired\"}"),
            ),
            Rule {
                delay_ms: 3000,
                delay_jitter_ms: 1000,
                ..api_rule("slow-network-rule", "Add ~3s delay", "slow-network", Action::Pass)
            },
            api_rule(
                "offline-rule",
                "Internet disconnected",
                "offline",
                Action::Fail {
                    error_reason: "InternetDisconnected".into(),
                },
            ),
            api_rule(
                "malformed-json-rule",
                "Broken JSON body",
                "malformed-json",
                replace(200, "{\"items\":[{\"id\":1,\"title\":\"Half a respo"),
            ),
            api_rule(
                "maintenance-rule",
                "503 Maintenance",
                "maintenance",
                Action::ReplaceResponse {
                    status: 503,
                    headers: [
                        ("content-type".into(), "application/json".into()),
                        ("retry-after".into(), "300".into()),
                    ]
                    .into_iter()
                    .collect(),
                    body: "{\"error\":\"maintenance\"}".into(),
                    header_ops: Vec::new(),
                },
            ),
            api_rule(
                "rate-limited-rule",
                "429 Rate limited",
                "rate-limited",
                Action::ReplaceResponse {
                    status: 429,
                    headers: [
                        ("content-type".into(), "application/json".into()),
                        ("retry-after".into(), "30".into()),
                    ]
                    .into_iter()
                    .collect(),
                    body: "{\"error\":\"rate_limited\"}".into(),
                    header_ops: Vec::new(),
                },
            ),
            Rule {
                id: "graphql-errors-rule".into(),
                name: "GraphQL errors array".into(),
                scenario_id: Some("graphql-errors".into()),
                matcher: Matcher {
                    path_contains: "graphql".into(),
                    ..Default::default()
                },
                action: replace(
                    200,
                    "{\"data\":null,\"errors\":[{\"message\":\"Field unavailable\",\"extensions\":{\"code\":\"INTERNAL\"}}]}",
                ),
                ..Default::default()
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req() -> RequestView {
        RequestView {
            method: "POST".into(),
            url: "https://api.example.com/v1/catalog/items?limit=10&country=GB&_ts=123".into(),
            headers: [
                ("Authorization".into(), "Bearer secret".into()),
                ("Content-Type".into(), "application/json".into()),
            ]
            .into_iter()
            .collect(),
            body: Some(
                r#"{"operationName":"GetCatalog","query":"query GetCatalog { items }"}"#.into(),
            ),
            resource_type: Some("Fetch".into()),
            response_status: Some(503),
            response_headers: BTreeMap::new(),
        }
    }

    #[test]
    fn matcher_fields() {
        let r = req();
        assert!(Matcher::default().matches(&r));
        assert!(Matcher {
            host_contains: "api.example".into(),
            ..Default::default()
        }
        .matches(&r));
        assert!(Matcher {
            methods: vec!["get".into(), "post".into()],
            ..Default::default()
        }
        .matches(&r));
        assert!(!Matcher {
            methods: vec!["GET".into()],
            ..Default::default()
        }
        .matches(&r));
        assert!(Matcher {
            url_regex: r"/v\d+/catalog".into(),
            ..Default::default()
        }
        .matches(&r));
        assert!(!Matcher {
            url_regex: "[".into(),
            ..Default::default()
        }
        .matches(&r));
        assert!(Matcher {
            graphql_operation: "GetCatalog".into(),
            content_type_contains: "json".into(),
            response_status_classes: vec![5],
            ..Default::default()
        }
        .matches(&r));
        assert!(!Matcher {
            response_statuses: vec![401],
            ..Default::default()
        }
        .matches(&r));
    }

    #[test]
    fn query_order_is_ignored() {
        // Rule lists country first; URL has limit first. Still matches.
        let matcher = Matcher {
            query_params: vec![
                QueryParamMatcher {
                    name: "country".into(),
                    value: "GB".into(),
                    mode: "exact".into(),
                },
                QueryParamMatcher {
                    name: "limit".into(),
                    value: "10".into(),
                    mode: "exact".into(),
                },
            ],
            query_ignore: vec!["_ts".into()],
            query_mode: "exact".into(),
            ..Default::default()
        };
        assert!(matcher.matches(&req()));
        // Without ignoring _ts, exact-set fails; subset still passes.
        let strict = Matcher {
            query_ignore: Vec::new(),
            ..matcher.clone()
        };
        assert!(!strict.matches(&req()));
        let subset = Matcher {
            query_mode: "subset".into(),
            ..strict
        };
        assert!(subset.matches(&req()));
        // Regex + any modes, duplicate values.
        let mut dup = req();
        dup.url = "https://api.example.com/x?tag=a&tag=b&v=2".into();
        assert!(!Matcher {
            query_params: vec![
                QueryParamMatcher {
                    name: "tag".into(),
                    value: "b".into(),
                    mode: "exact".into(),
                },
                QueryParamMatcher {
                    name: "v".into(),
                    value: r"^\d+$".into(),
                    mode: "regex".into(),
                },
                QueryParamMatcher {
                    name: "missing".into(),
                    value: String::new(),
                    mode: "any".into(),
                },
            ],
            ..Default::default()
        }
        .matches(&dup));
    }

    #[test]
    fn globs_and_captures() {
        assert!(glob_matches("*.example.com", "api.example.com"));
        assert!(!glob_matches("*.example.com", "example.com.evil.com"));
        assert!(glob_matches("/api/v*/users/*", "/api/v2/users/42"));
        let matcher = Matcher {
            url_regex: r"/users/(?<id>\d+)".into(),
            ..Default::default()
        };
        let mut r = req();
        r.url = "https://api.example.com/users/42".into();
        assert_eq!(
            matcher.captures(&r).get("id").map(|s| s.as_str()),
            Some("42")
        );
    }

    #[test]
    fn explain_reports_each_condition() {
        let matcher = Matcher {
            methods: vec!["GET".into()],
            path_contains: "catalog".into(),
            ..Default::default()
        };
        let checks = matcher.explain(&req());
        assert_eq!(checks.len(), 2);
        assert!(!checks[0].ok && checks[0].name == "Method");
        assert!(checks[1].ok);
    }

    #[test]
    fn cutoff_decisions() {
        let budget = Cutoff {
            max_hits: Some(2),
            ..Default::default()
        };
        assert!(budget.allows(1, 0, 0, 0));
        assert!(budget.allows(2, 1, 0, 0));
        assert!(!budget.allows(3, 2, 0, 0));
        let skip = Cutoff {
            skip_first: 2,
            every_nth: 2,
            ..Default::default()
        };
        assert!(!skip.allows(1, 0, 0, 0));
        assert!(!skip.allows(2, 0, 0, 0));
        assert!(!skip.allows(3, 0, 0, 0)); // eligible 1, not multiple of 2
        assert!(skip.allows(4, 0, 0, 0));
        let prob = Cutoff {
            probability_percent: 50,
            ..Default::default()
        };
        assert!(prob.allows(1, 0, 49, 0));
        assert!(!prob.allows(1, 0, 50, 0));
        let ttl = Cutoff {
            ttl_seconds: Some(60),
            ..Default::default()
        };
        assert!(ttl.allows(1, 0, 0, 60));
        assert!(!ttl.allows(1, 0, 0, 61));
    }

    #[test]
    fn header_ops_and_find_replace() {
        let base: BTreeMap<String, String> =
            [("X-Old".into(), "1".into()), ("Keep".into(), "yes".into())]
                .into_iter()
                .collect();
        let out = apply_header_ops(
            &base,
            &BTreeMap::new(),
            &[],
            &[
                HeaderOp {
                    name: "x-old".into(),
                    value: String::new(),
                    enabled: true,
                    op: "remove".into(),
                },
                HeaderOp {
                    name: "X-New".into(),
                    value: "2".into(),
                    enabled: true,
                    op: "set".into(),
                },
                HeaderOp {
                    name: "X-Off".into(),
                    value: "3".into(),
                    enabled: false,
                    op: "set".into(),
                },
            ],
        );
        assert!(!out.contains_key("X-Old"));
        assert_eq!(out.get("X-New").map(|s| s.as_str()), Some("2"));
        assert!(!out.contains_key("X-Off"));
        let body = apply_find_replace(
            "price 10 and price 20",
            &[FindReplace {
                find: r"price (\d+)".into(),
                replace: "cost $1".into(),
                regex: true,
                enabled: true,
            }],
        );
        assert_eq!(body, "cost 10 and cost 20");
    }

    #[test]
    fn priority_and_scenario_gating() {
        let mut set = builtin_ruleset();
        assert!(set.first_match(&req()).is_none());
        set.scenarios
            .iter_mut()
            .find(|s| s.id == "empty-catalogue")
            .unwrap()
            .enabled = true;
        assert_eq!(set.first_match(&req()).unwrap().id, "empty-catalogue-rule");
    }

    #[test]
    fn sequence_and_pipeline_stages() {
        let action = Action::Sequence {
            steps: vec![Action::SetStatus { status: 500 }, Action::Pass],
        };
        assert_eq!(action.resolve(1), Action::SetStatus { status: 500 });
        assert_eq!(action.resolve(99), Action::Pass);
        let pipeline = Action::Pipeline {
            request: Some(Box::new(Action::ModifyRequest {
                method: None,
                url: None,
                headers: BTreeMap::new(),
                body: None,
                remove_headers: Vec::new(),
                header_ops: Vec::new(),
                find_replace: Vec::new(),
                body_file: None,
                set_query: BTreeMap::new(),
                remove_query: Vec::new(),
            })),
            response: Some(Box::new(Action::SetStatus { status: 503 })),
        };
        assert!(pipeline.needs_response_stage());
        assert_eq!(pipeline.stage(), "both");
    }

    #[test]
    fn ruleset_json_roundtrip_and_v1_compat() {
        let set = builtin_ruleset();
        let json = serde_json::to_string(&set).unwrap();
        let back: RuleSet = serde_json::from_str(&json).unwrap();
        assert_eq!(set, back);
        assert!(set.validate().is_empty());
        // A v0.1 rule file still loads, with v0.2 defaults filled in.
        let v1 = r#"{"version":1,"scenarios":[],"rules":[{"id":"r1","name":"old","enabled":true,"priority":10,"scenario_id":null,"delay_ms":0,"match":{"methods":["GET"],"path_contains":"/api/"},"action":{"type":"set_status","status":500}}]}"#;
        let loaded: RuleSet = serde_json::from_str(v1).unwrap();
        assert_eq!(loaded.rules[0].mode, RuleMode::Auto);
        assert!(loaded.rules[0].cutoff.is_unlimited());
        assert!(loaded.rules[0].matcher.matches(&RequestView {
            method: "GET".into(),
            url: "https://x.example/api/a".into(),
            ..Default::default()
        }));
    }
}
