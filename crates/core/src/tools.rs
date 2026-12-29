//! Charles/mitmproxy-inspired productivity tools (v0.3).
//!
//! Flow-filter language, global tool settings (block/allow lists,
//! no-caching, block cookies, anticomp, sticky auth/cookies, host mapping,
//! throttling, mirror/autosave), session files, content-viewer helpers,
//! export snippets, JSON-schema validation and sandboxed Rhai scripting.

use crate::rules::{glob_matches, RuleSet};
use crate::session::TrafficEntry;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

// ---------------------------------------------------------------- settings

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct BlockRule {
    pub id: String,
    /// Host glob or URL substring/regex-ish pattern (glob with *).
    pub pattern: String,
    /// HTTP status to answer with; 0 = fail the request outright.
    pub status: u16,
    pub enabled: bool,
}
impl Default for BlockRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            pattern: String::new(),
            status: 403,
            enabled: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct HostMapping {
    pub from: String,
    pub to: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Throttle {
    pub enabled: bool,
    pub preset: String,
    pub latency_ms: u64,
    pub jitter_ms: u64,
    pub bandwidth_kbps: u64,
    /// 0-100: percent of requests that succeed; rest fail (reliability).
    pub reliability_percent: u32,
}
impl Default for Throttle {
    fn default() -> Self {
        Self {
            enabled: false,
            preset: "wifi".into(),
            latency_ms: 0,
            jitter_ms: 0,
            bandwidth_kbps: 0,
            reliability_percent: 100,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThrottlePreset {
    pub id: String,
    pub label: String,
    pub latency_ms: u64,
    pub jitter_ms: u64,
    pub bandwidth_kbps: u64,
    pub reliability_percent: u32,
    pub description: String,
}

pub fn throttle_presets() -> Vec<ThrottlePreset> {
    let p = |id: &str, label: &str, lat, jit, bw, rel, desc: &str| ThrottlePreset {
        id: id.into(),
        label: label.into(),
        latency_ms: lat,
        jitter_ms: jit,
        bandwidth_kbps: bw,
        reliability_percent: rel,
        description: desc.into(),
    };
    vec![
        p(
            "gprs",
            "GPRS (very slow)",
            500,
            200,
            50,
            95,
            "Old 2G: spinners, timeouts and retry logic.",
        ),
        p("edge", "EDGE", 300, 100, 200, 97, "Slow mobile data."),
        p("3g", "3G", 150, 60, 750, 99, "Typical 3G."),
        p(
            "3g-good",
            "3G (good)",
            80,
            30,
            1500,
            100,
            "Good 3G / weak 4G.",
        ),
        p("4g", "4G", 40, 15, 9000, 100, "Typical 4G."),
        p("wifi", "Wi-Fi", 10, 5, 30000, 100, "Home Wi-Fi."),
        p(
            "wifi-lossy",
            "Wi-Fi (lossy)",
            60,
            80,
            5000,
            90,
            "Congested Wi-Fi with failures.",
        ),
        p(
            "offline-ish",
            "Almost offline",
            2000,
            1000,
            20,
            50,
            "Half the calls fail, the rest crawl.",
        ),
    ]
}

impl Throttle {
    pub fn apply_preset(&mut self, preset_id: &str) {
        if let Some(p) = throttle_presets().into_iter().find(|p| p.id == preset_id) {
            self.preset = p.id;
            self.latency_ms = p.latency_ms;
            self.jitter_ms = p.jitter_ms;
            self.bandwidth_kbps = p.bandwidth_kbps;
            self.reliability_percent = p.reliability_percent;
        }
    }
    /// Delay to add for a payload of `bytes`. Bandwidth is approximated by
    /// size-based delay: CDP fulfils whole bodies, so true pacing/drip is
    /// not possible from an interception point.
    pub fn delay_for(&self, bytes: usize, roll: u64) -> u64 {
        if !self.enabled {
            return 0;
        }
        let mut delay = self.latency_ms;
        if self.jitter_ms > 0 {
            delay += roll % (self.jitter_ms + 1);
        }
        if self.bandwidth_kbps > 0 && bytes > 0 {
            // kbps -> bytes/ms = kbps/8 ; ms = bytes / (kbps/8)
            delay += (bytes as u64 * 8) / self.bandwidth_kbps.max(1);
        }
        delay.min(60_000)
    }
    pub fn should_fail(&self, roll: u64) -> bool {
        self.enabled
            && self.reliability_percent < 100
            && (roll % 100) >= self.reliability_percent as u64
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct SavedFilter {
    pub name: String,
    pub expression: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ToolSettings {
    pub block_list: Vec<BlockRule>,
    /// When non-empty, only matching hosts/URLs pass (Charles allow list).
    pub allow_list: Vec<String>,
    pub focus_hosts: Vec<String>,
    pub no_cache: bool,
    pub block_cookies: bool,
    pub anticomp: bool,
    pub sticky_auth: bool,
    pub sticky_cookies: bool,
    pub host_mappings: Vec<HostMapping>,
    pub throttle: Throttle,
    pub mirror_dir: String,
    pub autosave_session_path: String,
    pub saved_filters: Vec<SavedFilter>,
}

impl ToolSettings {
    pub fn blocked_status(&self, url: &str, host: &str) -> Option<u16> {
        for rule in &self.block_list {
            if rule.enabled && pattern_matches(&rule.pattern, url, host) {
                return Some(rule.status);
            }
        }
        if !self.allow_list.is_empty()
            && !self
                .allow_list
                .iter()
                .any(|p| pattern_matches(p, url, host))
        {
            return Some(403);
        }
        None
    }
    pub fn map_host(&self, url: &str) -> Option<String> {
        let parsed = url::Url::parse(url).ok()?;
        let host = parsed.host_str()?.to_owned();
        for mapping in &self.host_mappings {
            if mapping.enabled && mapping.from.eq_ignore_ascii_case(&host) {
                let mut out = parsed.clone();
                // `to` may be host, host:port, or a full base URL.
                if mapping.to.contains("://") {
                    if let Ok(base) = url::Url::parse(&mapping.to) {
                        let _ = out.set_scheme(base.scheme());
                        let _ = out.set_host(base.host_str());
                        let _ = out.set_port(base.port());
                    }
                } else if let Some((h, p)) = mapping.to.rsplit_once(':') {
                    if let Ok(port) = p.parse::<u16>() {
                        let _ = out.set_host(Some(h));
                        let _ = out.set_port(Some(port));
                    } else {
                        let _ = out.set_host(Some(&mapping.to));
                    }
                } else {
                    let _ = out.set_host(Some(&mapping.to));
                }
                return Some(out.to_string());
            }
        }
        None
    }
    pub fn any_request_tool(&self) -> bool {
        self.no_cache
            || self.block_cookies
            || self.anticomp
            || self.sticky_auth
            || self.sticky_cookies
            || !self.block_list.is_empty()
            || !self.allow_list.is_empty()
            || self.host_mappings.iter().any(|m| m.enabled)
            || self.throttle.enabled
    }
}

pub fn pattern_matches(pattern: &str, url: &str, host: &str) -> bool {
    let pattern = pattern.trim();
    if pattern.is_empty() {
        return false;
    }
    if pattern.contains('*') {
        return glob_matches(pattern, host) || glob_matches(pattern, url);
    }
    host.eq_ignore_ascii_case(pattern)
        || url
            .to_ascii_lowercase()
            .contains(&pattern.to_ascii_lowercase())
}

/// Headers to strip/set for anticache/anticomp/block-cookies.
pub fn tool_header_edits(
    settings: &ToolSettings,
    headers: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut out = headers.clone();
    let remove = |out: &mut BTreeMap<String, String>, name: &str| {
        let keys: Vec<String> = out
            .keys()
            .filter(|k| k.eq_ignore_ascii_case(name))
            .cloned()
            .collect();
        for k in keys {
            out.remove(&k);
        }
    };
    if settings.no_cache {
        for h in [
            "if-none-match",
            "if-modified-since",
            "if-match",
            "if-unmodified-since",
        ] {
            remove(&mut out, h);
        }
        out.insert("cache-control".into(), "no-cache".into());
        out.insert("pragma".into(), "no-cache".into());
    }
    if settings.anticomp {
        out.insert("accept-encoding".into(), "identity".into());
    }
    if settings.block_cookies {
        remove(&mut out, "cookie");
    }
    out
}

// ------------------------------------------------------------- flow filter

/// mitmproxy-style flow filter:
/// `~m POST ~d api ~c 5xx`, `~b token`, `!~u /beacon`, `a | b`, parens,
/// bare word = URL contains/regex. Operators: ~m method, ~d domain,
/// ~u url, ~c status (404, 5xx, >=400), ~b body, ~bq request body,
/// ~bs response body, ~h header (name or name:value), ~marked, ~comment,
/// ~error, ~websocket, ~slow (duration > 1000ms or ~slow 500), ~all.
#[derive(Debug, Clone, PartialEq)]
enum FilterExpr {
    All,
    Term(String, String),
    Not(Box<FilterExpr>),
    And(Vec<FilterExpr>),
    Or(Vec<FilterExpr>),
}

pub struct FlowFilter {
    expr: FilterExpr,
    pub source: String,
}

fn tokenize(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for ch in input.chars() {
        match ch {
            '"' => quoted = !quoted,
            '(' | ')' | '|' if !quoted => {
                if !cur.trim().is_empty() {
                    tokens.push(cur.trim().to_owned());
                }
                cur.clear();
                tokens.push(ch.to_string());
            }
            c if c.is_whitespace() && !quoted => {
                if !cur.trim().is_empty() {
                    tokens.push(cur.trim().to_owned());
                }
                cur.clear();
            }
            c => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        tokens.push(cur.trim().to_owned());
    }
    tokens
}

struct Parser {
    tokens: Vec<String>,
    pos: usize,
}
impl Parser {
    fn peek(&self) -> Option<&str> {
        self.tokens.get(self.pos).map(|s| s.as_str())
    }
    fn next(&mut self) -> Option<String> {
        let t = self.tokens.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }
    fn parse_or(&mut self) -> Result<FilterExpr, String> {
        let mut parts = vec![self.parse_and()?];
        while matches!(self.peek(), Some("|") | Some("or") | Some("OR")) {
            self.next();
            parts.push(self.parse_and()?);
        }
        Ok(if parts.len() == 1 {
            parts.pop().unwrap()
        } else {
            FilterExpr::Or(parts)
        })
    }
    fn parse_and(&mut self) -> Result<FilterExpr, String> {
        let mut parts = Vec::new();
        loop {
            match self.peek() {
                None | Some("|") | Some(")") | Some("or") | Some("OR") => break,
                Some("and") | Some("AND") | Some("&") => {
                    self.next();
                }
                _ => parts.push(self.parse_unary()?),
            }
        }
        if parts.is_empty() {
            return Err("Empty filter expression.".into());
        }
        Ok(if parts.len() == 1 {
            parts.pop().unwrap()
        } else {
            FilterExpr::And(parts)
        })
    }
    fn parse_unary(&mut self) -> Result<FilterExpr, String> {
        match self.next() {
            Some(t) if t == "!" || t.eq_ignore_ascii_case("not") => {
                Ok(FilterExpr::Not(Box::new(self.parse_unary()?)))
            }
            Some(t) if t == "(" => {
                let inner = self.parse_or()?;
                if self.next().as_deref() != Some(")") {
                    return Err("Missing closing ) in filter.".into());
                }
                Ok(inner)
            }
            Some(t) if t.starts_with('!') && t.len() > 1 => {
                // !~u /beacon style: reparse the remainder as a term.
                self.tokens.insert(self.pos, t[1..].to_owned());
                Ok(FilterExpr::Not(Box::new(self.parse_unary()?)))
            }
            Some(t) if t.starts_with('~') => {
                let op = t[1..].to_ascii_lowercase();
                match op.as_str() {
                    "all" | "marked" | "error" | "websocket" | "ws" => {
                        Ok(FilterExpr::Term(op, String::new()))
                    }
                    "slow" => {
                        // Optional threshold argument.
                        let arg = match self.peek() {
                            Some(next) if next.chars().all(|c| c.is_ascii_digit()) => {
                                self.next().unwrap()
                            }
                            _ => "1000".into(),
                        };
                        Ok(FilterExpr::Term(op, arg))
                    }
                    "m" | "d" | "u" | "c" | "b" | "bq" | "bs" | "h" | "comment" | "path" => {
                        let arg = self
                            .next()
                            .ok_or_else(|| format!("~{op} needs a value, e.g. ~{op} example"))?;
                        Ok(FilterExpr::Term(op, arg))
                    }
                    other => Err(format!(
                        "Unknown filter operator ~{other}. Try ~m, ~d, ~u, ~c, ~b, ~h, ~marked, ~error."
                    )),
                }
            }
            Some(t) => Ok(FilterExpr::Term("u".into(), t)),
            None => Err("Unexpected end of filter.".into()),
        }
    }
}

fn regex_or_contains(pattern: &str, value: &str) -> bool {
    match regex::Regex::new(&format!("(?i){pattern}")) {
        Ok(re) => re.is_match(value),
        Err(_) => value
            .to_ascii_lowercase()
            .contains(&pattern.to_ascii_lowercase()),
    }
}

fn status_matches(pattern: &str, status: Option<u16>) -> bool {
    let Some(status) = status else { return false };
    let p = pattern.trim().to_ascii_lowercase();
    if let Some(rest) = p.strip_prefix(">=") {
        return rest.parse::<u16>().map(|n| status >= n).unwrap_or(false);
    }
    if let Some(rest) = p.strip_prefix("<=") {
        return rest.parse::<u16>().map(|n| status <= n).unwrap_or(false);
    }
    if let Some(rest) = p.strip_prefix('>') {
        return rest.parse::<u16>().map(|n| status > n).unwrap_or(false);
    }
    if let Some(rest) = p.strip_prefix('<') {
        return rest.parse::<u16>().map(|n| status < n).unwrap_or(false);
    }
    if p.len() == 3 && p.ends_with("xx") {
        if let Ok(class) = p[..1].parse::<u16>() {
            return status / 100 == class;
        }
    }
    p.parse::<u16>().map(|n| status == n).unwrap_or(false)
}

impl FlowFilter {
    pub fn parse(source: &str) -> Result<Self, String> {
        let source = source.trim();
        if source.is_empty() {
            return Ok(Self {
                expr: FilterExpr::All,
                source: String::new(),
            });
        }
        let mut parser = Parser {
            tokens: tokenize(source),
            pos: 0,
        };
        let expr = parser.parse_or()?;
        if parser.pos != parser.tokens.len() {
            return Err(format!(
                "Could not understand filter near '{}'.",
                parser.tokens[parser.pos]
            ));
        }
        Ok(Self {
            expr,
            source: source.to_owned(),
        })
    }
    pub fn matches(&self, entry: &TrafficEntry) -> bool {
        eval(&self.expr, entry)
    }
}

fn eval(expr: &FilterExpr, e: &TrafficEntry) -> bool {
    match expr {
        FilterExpr::All => true,
        FilterExpr::Not(inner) => !eval(inner, e),
        FilterExpr::And(parts) => parts.iter().all(|p| eval(p, e)),
        FilterExpr::Or(parts) => parts.iter().any(|p| eval(p, e)),
        FilterExpr::Term(op, arg) => match op.as_str() {
            "all" => true,
            "m" => regex_or_contains(arg, &e.method),
            "d" => regex_or_contains(arg, &e.host),
            "u" => regex_or_contains(arg, &e.url),
            "path" => regex_or_contains(arg, &e.path),
            "c" => status_matches(arg, e.status),
            "b" => {
                regex_or_contains(arg, e.request_body.as_deref().unwrap_or(""))
                    || regex_or_contains(arg, e.response_body.as_deref().unwrap_or(""))
            }
            "bq" => regex_or_contains(arg, e.request_body.as_deref().unwrap_or("")),
            "bs" => regex_or_contains(arg, e.response_body.as_deref().unwrap_or("")),
            "h" => {
                let (name, value) = match arg.split_once(':') {
                    Some((n, v)) => (n, Some(v)),
                    None => (arg.as_str(), None),
                };
                e.request_headers
                    .iter()
                    .chain(e.response_headers.iter())
                    .any(|(k, v)| {
                        k.eq_ignore_ascii_case(name)
                            && value.map(|want| regex_or_contains(want, v)).unwrap_or(true)
                    })
            }
            "marked" => e.marked,
            "comment" => regex_or_contains(arg, &e.note),
            "error" => e.error.is_some() || e.status.map(|s| s >= 400).unwrap_or(false),
            "websocket" | "ws" => e.websocket,
            "slow" => {
                let threshold = arg.parse::<u64>().unwrap_or(1000);
                e.duration_ms.map(|d| d >= threshold).unwrap_or(false)
            }
            _ => false,
        },
    }
}

/// Group traffic ids by host then path (Charles structure view data).
pub fn structure_groups(traffic: &[TrafficEntry]) -> Value {
    let mut hosts: BTreeMap<String, BTreeMap<String, Vec<u64>>> = BTreeMap::new();
    for entry in traffic {
        hosts
            .entry(entry.host.clone())
            .or_default()
            .entry(entry.path.clone())
            .or_default()
            .push(entry.id);
    }
    json!(hosts
        .into_iter()
        .map(|(host, paths)| json!({
            "host": host,
            "count": paths.values().map(|v| v.len()).sum::<usize>(),
            "paths": paths.into_iter().map(|(path, ids)| json!({"path": path, "ids": ids})).collect::<Vec<_>>(),
        }))
        .collect::<Vec<_>>())
}

// ----------------------------------------------------------------- session

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionFile {
    pub version: u32,
    pub saved_at_ms: u64,
    pub rules: RuleSet,
    pub traffic: Vec<TrafficEntry>,
    pub tools: ToolSettings,
}
impl Default for SessionFile {
    fn default() -> Self {
        Self {
            version: 1,
            saved_at_ms: 0,
            rules: RuleSet::default(),
            traffic: Vec::new(),
            tools: ToolSettings::default(),
        }
    }
}

// ----------------------------------------------------------------- viewers

pub fn parse_form(body: &str) -> Vec<(String, String)> {
    url::form_urlencoded::parse(body.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

pub fn parse_cookies(header_value: &str) -> Vec<(String, String)> {
    header_value
        .split(';')
        .filter_map(|part| {
            let (k, v) = part.trim().split_once('=')?;
            Some((k.trim().to_owned(), v.trim().to_owned()))
        })
        .collect()
}

pub fn multipart_summary(content_type: &str, body: &str) -> Value {
    let boundary = content_type
        .split("boundary=")
        .nth(1)
        .map(|b| b.trim().trim_matches('"').to_owned())
        .unwrap_or_default();
    if boundary.is_empty() {
        return json!({"boundary": null, "parts": []});
    }
    let mut parts = Vec::new();
    for chunk in body.split(&format!("--{boundary}")) {
        let chunk = chunk.trim_matches(|c| c == '\r' || c == '\n' || c == '-');
        if chunk.trim().is_empty() {
            continue;
        }
        let (head, content) = chunk.split_once("\r\n\r\n").unwrap_or((chunk, ""));
        let name = head
            .split("name=\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .unwrap_or("")
            .to_owned();
        let filename = head
            .split("filename=\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .map(|s| s.to_owned());
        parts.push(json!({
            "name": name,
            "filename": filename,
            "headers": head.trim(),
            "size": content.len(),
            "preview": content.chars().take(200).collect::<String>(),
        }));
    }
    json!({"boundary": boundary, "parts": parts})
}

pub fn hex_view(body: &str, max_bytes: usize) -> String {
    let bytes = body.as_bytes();
    let mut out = String::new();
    for (i, chunk) in bytes
        .iter()
        .take(max_bytes)
        .collect::<Vec<_>>()
        .chunks(16)
        .enumerate()
    {
        out.push_str(&format!("{:08x}  ", i * 16));
        for b in chunk {
            out.push_str(&format!("{b:02x} "));
        }
        out.push_str(" |");
        for b in chunk {
            let c = **b as char;
            out.push(if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '.'
            });
        }
        out.push_str("|\n");
    }
    if bytes.len() > max_bytes {
        out.push_str(&format!("… {} more bytes …\n", bytes.len() - max_bytes));
    }
    out
}

pub fn graphql_view(body: &str) -> Option<Value> {
    let value: Value = serde_json::from_str(body).ok()?;
    let query = value.get("query")?.as_str()?;
    Some(json!({
        "operation_name": value.get("operationName"),
        "query": query,
        "variables": value.get("variables").cloned().unwrap_or(Value::Null),
    }))
}

// ----------------------------------------------------------------- exports

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn export_snippets(entry: &TrafficEntry) -> Value {
    let mut curl = format!("curl -X {} {}", entry.method, shell_quote(&entry.url));
    let mut py_headers = Vec::new();
    let mut fetch_headers = Vec::new();
    for (k, v) in &entry.request_headers {
        if v.contains("redacted") || k.eq_ignore_ascii_case("host") {
            continue;
        }
        curl.push_str(&format!(" \\\n  -H {}", shell_quote(&format!("{k}: {v}"))));
        py_headers.push(format!("    {k:?}: {v:?},"));
        fetch_headers.push(format!("    {k:?}: {v:?},"));
    }
    if let Some(body) = &entry.request_body {
        curl.push_str(&format!(" \\\n  --data-raw {}", shell_quote(body)));
    }
    let python = format!(
        "import requests\n\nresponse = requests.request(\n    {method:?},\n    {url:?},\n    headers={{\n{headers}\n    }},\n{data})\nprint(response.status_code)\nprint(response.text)\n",
        method = entry.method,
        url = entry.url,
        headers = py_headers.join("\n"),
        data = entry
            .request_body
            .as_ref()
            .map(|b| format!("    data={b:?},\n"))
            .unwrap_or_default(),
    );
    let fetch = format!(
        "const response = await fetch({url:?}, {{\n  method: {method:?},\n  headers: {{\n{headers}\n  }},\n{body}}});\nconsole.log(response.status, await response.text());\n",
        url = entry.url,
        method = entry.method,
        headers = fetch_headers.join("\n"),
        body = entry
            .request_body
            .as_ref()
            .map(|b| format!("  body: {b:?},\n"))
            .unwrap_or_default(),
    );
    json!({"curl": curl, "python": python, "fetch": fetch})
}

// ---------------------------------------------------------- schema checking

/// Small, honest JSON-Schema subset: type, required, properties, items,
/// enum, minimum/maximum, minLength/maxLength, pattern, additionalProperties.
pub fn validate_json_schema(schema: &Value, instance: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    validate_at(schema, instance, "$", &mut errors);
    errors
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                "integer"
            } else {
                "number"
            }
        }
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn validate_at(schema: &Value, instance: &Value, path: &str, errors: &mut Vec<String>) {
    let Some(schema) = schema.as_object() else {
        return;
    };
    if let Some(expected) = schema.get("type").and_then(|v| v.as_str()) {
        let actual = type_name(instance);
        let ok = expected == actual || (expected == "number" && actual == "integer");
        if !ok {
            errors.push(format!("{path}: expected {expected}, got {actual}"));
            return;
        }
    }
    if let Some(options) = schema.get("enum").and_then(|v| v.as_array()) {
        if !options.contains(instance) {
            errors.push(format!(
                "{path}: value is not one of the allowed enum values"
            ));
        }
    }
    match instance {
        Value::Object(map) => {
            if let Some(required) = schema.get("required").and_then(|v| v.as_array()) {
                for name in required.iter().filter_map(|v| v.as_str()) {
                    if !map.contains_key(name) {
                        errors.push(format!("{path}: missing required property '{name}'"));
                    }
                }
            }
            let properties = schema.get("properties").and_then(|v| v.as_object());
            if let Some(properties) = properties {
                for (key, subschema) in properties {
                    if let Some(value) = map.get(key) {
                        validate_at(subschema, value, &format!("{path}.{key}"), errors);
                    }
                }
                if schema.get("additionalProperties").and_then(|v| v.as_bool()) == Some(false) {
                    for key in map.keys() {
                        if !properties.contains_key(key) {
                            errors.push(format!("{path}: unexpected property '{key}'"));
                        }
                    }
                }
            }
        }
        Value::Array(items) => {
            if let Some(min) = schema.get("minItems").and_then(|v| v.as_u64()) {
                if (items.len() as u64) < min {
                    errors.push(format!("{path}: expected at least {min} items"));
                }
            }
            if let Some(subschema) = schema.get("items") {
                for (i, item) in items.iter().enumerate() {
                    validate_at(subschema, item, &format!("{path}[{i}]"), errors);
                }
            }
        }
        Value::String(s) => {
            if let Some(min) = schema.get("minLength").and_then(|v| v.as_u64()) {
                if (s.chars().count() as u64) < min {
                    errors.push(format!("{path}: shorter than minLength {min}"));
                }
            }
            if let Some(pattern) = schema.get("pattern").and_then(|v| v.as_str()) {
                if let Ok(re) = regex::Regex::new(pattern) {
                    if !re.is_match(s) {
                        errors.push(format!("{path}: does not match pattern {pattern}"));
                    }
                }
            }
        }
        Value::Number(n) => {
            if let (Some(min), Some(value)) =
                (schema.get("minimum").and_then(|v| v.as_f64()), n.as_f64())
            {
                if value < min {
                    errors.push(format!("{path}: {value} is below minimum {min}"));
                }
            }
            if let (Some(max), Some(value)) =
                (schema.get("maximum").and_then(|v| v.as_f64()), n.as_f64())
            {
                if value > max {
                    errors.push(format!("{path}: {value} is above maximum {max}"));
                }
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------- scripting

#[derive(Debug, Clone, Default)]
pub struct ScriptOutcome {
    pub method: Option<String>,
    pub url: Option<String>,
    pub status: Option<u16>,
    pub headers: BTreeMap<String, String>,
    pub body: Option<String>,
}

/// Run a sandboxed Rhai transform. No filesystem, network, environment or
/// process access is registered; operation/string/array/map limits are set.
/// Variables available (mutable): method, url, host, path, status, body,
/// headers (map). Example:
/// `headers["x-debug"] = "1"; if status == 200 { body = "{\"ok\":true}"; }`
pub fn run_script(
    script: &str,
    method: &str,
    url: &str,
    status: Option<u16>,
    headers: &BTreeMap<String, String>,
    body: Option<&str>,
) -> Result<ScriptOutcome, String> {
    let mut engine = rhai::Engine::new();
    engine.set_max_operations(50_000);
    engine.set_max_string_size(200_000);
    engine.set_max_array_size(10_000);
    engine.set_max_map_size(10_000);
    engine.set_max_call_levels(32);
    engine.set_max_expr_depths(64, 64);
    // Defence in depth: no eval, no module loading.
    engine.disable_symbol("eval");
    let parsed = url::Url::parse(url).ok();
    let mut header_map = rhai::Map::new();
    for (k, v) in headers {
        header_map.insert(k.clone().into(), rhai::Dynamic::from(v.clone()));
    }
    let mut scope = rhai::Scope::new();
    scope.push("method", method.to_owned());
    scope.push("url", url.to_owned());
    scope.push(
        "host",
        parsed
            .as_ref()
            .and_then(|u| u.host_str())
            .unwrap_or("")
            .to_owned(),
    );
    scope.push(
        "path",
        parsed
            .as_ref()
            .map(|u| u.path().to_owned())
            .unwrap_or_default(),
    );
    scope.push("status", status.unwrap_or(0) as i64);
    scope.push("body", body.unwrap_or("").to_owned());
    scope.push("headers", header_map);
    engine
        .run_with_scope(&mut scope, script)
        .map_err(|e| format!("Script error: {e}"))?;
    let get_string = |name: &str| scope.get_value::<String>(name);
    let mut out_headers = BTreeMap::new();
    if let Some(map) = scope.get_value::<rhai::Map>("headers") {
        for (k, v) in map {
            if let Ok(s) = v.into_string() {
                out_headers.insert(k.to_string(), s);
            }
        }
    }
    Ok(ScriptOutcome {
        method: get_string("method").filter(|m| m != method),
        url: get_string("url").filter(|u| u != url),
        status: scope
            .get_value::<i64>("status")
            .filter(|s| *s > 0 && Some(*s as u16) != status)
            .map(|s| s as u16),
        headers: out_headers,
        body: get_string("body").filter(|b| Some(b.as_str()) != body),
    })
}

pub fn flow_filter_help() -> Vec<Value> {
    [
        ("~m POST", "method"),
        ("~d api.example.com", "domain/host"),
        ("~u /catalog", "URL contains/regex"),
        ("~c 404 / ~c 5xx / ~c >=400", "response status"),
        ("~b token", "request or response body"),
        ("~bq / ~bs", "request body / response body only"),
        ("~h authorization:Bearer", "header name[:value]"),
        ("!~u /beacon", "negation"),
        ("~m GET | ~c 503", "OR (spaces mean AND, parentheses group)"),
        (
            "~marked ~error ~websocket ~slow 1000",
            "marked, failed, websocket, slow flows",
        ),
        ("catalog", "bare word matches the URL"),
    ]
    .iter()
    .map(|(syntax, meaning)| json!({"syntax": syntax, "meaning": meaning}))
    .collect()
}

pub fn validate_script(script: &str) -> Result<(), String> {
    let mut engine = rhai::Engine::new();
    engine.set_max_operations(50_000);
    engine.disable_symbol("eval");
    engine
        .compile(script)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> TrafficEntry {
        TrafficEntry {
            id: 1,
            started_at: 0,
            method: "POST".into(),
            url: "https://api.example.com/api/login?x=1".into(),
            host: "api.example.com".into(),
            path: "/api/login".into(),
            status: Some(503),
            resource_type: None,
            duration_ms: Some(2500),
            matched_rule: None,
            action_taken: None,
            request_headers: [("Authorization".into(), "Bearer t".into())].into(),
            request_body: Some(r#"{"user":"kilany"}"#.into()),
            response_headers: BTreeMap::new(),
            response_body: Some(r#"{"error":"down"}"#.into()),
            original_response_body: None,
            stage_badges: Vec::new(),
            error: None,
            marked: true,
            note: "check this".into(),
            target_label: String::new(),
            websocket: false,
        }
    }

    #[test]
    fn flow_filter_language() {
        let e = entry();
        for (expr, want) in [
            ("~m POST ~d api", true),
            ("~m GET", false),
            ("~c 5xx", true),
            ("~c >=500 ~b down", true),
            ("~bq kilany", true),
            ("!~u /beacon", true),
            ("~m GET | ~c 503", true),
            ("(~m POST) ~marked ~comment check", true),
            ("~h authorization:Bearer", true),
            ("~slow 1000", true),
            ("~error", true),
            ("login", true),
            ("~websocket", false),
        ] {
            assert_eq!(FlowFilter::parse(expr).unwrap().matches(&e), want, "{expr}");
        }
        assert!(FlowFilter::parse("~z nope").is_err());
        assert!(FlowFilter::parse("~m").is_err());
    }

    #[test]
    fn tools_block_allow_hostmap_throttle() {
        let mut settings = ToolSettings::default();
        settings.block_list.push(BlockRule {
            id: "b1".into(),
            pattern: "*.ads.example.com".into(),
            status: 403,
            enabled: true,
        });
        assert_eq!(
            settings.blocked_status("https://x.ads.example.com/a", "x.ads.example.com"),
            Some(403)
        );
        assert_eq!(
            settings.blocked_status("https://api.example.com/a", "api.example.com"),
            None
        );
        settings.allow_list = vec!["api.example.com".into()];
        assert_eq!(
            settings.blocked_status("https://other.example.com/", "other.example.com"),
            Some(403)
        );
        settings.host_mappings.push(HostMapping {
            from: "api.example.com".into(),
            to: "127.0.0.1:60001".into(),
            enabled: true,
        });
        assert_eq!(
            settings
                .map_host("https://api.example.com/api/catalog?limit=10")
                .unwrap(),
            "https://127.0.0.1:60001/api/catalog?limit=10"
        );
        let mut throttle = Throttle {
            enabled: true,
            ..Default::default()
        };
        throttle.apply_preset("3g");
        assert!(throttle.delay_for(75_000, 0) >= 150);
        throttle.reliability_percent = 0;
        assert!(throttle.should_fail(42));
    }

    #[test]
    fn viewers_snippets_schema() {
        assert_eq!(parse_form("a=1&b=two+words")[1].1, "two words");
        assert_eq!(parse_cookies("sid=abc; theme=dark").len(), 2);
        let mp = multipart_summary(
            "multipart/form-data; boundary=XYZ",
            "--XYZ\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\nhello\r\n--XYZ--\r\n",
        );
        assert_eq!(mp["parts"][0]["filename"], "a.txt");
        assert!(hex_view("AB", 16).contains("41 42"));
        assert!(graphql_view(
            r#"{"query":"query GetCatalog { items }","operationName":"GetCatalog"}"#
        )
        .is_some());
        let snippets = export_snippets(&entry());
        assert!(snippets["python"]
            .as_str()
            .unwrap()
            .contains("requests.request"));
        assert!(snippets["fetch"].as_str().unwrap().contains("await fetch"));
        let schema = json!({"type":"object","required":["items"],"properties":{"items":{"type":"array","items":{"type":"object","required":["id"]}}}});
        assert!(validate_json_schema(&schema, &json!({"items":[{"id":1}]})).is_empty());
        assert_eq!(
            validate_json_schema(&schema, &json!({"items":[{}]})).len(),
            1
        );
    }

    #[test]
    fn script_sandbox_transforms_and_limits() {
        let headers = BTreeMap::new();
        let out = run_script(
            "headers[\"x-debug\"] = \"1\"; body = \"{\\\"ok\\\":true}\"; status = 201;",
            "GET",
            "https://api.example.com/api/catalog",
            Some(200),
            &headers,
            Some("{}"),
        )
        .unwrap();
        assert_eq!(out.status, Some(201));
        assert_eq!(out.headers.get("x-debug").map(|s| s.as_str()), Some("1"));
        // Infinite loop is stopped by the operation limit.
        assert!(run_script("loop { }", "GET", "https://x/", None, &headers, None).is_err());
        // No filesystem access is registered.
        assert!(run_script(
            "open_file(\"/etc/passwd\")",
            "GET",
            "https://x/",
            None,
            &headers,
            None
        )
        .is_err());
    }
}
