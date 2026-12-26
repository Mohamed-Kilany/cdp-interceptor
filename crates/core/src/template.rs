//! Template variables for rewrites.
//!
//! Bodies, URLs and header values in rules may contain `{{variable}}`
//! placeholders, rendered per request: `{{method}}`, `{{host}}`, `{{path}}`,
//! `{{url}}`, `{{query.name}}`, `{{header.name}}`, `{{capture.name}}`
//! (named regex groups from the matcher), `{{uuid}}`, `{{timestamp}}`,
//! `{{counter}}`, `{{random}}`, `{{random_string}}` and
//! `{{repeat:x:1000}}` for payload-size testing. Unknown variables are left
//! untouched so literal braces in a body survive.

use crate::rules::RequestView;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Default)]
pub struct TemplateContext {
    pub method: String,
    pub url: String,
    pub host: String,
    pub path: String,
    pub query: BTreeMap<String, String>,
    pub headers: BTreeMap<String, String>,
    pub captures: BTreeMap<String, String>,
}

impl TemplateContext {
    pub fn from_request(req: &RequestView, captures: BTreeMap<String, String>) -> Self {
        Self {
            method: req.method.clone(),
            url: req.url.clone(),
            host: req.host(),
            path: req.path(),
            query: req.query_pairs().into_iter().collect(),
            headers: req
                .headers
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
                .collect(),
            captures,
        }
    }
}

fn pseudo_random(seed: u64) -> u64 {
    // xorshift64* — plenty for test data, not for secrets.
    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
    if x == 0 {
        x = 0x2545_F491_4F6C_DD1D;
    }
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    x.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn make_uuid() -> String {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let a = pseudo_random((now_nanos() as u64) ^ n.wrapping_mul(0xA076_1D64_78BD_642F));
    let b = pseudo_random(a ^ (now_nanos() >> 64) as u64 ^ n);
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&a.to_be_bytes());
    bytes[8..].copy_from_slice(&b.to_be_bytes());
    bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // variant
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8],
        bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

fn variable_value(name: &str, ctx: &TemplateContext) -> Option<String> {
    let name = name.trim();
    match name {
        "method" => return Some(ctx.method.clone()),
        "url" => return Some(ctx.url.clone()),
        "host" => return Some(ctx.host.clone()),
        "path" => return Some(ctx.path.clone()),
        "uuid" => return Some(make_uuid()),
        "timestamp" => {
            return Some(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs().to_string())
                    .unwrap_or_else(|_| "0".into()),
            )
        }
        "counter" => return Some(COUNTER.fetch_add(1, Ordering::SeqCst).to_string()),
        "random" => {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            return Some((pseudo_random((now_nanos() as u64) ^ n) % 1_000_000).to_string());
        }
        "random_string" => {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let mut seed = pseudo_random((now_nanos() as u64) ^ n);
            let chars: Vec<char> = "abcdefghijklmnopqrstuvwxyz0123456789".chars().collect();
            let s: String = (0..12)
                .map(|_| {
                    seed = pseudo_random(seed);
                    chars[(seed % chars.len() as u64) as usize]
                })
                .collect();
            return Some(s);
        }
        _ => {}
    }
    if let Some(rest) = name.strip_prefix("query.") {
        return ctx.query.get(rest).cloned().or_else(|| Some(String::new()));
    }
    if let Some(rest) = name.strip_prefix("header.") {
        return ctx
            .headers
            .get(&rest.to_ascii_lowercase())
            .cloned()
            .or_else(|| Some(String::new()));
    }
    if let Some(rest) = name.strip_prefix("capture.") {
        return ctx
            .captures
            .get(rest)
            .cloned()
            .or_else(|| Some(String::new()));
    }
    if let Some(rest) = name.strip_prefix("repeat:") {
        // {{repeat:x:1000}} or {{repeat:1000}} (repeats "x").
        let (unit, count) = match rest.rsplit_once(':') {
            Some((unit, count)) if count.chars().all(|c| c.is_ascii_digit()) => {
                (unit.to_owned(), count.parse::<usize>().unwrap_or(0))
            }
            _ => ("x".to_owned(), rest.parse::<usize>().unwrap_or(0)),
        };
        return Some(unit.repeat(count.min(5_000_000)));
    }
    None
}

/// Render `{{...}}` placeholders. Unknown variables stay as written.
pub fn render_template(template: &str, ctx: &TemplateContext) -> String {
    if !template.contains("{{") {
        return template.to_owned();
    }
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        match after.find("}}") {
            Some(end) => {
                let name = &after[..end];
                match variable_value(name, ctx) {
                    Some(value) => out.push_str(&value),
                    None => {
                        out.push_str("{{");
                        out.push_str(name);
                        out.push_str("}}");
                    }
                }
                rest = &after[end + 2..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> TemplateContext {
        let req = RequestView {
            method: "GET".into(),
            url: "https://api.example.com/v1/users/42?country=GB&limit=10".into(),
            headers: [("X-App-Version".into(), "2.4".into())]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        let captures = [("id".into(), "42".into())].into_iter().collect();
        TemplateContext::from_request(&req, captures)
    }

    #[test]
    fn renders_variables() {
        let out = render_template(
            "{{method}} {{host}}{{path}} c={{query.country}} v={{header.x-app-version}} id={{capture.id}}",
            &ctx(),
        );
        assert_eq!(out, "GET api.example.com/v1/users/42 c=GB v=2.4 id=42");
    }

    #[test]
    fn dynamic_and_unknown_variables() {
        let out = render_template("{{uuid}} {{counter}} {{nope}} {{repeat:ab:3}}", &ctx());
        let parts: Vec<&str> = out.split(' ').collect();
        assert_eq!(parts[0].len(), 36);
        assert!(parts[1].chars().all(|c| c.is_ascii_digit()));
        assert_eq!(parts[2], "{{nope}}");
        assert_eq!(parts[3], "ababab");
    }
}
