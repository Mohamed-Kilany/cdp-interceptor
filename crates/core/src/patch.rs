//! JSON body patching and header rewriting for response-stage actions.

use crate::rules::PatchOp;
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, thiserror::Error)]
pub enum PatchError {
    #[error("response body is not valid JSON: {0}")]
    NotJson(String),
    #[error("invalid patch path '{0}'")]
    BadPath(String),
    #[error("patch path '{0}' does not exist")]
    Missing(String),
}

enum Segment {
    Key(String),
    Index(i64),
    Wildcard,
}

/// Scanner-based path parser (the one actually used).
fn parse_path_scanned(path: &str) -> Result<Vec<Segment>, PatchError> {
    let bytes = path.as_bytes();
    if bytes.first() != Some(&b'$') {
        return Err(PatchError::BadPath(path.to_owned()));
    }
    let mut segments = Vec::new();
    let mut i = 1;
    while i < bytes.len() {
        match bytes[i] {
            b'.' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'[' {
                    i += 1;
                }
                if start == i {
                    return Err(PatchError::BadPath(path.to_owned()));
                }
                segments.push(Segment::Key(path[start..i].to_owned()));
            }
            b'[' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b']' {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(PatchError::BadPath(path.to_owned()));
                }
                let inner = &path[start..i];
                i += 1; // ']'
                if inner == "*" {
                    segments.push(Segment::Wildcard);
                } else {
                    let idx: i64 = inner
                        .parse()
                        .map_err(|_| PatchError::BadPath(path.to_owned()))?;
                    segments.push(Segment::Index(idx));
                }
            }
            _ => return Err(PatchError::BadPath(path.to_owned())),
        }
    }
    Ok(segments)
}

fn deep_merge(target: &mut Value, patch: &Value) {
    match (target, patch) {
        (Value::Object(t), Value::Object(p)) => {
            for (k, v) in p {
                match t.get_mut(k) {
                    Some(existing) => deep_merge(existing, v),
                    None => {
                        t.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (t, p) => *t = p.clone(),
    }
}

/// Apply patch operations to a JSON body string, returning the new body.
/// Missing intermediate objects are created for `set`/`merge` so testers can
/// add fields the backend did not send; `remove` of a missing path is a no-op.
pub fn patch_json_body(body: &str, ops: &[PatchOp]) -> Result<String, PatchError> {
    let mut root: Value =
        serde_json::from_str(body).map_err(|e| PatchError::NotJson(e.to_string()))?;
    for op in ops {
        let segments = parse_path_scanned(&op.path)?;
        apply(&mut root, &segments, op)?;
    }
    Ok(serde_json::to_string(&root).expect("serializing a Value cannot fail"))
}

fn apply(root: &mut Value, segments: &[Segment], op: &PatchOp) -> Result<(), PatchError> {
    apply_at(root, segments, op)
}

fn apply_at(current: &mut Value, segments: &[Segment], op: &PatchOp) -> Result<(), PatchError> {
    if segments.is_empty() {
        match op.op.as_str() {
            "set" => *current = op.value.clone(),
            "merge" => deep_merge(current, &op.value),
            "remove" => *current = Value::Null,
            "append" => {
                if !current.is_array() {
                    *current = Value::Array(Vec::new());
                }
                current
                    .as_array_mut()
                    .expect("array")
                    .push(op.value.clone());
            }
            other => return Err(PatchError::BadPath(format!("unknown op '{other}'"))),
        }
        return Ok(());
    }
    match &segments[0] {
        Segment::Wildcard => {
            if segments.len() == 1 && op.op == "remove" {
                match current {
                    Value::Array(a) => a.clear(),
                    Value::Object(o) => o.clear(),
                    _ => {}
                }
                return Ok(());
            }
            match current {
                Value::Array(items) => {
                    for item in items.iter_mut() {
                        apply_at(item, &segments[1..], op)?;
                    }
                }
                Value::Object(map) => {
                    for (_, item) in map.iter_mut() {
                        apply_at(item, &segments[1..], op)?;
                    }
                }
                _ => {}
            }
            Ok(())
        }
        Segment::Key(key) => {
            if !current.is_object() {
                *current = Value::Object(Default::default());
            }
            let obj = current.as_object_mut().expect("object");
            if segments.len() == 1 {
                match op.op.as_str() {
                    "rename" => {
                        if let (Some(value), Some(new_key)) = (obj.remove(key), op.value.as_str()) {
                            obj.insert(new_key.to_owned(), value);
                        }
                        Ok(())
                    }
                    "remove" => {
                        obj.remove(key);
                        Ok(())
                    }
                    _ => {
                        let entry = obj
                            .entry(key.clone())
                            .or_insert_with(|| Value::Object(Default::default()));
                        apply_at(entry, &[], op)
                    }
                }
            } else {
                let entry = obj
                    .entry(key.clone())
                    .or_insert_with(|| Value::Object(Default::default()));
                apply_at(entry, &segments[1..], op)
            }
        }
        Segment::Index(idx) => {
            if !current.is_array() {
                *current = Value::Array(Vec::new());
            }
            let arr = current.as_array_mut().expect("array");
            let resolved = if *idx < 0 {
                arr.len() as i64 + *idx
            } else {
                *idx
            };
            if resolved < 0 {
                return Ok(()); // nothing there; remove/set is a no-op
            }
            let idx = resolved as usize;
            if segments.len() == 1 && op.op == "remove" {
                if idx < arr.len() {
                    arr.remove(idx);
                }
                return Ok(());
            }
            while arr.len() <= idx {
                arr.push(Value::Object(Default::default()));
            }
            apply_at(&mut arr[idx], &segments[1..], op)
        }
    }
}

/// Headers that must not survive a body replacement.
pub const BODY_HEADERS: [&str; 3] = ["content-length", "content-encoding", "transfer-encoding"];

/// Return a copy of `headers` with `set` applied, `remove` deleted, and —
/// when the body changed — stale length/encoding headers dropped.
pub fn rewrite_headers(
    headers: &BTreeMap<String, String>,
    set: &BTreeMap<String, String>,
    remove: &[String],
    body_changed: bool,
) -> BTreeMap<String, String> {
    let mut out: BTreeMap<String, String> = headers
        .iter()
        .filter(|(k, _)| {
            let lower = k.to_ascii_lowercase();
            !remove.iter().any(|r| r.eq_ignore_ascii_case(&lower))
                && !(body_changed && BODY_HEADERS.contains(&lower.as_str()))
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (k, v) in set {
        out.retain(|existing, _| !existing.eq_ignore_ascii_case(k));
        out.insert(k.clone(), v.clone());
    }
    out
}

const SECRET_HEADERS: [&str; 6] = [
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "proxy-authorization",
    "x-auth-token",
];

/// Redact secret header values for logs, traffic view and exports.
pub fn redact_headers(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    headers
        .iter()
        .map(|(k, v)| {
            if SECRET_HEADERS.contains(&k.to_ascii_lowercase().as_str()) {
                (k.clone(), "••• redacted •••".to_owned())
            } else {
                (k.clone(), v.clone())
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn op(op: &str, path: &str, value: Value) -> PatchOp {
        PatchOp {
            op: op.into(),
            path: path.into(),
            value,
        }
    }

    #[test]
    fn set_remove_merge_and_arrays() {
        let body = r#"{"user":{"name":"A","premium":false},"items":[{"price":10},{"price":20}]}"#;
        let out = patch_json_body(
            body,
            &[
                op("set", "$.user.premium", json!(true)),
                op("set", "$.items[0].price", json!(0)),
                op("remove", "$.user.name", Value::Null),
                op(
                    "merge",
                    "$.user",
                    json!({"tier": "gold", "limits": {"screens": 4}}),
                ),
                op("set", "$.new.deep.field", json!("added")),
            ],
        )
        .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["user"]["premium"], json!(true));
        assert_eq!(v["items"][0]["price"], json!(0));
        assert!(v["user"].get("name").is_none());
        assert_eq!(v["user"]["limits"]["screens"], json!(4));
        assert_eq!(v["new"]["deep"]["field"], json!("added"));
    }

    #[test]
    fn wildcard_append_rename_and_negative_index() {
        let body = r#"{"items":[{"price":10},{"price":20}],"user":{"name":"A"}}"#;
        let out = patch_json_body(
            body,
            &[
                op("set", "$.items[*].price", json!(0)),
                op("append", "$.items", json!({"price": 30})),
                op("set", "$.items[-1].price", json!(99)),
                op("rename", "$.user.name", json!("display_name")),
            ],
        )
        .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["items"][0]["price"], json!(0));
        assert_eq!(v["items"][1]["price"], json!(0));
        assert_eq!(v["items"][2]["price"], json!(99));
        assert_eq!(v["user"]["display_name"], json!("A"));
        assert!(v["user"].get("name").is_none());
    }

    #[test]
    fn bad_inputs() {
        assert!(patch_json_body("not json", &[]).is_err());
        assert!(patch_json_body("{}", &[op("set", "user.name", json!(1))]).is_err());
        assert!(patch_json_body("{}", &[op("set", "$.a[", json!(1))]).is_err());
        // Removing a missing path is fine.
        assert!(patch_json_body("{}", &[op("remove", "$.missing", Value::Null)]).is_ok());
    }

    #[test]
    fn header_rewriting_and_redaction() {
        let headers: BTreeMap<String, String> = [
            ("Content-Length".into(), "123".into()),
            ("Content-Encoding".into(), "gzip".into()),
            ("Authorization".into(), "Bearer secret".into()),
            ("X-Old".into(), "1".into()),
        ]
        .into_iter()
        .collect();
        let out = rewrite_headers(
            &headers,
            &[("x-new".into(), "2".into())].into_iter().collect(),
            &["x-old".into()],
            true,
        );
        assert!(!out.contains_key("Content-Length"));
        assert!(!out.contains_key("Content-Encoding"));
        assert!(!out.contains_key("X-Old"));
        assert_eq!(out["x-new"], "2");
        let redacted = redact_headers(&headers);
        assert_eq!(redacted["Authorization"], "••• redacted •••");
    }
}
