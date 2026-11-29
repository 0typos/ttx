//! The `--json` contract's checks, shared by the unit tests (by path) and the integration
//! tests: an object's keys are exactly its schema's example's in docs/api.md, and its ids,
//! times and wrapper are as the shape rules say.

use serde_json::Value;

/// docs/api.md, whose JSON examples are the documented shapes.
const API: &str = include_str!("../../../../../docs/api.md");

/// Keys holding a wall-clock time.
const TIMES: [&str; 9] = [
    "started",
    "ended",
    "last_output",
    "created",
    "expires",
    "last_used",
    "revoked_at",
    "sampled",
    "time",
];

/// Keys holding an id (`command` is a search hit's text, so a command id is checked where
/// it is known).
const IDS: [&str; 4] = ["id", "session", "target", "command_id"];

/// Keys holding a recording's id.
const RECORDINGS: [&str; 3] = ["recording", "managed_recording", "shell_recording"];

/// Keys holding a recording's store key: an observed id, `owned/<uid>/<id>` or
/// `runs/<uid>/<id>`.
const STORES: [&str; 2] = ["store", "managed_store"];

/// The documented example of `schema`.
pub fn example(schema: &str) -> Value {
    let mut found = Vec::new();
    let mut rest = API;
    while let Some(start) = rest.find("```json\n") {
        let body = &rest[start + 8..];
        let end = body
            .find("\n```")
            .expect("a closed json block in docs/api.md");
        let value: Value = serde_json::from_str(&body[..end])
            .unwrap_or_else(|e| panic!("docs/api.md: a json block does not parse: {e}"));
        if value["schema"] == schema {
            found.push(value);
        }
        rest = &body[end..];
    }
    assert_eq!(found.len(), 1, "docs/api.md has one example of {schema}");
    found.remove(0)
}

/// `value` follows the shape rules and has exactly the keys its schema's example has.
pub fn assert_documented(value: &Value) {
    let first = value
        .as_object()
        .and_then(|o| o.keys().next())
        .map(String::as_str);
    assert_eq!(first, Some("schema"), "schema first: {value}");
    let schema = value["schema"].as_str().expect("schema");
    assert!(
        // A version: `/1`, and `/2` where a key's values changed (`ttx.send`'s `via`).
        schema.starts_with("ttx.") && (schema.ends_with("/1") || schema.ends_with("/2")),
        "{schema}"
    );
    same_keys(value, &example(schema), schema);
    formats(value, "");
}

/// One line of compact JSON and a newline, documented as [`assert_documented`] checks.
pub fn assert_printed(stdout: &[u8], schema: &str) -> Value {
    let text = std::str::from_utf8(stdout).expect("utf-8 stdout");
    assert!(
        text.ends_with('\n') && text.matches('\n').count() == 1,
        "one line: {text:?}"
    );
    let value: Value = serde_json::from_str(text).expect("json");
    assert_eq!(text.trim_end(), value.to_string(), "compact");
    assert_eq!(value["schema"], schema, "{value}");
    assert_documented(&value);
    value
}

fn same_keys(actual: &Value, documented: &Value, at: &str) {
    match (actual, documented) {
        (Value::Object(a), Value::Object(d)) => {
            let mut have: Vec<&String> = a.keys().collect();
            let mut want: Vec<&String> = d.keys().collect();
            have.sort();
            want.sort();
            assert_eq!(have, want, "keys at {at}");
            for (key, value) in a {
                same_keys(value, &d[key], &format!("{at}.{key}"));
            }
        }
        (Value::Array(a), Value::Array(d)) => {
            if let Some(example) = d.first() {
                for (n, item) in a.iter().enumerate() {
                    same_keys(item, example, &format!("{at}[{n}]"));
                }
            }
        }
        _ => {}
    }
}

fn formats(value: &Value, key: &str) {
    match value {
        Value::Object(o) => o.iter().for_each(|(k, v)| formats(v, k)),
        Value::Array(a) => a.iter().for_each(|v| formats(v, key)),
        _ if TIMES.contains(&key) => assert_time(value),
        Value::String(s) if IDS.contains(&key) || RECORDINGS.contains(&key) => assert_id(key, s),
        Value::String(s) if STORES.contains(&key) => {
            let id = match s.split('/').collect::<Vec<_>>()[..] {
                [id] => id,
                ["owned" | "runs", uid, id] if uid.parse::<u32>().is_ok() => id,
                _ => panic!("{key} is a store key: {s}"),
            };
            assert_id(key, id);
        }
        _ => {}
    }
}

/// `s`, at `key`, is an id in UUID text.
fn assert_id(key: &str, s: &str) {
    let id: ttx_id::Id = s.parse().unwrap_or_else(|e| panic!("{key} {s}: {e}"));
    assert_eq!(id.to_string(), s, "{key} in UUID text");
}

/// Null, or RFC 3339 UTC with nine fractional digits.
pub fn assert_time(value: &Value) {
    let Some(s) = value.as_str() else {
        assert!(value.is_null(), "a time is a string or null: {value}");
        return;
    };
    let b = s.as_bytes();
    let digits = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
        .iter()
        .chain(&[20, 21, 22, 23, 24, 25, 26, 27, 28])
        .all(|&i| b.get(i).is_some_and(u8::is_ascii_digit));
    let marks = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')]
        .iter()
        .chain(&[(19, b'.'), (29, b'Z')])
        .all(|&(i, c)| b.get(i) == Some(&c));
    assert!(
        digits && marks && b.len() == 30,
        "RFC 3339 nanoseconds: {s}"
    );
}
