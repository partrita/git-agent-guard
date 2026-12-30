//! Minimal JSON value model and Python-compatible serializer.
//!
//! Mirrors Python's `json.dumps(value, ensure_ascii=False, indent=2)`:
//! objects keep insertion order, 2-space indentation, `": "` key separator and
//! non-ASCII characters are emitted verbatim.

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    pub fn str(text: impl Into<String>) -> JsonValue {
        JsonValue::Str(text.into())
    }

    pub fn opt_str(text: Option<&str>) -> JsonValue {
        match text {
            Some(value) => JsonValue::Str(value.to_string()),
            None => JsonValue::Null,
        }
    }

    pub fn opt_string(text: Option<&String>) -> JsonValue {
        match text {
            Some(value) => JsonValue::Str(value.clone()),
            None => JsonValue::Null,
        }
    }

    pub fn obj(entries: Vec<(&str, JsonValue)>) -> JsonValue {
        JsonValue::Object(
            entries
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }

    pub fn arr(items: Vec<JsonValue>) -> JsonValue {
        JsonValue::Array(items)
    }

    /// Look up an object member (insertion-order aware).
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::Str(value) => Some(value),
            _ => None,
        }
    }
}

/// Escape a string exactly like Python `json.dumps(..., ensure_ascii=False)`.
pub fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn write_scalar(value: &JsonValue, out: &mut String) {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonValue::Int(v) => out.push_str(&v.to_string()),
        JsonValue::Str(s) => {
            out.push('"');
            out.push_str(&json_escape(s));
            out.push('"');
        }
        JsonValue::Array(_) | JsonValue::Object(_) => {}
    }
}

fn push_spaces(out: &mut String, n: usize) {
    for _ in 0..n {
        out.push(' ');
    }
}

fn dump_pretty_into(value: &JsonValue, indent: usize, out: &mut String) {
    match value {
        JsonValue::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            let inner = indent + 2;
            for (i, item) in items.iter().enumerate() {
                push_spaces(out, inner);
                dump_pretty_into(item, inner, out);
                if i + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            push_spaces(out, indent);
            out.push(']');
        }
        JsonValue::Object(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            let inner = indent + 2;
            for (i, (key, val)) in entries.iter().enumerate() {
                push_spaces(out, inner);
                out.push('"');
                out.push_str(&json_escape(key));
                out.push_str("\": ");
                dump_pretty_into(val, inner, out);
                if i + 1 < entries.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            push_spaces(out, indent);
            out.push('}');
        }
        scalar => write_scalar(scalar, out),
    }
}

/// `json.dumps(value, ensure_ascii=False, indent=2)` (no trailing newline).
pub fn dump_pretty(value: &JsonValue) -> String {
    let mut out = String::new();
    dump_pretty_into(value, 0, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dumps_like_python() {
        let value = JsonValue::obj(vec![
            ("tool", JsonValue::str("git-agent-guard")),
            ("ref", JsonValue::Null),
            ("ok", JsonValue::Bool(true)),
            ("n", JsonValue::Int(3)),
            ("items", JsonValue::arr(vec![])),
            ("list", JsonValue::arr(vec![JsonValue::str("가\"나\n")])),
            ("empty", JsonValue::obj(vec![])),
        ]);
        let expected = "{\n  \"tool\": \"git-agent-guard\",\n  \"ref\": null,\n  \"ok\": true,\n  \"n\": 3,\n  \"items\": [],\n  \"list\": [\n    \"가\\\"나\\n\"\n  ],\n  \"empty\": {}\n}";
        assert_eq!(dump_pretty(&value), expected);
    }

    #[test]
    fn escapes_control_characters() {
        assert_eq!(json_escape("a\tb\u{1}c\\d"), "a\\tb\\u0001c\\\\d");
    }
}
