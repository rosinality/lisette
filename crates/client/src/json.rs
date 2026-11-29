//! JSON helpers. Bitwarden servers send camelCase or PascalCase keys
//! (`key` / `Key`), so every key is normalized to start with a lower-case
//! letter before anything reads it.

use serde_json::{Map, Value};

/// Lower-cases the first letter of every object key, recursively.
pub fn normalize_keys(v: Value) -> Value {
    match v {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| {
                    let mut chars = k.chars();
                    let k = match chars.next() {
                        Some(c) => c.to_lowercase().chain(chars).collect(),
                        None => k,
                    };
                    (k, normalize_keys(v))
                })
                .collect::<Map<_, _>>(),
        ),
        Value::Array(a) => Value::Array(a.into_iter().map(normalize_keys).collect()),
        other => other,
    }
}

/// A string field, if present and a string.
pub fn str_field<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)?.as_str()
}

/// A non-negative integer field, if present.
pub fn num(v: &Value, key: &str) -> Option<u64> {
    v.get(key)?.as_u64()
}
