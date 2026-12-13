//! Strict JSON parser with recursive duplicate-key rejection, BOM rejection, and depth bounds.
//!
//! `serde_json` silently keeps the *last* value of a duplicated object key, while other JSON
//! consumers (and human reviewers reading the first occurrence) may see a different value. That
//! parser differential lets an attacker hide `{"scripts": {...}, "scripts": {...}}` or
//! `{"postinstall": "...", "post\u0069nstall": "..."}` from a reviewer (B26). This module builds a
//! [`serde_json::Value`] through a hand-written [`DeserializeSeed`] / [`Visitor`] pair (no
//! `serde_derive`, no `RawValue`) that rejects duplicate keys at every nesting depth, bounds the
//! nesting depth explicitly, and rejects trailing tokens after the root value.

use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::types::Limits;

/// UTF-8 byte order mark rejected at the start of strict JSON documents.
const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// Parses JSON bytes strictly, rejecting UTF-8 BOM, duplicate object keys at any depth, and
/// nesting deeper than `limits.max_json_depth`.
///
/// Additional guarantees:
/// - `bytes.len()` is checked against `limits.max_manifest_bytes` before any parsing work.
/// - Invalid UTF-8 is rejected.
/// - Duplicate keys are compared exactly after JSON unescaping, so `"post\u0069nstall"` and
///   `"postinstall"` collide.
/// - Trailing non-whitespace data after the root value is rejected.
///
/// # Errors
///
/// Returns a human-readable description of the first violation encountered. Duplicate-key
/// errors start with `"duplicate JSON object key: "`.
pub fn parse_json_strict(bytes: &[u8], limits: &Limits) -> Result<Value, String> {
    if bytes.len() > limits.max_manifest_bytes {
        return Err(format!(
            "JSON document size {} exceeds max_manifest_bytes {}",
            bytes.len(),
            limits.max_manifest_bytes
        ));
    }
    if bytes.starts_with(&UTF8_BOM) {
        return Err("UTF-8 byte order mark (BOM) is not permitted in strict JSON".to_owned());
    }
    let text =
        std::str::from_utf8(bytes).map_err(|e| format!("JSON document is not valid UTF-8: {e}"))?;

    let mut de = serde_json::Deserializer::from_str(text);
    let seed = StrictSeed {
        depth: 0,
        max_depth: limits.max_json_depth,
    };
    let value = seed.deserialize(&mut de).map_err(describe_error)?;
    de.end()
        .map_err(|e| format!("trailing data after JSON value: {e}"))?;
    Ok(value)
}

/// Converts a `serde_json` error into a stable message, keeping custom (data) errors verbatim so
/// duplicate-key and depth messages remain recognizable.
fn describe_error(err: serde_json::Error) -> String {
    match err.classify() {
        serde_json::error::Category::Data => err.to_string(),
        serde_json::error::Category::Io
        | serde_json::error::Category::Syntax
        | serde_json::error::Category::Eof => format!("invalid JSON: {err}"),
    }
}

/// Depth-tracking seed that deserializes exactly one JSON value.
#[derive(Clone, Copy)]
struct StrictSeed {
    /// Number of enclosing arrays/objects around the value being parsed.
    depth: usize,
    /// Maximum permitted number of nested arrays/objects.
    max_depth: usize,
}

impl StrictSeed {
    /// Returns the seed for children of a container at the current depth, failing if the
    /// container itself exceeds the depth budget.
    fn child<E: de::Error>(self) -> Result<Self, E> {
        let depth = self.depth.saturating_add(1);
        if depth > self.max_depth {
            return Err(E::custom(format!(
                "JSON nesting depth exceeds max_json_depth {}",
                self.max_depth
            )));
        }
        Ok(Self {
            depth,
            max_depth: self.max_depth,
        })
    }
}

impl<'de> DeserializeSeed<'de> for StrictSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictVisitor(self))
    }
}

/// Visitor building a [`Value`] while enforcing depth and key-uniqueness rules.
struct StrictVisitor(StrictSeed);

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a strict JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let child = self.0.child::<A::Error>()?;
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(child)? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let child = self.0.child::<A::Error>()?;
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(de::Error::custom(format!(
                    "duplicate JSON object key: \"{}\"",
                    crate::unicode::escape_for_display(&key)
                )));
            }
            let value = map.next_value_seed(child)?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Value, String> {
        parse_json_strict(text.as_bytes(), &Limits::default())
    }

    #[test]
    fn accepts_valid_complex_json() {
        let v = parse(
            r#" {"name":"demo","version":"1.0.0","n":-3,"f":1.5,"big":18446744073709551615,
                "ok":true,"none":null,"list":[1,"two",{"three":[3]}],
                "nested":{"a":{"b":{"c":"d"}}},"esc":"\u00e9\n"} "#,
        )
        .unwrap();
        assert_eq!(v["name"], "demo");
        assert_eq!(v["list"][2]["three"][0], 3);
        assert_eq!(v["nested"]["a"]["b"]["c"], "d");
        assert_eq!(v["esc"], "\u{e9}\n");
        assert_eq!(v["none"], Value::Null);
        assert_eq!(v["big"].as_u64(), Some(u64::MAX));
    }

    #[test]
    fn accepts_scalar_roots_and_empty_containers() {
        assert_eq!(parse("42").unwrap(), Value::from(42));
        assert_eq!(parse("\"x\"").unwrap(), Value::from("x"));
        assert_eq!(parse("[]").unwrap(), Value::Array(Vec::new()));
        assert_eq!(parse("{}").unwrap(), Value::Object(Map::new()));
    }

    #[test]
    fn same_key_in_sibling_objects_is_not_a_duplicate() {
        assert!(parse(r#"{"a":{"x":1},"b":{"x":2},"c":[{"x":1},{"x":2}]}"#).is_ok());
    }

    #[test]
    fn rejects_duplicate_top_level_key() {
        let err = parse(r#"{"scripts":{},"scripts":{"postinstall":"evil"}}"#).unwrap_err();
        assert!(
            err.starts_with("duplicate JSON object key: \"scripts\""),
            "{err}"
        );
    }

    #[test]
    fn rejects_duplicate_deeply_nested_key() {
        let err = parse(r#"{"a":[{"b":{"c":{"d":1,"e":2,"d":3}}}]}"#).unwrap_err();
        assert!(err.starts_with("duplicate JSON object key: \"d\""), "{err}");
    }

    #[test]
    fn rejects_duplicate_key_via_unicode_escape() {
        let err = parse(r#"{"scripts":{"postinstall":"a","post\u0069nstall":"b"}}"#).unwrap_err();
        assert!(
            err.starts_with("duplicate JSON object key: \"postinstall\""),
            "{err}"
        );
    }

    #[test]
    fn duplicate_key_message_escapes_invisible_characters() {
        let err = parse(r#"{"a\u200bb":1,"a\u200bb":2}"#).unwrap_err();
        assert!(err.contains("a\\u{200B}b"), "{err}");
    }

    #[test]
    fn rejects_utf8_bom() {
        let mut bytes = UTF8_BOM.to_vec();
        bytes.extend_from_slice(b"{}");
        let err = parse_json_strict(&bytes, &Limits::default()).unwrap_err();
        assert!(err.contains("BOM"), "{err}");
    }

    #[test]
    fn rejects_invalid_utf8() {
        let err = parse_json_strict(b"{\"a\":\"\xff\"}", &Limits::default()).unwrap_err();
        assert!(err.contains("UTF-8"), "{err}");
    }

    #[test]
    fn rejects_oversized_document_before_parsing() {
        let limits = Limits {
            max_manifest_bytes: 8,
            ..Limits::default()
        };
        let err = parse_json_strict(b"{\"a\":\"123456\"}", &limits).unwrap_err();
        assert!(err.contains("max_manifest_bytes"), "{err}");
        assert!(parse_json_strict(b"{\"a\":1}", &limits).is_ok());
    }

    #[test]
    fn enforces_configured_depth_limit() {
        let limits = Limits {
            max_json_depth: 3,
            ..Limits::default()
        };
        assert!(parse_json_strict(b"[[[1]]]", &limits).is_ok());
        assert!(parse_json_strict(br#"{"a":{"b":{"c":1}}}"#, &limits).is_ok());
        let err = parse_json_strict(b"[[[[1]]]]", &limits).unwrap_err();
        assert!(err.contains("max_json_depth"), "{err}");
        let err = parse_json_strict(br#"{"a":{"b":{"c":{}}}}"#, &limits).unwrap_err();
        assert!(err.contains("max_json_depth"), "{err}");
    }

    #[test]
    fn deep_nesting_bomb_fails_cleanly_without_stack_overflow() {
        let depth = 200_000;
        let mut text = "[".repeat(depth);
        text.push_str(&"]".repeat(depth));
        assert!(parse(&text).is_err());
        let mut obj = "{\"a\":".repeat(depth);
        obj.push('1');
        obj.push_str(&"}".repeat(depth));
        assert!(parse(&obj).is_err());
    }

    #[test]
    fn rejects_trailing_garbage() {
        let err = parse(r#"{"a":1} x"#).unwrap_err();
        assert!(err.contains("trailing"), "{err}");
        assert!(parse(r#"{"a":1}{"b":2}"#).is_err());
        assert!(parse("{\"a\":1}  \n\t").is_ok());
    }

    #[test]
    fn rejects_syntax_errors() {
        assert!(parse("").is_err());
        assert!(parse("{\"a\":1,}").is_err());
        assert!(parse("{'a':1}").is_err());
        assert!(parse("[1,2").is_err());
        assert!(parse("NaN").is_err());
    }
}
