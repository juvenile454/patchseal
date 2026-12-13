//! Strict JSON parser with recursive duplicate-key rejection, BOM rejection, and depth bounds.

use crate::types::Limits;

/// Parses JSON bytes strictly, rejecting UTF-8 BOM, duplicate object keys at any depth, and
/// nesting deeper than `limits.max_json_depth`.
pub fn parse_json_strict(_bytes: &[u8], _limits: &Limits) -> Result<serde_json::Value, String> {
    Err("json_strict::parse_json_strict is not yet implemented".to_owned())
}
