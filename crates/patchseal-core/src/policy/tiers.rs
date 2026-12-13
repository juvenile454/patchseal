//! Exact component-based 4-tier classification rules (Tier 1, 1b, 2, 0), binary magic,
//! bare-repo layout, and `.gitattributes` driver detection.

use crate::policy::schema::Policy;
use crate::report::Finding;
use crate::types::{OpKind, RelPath};

/// Returns `true` if `rel_path` matches a Tier-1b `AGENT_INSTRUCTION` file pattern.
#[must_use]
pub fn is_agent_instruction_path(_rel_path: &RelPath) -> bool {
    false
}

/// Classifies an operation against the 4-tier host-trigger taxonomy, returning cumulative findings.
#[must_use]
pub fn classify_operation(
    _rel_path: &RelPath,
    _op_kind: OpKind,
    _post_bytes: Option<&[u8]>,
    _post_mode: Option<u32>,
    _policy: &Policy,
) -> Vec<Finding> {
    Vec::new()
}
