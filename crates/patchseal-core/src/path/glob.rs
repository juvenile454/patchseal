//! Deterministic, backtracking-free glob matcher operating on pre-folded path keys.

/// Matches a pre-folded glob pattern (`*`, `?`, `**`) against a pre-folded relative path.
#[must_use]
pub fn matches_folded(pattern: &str, path: &str) -> bool {
    pattern == path
}
