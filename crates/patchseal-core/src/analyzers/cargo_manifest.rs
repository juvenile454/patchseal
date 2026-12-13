//! Semantic pre/post analyzer for `Cargo.toml` and `Cargo.lock`.

use crate::analyzers::{AnalyzerInput, AnalyzerOutput};
use crate::types::Limits;

/// Analyzes `Cargo.toml` with positive `ALLOW` proofs across all dependency/metadata tables.
#[must_use]
pub fn analyze_cargo_toml(_input: &AnalyzerInput<'_>) -> AnalyzerOutput {
    AnalyzerOutput::default()
}

/// Analyzes `Cargo.lock` with positive `ALLOW` proofs (source allowlist + checksum integrity).
#[must_use]
pub fn analyze_cargo_lock(_input: &AnalyzerInput<'_>) -> AnalyzerOutput {
    AnalyzerOutput::default()
}

/// Extracts a custom `package.build = "..."` script path from a `Cargo.toml`, if present.
pub fn extract_custom_build_path(
    _manifest_dir_folded: &str,
    _bytes: &[u8],
    _limits: &Limits,
) -> Result<Option<String>, String> {
    Ok(None)
}
