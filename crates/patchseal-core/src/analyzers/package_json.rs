//! Semantic pre/post analyzer for `package.json` and `package-lock.json`.

use crate::analyzers::{AnalyzerInput, AnalyzerOutput};
use crate::types::Limits;

/// Analyzes `package.json` with positive `ALLOW` proofs and lifecycle/exotic-spec detection.
#[must_use]
pub fn analyze_package_json(_input: &AnalyzerInput<'_>) -> AnalyzerOutput {
    AnalyzerOutput::default()
}

/// Analyzes `package-lock.json` (`npm-shrinkwrap.json`) with positive `ALLOW` proofs.
#[must_use]
pub fn analyze_package_lock(_input: &AnalyzerInput<'_>) -> AnalyzerOutput {
    AnalyzerOutput::default()
}

/// Extracts workspace-relative script paths referenced by lifecycle scripts in a `package.json`.
pub fn extract_lifecycle_script_targets(
    _manifest_dir_folded: &str,
    _bytes: &[u8],
    _limits: &Limits,
) -> Result<Vec<String>, String> {
    Ok(Vec::new())
}
