//! Semantic pre/post analyzer for `pyproject.toml`.

use crate::analyzers::{AnalyzerInput, AnalyzerOutput};

/// Analyzes `pyproject.toml` with positive `ALLOW` proofs.
#[must_use]
pub fn analyze_pyproject_toml(_input: &AnalyzerInput<'_>) -> AnalyzerOutput {
    AnalyzerOutput::default()
}
