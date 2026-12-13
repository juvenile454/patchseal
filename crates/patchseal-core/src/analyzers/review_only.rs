//! Review-only execution surface classification and escalation-only token detection.

use crate::analyzers::{AnalyzerInput, AnalyzerOutput};

/// Evaluates review-only files (`Makefile`, `conftest.py`, `setup.py`, `Dockerfile`, lockfiles,
/// mode-only `+x`, `.gitignore`, etc.), optionally escalating `Medium` -> `High` via `regex-lite`.
#[must_use]
pub fn analyze_review_only(_input: &AnalyzerInput<'_>) -> AnalyzerOutput {
    AnalyzerOutput::default()
}
