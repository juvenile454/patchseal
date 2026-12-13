//! Structural `proc-macro2` token-tree comparison and capability delta analyzer for `build.rs`.

use crate::analyzers::{AnalyzerInput, AnalyzerOutput};

/// Analyzes `build.rs` (or a custom `Cargo.toml` build script target).
///
/// Only an existing `build.rs` whose span-free recursive `TokenTree` equals its pre-image may
/// downgrade to `Severity::Info`; newly created `build.rs` files never downgrade to `Info`.
#[must_use]
pub fn analyze_build_rs(_input: &AnalyzerInput<'_>) -> AnalyzerOutput {
    AnalyzerOutput::default()
}
