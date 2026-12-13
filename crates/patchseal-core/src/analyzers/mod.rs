//! Semantic gray-zone pre/post analyzers and `HostRefIndex` indirection tracking.

pub mod build_rs;
pub mod cargo_manifest;
pub mod json_strict;
pub mod package_json;
pub mod pyproject;
pub mod review_only;

use std::collections::{BTreeMap, BTreeSet};

use crate::policy::Policy;
use crate::report::Finding;
use crate::types::{HostRefManifest, Limits, OpKind, RelPath};

/// Unified input passed to every semantic analyzer.
#[derive(Debug, Clone, Copy)]
pub struct AnalyzerInput<'a> {
    /// Validated canonical relative path of the file being analyzed.
    pub rel_path: &'a RelPath,
    /// Host pre-image bytes (`None` if newly created or unreadable).
    pub pre_bytes: Option<&'a [u8]>,
    /// Incoming post-image bytes (`None` if deleted or mode-only).
    pub post_bytes: Option<&'a [u8]>,
    /// Previous normalized POSIX mode, if applicable.
    pub old_mode: Option<u32>,
    /// New normalized POSIX mode, if applicable.
    pub new_mode: Option<u32>,
    /// Logical operation kind.
    pub op_kind: OpKind,
    /// Active host policy.
    pub policy: &'a Policy,
    /// Active resource budgets.
    pub limits: &'a Limits,
}

/// Cumulative findings returned by a semantic analyzer.
#[derive(Debug, Clone, Default)]
pub struct AnalyzerOutput {
    /// Findings emitted by the analyzer (may be empty if analyzer does not apply).
    pub findings: Vec<Finding>,
}

/// Index of unchanged host manifests consulted to detect indirect script/build execution targets.
#[derive(Debug, Clone, Default)]
pub struct HostRefIndex {
    /// All host manifests read while constructing this index (bound into `plan_sha256`).
    pub manifests: Vec<HostRefManifest>,
    /// Folded relative paths referenced by host `package.json` lifecycle scripts.
    pub lifecycle_script_targets: BTreeMap<String, Vec<String>>,
    /// Folded relative paths referenced by host `Cargo.toml` `build = "..."` fields.
    pub custom_build_targets: BTreeMap<String, Vec<String>>,
    /// Package root directories whose host manifest could not be parsed (conservative fallback).
    pub unparseable_roots: BTreeSet<String>,
}
