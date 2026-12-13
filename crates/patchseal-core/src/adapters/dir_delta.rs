//! Directory-to-directory delta adapter (`--from` / `--to`, optional `--worktree` and baseline).

use std::path::Path;

use crate::error::GateError;
use crate::snapshot::BaselineManifest;
use crate::types::{BaseSnapshot, ChangeSet, Limits, TransferScope};

/// Configuration options for [`from_directory_delta`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirDeltaOptions {
    /// Host-defined transfer scope (identical across baseline, delta, and apply).
    pub scope: TransferScope,
    /// Emit `DeltaOp::Delete` for paths present in baseline/host and missing from sandbox.
    ///
    /// When `true`, a complete [`BaselineManifest`] is required (fail-closed otherwise).
    pub detect_deletes: bool,
}

/// Scans `sandbox_root` safely via FD-relative traversal and computes a canonical [`ChangeSet`].
pub fn from_directory_delta(
    _sandbox_root: &Path,
    _base: &dyn BaseSnapshot,
    _baseline: Option<&BaselineManifest>,
    _opts: &DirDeltaOptions,
    _limits: &Limits,
) -> Result<ChangeSet, GateError> {
    Err(GateError::Internal(
        "adapters::from_directory_delta is not yet implemented".to_owned(),
    ))
}
