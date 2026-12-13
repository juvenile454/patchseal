//! Fail-closed GNU+POSIX `tar` stream adapter (`smolvm`-compatible producer profile).

use std::io::Read;

use crate::error::GateError;
use crate::snapshot::BaselineManifest;
use crate::types::{BaseSnapshot, ChangeSet, Limits, TransferScope};

/// Configuration options for [`from_tar_archive`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TarDeltaOptions {
    /// Host-defined transfer scope (must match `baseline` when provided).
    pub scope: TransferScope,
    /// Emit `DeltaOp::Delete` for paths present in `baseline` (within `scope`) and missing from
    /// the archive. Requires a complete [`BaselineManifest`] (fail-closed otherwise).
    pub prune_missing_as_deletes: bool,
}

/// Parses an untrusted tar stream fail-closed into a canonical [`ChangeSet`].
///
/// Never unpacks directly to disk.
pub fn from_tar_archive<R: Read>(
    _reader: R,
    _base: &dyn BaseSnapshot,
    _baseline: Option<&BaselineManifest>,
    _opts: &TarDeltaOptions,
    _limits: &Limits,
) -> Result<ChangeSet, GateError> {
    Err(GateError::Internal(
        "adapters::from_tar_archive is not yet implemented".to_owned(),
    ))
}
