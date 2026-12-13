//! Host-only `.patchseal.toml` loader and parser (`deny_unknown_fields`, BOM reject).

use std::path::Path;

use crate::error::GateError;
use crate::fs_safe::SafeDir;
use crate::policy::schema::Policy;
use crate::types::{Limits, RelPath};

/// Loads a policy file safely from a trusted host workspace directory via [`SafeDir`].
pub fn load_from_host(
    _root: &SafeDir,
    _rel_path: &RelPath,
    _limits: &Limits,
) -> Result<Policy, GateError> {
    Err(GateError::Internal(
        "policy::load_from_host is not yet implemented".to_owned(),
    ))
}

/// Loads a policy file from a trusted host filesystem path (e.g. CLI `--policy`).
pub fn load_from_trusted_path(
    _path: &Path,
    _active_policy_rel_path: Option<RelPath>,
    _limits: &Limits,
) -> Result<Policy, GateError> {
    Err(GateError::Internal(
        "policy::load_from_trusted_path is not yet implemented".to_owned(),
    ))
}

/// Parses raw TOML bytes into a validated [`Policy`] (rejecting UTF-8 BOM and unknown keys).
pub fn parse_policy_toml(
    _bytes: &[u8],
    _active_policy_rel_path: Option<RelPath>,
    _limits: &Limits,
) -> Result<Policy, GateError> {
    Err(GateError::Internal(
        "policy::parse_policy_toml is not yet implemented".to_owned(),
    ))
}
