//! Canonical path validation, UCD-18.0.0 folding, conservative NTFS/HFS rules, and glob matching.

pub mod glob;
pub mod normalize;
pub mod ntfs_hfs;
pub mod unicode_tables;

use crate::error::{GateError, LimitKind, PathRejectReason};
use crate::types::{Limits, RawPath, RelPath};

/// Validates raw path bytes and computes the canonical [`RelPath`] and folded key.
pub(crate) fn validate_and_fold(raw: &RawPath, limits: &Limits) -> Result<RelPath, GateError> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() {
        return Err(GateError::InvalidPath {
            raw: bytes.to_vec(),
            reason: PathRejectReason::Empty,
        });
    }
    if bytes.len() > limits.max_path_bytes {
        return Err(GateError::InvalidPath {
            raw: bytes.to_vec(),
            reason: PathRejectReason::ExceedsLimit(LimitKind::PathBytes),
        });
    }
    if bytes.contains(&0) {
        return Err(GateError::InvalidPath {
            raw: bytes.to_vec(),
            reason: PathRejectReason::NulByte,
        });
    }
    if bytes.starts_with(b"/") {
        return Err(GateError::InvalidPath {
            raw: bytes.to_vec(),
            reason: PathRejectReason::Absolute,
        });
    }
    if bytes.contains(&b'\\') {
        return Err(GateError::InvalidPath {
            raw: bytes.to_vec(),
            reason: PathRejectReason::Backslash,
        });
    }
    if bytes.contains(&b':') {
        return Err(GateError::InvalidPath {
            raw: bytes.to_vec(),
            reason: PathRejectReason::ColonOrAds,
        });
    }
    if bytes.iter().any(|&b| b < 0x20 || b == 0x7F) {
        return Err(GateError::InvalidPath {
            raw: bytes.to_vec(),
            reason: PathRejectReason::ControlChar,
        });
    }
    let s = std::str::from_utf8(bytes).map_err(|_| GateError::InvalidPath {
        raw: bytes.to_vec(),
        reason: PathRejectReason::NonUtf8,
    })?;
    let mut depth = 0usize;
    for comp in s.split('/') {
        depth += 1;
        if depth > limits.max_depth {
            return Err(GateError::InvalidPath {
                raw: bytes.to_vec(),
                reason: PathRejectReason::ExceedsLimit(LimitKind::PathDepth),
            });
        }
        if comp.is_empty() {
            return Err(GateError::InvalidPath {
                raw: bytes.to_vec(),
                reason: PathRejectReason::Empty,
            });
        }
        if comp.len() > limits.max_component_bytes {
            return Err(GateError::InvalidPath {
                raw: bytes.to_vec(),
                reason: PathRejectReason::ExceedsLimit(LimitKind::ComponentBytes),
            });
        }
        if comp == "." || comp == ".." {
            return Err(GateError::InvalidPath {
                raw: bytes.to_vec(),
                reason: PathRejectReason::DotOrDotDot,
            });
        }
    }
    let fold_key = normalize::fold_path(s);
    Ok(RelPath::from_validated(s.to_owned(), fold_key))
}
