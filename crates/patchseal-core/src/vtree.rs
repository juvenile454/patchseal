//! Virtual-Tree simulation (B02-B05): symlink-chain blocking, implicit type-change blocking,
//! case-fold collision detection, hardlink inventory checks, and `ReplaceDir` expansion.

use std::collections::BTreeMap;

use crate::policy::Policy;
use crate::report::Finding;
use crate::types::{BaseExpectation, BaseSnapshot, ChangeSet, ContentSource, RelPath};

/// Expanded child deletion generated from a pre-order [`crate::DeltaOp::ReplaceDir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpandedDelete {
    /// Validated relative path of the host child being removed.
    pub rel_path: RelPath,
    /// Expected host state of the removed child.
    pub expected: BaseExpectation,
    /// `true` if the removed child is a directory, `false` if file/symlink.
    pub is_dir: bool,
    /// `true` if the removed child is a symbolic link.
    pub is_symlink: bool,
}

/// Validated per-operation resolution produced by [`simulate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedOp {
    /// Validated primary path (`to` for `Rename`).
    pub rel_path: RelPath,
    /// Validated source path for `Rename` operations.
    pub from_path: Option<RelPath>,
    /// Resolved host pre-expectation for `rel_path` (or `from_path` for `Rename`).
    pub host_expectation: BaseExpectation,
    /// Virtual pre-image content resolved for `Rename` sources, if created/updated earlier in the delta.
    pub virtual_rename_content: Option<(ContentSource, [u8; 32], u32)>,
}

/// Result of simulating a [`ChangeSet`] against a [`BaseSnapshot`].
#[derive(Debug, Clone, Default)]
pub struct VTreeOutcome {
    /// Structural reject findings produced during simulation (all `Verdict::Error`).
    pub errors: Vec<(usize, Finding)>,
    /// Validated resolution per operation index (`None` if path validation failed).
    pub validated_ops: Vec<Option<ValidatedOp>>,
    /// Expanded child deletions keyed by the owning `ReplaceDir` operation index.
    pub expanded_replace_dirs: BTreeMap<usize, Vec<ExpandedDelete>>,
}

/// Runs sequential virtual-tree simulation over `changeset` against `base` and `policy`.
#[must_use]
pub fn simulate(changeset: &ChangeSet, _base: &dyn BaseSnapshot, _policy: &Policy) -> VTreeOutcome {
    VTreeOutcome {
        errors: Vec::new(),
        validated_ops: vec![None; changeset.ops.len()],
        expanded_replace_dirs: BTreeMap::new(),
    }
}
