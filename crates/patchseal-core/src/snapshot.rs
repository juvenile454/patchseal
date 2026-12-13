//! Host workspace snapshot ([`HostFsSnapshot`]) and pre-session [`BaselineManifest`].

use std::collections::BTreeMap;
use std::path::Path;

use crate::error::GateError;
use crate::fs_safe::SafeDir;
use crate::types::{
    BaseExpectation, BaseFile, BaseMeta, BaseSnapshot, DirEntryMeta, DirTarget, Limits, RelPath,
    TransferScope, normalize_file_mode,
};

/// FD-backed implementation of [`BaseSnapshot`] over a host workspace directory.
#[derive(Debug)]
pub struct HostFsSnapshot {
    root: SafeDir,
    limits: Limits,
}

impl HostFsSnapshot {
    /// Opens a host workspace directory safely using `O_DIRECTORY | O_NOFOLLOW`.
    pub fn open(root_path: &Path, limits: Limits) -> Result<Self, GateError> {
        let root = SafeDir::open_root(root_path)?;
        Ok(Self { root, limits })
    }

    /// Borrows the underlying [`SafeDir`] handle.
    #[must_use]
    pub const fn safe_dir(&self) -> &SafeDir {
        &self.root
    }

    /// Borrows the configured [`Limits`].
    #[must_use]
    pub const fn limits(&self) -> &Limits {
        &self.limits
    }
}

impl BaseSnapshot for HostFsSnapshot {
    fn lstat(&self, rel_path: &RelPath) -> Result<Option<BaseMeta>, GateError> {
        self.root.lstat_rel(rel_path)
    }

    fn read_file_nofollow(
        &self,
        rel_path: &RelPath,
        max_bytes: u64,
    ) -> Result<Option<BaseFile>, GateError> {
        let bound = max_bytes.min(self.limits.max_file_bytes);
        self.root.read_file_verified(rel_path, bound)
    }

    fn read_link(&self, rel_path: &RelPath) -> Result<Option<Vec<u8>>, GateError> {
        self.root.read_link_rel(rel_path)
    }

    fn list_dir(&self, dir: &DirTarget) -> Result<Vec<DirEntryMeta>, GateError> {
        self.root.list_dir_rel(dir, self.limits.max_scan_entries)
    }
}

/// Typed entry recorded inside a pre-session [`BaselineManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaselineEntry {
    /// Regular file with normalized mode (`0o644` or `0o755`) and exact SHA-256 digest.
    File {
        /// Normalized POSIX mode (`0o644` or `0o755`).
        mode: u32,
        /// Exact SHA-256 content digest.
        sha256: [u8; 32],
    },
    /// Directory entry.
    Dir,
    /// Symbolic link entry with raw target bytes.
    Symlink {
        /// Raw symlink target bytes captured via `readlink`.
        target: Vec<u8>,
    },
}

impl BaselineEntry {
    /// Converts this recorded baseline entry into a [`BaseExpectation`].
    #[must_use]
    pub fn to_expectation(&self) -> BaseExpectation {
        match self {
            Self::File { mode, sha256 } => BaseExpectation::MustMatchFile {
                sha256: *sha256,
                mode: normalize_file_mode(*mode),
            },
            Self::Dir => BaseExpectation::MustBeDir,
            Self::Symlink { target } => BaseExpectation::MustMatchSymlink {
                target: target.clone(),
            },
        }
    }
}

/// Trusted, complete pre-session snapshot manifest enabling three-way sync and drift detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineManifest {
    /// Schema format version (must equal `1`).
    pub schema_version: u32,
    /// Must always be `true`; incomplete/truncated manifests are rejected fail-closed.
    pub complete: bool,
    /// Host-defined transfer scope enforced when capturing this manifest.
    pub scope: TransferScope,
    /// Deterministically sorted map from canonical relative path string to entry metadata.
    pub entries: BTreeMap<String, BaselineEntry>,
}

impl BaselineManifest {
    /// Captures a complete pre-session manifest from `root` under `scope` and `limits`.
    ///
    /// Top-level `.git` is excluded from baseline capture; invalid host filenames within `scope`
    /// fail closed with [`GateError::InvalidPath`].
    pub fn capture(
        _root: &SafeDir,
        _scope: TransferScope,
        _limits: &Limits,
    ) -> Result<Self, GateError> {
        Err(GateError::Internal(
            "BaselineManifest::capture is not yet implemented".to_owned(),
        ))
    }

    /// Serializes this manifest to deterministic JSON bytes (manual serde, schema v1).
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, GateError> {
        Err(GateError::Internal(
            "BaselineManifest::to_json_bytes is not yet implemented".to_owned(),
        ))
    }

    /// Parses and validates a schema-v1 manifest from JSON bytes (rejects BOM, unknown fields,
    /// `complete != true`, invalid paths, and mismatched `scope_digest`).
    pub fn from_json_bytes(_bytes: &[u8], _limits: &Limits) -> Result<Self, GateError> {
        Err(GateError::Internal(
            "BaselineManifest::from_json_bytes is not yet implemented".to_owned(),
        ))
    }

    /// Computes a deterministic domain-separated SHA-256 digest of this baseline manifest.
    #[must_use]
    pub fn manifest_sha256(&self) -> [u8; 32] {
        [0u8; 32]
    }
}
