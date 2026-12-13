//! Core domain types, canonical paths, resource budgets, and snapshot interfaces.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;

use serde::ser::{SerializeMap, SerializeStruct};
use serde::{Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::error::{GateError, LimitKind};

/// Lossless raw path bytes prior to canonical gate validation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RawPath(pub Vec<u8>);

impl RawPath {
    /// Creates a [`RawPath`] from raw bytes.
    #[must_use]
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    /// Creates a [`RawPath`] from a UTF-8 string slice.
    #[must_use]
    pub fn from_str_bytes(s: &str) -> Self {
        Self(s.as_bytes().to_vec())
    }

    /// Returns the underlying byte slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl From<&str> for RawPath {
    fn from(value: &str) -> Self {
        Self::from_str_bytes(value)
    }
}

impl From<String> for RawPath {
    fn from(value: String) -> Self {
        Self(value.into_bytes())
    }
}

impl From<Vec<u8>> for RawPath {
    fn from(value: Vec<u8>) -> Self {
        Self(value)
    }
}

/// Validated, canonical slash-separated relative path paired with its UCD-18.0.0 folded key.
///
/// Construction is restricted to [`RelPath::parse`] so every instance is guaranteed to have
/// passed path traversal, control-character, NTFS/HFS alias, and Unicode checks.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelPath {
    canonical: String,
    fold_key: String,
}

impl RelPath {
    /// Validates raw path bytes according to the canonical security rules and resource budgets.
    pub fn parse(raw: &RawPath, limits: &Limits) -> Result<Self, GateError> {
        crate::path::validate_and_fold(raw, limits)
    }

    /// Convenience wrapper around [`Self::parse`] for UTF-8 string slices.
    pub fn parse_str(path: &str, limits: &Limits) -> Result<Self, GateError> {
        Self::parse(&RawPath::from_str_bytes(path), limits)
    }

    /// Internal constructor used exclusively by the path validation engine.
    #[must_use]
    pub(crate) fn from_validated(canonical: String, fold_key: String) -> Self {
        Self {
            canonical,
            fold_key,
        }
    }

    /// Returns the validated, original-case slash-separated relative path.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    /// Returns the precomputed UCD-18.0.0 folded path key (NFD -> Full Case Fold -> strip ignorables).
    #[must_use]
    pub fn fold_key(&self) -> &str {
        &self.fold_key
    }

    /// Iterates over the validated slash-separated path components in original case.
    pub fn components(&self) -> impl DoubleEndedIterator<Item = &str> {
        self.canonical.split('/')
    }

    /// Iterates over the folded path components.
    pub fn folded_components(&self) -> impl DoubleEndedIterator<Item = &str> {
        self.fold_key.split('/')
    }

    /// Returns the number of path components (always `>= 1`).
    #[must_use]
    pub fn depth(&self) -> usize {
        self.canonical.split('/').count()
    }

    /// Returns the final component (file or directory name) in original case.
    #[must_use]
    pub fn file_name(&self) -> &str {
        self.canonical
            .rsplit_once('/')
            .map_or(self.canonical.as_str(), |(_, name)| name)
    }

    /// Returns the final component in folded form.
    #[must_use]
    pub fn folded_file_name(&self) -> &str {
        self.fold_key
            .rsplit_once('/')
            .map_or(self.fold_key.as_str(), |(_, name)| name)
    }

    /// Returns the parent directory as a [`RelPath`], or `None` if this is a top-level entry.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        let (p_canon, _) = self.canonical.rsplit_once('/')?;
        let (p_fold, _) = self.fold_key.rsplit_once('/')?;
        Some(Self {
            canonical: p_canon.to_owned(),
            fold_key: p_fold.to_owned(),
        })
    }

    /// Returns the parent directory as a [`DirTarget`].
    #[must_use]
    pub fn parent_dir(&self) -> DirTarget {
        match self.parent() {
            Some(p) => DirTarget::Subdir(p),
            None => DirTarget::Root,
        }
    }

    /// Joins a validated child component onto this path (validating combined limits).
    pub fn join_component(&self, child: &RawPath, limits: &Limits) -> Result<Self, GateError> {
        let mut combined = Vec::with_capacity(self.canonical.len() + 1 + child.0.len());
        combined.extend_from_slice(self.canonical.as_bytes());
        combined.push(b'/');
        combined.extend_from_slice(&child.0);
        Self::parse(&RawPath(combined), limits)
    }
}

impl fmt::Display for RelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical)
    }
}

impl Serialize for RelPath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.canonical)
    }
}

/// Directory target for [`BaseSnapshot::list_dir`] and FD-relative traversal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DirTarget {
    /// The workspace root directory itself.
    Root,
    /// A validated subdirectory beneath the workspace root.
    Subdir(RelPath),
}

impl DirTarget {
    /// Returns the relative path string, or `""` for the root directory.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Root => "",
            Self::Subdir(p) => p.as_str(),
        }
    }
}

/// Separated pre-allocation resource budgets enforced throughout `patchseal-core`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Maximum directory entries visited during a tree scan (default: `200_000`).
    pub max_scan_entries: usize,
    /// Maximum operations permitted in a single delta (default: `5_000`).
    pub max_delta_ops: usize,
    /// Maximum byte size of a single file (default: `16 MiB`).
    pub max_file_bytes: u64,
    /// Maximum combined byte size across all delta operations (default: `128 MiB`).
    pub max_total_delta_bytes: u64,
    /// Maximum UTF-8 byte length of a relative path (default: `1_024`).
    pub max_path_bytes: usize,
    /// Maximum byte length of a single path component (default: `255`).
    pub max_component_bytes: usize,
    /// Maximum number of components in a path (default: `64`).
    pub max_depth: usize,
    /// Maximum total bytes consumed from a tar archive stream (default: `256 MiB`).
    pub max_tar_stream_bytes: u64,
    /// Maximum byte size of a PAX extended header (default: `64 KiB`).
    pub max_pax_bytes: usize,
    /// Maximum nesting depth for strict JSON parsing (default: `128`).
    pub max_json_depth: usize,
    /// Maximum byte size of manifests, policies, and analyzed config files (default: `4 MiB`).
    pub max_manifest_bytes: usize,
    /// Maximum token group nesting depth when scanning `build.rs` (default: `128`).
    pub max_token_depth: usize,
    /// Maximum findings recorded in a single [`crate::Report`] (default: `10_000`).
    pub max_report_findings: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_scan_entries: 200_000,
            max_delta_ops: 5_000,
            max_file_bytes: 16 * 1024 * 1024,
            max_total_delta_bytes: 128 * 1024 * 1024,
            max_path_bytes: 1_024,
            max_component_bytes: 255,
            max_depth: 64,
            max_tar_stream_bytes: 256 * 1024 * 1024,
            max_pax_bytes: 64 * 1024,
            max_json_depth: 128,
            max_manifest_bytes: 4 * 1024 * 1024,
            max_token_depth: 128,
            max_report_findings: 10_000,
        }
    }
}

impl Limits {
    /// Checks a value against an upper bound, returning [`GateError::LimitExceeded`] on violation.
    pub const fn check(kind: LimitKind, observed: u64, limit: u64) -> Result<(), GateError> {
        if observed > limit {
            Err(GateError::LimitExceeded {
                kind,
                limit,
                observed,
            })
        } else {
            Ok(())
        }
    }
}

/// Default excluded directory names when `include_gitignored` is `false`.
pub const DEFAULT_EXCLUDED_DIRS: &[&str] = &[
    ".direnv",
    ".venv",
    "__pycache__",
    "node_modules",
    "target",
    "venv",
];

/// Host-defined transfer boundary shared across manifests, adapters, pruning, and apply.
///
/// Never derived from an untrusted `.gitignore` inside the sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferScope {
    /// When `false` (default), directories listed in `excluded_dirs` are excluded from
    /// transfer and from deletion pruning.
    pub include_gitignored: bool,
    /// Folded directory component names excluded when `include_gitignored` is `false`.
    pub excluded_dirs: Vec<String>,
    /// When `true`, only a verified top-level regular `.git` file starting with `gitdir: `
    /// is treated as an expected `git worktree` boundary and skipped.
    pub worktree_mode: bool,
}

impl Default for TransferScope {
    fn default() -> Self {
        Self {
            include_gitignored: false,
            excluded_dirs: DEFAULT_EXCLUDED_DIRS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            worktree_mode: false,
        }
    }
}

impl TransferScope {
    /// Returns a normalized clone with deterministically folded, sorted, deduplicated
    /// `excluded_dirs`.
    #[must_use]
    pub fn normalized(&self) -> Self {
        let mut dirs: Vec<String> = self
            .excluded_dirs
            .iter()
            .map(|d| crate::path::normalize::fold_component(d))
            .collect();
        dirs.sort();
        dirs.dedup();
        Self {
            include_gitignored: self.include_gitignored,
            excluded_dirs: dirs,
            worktree_mode: self.worktree_mode,
        }
    }

    /// Returns `true` if a folded directory component is excluded under this scope.
    #[must_use]
    pub fn is_excluded_dir_component(&self, folded_component: &str) -> bool {
        if self.include_gitignored {
            return false;
        }
        self.excluded_dirs
            .iter()
            .any(|ex| crate::path::normalize::fold_component(ex) == folded_component)
    }

    /// Returns `true` if `rel_path` falls under an excluded directory.
    ///
    /// For non-directory entries (`is_dir == false`), only ancestor directory components are
    /// tested so a regular file whose name matches an excluded directory (e.g. `target`) is
    /// never silently skipped.
    #[must_use]
    pub fn is_path_excluded(&self, rel_path: &RelPath, is_dir: bool) -> bool {
        if self.include_gitignored {
            return false;
        }
        let mut comps = rel_path.folded_components().peekable();
        while let Some(c) = comps.next() {
            let is_last = comps.peek().is_none();
            if is_last && !is_dir {
                break;
            }
            if self.is_excluded_dir_component(c) {
                return true;
            }
        }
        false
    }

    /// Computes a canonical domain-separated SHA-256 digest of this scope.
    #[must_use]
    pub fn scope_digest(&self) -> [u8; 32] {
        let norm = self.normalized();
        let mut h = HashWriter::new(b"patchseal.scope.v1\0");
        h.write_bool(norm.include_gitignored);
        h.write_bool(norm.worktree_mode);
        h.write_u64(norm.excluded_dirs.len() as u64);
        for d in &norm.excluded_dirs {
            h.write_bytes(d.as_bytes());
        }
        h.finish()
    }
}

impl Serialize for TransferScope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let norm = self.normalized();
        let mut st = serializer.serialize_struct("TransferScope", 4)?;
        st.serialize_field("include_gitignored", &norm.include_gitignored)?;
        st.serialize_field("excluded_dirs", &norm.excluded_dirs)?;
        st.serialize_field("worktree_mode", &norm.worktree_mode)?;
        st.serialize_field("scope_digest", &encode_hex(&norm.scope_digest()))?;
        st.end()
    }
}

/// Synchronization mode used to produce a [`ChangeSet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncMode {
    /// Full three-way sync backed by a complete, trusted pre-session [`crate::BaselineManifest`].
    ThreeWay {
        /// SHA-256 digest of the trusted baseline manifest.
        baseline_sha256: [u8; 32],
    },
    /// Two-way quickstart comparison without a baseline manifest (no session drift protection;
    /// destructive pruning/deletes forbidden during apply).
    TwoWayNoBaseline,
}

impl Serialize for SyncMode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::ThreeWay { baseline_sha256 } => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("mode", "three_way")?;
                map.serialize_entry("baseline_sha256", &encode_hex(baseline_sha256))?;
                map.end()
            }
            Self::TwoWayNoBaseline => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("mode", "two_way_no_baseline")?;
                map.end()
            }
        }
    }
}

/// Origin adapter that constructed a [`ChangeSet`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceKind {
    /// Directory-to-directory comparison (`--from` / `--to`).
    DirectoryDelta,
    /// Fail-closed GNU+POSIX tar stream (`--tar`).
    TarArchive,
    /// Programmatically constructed `ChangeSet`.
    Manual,
}

impl SourceKind {
    /// Stable string label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectoryDelta => "directory_delta",
            Self::TarArchive => "tar_archive",
            Self::Manual => "manual",
        }
    }
}

/// Source filesystem inode identity used for hardlink inventory checks (B05).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InodeRef {
    /// Device identifier (`st_dev`).
    pub dev: u64,
    /// Inode number (`st_ino`).
    pub ino: u64,
    /// Hardlink count (`st_nlink`).
    pub nlink: u64,
}

/// Reference to a staged file whose content is verified against an expected `(dev, ino, len, sha256)`
/// on bounded, `O_NOFOLLOW | O_NONBLOCK` read. Caller owns the staged file lifecycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedHandle {
    /// Path to the staged immutable file.
    pub path: PathBuf,
    /// Expected byte length.
    pub len: u64,
    /// Expected SHA-256 digest of the staged bytes.
    pub sha256: [u8; 32],
    /// Device ID captured at staging time.
    pub dev: u64,
    /// Inode ID captured at staging time.
    pub ino: u64,
}

impl StagedHandle {
    /// Reads the staged file safely with `O_NOFOLLOW | O_NONBLOCK`, verifying regular-file type,
    /// `(dev, ino)` identity, exact length `<= max_bytes`, and SHA-256 integrity prior to returning.
    pub fn read_verified(&self, max_bytes: u64) -> Result<Vec<u8>, GateError> {
        Limits::check(LimitKind::FileBytes, self.len, max_bytes)?;

        #[cfg(unix)]
        {
            use std::io::Read as _;
            use std::os::unix::fs::MetadataExt as _;

            // Pre-lstat BEFORE open so special nodes (FIFO, socket, device) are never opened.
            let pre_st = rustix::fs::statat(
                rustix::fs::CWD,
                &self.path,
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
            )
            .map_err(|err| {
                GateError::io(
                    format!("lstat staged file '{}'", self.path.display()),
                    std::io::Error::from(err),
                )
            })?;
            let pre_ft = rustix::fs::FileType::from_raw_mode(pre_st.st_mode);
            if pre_ft == rustix::fs::FileType::Symlink {
                return Err(GateError::SymlinkTraversal(format!(
                    "staged file '{}' is a symlink",
                    self.path.display()
                )));
            }
            if pre_ft != rustix::fs::FileType::RegularFile {
                return Err(GateError::SourceUnstable(format!(
                    "staged path '{}' is not a regular file",
                    self.path.display()
                )));
            }

            let fd = rustix::fs::openat(
                rustix::fs::CWD,
                &self.path,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::NONBLOCK
                    | rustix::fs::OFlags::NOCTTY
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(|err| {
                let io_err = std::io::Error::from(err);
                if io_err.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
                    GateError::SymlinkTraversal(format!(
                        "staged file '{}' is a symlink",
                        self.path.display()
                    ))
                } else {
                    GateError::io(
                        format!("opening staged file '{}'", self.path.display()),
                        io_err,
                    )
                }
            })?;

            let file = std::fs::File::from(fd);
            let meta = file.metadata().map_err(|e| {
                GateError::io(format!("fstat staged file '{}'", self.path.display()), e)
            })?;
            if !meta.file_type().is_file() {
                return Err(GateError::SourceUnstable(format!(
                    "staged path '{}' is not a regular file",
                    self.path.display()
                )));
            }
            if meta.dev() != self.dev || meta.ino() != self.ino {
                return Err(GateError::SourceUnstable(format!(
                    "staged file '{}' identity (dev/ino) changed",
                    self.path.display()
                )));
            }
            let pre_mtime = (meta.mtime(), meta.mtime_nsec());
            let actual_len = meta.len();
            Limits::check(LimitKind::FileBytes, actual_len, max_bytes)?;
            if actual_len != self.len {
                return Err(GateError::SourceUnstable(format!(
                    "staged file '{}' length changed: expected {}, got {}",
                    self.path.display(),
                    self.len,
                    actual_len
                )));
            }

            let cap = usize::try_from(self.len).map_err(|_| GateError::LimitExceeded {
                kind: LimitKind::FileBytes,
                limit: max_bytes,
                observed: self.len,
            })?;
            let mut bytes = Vec::with_capacity(cap);
            let limit_plus_one = self.len.saturating_add(1);
            (&file)
                .take(limit_plus_one)
                .read_to_end(&mut bytes)
                .map_err(|e| {
                    GateError::io(format!("reading staged file '{}'", self.path.display()), e)
                })?;

            let post_meta = file.metadata().map_err(|e| {
                GateError::io(
                    format!("post-fstat staged file '{}'", self.path.display()),
                    e,
                )
            })?;
            if post_meta.dev() != self.dev
                || post_meta.ino() != self.ino
                || post_meta.len() != self.len
                || (post_meta.mtime(), post_meta.mtime_nsec()) != pre_mtime
            {
                return Err(GateError::SourceUnstable(format!(
                    "staged file '{}' changed while reading",
                    self.path.display()
                )));
            }

            if bytes.len() as u64 != self.len {
                return Err(GateError::SourceUnstable(format!(
                    "staged file '{}' read size mismatch: expected {}, got {}",
                    self.path.display(),
                    self.len,
                    bytes.len()
                )));
            }
            let actual = sha256_bytes(&bytes);
            if actual != self.sha256 {
                return Err(GateError::SourceUnstable(format!(
                    "staged file '{}' digest changed",
                    self.path.display()
                )));
            }
            Ok(bytes)
        }

        #[cfg(not(unix))]
        {
            Err(GateError::UnsupportedPlatformPrimitive(
                "Unix O_NOFOLLOW staged reads are required in v0.1".to_owned(),
            ))
        }
    }
}

/// Byte backing for [`DeltaOp::UpsertFile`] content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentSource {
    /// Frozen bytes held directly in memory.
    InMemory(Vec<u8>),
    /// Frozen bytes held in a verified staged file.
    StagedFile(StagedHandle),
}

impl ContentSource {
    /// Returns the declared byte length of this content source.
    #[must_use]
    pub fn len(&self) -> u64 {
        match self {
            Self::InMemory(bytes) => bytes.len() as u64,
            Self::StagedFile(handle) => handle.len,
        }
    }

    /// Returns `true` if the content is 0 bytes long.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the content bytes, checking `max_bytes` before allocation and verifying digest
    /// if backed by a staged file.
    pub fn read_bytes(&self, max_bytes: u64) -> Result<Cow<'_, [u8]>, GateError> {
        Limits::check(LimitKind::FileBytes, self.len(), max_bytes)?;
        match self {
            Self::InMemory(bytes) => Ok(Cow::Borrowed(bytes.as_slice())),
            Self::StagedFile(handle) => Ok(Cow::Owned(handle.read_verified(max_bytes)?)),
        }
    }
}

/// Expected pre-existing host state used for base-drift detection and Phase-1/Phase-2 apply checks.
///
/// For [`Self::MustMatchFile`], `mode` is always interpreted in normalized form
/// ([`normalize_file_mode`]: `0o644` or `0o755`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaseExpectation {
    /// Target path must not exist on host (`RENAME_NOREPLACE` / `O_EXCL`).
    MustNotExist,
    /// Target path must exist as a regular file with exact digest and normalized mode (`0644`/`0755`).
    MustMatchFile {
        /// Expected SHA-256 digest of the host file.
        sha256: [u8; 32],
        /// Expected normalized POSIX mode (`0o644` or `0o755`).
        mode: u32,
    },
    /// Target path must exist as a symlink pointing to `target`.
    MustMatchSymlink {
        /// Expected raw symlink target bytes.
        target: Vec<u8>,
    },
    /// Target path must exist as a directory.
    MustBeDir,
    /// Stateless evaluation only; forbidden during `crate::apply::apply` (with the `apply`
    /// feature).
    Unchecked,
}

impl BaseExpectation {
    /// Constructs a [`Self::MustMatchFile`] normalizing `raw_mode` to `0o644` or `0o755`.
    #[must_use]
    pub const fn must_match_file(sha256: [u8; 32], raw_mode: u32) -> Self {
        Self::MustMatchFile {
            sha256,
            mode: normalize_file_mode(raw_mode),
        }
    }

    /// Encodes this expectation deterministically into a [`HashWriter`].
    pub(crate) fn encode_into(&self, h: &mut HashWriter) {
        match self {
            Self::MustNotExist => h.write_u8(0),
            Self::MustMatchFile { sha256, mode } => {
                h.write_u8(1);
                h.write_fixed(sha256);
                h.write_u32(normalize_file_mode(*mode));
            }
            Self::MustMatchSymlink { target } => {
                h.write_u8(2);
                h.write_bytes(target);
            }
            Self::MustBeDir => h.write_u8(3),
            Self::Unchecked => h.write_u8(4),
        }
    }
}

/// Disallowed special filesystem node kinds (B29).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpecialKind {
    /// Named pipe (FIFO).
    Fifo,
    /// Unix domain socket.
    Socket,
    /// Character device node.
    CharDevice,
    /// Block device node.
    BlockDevice,
    /// Any other non-regular, non-directory, non-symlink file type.
    Unknown,
}

impl SpecialKind {
    /// Stable string label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fifo => "fifo",
            Self::Socket => "socket",
            Self::CharDevice => "char_device",
            Self::BlockDevice => "block_device",
            Self::Unknown => "unknown_special",
        }
    }
}

/// Discriminant identifying the kind of a [`DeltaOp`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OpKind {
    /// Create or replace a regular file.
    UpsertFile,
    /// Delete a file, symlink, or empty directory.
    Delete,
    /// Create a directory.
    CreateDir,
    /// Replace an existing directory (opaque directory semantics, pre-order before children).
    ReplaceDir,
    /// Create or update a symbolic link (always `Verdict::Error` in v0.1).
    Symlink,
    /// Change POSIX file permissions without changing file contents.
    ModeChange,
    /// Rename/move a regular file from one path to another.
    Rename,
    /// Git submodule gitlink (`160000`, always `Verdict::Error` in v0.1).
    Gitlink,
    /// Special filesystem node (FIFO, socket, device; always `Verdict::Error`).
    Special,
}

impl OpKind {
    /// Stable string identifier used in JSON output and hashing.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UpsertFile => "upsert_file",
            Self::Delete => "delete",
            Self::CreateDir => "create_dir",
            Self::ReplaceDir => "replace_dir",
            Self::Symlink => "symlink",
            Self::ModeChange => "mode_change",
            Self::Rename => "rename",
            Self::Gitlink => "gitlink",
            Self::Special => "special",
        }
    }

    pub(crate) const fn domain_tag(self) -> u8 {
        match self {
            Self::UpsertFile => 1,
            Self::Delete => 2,
            Self::CreateDir => 3,
            Self::ReplaceDir => 4,
            Self::Symlink => 5,
            Self::ModeChange => 6,
            Self::Rename => 7,
            Self::Gitlink => 8,
            Self::Special => 9,
        }
    }
}

impl Serialize for OpKind {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// Single logical workspace mutation inside a [`ChangeSet`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeltaOp {
    /// Create or replace a regular file.
    UpsertFile {
        /// Unvalidated relative path.
        rel_path: RawPath,
        /// Raw POSIX mode bits (SUID/SGID/sticky checked by policy; normalized to `0644`/`0755` on apply).
        mode: u32,
        /// Frozen file bytes.
        content: ContentSource,
        /// Declared SHA-256 digest of `content` (re-verified by `evaluate`).
        sha256: [u8; 32],
        /// Expected pre-existing host state.
        expected: BaseExpectation,
        /// Optional source inode reference for hardlink inventory checks (B05).
        inode: Option<InodeRef>,
    },
    /// Delete an existing file, symlink, or empty directory.
    Delete {
        /// Unvalidated relative path.
        rel_path: RawPath,
        /// Expected host entry being deleted.
        expected: BaseExpectation,
    },
    /// Create a directory (including empty directories).
    CreateDir {
        /// Unvalidated relative path.
        rel_path: RawPath,
        /// Expected host state (`MustNotExist` or `MustBeDir`).
        expected: BaseExpectation,
    },
    /// Replace an entire directory (pre-order before child entries; OverlayFS opaque compatible).
    ReplaceDir {
        /// Unvalidated relative path.
        rel_path: RawPath,
        /// Expected host state prior to replacement.
        expected: BaseExpectation,
    },
    /// Symbolic link entry (always rejected with `Verdict::Error` in v0.1).
    Symlink {
        /// Unvalidated relative path of the symlink itself.
        rel_path: RawPath,
        /// Raw symlink target bytes (never resolved against the host filesystem).
        target: Vec<u8>,
        /// Expected host state.
        expected: BaseExpectation,
    },
    /// Mode-only change on an existing regular file without content modification.
    ModeChange {
        /// Unvalidated relative path.
        rel_path: RawPath,
        /// Previous POSIX mode bits.
        old_mode: u32,
        /// New POSIX mode bits.
        new_mode: u32,
        /// Expected host state (must include file digest).
        expected: BaseExpectation,
    },
    /// Rename a regular file from `from` to `to` (evaluated on both paths and content).
    Rename {
        /// Unvalidated source path.
        from: RawPath,
        /// Unvalidated destination path.
        to: RawPath,
        /// Expected host state at `from` (must be `MustMatchFile` in v0.1).
        expected_from: BaseExpectation,
        /// Expected host state at `to`.
        expected_to: BaseExpectation,
    },
    /// Git submodule gitlink (`160000`; always rejected with `Verdict::Error` in v0.1).
    Gitlink {
        /// Unvalidated relative path.
        rel_path: RawPath,
        /// Referenced commit object ID.
        commit_oid: String,
        /// Expected host state.
        expected: BaseExpectation,
    },
    /// Special filesystem entry (always rejected with `Verdict::Error`).
    Special {
        /// Unvalidated relative path.
        rel_path: RawPath,
        /// Kind of special file.
        kind: SpecialKind,
    },
}

impl DeltaOp {
    /// Returns the discriminant [`OpKind`] of this operation.
    #[must_use]
    pub const fn kind(&self) -> OpKind {
        match self {
            Self::UpsertFile { .. } => OpKind::UpsertFile,
            Self::Delete { .. } => OpKind::Delete,
            Self::CreateDir { .. } => OpKind::CreateDir,
            Self::ReplaceDir { .. } => OpKind::ReplaceDir,
            Self::Symlink { .. } => OpKind::Symlink,
            Self::ModeChange { .. } => OpKind::ModeChange,
            Self::Rename { .. } => OpKind::Rename,
            Self::Gitlink { .. } => OpKind::Gitlink,
            Self::Special { .. } => OpKind::Special,
        }
    }

    /// Returns the primary raw path targeted by this operation (`to` for `Rename`).
    #[must_use]
    pub fn primary_raw_path(&self) -> &RawPath {
        match self {
            Self::UpsertFile { rel_path, .. }
            | Self::Delete { rel_path, .. }
            | Self::CreateDir { rel_path, .. }
            | Self::ReplaceDir { rel_path, .. }
            | Self::Symlink { rel_path, .. }
            | Self::ModeChange { rel_path, .. }
            | Self::Gitlink { rel_path, .. }
            | Self::Special { rel_path, .. } => rel_path,
            Self::Rename { to, .. } => to,
        }
    }
}

/// Platform-neutral canonical workspace delta consumed by [`crate::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeSet {
    /// Which adapter produced this delta.
    pub source: SourceKind,
    /// Whether this delta was built with a trusted baseline manifest (three-way) or two-way.
    pub sync_mode: SyncMode,
    /// Host-defined transfer scope enforced during delta extraction.
    pub scope: TransferScope,
    /// Ordered logical operations (`ReplaceDir` pre-order before children, otherwise byte-sorted).
    pub ops: Vec<DeltaOp>,
    /// Pre-filter hardlink inventory `(st_dev, st_ino) -> observed_links_within_sandbox_root`.
    pub hardlink_counts: BTreeMap<(u64, u64), u64>,
    /// Total entries scanned in the source tree.
    pub scan_entries_observed: usize,
}

impl ChangeSet {
    /// Constructs a manual [`ChangeSet`] for programmatic evaluation and testing.
    #[must_use]
    pub fn manual(sync_mode: SyncMode, scope: TransferScope, ops: Vec<DeltaOp>) -> Self {
        Self {
            source: SourceKind::Manual,
            sync_mode,
            scope,
            ops,
            hardlink_counts: BTreeMap::new(),
            scan_entries_observed: 0,
        }
    }
}

/// Set of caller-provided approvals verified by `crate::apply::apply` (with the `apply`
/// feature).
///
/// `ApprovalSet::default()` grants nothing: no plan pin, no semantic approval, no `op_digest`
/// pins, and no two-way overwrite opt-in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApprovalSet {
    /// Expected `plan_sha256` from a prior `check`. Mandatory whenever `approve_semantic` is
    /// `true`, `approved_ops` is non-empty, or `allow_two_way_overwrite` is `true`.
    pub expect_plan_sha256: Option<[u8; 32]>,
    /// Grants approval for all `Verdict::SemanticReview` (`LOW`/`MEDIUM`) operations in the
    /// pinned plan. Never approves `Verdict::Quarantine` or `Verdict::Error`.
    pub approve_semantic: bool,
    /// Exact `op_digest` pins approving specific `Verdict::Quarantine` or
    /// `Verdict::SemanticReview` operations. Never approves `Verdict::Error`.
    pub approved_ops: BTreeSet<[u8; 32]>,
    /// Explicit opt-in (CLI: `--allow-two-way-overwrite`) to overwrite or change the mode of
    /// **existing** host files under [`SyncMode::TwoWayNoBaseline`], i.e. `WriteFile` actions
    /// expecting `BaseExpectation::MustMatchFile` and `SetMode` actions.
    ///
    /// Without a `BaselineManifest` such mutations are refused by default, because the expected
    /// host state is the live host at evaluation time rather than the pre-session state, so no
    /// session drift protection applies. Requires `expect_plan_sha256` to be `Some(_)` (otherwise
    /// apply fails with `ApplyError::PlanDigestRequired`). Never permits destructive actions
    /// (deletions and renames), which always require a baseline. Has no effect under
    /// [`SyncMode::ThreeWay`] and approves no `SemanticReview`/`Quarantine` operation by itself.
    /// Defaults to `false`.
    pub allow_two_way_overwrite: bool,
}

/// Filesystem entry kind observed in a [`BaseSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BaseEntryKind {
    /// Regular file.
    File,
    /// Directory.
    Dir,
    /// Symbolic link.
    Symlink,
    /// Special node (FIFO, socket, device).
    Special(SpecialKind),
}

/// `lstat`-style metadata returned by [`BaseSnapshot::lstat`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaseMeta {
    /// Entry kind.
    pub kind: BaseEntryKind,
    /// Raw POSIX permission/special mode bits (`st_mode & 0o7777`).
    pub mode: u32,
    /// Byte length (for regular files/symlinks).
    pub len: u64,
    /// Device ID (`st_dev`).
    pub dev: u64,
    /// Inode ID (`st_ino`).
    pub ino: u64,
    /// Hardlink count (`st_nlink`).
    pub nlink: u64,
}

/// Verified file snapshot read via `O_NOFOLLOW` from [`BaseSnapshot::read_file_nofollow`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseFile {
    /// File metadata captured during read.
    pub meta: BaseMeta,
    /// Frozen file bytes.
    pub bytes: Vec<u8>,
    /// SHA-256 digest of `bytes`.
    pub sha256: [u8; 32],
}

/// Single directory entry returned by [`BaseSnapshot::list_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntryMeta {
    /// Lossless raw entry name (single path component).
    pub name: RawPath,
    /// Precomputed folded component name, if valid UTF-8 and foldable.
    pub fold_name: Option<String>,
    /// Entry kind (`lstat` without following symlinks).
    pub kind: BaseEntryKind,
}

/// Read-only host workspace snapshot with strict `O_NOFOLLOW` semantics.
///
/// Contract:
/// - `ENOENT` / `ENOTDIR` return `Ok(None)` (`Ok(vec![])` for `list_dir`).
/// - Symlink in a non-final component returns `Err(GateError::SymlinkTraversal(_))`.
/// - Symlink as final component returns `Ok(Some(Symlink))` from `lstat`,
///   `Err(GateError::SymlinkTraversal(_))` from `read_file_nofollow`, and `Ok(Some(target))` from `read_link`.
/// - `list_dir` entries are sorted by `name.as_bytes()`.
pub trait BaseSnapshot {
    /// Returns metadata for `rel_path` without following symlinks on any component.
    fn lstat(&self, rel_path: &RelPath) -> Result<Option<BaseMeta>, GateError>;

    /// Reads a regular file up to `max_bytes` without following symlinks or opening FIFOs.
    fn read_file_nofollow(
        &self,
        rel_path: &RelPath,
        max_bytes: u64,
    ) -> Result<Option<BaseFile>, GateError>;

    /// Reads a symbolic link target without following symlinks along parent components.
    fn read_link(&self, rel_path: &RelPath) -> Result<Option<Vec<u8>>, GateError>;

    /// Lists direct entries of `dir` sorted by raw name bytes, without following symlinks.
    fn list_dir(&self, dir: &DirTarget) -> Result<Vec<DirEntryMeta>, GateError>;

    /// Returns the pinned `(st_dev, st_ino)` identity of the host root directory when backed
    /// by a real filesystem snapshot, allowing [`crate::ApplyPlan`] to bind evaluation and
    /// application to the same root.
    fn root_identity(&self) -> Option<(u64, u64)> {
        None
    }
}

/// Kind of unchanged host manifest inspected by `HostRefIndex`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HostManifestKind {
    /// Node `package.json` manifest (lifecycle script indirections).
    PackageJson,
    /// Rust `Cargo.toml` manifest (`build = "..."` indirections).
    CargoToml,
}

impl HostManifestKind {
    /// Stable string label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PackageJson => "package.json",
            Self::CargoToml => "Cargo.toml",
        }
    }

    pub(crate) const fn domain_tag(self) -> u8 {
        match self {
            Self::PackageJson => 1,
            Self::CargoToml => 2,
        }
    }
}

/// Record of an unchanged host manifest consulted during evaluation and bound into `plan_sha256`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct HostRefManifest {
    /// Workspace-relative path to the host manifest.
    pub rel_path: RelPath,
    /// SHA-256 digest of the host manifest bytes (all zeros if unreadable).
    pub sha256: [u8; 32],
    /// Manifest format kind.
    pub kind: HostManifestKind,
    /// `true` if the manifest parsed cleanly; `false` triggers conservative fallback.
    pub parse_ok: bool,
}

impl Serialize for HostRefManifest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut st = serializer.serialize_struct("HostRefManifest", 4)?;
        st.serialize_field("rel_path", &self.rel_path)?;
        st.serialize_field("sha256", &encode_hex(&self.sha256))?;
        st.serialize_field("kind", self.kind.as_str())?;
        st.serialize_field("parse_ok", &self.parse_ok)?;
        st.end()
    }
}

/// Normalizes POSIX file mode bits to canonical executable (`0o755`) or non-executable (`0o644`).
#[must_use]
pub const fn normalize_file_mode(mode: u32) -> u32 {
    if (mode & 0o111) != 0 { 0o755 } else { 0o644 }
}

/// Computes the SHA-256 digest of a byte slice.
#[must_use]
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let out = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Encodes a 32-byte digest as 64 lowercase hexadecimal characters.
#[must_use]
pub fn encode_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a 64-character hexadecimal string (case-insensitive) into a 32-byte digest.
#[must_use]
pub fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Deterministic length-prefixed domain-separated SHA-256 writer for `plan_sha256` and `op_digest`.
pub(crate) struct HashWriter {
    hasher: Sha256,
}

impl HashWriter {
    #[must_use]
    pub(crate) fn new(domain_tag: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(domain_tag);
        Self { hasher }
    }

    pub(crate) fn write_u8(&mut self, v: u8) {
        self.hasher.update([v]);
    }

    pub(crate) fn write_bool(&mut self, v: bool) {
        self.write_u8(u8::from(v));
    }

    pub(crate) fn write_u32(&mut self, v: u32) {
        self.hasher.update(v.to_le_bytes());
    }

    pub(crate) fn write_u64(&mut self, v: u64) {
        self.hasher.update(v.to_le_bytes());
    }

    pub(crate) fn write_fixed(&mut self, bytes: &[u8; 32]) {
        self.hasher.update(bytes);
    }

    pub(crate) fn write_bytes(&mut self, bytes: &[u8]) {
        self.write_u64(bytes.len() as u64);
        self.hasher.update(bytes);
    }

    pub(crate) fn write_opt_str(&mut self, s: Option<&str>) {
        match s {
            Some(v) => {
                self.write_u8(1);
                self.write_bytes(v.as_bytes());
            }
            None => self.write_u8(0),
        }
    }

    #[must_use]
    pub(crate) fn finish(self) -> [u8; 32] {
        let out = self.hasher.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        arr
    }
}
