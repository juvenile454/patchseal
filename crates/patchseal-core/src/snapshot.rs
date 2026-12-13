//! Host workspace snapshot ([`HostFsSnapshot`]) and pre-session [`BaselineManifest`].
//!
//! The manifest wire format (schema v1) is deterministic, hand-serialized JSON:
//!
//! ```json
//! {
//!   "schema_version": 1,
//!   "complete": true,
//!   "scope": {
//!     "include_gitignored": false,
//!     "excluded_dirs": [".direnv", ".venv", "__pycache__", "node_modules", "target", "venv"],
//!     "worktree_mode": false,
//!     "scope_digest": "<64 lowercase hex>"
//!   },
//!   "entries": {
//!     "src": {"kind": "dir"},
//!     "src/lib.rs": {"kind": "file", "mode": "0644", "sha256": "<64 lowercase hex>"},
//!     "link": {"kind": "symlink", "target_hex": "<lowercase hex of raw target bytes>"}
//!   }
//! }
//! ```
//!
//! Parsing is strict: UTF-8 BOM, duplicate keys, unknown or missing fields, non-canonical
//! values, invalid paths, and scope digest mismatches are all rejected fail-closed.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

use crate::error::{GateError, LimitKind};
use crate::fs_safe::SafeDir;
use crate::types::{
    BaseEntryKind, BaseExpectation, BaseFile, BaseMeta, BaseSnapshot, DirEntryMeta, DirTarget,
    HashWriter, Limits, RelPath, TransferScope, decode_hex_32, encode_hex, normalize_file_mode,
};

/// Current baseline manifest schema version.
const SCHEMA_VERSION: u32 = 1;

/// Domain separation tag for [`BaselineManifest::manifest_sha256`].
const MANIFEST_DOMAIN: &[u8] = b"patchseal.baseline.v1\0";

/// UTF-8 byte order mark (rejected at the start of manifests).
const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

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

    fn root_identity(&self) -> Option<(u64, u64)> {
        Some((self.root.dev(), self.root.ino()))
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
    /// Traversal is iterative (explicit stack) and bounded by `limits.max_scan_entries`,
    /// `limits.max_depth`, and `limits.max_file_bytes`. Top-level `.git` (directory, worktree
    /// file, or symlink) is excluded from baseline capture, and directories excluded by `scope`
    /// are skipped entirely (regular files with an excluded directory name are kept).
    ///
    /// Invalid host filenames within `scope` fail closed with [`GateError::InvalidPath`];
    /// special nodes (FIFO, socket, device) fail closed without ever being opened.
    pub fn capture(
        root: &SafeDir,
        scope: TransferScope,
        limits: &Limits,
    ) -> Result<Self, GateError> {
        let scope = scope.normalized();
        root.verify_identity()?;

        let mut entries: BTreeMap<String, BaselineEntry> = BTreeMap::new();
        // Stack of (directory, depth of that directory). Root has depth 0.
        let mut stack: Vec<(DirTarget, usize)> = vec![(DirTarget::Root, 0)];
        let mut scanned: usize = 0;

        while let Some((dir, dir_depth)) = stack.pop() {
            let remaining = limits.max_scan_entries.saturating_sub(scanned);
            let listing = root
                .list_dir_rel(&dir, remaining)
                .map_err(|err| match err {
                    GateError::LimitExceeded {
                        kind: LimitKind::ScanEntries,
                        observed,
                        ..
                    } => GateError::LimitExceeded {
                        kind: LimitKind::ScanEntries,
                        limit: limits.max_scan_entries as u64,
                        observed: (scanned as u64).saturating_add(observed),
                    },
                    other => other,
                })?;
            scanned = scanned.saturating_add(listing.len());

            for entry in listing {
                let folded = entry.fold_name.as_deref();
                // Host `.git` boundary: never captured at the top level.
                if dir == DirTarget::Root && folded == Some(".git") {
                    continue;
                }
                // TransferScope: skip excluded directories (never regular files).
                if entry.kind == BaseEntryKind::Dir
                    && folded.is_some_and(|f| scope.is_excluded_dir_component(f))
                {
                    continue;
                }
                let depth = dir_depth.saturating_add(1);
                Limits::check(LimitKind::PathDepth, depth as u64, limits.max_depth as u64)?;
                let rel_path = match &dir {
                    DirTarget::Root => RelPath::parse(&entry.name, limits)?,
                    DirTarget::Subdir(parent) => parent.join_component(&entry.name, limits)?,
                };

                let recorded = match entry.kind {
                    BaseEntryKind::Dir => {
                        stack.push((DirTarget::Subdir(rel_path.clone()), depth));
                        BaselineEntry::Dir
                    }
                    BaseEntryKind::File => {
                        let file = root
                            .read_file_verified(&rel_path, limits.max_file_bytes)?
                            .ok_or_else(|| vanished(&rel_path))?;
                        BaselineEntry::File {
                            mode: normalize_file_mode(file.meta.mode),
                            sha256: file.sha256,
                        }
                    }
                    BaseEntryKind::Symlink => {
                        let target = root
                            .read_link_rel(&rel_path)?
                            .ok_or_else(|| vanished(&rel_path))?;
                        BaselineEntry::Symlink { target }
                    }
                    BaseEntryKind::Special(kind) => {
                        return Err(crate::fs_safe::special_node_error(rel_path.as_str(), kind));
                    }
                };
                entries.insert(rel_path.as_str().to_owned(), recorded);
            }
        }

        root.verify_identity()?;
        let manifest = Self {
            schema_version: SCHEMA_VERSION,
            complete: true,
            scope,
            entries,
        };
        // Fail closed during capture if serialized manifest would exceed `limits.max_manifest_bytes`
        // so `baseline` never produces a manifest that `from_json_bytes` cannot reload.
        manifest.to_json_bytes_bounded(limits.max_manifest_bytes)?;
        Ok(manifest)
    }

    /// Serializes this manifest to deterministic JSON bytes (manual serde, schema v1), enforcing
    /// `max_bytes` incrementally before completion.
    pub fn to_json_bytes_bounded(&self, max_bytes: usize) -> Result<Vec<u8>, GateError> {
        let bytes = self.to_json_bytes_impl(Some(max_bytes))?;
        Ok(bytes)
    }

    /// Serializes this manifest to deterministic JSON bytes (manual serde, schema v1).
    ///
    /// Refuses to serialize a manifest with `schema_version != 1` or `complete != true`.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, GateError> {
        self.to_json_bytes_impl(None)
    }

    fn to_json_bytes_impl(&self, max_bytes: Option<usize>) -> Result<Vec<u8>, GateError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(GateError::ManifestParse(format!(
                "unsupported schema_version {} (expected {SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        if !self.complete {
            return Err(GateError::BaselineIncomplete(
                "refusing to serialize an incomplete baseline manifest".to_owned(),
            ));
        }
        let scope = self.scope.normalized();
        let initial_cap = 256usize
            .saturating_add(self.entries.len().saturating_mul(128))
            .min(max_bytes.unwrap_or(usize::MAX));
        let mut out = String::with_capacity(initial_cap);
        out.push_str("{\n  \"schema_version\": 1,\n  \"complete\": true,\n  \"scope\": {");
        out.push_str("\"include_gitignored\": ");
        out.push_str(bool_str(scope.include_gitignored));
        out.push_str(", \"excluded_dirs\": [");
        for (i, dir) in scope.excluded_dirs.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            push_json_str(&mut out, dir)?;
        }
        out.push_str("], \"worktree_mode\": ");
        out.push_str(bool_str(scope.worktree_mode));
        out.push_str(", \"scope_digest\": \"");
        out.push_str(&encode_hex(&scope.scope_digest()));
        out.push_str("\"},\n  \"entries\": {");
        for (i, (path, entry)) in self.entries.iter().enumerate() {
            out.push_str(if i > 0 { ",\n    " } else { "\n    " });
            push_json_str(&mut out, path)?;
            out.push_str(": ");
            match entry {
                BaselineEntry::File { mode, sha256 } => {
                    out.push_str("{\"kind\": \"file\", \"mode\": \"");
                    out.push_str(&format!("{:04o}", normalize_file_mode(*mode)));
                    out.push_str("\", \"sha256\": \"");
                    out.push_str(&encode_hex(sha256));
                    out.push_str("\"}");
                }
                BaselineEntry::Dir => out.push_str("{\"kind\": \"dir\"}"),
                BaselineEntry::Symlink { target } => {
                    out.push_str("{\"kind\": \"symlink\", \"target_hex\": \"");
                    out.push_str(&encode_hex_bytes(target));
                    out.push_str("\"}");
                }
            }
            if let Some(limit) = max_bytes {
                Limits::check(LimitKind::ManifestBytes, out.len() as u64, limit as u64)?;
            }
        }
        if !self.entries.is_empty() {
            out.push_str("\n  ");
        }
        out.push_str("}\n}\n");
        if let Some(limit) = max_bytes {
            Limits::check(LimitKind::ManifestBytes, out.len() as u64, limit as u64)?;
        }
        Ok(out.into_bytes())
    }

    /// Parses and validates a schema-v1 manifest from JSON bytes (rejects BOM, unknown fields,
    /// `complete != true`, invalid paths, and mismatched `scope_digest`).
    ///
    /// Additional fail-closed checks: input size `<= limits.max_manifest_bytes` (checked before
    /// parsing), duplicate keys at any level, missing fields, non-canonical scope or digests,
    /// entries under top-level `.git` or excluded directories, entry count
    /// `<= limits.max_scan_entries`, and every entry's parent must be recorded as a directory.
    pub fn from_json_bytes(bytes: &[u8], limits: &Limits) -> Result<Self, GateError> {
        Limits::check(
            LimitKind::ManifestBytes,
            bytes.len() as u64,
            limits.max_manifest_bytes as u64,
        )?;
        if bytes.starts_with(UTF8_BOM) {
            return Err(GateError::ManifestParse(
                "UTF-8 byte order mark is not permitted".to_owned(),
            ));
        }
        let StrictJson(root) = serde_json::from_slice::<StrictJson>(bytes)
            .map_err(|e| GateError::ManifestParse(e.to_string()))?;

        let mut top = into_object(root, "manifest")?;
        expect_exact_keys(
            &top,
            &["schema_version", "complete", "scope", "entries"],
            "manifest",
        )?;

        match take(&mut top, "schema_version")? {
            JVal::U64(v) if v == u64::from(SCHEMA_VERSION) => {}
            JVal::U64(v) => {
                return Err(GateError::ManifestParse(format!(
                    "unsupported schema_version {v} (expected {SCHEMA_VERSION})"
                )));
            }
            _ => {
                return Err(GateError::ManifestParse(
                    "schema_version must be an unsigned integer".to_owned(),
                ));
            }
        }
        match take(&mut top, "complete")? {
            JVal::Bool(true) => {}
            JVal::Bool(false) => {
                return Err(GateError::BaselineIncomplete(
                    "manifest is marked complete: false".to_owned(),
                ));
            }
            _ => {
                return Err(GateError::ManifestParse(
                    "complete must be a boolean".to_owned(),
                ));
            }
        }

        let scope = parse_scope(take(&mut top, "scope")?)?;
        let entries = parse_entries(take(&mut top, "entries")?, &scope, limits)?;

        Ok(Self {
            schema_version: SCHEMA_VERSION,
            complete: true,
            scope,
            entries,
        })
    }

    /// Computes a deterministic domain-separated SHA-256 digest of this baseline manifest.
    ///
    /// Binds `schema_version`, `complete`, `scope.scope_digest()`, and every `(path, entry)` in
    /// canonical `BTreeMap` order using length-prefixed framing.
    #[must_use]
    pub fn manifest_sha256(&self) -> [u8; 32] {
        let mut h = HashWriter::new(MANIFEST_DOMAIN);
        h.write_u32(self.schema_version);
        h.write_bool(self.complete);
        h.write_fixed(&self.scope.scope_digest());
        h.write_u64(self.entries.len() as u64);
        for (path, entry) in &self.entries {
            h.write_bytes(path.as_bytes());
            match entry {
                BaselineEntry::File { mode, sha256 } => {
                    h.write_u8(1);
                    h.write_u32(normalize_file_mode(*mode));
                    h.write_fixed(sha256);
                }
                BaselineEntry::Dir => h.write_u8(2),
                BaselineEntry::Symlink { target } => {
                    h.write_u8(3);
                    h.write_bytes(target);
                }
            }
        }
        h.finish()
    }
}

fn vanished(rel_path: &RelPath) -> GateError {
    GateError::SourceUnstable(format!(
        "'{rel_path}' vanished or changed type during baseline capture"
    ))
}

const fn bool_str(v: bool) -> &'static str {
    if v { "true" } else { "false" }
}

fn push_json_str(out: &mut String, s: &str) -> Result<(), GateError> {
    let encoded = serde_json::to_string(s)
        .map_err(|e| GateError::Internal(format!("JSON string encoding failed: {e}")))?;
    out.push_str(&encoded);
    Ok(())
}

fn encode_hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Decodes canonical (lowercase, even-length) hex into bytes.
fn decode_hex_lower(hex: &str) -> Option<Vec<u8>> {
    const fn nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        }
    }
    let raw = hex.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return None;
    }
    raw.as_chunks::<2>()
        .0
        .iter()
        .map(|&[hi, lo]| Some((nibble(hi)? << 4) | nibble(lo)?))
        .collect()
}

/// Decodes a canonical lowercase 64-character SHA-256 hex digest.
fn decode_digest(hex: &str, what: &str) -> Result<[u8; 32], GateError> {
    match decode_hex_32(hex) {
        Some(d) if encode_hex(&d) == hex => Ok(d),
        _ => Err(GateError::ManifestParse(format!(
            "{what} must be 64 lowercase hexadecimal characters"
        ))),
    }
}

fn parse_scope(value: JVal) -> Result<TransferScope, GateError> {
    let mut obj = into_object(value, "scope")?;
    expect_exact_keys(
        &obj,
        &[
            "include_gitignored",
            "excluded_dirs",
            "worktree_mode",
            "scope_digest",
        ],
        "scope",
    )?;
    let include_gitignored =
        into_bool(take(&mut obj, "include_gitignored")?, "include_gitignored")?;
    let worktree_mode = into_bool(take(&mut obj, "worktree_mode")?, "worktree_mode")?;
    let JVal::Arr(items) = take(&mut obj, "excluded_dirs")? else {
        return Err(GateError::ManifestParse(
            "scope.excluded_dirs must be an array".to_owned(),
        ));
    };
    let mut excluded_dirs = Vec::with_capacity(items.len());
    for item in items {
        let JVal::Str(s) = item else {
            return Err(GateError::ManifestParse(
                "scope.excluded_dirs must contain only strings".to_owned(),
            ));
        };
        excluded_dirs.push(s);
    }
    let JVal::Str(digest_hex) = take(&mut obj, "scope_digest")? else {
        return Err(GateError::ManifestParse(
            "scope.scope_digest must be a string".to_owned(),
        ));
    };
    let scope = TransferScope {
        include_gitignored,
        excluded_dirs,
        worktree_mode,
    };
    if scope.normalized() != scope {
        return Err(GateError::ManifestParse(
            "scope.excluded_dirs must be folded, sorted, and deduplicated".to_owned(),
        ));
    }
    let declared = decode_digest(&digest_hex, "scope.scope_digest")?;
    let actual = scope.scope_digest();
    if declared != actual {
        return Err(GateError::ScopeMismatch {
            expected: encode_hex(&actual),
            actual: encode_hex(&declared),
        });
    }
    Ok(scope)
}

fn parse_entries(
    value: JVal,
    scope: &TransferScope,
    limits: &Limits,
) -> Result<BTreeMap<String, BaselineEntry>, GateError> {
    let JVal::Obj(obj) = value else {
        return Err(GateError::ManifestParse(
            "entries must be an object".to_owned(),
        ));
    };
    Limits::check(
        LimitKind::ScanEntries,
        obj.len() as u64,
        limits.max_scan_entries as u64,
    )?;
    let mut entries = BTreeMap::new();
    let mut parents: Vec<RelPath> = Vec::new();
    for (key, raw_entry) in obj {
        let rel_path = RelPath::parse_str(&key, limits)?;
        if rel_path.as_str() != key {
            return Err(GateError::ManifestParse(format!(
                "entry path '{}' is not canonical",
                crate::error::escape_raw_bytes(key.as_bytes())
            )));
        }
        if rel_path.folded_components().next() == Some(".git") {
            return Err(GateError::ManifestParse(format!(
                "entry '{rel_path}' lies inside the host .git boundary"
            )));
        }
        let entry = parse_entry(raw_entry, &rel_path)?;
        if scope.is_path_excluded(&rel_path, entry == BaselineEntry::Dir) {
            return Err(GateError::ManifestParse(format!(
                "entry '{rel_path}' lies outside the declared transfer scope"
            )));
        }
        if let Some(parent) = rel_path.parent() {
            parents.push(parent);
        }
        entries.insert(key, entry);
    }
    for parent in parents {
        if entries.get(parent.as_str()) != Some(&BaselineEntry::Dir) {
            return Err(GateError::ManifestParse(format!(
                "parent '{parent}' of a recorded entry is not recorded as a directory"
            )));
        }
    }
    Ok(entries)
}

fn parse_entry(value: JVal, rel_path: &RelPath) -> Result<BaselineEntry, GateError> {
    let ctx = format!("entry '{rel_path}'");
    let mut obj = into_object(value, &ctx)?;
    let kind = match obj.get("kind") {
        Some(JVal::Str(k)) => k.clone(),
        Some(_) => {
            return Err(GateError::ManifestParse(format!(
                "{ctx}: kind must be a string"
            )));
        }
        None => {
            return Err(GateError::ManifestParse(format!(
                "{ctx}: missing field 'kind'"
            )));
        }
    };
    match kind.as_str() {
        "file" => {
            expect_exact_keys(&obj, &["kind", "mode", "sha256"], &ctx)?;
            let mode = match take(&mut obj, "mode")? {
                JVal::Str(m) if m == "0644" => 0o644,
                JVal::Str(m) if m == "0755" => 0o755,
                _ => {
                    return Err(GateError::ManifestParse(format!(
                        "{ctx}: mode must be \"0644\" or \"0755\""
                    )));
                }
            };
            let JVal::Str(hex) = take(&mut obj, "sha256")? else {
                return Err(GateError::ManifestParse(format!(
                    "{ctx}: sha256 must be a string"
                )));
            };
            let sha256 = decode_digest(&hex, &format!("{ctx}: sha256"))?;
            Ok(BaselineEntry::File { mode, sha256 })
        }
        "dir" => {
            expect_exact_keys(&obj, &["kind"], &ctx)?;
            Ok(BaselineEntry::Dir)
        }
        "symlink" => {
            expect_exact_keys(&obj, &["kind", "target_hex"], &ctx)?;
            let JVal::Str(hex) = take(&mut obj, "target_hex")? else {
                return Err(GateError::ManifestParse(format!(
                    "{ctx}: target_hex must be a string"
                )));
            };
            let target = decode_hex_lower(&hex).ok_or_else(|| {
                GateError::ManifestParse(format!("{ctx}: target_hex must be lowercase hex"))
            })?;
            if target.is_empty() || target.contains(&0) {
                return Err(GateError::ManifestParse(format!(
                    "{ctx}: symlink target must be non-empty and contain no NUL bytes"
                )));
            }
            Ok(BaselineEntry::Symlink { target })
        }
        other => Err(GateError::ManifestParse(format!(
            "{ctx}: unknown kind '{}'",
            crate::error::escape_raw_bytes(other.as_bytes())
        ))),
    }
}

fn into_object(value: JVal, ctx: &str) -> Result<BTreeMap<String, JVal>, GateError> {
    match value {
        JVal::Obj(obj) => Ok(obj),
        _ => Err(GateError::ManifestParse(format!(
            "{ctx} must be a JSON object"
        ))),
    }
}

fn into_bool(value: JVal, field: &str) -> Result<bool, GateError> {
    match value {
        JVal::Bool(b) => Ok(b),
        _ => Err(GateError::ManifestParse(format!(
            "scope.{field} must be a boolean"
        ))),
    }
}

/// Requires the object to contain exactly `keys` (no unknown, no missing fields).
fn expect_exact_keys(
    obj: &BTreeMap<String, JVal>,
    keys: &[&str],
    ctx: &str,
) -> Result<(), GateError> {
    if let Some(unknown) = obj.keys().find(|k| !keys.contains(&k.as_str())) {
        return Err(GateError::ManifestParse(format!(
            "{ctx}: unknown field '{}'",
            crate::error::escape_raw_bytes(unknown.as_bytes())
        )));
    }
    if let Some(missing) = keys.iter().find(|k| !obj.contains_key(**k)) {
        return Err(GateError::ManifestParse(format!(
            "{ctx}: missing field '{missing}'"
        )));
    }
    Ok(())
}

fn take(obj: &mut BTreeMap<String, JVal>, key: &str) -> Result<JVal, GateError> {
    obj.remove(key)
        .ok_or_else(|| GateError::ManifestParse(format!("missing field '{key}'")))
}

/// Minimal JSON value tree produced by the strict duplicate-rejecting deserializer.
#[derive(Debug)]
enum JVal {
    Null,
    Bool(bool),
    U64(u64),
    /// Negative integer or floating-point number (never valid in schema v1).
    OtherNumber,
    Str(String),
    Arr(Vec<JVal>),
    Obj(BTreeMap<String, JVal>),
}

/// Strict JSON value wrapper whose hand-written `Deserialize` rejects duplicate object keys.
struct StrictJson(JVal);

impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor).map(StrictJson)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = JVal;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<JVal, E> {
        Ok(JVal::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<JVal, E> {
        Ok(u64::try_from(v).map_or(JVal::OtherNumber, JVal::U64))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<JVal, E> {
        Ok(JVal::U64(v))
    }

    fn visit_f64<E: de::Error>(self, _v: f64) -> Result<JVal, E> {
        Ok(JVal::OtherNumber)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<JVal, E> {
        Ok(JVal::Str(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<JVal, E> {
        Ok(JVal::Str(v))
    }

    fn visit_unit<E: de::Error>(self) -> Result<JVal, E> {
        Ok(JVal::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<JVal, E> {
        Ok(JVal::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<JVal, A::Error> {
        let mut items = Vec::new();
        while let Some(StrictJson(item)) = seq.next_element::<StrictJson>()? {
            items.push(item);
        }
        Ok(JVal::Arr(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<JVal, A::Error> {
        let mut obj = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            if obj.contains_key(&key) {
                return Err(de::Error::custom(format!(
                    "duplicate key '{}'",
                    crate::error::escape_raw_bytes(key.as_bytes())
                )));
            }
            let StrictJson(value) = map.next_value::<StrictJson>()?;
            obj.insert(key, value);
        }
        Ok(JVal::Obj(obj))
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::process::Command;

    use super::*;
    use crate::types::sha256_bytes;

    fn build_tree() -> tempfile::TempDir {
        let td = tempfile::TempDir::new().unwrap();
        let r = td.path();
        std::fs::create_dir_all(r.join(".git/hooks")).unwrap();
        std::fs::write(r.join(".git/config"), b"[core]\n").unwrap();
        std::fs::create_dir_all(r.join("node_modules/pkg")).unwrap();
        std::fs::write(r.join("node_modules/pkg/index.js"), b"x").unwrap();
        std::fs::create_dir_all(r.join("src/node_modules/inner")).unwrap();
        std::fs::write(r.join("src/node_modules/inner/a.js"), b"a").unwrap();
        std::fs::write(r.join("src/lib.rs"), b"fn main() {}\n").unwrap();
        std::fs::write(r.join("target"), b"regular file named target").unwrap();
        std::fs::write(r.join("run.sh"), b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(r.join("run.sh"), std::fs::Permissions::from_mode(0o750)).unwrap();
        std::fs::create_dir(r.join("empty")).unwrap();
        symlink("src/lib.rs", r.join("link")).unwrap();
        td
    }

    fn capture(td: &tempfile::TempDir, scope: TransferScope) -> BaselineManifest {
        let sd = SafeDir::open_root(td.path()).unwrap();
        BaselineManifest::capture(&sd, scope, &Limits::default()).unwrap()
    }

    #[test]
    fn capture_respects_git_boundary_and_scope() {
        let td = build_tree();
        let m = capture(&td, TransferScope::default());
        assert_eq!(m.schema_version, 1);
        assert!(m.complete);
        let keys: Vec<&str> = m.entries.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            vec!["empty", "link", "run.sh", "src", "src/lib.rs", "target"]
        );
        assert_eq!(
            m.entries["src/lib.rs"],
            BaselineEntry::File {
                mode: 0o644,
                sha256: sha256_bytes(b"fn main() {}\n")
            }
        );
        assert_eq!(
            m.entries["run.sh"],
            BaselineEntry::File {
                mode: 0o755,
                sha256: sha256_bytes(b"#!/bin/sh\n")
            }
        );
        assert_eq!(m.entries["src"], BaselineEntry::Dir);
        assert_eq!(
            m.entries["link"],
            BaselineEntry::Symlink {
                target: b"src/lib.rs".to_vec()
            }
        );
        assert!(matches!(m.entries["target"], BaselineEntry::File { .. }));
        assert_eq!(
            m.entries["run.sh"].to_expectation(),
            BaseExpectation::MustMatchFile {
                sha256: sha256_bytes(b"#!/bin/sh\n"),
                mode: 0o755
            }
        );
    }

    #[test]
    fn capture_include_gitignored_keeps_excluded_dirs_but_never_git() {
        let td = build_tree();
        let scope = TransferScope {
            include_gitignored: true,
            ..TransferScope::default()
        };
        let m = capture(&td, scope);
        assert!(m.entries.contains_key("node_modules/pkg/index.js"));
        assert!(m.entries.contains_key("src/node_modules/inner/a.js"));
        assert!(!m.entries.keys().any(|k| k.starts_with(".git")));
        assert!(m.scope.include_gitignored);
    }

    #[test]
    fn capture_skips_top_level_git_file_and_symlink_but_not_nested() {
        let td = tempfile::TempDir::new().unwrap();
        std::fs::write(td.path().join(".git"), b"gitdir: /elsewhere\n").unwrap();
        std::fs::create_dir(td.path().join("sub")).unwrap();
        std::fs::write(td.path().join("sub/.gitkeep"), b"").unwrap();
        let m = capture(&td, TransferScope::default());
        assert_eq!(
            m.entries.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["sub", "sub/.gitkeep"]
        );

        let td2 = tempfile::TempDir::new().unwrap();
        symlink("/etc", td2.path().join(".git")).unwrap();
        let m2 = capture(&td2, TransferScope::default());
        assert!(m2.entries.is_empty());
    }

    #[test]
    fn capture_rejects_invalid_host_filename_in_scope() {
        let td = build_tree();
        std::fs::write(td.path().join("src/bad\\name"), b"x").unwrap();
        let sd = SafeDir::open_root(td.path()).unwrap();
        let err = BaselineManifest::capture(&sd, TransferScope::default(), &Limits::default())
            .unwrap_err();
        assert!(matches!(err, GateError::InvalidPath { .. }), "{err:?}");
    }

    #[test]
    fn capture_ignores_invalid_names_inside_excluded_dirs() {
        let td = build_tree();
        std::fs::write(td.path().join("node_modules/bad\\name"), b"x").unwrap();
        let m = capture(&td, TransferScope::default());
        assert!(!m.entries.keys().any(|k| k.starts_with("node_modules")));
    }

    #[test]
    fn capture_rejects_fifo_without_hanging() {
        let td = build_tree();
        let status = Command::new("mkfifo")
            .arg(td.path().join("src/pipe"))
            .status()
            .unwrap();
        assert!(status.success());
        let (tx, rx) = std::sync::mpsc::channel();
        let path = td.path().to_path_buf();
        std::thread::spawn(move || {
            let sd = SafeDir::open_root(&path).unwrap();
            let res = BaselineManifest::capture(&sd, TransferScope::default(), &Limits::default());
            let _ = tx.send(res.map(|_| ()).map_err(|e| e.to_string()));
        });
        let res = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("capture hung on a FIFO");
        let msg = res.unwrap_err();
        assert!(msg.contains("special filesystem node"), "{msg}");
    }

    #[test]
    fn capture_enforces_limits() {
        let td = build_tree();
        let sd = SafeDir::open_root(td.path()).unwrap();
        let limits = Limits {
            max_scan_entries: 5,
            ..Limits::default()
        };
        let err = BaselineManifest::capture(&sd, TransferScope::default(), &limits).unwrap_err();
        assert!(
            matches!(
                err,
                GateError::LimitExceeded {
                    kind: LimitKind::ScanEntries,
                    limit: 5,
                    ..
                }
            ),
            "{err:?}"
        );

        let limits = Limits {
            max_file_bytes: 4,
            ..Limits::default()
        };
        let err = BaselineManifest::capture(&sd, TransferScope::default(), &limits).unwrap_err();
        assert!(
            matches!(
                err,
                GateError::LimitExceeded {
                    kind: LimitKind::FileBytes,
                    ..
                }
            ),
            "{err:?}"
        );

        std::fs::create_dir_all(td.path().join("d1/d2/d3")).unwrap();
        let limits = Limits {
            max_depth: 2,
            ..Limits::default()
        };
        let err = BaselineManifest::capture(&sd, TransferScope::default(), &limits).unwrap_err();
        assert!(
            matches!(
                err,
                GateError::LimitExceeded {
                    kind: LimitKind::PathDepth,
                    limit: 2,
                    observed: 3
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn json_round_trip_and_determinism() {
        let td = build_tree();
        let m = capture(&td, TransferScope::default());
        let json = m.to_json_bytes().unwrap();
        assert_eq!(json, m.to_json_bytes().unwrap());
        let parsed = BaselineManifest::from_json_bytes(&json, &Limits::default()).unwrap();
        assert_eq!(parsed, m);
        assert_eq!(parsed.to_json_bytes().unwrap(), json);
        assert_eq!(parsed.manifest_sha256(), m.manifest_sha256());
        // The output is valid JSON for any standard parser.
        let v: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(v["entries"]["run.sh"]["mode"], "0755");
        assert_eq!(v["entries"]["link"]["target_hex"], "7372632f6c69622e7273");
    }

    #[test]
    fn json_round_trip_non_utf8_symlink_target_and_empty() {
        use std::os::unix::ffi::OsStrExt as _;
        let td = tempfile::TempDir::new().unwrap();
        symlink(
            std::ffi::OsStr::from_bytes(b"\xff\xfe\x80target"),
            td.path().join("weird"),
        )
        .unwrap();
        let m = capture(&td, TransferScope::default());
        let parsed =
            BaselineManifest::from_json_bytes(&m.to_json_bytes().unwrap(), &Limits::default())
                .unwrap();
        assert_eq!(
            parsed.entries["weird"],
            BaselineEntry::Symlink {
                target: b"\xff\xfe\x80target".to_vec()
            }
        );

        let empty = capture(&tempfile::TempDir::new().unwrap(), TransferScope::default());
        let parsed =
            BaselineManifest::from_json_bytes(&empty.to_json_bytes().unwrap(), &Limits::default())
                .unwrap();
        assert_eq!(parsed, empty);
    }

    #[test]
    fn manifest_sha256_binds_content_and_scope() {
        let td = build_tree();
        let m = capture(&td, TransferScope::default());
        let base = m.manifest_sha256();
        assert_eq!(
            base,
            capture(&td, TransferScope::default()).manifest_sha256()
        );
        assert_ne!(base, [0u8; 32]);

        let mut changed = m.clone();
        changed.entries.insert(
            "src/lib.rs".to_owned(),
            BaselineEntry::File {
                mode: 0o755,
                sha256: sha256_bytes(b"fn main() {}\n"),
            },
        );
        assert_ne!(changed.manifest_sha256(), base);

        let mut scoped = m.clone();
        scoped.scope.include_gitignored = true;
        assert_ne!(scoped.manifest_sha256(), base);

        let mut removed = m;
        removed.entries.remove("empty");
        assert_ne!(removed.manifest_sha256(), base);
    }

    fn sample_json() -> String {
        let td = build_tree();
        String::from_utf8(
            capture(&td, TransferScope::default())
                .to_json_bytes()
                .unwrap(),
        )
        .unwrap()
    }

    fn parse(s: &str) -> Result<BaselineManifest, GateError> {
        BaselineManifest::from_json_bytes(s.as_bytes(), &Limits::default())
    }

    #[test]
    fn rejects_bom() {
        let mut bytes = UTF8_BOM.to_vec();
        bytes.extend_from_slice(sample_json().as_bytes());
        let err = BaselineManifest::from_json_bytes(&bytes, &Limits::default()).unwrap_err();
        assert!(matches!(err, GateError::ManifestParse(_)), "{err:?}");
    }

    #[test]
    fn rejects_oversized_before_parsing() {
        let json = sample_json();
        let limits = Limits {
            max_manifest_bytes: 16,
            ..Limits::default()
        };
        let err = BaselineManifest::from_json_bytes(json.as_bytes(), &limits).unwrap_err();
        assert!(
            matches!(
                err,
                GateError::LimitExceeded {
                    kind: LimitKind::ManifestBytes,
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn rejects_unknown_fields_at_every_level() {
        let json = sample_json();
        let top = json.replacen(
            "\"complete\": true,",
            "\"complete\": true, \"extra\": 1,",
            1,
        );
        assert!(matches!(parse(&top), Err(GateError::ManifestParse(_))));
        let scope = json.replacen("\"worktree_mode\"", "\"bogus\": 0, \"worktree_mode\"", 1);
        assert!(matches!(parse(&scope), Err(GateError::ManifestParse(_))));
        let entry = json.replacen("{\"kind\": \"dir\"}", "{\"kind\": \"dir\", \"x\": 1}", 1);
        assert!(matches!(parse(&entry), Err(GateError::ManifestParse(_))));
    }

    #[test]
    fn rejects_duplicate_keys() {
        let json = sample_json();
        let dup_top = json.replacen(
            "\"complete\": true,",
            "\"complete\": true, \"complete\": true,",
            1,
        );
        let err = parse(&dup_top).unwrap_err();
        assert!(
            matches!(&err, GateError::ManifestParse(m) if m.contains("duplicate")),
            "{err:?}"
        );
        let dup_entry = json.replacen(
            "\"empty\": {\"kind\": \"dir\"}",
            "\"empty\": {\"kind\": \"dir\"},\n    \"empty\": {\"kind\": \"dir\"}",
            1,
        );
        assert_ne!(dup_entry, json);
        assert!(matches!(
            parse(&dup_entry),
            Err(GateError::ManifestParse(_))
        ));
    }

    #[test]
    fn rejects_incomplete_and_wrong_schema() {
        let json = sample_json();
        let incomplete = json.replacen("\"complete\": true", "\"complete\": false", 1);
        assert!(matches!(
            parse(&incomplete),
            Err(GateError::BaselineIncomplete(_))
        ));
        let v2 = json.replacen("\"schema_version\": 1", "\"schema_version\": 2", 1);
        assert!(matches!(parse(&v2), Err(GateError::ManifestParse(_))));
        let missing = json.replacen("\"complete\": true,", "", 1);
        assert!(matches!(parse(&missing), Err(GateError::ManifestParse(_))));
        let mut m = capture(&build_tree(), TransferScope::default());
        m.complete = false;
        assert!(matches!(
            m.to_json_bytes(),
            Err(GateError::BaselineIncomplete(_))
        ));
    }

    #[test]
    fn rejects_tampered_scope_digest_and_scope() {
        let json = sample_json();
        let digest = encode_hex(&TransferScope::default().scope_digest());
        let tampered = json.replacen(&digest, &"0".repeat(64), 1);
        assert!(matches!(
            parse(&tampered),
            Err(GateError::ScopeMismatch { .. })
        ));
        // Changing the scope without updating the digest is a mismatch as well.
        let widened = json.replacen(
            "\"include_gitignored\": false",
            "\"include_gitignored\": true",
            1,
        );
        assert!(matches!(
            parse(&widened),
            Err(GateError::ScopeMismatch { .. })
        ));
        let bad_hex = json.replacen(&digest, "zz", 1);
        assert!(matches!(parse(&bad_hex), Err(GateError::ManifestParse(_))));
        let upper = json.replacen(&digest, &digest.to_uppercase(), 1);
        assert!(matches!(parse(&upper), Err(GateError::ManifestParse(_))));
    }

    #[test]
    fn rejects_invalid_entries() {
        let json = sample_json();
        let traversal = json.replacen("\"empty\":", "\"../escape\":", 1);
        assert!(matches!(
            parse(&traversal),
            Err(GateError::InvalidPath { .. })
        ));
        let git = json.replacen("\"empty\":", "\".git\":", 1);
        assert!(matches!(parse(&git), Err(GateError::ManifestParse(_))));
        let excluded = json.replacen("\"empty\":", "\"node_modules\":", 1);
        assert!(matches!(parse(&excluded), Err(GateError::ManifestParse(_))));
        let orphan = json.replacen("\"empty\":", "\"nodir/child\":", 1);
        assert!(matches!(parse(&orphan), Err(GateError::ManifestParse(_))));
        let bad_mode = json.replacen("\"mode\": \"0755\"", "\"mode\": \"0777\"", 1);
        assert!(matches!(parse(&bad_mode), Err(GateError::ManifestParse(_))));
        let bad_kind = json.replacen("{\"kind\": \"dir\"}", "{\"kind\": \"fifo\"}", 1);
        assert!(matches!(parse(&bad_kind), Err(GateError::ManifestParse(_))));
        let bad_target = json.replacen("7372632f6c69622e7273", "7g", 1);
        assert!(matches!(
            parse(&bad_target),
            Err(GateError::ManifestParse(_))
        ));
        let bad_sha = json.replacen("\"sha256\": \"", "\"sha256\": \"0", 1);
        assert!(matches!(parse(&bad_sha), Err(GateError::ManifestParse(_))));
        let trailing = format!("{json} []");
        assert!(matches!(parse(&trailing), Err(GateError::ManifestParse(_))));
    }

    #[test]
    fn host_fs_snapshot_implements_base_snapshot() {
        let td = build_tree();
        let snap = HostFsSnapshot::open(td.path(), Limits::default()).unwrap();
        let limits = Limits::default();
        let lib = RelPath::parse_str("src/lib.rs", &limits).unwrap();
        assert_eq!(snap.lstat(&lib).unwrap().unwrap().kind, BaseEntryKind::File);
        let f = snap.read_file_nofollow(&lib, u64::MAX).unwrap().unwrap();
        assert_eq!(f.bytes, b"fn main() {}\n");
        let link = RelPath::parse_str("link", &limits).unwrap();
        assert!(matches!(
            snap.read_file_nofollow(&link, 1024),
            Err(GateError::SymlinkTraversal(_))
        ));
        assert_eq!(snap.read_link(&link).unwrap().unwrap(), b"src/lib.rs");
        let names: Vec<Vec<u8>> = snap
            .list_dir(&DirTarget::Root)
            .unwrap()
            .into_iter()
            .map(|e| e.name.0)
            .collect();
        assert_eq!(names.first().map(Vec::as_slice), Some(b".git".as_slice()));
        assert_eq!(snap.safe_dir().dev(), snap.safe_dir().dev());
        assert_eq!(snap.limits(), &limits);
    }
}
