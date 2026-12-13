//! Directory-to-directory delta adapter (`--from` / `--to`, optional `--worktree` and baseline).
//!
//! The sandbox tree is scanned iteratively through FD-relative [`SafeDir`] primitives (never
//! following symlinks, never opening FIFOs, sockets, or device nodes) and compared against the
//! host workspace ([`BaseSnapshot`]) and, when supplied, a trusted pre-session
//! [`BaselineManifest`]:
//!
//! - **Three-way sync** (`baseline = Some(_)`): `B == S` is a no-op (concurrent host edits are
//!   preserved), `H == S` is a no-op, and every emitted operation carries a [`BaseExpectation`]
//!   bound to the baseline so Phase-1 drift detection rejects silent overwrites or deletes.
//! - **Two-way quickstart** (`baseline = None`): every sandbox entry is compared directly
//!   against the host. Destructive delete detection is rejected fail-closed.
//!
//! Sandbox entries whose names fail canonical path validation are never traversed or read;
//! they are emitted with their raw path bytes so the virtual tree reports `PS-PATH-INVALID`
//! cumulatively alongside every other finding of the same delta.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::error::{GateError, LimitKind};
use crate::fs_safe::SafeDir;
use crate::snapshot::{BaselineEntry, BaselineManifest};
use crate::types::{
    BaseEntryKind, BaseExpectation, BaseFile, BaseSnapshot, ChangeSet, ContentSource, DeltaOp,
    DirEntryMeta, DirTarget, InodeRef, Limits, RawPath, RelPath, SourceKind, SyncMode,
    TransferScope, encode_hex, normalize_file_mode, sha256_bytes,
};

/// Maximum number of bytes inspected when verifying a top-level `git worktree` `.git` file.
const WORKTREE_GITFILE_MAX_BYTES: u64 = 4096;

/// Required prefix of a `git worktree` boundary file.
const WORKTREE_GITFILE_PREFIX: &[u8] = b"gitdir: ";

/// SUID, SGID, and sticky permission bits.
const SPECIAL_MODE_BITS: u32 = 0o7000;

/// Configuration options for [`from_directory_delta`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirDeltaOptions {
    /// Host-defined transfer scope (identical across baseline, delta, and apply).
    pub scope: TransferScope,
    /// Emit `DeltaOp::Delete` for paths present in the baseline within the scope and missing
    /// from the sandbox.
    ///
    /// When `true`, a complete [`BaselineManifest`] is required (fail-closed otherwise).
    pub detect_deletes: bool,
}

/// Scans `sandbox_root` safely via FD-relative traversal and computes a canonical [`ChangeSet`].
///
/// # Behavior
///
/// - With `baseline = Some(b)`, `b` must have `schema_version == 1`, `complete == true`, and a
///   scope digest identical to `opts.scope`; the delta is produced in [`SyncMode::ThreeWay`].
/// - With `baseline = None`, the delta is produced in [`SyncMode::TwoWayNoBaseline`] and
///   `opts.detect_deletes == true` fails closed with [`GateError::BaselineRequired`].
/// - Directories excluded by `opts.scope` are never descended into (regular files sharing an
///   excluded directory name are kept). A top-level `.git` is skipped only when
///   `opts.scope.worktree_mode` is set and the entry is a regular file starting with
///   `gitdir: `; every other `.git` entry is included so policy quarantines or rejects it.
/// - Every regular file with `st_nlink > 1` is counted into [`ChangeSet::hardlink_counts`]
///   (including unchanged files), and every emitted [`DeltaOp::UpsertFile`] for a valid path
///   carries its source [`InodeRef`].
/// - Under three-way sync, a baseline entry replaced by a different sandbox entry kind is
///   deleted explicitly (bound to the baseline) before the replacement is created.
/// - Operations are emitted in canonical order: deletes (deepest first, files before
///   directories, reverse byte order), then directory creations (shallowest first, byte
///   order), then file writes, mode changes, symlinks, and special nodes (byte order).
///
/// # Errors
///
/// Returns [`GateError::LimitExceeded`] when `max_scan_entries`, `max_depth`,
/// `max_file_bytes`, `max_total_delta_bytes`, or `max_delta_ops` is exceeded,
/// [`GateError::SourceUnstable`] when the sandbox changes during the scan, and any
/// baseline-validation or I/O error described above.
pub fn from_directory_delta(
    sandbox_root: &Path,
    base: &dyn BaseSnapshot,
    baseline: Option<&BaselineManifest>,
    opts: &DirDeltaOptions,
    limits: &Limits,
) -> Result<ChangeSet, GateError> {
    let scope = opts.scope.normalized();
    let sync_mode = validate_baseline(baseline, &scope, opts.detect_deletes)?;

    let sandbox = SafeDir::open_root(sandbox_root)?;
    sandbox.verify_identity()?;

    let mut scan = Scan {
        sandbox: &sandbox,
        base,
        baseline,
        scope: &scope,
        limits,
        deletes: Vec::new(),
        create_dirs: Vec::new(),
        others: Vec::new(),
        hardlink_counts: BTreeMap::new(),
        total_delta_bytes: 0,
        scanned: 0,
        sandbox_kinds: BTreeMap::new(),
        replaced: BTreeSet::new(),
        host: HostIndex::new(base, limits),
        baseline_folded: fold_baseline(baseline),
        aliased: BTreeSet::new(),
    };
    scan.walk()?;
    if let Some(b) = baseline {
        scan.collect_deletes(b, opts.detect_deletes)?;
    }

    sandbox.verify_identity()?;

    let scanned = scan.scanned;
    let hardlink_counts = std::mem::take(&mut scan.hardlink_counts);
    let ops = scan.into_ordered_ops()?;
    Ok(ChangeSet {
        source: SourceKind::DirectoryDelta,
        sync_mode,
        scope,
        ops,
        hardlink_counts,
        scan_entries_observed: scanned,
    })
}

/// Validates the optional baseline against the requested scope and determines the sync mode.
fn validate_baseline(
    baseline: Option<&BaselineManifest>,
    scope: &TransferScope,
    detect_deletes: bool,
) -> Result<SyncMode, GateError> {
    let Some(b) = baseline else {
        if detect_deletes {
            return Err(GateError::BaselineRequired(
                "detect_deletes requires a complete BaselineManifest".to_owned(),
            ));
        }
        return Ok(SyncMode::TwoWayNoBaseline);
    };
    if b.schema_version != 1 {
        return Err(GateError::ManifestParse(format!(
            "unsupported baseline schema_version {} (expected 1)",
            b.schema_version
        )));
    }
    if !b.complete {
        return Err(GateError::BaselineIncomplete(
            "baseline manifest is not marked complete".to_owned(),
        ));
    }
    let expected = scope.scope_digest();
    let actual = b.scope.scope_digest();
    if expected != actual {
        return Err(GateError::ScopeMismatch {
            expected: encode_hex(&expected),
            actual: encode_hex(&actual),
        });
    }
    Ok(SyncMode::ThreeWay {
        baseline_sha256: b.manifest_sha256(),
    })
}

/// Kind of a validated entry observed in the sandbox tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SandboxKind {
    File,
    Dir,
    Symlink,
    Special,
}

impl SandboxKind {
    /// Returns `true` if a baseline entry records the same entry kind.
    const fn matches_baseline(self, entry: &BaselineEntry) -> bool {
        matches!(
            (self, entry),
            (Self::File, BaselineEntry::File { .. })
                | (Self::Dir, BaselineEntry::Dir)
                | (Self::Symlink, BaselineEntry::Symlink { .. })
        )
    }
}

/// Observed host (`H`) state for a single path.
#[derive(Debug, Clone, PartialEq, Eq)]
enum HostState {
    /// Nothing exists at the path (`ENOENT` / `ENOTDIR`).
    Absent,
    /// Regular file with digest and raw mode bits.
    File { sha256: [u8; 32], mode: u32 },
    /// Regular file known to differ from the sandbox (length mismatch or over budget); its
    /// content was not read.
    FileDiffers,
    /// Directory.
    Dir,
    /// Symlink with its raw target bytes (`None` if it vanished during `readlink`).
    Symlink(Option<Vec<u8>>),
    /// Special filesystem node.
    Special,
    /// A host parent component is a symlink; the operation is still emitted so the virtual
    /// tree reports the symlink chain.
    Blocked,
}

/// Exact-spelling state of a path on the host, derived from raw directory listings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Exact {
    /// Every component exists on the host with byte-identical spelling; carries the leaf kind.
    Present(BaseEntryKind),
    /// No host entry exists at the byte-exact spelling (`ENOENT` / `ENOTDIR` semantics).
    Absent,
    /// A host ancestor is a symlink (or cannot be listed without following one).
    Blocked,
}

/// Result of resolving a path against raw host directory listings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Spelling {
    /// Byte length of the fold-key prefix ending at the shallowest component that
    /// case/Unicode-folds onto a differently spelled host entry, if any.
    alias: Option<usize>,
    /// Byte-exact host state.
    exact: Exact,
}

/// Cached raw listing of one host directory, indexed by exact and folded name.
struct HostListing {
    /// Raw entry name -> entry kind.
    exact: BTreeMap<Vec<u8>, BaseEntryKind>,
    /// Folded entry name -> raw spellings carrying that fold.
    by_fold: BTreeMap<String, Vec<Vec<u8>>>,
}

impl HostListing {
    fn new(entries: Vec<DirEntryMeta>) -> Self {
        let mut exact = BTreeMap::new();
        let mut by_fold: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
        for entry in entries {
            let raw = entry.name.as_bytes().to_vec();
            let folded = entry.fold_name.or_else(|| {
                std::str::from_utf8(&raw)
                    .ok()
                    .map(crate::path::normalize::fold_component)
            });
            if let Some(f) = folded {
                by_fold.entry(f).or_default().push(raw.clone());
            }
            exact.insert(raw, entry.kind);
        }
        Self { exact, by_fold }
    }

    /// Returns `true` if a host entry folds to `fold` under a spelling other than `name`.
    fn has_alias(&self, fold: &str, name: &str) -> bool {
        self.by_fold
            .get(fold)
            .is_some_and(|raws| raws.iter().any(|raw| raw.as_slice() != name.as_bytes()))
    }
}

/// Spelling-exact view of the host workspace.
///
/// A case-insensitive (APFS/NTFS) or normalization-insensitive host `lstat("README.txt")`
/// happily returns the metadata of `Readme.txt`. Every host probe of this adapter therefore
/// first verifies the byte-exact spelling of every component against raw directory listings.
/// Only directories that exist on the host as real directories are ever listed, so the cache
/// is bounded by the trusted host tree rather than by untrusted sandbox input.
struct HostIndex<'a> {
    base: &'a dyn BaseSnapshot,
    limits: &'a Limits,
    /// Canonical directory path (`""` = root) -> listing (`None` = blocked by a symlink).
    listings: BTreeMap<String, Option<HostListing>>,
    /// Total number of host entries retained across all cached listings, bounded by
    /// `max_scan_entries` so the cache never grows without limit on a huge host tree.
    total_entries_cached: usize,
}

impl<'a> HostIndex<'a> {
    fn new(base: &'a dyn BaseSnapshot, limits: &'a Limits) -> Self {
        Self {
            base,
            limits,
            listings: BTreeMap::new(),
            total_entries_cached: 0,
        }
    }

    /// Returns the cached listing of the host directory `dir` (`""` = root).
    ///
    /// Fails closed with [`GateError::LimitExceeded`] (`ScanEntries`) once the cumulative
    /// number of cached host entries exceeds `max_scan_entries`.
    fn listing(&mut self, dir: &str) -> Result<Option<&HostListing>, GateError> {
        if !self.listings.contains_key(dir) {
            let target = if dir.is_empty() {
                DirTarget::Root
            } else {
                DirTarget::Subdir(RelPath::parse_str(dir, self.limits)?)
            };
            let listing = match self.base.list_dir(&target) {
                Ok(entries) => {
                    self.total_entries_cached =
                        self.total_entries_cached.saturating_add(entries.len());
                    Limits::check(
                        LimitKind::ScanEntries,
                        self.total_entries_cached as u64,
                        self.limits.max_scan_entries as u64,
                    )?;
                    Some(HostListing::new(entries))
                }
                Err(GateError::SymlinkTraversal(_)) => None,
                Err(other) => return Err(other),
            };
            self.listings.insert(dir.to_owned(), listing);
        }
        Ok(self.listings.get(dir).and_then(Option::as_ref))
    }

    /// Resolves `rel` component by component against raw host listings, reporting both
    /// the shallowest spelling alias and the byte-exact host state.
    fn resolve(&mut self, rel: &RelPath) -> Result<Spelling, GateError> {
        let path = rel.as_str();
        let mut alias = None;
        let mut start = 0usize;
        let mut fold_end = 0usize;
        for (idx, (comp, fold)) in rel.components().zip(rel.folded_components()).enumerate() {
            let parent = path.get(..start.saturating_sub(1)).unwrap_or("");
            let end = start.saturating_add(comp.len());
            fold_end = fold_end
                .saturating_add(usize::from(idx > 0))
                .saturating_add(fold.len());
            let Some(listing) = self.listing(parent)? else {
                return Ok(Spelling {
                    alias,
                    exact: Exact::Blocked,
                });
            };
            if alias.is_none() && listing.has_alias(fold, comp) {
                alias = Some(fold_end);
            }
            let kind = listing.exact.get(comp.as_bytes()).copied();
            let exact = match kind {
                None => Exact::Absent,
                Some(kind) if end >= path.len() => Exact::Present(kind),
                Some(BaseEntryKind::Dir) => {
                    start = end.saturating_add(1);
                    continue;
                }
                Some(BaseEntryKind::Symlink) => Exact::Blocked,
                Some(BaseEntryKind::File | BaseEntryKind::Special(_)) => Exact::Absent,
            };
            return Ok(Spelling { alias, exact });
        }
        Ok(Spelling {
            alias,
            exact: Exact::Absent,
        })
    }
}

/// Maps every baseline path's fold key to its canonical spellings.
fn fold_baseline(baseline: Option<&BaselineManifest>) -> BTreeMap<String, Vec<&str>> {
    let mut out: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    if let Some(b) = baseline {
        for key in b.entries.keys() {
            out.entry(crate::path::normalize::fold_path(key))
                .or_default()
                .push(key.as_str());
        }
    }
    out
}

/// Returns the fold-key prefix length ending at the shallowest component of `rel` whose
/// canonical prefix folds onto a differently spelled baseline entry, if any.
fn baseline_alias_len(folded: &BTreeMap<String, Vec<&str>>, rel: &RelPath) -> Option<usize> {
    if folded.is_empty() {
        return None;
    }
    let (path, fold_key) = (rel.as_str(), rel.fold_key());
    let (mut c_end, mut f_end) = (0usize, 0usize);
    for (idx, (comp, fold)) in rel.components().zip(rel.folded_components()).enumerate() {
        let sep = usize::from(idx > 0);
        c_end = c_end.saturating_add(sep).saturating_add(comp.len());
        f_end = f_end.saturating_add(sep).saturating_add(fold.len());
        let (Some(c), Some(f)) = (path.get(..c_end), fold_key.get(..f_end)) else {
            return None;
        };
        if folded
            .get(f)
            .is_some_and(|spellings| spellings.iter().any(|b| *b != c))
        {
            return Some(f_end);
        }
    }
    None
}

/// Returns `true` if `fold` itself or any of its proper ancestors is in `aliased`.
fn fold_or_ancestor_aliased(aliased: &BTreeSet<String>, fold: &str) -> bool {
    if aliased.is_empty() {
        return false;
    }
    fold.bytes()
        .enumerate()
        .filter(|&(_, b)| b == b'/')
        .any(|(i, _)| fold.get(..i).is_some_and(|p| aliased.contains(p)))
        || aliased.contains(fold)
}

/// A planned deletion collected during the baseline comparison pass.
struct PlannedDelete {
    path: RelPath,
    expected: BaseExpectation,
    is_dir: bool,
}

/// Mutable state of a single directory-delta scan.
struct Scan<'a> {
    sandbox: &'a SafeDir,
    base: &'a dyn BaseSnapshot,
    baseline: Option<&'a BaselineManifest>,
    scope: &'a TransferScope,
    limits: &'a Limits,
    deletes: Vec<PlannedDelete>,
    create_dirs: Vec<RawPath>,
    others: Vec<DeltaOp>,
    hardlink_counts: BTreeMap<(u64, u64), u64>,
    total_delta_bytes: u64,
    scanned: usize,
    /// Canonical sandbox path -> kind for every validated (non-skipped) sandbox entry.
    sandbox_kinds: BTreeMap<String, SandboxKind>,
    /// Baseline paths whose host entry must be deleted before the sandbox replacement
    /// (explicit type change relative to the baseline). Such deletes are always emitted, even
    /// if the host entry is already gone, so Phase 1 reports the `H != B` conflict.
    replaced: BTreeSet<String>,
    /// Spelling-exact host view (case/normalization-insensitive filesystems).
    host: HostIndex<'a>,
    /// Baseline fold key -> canonical baseline spellings.
    baseline_folded: BTreeMap<String, Vec<&'a str>>,
    /// Fold keys of sandbox entries that alias a differently spelled baseline or host entry;
    /// baseline entries at (or beneath) these folds are never pruned.
    aliased: BTreeSet<String>,
}

impl Scan<'_> {
    // ----- traversal ------------------------------------------------------------------------

    /// Iteratively walks the sandbox tree with an explicit stack (no recursion).
    fn walk(&mut self) -> Result<(), GateError> {
        // Stack of (directory, depth of that directory). The root has depth 0.
        let mut stack: Vec<(DirTarget, usize)> = vec![(DirTarget::Root, 0)];
        while let Some((dir, dir_depth)) = stack.pop() {
            let listing = self.list(&dir)?;
            for entry in listing {
                if let Some(subdir) = self.visit(&dir, dir_depth, &entry)? {
                    stack.push((DirTarget::Subdir(subdir), dir_depth.saturating_add(1)));
                }
            }
        }
        Ok(())
    }

    /// Lists a sandbox directory within the remaining scan-entry budget.
    fn list(&mut self, dir: &DirTarget) -> Result<Vec<DirEntryMeta>, GateError> {
        let max = self.limits.max_scan_entries;
        let remaining = max.saturating_sub(self.scanned);
        let scanned = self.scanned;
        let listing = self
            .sandbox
            .list_dir_rel(dir, remaining)
            .map_err(|err| match err {
                GateError::LimitExceeded {
                    kind: LimitKind::ScanEntries,
                    observed,
                    ..
                } => GateError::LimitExceeded {
                    kind: LimitKind::ScanEntries,
                    limit: max as u64,
                    observed: (scanned as u64).saturating_add(observed),
                },
                other => other,
            })?;
        self.scanned = self.scanned.saturating_add(listing.len());
        Ok(listing)
    }

    /// Visits one directory entry. Returns the validated path of a subdirectory to descend into.
    fn visit(
        &mut self,
        dir: &DirTarget,
        dir_depth: usize,
        entry: &DirEntryMeta,
    ) -> Result<Option<RelPath>, GateError> {
        let depth = dir_depth.saturating_add(1);
        Limits::check(
            LimitKind::PathDepth,
            depth as u64,
            self.limits.max_depth as u64,
        )?;
        let folded = entry.fold_name.as_deref();

        // TransferScope: never descend into excluded directories (regular files are kept).
        if entry.kind == BaseEntryKind::Dir
            && let Some(f) = folded.filter(|f| self.scope.is_excluded_dir_component(f))
        {
            self.mark_excluded_dir_alias(dir, f);
            return Ok(None);
        }

        let raw = join_raw(dir, &entry.name);
        let rel = match RelPath::parse(&raw, self.limits) {
            Ok(rel) => rel,
            Err(GateError::InvalidPath { .. }) => {
                self.emit_invalid(raw, entry.kind)?;
                return Ok(None);
            }
            Err(other) => return Err(other),
        };

        // `--worktree`: skip only a verified top-level regular `.git` boundary file.
        if *dir == DirTarget::Root
            && self.scope.worktree_mode
            && folded == Some(".git")
            && entry.kind == BaseEntryKind::File
            && self.is_worktree_gitfile(&rel)?
        {
            return Ok(None);
        }

        match entry.kind {
            BaseEntryKind::Dir => {
                self.sandbox_kinds
                    .insert(rel.as_str().to_owned(), SandboxKind::Dir);
                self.decide_dir(&rel)?;
                Ok(Some(rel))
            }
            BaseEntryKind::File => {
                let file = self
                    .sandbox
                    .read_file_verified(&rel, self.limits.max_file_bytes)?
                    .ok_or_else(|| vanished(&rel))?;
                if file.meta.nlink > 1 {
                    let slot = self
                        .hardlink_counts
                        .entry((file.meta.dev, file.meta.ino))
                        .or_insert(0);
                    *slot = slot.saturating_add(1);
                }
                self.sandbox_kinds
                    .insert(rel.as_str().to_owned(), SandboxKind::File);
                self.decide_file(&rel, file)?;
                Ok(None)
            }
            BaseEntryKind::Symlink => {
                let target = self
                    .sandbox
                    .read_link_rel(&rel)?
                    .ok_or_else(|| vanished(&rel))?;
                self.sandbox_kinds
                    .insert(rel.as_str().to_owned(), SandboxKind::Symlink);
                self.decide_symlink(&rel, target)?;
                Ok(None)
            }
            BaseEntryKind::Special(kind) => {
                self.sandbox_kinds
                    .insert(rel.as_str().to_owned(), SandboxKind::Special);
                self.push_other(DeltaOp::Special {
                    rel_path: raw_of(&rel),
                    kind,
                })?;
                Ok(None)
            }
        }
    }

    /// Returns `true` if the top-level `.git` regular file is a `git worktree` boundary file
    /// (at most 4096 bytes, starting with `gitdir: `, no NUL bytes).
    fn is_worktree_gitfile(&self, rel: &RelPath) -> Result<bool, GateError> {
        match self
            .sandbox
            .read_file_verified(rel, WORKTREE_GITFILE_MAX_BYTES)
        {
            Ok(Some(file)) => {
                Ok(file.bytes.starts_with(WORKTREE_GITFILE_PREFIX) && !file.bytes.contains(&0))
            }
            Ok(None) => Err(vanished(rel)),
            Err(GateError::LimitExceeded {
                kind: LimitKind::FileBytes,
                ..
            }) => Ok(false),
            Err(other) => Err(other),
        }
    }

    /// Emits an operation for an entry whose path fails canonical validation, without ever
    /// traversing, opening, or reading it. The virtual tree rejects it as `PS-PATH-INVALID`.
    fn emit_invalid(&mut self, raw: RawPath, kind: BaseEntryKind) -> Result<(), GateError> {
        match kind {
            BaseEntryKind::Dir => self.push_create_dir(raw),
            BaseEntryKind::File => self.push_other(DeltaOp::UpsertFile {
                rel_path: raw,
                mode: 0o644,
                content: ContentSource::InMemory(Vec::new()),
                sha256: sha256_bytes(b""),
                expected: BaseExpectation::MustNotExist,
                inode: None,
            }),
            BaseEntryKind::Symlink => self.push_other(DeltaOp::Symlink {
                rel_path: raw,
                target: Vec::new(),
                expected: BaseExpectation::MustNotExist,
            }),
            BaseEntryKind::Special(kind) => self.push_other(DeltaOp::Special {
                rel_path: raw,
                kind,
            }),
        }
    }

    // ----- host probing ---------------------------------------------------------------------

    /// Records the shallowest aliased fold-key prefix of `rel` (if any) and returns whether
    /// `rel` aliases a differently spelled entry.
    fn record_alias(&mut self, rel: &RelPath, len: Option<usize>) -> bool {
        let Some(len) = len else {
            return false;
        };
        if let Some(prefix) = rel.fold_key().get(..len) {
            self.aliased.insert(prefix.to_owned());
        }
        true
    }

    /// Detects whether `rel` (or one of its ancestors) aliases a differently spelled baseline
    /// or host entry (case folding, NFC/NFD) and resolves its byte-exact host state.
    ///
    /// The shallowest aliased fold-key prefix is recorded so the corresponding baseline
    /// spelling (and its subtree) is never pruned: a case-only or normalization-only spelling
    /// change must never degrade into a silent delete-only plan. Callers must never treat
    /// `H == S` as a no-op for an aliased path.
    fn detect_spelling_alias(&mut self, rel: &RelPath) -> Result<(bool, Exact), GateError> {
        let spelling = self.host.resolve(rel)?;
        let len = match (
            spelling.alias,
            baseline_alias_len(&self.baseline_folded, rel),
        ) {
            (Some(h), Some(b)) => Some(h.min(b)),
            (h, b) => h.or(b),
        };
        Ok((self.record_alias(rel, len), spelling.exact))
    }

    /// Records `rel` as aliased if the baseline holds a differently spelled entry of the same
    /// fold (used on `B == S` no-op paths, where no host probe is needed).
    fn mark_baseline_alias(&mut self, rel: &RelPath) {
        let len = baseline_alias_len(&self.baseline_folded, rel);
        self.record_alias(rel, len);
    }

    /// Bookkeeping for an excluded sandbox directory that is skipped without descending.
    ///
    /// A baseline entry carrying the same fold key (e.g. an in-scope regular file `Target`, or
    /// a regular file `target` replaced by an excluded `target/` directory) is shadowed by the
    /// excluded directory rather than missing from the sandbox. Its fold key is recorded as
    /// aliased **before** the skip so it is never pruned into a silent delete-only plan.
    fn mark_excluded_dir_alias(&mut self, dir: &DirTarget, folded_name: &str) {
        if self.baseline_folded.is_empty() {
            return;
        }
        let fold = match dir {
            DirTarget::Root => folded_name.to_owned(),
            DirTarget::Subdir(parent) => format!("{}/{folded_name}", parent.fold_key()),
        };
        if self.baseline_folded.contains_key(&fold) {
            self.aliased.insert(fold);
        }
    }

    /// Observes the host entry at the byte-exact spelling `rel` (`exact` from
    /// [`Self::detect_spelling_alias`]).
    ///
    /// When `len_hint` is `Some(len)`, a host regular file of a different length is reported as
    /// [`HostState::FileDiffers`] without reading it; a host file exceeding `max_file_bytes` is
    /// reported the same way. With `len_hint = None` (two-way expectations), oversized host
    /// files fail closed with [`GateError::LimitExceeded`].
    fn probe_host(
        &self,
        rel: &RelPath,
        exact: Exact,
        len_hint: Option<u64>,
    ) -> Result<HostState, GateError> {
        match exact {
            Exact::Absent => return Ok(HostState::Absent),
            Exact::Blocked => return Ok(HostState::Blocked),
            Exact::Present(_) => {}
        }
        let meta = match self.base.lstat(rel) {
            Ok(Some(meta)) => meta,
            Ok(None) => return Ok(HostState::Absent),
            Err(GateError::SymlinkTraversal(_)) => return Ok(HostState::Blocked),
            Err(other) => return Err(other),
        };
        match meta.kind {
            BaseEntryKind::Dir => Ok(HostState::Dir),
            BaseEntryKind::Special(_) => Ok(HostState::Special),
            BaseEntryKind::Symlink => match self.base.read_link(rel) {
                Ok(target) => Ok(HostState::Symlink(target)),
                Err(GateError::SymlinkTraversal(_)) => Ok(HostState::Blocked),
                Err(other) => Err(other),
            },
            BaseEntryKind::File => {
                if len_hint.is_some_and(|len| len != meta.len) {
                    return Ok(HostState::FileDiffers);
                }
                match self
                    .base
                    .read_file_nofollow(rel, self.limits.max_file_bytes)
                {
                    Ok(Some(file)) => Ok(HostState::File {
                        sha256: file.sha256,
                        mode: file.meta.mode,
                    }),
                    Ok(None) => Ok(HostState::Absent),
                    Err(GateError::SymlinkTraversal(_)) => Ok(HostState::Blocked),
                    Err(GateError::LimitExceeded {
                        kind: LimitKind::FileBytes,
                        ..
                    }) if len_hint.is_some() => Ok(HostState::FileDiffers),
                    Err(other) => Err(other),
                }
            }
        }
    }

    /// Returns `true` if any host entry exists at the byte-exact spelling `rel` (a symlinked
    /// parent counts as present so the virtual tree reports the symlink chain).
    fn host_exists(&mut self, rel: &RelPath) -> Result<bool, GateError> {
        Ok(self.host.resolve(rel)?.exact != Exact::Absent)
    }

    // ----- per-kind decisions ---------------------------------------------------------------

    /// Decides the operation (if any) for a regular file present in the sandbox.
    fn decide_file(&mut self, rel: &RelPath, file: BaseFile) -> Result<(), GateError> {
        let s_sha = file.sha256;
        let s_mode = file.meta.mode;
        let s_norm = normalize_file_mode(s_mode);
        let plain = (s_mode & SPECIAL_MODE_BITS) == 0;
        let s_len = file.bytes.len() as u64;
        let host_is_s = |h: &HostState| {
            plain
                && matches!(h, HostState::File { sha256, mode }
                    if *sha256 == s_sha && normalize_file_mode(*mode) == s_norm)
        };

        let expected = if let Some(b) = self.baseline {
            let b_entry = b.entries.get(rel.as_str());
            // B == S at the byte-exact spelling: untouched in the sandbox; concurrent host
            // edits are preserved.
            if let Some(BaselineEntry::File {
                mode: b_mode,
                sha256: b_sha,
            }) = b_entry
                && plain
                && s_sha == *b_sha
                && s_norm == normalize_file_mode(*b_mode)
            {
                self.mark_baseline_alias(rel);
                return Ok(());
            }
            let (alias, exact) = self.detect_spelling_alias(rel)?;
            // H == S: identical post-image already on the host (never for aliased spellings).
            if !alias && host_is_s(&self.probe_host(rel, exact, Some(s_len))?) {
                return Ok(());
            }
            match b_entry {
                Some(BaselineEntry::File {
                    mode: b_mode,
                    sha256: b_sha,
                }) => {
                    let expected = BaseExpectation::must_match_file(*b_sha, *b_mode);
                    if plain && s_sha == *b_sha {
                        return self.push_other(DeltaOp::ModeChange {
                            rel_path: raw_of(rel),
                            old_mode: normalize_file_mode(*b_mode),
                            new_mode: s_norm,
                            expected,
                        });
                    }
                    expected
                }
                None => BaseExpectation::MustNotExist,
                Some(BaselineEntry::Dir | BaselineEntry::Symlink { .. }) => {
                    // Explicit type change: the baseline entry is always deleted (bound to B),
                    // even if the host entry is already gone, preserving the conflict.
                    self.replaced.insert(rel.as_str().to_owned());
                    BaseExpectation::MustNotExist
                }
            }
        } else {
            let (alias, exact) = self.detect_spelling_alias(rel)?;
            match self.probe_host(rel, exact, None)? {
                h if !alias && host_is_s(&h) => return Ok(()),
                HostState::File {
                    sha256: h_sha,
                    mode: h_mode,
                } => {
                    let expected = BaseExpectation::must_match_file(h_sha, h_mode);
                    if plain && h_sha == s_sha {
                        return self.push_other(DeltaOp::ModeChange {
                            rel_path: raw_of(rel),
                            old_mode: normalize_file_mode(h_mode),
                            new_mode: s_norm,
                            expected,
                        });
                    }
                    expected
                }
                // Directory, symlink, special node, symlinked parent, or a differently spelled
                // alias on the host: emit a creation so the virtual tree reports the implicit
                // type change / symlink chain / case collision.
                _ => BaseExpectation::MustNotExist,
            }
        };

        self.total_delta_bytes = self.total_delta_bytes.saturating_add(s_len);
        Limits::check(
            LimitKind::TotalDeltaBytes,
            self.total_delta_bytes,
            self.limits.max_total_delta_bytes,
        )?;
        let inode = Some(InodeRef {
            dev: file.meta.dev,
            ino: file.meta.ino,
            nlink: file.meta.nlink,
        });
        self.push_other(DeltaOp::UpsertFile {
            rel_path: raw_of(rel),
            mode: s_mode,
            content: ContentSource::InMemory(file.bytes),
            sha256: s_sha,
            expected,
            inode,
        })
    }

    /// Decides the operation (if any) for a directory present in the sandbox.
    fn decide_dir(&mut self, rel: &RelPath) -> Result<(), GateError> {
        let b_entry = self.baseline.and_then(|b| b.entries.get(rel.as_str()));
        // B == S at the byte-exact spelling.
        if matches!(b_entry, Some(BaselineEntry::Dir)) {
            self.mark_baseline_alias(rel);
            return Ok(());
        }
        let (alias, exact) = self.detect_spelling_alias(rel)?;
        // H == S (already a directory at the byte-exact spelling) is a no-op unless the path
        // aliases a differently spelled entry; anything else (absent, file, symlink, special
        // node, symlinked parent, spelling alias) is emitted so the virtual tree can judge it.
        if !alias && exact == Exact::Present(BaseEntryKind::Dir) {
            return Ok(());
        }
        if b_entry.is_some() {
            // Explicit type change (`File`/`Symlink` -> `Dir`): always delete the baseline
            // entry (bound to B), even if the host entry is already gone, so Phase 1 reports
            // `H != B` as base drift instead of silently erasing the three-way conflict.
            self.replaced.insert(rel.as_str().to_owned());
        }
        self.push_create_dir(raw_of(rel))
    }

    /// Decides the operation (if any) for a symlink present in the sandbox.
    ///
    /// Symlinks are never materialized in v0.1 (`Verdict::Error`). Under three-way sync an
    /// unchanged baseline symlink (`B == S`) or an identical host symlink (`H == S`) is a no-op;
    /// under two-way quickstart every sandbox symlink is emitted.
    fn decide_symlink(&mut self, rel: &RelPath, target: Vec<u8>) -> Result<(), GateError> {
        let expected = if let Some(b) = self.baseline {
            let b_entry = b.entries.get(rel.as_str());
            if let Some(BaselineEntry::Symlink { target: b_target }) = b_entry
                && *b_target == target
            {
                self.mark_baseline_alias(rel);
                return Ok(());
            }
            let (alias, exact) = self.detect_spelling_alias(rel)?;
            let host = self.probe_host(rel, exact, Some(0))?;
            if !alias && matches!(&host, HostState::Symlink(Some(t)) if *t == target) {
                return Ok(());
            }
            match b_entry {
                Some(BaselineEntry::Symlink { target: b_target }) => {
                    BaseExpectation::MustMatchSymlink {
                        target: b_target.clone(),
                    }
                }
                Some(_) => {
                    // Explicit type change (bound to B even if the host entry is gone).
                    self.replaced.insert(rel.as_str().to_owned());
                    BaseExpectation::MustNotExist
                }
                None => BaseExpectation::MustNotExist,
            }
        } else {
            let (_, exact) = self.detect_spelling_alias(rel)?;
            match self.probe_host(rel, exact, None)? {
                HostState::Symlink(Some(t)) => BaseExpectation::MustMatchSymlink { target: t },
                HostState::Dir => BaseExpectation::MustBeDir,
                HostState::File { sha256, mode } => BaseExpectation::must_match_file(sha256, mode),
                _ => BaseExpectation::MustNotExist,
            }
        };
        self.push_other(DeltaOp::Symlink {
            rel_path: raw_of(rel),
            target,
            expected,
        })
    }

    // ----- baseline deletions ---------------------------------------------------------------

    /// Collects baseline-bound deletions:
    ///
    /// - baseline entries replaced by a different sandbox entry kind (always, even if the host
    ///   entry is already gone, so Phase 1 reports a concurrent host change as base drift),
    /// - baseline entries beneath a sandbox path that is no longer a directory (always), and
    /// - baseline entries missing from the sandbox (only with `detect_deletes`).
    ///
    /// Missing entries already absent on the host at their byte-exact spelling (`H == S`)
    /// produce no operation. Missing entries whose fold key (or an ancestor fold key) aliases
    /// a differently spelled sandbox entry are never pruned.
    fn collect_deletes(
        &mut self,
        baseline: &BaselineManifest,
        detect_deletes: bool,
    ) -> Result<(), GateError> {
        for (b_path, b_entry) in &baseline.entries {
            let s_kind = self.sandbox_kinds.get(b_path).copied();
            if s_kind.is_some_and(|k| k.matches_baseline(b_entry)) {
                continue;
            }
            let rel = RelPath::parse_str(b_path, self.limits)?;
            // Host `.git` boundary: never pruned.
            if rel.folded_components().next() == Some(".git") {
                continue;
            }
            let is_dir = matches!(b_entry, BaselineEntry::Dir);
            if self.scope.is_path_excluded(&rel, is_dir) {
                continue;
            }
            if s_kind.is_some() {
                // Explicit type change: bound to B regardless of the current host state.
                if !self.replaced.contains(b_path) {
                    continue;
                }
            } else {
                let wanted = detect_deletes || self.has_non_dir_sandbox_ancestor(&rel);
                if !wanted
                    || fold_or_ancestor_aliased(&self.aliased, rel.fold_key())
                    || !self.host_exists(&rel)?
                {
                    continue;
                }
            }
            self.deletes.push(PlannedDelete {
                path: rel,
                expected: b_entry.to_expectation(),
                is_dir,
            });
            self.check_op_count()?;
        }
        Ok(())
    }

    /// Returns `true` if some proper ancestor of `rel` exists in the sandbox as a non-directory.
    fn has_non_dir_sandbox_ancestor(&self, rel: &RelPath) -> bool {
        let path = rel.as_str();
        path.bytes()
            .enumerate()
            .filter(|&(_, b)| b == b'/')
            .any(|(i, _)| {
                self.sandbox_kinds
                    .get(&path[..i])
                    .is_some_and(|k| *k != SandboxKind::Dir)
            })
    }

    // ----- operation collection & ordering --------------------------------------------------

    fn op_count(&self) -> usize {
        self.deletes
            .len()
            .saturating_add(self.create_dirs.len())
            .saturating_add(self.others.len())
    }

    fn check_op_count(&self) -> Result<(), GateError> {
        Limits::check(
            LimitKind::DeltaOps,
            self.op_count() as u64,
            self.limits.max_delta_ops as u64,
        )
    }

    fn push_create_dir(&mut self, raw: RawPath) -> Result<(), GateError> {
        self.create_dirs.push(raw);
        self.check_op_count()
    }

    fn push_other(&mut self, op: DeltaOp) -> Result<(), GateError> {
        self.others.push(op);
        self.check_op_count()
    }

    /// Produces the canonical operation order (deletes, directory creations, then the rest).
    fn into_ordered_ops(self) -> Result<Vec<DeltaOp>, GateError> {
        self.check_op_count()?;
        let Self {
            mut deletes,
            mut create_dirs,
            mut others,
            ..
        } = self;

        deletes.sort_by(|a, b| {
            (
                Reverse(a.path.depth()),
                a.is_dir,
                Reverse(a.path.as_str().as_bytes()),
            )
                .cmp(&(
                    Reverse(b.path.depth()),
                    b.is_dir,
                    Reverse(b.path.as_str().as_bytes()),
                ))
        });
        create_dirs.sort_by(|a, b| (raw_depth(a), a.as_bytes()).cmp(&(raw_depth(b), b.as_bytes())));
        others.sort_by(|a, b| {
            a.primary_raw_path()
                .as_bytes()
                .cmp(b.primary_raw_path().as_bytes())
        });

        let mut ops = Vec::with_capacity(
            deletes
                .len()
                .saturating_add(create_dirs.len())
                .saturating_add(others.len()),
        );
        ops.extend(deletes.into_iter().map(|d| DeltaOp::Delete {
            rel_path: raw_of(&d.path),
            expected: d.expected,
        }));
        ops.extend(create_dirs.into_iter().map(|rel_path| DeltaOp::CreateDir {
            rel_path,
            expected: BaseExpectation::MustNotExist,
        }));
        ops.extend(others);
        Ok(ops)
    }
}

/// Joins a raw entry name onto a directory target without validation.
fn join_raw(dir: &DirTarget, name: &RawPath) -> RawPath {
    match dir {
        DirTarget::Root => name.clone(),
        DirTarget::Subdir(parent) => {
            let mut bytes = Vec::with_capacity(
                parent
                    .as_str()
                    .len()
                    .saturating_add(1)
                    .saturating_add(name.as_bytes().len()),
            );
            bytes.extend_from_slice(parent.as_str().as_bytes());
            bytes.push(b'/');
            bytes.extend_from_slice(name.as_bytes());
            RawPath(bytes)
        }
    }
}

/// Number of slash-separated components in raw path bytes.
fn raw_depth(raw: &RawPath) -> usize {
    raw.as_bytes()
        .iter()
        .filter(|&&b| b == b'/')
        .count()
        .saturating_add(1)
}

/// Converts a validated path back into raw bytes for a [`DeltaOp`].
fn raw_of(rel: &RelPath) -> RawPath {
    RawPath::from_str_bytes(rel.as_str())
}

fn vanished(rel: &RelPath) -> GateError {
    GateError::SourceUnstable(format!(
        "'{rel}' vanished or changed type during the sandbox scan"
    ))
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::PathBuf;

    use super::*;
    use crate::engine::evaluate;
    use crate::policy::Policy;
    use crate::report::{Report, Verdict};
    use crate::snapshot::HostFsSnapshot;
    use crate::types::{OpKind, SpecialKind};
    use crate::vtree::{
        RULE_EXTERNAL_HARDLINK, RULE_PATH_INVALID, RULE_SPECIAL, RULE_SYMLINK, RULE_SYMLINK_CHAIN,
    };

    struct Env {
        _td: tempfile::TempDir,
        sandbox: PathBuf,
        host: PathBuf,
        outside: PathBuf,
    }

    fn env() -> Env {
        let td = tempfile::TempDir::new().unwrap();
        let sandbox = td.path().join("sandbox");
        let host = td.path().join("host");
        let outside = td.path().join("outside");
        for d in [&sandbox, &host, &outside] {
            std::fs::create_dir(d).unwrap();
        }
        Env {
            _td: td,
            sandbox,
            host,
            outside,
        }
    }

    fn write(root: &Path, rel: &str, bytes: &[u8]) {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, bytes).unwrap();
        chmod(root, rel, 0o644);
    }

    fn chmod(root: &Path, rel: &str, mode: u32) {
        std::fs::set_permissions(root.join(rel), std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Writes identical content into both host and sandbox.
    fn both(e: &Env, rel: &str, bytes: &[u8]) {
        write(&e.host, rel, bytes);
        write(&e.sandbox, rel, bytes);
    }

    fn host_snap(e: &Env) -> HostFsSnapshot {
        HostFsSnapshot::open(&e.host, Limits::default()).unwrap()
    }

    fn run(
        e: &Env,
        baseline: Option<&BaselineManifest>,
        opts: &DirDeltaOptions,
        limits: &Limits,
    ) -> Result<ChangeSet, GateError> {
        let snap = host_snap(e);
        from_directory_delta(&e.sandbox, &snap, baseline, opts, limits)
    }

    fn two_way(e: &Env) -> ChangeSet {
        run(e, None, &DirDeltaOptions::default(), &Limits::default()).unwrap()
    }

    fn worktree_opts() -> DirDeltaOptions {
        DirDeltaOptions {
            scope: TransferScope {
                worktree_mode: true,
                ..TransferScope::default()
            },
            detect_deletes: false,
        }
    }

    fn capture(e: &Env, scope: TransferScope) -> BaselineManifest {
        let root = SafeDir::open_root(&e.host).unwrap();
        BaselineManifest::capture(&root, scope, &Limits::default()).unwrap()
    }

    fn three_way(e: &Env, b: &BaselineManifest, detect_deletes: bool) -> ChangeSet {
        let opts = DirDeltaOptions {
            scope: b.scope.clone(),
            detect_deletes,
        };
        run(e, Some(b), &opts, &Limits::default()).unwrap()
    }

    fn summary(cs: &ChangeSet) -> Vec<(OpKind, String)> {
        cs.ops
            .iter()
            .map(|op| {
                (
                    op.kind(),
                    String::from_utf8_lossy(op.primary_raw_path().as_bytes()).into_owned(),
                )
            })
            .collect()
    }

    fn s(kind: OpKind, path: &str) -> (OpKind, String) {
        (kind, path.to_owned())
    }

    fn find<'a>(cs: &'a ChangeSet, path: &str) -> &'a DeltaOp {
        cs.ops
            .iter()
            .find(|op| op.primary_raw_path().as_bytes() == path.as_bytes())
            .unwrap_or_else(|| panic!("no op for {path}: {:?}", summary(cs)))
    }

    fn expected_of(op: &DeltaOp) -> &BaseExpectation {
        match op {
            DeltaOp::UpsertFile { expected, .. }
            | DeltaOp::Delete { expected, .. }
            | DeltaOp::CreateDir { expected, .. }
            | DeltaOp::ModeChange { expected, .. }
            | DeltaOp::Symlink { expected, .. } => expected,
            other => panic!("unexpected op {other:?}"),
        }
    }

    fn file_exp(bytes: &[u8], mode: u32) -> BaseExpectation {
        BaseExpectation::must_match_file(sha256_bytes(bytes), mode)
    }

    fn eval(e: &Env, cs: &ChangeSet) -> Report {
        evaluate(cs, &host_snap(e), &Policy::default())
    }

    fn has_rule(report: &Report, rule: &str) -> bool {
        report.findings.iter().any(|f| f.rule_id == rule)
            || report
                .operations
                .iter()
                .any(|op| op.findings.iter().any(|f| f.rule_id == rule))
    }

    fn rules(report: &Report) -> Vec<String> {
        report.findings.iter().map(|f| f.rule_id.clone()).collect()
    }

    fn assert_limit(err: GateError, want: LimitKind) {
        assert!(
            matches!(err, GateError::LimitExceeded { kind, .. } if kind == want),
            "expected {want:?}, got {err:?}"
        );
    }

    // ----- two-way quickstart ------------------------------------------------------------

    #[test]
    fn two_way_quickstart_emits_canonical_ops() {
        let e = env();
        write(&e.host, "a.txt", b"old\n");
        write(&e.sandbox, "a.txt", b"new\n");
        both(&e, "same.txt", b"same\n");
        both(&e, "run.sh", b"echo hi\n");
        chmod(&e.sandbox, "run.sh", 0o755);
        write(&e.sandbox, "new.txt", b"hello\n");
        write(&e.sandbox, "src/lib.rs", b"pub fn f() {}\n");
        both(&e, "keep/k.txt", b"k\n");
        write(&e.host, "gone.txt", b"host only\n");

        let cs = two_way(&e);
        assert_eq!(cs.source, SourceKind::DirectoryDelta);
        assert_eq!(cs.sync_mode, SyncMode::TwoWayNoBaseline);
        assert_eq!(
            summary(&cs),
            vec![
                s(OpKind::CreateDir, "src"),
                s(OpKind::UpsertFile, "a.txt"),
                s(OpKind::UpsertFile, "new.txt"),
                s(OpKind::ModeChange, "run.sh"),
                s(OpKind::UpsertFile, "src/lib.rs"),
            ]
        );
        assert_eq!(cs.scan_entries_observed, 8);
        assert_eq!(expected_of(find(&cs, "a.txt")), &file_exp(b"old\n", 0o644));
        assert_eq!(
            expected_of(find(&cs, "new.txt")),
            &BaseExpectation::MustNotExist
        );
        assert_eq!(
            expected_of(find(&cs, "src")),
            &BaseExpectation::MustNotExist
        );
        match find(&cs, "run.sh") {
            DeltaOp::ModeChange {
                old_mode,
                new_mode,
                expected,
                ..
            } => {
                assert_eq!((*old_mode, *new_mode), (0o644, 0o755));
                assert_eq!(expected, &file_exp(b"echo hi\n", 0o644));
            }
            other => panic!("{other:?}"),
        }
        match find(&cs, "a.txt") {
            DeltaOp::UpsertFile {
                content,
                sha256,
                inode,
                mode,
                ..
            } => {
                assert_eq!(content, &ContentSource::InMemory(b"new\n".to_vec()));
                assert_eq!(*sha256, sha256_bytes(b"new\n"));
                assert_eq!(*mode, 0o644);
                assert_eq!(inode.unwrap().nlink, 1);
            }
            other => panic!("{other:?}"),
        }
        assert!(cs.hardlink_counts.is_empty());
        assert_ne!(eval(&e, &cs).verdict, Verdict::Error);
    }

    #[test]
    fn two_way_mode_only_change_is_semantic_review() {
        let e = env();
        both(&e, "run.sh", b"#!/bin/sh\necho hi\n");
        chmod(&e.sandbox, "run.sh", 0o755);
        let cs = two_way(&e);
        assert_eq!(summary(&cs), vec![s(OpKind::ModeChange, "run.sh")]);
        let report = eval(&e, &cs);
        assert_eq!(
            report.verdict,
            Verdict::SemanticReview,
            "{:?}",
            rules(&report)
        );
        assert!(report.plan().is_some());
    }

    #[test]
    fn two_way_identical_trees_produce_no_ops() {
        let e = env();
        both(&e, "a/b/c.txt", b"x");
        both(&e, "d.txt", b"y");
        let cs = two_way(&e);
        assert!(cs.ops.is_empty(), "{:?}", summary(&cs));
        let report = eval(&e, &cs);
        assert_eq!(report.verdict, Verdict::Allow);
    }

    #[test]
    fn two_way_special_mode_bits_are_never_a_noop() {
        let e = env();
        both(&e, "tool", b"bin");
        chmod(&e.host, "tool", 0o755);
        chmod(&e.sandbox, "tool", 0o4755);
        let cs = two_way(&e);
        match find(&cs, "tool") {
            DeltaOp::UpsertFile { mode, expected, .. } => {
                assert_eq!(*mode, 0o4755);
                assert_eq!(expected, &file_exp(b"bin", 0o755));
            }
            other => panic!("{other:?}"),
        }
        assert!(eval(&e, &cs).verdict >= Verdict::Quarantine);
    }

    #[test]
    fn two_way_file_over_host_dir_is_type_change_error() {
        let e = env();
        write(&e.host, "thing/inner.txt", b"x");
        write(&e.sandbox, "thing", b"now a file");
        let cs = two_way(&e);
        assert_eq!(
            expected_of(find(&cs, "thing")),
            &BaseExpectation::MustNotExist
        );
        assert_eq!(eval(&e, &cs).verdict, Verdict::Error);
    }

    #[test]
    fn detect_deletes_without_baseline_fails_closed() {
        let e = env();
        let opts = DirDeltaOptions {
            detect_deletes: true,
            ..DirDeltaOptions::default()
        };
        let err = run(&e, None, &opts, &Limits::default()).unwrap_err();
        assert!(
            matches!(&err, GateError::BaselineRequired(msg) if msg.contains("detect_deletes")),
            "{err:?}"
        );
    }

    #[test]
    fn missing_or_symlinked_sandbox_root_fails() {
        let e = env();
        let snap = host_snap(&e);
        let opts = DirDeltaOptions::default();
        let missing = e.sandbox.join("nope");
        assert!(from_directory_delta(&missing, &snap, None, &opts, &Limits::default()).is_err());
        let link = e.outside.join("sandbox-link");
        symlink(&e.sandbox, &link).unwrap();
        let err = from_directory_delta(&link, &snap, None, &opts, &Limits::default()).unwrap_err();
        assert!(matches!(err, GateError::SymlinkTraversal(_)), "{err:?}");
    }

    // ----- three-way sync ----------------------------------------------------------------

    /// Host and sandbox start identical; baseline captured from the host.
    fn three_way_env() -> (Env, BaselineManifest) {
        let e = env();
        both(&e, "keep.txt", b"keep\n");
        both(&e, "edit.txt", b"e0\n");
        both(&e, "mode.sh", b"echo m\n");
        both(&e, "del.txt", b"delete me\n");
        both(&e, "dir/nested.txt", b"nested\n");
        let b = capture(&e, TransferScope::default());
        (e, b)
    }

    #[test]
    fn three_way_b_eq_s_preserves_host_edits() {
        let (e, b) = three_way_env();
        write(&e.host, "edit.txt", b"host edit\n");
        chmod(&e.host, "mode.sh", 0o755);
        let cs = three_way(&e, &b, true);
        assert!(cs.ops.is_empty(), "{:?}", summary(&cs));
        assert_eq!(
            cs.sync_mode,
            SyncMode::ThreeWay {
                baseline_sha256: b.manifest_sha256()
            }
        );
    }

    #[test]
    fn three_way_b_ne_s_h_eq_b_binds_expectations_to_baseline() {
        let (e, b) = three_way_env();
        write(&e.sandbox, "edit.txt", b"s1\n");
        chmod(&e.sandbox, "mode.sh", 0o755);
        std::fs::remove_file(e.sandbox.join("del.txt")).unwrap();
        write(&e.sandbox, "dir/new.txt", b"fresh\n");

        let cs = three_way(&e, &b, true);
        assert_eq!(
            summary(&cs),
            vec![
                s(OpKind::Delete, "del.txt"),
                s(OpKind::UpsertFile, "dir/new.txt"),
                s(OpKind::UpsertFile, "edit.txt"),
                s(OpKind::ModeChange, "mode.sh"),
            ]
        );
        assert_eq!(
            expected_of(find(&cs, "del.txt")),
            &file_exp(b"delete me\n", 0o644)
        );
        assert_eq!(
            expected_of(find(&cs, "edit.txt")),
            &file_exp(b"e0\n", 0o644)
        );
        assert_eq!(
            expected_of(find(&cs, "dir/new.txt")),
            &BaseExpectation::MustNotExist
        );
        match find(&cs, "mode.sh") {
            DeltaOp::ModeChange {
                old_mode,
                new_mode,
                expected,
                ..
            } => {
                assert_eq!((*old_mode, *new_mode), (0o644, 0o755));
                assert_eq!(expected, &file_exp(b"echo m\n", 0o644));
            }
            other => panic!("{other:?}"),
        }
        let report = eval(&e, &cs);
        assert_ne!(report.verdict, Verdict::Error, "{:?}", rules(&report));
        assert!(report.plan().is_some());
    }

    #[test]
    fn three_way_without_detect_deletes_keeps_missing_paths() {
        let (e, b) = three_way_env();
        std::fs::remove_file(e.sandbox.join("del.txt")).unwrap();
        let cs = three_way(&e, &b, false);
        assert!(cs.ops.is_empty(), "{:?}", summary(&cs));
    }

    #[test]
    fn three_way_h_eq_s_is_noop() {
        let (e, b) = three_way_env();
        write(&e.sandbox, "edit.txt", b"s1\n");
        write(&e.host, "edit.txt", b"s1\n");
        chmod(&e.sandbox, "mode.sh", 0o755);
        chmod(&e.host, "mode.sh", 0o755);
        std::fs::remove_file(e.sandbox.join("del.txt")).unwrap();
        std::fs::remove_file(e.host.join("del.txt")).unwrap();
        write(&e.sandbox, "added.txt", b"same\n");
        write(&e.host, "added.txt", b"same\n");
        let cs = three_way(&e, &b, true);
        assert!(cs.ops.is_empty(), "{:?}", summary(&cs));
    }

    #[test]
    fn three_way_conflict_keeps_baseline_expectation() {
        let (e, b) = three_way_env();
        write(&e.sandbox, "edit.txt", b"sandbox version\n");
        write(&e.host, "edit.txt", b"host version\n");
        write(&e.host, "del.txt", b"host changed it\n");
        std::fs::remove_file(e.sandbox.join("del.txt")).unwrap();
        let cs = three_way(&e, &b, true);
        assert_eq!(
            expected_of(find(&cs, "edit.txt")),
            &file_exp(b"e0\n", 0o644)
        );
        assert_eq!(
            expected_of(find(&cs, "del.txt")),
            &file_exp(b"delete me\n", 0o644)
        );
    }

    #[test]
    fn three_way_new_file_conflicting_with_host_is_must_not_exist() {
        let (e, b) = three_way_env();
        write(&e.sandbox, "added.txt", b"sandbox\n");
        write(&e.host, "added.txt", b"host\n");
        let cs = three_way(&e, &b, false);
        assert_eq!(summary(&cs), vec![s(OpKind::UpsertFile, "added.txt")]);
        assert_eq!(
            expected_of(find(&cs, "added.txt")),
            &BaseExpectation::MustNotExist
        );
    }

    #[test]
    fn three_way_type_change_dir_to_file_deletes_baseline_subtree() {
        let (e, b) = three_way_env();
        std::fs::remove_dir_all(e.sandbox.join("dir")).unwrap();
        write(&e.sandbox, "dir", b"now a file\n");
        let cs = three_way(&e, &b, false);
        assert_eq!(
            summary(&cs),
            vec![
                s(OpKind::Delete, "dir/nested.txt"),
                s(OpKind::Delete, "dir"),
                s(OpKind::UpsertFile, "dir"),
            ]
        );
        assert_eq!(
            cs.ops[1],
            DeltaOp::Delete {
                rel_path: RawPath::from("dir"),
                expected: BaseExpectation::MustBeDir,
            }
        );
        assert_eq!(expected_of(&cs.ops[2]), &BaseExpectation::MustNotExist);
        let report = eval(&e, &cs);
        assert_ne!(report.verdict, Verdict::Error, "{:?}", rules(&report));
    }

    #[test]
    fn three_way_type_change_file_to_dir() {
        let (e, b) = three_way_env();
        std::fs::remove_file(e.sandbox.join("keep.txt")).unwrap();
        write(&e.sandbox, "keep.txt/inner.txt", b"inner\n");
        let cs = three_way(&e, &b, false);
        assert_eq!(
            summary(&cs),
            vec![
                s(OpKind::Delete, "keep.txt"),
                s(OpKind::CreateDir, "keep.txt"),
                s(OpKind::UpsertFile, "keep.txt/inner.txt"),
            ]
        );
        let report = eval(&e, &cs);
        assert_ne!(report.verdict, Verdict::Error, "{:?}", rules(&report));
    }

    #[test]
    fn three_way_delete_ordering_is_deepest_first() {
        let e = env();
        both(&e, "d/e/f.txt", b"f");
        both(&e, "d/e/g.txt", b"g");
        both(&e, "d/h.txt", b"h");
        both(&e, "z.txt", b"z");
        let b = capture(&e, TransferScope::default());
        for p in ["d", "z.txt"] {
            let full = e.sandbox.join(p);
            if full.is_dir() {
                std::fs::remove_dir_all(full).unwrap();
            } else {
                std::fs::remove_file(full).unwrap();
            }
        }
        write(&e.sandbox, "n/m/k.txt", b"k");
        write(&e.sandbox, "a/x.txt", b"x");
        let cs = three_way(&e, &b, true);
        assert_eq!(
            summary(&cs),
            vec![
                s(OpKind::Delete, "d/e/g.txt"),
                s(OpKind::Delete, "d/e/f.txt"),
                s(OpKind::Delete, "d/h.txt"),
                s(OpKind::Delete, "d/e"),
                s(OpKind::Delete, "z.txt"),
                s(OpKind::Delete, "d"),
                s(OpKind::CreateDir, "a"),
                s(OpKind::CreateDir, "n"),
                s(OpKind::CreateDir, "n/m"),
                s(OpKind::UpsertFile, "a/x.txt"),
                s(OpKind::UpsertFile, "n/m/k.txt"),
            ]
        );
        let report = eval(&e, &cs);
        assert_ne!(report.verdict, Verdict::Error, "{:?}", rules(&report));
    }

    #[test]
    fn three_way_scope_mismatch_is_rejected() {
        let (e, b) = three_way_env();
        let opts = DirDeltaOptions {
            scope: TransferScope {
                include_gitignored: true,
                ..TransferScope::default()
            },
            detect_deletes: false,
        };
        let err = run(&e, Some(&b), &opts, &Limits::default()).unwrap_err();
        match err {
            GateError::ScopeMismatch { expected, actual } => {
                assert_eq!(expected, encode_hex(&opts.scope.scope_digest()));
                assert_eq!(actual, encode_hex(&b.scope.scope_digest()));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn three_way_rejects_incomplete_or_unknown_schema() {
        let (e, b) = three_way_env();
        let opts = DirDeltaOptions::default();
        let mut incomplete = b.clone();
        incomplete.complete = false;
        let err = run(&e, Some(&incomplete), &opts, &Limits::default()).unwrap_err();
        assert!(matches!(err, GateError::BaselineIncomplete(_)), "{err:?}");
        let mut schema = b;
        schema.schema_version = 2;
        let err = run(&e, Some(&schema), &opts, &Limits::default()).unwrap_err();
        assert!(matches!(err, GateError::ManifestParse(_)), "{err:?}");
    }

    #[test]
    fn three_way_unchanged_baseline_symlink_is_noop() {
        let e = env();
        both(&e, "target.txt", b"t");
        symlink("target.txt", e.host.join("link")).unwrap();
        symlink("target.txt", e.sandbox.join("link")).unwrap();
        let b = capture(&e, TransferScope::default());
        let cs = three_way(&e, &b, true);
        assert!(cs.ops.is_empty(), "{:?}", summary(&cs));
        // A retargeted sandbox symlink is emitted (and rejected).
        std::fs::remove_file(e.sandbox.join("link")).unwrap();
        symlink("/etc/passwd", e.sandbox.join("link")).unwrap();
        let cs = three_way(&e, &b, true);
        assert_eq!(summary(&cs), vec![s(OpKind::Symlink, "link")]);
        assert_eq!(
            expected_of(&cs.ops[0]),
            &BaseExpectation::MustMatchSymlink {
                target: b"target.txt".to_vec()
            }
        );
        assert_eq!(eval(&e, &cs).verdict, Verdict::Error);
    }

    // ----- `.git` boundary & `--worktree` ------------------------------------------------

    #[test]
    fn worktree_gitdir_file_is_skipped() {
        let e = env();
        write(&e.sandbox, ".git", b"gitdir: /repo/.git/worktrees/agent\n");
        write(&e.sandbox, "src.rs", b"fn main() {}\n");
        let cs = run(&e, None, &worktree_opts(), &Limits::default()).unwrap();
        assert_eq!(summary(&cs), vec![s(OpKind::UpsertFile, "src.rs")]);
        assert_eq!(cs.scope, worktree_opts().scope.normalized());
    }

    #[test]
    fn worktree_mode_skip_also_applies_with_baseline() {
        let e = env();
        both(&e, "a.txt", b"a");
        let scope = worktree_opts().scope;
        let b = capture(&e, scope);
        write(&e.sandbox, ".git", b"gitdir: /repo/.git/worktrees/agent\n");
        let cs = three_way(&e, &b, true);
        assert!(cs.ops.is_empty(), "{:?}", summary(&cs));
    }

    #[test]
    fn worktree_non_gitdir_file_is_included() {
        let e = env();
        write(&e.sandbox, ".git", b"[core]\n\thooksPath = /tmp/evil\n");
        let cs = run(&e, None, &worktree_opts(), &Limits::default()).unwrap();
        assert_eq!(summary(&cs), vec![s(OpKind::UpsertFile, ".git")]);
        assert!(eval(&e, &cs).verdict >= Verdict::Quarantine);
    }

    #[test]
    fn worktree_gitfile_with_nul_or_oversized_is_included() {
        let e = env();
        write(&e.sandbox, ".git", b"gitdir: /x\0evil");
        let cs = run(&e, None, &worktree_opts(), &Limits::default()).unwrap();
        assert_eq!(summary(&cs), vec![s(OpKind::UpsertFile, ".git")]);

        let mut big = b"gitdir: /x\n".to_vec();
        big.resize(5000, b'a');
        write(&e.sandbox, ".git", &big);
        let cs = run(&e, None, &worktree_opts(), &Limits::default()).unwrap();
        assert_eq!(summary(&cs), vec![s(OpKind::UpsertFile, ".git")]);
    }

    #[test]
    fn worktree_git_directory_is_included() {
        let e = env();
        write(&e.sandbox, ".git/config", b"[core]\n");
        let cs = run(&e, None, &worktree_opts(), &Limits::default()).unwrap();
        assert_eq!(
            summary(&cs),
            vec![
                s(OpKind::CreateDir, ".git"),
                s(OpKind::UpsertFile, ".git/config")
            ]
        );
        assert!(eval(&e, &cs).verdict >= Verdict::Quarantine);
    }

    #[test]
    fn worktree_git_symlink_is_included() {
        let e = env();
        symlink(&e.outside, e.sandbox.join(".git")).unwrap();
        let cs = run(&e, None, &worktree_opts(), &Limits::default()).unwrap();
        assert_eq!(summary(&cs), vec![s(OpKind::Symlink, ".git")]);
        let report = eval(&e, &cs);
        assert_eq!(report.verdict, Verdict::Error);
        assert!(has_rule(&report, RULE_SYMLINK));
    }

    #[test]
    fn nested_git_file_is_never_skipped() {
        let e = env();
        write(&e.sandbox, "sub/.git", b"gitdir: /elsewhere\n");
        let cs = run(&e, None, &worktree_opts(), &Limits::default()).unwrap();
        assert_eq!(
            summary(&cs),
            vec![
                s(OpKind::CreateDir, "sub"),
                s(OpKind::UpsertFile, "sub/.git")
            ]
        );
        assert!(eval(&e, &cs).verdict >= Verdict::Quarantine);
    }

    #[test]
    fn non_worktree_mode_includes_top_level_gitfile() {
        let e = env();
        write(&e.sandbox, ".git", b"gitdir: /repo/.git/worktrees/agent\n");
        let cs = two_way(&e);
        assert_eq!(summary(&cs), vec![s(OpKind::UpsertFile, ".git")]);
        assert!(eval(&e, &cs).verdict >= Verdict::Quarantine);
    }

    // ----- TransferScope -----------------------------------------------------------------

    #[test]
    fn excluded_dirs_are_skipped_but_files_with_that_name_are_kept() {
        let e = env();
        write(&e.sandbox, "node_modules/pkg/index.js", b"evil()");
        write(&e.sandbox, "crate/target/debug/out", b"bin");
        write(&e.sandbox, "Venv/lib.py", b"x");
        write(&e.sandbox, "sub/target", b"a file named target\n");
        let cs = two_way(&e);
        assert_eq!(
            summary(&cs),
            vec![
                s(OpKind::CreateDir, "crate"),
                s(OpKind::CreateDir, "sub"),
                s(OpKind::UpsertFile, "sub/target"),
            ]
        );

        let opts = DirDeltaOptions {
            scope: TransferScope {
                include_gitignored: true,
                ..TransferScope::default()
            },
            detect_deletes: false,
        };
        let cs = run(&e, None, &opts, &Limits::default()).unwrap();
        let paths: Vec<String> = summary(&cs).into_iter().map(|(_, p)| p).collect();
        assert!(paths.contains(&"node_modules/pkg/index.js".to_owned()));
        assert!(paths.contains(&"crate/target/debug/out".to_owned()));
        assert!(paths.contains(&"Venv/lib.py".to_owned()));
    }

    #[test]
    fn excluded_dirs_are_never_pruned() {
        let e = env();
        both(&e, "a.txt", b"a");
        write(&e.host, "target/out.bin", b"bin");
        let b = capture(&e, TransferScope::default());
        let cs = three_way(&e, &b, true);
        assert!(cs.ops.is_empty(), "{:?}", summary(&cs));
    }

    // ----- hardlink inventory (B05) ------------------------------------------------------

    #[test]
    fn internal_hardlink_is_allowed() {
        let e = env();
        write(&e.sandbox, "a.txt", b"shared\n");
        std::fs::hard_link(e.sandbox.join("a.txt"), e.sandbox.join("b.txt")).unwrap();
        write(&e.host, "b.txt", b"shared\n");
        let cs = two_way(&e);
        // b.txt is unchanged (filtered out) but still counted in the inventory.
        assert_eq!(summary(&cs), vec![s(OpKind::UpsertFile, "a.txt")]);
        let DeltaOp::UpsertFile { inode, .. } = find(&cs, "a.txt") else {
            panic!("expected upsert");
        };
        let r = inode.unwrap();
        assert_eq!(r.nlink, 2);
        assert_eq!(cs.hardlink_counts.get(&(r.dev, r.ino)), Some(&2));
        let report = eval(&e, &cs);
        assert_eq!(report.verdict, Verdict::Allow, "{:?}", rules(&report));
    }

    #[test]
    fn external_hardlink_is_rejected() {
        let e = env();
        write(&e.outside, "secret", b"outside\n");
        std::fs::hard_link(e.outside.join("secret"), e.sandbox.join("a.txt")).unwrap();
        let cs = two_way(&e);
        let DeltaOp::UpsertFile { inode, .. } = find(&cs, "a.txt") else {
            panic!("expected upsert");
        };
        let r = inode.unwrap();
        assert_eq!(cs.hardlink_counts.get(&(r.dev, r.ino)), Some(&1));
        let report = eval(&e, &cs);
        assert_eq!(report.verdict, Verdict::Error);
        assert!(
            has_rule(&report, RULE_EXTERNAL_HARDLINK),
            "{:?}",
            rules(&report)
        );
        assert!(report.plan().is_none());
    }

    // ----- symlinks, specials, invalid names ---------------------------------------------

    #[test]
    fn host_symlink_parent_is_rejected() {
        let e = env();
        symlink(&e.outside, e.host.join("sub")).unwrap();
        write(&e.sandbox, "sub/evil.txt", b"payload\n");
        let cs = two_way(&e);
        assert_eq!(
            summary(&cs),
            vec![
                s(OpKind::CreateDir, "sub"),
                s(OpKind::UpsertFile, "sub/evil.txt")
            ]
        );
        let report = eval(&e, &cs);
        assert_eq!(report.verdict, Verdict::Error);
        assert!(
            has_rule(&report, RULE_SYMLINK_CHAIN),
            "{:?}",
            rules(&report)
        );
        assert!(!e.outside.join("evil.txt").exists());
    }

    #[test]
    fn sandbox_symlink_is_emitted_with_raw_target() {
        let e = env();
        symlink("/etc/passwd", e.sandbox.join("link")).unwrap();
        let cs = two_way(&e);
        assert_eq!(
            cs.ops,
            vec![DeltaOp::Symlink {
                rel_path: RawPath::from("link"),
                target: b"/etc/passwd".to_vec(),
                expected: BaseExpectation::MustNotExist,
            }]
        );
        assert_eq!(eval(&e, &cs).verdict, Verdict::Error);
    }

    #[test]
    fn fifo_in_sandbox_never_hangs_and_is_rejected() {
        let e = env();
        let status = std::process::Command::new("mkfifo")
            .arg(e.sandbox.join("pipe"))
            .status()
            .unwrap();
        assert!(status.success());
        let (tx, rx) = std::sync::mpsc::channel();
        let sandbox = e.sandbox.clone();
        let host = e.host.clone();
        std::thread::spawn(move || {
            let snap = HostFsSnapshot::open(&host, Limits::default()).unwrap();
            let res = from_directory_delta(
                &sandbox,
                &snap,
                None,
                &DirDeltaOptions::default(),
                &Limits::default(),
            );
            let _ = tx.send(res.map_err(|err| err.to_string()));
        });
        let cs = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("from_directory_delta hung on a FIFO")
            .unwrap();
        assert_eq!(
            cs.ops,
            vec![DeltaOp::Special {
                rel_path: RawPath::from("pipe"),
                kind: SpecialKind::Fifo,
            }]
        );
        let report = eval(&e, &cs);
        assert_eq!(report.verdict, Verdict::Error);
        assert!(has_rule(&report, RULE_SPECIAL));
    }

    #[test]
    fn invalid_names_are_emitted_raw_without_traversal() {
        let e = env();
        write(
            &e.sandbox,
            ".VSCODE/tasks.json",
            b"{\"version\": \"2.0.0\"}\n",
        );
        write(
            &e.sandbox,
            "VSCODE~1/tasks.json",
            b"{\"version\": \"2.0.0\"}\n",
        );
        write(&e.sandbox, ".git./hooks/x", b"#!/bin/sh\n");
        let bad = std::ffi::OsStr::from_bytes(b"bad\xff");
        let non_utf8_created = match std::fs::write(e.sandbox.join(bad), b"payload") {
            Ok(()) => true,
            Err(err)
                if rustix::io::Errno::from_io_error(&err) == Some(rustix::io::Errno::ILSEQ) =>
            {
                // APFS rejects non-UTF-8 filenames in the kernel; keep testing the other vectors.
                false
            }
            Err(err) => panic!("failed to create non-UTF-8 test entry: {err}"),
        };

        let cs = two_way(&e);
        let mut expected = vec![
            s(OpKind::CreateDir, ".VSCODE"),
            s(OpKind::CreateDir, ".git."),
            s(OpKind::CreateDir, "VSCODE~1"),
            s(OpKind::UpsertFile, ".VSCODE/tasks.json"),
        ];
        if non_utf8_created {
            expected.push(s(OpKind::UpsertFile, "bad\u{FFFD}"));
        }
        assert_eq!(summary(&cs), expected);
        if non_utf8_created {
            let raw_bad = cs
                .ops
                .iter()
                .find(|op| op.primary_raw_path().as_bytes() == b"bad\xff")
                .unwrap();
            assert!(matches!(
                raw_bad,
                DeltaOp::UpsertFile { content: ContentSource::InMemory(c), inode: None, .. } if c.is_empty()
            ));
        }
        let report = eval(&e, &cs);
        assert_eq!(report.verdict, Verdict::Error);
        assert!(report.plan().is_none());
        assert!(has_rule(&report, RULE_PATH_INVALID), "{:?}", rules(&report));
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id.starts_with("PS-TIER1")),
            "{:?}",
            rules(&report)
        );
    }

    // ----- case-alias & type-change regressions -------------------------------------------

    /// Mock host node: `Some((bytes, mode))` for files, `None` for directories.
    type MockNode = Option<(Vec<u8>, u32)>;
    /// Mock host item: on-disk spelling and borrowed node.
    type MockItem<'a> = (&'a str, Option<(&'a [u8], u32)>);

    /// In-memory host simulating a case- and normalization-insensitive filesystem (APFS):
    /// lookups match by fold key, while `list_dir` reports the stored on-disk spelling.
    struct CaseInsensitiveHost {
        /// Fold key -> (on-disk spelling, node).
        entries: BTreeMap<String, (String, MockNode)>,
    }

    impl CaseInsensitiveHost {
        fn new(items: &[MockItem<'_>]) -> Self {
            let entries = items
                .iter()
                .map(|(path, node)| {
                    (
                        crate::path::normalize::fold_path(path),
                        ((*path).to_owned(), node.map(|(b, m)| (b.to_vec(), m))),
                    )
                })
                .collect();
            Self { entries }
        }

        fn meta(node: Option<&(Vec<u8>, u32)>) -> crate::types::BaseMeta {
            crate::types::BaseMeta {
                kind: if node.is_some() {
                    BaseEntryKind::File
                } else {
                    BaseEntryKind::Dir
                },
                mode: node.map_or(0o755, |(_, m)| *m),
                len: node.map_or(0, |(b, _)| b.len() as u64),
                dev: 9,
                ino: 42,
                nlink: 1,
            }
        }
    }

    impl BaseSnapshot for CaseInsensitiveHost {
        fn lstat(&self, rel: &RelPath) -> Result<Option<crate::types::BaseMeta>, GateError> {
            Ok(self
                .entries
                .get(rel.fold_key())
                .map(|(_, node)| Self::meta(node.as_ref())))
        }
        fn read_file_nofollow(
            &self,
            rel: &RelPath,
            _max: u64,
        ) -> Result<Option<BaseFile>, GateError> {
            Ok(match self.entries.get(rel.fold_key()) {
                Some((_, Some(node))) => Some(BaseFile {
                    meta: Self::meta(Some(node)),
                    bytes: node.0.clone(),
                    sha256: sha256_bytes(&node.0),
                }),
                _ => None,
            })
        }
        fn read_link(&self, _rel: &RelPath) -> Result<Option<Vec<u8>>, GateError> {
            Ok(None)
        }
        fn list_dir(&self, dir: &DirTarget) -> Result<Vec<DirEntryMeta>, GateError> {
            let parent_fold = match dir {
                DirTarget::Root => String::new(),
                DirTarget::Subdir(p) => p.fold_key().to_owned(),
            };
            let mut out: Vec<DirEntryMeta> = self
                .entries
                .iter()
                .filter_map(|(fold, (spelling, node))| {
                    let (fparent, _) = fold.rsplit_once('/').unwrap_or(("", fold));
                    if fparent != parent_fold {
                        return None;
                    }
                    let name = spelling
                        .rsplit_once('/')
                        .map_or(spelling.as_str(), |(_, n)| n);
                    Some(DirEntryMeta {
                        name: RawPath::from(name),
                        fold_name: Some(crate::path::normalize::fold_component(name)),
                        kind: Self::meta(node.as_ref()).kind,
                    })
                })
                .collect();
            out.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
            Ok(out)
        }
    }

    fn manifest(entries: &[(&str, BaselineEntry)]) -> BaselineManifest {
        BaselineManifest {
            schema_version: 1,
            complete: true,
            scope: TransferScope::default(),
            entries: entries
                .iter()
                .map(|(k, v)| ((*k).to_owned(), v.clone()))
                .collect(),
        }
    }

    fn assert_case_collision(cs: &ChangeSet, host: &dyn BaseSnapshot) {
        let report = evaluate(cs, host, &Policy::default());
        assert_eq!(report.verdict, Verdict::Error, "{:?}", rules(&report));
        assert!(
            has_rule(&report, crate::vtree::RULE_CASE_COLLISION),
            "{:?}",
            rules(&report)
        );
        assert!(report.plan().is_none());
    }

    #[test]
    fn a1_c2_case_or_normalization_alias_never_becomes_delete_only_plan() {
        let body: &[u8] = b"hello\n";
        let limits = Limits::default();
        // (host/baseline spelling, sandbox spelling): case-only and NFC-vs-NFD changes.
        for (host_name, sandbox_name) in [
            ("Readme.txt", "README.txt"),
            ("caf\u{e9}.txt", "cafe\u{301}.txt"),
        ] {
            let e = env();
            write(&e.sandbox, sandbox_name, body);
            let host = CaseInsensitiveHost::new(&[(host_name, Some((body, 0o644)))]);
            // The mock really is insensitive: `lstat` of the sandbox spelling hits the host file.
            let s_rel = RelPath::parse_str(sandbox_name, &limits).unwrap();
            assert!(host.lstat(&s_rel).unwrap().is_some());
            let b = manifest(&[(
                host_name,
                BaselineEntry::File {
                    mode: 0o644,
                    sha256: sha256_bytes(body),
                },
            )]);
            for detect_deletes in [true, false] {
                let opts = DirDeltaOptions {
                    scope: b.scope.clone(),
                    detect_deletes,
                };
                let cs = from_directory_delta(&e.sandbox, &host, Some(&b), &opts, &limits).unwrap();
                assert_eq!(
                    summary(&cs),
                    vec![s(OpKind::UpsertFile, sandbox_name)],
                    "no prune of {host_name}"
                );
                assert_eq!(expected_of(&cs.ops[0]), &BaseExpectation::MustNotExist);
                assert_case_collision(&cs, &host);
            }
            // Two-way quickstart: the insensitive `lstat` hit is never mistaken for `H == S`.
            let cs = from_directory_delta(
                &e.sandbox,
                &host,
                None,
                &DirDeltaOptions::default(),
                &limits,
            )
            .unwrap();
            assert_eq!(summary(&cs), vec![s(OpKind::UpsertFile, sandbox_name)]);
            assert_eq!(expected_of(&cs.ops[0]), &BaseExpectation::MustNotExist);
            assert_case_collision(&cs, &host);
        }
    }

    #[test]
    fn a1_c2_aliased_directory_blocks_pruning_of_its_subtree() {
        let e = env();
        write(&e.sandbox, "docs/a.txt", b"a\n");
        let host = CaseInsensitiveHost::new(&[
            ("Docs", None),
            ("Docs/a.txt", Some((b"a\n", 0o644))),
            ("Docs/old.txt", Some((b"old\n", 0o644))),
        ]);
        let file = |bytes: &[u8]| BaselineEntry::File {
            mode: 0o644,
            sha256: sha256_bytes(bytes),
        };
        let b = manifest(&[
            ("Docs", BaselineEntry::Dir),
            ("Docs/a.txt", file(b"a\n")),
            ("Docs/old.txt", file(b"old\n")),
        ]);
        let opts = DirDeltaOptions {
            scope: b.scope.clone(),
            detect_deletes: true,
        };
        let cs =
            from_directory_delta(&e.sandbox, &host, Some(&b), &opts, &Limits::default()).unwrap();
        assert!(
            !cs.ops.iter().any(|op| op.kind() == OpKind::Delete),
            "{:?}",
            summary(&cs)
        );
        assert_eq!(
            summary(&cs),
            vec![
                s(OpKind::CreateDir, "docs"),
                s(OpKind::UpsertFile, "docs/a.txt"),
            ]
        );
        assert_case_collision(&cs, &host);
    }

    #[test]
    fn a1_c2_case_only_rename_on_case_sensitive_host_is_rejected_not_pruned() {
        let e = env();
        write(&e.host, "Readme.txt", b"hello\n");
        let b = capture(&e, TransferScope::default());
        write(&e.sandbox, "README.txt", b"hello\n");
        let cs = three_way(&e, &b, true);
        assert_eq!(summary(&cs), vec![s(OpKind::UpsertFile, "README.txt")]);
        assert_eq!(expected_of(&cs.ops[0]), &BaseExpectation::MustNotExist);
        let report = eval(&e, &cs);
        assert_eq!(report.verdict, Verdict::Error, "{:?}", rules(&report));
        assert!(has_rule(&report, crate::vtree::RULE_CASE_COLLISION));
    }

    #[test]
    fn a1_m2_type_change_with_absent_host_preserves_three_way_conflict() {
        // B = File("x"), S = Dir("x"), H = Absent.
        let e = env();
        both(&e, "x", b"file\n");
        let b = capture(&e, TransferScope::default());
        std::fs::remove_file(e.host.join("x")).unwrap();
        std::fs::remove_file(e.sandbox.join("x")).unwrap();
        std::fs::create_dir(e.sandbox.join("x")).unwrap();
        for detect_deletes in [false, true] {
            let cs = three_way(&e, &b, detect_deletes);
            assert_eq!(
                cs.ops,
                vec![
                    DeltaOp::Delete {
                        rel_path: RawPath::from("x"),
                        expected: file_exp(b"file\n", 0o644),
                    },
                    DeltaOp::CreateDir {
                        rel_path: RawPath::from("x"),
                        expected: BaseExpectation::MustNotExist,
                    },
                ]
            );
        }

        // B = Dir("x"), S = File("x"), H = Absent.
        let e = env();
        std::fs::create_dir(e.host.join("x")).unwrap();
        let b = capture(&e, TransferScope::default());
        std::fs::remove_dir(e.host.join("x")).unwrap();
        write(&e.sandbox, "x", b"now a file\n");
        for detect_deletes in [false, true] {
            let cs = three_way(&e, &b, detect_deletes);
            assert_eq!(
                summary(&cs),
                vec![s(OpKind::Delete, "x"), s(OpKind::UpsertFile, "x")]
            );
            assert_eq!(expected_of(&cs.ops[0]), &BaseExpectation::MustBeDir);
            assert_eq!(expected_of(&cs.ops[1]), &BaseExpectation::MustNotExist);
        }

        // B = Symlink("x"), S = File("x"), H = Absent.
        let e = env();
        symlink("target", e.host.join("x")).unwrap();
        let b = capture(&e, TransferScope::default());
        std::fs::remove_file(e.host.join("x")).unwrap();
        write(&e.sandbox, "x", b"file\n");
        let cs = three_way(&e, &b, false);
        assert_eq!(
            summary(&cs),
            vec![s(OpKind::Delete, "x"), s(OpKind::UpsertFile, "x")]
        );
        assert_eq!(
            expected_of(&cs.ops[0]),
            &BaseExpectation::MustMatchSymlink {
                target: b"target".to_vec()
            }
        );
    }

    // ----- limits ------------------------------------------------------------------------

    #[test]
    fn scan_entry_limit_is_enforced() {
        let e = env();
        for i in 0..5 {
            write(&e.sandbox, &format!("f{i}.txt"), b"x");
        }
        let limits = Limits {
            max_scan_entries: 3,
            ..Limits::default()
        };
        let err = run(&e, None, &DirDeltaOptions::default(), &limits).unwrap_err();
        assert_limit(err, LimitKind::ScanEntries);
        let limits = Limits {
            max_scan_entries: 5,
            ..Limits::default()
        };
        assert!(run(&e, None, &DirDeltaOptions::default(), &limits).is_ok());
    }

    #[test]
    fn nested_scan_entry_limit_is_cumulative() {
        let e = env();
        write(&e.sandbox, "a/1", b"x");
        write(&e.sandbox, "a/2", b"x");
        write(&e.sandbox, "b", b"x");
        let limits = Limits {
            max_scan_entries: 3,
            ..Limits::default()
        };
        let err = run(&e, None, &DirDeltaOptions::default(), &limits).unwrap_err();
        assert!(
            matches!(
                err,
                GateError::LimitExceeded {
                    kind: LimitKind::ScanEntries,
                    limit: 3,
                    observed: 4
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn depth_limit_is_enforced() {
        let e = env();
        write(&e.sandbox, "a/b/c.txt", b"x");
        let limits = Limits {
            max_depth: 2,
            ..Limits::default()
        };
        let err = run(&e, None, &DirDeltaOptions::default(), &limits).unwrap_err();
        assert_limit(err, LimitKind::PathDepth);
    }

    #[test]
    fn file_byte_limit_is_enforced() {
        let e = env();
        write(&e.sandbox, "big.txt", b"12345");
        let limits = Limits {
            max_file_bytes: 4,
            ..Limits::default()
        };
        let err = run(&e, None, &DirDeltaOptions::default(), &limits).unwrap_err();
        assert_limit(err, LimitKind::FileBytes);
    }

    #[test]
    fn total_delta_byte_limit_counts_only_emitted_content() {
        let e = env();
        both(&e, "same.txt", b"12345");
        write(&e.sandbox, "new1.txt", b"abcde");
        let limits = Limits {
            max_total_delta_bytes: 8,
            ..Limits::default()
        };
        assert!(run(&e, None, &DirDeltaOptions::default(), &limits).is_ok());
        write(&e.sandbox, "new2.txt", b"fghij");
        let err = run(&e, None, &DirDeltaOptions::default(), &limits).unwrap_err();
        assert_limit(err, LimitKind::TotalDeltaBytes);
    }

    #[test]
    fn delta_op_limit_is_enforced() {
        let e = env();
        for i in 0..3 {
            write(&e.sandbox, &format!("n{i}.txt"), b"x");
        }
        let limits = Limits {
            max_delta_ops: 2,
            ..Limits::default()
        };
        let err = run(&e, None, &DirDeltaOptions::default(), &limits).unwrap_err();
        assert_limit(err, LimitKind::DeltaOps);
        let limits = Limits {
            max_delta_ops: 3,
            ..Limits::default()
        };
        assert_eq!(
            run(&e, None, &DirDeltaOptions::default(), &limits)
                .unwrap()
                .ops
                .len(),
            3
        );
    }

    #[test]
    fn output_is_deterministic() {
        let e = env();
        write(&e.sandbox, "z/a.txt", b"1");
        write(&e.sandbox, "a/z.txt", b"2");
        write(&e.sandbox, "m.txt", b"3");
        let first = two_way(&e);
        let second = two_way(&e);
        assert_eq!(first, second);
    }
}
