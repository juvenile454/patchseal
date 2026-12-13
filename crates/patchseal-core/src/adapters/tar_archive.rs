//! Fail-closed GNU+POSIX `tar` stream adapter (`smolvm`-compatible producer profile).
//!
//! This module contains a small, self-contained tar reader that never unpacks anything to disk.
//! It accepts exactly the producer profile emitted by `tar -cf - -C <dir> .` (GNU tar `gnu`,
//! `ustar`, and `posix` formats):
//!
//! - header magic POSIX `ustar\0` + version `00`, or GNU `ustar  \0`, with a valid unsigned
//!   header checksum;
//! - ASCII octal or GNU positive base-256 numeric fields;
//! - typeflags `'0'`/`'\0'` (regular file), `'5'` (directory), `'2'` (symlink), local PAX `'x'`
//!   (strict key allowlist), and GNU `'L'`/`'K'` long names;
//! - strict EOF framing (two zero blocks, optional zero padding, no trailing garbage).
//!
//! Everything else (global PAX, hardlinks, special files, sparse/multi-volume members, unknown
//! typeflags, duplicate paths, padding garbage, limit violations) is rejected fail-closed with a
//! [`GateError`]. All budgets are checked before the corresponding allocation.
//!
//! Members are canonicalized centrally (root `.` directory consumed, one leading `./` stripped,
//! one trailing `/` stripped from directories) and then validated through [`RelPath::parse`].
//! The resulting entries are diffed against the trusted host state using the same three-way
//! (`B`/`S`/`H`) or two-way rules as the directory adapter.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{ErrorKind, Read};

use crate::error::{GateError, LimitKind, escape_raw_bytes};
use crate::snapshot::{BaselineEntry, BaselineManifest};
use crate::types::{
    BaseEntryKind, BaseExpectation, BaseSnapshot, ChangeSet, ContentSource, DeltaOp, DirEntryMeta,
    DirTarget, Limits, RawPath, RelPath, SourceKind, SyncMode, TransferScope, encode_hex,
    normalize_file_mode, sha256_bytes,
};

/// Configuration options for [`from_tar_archive`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TarDeltaOptions {
    /// Host-defined transfer scope (must match `baseline` when provided).
    pub scope: TransferScope,
    /// Emit `DeltaOp::Delete` for paths present in `baseline` (within `scope`) and missing from
    /// the archive. Requires a complete [`BaselineManifest`] (fail-closed otherwise).
    pub prune_missing_as_deletes: bool,
}

/// Tar block size in bytes.
const BLOCK: usize = 512;
/// [`BLOCK`] as `u64` for stream accounting.
const BLOCK_U64: u64 = 512;
/// Maximum accepted size of a `git worktree` `.git` pointer file.
const MAX_WORKTREE_GITFILE_BYTES: usize = 4096;
/// Required prefix of a `git worktree` `.git` pointer file.
const GITDIR_PREFIX: &[u8] = b"gitdir: ";

/// Parses an untrusted tar stream fail-closed into a canonical [`ChangeSet`].
///
/// Never unpacks directly to disk. With `baseline == Some(_)` the delta is computed three-way
/// (`B == S` and `H == S` are no-ops; emitted operations carry the baseline expectation); without
/// a baseline the delta is computed two-way against `base` and marked
/// [`SyncMode::TwoWayNoBaseline`]. `opts.prune_missing_as_deletes` requires a complete baseline
/// with an identical [`TransferScope`].
///
/// Operations are ordered deterministically: pruning deletes first (deepest first, reverse byte
/// order), followed by all archive-derived operations in ascending canonical byte order.
///
/// Host probes verify the byte-exact spelling of every path component against raw host
/// directory listings, so a case- or normalization-insensitive host never turns a spelling
/// alias (`README.txt` vs `Readme.txt`, NFC vs NFD) into an `H == S` no-op, and baseline
/// entries aliased by a differently spelled archive member are never pruned.
///
/// # Errors
///
/// Returns [`GateError::TarFormat`] for any stream outside the producer profile,
/// [`GateError::InvalidPath`] for non-canonical member paths, and
/// [`GateError::LimitExceeded`] when `max_scan_entries` (every member header, including the
/// root `.` entry and scope-excluded members), `max_tar_stream_bytes`, `max_file_bytes`,
/// `max_total_delta_bytes`, `max_delta_ops`, `max_pax_bytes`, or `max_path_bytes` is exceeded,
/// plus any baseline-validation or host I/O error.
pub fn from_tar_archive<R: Read>(
    reader: R,
    base: &dyn BaseSnapshot,
    baseline: Option<&BaselineManifest>,
    opts: &TarDeltaOptions,
    limits: &Limits,
) -> Result<ChangeSet, GateError> {
    let sync_mode = validate_baseline(baseline, opts)?;
    let scope = opts.scope.normalized();
    let prune_manifest = if opts.prune_missing_as_deletes {
        Some(baseline.ok_or_else(baseline_required)?)
    } else {
        None
    };

    let mut tar = TarReader::new(reader, limits);
    let mut differ = Differ::new(base, baseline, limits);
    // Bounded by `max_scan_entries` (enforced per member header inside `TarReader`).
    let mut seen_folded: BTreeSet<String> = BTreeSet::new();
    // Borrowed baseline keys present in the archive; empty unless pruning was requested and
    // never larger than the baseline itself.
    let mut present: BTreeSet<&str> = BTreeSet::new();
    let mut root_seen = false;
    let mut ops: Vec<(String, DeltaOp)> = Vec::new();
    let mut retained_bytes: u64 = 0;
    let mut members: usize = 0;

    while let Some(member) = tar.next_member(retained_bytes)? {
        members = members.saturating_add(1);
        let is_dir = matches!(member.kind, MemberKind::Dir);
        let Some(raw) = canonicalize_tar_path(member.raw_path, is_dir)? else {
            if root_seen {
                return Err(GateError::TarFormat(
                    "duplicate archive path: root '.' directory".to_owned(),
                ));
            }
            root_seen = true;
            continue;
        };
        let rel = RelPath::parse(&RawPath(raw), limits)?;
        if !seen_folded.insert(rel.fold_key().to_owned()) {
            return Err(GateError::TarFormat(format!(
                "duplicate archive path: {}",
                escape_raw_bytes(rel.as_str().as_bytes())
            )));
        }
        if let Some(manifest) = prune_manifest {
            record_present(manifest, rel.as_str(), &mut present);
        }

        let entry = match member.kind {
            MemberKind::File { mode, content } => {
                if scope.worktree_mode && rel.fold_key() == ".git" && is_worktree_gitfile(&content)
                {
                    continue;
                }
                let sha256 = sha256_bytes(&content);
                Entry::File {
                    mode,
                    content,
                    sha256,
                }
            }
            MemberKind::Dir => Entry::Dir,
            MemberKind::Symlink { target } => Entry::Symlink { target },
        };
        if scope.is_path_excluded(&rel, is_dir) {
            // Bookkeeping before the skip: a baseline entry folding onto this excluded path
            // (or onto one of its ancestors) is shadowed, not missing, and is never pruned.
            differ.mark_excluded_alias(&rel);
            continue;
        }
        if let Some(op) = differ.build_op(&rel, entry)? {
            if let DeltaOp::UpsertFile { content, .. } = &op {
                retained_bytes = retained_bytes.saturating_add(content.len());
                Limits::check(
                    LimitKind::TotalDeltaBytes,
                    retained_bytes,
                    limits.max_total_delta_bytes,
                )?;
            }
            Limits::check(
                LimitKind::DeltaOps,
                (ops.len() as u64).saturating_add(1),
                limits.max_delta_ops as u64,
            )?;
            ops.push((rel.as_str().to_owned(), op));
        }
    }

    ops.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

    let mut deletes: Vec<(String, DeltaOp)> = Vec::new();
    if let Some(manifest) = prune_manifest {
        for (key, b_entry) in &manifest.entries {
            if present.contains(key.as_str()) {
                continue;
            }
            let rel = RelPath::parse_str(key, limits)?;
            if rel.folded_components().next() == Some(".git") {
                continue;
            }
            if scope.is_path_excluded(&rel, *b_entry == BaselineEntry::Dir) {
                continue;
            }
            // A case-only / normalization-only spelling change never prunes the old spelling.
            if fold_or_ancestor_aliased(&differ.aliased, rel.fold_key()) {
                continue;
            }
            // Already absent on the host at the byte-exact spelling (`H == S`).
            if differ.host.resolve(&rel)?.exact == Exact::Absent {
                continue;
            }
            Limits::check(
                LimitKind::DeltaOps,
                (ops.len() as u64)
                    .saturating_add(deletes.len() as u64)
                    .saturating_add(1),
                limits.max_delta_ops as u64,
            )?;
            deletes.push((
                rel.as_str().to_owned(),
                DeltaOp::Delete {
                    rel_path: RawPath::from_str_bytes(rel.as_str()),
                    expected: b_entry.to_expectation(),
                },
            ));
        }
        deletes.sort_by(|a, b| b.0.as_bytes().cmp(a.0.as_bytes()));
    }

    Ok(ChangeSet {
        source: SourceKind::TarArchive,
        sync_mode,
        scope,
        ops: deletes
            .into_iter()
            .chain(ops)
            .map(|(_, op)| op)
            .collect::<Vec<_>>(),
        hardlink_counts: BTreeMap::new(),
        scan_entries_observed: members,
    })
}

fn baseline_required() -> GateError {
    GateError::BaselineRequired(
        "prune_missing_as_deletes requires a complete BaselineManifest".to_owned(),
    )
}

/// Records `path` and its ancestors as present in the archive, but only where they exist in
/// `manifest`: pruning exclusively asks whether a baseline entry is present, so the set holds
/// borrowed baseline keys, never outgrows the baseline, and is never amplified by untrusted
/// deep archive paths.
fn record_present<'m>(manifest: &'m BaselineManifest, path: &str, present: &mut BTreeSet<&'m str>) {
    let ancestors = path
        .bytes()
        .enumerate()
        .filter(|&(_, b)| b == b'/')
        .filter_map(|(i, _)| path.get(..i));
    for candidate in ancestors.chain(std::iter::once(path)) {
        if let Some((key, _)) = manifest.entries.get_key_value(candidate) {
            present.insert(key.as_str());
        }
    }
}

/// Validates the optional baseline against `opts` and derives the [`SyncMode`].
fn validate_baseline(
    baseline: Option<&BaselineManifest>,
    opts: &TarDeltaOptions,
) -> Result<SyncMode, GateError> {
    let Some(b) = baseline else {
        if opts.prune_missing_as_deletes {
            return Err(baseline_required());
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
    let expected = opts.scope.scope_digest();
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

/// Returns `true` for a plausible `git worktree` pointer file (`gitdir: ...`, bounded, no NUL).
fn is_worktree_gitfile(content: &[u8]) -> bool {
    content.len() <= MAX_WORKTREE_GITFILE_BYTES
        && content.starts_with(GITDIR_PREFIX)
        && !content.contains(&0)
}

/// Central tar path canonicalization prior to [`RelPath`] validation.
///
/// Returns `Ok(None)` for the root directory entry (`.` / `./`).
fn canonicalize_tar_path(mut raw: Vec<u8>, is_dir: bool) -> Result<Option<Vec<u8>>, GateError> {
    if raw == b"." || raw == b"./" {
        if is_dir {
            return Ok(None);
        }
        return Err(GateError::TarFormat(
            "root '.' entry must be a directory".to_owned(),
        ));
    }
    if raw.starts_with(b"./") {
        raw.drain(..2);
    }
    if is_dir && raw.last() == Some(&b'/') {
        raw.pop();
    }
    Ok(Some(raw))
}

// ----- delta construction ------------------------------------------------------------------

/// Sandbox-side (archive) entry after canonicalization.
enum Entry {
    File {
        mode: u32,
        content: Vec<u8>,
        sha256: [u8; 32],
    },
    Dir,
    Symlink {
        target: Vec<u8>,
    },
}

/// Observed host state at a path.
enum HostState {
    Absent,
    File {
        sha256: [u8; 32],
        mode: u32,
    },
    Dir,
    Symlink(Vec<u8>),
    /// Host state could not be established (symlink in a parent component); the virtual tree
    /// reports the traversal and apply rejects the unchecked expectation.
    Unknown,
}

impl HostState {
    fn expectation(&self) -> BaseExpectation {
        match self {
            Self::Absent => BaseExpectation::MustNotExist,
            Self::File { sha256, mode } => BaseExpectation::must_match_file(*sha256, *mode),
            Self::Dir => BaseExpectation::MustBeDir,
            Self::Symlink(target) => BaseExpectation::MustMatchSymlink {
                target: target.clone(),
            },
            Self::Unknown => BaseExpectation::Unchecked,
        }
    }
}

/// SUID, SGID, and sticky permission bits.
const SPECIAL_MODE_BITS: u32 = 0o7000;

/// Returns `true` if `mode` carries no SUID/SGID/sticky bits (such members are never
/// suppressed as unchanged, so they always reach policy as `PS-TIER1-SPECIAL-MODE`).
const fn is_plain_mode(mode: u32) -> bool {
    mode & SPECIAL_MODE_BITS == 0
}

fn host_matches(entry: &Entry, host: &HostState) -> bool {
    match (entry, host) {
        (Entry::File { mode, sha256, .. }, HostState::File { sha256: h, mode: m }) => {
            is_plain_mode(*mode)
                && sha256 == h
                && normalize_file_mode(*mode) == normalize_file_mode(*m)
        }
        (Entry::Dir, HostState::Dir) => true,
        (Entry::Symlink { target }, HostState::Symlink(t)) => target == t,
        _ => false,
    }
}

fn baseline_matches(entry: &Entry, b: &BaselineEntry) -> bool {
    match (entry, b) {
        (Entry::File { mode, sha256, .. }, BaselineEntry::File { mode: m, sha256: h }) => {
            is_plain_mode(*mode)
                && sha256 == h
                && normalize_file_mode(*mode) == normalize_file_mode(*m)
        }
        (Entry::Dir, BaselineEntry::Dir) => true,
        (Entry::Symlink { target }, BaselineEntry::Symlink { target: t }) => target == t,
        _ => false,
    }
}

// ----- spelling-exact host view ------------------------------------------------------------

/// Exact-spelling state of a path on the host, derived from raw directory listings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Exact {
    /// Every component exists on the host with byte-identical spelling.
    Present,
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
/// happily returns the metadata of `Readme.txt`, so every host probe first verifies the
/// byte-exact spelling of every component against raw directory listings. Only directories
/// that exist on the host as real directories are ever listed, so the cache is bounded by the
/// trusted host tree rather than by untrusted (implicit) archive parent paths.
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
            let exact = match listing.exact.get(comp.as_bytes()) {
                None => Exact::Absent,
                Some(_) if end >= path.len() => Exact::Present,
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

/// Three-way / two-way differ for canonicalized archive entries.
struct Differ<'a> {
    baseline: Option<&'a BaselineManifest>,
    /// Baseline fold key -> canonical baseline spellings.
    baseline_folded: BTreeMap<String, Vec<&'a str>>,
    /// Spelling-exact host view.
    host: HostIndex<'a>,
    /// Fold keys of archive entries aliasing a differently spelled baseline or host entry;
    /// baseline entries at (or beneath) these folds are never pruned. Bounded by the
    /// member count (`max_scan_entries`).
    aliased: BTreeSet<String>,
    limits: &'a Limits,
}

impl<'a> Differ<'a> {
    fn new(
        base: &'a dyn BaseSnapshot,
        baseline: Option<&'a BaselineManifest>,
        limits: &'a Limits,
    ) -> Self {
        let mut baseline_folded: BTreeMap<String, Vec<&'a str>> = BTreeMap::new();
        if let Some(b) = baseline {
            for key in b.entries.keys() {
                baseline_folded
                    .entry(crate::path::normalize::fold_path(key))
                    .or_default()
                    .push(key.as_str());
            }
        }
        Self {
            baseline,
            baseline_folded,
            host: HostIndex::new(base, limits),
            aliased: BTreeSet::new(),
            limits,
        }
    }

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

    /// Detects whether `rel` (or one of its implicit ancestors) aliases a differently spelled
    /// baseline or host entry (case folding, NFC/NFD), records the shallowest aliased fold-key
    /// prefix, and resolves the byte-exact host state.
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

    /// Bookkeeping for an archive entry skipped because it lies in (or is) an excluded
    /// directory.
    ///
    /// A baseline entry whose fold key matches a differently spelled prefix of `rel` (e.g. an
    /// in-scope regular file `Target` shadowed by an excluded `target/` directory) is recorded
    /// as aliased **before** the skip, so it is never pruned into a silent delete-only plan.
    /// Same-spelling prefixes are already covered by `record_present`. No host probe is needed
    /// because pruning only ever considers baseline entries.
    fn mark_excluded_alias(&mut self, rel: &RelPath) {
        let len = baseline_alias_len(&self.baseline_folded, rel);
        self.record_alias(rel, len);
    }

    /// Observes the host entry at the byte-exact spelling `rel`.
    fn host_state(&self, rel: &RelPath, exact: Exact) -> Result<HostState, GateError> {
        match exact {
            Exact::Absent => return Ok(HostState::Absent),
            Exact::Blocked => return Ok(HostState::Unknown),
            Exact::Present => {}
        }
        let base = self.host.base;
        let meta = match base.lstat(rel) {
            Ok(Some(meta)) => meta,
            Ok(None) => return Ok(HostState::Absent),
            Err(GateError::SymlinkTraversal(_)) => return Ok(HostState::Unknown),
            Err(err) => return Err(err),
        };
        match meta.kind {
            BaseEntryKind::Dir => Ok(HostState::Dir),
            BaseEntryKind::File => match base.read_file_nofollow(rel, self.limits.max_file_bytes) {
                Ok(Some(file)) => Ok(HostState::File {
                    sha256: file.sha256,
                    mode: file.meta.mode,
                }),
                Ok(None) => Ok(HostState::Absent),
                Err(GateError::SymlinkTraversal(_)) => Ok(HostState::Unknown),
                Err(err) => Err(err),
            },
            BaseEntryKind::Symlink => match base.read_link(rel) {
                Ok(Some(target)) => Ok(HostState::Symlink(target)),
                Ok(None) => Ok(HostState::Absent),
                Err(GateError::SymlinkTraversal(_)) => Ok(HostState::Unknown),
                Err(err) => Err(err),
            },
            BaseEntryKind::Special(kind) => {
                Err(crate::fs_safe::special_node_error(rel.as_str(), kind))
            }
        }
    }

    /// Applies the three-way (`baseline == Some`) or two-way rules to one archive entry.
    ///
    /// `B == S` (byte-exact spelling) is a no-op; `H == S` is a no-op only for paths that do
    /// not alias a differently spelled baseline or host entry. Entries with SUID/SGID/sticky
    /// bits are never suppressed and are always emitted as full `UpsertFile` operations.
    fn build_op(&mut self, rel: &RelPath, entry: Entry) -> Result<Option<DeltaOp>, GateError> {
        let entry_plain = match &entry {
            Entry::File { mode, .. } => is_plain_mode(*mode),
            Entry::Dir | Entry::Symlink { .. } => true,
        };
        let (expected, mode_only_from) = if let Some(manifest) = self.baseline {
            let b = manifest.entries.get(rel.as_str());
            if b.is_some_and(|b| baseline_matches(&entry, b)) {
                let len = baseline_alias_len(&self.baseline_folded, rel);
                self.record_alias(rel, len);
                return Ok(None);
            }
            let (alias, exact) = self.detect_spelling_alias(rel)?;
            if !alias && host_matches(&entry, &self.host_state(rel, exact)?) {
                return Ok(None);
            }
            let mode_only = match (b, &entry) {
                (Some(BaselineEntry::File { mode, sha256 }), Entry::File { sha256: s, .. })
                    if entry_plain && sha256 == s =>
                {
                    Some(*mode)
                }
                _ => None,
            };
            (
                b.map_or(BaseExpectation::MustNotExist, BaselineEntry::to_expectation),
                mode_only,
            )
        } else {
            let (alias, exact) = self.detect_spelling_alias(rel)?;
            let host = self.host_state(rel, exact)?;
            if !alias && host_matches(&entry, &host) {
                return Ok(None);
            }
            let mode_only = match (&host, &entry) {
                (HostState::File { sha256, mode }, Entry::File { sha256: s, .. })
                    if entry_plain && sha256 == s =>
                {
                    Some(*mode)
                }
                _ => None,
            };
            (host.expectation(), mode_only)
        };

        let rel_path = RawPath::from_str_bytes(rel.as_str());
        Ok(Some(match entry {
            Entry::File {
                mode,
                content,
                sha256,
            } => match mode_only_from {
                Some(old_mode) => DeltaOp::ModeChange {
                    rel_path,
                    old_mode,
                    new_mode: mode,
                    expected,
                },
                None => DeltaOp::UpsertFile {
                    rel_path,
                    mode,
                    content: ContentSource::InMemory(content),
                    sha256,
                    expected,
                    inode: None,
                },
            },
            Entry::Dir => DeltaOp::CreateDir { rel_path, expected },
            Entry::Symlink { target } => DeltaOp::Symlink {
                rel_path,
                target,
                expected,
            },
        }))
    }
}

// ----- bounded block reader ----------------------------------------------------------------

/// Outcome of reading one 512-byte block into a caller-provided buffer.
enum Block {
    /// The buffer holds a complete block.
    Full,
    /// Clean end of stream at a block boundary.
    Eof,
    /// End of stream inside a block.
    Partial,
}

/// Reader enforcing `max_tar_stream_bytes` before any byte beyond the budget is consumed
/// (except a single probe byte used to distinguish a clean end of stream at the limit).
struct BlockReader<R> {
    inner: R,
    consumed: u64,
    limit: u64,
}

impl<R: Read> BlockReader<R> {
    fn stream_limit(&self, observed: u64) -> GateError {
        GateError::LimitExceeded {
            kind: LimitKind::TarStreamBytes,
            limit: self.limit,
            observed,
        }
    }

    fn read_some(&mut self, buf: &mut [u8]) -> Result<usize, GateError> {
        loop {
            match self.inner.read(buf) {
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(err) => return Err(GateError::io("reading tar stream", err)),
            }
        }
    }

    /// Fails if `bytes` more stream bytes would exceed the stream budget.
    fn ensure_remaining(&self, bytes: u64) -> Result<(), GateError> {
        let needed = self.consumed.saturating_add(bytes);
        if needed > self.limit {
            return Err(self.stream_limit(needed));
        }
        Ok(())
    }

    fn read_block(&mut self, buf: &mut [u8; BLOCK]) -> Result<Block, GateError> {
        if self.consumed.saturating_add(BLOCK_U64) > self.limit {
            let mut probe = [0u8; 1];
            return match self.read_some(&mut probe)? {
                0 => Ok(Block::Eof),
                _ => Err(self.stream_limit(self.consumed.saturating_add(BLOCK_U64))),
            };
        }
        let mut filled = 0usize;
        while filled < BLOCK {
            let n = self.read_some(&mut buf[filled..])?;
            if n == 0 {
                break;
            }
            filled = filled.saturating_add(n);
        }
        self.consumed = self.consumed.saturating_add(filled as u64);
        Ok(match filled {
            0 => Block::Eof,
            BLOCK => Block::Full,
            _ => Block::Partial,
        })
    }

    /// Reads a block that must be complete (inside a member or header sequence).
    fn read_full_block(&mut self, buf: &mut [u8; BLOCK]) -> Result<(), GateError> {
        match self.read_block(buf)? {
            Block::Full => Ok(()),
            Block::Eof | Block::Partial => Err(truncated()),
        }
    }
}

fn truncated() -> GateError {
    GateError::TarFormat("truncated 512-byte tar block".to_owned())
}

fn is_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

// ----- header parsing ----------------------------------------------------------------------

/// Validated fields of a single tar header block.
struct Header {
    typeflag: u8,
    mode: u64,
    size: u64,
    /// `name` (POSIX: `prefix/name`) up to the first NUL.
    name: Vec<u8>,
    /// `linkname` up to the first NUL.
    linkname: Vec<u8>,
}

/// Returns the bytes of a fixed-width string field up to the first NUL.
fn cstr(field: &[u8]) -> &[u8] {
    field
        .iter()
        .position(|&b| b == 0)
        .map_or(field, |end| &field[..end])
}

fn parse_header(block: &[u8; BLOCK]) -> Result<Header, GateError> {
    let magic = &block[257..265];
    let gnu = if magic == b"ustar\x0000" {
        false
    } else if magic == b"ustar  \x00" {
        true
    } else {
        return Err(GateError::TarFormat(format!(
            "unsupported tar header magic/version: {}",
            escape_raw_bytes(magic)
        )));
    };

    let stored = parse_octal(&block[148..156], "chksum")
        .map_err(|_| GateError::TarFormat("invalid tar header checksum".to_owned()))?;
    let computed: u64 = block
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                u64::from(b' ')
            } else {
                u64::from(b)
            }
        })
        .sum();
    if stored != computed {
        return Err(GateError::TarFormat(
            "invalid tar header checksum".to_owned(),
        ));
    }

    let mode = parse_numeric(&block[100..108], "mode")?;
    parse_numeric(&block[108..116], "uid")?;
    parse_numeric(&block[116..124], "gid")?;
    let size = parse_numeric(&block[124..136], "size")?;
    parse_numeric(&block[136..148], "mtime")?;

    let name = cstr(&block[0..100]);
    // GNU headers reuse bytes 345..500 for atime/ctime/offset fields: never read a prefix.
    let prefix = if gnu { &[][..] } else { cstr(&block[345..500]) };
    let mut full = Vec::with_capacity(prefix.len() + 1 + name.len());
    if !prefix.is_empty() {
        full.extend_from_slice(prefix);
        full.push(b'/');
    }
    full.extend_from_slice(name);

    Ok(Header {
        typeflag: block[156],
        mode,
        size,
        name: full,
        linkname: cstr(&block[157..257]).to_vec(),
    })
}

/// Parses a numeric header field (ASCII octal or GNU positive base-256).
fn parse_numeric(field: &[u8], what: &str) -> Result<u64, GateError> {
    let Some((&first, rest)) = field.split_first() else {
        return Err(GateError::TarFormat(format!(
            "empty numeric field '{what}'"
        )));
    };
    if first & 0x80 == 0 {
        return parse_octal(field, what);
    }
    if first & 0x40 != 0 {
        return Err(GateError::TarFormat(format!(
            "negative base-256 value in numeric field '{what}'"
        )));
    }
    let mut value = u64::from(first & 0x3F);
    for &b in rest {
        if value > (u64::MAX >> 8) {
            return Err(GateError::TarFormat(format!(
                "base-256 overflow in numeric field '{what}'"
            )));
        }
        value = (value << 8) | u64::from(b);
    }
    Ok(value)
}

/// Parses a strictly terminated ASCII octal field.
///
/// Accepted shape: optional leading spaces, at least one octal digit, then either the end of
/// the field (digits fill it completely) or a terminator region that starts with a NUL or
/// space and consists solely of NUL/space bytes (e.g. GNU's `"%06o\0 "` checksum). Non-octal
/// characters, digits or garbage after the first terminator (`"644\0x"`, `"644 7"`), and empty
/// fields are rejected.
fn parse_octal(field: &[u8], what: &str) -> Result<u64, GateError> {
    let start = field.iter().take_while(|&&b| b == b' ').count();
    let digits = field[start..]
        .iter()
        .take_while(|b| (b'0'..=b'7').contains(*b))
        .count();
    if digits == 0 {
        return Err(GateError::TarFormat(format!(
            "missing octal digits in numeric field '{what}'"
        )));
    }
    let end = start + digits;
    if let Some((&terminator, rest)) = field[end..].split_first() {
        if terminator != 0 && terminator != b' ' {
            return Err(GateError::TarFormat(format!(
                "invalid octal digits in numeric field '{what}'"
            )));
        }
        if !rest.iter().all(|&b| b == 0 || b == b' ') {
            return Err(GateError::TarFormat(format!(
                "trailing garbage after octal terminator in numeric field '{what}'"
            )));
        }
    }
    let mut value: u64 = 0;
    for &b in &field[start..end] {
        value = value
            .checked_mul(8)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
            .ok_or_else(|| {
                GateError::TarFormat(format!("octal overflow in numeric field '{what}'"))
            })?;
    }
    Ok(value)
}

// ----- PAX parsing -------------------------------------------------------------------------

/// Effective values from one local PAX extended header.
#[derive(Default)]
struct PaxRecords {
    path: Option<Vec<u8>>,
    linkpath: Option<Vec<u8>>,
    size: Option<u64>,
}

fn pax_err(msg: &str) -> GateError {
    GateError::TarFormat(format!("malformed PAX extended header: {msg}"))
}

fn parse_decimal_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    bytes.iter().try_fold(0u64, |acc, &b| {
        acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))
    })
}

/// Parses PAX records strictly (`<len> <key>=<value>\n`) with a key allowlist.
fn parse_pax(payload: &[u8], limits: &Limits) -> Result<PaxRecords, GateError> {
    let mut out = PaxRecords::default();
    let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut pos = 0usize;
    while pos < payload.len() {
        let rest = &payload[pos..];
        let ndigits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        if ndigits == 0 {
            return Err(pax_err("record does not start with a decimal length"));
        }
        if rest[0] == b'0' {
            return Err(pax_err("record length has a leading zero"));
        }
        let len = parse_decimal_u64(&rest[..ndigits])
            .and_then(|v| usize::try_from(v).ok())
            .ok_or_else(|| pax_err("record length overflow"))?;
        if rest.get(ndigits) != Some(&b' ') {
            return Err(pax_err("missing space after record length"));
        }
        if len > rest.len() || len < ndigits + 3 {
            return Err(pax_err("record length mismatch"));
        }
        let record = &rest[..len];
        if record.last() != Some(&b'\n') {
            return Err(pax_err("record is not terminated by a newline"));
        }
        let body = &record[ndigits + 1..len - 1];
        let eq = body
            .iter()
            .position(|&b| b == b'=')
            .ok_or_else(|| pax_err("record has no '=' separator"))?;
        let (key, value) = (&body[..eq], &body[eq + 1..]);
        if key.is_empty() {
            return Err(pax_err("empty key"));
        }
        if key.contains(&0) || value.contains(&0) {
            return Err(pax_err("NUL byte in key or value"));
        }
        if !seen.insert(key.to_vec()) {
            return Err(GateError::TarFormat(format!(
                "duplicate PAX key '{}' in extended header",
                escape_raw_bytes(key)
            )));
        }
        match key {
            b"path" | b"linkpath" => {
                if value.is_empty() {
                    return Err(pax_err("empty path/linkpath value"));
                }
                Limits::check(
                    LimitKind::PathBytes,
                    value.len() as u64,
                    limits.max_path_bytes as u64,
                )?;
                if key == b"path" {
                    out.path = Some(value.to_vec());
                } else {
                    out.linkpath = Some(value.to_vec());
                }
            }
            b"size" => {
                out.size = Some(
                    parse_decimal_u64(value)
                        .ok_or_else(|| pax_err("size is not a non-negative decimal integer"))?,
                );
            }
            b"mtime" | b"atime" | b"ctime" | b"uid" | b"gid" | b"uname" | b"gname" => {}
            _ => {
                return Err(GateError::TarFormat(format!(
                    "unsupported PAX key '{}'",
                    escape_raw_bytes(key)
                )));
            }
        }
        pos += len;
    }
    Ok(out)
}

// ----- member stream -----------------------------------------------------------------------

/// Kind-specific payload of a parsed archive member.
enum MemberKind {
    File { mode: u32, content: Vec<u8> },
    Dir,
    Symlink { target: Vec<u8> },
}

/// Fully resolved archive member (extension headers applied, path not yet canonicalized).
struct Member {
    raw_path: Vec<u8>,
    kind: MemberKind,
}

/// Extension headers waiting for their target member.
#[derive(Default)]
struct Pending {
    pax: Option<PaxRecords>,
    long_name: Option<Vec<u8>>,
    long_link: Option<Vec<u8>>,
}

impl Pending {
    const fn is_empty(&self) -> bool {
        self.pax.is_none() && self.long_name.is_none() && self.long_link.is_none()
    }
}

struct TarReader<'a, R> {
    stream: BlockReader<R>,
    limits: &'a Limits,
    pending: Pending,
    /// Number of target member headers seen so far (root `.` and excluded members included).
    members: usize,
}

impl<'a, R: Read> TarReader<'a, R> {
    fn new(reader: R, limits: &'a Limits) -> Self {
        Self {
            stream: BlockReader {
                inner: reader,
                consumed: 0,
                limit: limits.max_tar_stream_bytes,
            },
            limits,
            pending: Pending::default(),
            members: 0,
        }
    }

    /// Reads `size` payload bytes plus zero padding up to the next block boundary.
    ///
    /// Callers must have validated `size` against the applicable budget beforehand.
    fn read_payload(&mut self, size: u64) -> Result<Vec<u8>, GateError> {
        let padded = size
            .checked_add(BLOCK_U64 - 1)
            .map(|v| v / BLOCK_U64 * BLOCK_U64)
            .ok_or_else(|| self.stream.stream_limit(u64::MAX))?;
        self.stream.ensure_remaining(padded)?;
        let cap = usize::try_from(size).map_err(|_| self.stream.stream_limit(padded))?;
        let mut out = Vec::with_capacity(cap);
        let mut block = [0u8; BLOCK];
        while out.len() < cap {
            self.stream.read_full_block(&mut block)?;
            let take = (cap - out.len()).min(BLOCK);
            if !is_zero(&block[take..]) {
                return Err(GateError::TarFormat(
                    "non-zero padding bytes in tar member".to_owned(),
                ));
            }
            out.extend_from_slice(&block[..take]);
        }
        Ok(out)
    }

    /// Validates the EOF marker and any trailing zero padding up to the end of the stream.
    fn finish_eof(&mut self) -> Result<(), GateError> {
        let mut block = [0u8; BLOCK];
        match self.stream.read_block(&mut block)? {
            Block::Full if is_zero(&block) => {}
            _ => {
                return Err(GateError::TarFormat(
                    "incomplete EOF marker: expected two zero blocks".to_owned(),
                ));
            }
        }
        loop {
            match self.stream.read_block(&mut block)? {
                Block::Eof => return Ok(()),
                Block::Full if is_zero(&block) => {}
                Block::Full | Block::Partial => {
                    return Err(GateError::TarFormat(
                        "non-zero trailing data after tar EOF".to_owned(),
                    ));
                }
            }
        }
    }

    /// Returns the next member, or `None` after validated EOF framing.
    ///
    /// `retained_bytes` is the running total of content already retained in the delta and is
    /// used for the pre-allocation `max_total_delta_bytes` check.
    fn next_member(&mut self, retained_bytes: u64) -> Result<Option<Member>, GateError> {
        let mut block = [0u8; BLOCK];
        loop {
            match self.stream.read_block(&mut block)? {
                Block::Full => {}
                Block::Eof => {
                    return Err(GateError::TarFormat(
                        "missing tar EOF zero blocks".to_owned(),
                    ));
                }
                Block::Partial => return Err(truncated()),
            }
            if is_zero(&block) {
                if !self.pending.is_empty() {
                    return Err(GateError::TarFormat(
                        "orphaned PAX/GNU extended header before EOF".to_owned(),
                    ));
                }
                self.finish_eof()?;
                return Ok(None);
            }
            // Cap every target member header (including the root `.` entry and members later
            // skipped by scope or `--worktree`) before parsing names or reading payloads, so
            // per-member bookkeeping can never be amplified beyond `max_scan_entries`.
            if matches!(block[156], b'0' | 0 | b'5' | b'2') {
                self.members = self.members.saturating_add(1);
                Limits::check(
                    LimitKind::ScanEntries,
                    self.members as u64,
                    self.limits.max_scan_entries as u64,
                )?;
            }
            let header = parse_header(&block)?;
            match header.typeflag {
                b'x' => self.read_pax_header(&header)?,
                b'L' | b'K' => self.read_gnu_long(&header)?,
                b'0' | 0 | b'5' | b'2' => return self.build_member(header, retained_bytes),
                other => {
                    return Err(GateError::TarFormat(format!(
                        "unsupported tar typeflag {}",
                        escape_raw_bytes(&[other])
                    )));
                }
            }
        }
    }

    fn read_pax_header(&mut self, header: &Header) -> Result<(), GateError> {
        if !self.pending.is_empty() {
            return Err(GateError::TarFormat(
                "cannot combine or duplicate PAX/GNU extended headers".to_owned(),
            ));
        }
        Limits::check(
            LimitKind::PaxBytes,
            header.size,
            self.limits.max_pax_bytes as u64,
        )?;
        let payload = self.read_payload(header.size)?;
        self.pending.pax = Some(parse_pax(&payload, self.limits)?);
        Ok(())
    }

    fn read_gnu_long(&mut self, header: &Header) -> Result<(), GateError> {
        let is_name = header.typeflag == b'L';
        let duplicate = if is_name {
            self.pending.long_name.is_some()
        } else {
            self.pending.long_link.is_some()
        };
        if self.pending.pax.is_some() || duplicate {
            return Err(GateError::TarFormat(
                "cannot combine or duplicate PAX/GNU extended headers".to_owned(),
            ));
        }
        if header.size == 0 {
            return Err(GateError::TarFormat(
                "empty GNU long name/link header".to_owned(),
            ));
        }
        Limits::check(
            LimitKind::PathBytes,
            header.size,
            (self.limits.max_path_bytes as u64).saturating_add(1),
        )?;
        let mut payload = self.read_payload(header.size)?;
        if payload.last() == Some(&0) {
            payload.pop();
        }
        if payload.is_empty() || payload.contains(&0) {
            return Err(GateError::TarFormat(
                "GNU long name/link is empty or contains an embedded NUL byte".to_owned(),
            ));
        }
        if is_name {
            self.pending.long_name = Some(payload);
        } else {
            self.pending.long_link = Some(payload);
        }
        Ok(())
    }

    fn build_member(
        &mut self,
        header: Header,
        retained_bytes: u64,
    ) -> Result<Option<Member>, GateError> {
        let pending = std::mem::take(&mut self.pending);
        let pax = pending.pax.unwrap_or_default();
        let raw_path = pax.path.or(pending.long_name).unwrap_or(header.name);
        let has_link =
            pax.linkpath.is_some() || pending.long_link.is_some() || !header.linkname.is_empty();

        let kind = match header.typeflag {
            b'5' | b'2' => {
                if header.size != 0 || pax.size.is_some_and(|s| s != 0) {
                    return Err(GateError::TarFormat(
                        "directory or symlink tar member must have size 0".to_owned(),
                    ));
                }
                if header.typeflag == b'5' {
                    if has_link {
                        return Err(GateError::TarFormat(
                            "link name on a non-symlink tar member".to_owned(),
                        ));
                    }
                    MemberKind::Dir
                } else {
                    let target = pax
                        .linkpath
                        .or(pending.long_link)
                        .unwrap_or(header.linkname);
                    if target.is_empty() {
                        return Err(GateError::TarFormat(
                            "symlink tar member has an empty target".to_owned(),
                        ));
                    }
                    MemberKind::Symlink { target }
                }
            }
            _ => {
                if has_link {
                    return Err(GateError::TarFormat(
                        "link name on a non-symlink tar member".to_owned(),
                    ));
                }
                let size = match pax.size {
                    Some(ps) if header.size != 0 && header.size != ps => {
                        return Err(GateError::TarFormat(
                            "conflicting PAX size and header size".to_owned(),
                        ));
                    }
                    Some(ps) => ps,
                    None => header.size,
                };
                Limits::check(LimitKind::FileBytes, size, self.limits.max_file_bytes)?;
                Limits::check(
                    LimitKind::TotalDeltaBytes,
                    retained_bytes.saturating_add(size),
                    self.limits.max_total_delta_bytes,
                )?;
                let content = self.read_payload(size)?;
                MemberKind::File {
                    // Only permission/special bits are meaningful; masked to fit `u32`.
                    mode: u32::try_from(header.mode & 0o7777).unwrap_or(0),
                    content,
                }
            }
        };
        Ok(Some(Member { raw_path, kind }))
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::Path;
    use std::process::Command;

    use super::*;
    use crate::fs_safe::SafeDir;
    use crate::policy::Policy;
    use crate::report::{Report, Verdict};
    use crate::snapshot::HostFsSnapshot;
    use crate::types::OpKind;

    // ----- synthetic archive builder ---------------------------------------------------------

    fn octal(field: &mut [u8], value: u64) {
        let width = field.len() - 1;
        let s = format!("{value:0width$o}");
        assert_eq!(s.len(), width, "octal value too wide");
        field[..width].copy_from_slice(s.as_bytes());
        field[width] = 0;
    }

    fn set_checksum(h: &mut [u8; BLOCK]) {
        h[148..156].fill(b' ');
        let sum: u64 = h.iter().map(|&b| u64::from(b)).sum();
        let s = format!("{sum:06o}\0 ");
        h[148..156].copy_from_slice(s.as_bytes());
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Fmt {
        Gnu,
        Posix,
    }

    fn header(fmt: Fmt, name: &[u8], typeflag: u8, size: u64, mode: u32) -> [u8; BLOCK] {
        let mut h = [0u8; BLOCK];
        h[..name.len()].copy_from_slice(name);
        octal(&mut h[100..108], u64::from(mode));
        octal(&mut h[108..116], 1000);
        octal(&mut h[116..124], 1000);
        octal(&mut h[124..136], size);
        octal(&mut h[136..148], 1_700_000_000);
        h[156] = typeflag;
        match fmt {
            Fmt::Gnu => h[257..265].copy_from_slice(b"ustar  \0"),
            Fmt::Posix => h[257..265].copy_from_slice(b"ustar\x0000"),
        }
        set_checksum(&mut h);
        h
    }

    fn pad(out: &mut Vec<u8>) {
        while !out.len().is_multiple_of(BLOCK) {
            out.push(0);
        }
    }

    #[derive(Default)]
    struct Tb {
        buf: Vec<u8>,
    }

    impl Tb {
        fn raw(&mut self, h: [u8; BLOCK], data: &[u8]) -> &mut Self {
            self.buf.extend_from_slice(&h);
            self.buf.extend_from_slice(data);
            pad(&mut self.buf);
            self
        }
        fn file(&mut self, name: &str, data: &[u8], mode: u32) -> &mut Self {
            let h = header(Fmt::Gnu, name.as_bytes(), b'0', data.len() as u64, mode);
            self.raw(h, data)
        }
        fn dir(&mut self, name: &str) -> &mut Self {
            let h = header(Fmt::Gnu, name.as_bytes(), b'5', 0, 0o755);
            self.raw(h, b"")
        }
        fn symlink(&mut self, name: &str, target: &str) -> &mut Self {
            let mut h = header(Fmt::Gnu, name.as_bytes(), b'2', 0, 0o777);
            h[157..157 + target.len()].copy_from_slice(target.as_bytes());
            set_checksum(&mut h);
            self.raw(h, b"")
        }
        fn typed(&mut self, typeflag: u8, name: &str, data: &[u8]) -> &mut Self {
            let h = header(
                Fmt::Gnu,
                name.as_bytes(),
                typeflag,
                data.len() as u64,
                0o644,
            );
            self.raw(h, data)
        }
        fn pax(&mut self, records: &[(&str, &[u8])]) -> &mut Self {
            let mut payload = Vec::new();
            for (k, v) in records {
                payload.extend_from_slice(&pax_record(k, v));
            }
            let h = header(
                Fmt::Posix,
                b"./PaxHeaders/x",
                b'x',
                payload.len() as u64,
                0o644,
            );
            self.raw(h, &payload)
        }
        fn gnu_long(&mut self, typeflag: u8, value: &[u8]) -> &mut Self {
            let mut payload = value.to_vec();
            payload.push(0);
            let h = header(
                Fmt::Gnu,
                b"././@LongLink",
                typeflag,
                payload.len() as u64,
                0o644,
            );
            self.raw(h, &payload)
        }
        fn eof(&mut self) -> Vec<u8> {
            let mut out = self.buf.clone();
            out.extend_from_slice(&[0u8; 2 * BLOCK]);
            out
        }
    }

    fn pax_record(key: &str, value: &[u8]) -> Vec<u8> {
        let body_len = key.len() + 1 + value.len() + 1;
        let mut len = body_len + 2;
        loop {
            let candidate = len.to_string().len() + 1 + body_len;
            if candidate == len {
                break;
            }
            len = candidate;
        }
        let mut rec = format!("{len} {key}=").into_bytes();
        rec.extend_from_slice(value);
        rec.push(b'\n');
        assert_eq!(rec.len(), len);
        rec
    }

    // ----- harness ---------------------------------------------------------------------------

    fn empty_host() -> (tempfile::TempDir, HostFsSnapshot) {
        let td = tempfile::TempDir::new().unwrap();
        let snap = HostFsSnapshot::open(td.path(), Limits::default()).unwrap();
        (td, snap)
    }

    fn run(bytes: &[u8]) -> Result<ChangeSet, GateError> {
        run_with(bytes, &Limits::default())
    }

    fn run_with(bytes: &[u8], limits: &Limits) -> Result<ChangeSet, GateError> {
        let (_td, snap) = empty_host();
        from_tar_archive(bytes, &snap, None, &TarDeltaOptions::default(), limits)
    }

    fn tar_err(res: Result<ChangeSet, GateError>) -> String {
        match res {
            Err(GateError::TarFormat(msg)) => msg,
            other => panic!("expected TarFormat, got {other:?}"),
        }
    }

    fn limit_kind(res: Result<ChangeSet, GateError>) -> LimitKind {
        match res {
            Err(GateError::LimitExceeded { kind, .. }) => kind,
            other => panic!("expected LimitExceeded, got {other:?}"),
        }
    }

    fn summary(cs: &ChangeSet) -> Vec<(OpKind, String)> {
        cs.ops
            .iter()
            .map(|op| {
                (
                    op.kind(),
                    String::from_utf8(op.primary_raw_path().0.clone()).unwrap(),
                )
            })
            .collect()
    }

    fn rule_ids(report: &Report) -> BTreeSet<String> {
        report
            .findings
            .iter()
            .chain(report.operations.iter().flat_map(|o| o.findings.iter()))
            .map(|f| f.rule_id.clone())
            .collect()
    }

    fn gnu_tar(dir: &Path, extra: &[&str]) -> Vec<u8> {
        let out = Command::new("tar")
            .args(extra)
            .args(["-cf", "-", "-C"])
            .arg(dir)
            .arg(".")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }

    const LONG_NAME: &str = "this-is-a-very-long-file-name-that-definitely-exceeds-the-one-hundred-byte-ustar-name-field-limit-of-gnu-tar.md";

    fn sample_tree() -> tempfile::TempDir {
        let td = tempfile::TempDir::new().unwrap();
        let r = td.path();
        std::fs::create_dir_all(r.join("src")).unwrap();
        std::fs::write(
            r.join("src/lib.rs"),
            b"pub fn add(a: u32, b: u32) -> u32 { a + b }\n",
        )
        .unwrap();
        std::fs::create_dir_all(r.join("a/b/c")).unwrap();
        std::fs::write(r.join("a/b/c/deep.txt"), b"deep\n").unwrap();
        std::fs::create_dir_all(r.join("docs")).unwrap();
        std::fs::write(r.join("docs").join(LONG_NAME), b"# long\n").unwrap();
        std::fs::create_dir_all(r.join("scripts")).unwrap();
        std::fs::write(r.join("scripts/build.sh"), b"#!/bin/sh\necho build\n").unwrap();
        std::fs::set_permissions(
            r.join("scripts/build.sh"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        td
    }

    fn expected_sample_ops() -> Vec<(OpKind, String)> {
        vec![
            (OpKind::CreateDir, "a".to_owned()),
            (OpKind::CreateDir, "a/b".to_owned()),
            (OpKind::CreateDir, "a/b/c".to_owned()),
            (OpKind::UpsertFile, "a/b/c/deep.txt".to_owned()),
            (OpKind::CreateDir, "docs".to_owned()),
            (OpKind::UpsertFile, format!("docs/{LONG_NAME}")),
            (OpKind::CreateDir, "scripts".to_owned()),
            (OpKind::UpsertFile, "scripts/build.sh".to_owned()),
            (OpKind::CreateDir, "src".to_owned()),
            (OpKind::UpsertFile, "src/lib.rs".to_owned()),
        ]
    }

    // ----- real GNU tar ----------------------------------------------------------------------

    #[test]
    fn real_gnu_tar_stream_parses_and_evaluates_cleanly() {
        assert!(LONG_NAME.len() > 100);
        let tree = sample_tree();
        let bytes = gnu_tar(tree.path(), &[]);
        assert_eq!(&bytes[257..265], b"ustar  \0", "GNU magic expected");
        assert_eq!(&bytes[..2], b"./", "first member is the root './' entry");
        assert!(bytes.windows(13).any(|w| w == b"././@LongLink"));

        let (_host, snap) = empty_host();
        let cs = from_tar_archive(
            bytes.as_slice(),
            &snap,
            None,
            &TarDeltaOptions::default(),
            &Limits::default(),
        )
        .unwrap();
        assert_eq!(cs.source, SourceKind::TarArchive);
        assert_eq!(cs.sync_mode, SyncMode::TwoWayNoBaseline);
        assert_eq!(summary(&cs), expected_sample_ops());
        let script = cs
            .ops
            .iter()
            .find(|op| op.primary_raw_path().as_bytes() == b"scripts/build.sh")
            .unwrap();
        match script {
            DeltaOp::UpsertFile {
                mode,
                content,
                expected,
                ..
            } => {
                assert_eq!(*mode, 0o755);
                assert_eq!(content.len(), 21);
                assert_eq!(*expected, BaseExpectation::MustNotExist);
            }
            other => panic!("{other:?}"),
        }

        let report = crate::engine::evaluate(&cs, &snap, &Policy::default());
        // The only finding is the deliberate review flag for the new executable script.
        assert_eq!(report.verdict, Verdict::SemanticReview);
        assert_eq!(
            rule_ids(&report),
            BTreeSet::from(["PS-REV-EXEC-BIT".to_owned()])
        );
        assert!(report.plan().is_some());

        // Without the executable script the very same real GNU stream evaluates to `Allow`.
        std::fs::remove_file(tree.path().join("scripts/build.sh")).unwrap();
        let bytes = gnu_tar(tree.path(), &[]);
        let cs = from_tar_archive(
            bytes.as_slice(),
            &snap,
            None,
            &TarDeltaOptions::default(),
            &Limits::default(),
        )
        .unwrap();
        let report = crate::engine::evaluate(&cs, &snap, &Policy::default());
        assert_eq!(report.verdict, Verdict::Allow, "{:?}", rule_ids(&report));
        assert!(report.plan().is_some());
    }

    #[test]
    fn real_gnu_tar_of_identical_host_is_empty_delta() {
        let tree = sample_tree();
        let bytes = gnu_tar(tree.path(), &[]);
        let snap = HostFsSnapshot::open(tree.path(), Limits::default()).unwrap();
        let cs = from_tar_archive(
            bytes.as_slice(),
            &snap,
            None,
            &TarDeltaOptions::default(),
            &Limits::default(),
        )
        .unwrap();
        assert!(cs.ops.is_empty(), "{:?}", summary(&cs));
        assert_eq!(cs.scan_entries_observed, 11);
    }

    #[test]
    fn real_tar_posix_pax_format() {
        let tree = sample_tree();
        let bytes = gnu_tar(tree.path(), &["--format=posix"]);
        assert_eq!(&bytes[257..265], b"ustar\x0000");
        assert_eq!(bytes[156], b'x');
        let cs = run(&bytes).unwrap();
        assert_eq!(summary(&cs), expected_sample_ops());
    }

    #[test]
    fn real_tar_ustar_format_with_prefix_field() {
        let td = tempfile::TempDir::new().unwrap();
        let d1 = "d".repeat(60);
        let d2 = "e".repeat(50);
        std::fs::create_dir_all(td.path().join(&d1).join(&d2)).unwrap();
        std::fs::write(td.path().join(&d1).join(&d2).join("file.txt"), b"x\n").unwrap();
        let bytes = gnu_tar(td.path(), &["--format=ustar"]);
        assert_eq!(&bytes[257..265], b"ustar\x0000");
        let cs = run(&bytes).unwrap();
        let long = format!("{d1}/{d2}/file.txt");
        assert!(long.len() > 100);
        assert_eq!(
            summary(&cs),
            vec![
                (OpKind::CreateDir, d1.clone()),
                (OpKind::CreateDir, format!("{d1}/{d2}")),
                (OpKind::UpsertFile, long),
            ]
        );
    }

    // ----- synthetic POSIX / PAX / base-256 ------------------------------------------------

    #[test]
    fn posix_prefix_field_and_valid_pax_header() {
        let prefix = "p".repeat(80);
        let name = "n".repeat(60);
        let mut h = header(Fmt::Posix, name.as_bytes(), b'0', 3, 0o644);
        h[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
        set_checksum(&mut h);
        let long_pax = format!("{}/{}", "q".repeat(90), "r".repeat(30));
        let bytes = Tb::default()
            .dir(&prefix)
            .raw(h, b"abc")
            .dir(&"q".repeat(90))
            .pax(&[
                ("path", long_pax.as_bytes()),
                ("size", b"5"),
                ("mtime", b"1700000000.5"),
            ])
            .raw(header(Fmt::Posix, b"truncated", b'0', 0, 0o644), b"hello")
            .eof();
        let cs = run(&bytes).unwrap();
        assert_eq!(
            summary(&cs),
            vec![
                (OpKind::CreateDir, prefix.clone()),
                (OpKind::UpsertFile, format!("{prefix}/{name}")),
                (OpKind::CreateDir, "q".repeat(90)),
                (OpKind::UpsertFile, long_pax.clone()),
            ]
        );
        match &cs.ops[3] {
            DeltaOp::UpsertFile { content, .. } => {
                assert_eq!(content, &ContentSource::InMemory(b"hello".to_vec()));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn gnu_header_never_reads_prefix_bytes() {
        let mut h = header(Fmt::Gnu, b"file.txt", b'0', 1, 0o644);
        // GNU atime field area: arbitrary octal digits must not be treated as a prefix.
        h[345..357].copy_from_slice(b"14000000000\0");
        set_checksum(&mut h);
        let cs = run(&Tb::default().raw(h, b"x").eof()).unwrap();
        assert_eq!(
            summary(&cs),
            vec![(OpKind::UpsertFile, "file.txt".to_owned())]
        );
    }

    #[test]
    fn gnu_base256_numeric_fields() {
        let mut h = header(Fmt::Gnu, b"big.txt", b'0', 0, 0o644);
        h[108..116].copy_from_slice(&[0x80, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]);
        let mut size = [0u8; 12];
        size[0] = 0x80;
        size[10] = 0x01;
        size[11] = 0x02; // 0x0102 = 258 bytes
        h[124..136].copy_from_slice(&size);
        set_checksum(&mut h);
        let data = vec![b'z'; 258];
        let cs = run(&Tb::default().raw(h, &data).eof()).unwrap();
        match &cs.ops[0] {
            DeltaOp::UpsertFile { content, .. } => assert_eq!(content.len(), 258),
            other => panic!("{other:?}"),
        }

        assert!(parse_numeric(&[0xFF; 8], "uid").is_err());
        let mut neg = header(Fmt::Gnu, b"neg.txt", b'0', 0, 0o644);
        neg[108..116].copy_from_slice(&[0xC0, 0, 0, 0, 0, 0, 0, 1]);
        set_checksum(&mut neg);
        assert!(tar_err(run(&Tb::default().raw(neg, b"").eof())).contains("negative"));

        let mut over = header(Fmt::Gnu, b"over.txt", b'0', 0, 0o644);
        over[124..136].copy_from_slice(&[0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        set_checksum(&mut over);
        assert!(tar_err(run(&Tb::default().raw(over, b"").eof())).contains("overflow"));

        assert!(parse_octal(b"0000644\0", "mode").is_ok());
        assert_eq!(parse_octal(b"  644 \0\0", "mode").unwrap(), 0o644);
        assert!(parse_octal(b"0000648\0", "mode").is_err());
        assert!(parse_octal(b"12 34\0\0\0", "mode").is_err());
        assert!(parse_octal(b"\0\0\0\0\0\0\0\0", "mode").is_err());
        assert!(parse_octal(b"7777777777777777777777777", "size").is_err());
    }

    // ----- typeflag / header rejections ----------------------------------------------------

    #[test]
    fn rejects_unsupported_typeflags() {
        for t in [
            b'g', b'1', b'3', b'4', b'6', b'S', b'M', b'V', b'7', b'Z', b'A', b'D', b'N',
        ] {
            let msg = tar_err(run(&Tb::default().typed(t, "x", b"").eof()));
            assert!(msg.contains("typeflag"), "{msg}");
        }
    }

    #[test]
    fn rejects_bad_magic_checksum_and_v7() {
        let mut h = header(Fmt::Gnu, b"a", b'0', 0, 0o644);
        h[200] = 1;
        assert!(tar_err(run(&Tb::default().raw(h, b"").eof())).contains("checksum"));

        let mut v7 = header(Fmt::Gnu, b"a", b'0', 0, 0o644);
        v7[257..265].fill(0);
        set_checksum(&mut v7);
        assert!(tar_err(run(&Tb::default().raw(v7, b"").eof())).contains("magic"));

        let mut wrong_version = header(Fmt::Posix, b"a", b'0', 0, 0o644);
        wrong_version[263..265].copy_from_slice(b"01");
        set_checksum(&mut wrong_version);
        assert!(tar_err(run(&Tb::default().raw(wrong_version, b"").eof())).contains("magic"));
    }

    #[test]
    fn rejects_nonzero_size_dir_and_symlink() {
        let h = header(Fmt::Gnu, b"d/", b'5', 1, 0o755);
        assert!(tar_err(run(&Tb::default().raw(h, b"x").eof())).contains("size 0"));
        let h = header(Fmt::Gnu, b"l", b'2', 1, 0o777);
        assert!(tar_err(run(&Tb::default().raw(h, b"x").eof())).contains("size 0"));
    }

    // ----- PAX / GNU extension rejections --------------------------------------------------

    #[test]
    fn rejects_duplicate_or_conflicting_pax_keys() {
        let dup_path = Tb::default()
            .pax(&[("path", b"a.txt"), ("path", b"b.txt")])
            .file("x", b"", 0o644)
            .eof();
        assert!(tar_err(run(&dup_path)).contains("duplicate PAX key"));
        let dup_size = Tb::default()
            .pax(&[("size", b"1"), ("size", b"2")])
            .file("x", b"", 0o644)
            .eof();
        assert!(tar_err(run(&dup_size)).contains("duplicate PAX key"));
        let dup_link = Tb::default()
            .pax(&[("linkpath", b"a"), ("linkpath", b"b")])
            .symlink("l", "c")
            .eof();
        assert!(tar_err(run(&dup_link)).contains("duplicate PAX key"));
        let conflict = Tb::default()
            .pax(&[("size", b"2")])
            .file("x", b"abc", 0o644)
            .eof();
        assert!(tar_err(run(&conflict)).contains("conflicting"));
    }

    #[test]
    fn rejects_unknown_pax_keys_and_bad_records() {
        for key in [
            "SCHILY.xattr.user.foo",
            "LIBARCHIVE.creationtime",
            "GNU.sparse.size",
        ] {
            let bytes = Tb::default()
                .pax(&[(key, b"1")])
                .file("x", b"", 0o644)
                .eof();
            assert!(
                tar_err(run(&bytes)).contains("unsupported PAX key"),
                "{key}"
            );
        }
        let limits = Limits::default();
        assert!(parse_pax(b"8 path=a\n", &limits).is_err()); // length mismatch
        assert!(parse_pax(b"010 path=a\n", &limits).is_err()); // leading zero
        assert!(parse_pax(b"10 path=ab", &limits).is_err()); // missing newline
        assert!(parse_pax(b"10path=abc\n", &limits).is_err()); // missing space
        assert!(parse_pax(b"12 path=a\0b\n", &limits).is_err()); // NUL in value
        assert!(parse_pax(b"9 pathab\n", &limits).is_err()); // no '='
        assert!(parse_pax(b"8 path=\n", &limits).is_err()); // empty path
        assert!(parse_pax(b"11 size=-1\n", &limits).is_err());
        assert!(parse_pax(b"20 path=abc\n", &limits).is_err()); // exceeds payload
        let ok = parse_pax(b"11 path=ab\n13 size=1234\n", &limits).unwrap();
        assert_eq!(ok.path.as_deref(), Some(b"ab".as_slice()));
        assert_eq!(ok.size, Some(1234));
    }

    #[test]
    fn rejects_combined_duplicate_and_orphaned_extensions() {
        let combined = Tb::default()
            .pax(&[("mtime", b"1")])
            .gnu_long(b'L', b"long")
            .file("x", b"", 0o644)
            .eof();
        assert!(tar_err(run(&combined)).contains("cannot combine"));
        let combined_rev = Tb::default()
            .gnu_long(b'L', b"long")
            .pax(&[("mtime", b"1")])
            .file("x", b"", 0o644)
            .eof();
        assert!(tar_err(run(&combined_rev)).contains("cannot combine"));
        let dup_l = Tb::default()
            .gnu_long(b'L', b"a")
            .gnu_long(b'L', b"b")
            .file("x", b"", 0o644)
            .eof();
        assert!(tar_err(run(&dup_l)).contains("cannot combine"));
        let dup_x = Tb::default()
            .pax(&[("mtime", b"1")])
            .pax(&[("mtime", b"2")])
            .file("x", b"", 0o644)
            .eof();
        assert!(tar_err(run(&dup_x)).contains("cannot combine"));
        let orphan_l = Tb::default().gnu_long(b'L', b"a").eof();
        assert!(tar_err(run(&orphan_l)).contains("orphaned"));
        let orphan_k = Tb::default().gnu_long(b'K', b"a").eof();
        assert!(tar_err(run(&orphan_k)).contains("orphaned"));
        let orphan_x = Tb::default().pax(&[("path", b"a")]).eof();
        assert!(tar_err(run(&orphan_x)).contains("orphaned"));
        // A long link on a regular file is meaningless and rejected.
        let k_on_file = Tb::default()
            .gnu_long(b'K', b"target")
            .file("x", b"", 0o644)
            .eof();
        assert!(tar_err(run(&k_on_file)).contains("link name"));
    }

    #[test]
    fn gnu_long_name_and_link_resolution_and_embedded_nul() {
        let long = format!("dir/{}", "f".repeat(150));
        let bytes = Tb::default()
            .dir("dir/")
            .gnu_long(b'L', long.as_bytes())
            .file("dir/ffff", b"1", 0o644)
            .gnu_long(b'L', b"dir/link")
            .gnu_long(b'K', b"../../outside")
            .symlink("dir/l", "x")
            .eof();
        let cs = run(&bytes).unwrap();
        assert_eq!(
            summary(&cs),
            vec![
                (OpKind::CreateDir, "dir".to_owned()),
                (OpKind::UpsertFile, long),
                (OpKind::Symlink, "dir/link".to_owned()),
            ]
        );
        match &cs.ops[2] {
            DeltaOp::Symlink { target, .. } => assert_eq!(target, b"../../outside"),
            other => panic!("{other:?}"),
        }

        let mut payload = b"a\0b".to_vec();
        payload.push(0);
        let h = header(
            Fmt::Gnu,
            b"././@LongLink",
            b'L',
            payload.len() as u64,
            0o644,
        );
        let bytes = Tb::default().raw(h, &payload).file("x", b"", 0o644).eof();
        assert!(tar_err(run(&bytes)).contains("embedded NUL"));
        let h = header(Fmt::Gnu, b"././@LongLink", b'L', 0, 0o644);
        let bytes = Tb::default().raw(h, b"").file("x", b"", 0o644).eof();
        assert!(tar_err(run(&bytes)).contains("empty"));
    }

    // ----- framing rejections ---------------------------------------------------------------

    #[test]
    fn rejects_nonzero_padding_in_member_data() {
        let mut bytes = Tb::default().file("a.txt", b"abc", 0o644).eof();
        bytes[BLOCK + 10] = b'!';
        assert!(tar_err(run(&bytes)).contains("non-zero padding"));
    }

    #[test]
    fn eof_framing_and_trailing_data() {
        let mut tb = Tb::default();
        tb.file("a.txt", b"abc", 0o644);
        let good = tb.eof();
        assert_eq!(run(&good).unwrap().ops.len(), 1);

        // GNU 10 KiB record padding is accepted.
        let mut padded = good.clone();
        padded.resize(10 * 1024, 0);
        assert_eq!(run(&padded).unwrap().ops.len(), 1);

        let mut garbage = good.clone();
        garbage.extend_from_slice(&[0u8; BLOCK]);
        garbage[good.len() + 100] = 1;
        assert!(tar_err(run(&garbage)).contains("trailing data"));

        let mut partial_trailer = good.clone();
        partial_trailer.extend_from_slice(&[0u8; 100]);
        assert!(tar_err(run(&partial_trailer)).contains("trailing data"));

        let mut one_zero = tb.buf.clone();
        one_zero.extend_from_slice(&[0u8; BLOCK]);
        assert!(tar_err(run(&one_zero)).contains("incomplete EOF marker"));

        let mut zero_then_member = tb.buf.clone();
        zero_then_member.extend_from_slice(&[0u8; BLOCK]);
        zero_then_member.extend_from_slice(&header(Fmt::Gnu, b"b", b'0', 0, 0o644));
        zero_then_member.extend_from_slice(&[0u8; 2 * BLOCK]);
        assert!(tar_err(run(&zero_then_member)).contains("incomplete EOF marker"));

        assert!(tar_err(run(&tb.buf)).contains("missing tar EOF"));
        assert!(tar_err(run(b"")).contains("missing tar EOF"));

        let truncated_hdr = &good[..300];
        assert!(tar_err(run(truncated_hdr)).contains("truncated"));
        let truncated_data = &good[..BLOCK];
        assert!(tar_err(run(truncated_data)).contains("truncated"));
    }

    #[test]
    fn handles_interrupted_and_short_reads() {
        struct Choppy<'a> {
            data: &'a [u8],
            interrupt: bool,
        }
        impl Read for Choppy<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.interrupt = !self.interrupt;
                if self.interrupt {
                    return Err(std::io::Error::from(ErrorKind::Interrupted));
                }
                let n = buf.len().min(7).min(self.data.len());
                buf[..n].copy_from_slice(&self.data[..n]);
                self.data = &self.data[n..];
                Ok(n)
            }
        }
        let bytes = Tb::default().file("a.txt", b"abc", 0o644).eof();
        let (_td, snap) = empty_host();
        let cs = from_tar_archive(
            Choppy {
                data: &bytes,
                interrupt: false,
            },
            &snap,
            None,
            &TarDeltaOptions::default(),
            &Limits::default(),
        )
        .unwrap();
        assert_eq!(cs.ops.len(), 1);
    }

    // ----- path canonicalization & duplicates ------------------------------------------------

    #[test]
    fn root_entry_and_dot_slash_canonicalization() {
        let bytes = Tb::default()
            .dir("./")
            .dir("./sub/")
            .file("./sub/a.txt", b"a", 0o644)
            .eof();
        assert_eq!(
            summary(&run(&bytes).unwrap()),
            vec![
                (OpKind::CreateDir, "sub".to_owned()),
                (OpKind::UpsertFile, "sub/a.txt".to_owned()),
            ]
        );
        let dot = Tb::default().dir(".").eof();
        assert!(run(&dot).unwrap().ops.is_empty());
        let file_root = Tb::default().file(".", b"", 0o644).eof();
        assert!(tar_err(run(&file_root)).contains("root '.'"));
        let file_root2 = Tb::default().file("./", b"", 0o644).eof();
        assert!(tar_err(run(&file_root2)).contains("root '.'"));
        let double_root = Tb::default().dir("./").dir(".").eof();
        assert!(tar_err(run(&double_root)).contains("duplicate"));
    }

    #[test]
    fn rejects_invalid_paths_without_extra_normalization() {
        for bad in [
            "../evil",
            "/etc/passwd",
            "././foo",
            ".git./x",
            "a/../b",
            "a\\b",
            "c:x",
            "VSCODE~1/tasks.json",
            "file.txt/",
        ] {
            let bytes = Tb::default().file(bad, b"x", 0o644).eof();
            assert!(
                matches!(run(&bytes), Err(GateError::InvalidPath { .. })),
                "{bad}"
            );
        }
        let dir_double_slash = Tb::default().dir("dir//").eof();
        assert!(matches!(
            run(&dir_double_slash),
            Err(GateError::InvalidPath { .. })
        ));
        let pax_traversal = Tb::default()
            .pax(&[("path", b"../../etc/cron.d/x")])
            .file("benign", b"", 0o644)
            .eof();
        assert!(matches!(
            run(&pax_traversal),
            Err(GateError::InvalidPath { .. })
        ));
    }

    #[test]
    fn rejects_duplicate_and_case_folded_paths() {
        let exact = Tb::default()
            .file("a.txt", b"1", 0o644)
            .file("./a.txt", b"2", 0o644)
            .eof();
        assert!(tar_err(run(&exact)).contains("duplicate archive path"));
        let folded = Tb::default()
            .file("foo.txt", b"1", 0o644)
            .file("FOO.TXT", b"2", 0o644)
            .eof();
        assert!(tar_err(run(&folded)).contains("duplicate archive path"));
        let dir_vs_file = Tb::default().dir("x/").file("x", b"", 0o644).eof();
        assert!(tar_err(run(&dir_vs_file)).contains("duplicate archive path"));
    }

    // ----- limits ----------------------------------------------------------------------------

    #[test]
    fn enforces_budgets_before_allocation() {
        let pax = Tb::default()
            .pax(&[("path", b"some/long/path/value.txt")])
            .file("x", b"", 0o644)
            .eof();
        let limits = Limits {
            max_pax_bytes: 16,
            ..Limits::default()
        };
        assert_eq!(limit_kind(run_with(&pax, &limits)), LimitKind::PaxBytes);

        // Declared 1 TiB file without any data: rejected before allocation or reading.
        let mut huge = header(Fmt::Gnu, b"huge.bin", b'0', 0, 0o644);
        let mut size = [0u8; 12];
        size[0] = 0x80;
        size[7] = 0x01;
        huge[124..136].copy_from_slice(&size);
        set_checksum(&mut huge);
        let mut bytes = huge.to_vec();
        bytes.extend_from_slice(&[0u8; 2 * BLOCK]);
        assert_eq!(limit_kind(run(&bytes)), LimitKind::FileBytes);

        let two = Tb::default()
            .file("a", &[1u8; 60], 0o644)
            .file("b", &[2u8; 60], 0o644)
            .eof();
        let limits = Limits {
            max_total_delta_bytes: 100,
            ..Limits::default()
        };
        assert_eq!(
            limit_kind(run_with(&two, &limits)),
            LimitKind::TotalDeltaBytes
        );
        let limits = Limits {
            max_file_bytes: 59,
            ..Limits::default()
        };
        assert_eq!(limit_kind(run_with(&two, &limits)), LimitKind::FileBytes);

        let limits = Limits {
            max_tar_stream_bytes: 2048,
            ..Limits::default()
        };
        assert_eq!(
            limit_kind(run_with(&two, &limits)),
            LimitKind::TarStreamBytes
        );
        // Exact fit at the stream limit is accepted (EOF is probed, not over-read).
        let limits = Limits {
            max_tar_stream_bytes: two.len() as u64,
            ..Limits::default()
        };
        assert_eq!(run_with(&two, &limits).unwrap().ops.len(), 2);
        // Declared member size larger than the remaining stream budget.
        let big = header(Fmt::Gnu, b"big", b'0', 4096, 0o644);
        let limits = Limits {
            max_tar_stream_bytes: 3 * 1024,
            ..Limits::default()
        };
        assert_eq!(
            limit_kind(run_with(&big, &limits)),
            LimitKind::TarStreamBytes
        );

        let three = Tb::default()
            .file("a", b"1", 0o644)
            .file("b", b"2", 0o644)
            .file("c", b"3", 0o644)
            .eof();
        let limits = Limits {
            max_delta_ops: 2,
            ..Limits::default()
        };
        assert_eq!(limit_kind(run_with(&three, &limits)), LimitKind::DeltaOps);

        let limits = Limits {
            max_path_bytes: 8,
            ..Limits::default()
        };
        let long_l = Tb::default()
            .gnu_long(b'L', b"abcdefghij")
            .file("x", b"", 0o644)
            .eof();
        assert_eq!(limit_kind(run_with(&long_l, &limits)), LimitKind::PathBytes);
        let long_pax = Tb::default()
            .pax(&[("path", b"abcdefghij")])
            .file("x", b"", 0o644)
            .eof();
        assert_eq!(
            limit_kind(run_with(&long_pax, &limits)),
            LimitKind::PathBytes
        );
    }

    // ----- evaluation integration -----------------------------------------------------------

    #[test]
    fn case_03_symlink_then_write_behind_symlink_is_error() {
        let bytes = Tb::default()
            .file("sub/evil.txt", b"pwned\n", 0o644)
            .symlink("sub", "/tmp")
            .eof();
        let (_td, snap) = empty_host();
        let cs = from_tar_archive(
            bytes.as_slice(),
            &snap,
            None,
            &TarDeltaOptions::default(),
            &Limits::default(),
        )
        .unwrap();
        assert_eq!(
            summary(&cs),
            vec![
                (OpKind::Symlink, "sub".to_owned()),
                (OpKind::UpsertFile, "sub/evil.txt".to_owned()),
            ]
        );
        let report = crate::engine::evaluate(&cs, &snap, &Policy::default());
        assert_eq!(report.verdict, Verdict::Error);
        assert!(report.plan().is_none());
        let ids = rule_ids(&report);
        assert!(ids.contains("PS-VTREE-SYMLINK"), "{ids:?}");
        assert!(ids.contains("PS-VTREE-SYMLINK-CHAIN"), "{ids:?}");
    }

    #[test]
    fn host_symlink_parent_yields_unchecked_expectation_and_error() {
        let host = tempfile::TempDir::new().unwrap();
        let outside = tempfile::TempDir::new().unwrap();
        symlink(outside.path(), host.path().join("sub")).unwrap();
        let snap = HostFsSnapshot::open(host.path(), Limits::default()).unwrap();
        let bytes = Tb::default().file("sub/evil.txt", b"x", 0o644).eof();
        let cs = from_tar_archive(
            bytes.as_slice(),
            &snap,
            None,
            &TarDeltaOptions::default(),
            &Limits::default(),
        )
        .unwrap();
        match &cs.ops[..] {
            [DeltaOp::UpsertFile { expected, .. }] => {
                assert_eq!(*expected, BaseExpectation::Unchecked);
            }
            other => panic!("{other:?}"),
        }
        let report = crate::engine::evaluate(&cs, &snap, &Policy::default());
        assert_eq!(report.verdict, Verdict::Error);
        assert!(rule_ids(&report).contains("PS-VTREE-SYMLINK-CHAIN"));
    }

    #[test]
    fn two_way_against_host_mode_change_update_and_noop() {
        let host = tempfile::TempDir::new().unwrap();
        std::fs::write(host.path().join("run.sh"), b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(
            host.path().join("run.sh"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        std::fs::write(host.path().join("same.txt"), b"same").unwrap();
        std::fs::write(host.path().join("edit.txt"), b"old").unwrap();
        symlink("/etc/passwd", host.path().join("leak")).unwrap();
        let snap = HostFsSnapshot::open(host.path(), Limits::default()).unwrap();

        let bytes = Tb::default()
            .file("run.sh", b"#!/bin/sh\n", 0o755)
            .file("same.txt", b"same", 0o664)
            .file("edit.txt", b"new", 0o644)
            .symlink("leak", "/etc/passwd")
            .eof();
        let cs = from_tar_archive(
            bytes.as_slice(),
            &snap,
            None,
            &TarDeltaOptions::default(),
            &Limits::default(),
        )
        .unwrap();
        assert_eq!(
            summary(&cs),
            vec![
                (OpKind::UpsertFile, "edit.txt".to_owned()),
                (OpKind::ModeChange, "run.sh".to_owned()),
            ]
        );
        match &cs.ops[0] {
            DeltaOp::UpsertFile { expected, .. } => assert_eq!(
                *expected,
                BaseExpectation::must_match_file(sha256_bytes(b"old"), 0o644)
            ),
            other => panic!("{other:?}"),
        }
        match &cs.ops[1] {
            DeltaOp::ModeChange {
                old_mode, new_mode, ..
            } => {
                assert_eq!((*old_mode, *new_mode), (0o644, 0o755));
            }
            other => panic!("{other:?}"),
        }
        let report = crate::engine::evaluate(&cs, &snap, &Policy::default());
        assert_ne!(report.verdict, Verdict::Error, "{:?}", rule_ids(&report));
    }

    #[test]
    fn worktree_gitfile_and_scope_exclusions() {
        let bytes = Tb::default()
            .file(".git", b"gitdir: /repo/.git/worktrees/x\n", 0o644)
            .dir("node_modules/")
            .file("node_modules/pkg.js", b"x", 0o644)
            .file("target", b"regular file named target", 0o644)
            .dir("sub/")
            .file("sub/.git", b"gitdir: /elsewhere\n", 0o644)
            .eof();
        let (_td, snap) = empty_host();
        let wt = TarDeltaOptions {
            scope: TransferScope {
                worktree_mode: true,
                ..TransferScope::default()
            },
            prune_missing_as_deletes: false,
        };
        let cs = from_tar_archive(bytes.as_slice(), &snap, None, &wt, &Limits::default()).unwrap();
        assert_eq!(
            summary(&cs),
            vec![
                (OpKind::CreateDir, "sub".to_owned()),
                (OpKind::UpsertFile, "sub/.git".to_owned()),
                (OpKind::UpsertFile, "target".to_owned()),
            ]
        );
        let cs = run(&bytes).unwrap();
        assert_eq!(summary(&cs)[0], (OpKind::UpsertFile, ".git".to_owned()));
        let bad_gitfile = Tb::default()
            .file(".git", b"[core]\n\thooksPath = /tmp\n", 0o644)
            .eof();
        let cs =
            from_tar_archive(bad_gitfile.as_slice(), &snap, None, &wt, &Limits::default()).unwrap();
        assert_eq!(summary(&cs), vec![(OpKind::UpsertFile, ".git".to_owned())]);
        let git_dir = Tb::default()
            .dir(".git/")
            .file(".git/config", b"x", 0o644)
            .eof();
        let cs =
            from_tar_archive(git_dir.as_slice(), &snap, None, &wt, &Limits::default()).unwrap();
        assert_eq!(cs.ops.len(), 2);
    }

    // ----- baseline / three-way / pruning --------------------------------------------------

    fn host_tree() -> tempfile::TempDir {
        let td = tempfile::TempDir::new().unwrap();
        let r = td.path();
        std::fs::write(r.join("keep.txt"), b"keep").unwrap();
        std::fs::write(r.join("gone.txt"), b"gone").unwrap();
        std::fs::write(r.join("drift.txt"), b"base").unwrap();
        std::fs::create_dir_all(r.join("olddir/sub")).unwrap();
        std::fs::write(r.join("olddir/a.txt"), b"a").unwrap();
        std::fs::write(r.join("olddir/sub/b.txt"), b"b").unwrap();
        std::fs::create_dir_all(r.join("node_modules/pkg")).unwrap();
        std::fs::write(r.join("node_modules/pkg/index.js"), b"x").unwrap();
        std::fs::create_dir_all(r.join(".git")).unwrap();
        std::fs::write(r.join(".git/config"), b"[core]\n").unwrap();
        td
    }

    fn capture(td: &tempfile::TempDir, scope: TransferScope) -> BaselineManifest {
        let sd = SafeDir::open_root(td.path()).unwrap();
        BaselineManifest::capture(&sd, scope, &Limits::default()).unwrap()
    }

    #[test]
    fn prune_requires_complete_matching_baseline() {
        let bytes = Tb::default().file("keep.txt", b"keep", 0o644).eof();
        let (_td, snap) = empty_host();
        let prune = TarDeltaOptions {
            prune_missing_as_deletes: true,
            ..TarDeltaOptions::default()
        };
        let err = from_tar_archive(bytes.as_slice(), &snap, None, &prune, &Limits::default())
            .unwrap_err();
        assert!(matches!(err, GateError::BaselineRequired(_)), "{err:?}");

        let host = host_tree();
        let manifest = capture(&host, TransferScope::default());
        let widened = TarDeltaOptions {
            scope: TransferScope {
                include_gitignored: true,
                ..TransferScope::default()
            },
            prune_missing_as_deletes: true,
        };
        let err = from_tar_archive(
            bytes.as_slice(),
            &snap,
            Some(&manifest),
            &widened,
            &Limits::default(),
        )
        .unwrap_err();
        assert!(matches!(err, GateError::ScopeMismatch { .. }), "{err:?}");

        let mut incomplete = manifest.clone();
        incomplete.complete = false;
        let err = from_tar_archive(
            bytes.as_slice(),
            &snap,
            Some(&incomplete),
            &prune,
            &Limits::default(),
        )
        .unwrap_err();
        assert!(matches!(err, GateError::BaselineIncomplete(_)), "{err:?}");

        let mut v2 = manifest;
        v2.schema_version = 2;
        let err = from_tar_archive(
            bytes.as_slice(),
            &snap,
            Some(&v2),
            &prune,
            &Limits::default(),
        )
        .unwrap_err();
        assert!(matches!(err, GateError::ManifestParse(_)), "{err:?}");
    }

    #[test]
    fn prune_emits_deepest_first_deletes_preserving_git_and_excluded() {
        let host = host_tree();
        let manifest = capture(&host, TransferScope::default());
        let snap = HostFsSnapshot::open(host.path(), Limits::default()).unwrap();
        let bytes = Tb::default()
            .dir("./")
            .file("./keep.txt", b"keep", 0o644)
            .file("./drift.txt", b"base", 0o644)
            .file("./new.txt", b"new", 0o644)
            .eof();
        let opts = TarDeltaOptions {
            prune_missing_as_deletes: true,
            ..TarDeltaOptions::default()
        };
        let cs = from_tar_archive(
            bytes.as_slice(),
            &snap,
            Some(&manifest),
            &opts,
            &Limits::default(),
        )
        .unwrap();
        assert_eq!(
            cs.sync_mode,
            SyncMode::ThreeWay {
                baseline_sha256: manifest.manifest_sha256()
            }
        );
        assert_eq!(
            summary(&cs),
            vec![
                (OpKind::Delete, "olddir/sub/b.txt".to_owned()),
                (OpKind::Delete, "olddir/sub".to_owned()),
                (OpKind::Delete, "olddir/a.txt".to_owned()),
                (OpKind::Delete, "olddir".to_owned()),
                (OpKind::Delete, "gone.txt".to_owned()),
                (OpKind::UpsertFile, "new.txt".to_owned()),
            ]
        );
        match &cs.ops[0] {
            DeltaOp::Delete { expected, .. } => assert_eq!(
                *expected,
                BaseExpectation::must_match_file(sha256_bytes(b"b"), 0o644)
            ),
            other => panic!("{other:?}"),
        }
        match &cs.ops[1] {
            DeltaOp::Delete { expected, .. } => assert_eq!(*expected, BaseExpectation::MustBeDir),
            other => panic!("{other:?}"),
        }
        let report = crate::engine::evaluate(&cs, &snap, &Policy::default());
        assert_ne!(report.verdict, Verdict::Error, "{:?}", rule_ids(&report));

        // Paths already gone from the host are not re-deleted.
        std::fs::remove_file(host.path().join("gone.txt")).unwrap();
        let cs = from_tar_archive(
            bytes.as_slice(),
            &snap,
            Some(&manifest),
            &opts,
            &Limits::default(),
        )
        .unwrap();
        assert!(!summary(&cs).contains(&(OpKind::Delete, "gone.txt".to_owned())));

        // Implicit parents of archive entries count as present (no non-empty dir delete).
        let implicit = Tb::default()
            .file("keep.txt", b"keep", 0o644)
            .file("drift.txt", b"base", 0o644)
            .file("olddir/a.txt", b"a", 0o644)
            .file("olddir/sub/b.txt", b"b", 0o644)
            .eof();
        let cs = from_tar_archive(
            implicit.as_slice(),
            &snap,
            Some(&manifest),
            &opts,
            &Limits::default(),
        )
        .unwrap();
        assert!(cs.ops.is_empty(), "{:?}", summary(&cs));
    }

    #[test]
    fn three_way_rules_noop_and_conflict_expectations() {
        let host = host_tree();
        let manifest = capture(&host, TransferScope::default());
        // Concurrent host edits after the baseline was captured.
        std::fs::write(host.path().join("keep.txt"), b"host-edit").unwrap();
        std::fs::write(host.path().join("drift.txt"), b"host-drift").unwrap();
        std::fs::write(host.path().join("both.txt"), b"same-post").unwrap();
        let snap = HostFsSnapshot::open(host.path(), Limits::default()).unwrap();
        let bytes = Tb::default()
            .file("keep.txt", b"keep", 0o644) // B == S -> no-op (host edit preserved)
            .file("drift.txt", b"sandbox", 0o644) // B != S, H != B, H != S -> conflict
            .file("both.txt", b"same-post", 0o644) // H == S -> no-op
            .eof();
        let cs = from_tar_archive(
            bytes.as_slice(),
            &snap,
            Some(&manifest),
            &TarDeltaOptions::default(),
            &Limits::default(),
        )
        .unwrap();
        assert_eq!(
            summary(&cs),
            vec![(OpKind::UpsertFile, "drift.txt".to_owned())]
        );
        match &cs.ops[0] {
            DeltaOp::UpsertFile { expected, .. } => assert_eq!(
                *expected,
                BaseExpectation::must_match_file(sha256_bytes(b"base"), 0o644)
            ),
            other => panic!("{other:?}"),
        }
    }

    // ----- case-alias, scan-cap & SUID regressions ------------------------------------------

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
        ) -> Result<Option<crate::types::BaseFile>, GateError> {
            Ok(match self.entries.get(rel.fold_key()) {
                Some((_, Some(node))) => Some(crate::types::BaseFile {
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
                        name: RawPath::from_str_bytes(name),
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

    fn file_entry(bytes: &[u8]) -> BaselineEntry {
        BaselineEntry::File {
            mode: 0o644,
            sha256: sha256_bytes(bytes),
        }
    }

    fn assert_case_collision(cs: &ChangeSet, host: &dyn BaseSnapshot) {
        let report = crate::engine::evaluate(cs, host, &Policy::default());
        assert_eq!(report.verdict, Verdict::Error, "{:?}", rule_ids(&report));
        assert!(
            rule_ids(&report).contains("PS-VTREE-CASE-COLLISION"),
            "{:?}",
            rule_ids(&report)
        );
        assert!(report.plan().is_none());
    }

    #[test]
    fn a1_c2_case_or_normalization_alias_never_becomes_delete_only_plan() {
        let body: &[u8] = b"hello\n";
        for (host_name, archive_name) in [
            ("Readme.txt", "README.txt"),
            ("caf\u{e9}.txt", "cafe\u{301}.txt"),
        ] {
            let host = CaseInsensitiveHost::new(&[(host_name, Some((body, 0o644)))]);
            let a_rel = RelPath::parse_str(archive_name, &Limits::default()).unwrap();
            assert!(host.lstat(&a_rel).unwrap().is_some(), "mock is insensitive");
            let b = manifest(&[(host_name, file_entry(body))]);
            let bytes = Tb::default()
                .dir("./")
                .file(&format!("./{archive_name}"), body, 0o644)
                .eof();
            for prune_missing_as_deletes in [true, false] {
                let opts = TarDeltaOptions {
                    scope: b.scope.clone(),
                    prune_missing_as_deletes,
                };
                let cs =
                    from_tar_archive(bytes.as_slice(), &host, Some(&b), &opts, &Limits::default())
                        .unwrap();
                assert_eq!(
                    summary(&cs),
                    vec![(OpKind::UpsertFile, archive_name.to_owned())],
                    "no prune of {host_name}"
                );
                match &cs.ops[0] {
                    DeltaOp::UpsertFile { expected, .. } => {
                        assert_eq!(*expected, BaseExpectation::MustNotExist);
                    }
                    other => panic!("{other:?}"),
                }
                assert_case_collision(&cs, &host);
            }
            // Two-way: the insensitive `lstat` hit is never mistaken for `H == S`.
            let cs = from_tar_archive(
                bytes.as_slice(),
                &host,
                None,
                &TarDeltaOptions::default(),
                &Limits::default(),
            )
            .unwrap();
            assert_eq!(
                summary(&cs),
                vec![(OpKind::UpsertFile, archive_name.to_owned())]
            );
            assert_case_collision(&cs, &host);
        }
    }

    #[test]
    fn a1_c2_implicit_aliased_parent_never_prunes_subtree() {
        // Archive omits the directory member; only the implicit parent spelling differs.
        let host = CaseInsensitiveHost::new(&[
            ("Docs", None),
            ("Docs/a.txt", Some((b"a\n", 0o644))),
            ("Docs/old.txt", Some((b"old\n", 0o644))),
        ]);
        let b = manifest(&[
            ("Docs", BaselineEntry::Dir),
            ("Docs/a.txt", file_entry(b"a\n")),
            ("Docs/old.txt", file_entry(b"old\n")),
        ]);
        let bytes = Tb::default().file("docs/a.txt", b"a\n", 0o644).eof();
        let opts = TarDeltaOptions {
            scope: b.scope.clone(),
            prune_missing_as_deletes: true,
        };
        let cs =
            from_tar_archive(bytes.as_slice(), &host, Some(&b), &opts, &Limits::default()).unwrap();
        assert_eq!(
            summary(&cs),
            vec![(OpKind::UpsertFile, "docs/a.txt".to_owned())]
        );
        assert_case_collision(&cs, &host);
    }

    #[test]
    fn a1_m1_member_headers_are_capped_by_max_scan_entries() {
        let limits = Limits {
            max_scan_entries: 4,
            ..Limits::default()
        };
        // Root `.` + four scope-excluded zero-byte members = five member headers.
        let mut tb = Tb::default();
        tb.dir("./");
        for name in ["a", "b", "c", "d"] {
            tb.file(&format!("./node_modules/{name}"), b"", 0o644);
        }
        let over = tb.eof();
        match run_with(&over, &limits) {
            Err(GateError::LimitExceeded {
                kind: LimitKind::ScanEntries,
                limit: 4,
                observed: 5,
            }) => {}
            other => panic!("expected ScanEntries limit, got {other:?}"),
        }
        // Exactly at the limit (root + three excluded members) is accepted with no ops.
        let mut tb = Tb::default();
        tb.dir("./");
        for name in ["a", "b", "c"] {
            tb.file(&format!("./node_modules/{name}"), b"", 0o644);
        }
        let cs = run_with(&tb.eof(), &limits).unwrap();
        assert!(cs.ops.is_empty(), "{:?}", summary(&cs));
        assert_eq!(cs.scan_entries_observed, 4);

        // The cap also fires before any payload of the excess member is read.
        let limits = Limits {
            max_scan_entries: 1,
            ..Limits::default()
        };
        let mut bytes = Tb::default().file("a", b"", 0o644).buf.clone();
        bytes.extend_from_slice(&header(Fmt::Gnu, b"b", b'0', 4096, 0o644));
        assert_eq!(
            limit_kind(run_with(&bytes, &limits)),
            LimitKind::ScanEntries
        );
    }

    #[test]
    fn a1_m1_prune_presence_tracks_only_baseline_entries() {
        let host = host_tree();
        let manifest = capture(&host, TransferScope::default());
        let snap = HostFsSnapshot::open(host.path(), Limits::default()).unwrap();
        let mut present: BTreeSet<&str> = BTreeSet::new();
        let deep = format!("olddir/sub/{}/x.txt", ["n"; 20].join("/"));
        record_present(&manifest, &deep, &mut present);
        record_present(&manifest, "keep.txt", &mut present);
        record_present(&manifest, "not/in/baseline.txt", &mut present);
        assert_eq!(
            present.into_iter().collect::<Vec<_>>(),
            vec!["keep.txt", "olddir", "olddir/sub"]
        );
        // Without pruning, deep archive paths never touch presence bookkeeping at all and the
        // delta is unaffected.
        let bytes = Tb::default().file(&deep, b"x", 0o644).eof();
        let cs = from_tar_archive(
            bytes.as_slice(),
            &snap,
            Some(&manifest),
            &TarDeltaOptions::default(),
            &Limits::default(),
        )
        .unwrap();
        assert_eq!(
            summary(&cs),
            vec![(OpKind::UpsertFile, deep.clone())],
            "implicit parents are not emitted"
        );
    }

    #[test]
    fn a1_n2_special_mode_bits_are_never_suppressed_as_unchanged() {
        let host = tempfile::TempDir::new().unwrap();
        std::fs::write(host.path().join("tool"), b"same").unwrap();
        std::fs::set_permissions(
            host.path().join("tool"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let manifest = capture(&host, TransferScope::default());
        let snap = HostFsSnapshot::open(host.path(), Limits::default()).unwrap();
        for mode in [0o4644, 0o2644, 0o1644] {
            let bytes = Tb::default().file("tool", b"same", mode).eof();
            for baseline in [Some(&manifest), None] {
                let cs = from_tar_archive(
                    bytes.as_slice(),
                    &snap,
                    baseline,
                    &TarDeltaOptions::default(),
                    &Limits::default(),
                )
                .unwrap();
                match &cs.ops[..] {
                    [
                        DeltaOp::UpsertFile {
                            mode: m, expected, ..
                        },
                    ] => {
                        assert_eq!(*m, mode);
                        assert_eq!(
                            *expected,
                            BaseExpectation::must_match_file(sha256_bytes(b"same"), 0o644)
                        );
                    }
                    other => panic!("{mode:o}: {other:?}"),
                }
                let report = crate::engine::evaluate(&cs, &snap, &Policy::default());
                assert_eq!(
                    report.verdict,
                    Verdict::Quarantine,
                    "{:?}",
                    rule_ids(&report)
                );
                assert!(rule_ids(&report).contains("PS-TIER1-SPECIAL-MODE"));
            }
        }
    }

    #[test]
    fn a1_n2_octal_fields_require_clean_termination() {
        // Accepted: NUL/space terminators, GNU checksum layout, digits filling the field.
        assert_eq!(parse_octal(b"0000644\0", "mode").unwrap(), 0o644);
        assert_eq!(parse_octal(b"000644\0 ", "chksum").unwrap(), 0o644);
        assert_eq!(parse_octal(b"0000644 ", "mode").unwrap(), 0o644);
        assert_eq!(parse_octal(b"   644\0\0", "mode").unwrap(), 0o644);
        assert_eq!(parse_octal(b"77777777", "mode").unwrap(), 0o7777_7777);
        // Rejected: garbage or digits after the terminator, non-octal tails, interior NUL.
        for bad in [
            &b"644\0abc\0"[..],
            b"644\0\x01\0\0\0",
            b"644 7\0\0\0",
            b"644\0 7\0\0",
            b"0000644x",
            b"644-\0\0\0\0",
            b"\x00644\0\0\0\0",
            b"        ",
        ] {
            assert!(
                parse_octal(bad, "mode").is_err(),
                "{}",
                escape_raw_bytes(bad)
            );
        }
        // A header carrying interior garbage in its mode field is rejected end to end.
        let mut h = header(Fmt::Gnu, b"a.txt", b'0', 0, 0o644);
        h[100..108].copy_from_slice(b"644\0zz\0\0");
        set_checksum(&mut h);
        assert!(tar_err(run(&Tb::default().raw(h, b"").eof())).contains("mode"));
    }
}
