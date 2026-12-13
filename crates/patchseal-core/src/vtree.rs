//! Virtual-Tree simulation (B02-B05): symlink-chain blocking, implicit type-change blocking,
//! case-fold collision detection, hardlink inventory checks, and `ReplaceDir` expansion.
//!
//! [`simulate`] replays every [`DeltaOp`] of a [`ChangeSet`] sequentially against a lazily
//! queried, cached view of the host [`BaseSnapshot`]. The virtual state is keyed by the folded
//! path key so case variants (`foo` / `FOO`) always address the same virtual node, while
//! per-directory sibling maps remember the original spelling of every entry the delta touched
//! so case-fold collisions are detected against both earlier delta entries and live host
//! directory listings.
//!
//! Because the physical plan applies all deletions before creations, the simulation also
//! rejects deltas whose sequential meaning the plan could not preserve (intra-delta ordering:
//! removing a path created earlier, removing a directory whose child is renamed away, or
//! declaring a non-`MustNotExist` expectation beneath an earlier `ReplaceDir`). Missing parents
//! created implicitly are reported per operation so the engine can plan them explicitly.
//!
//! All findings produced here are structural, non-approvable rejects (`Verdict::Error`).

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use crate::error::{GateError, escape_raw_bytes};
use crate::path::normalize::fold_component;
use crate::policy::Policy;
use crate::report::{Finding, Severity, Tier, Verdict};
use crate::types::{
    BaseEntryKind, BaseExpectation, BaseMeta, BaseSnapshot, ChangeSet, ContentSource, DeltaOp,
    DirEntryMeta, DirTarget, InodeRef, Limits, RawPath, RelPath, normalize_file_mode,
};

/// Raw path failed canonical validation.
pub const RULE_PATH_INVALID: &str = "PS-PATH-INVALID";
/// Operation traverses (or targets a node behind) a virtual or host symbolic link.
pub const RULE_SYMLINK_CHAIN: &str = "PS-VTREE-SYMLINK-CHAIN";
/// Host snapshot query failed with an I/O or limit error.
pub const RULE_BASE_IO: &str = "PS-VTREE-BASE-IO";
/// An ancestor component is a regular file or special node.
pub const RULE_NOT_A_DIR: &str = "PS-VTREE-NOT-A-DIR";
/// Case-fold collision against an earlier delta entry or an existing host sibling.
pub const RULE_CASE_COLLISION: &str = "PS-VTREE-CASE-COLLISION";
/// The same canonical path is targeted twice without an intervening `Delete`/`ReplaceDir`.
pub const RULE_DUPLICATE_PATH: &str = "PS-VTREE-DUPLICATE-PATH";
/// Implicit node type change (file <-> directory/symlink) without explicit removal.
pub const RULE_TYPE_CHANGE: &str = "PS-VTREE-TYPE-CHANGE";
/// Symbolic link entry (never materialized in v0.1).
pub const RULE_SYMLINK: &str = "PS-VTREE-SYMLINK";
/// Git submodule gitlink entry (never materialized in v0.1).
pub const RULE_GITLINK: &str = "PS-VTREE-GITLINK";
/// Special filesystem node (FIFO, socket, device).
pub const RULE_SPECIAL: &str = "PS-VTREE-SPECIAL";
/// Hardlinked file whose link count exceeds the links observed inside the sandbox.
pub const RULE_EXTERNAL_HARDLINK: &str = "PS-VTREE-EXTERNAL-HARDLINK";
/// `Delete` of a directory that still has (virtual or host) children.
pub const RULE_DELETE_NONEMPTY_DIR: &str = "PS-VTREE-DELETE-NONEMPTY-DIR";
/// `Delete` of a path that exists neither on the host nor virtually.
pub const RULE_DELETE_MISSING: &str = "PS-VTREE-DELETE-MISSING";
/// `Rename` whose source is not (expected to be) a regular file.
pub const RULE_RENAME_NONFILE: &str = "PS-VTREE-RENAME-NONFILE";
/// `Rename` whose source exists neither on the host nor virtually.
pub const RULE_RENAME_MISSING: &str = "PS-VTREE-RENAME-MISSING";
/// `ModeChange` of a path that exists neither on the host nor virtually.
pub const RULE_MODE_MISSING: &str = "PS-VTREE-MODE-MISSING";
/// `ReplaceDir` expansion exceeded `limits.max_scan_entries`.
pub const RULE_LIMIT_SCAN_ENTRIES: &str = "PS-LIM-SCAN-ENTRIES";
/// Operation order cannot be preserved by the physical plan (deletes run before writes): a
/// `Delete`/`Rename` source created or modified earlier in the delta, a directory `Delete` or
/// `ReplaceDir` whose descendant was renamed away earlier, or a `ReplaceDir` over descendants
/// created earlier in the delta.
pub const RULE_INTRA_DELTA_ORDER: &str = "PS-VTREE-INTRA-DELTA-ORDER";
/// A path beneath an earlier `ReplaceDir` declares an expectation other than `MustNotExist` /
/// `Unchecked` (the replaced host subtree is removed before any child is created).
pub const RULE_REPLACE_CHILD_EXPECTATION: &str = "PS-VTREE-REPLACE-CHILD-EXPECTATION";
/// A `ReplaceDir` whose declared base expectation does not hold for the virtual pre-state of
/// its target, or an `Unchecked` `ReplaceDir` that would delete existing host entries.
pub const RULE_REPLACE_PRECONDITION: &str = "PS-VTREE-REPLACE-PRECONDITION";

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
    /// Missing parent directories implicitly created by each operation (shallowest first);
    /// the engine classifies them against policy and materializes them as
    /// `CreateDir { MustNotExist }` planned actions.
    pub(crate) implicit_created_dirs: BTreeMap<usize, Vec<RelPath>>,
    /// `true` if distinct ancestor directories exceeded the inspection budget during simulation
    /// (simulation short-circuited and evaluation must fail closed).
    pub(crate) ancestor_capped: bool,
}

/// Runs sequential virtual-tree simulation over `changeset` against `base` and `policy`.
///
/// Every operation is validated and replayed in order; structural violations are collected in
/// [`VTreeOutcome::errors`] (keyed by operation index) without aborting the simulation, so
/// later operations are still checked against the resulting virtual state. If the cumulative
/// number of distinct ancestor directories exceeds the inspection budget, simulation aborts
/// early (`ancestor_capped = true`) to prevent unbounded memory amplification.
///
/// `ReplaceDir` expansion deliberately keeps host subtrees excluded by
/// [`ChangeSet::scope`] (and never expands a top-level `.git`); such retained directories get
/// no [`ExpandedDelete`] entry.
#[must_use]
pub fn simulate(changeset: &ChangeSet, base: &dyn BaseSnapshot, policy: &Policy) -> VTreeOutcome {
    let mut sim = Sim::new(changeset, base, &policy.limits);
    sim.outcome.validated_ops.reserve(changeset.ops.len());
    for (idx, op) in changeset.ops.iter().enumerate() {
        if sim.outcome.ancestor_capped {
            sim.outcome.validated_ops.push(None);
            continue;
        }
        let validated = sim.simulate_op(idx, op);
        sim.outcome.validated_ops.push(validated);
    }
    sim.outcome
}

/// Where the bytes of a virtual regular file come from.
#[derive(Debug, Clone)]
enum FileOrigin {
    /// Host bytes at the given path (possibly a different path after `Rename`).
    Host(RelPath),
    /// Content of the `UpsertFile` operation at this index.
    Op(usize),
}

/// Virtual regular file state.
#[derive(Debug, Clone)]
struct VFile {
    origin: FileOrigin,
    mode: u32,
    /// `true` only for an untouched host file observed at its own path.
    pristine_host: bool,
}

/// Virtual node state keyed by folded path.
#[derive(Debug, Clone)]
enum VNode {
    Absent,
    Dir,
    Symlink,
    Special,
    File(VFile),
}

impl VNode {
    const fn label(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Dir => "directory",
            Self::Symlink => "symlink",
            Self::Special => "special node",
            Self::File(_) => "regular file",
        }
    }
}

/// Cloneable classification of a failed host snapshot query.
#[derive(Debug, Clone)]
enum BaseFail {
    SymlinkChain(String),
    Io(String),
}

impl BaseFail {
    fn from_gate(err: &GateError) -> Self {
        match err {
            GateError::SymlinkTraversal(msg) => Self::SymlinkChain(msg.clone()),
            other => Self::Io(other.to_string()),
        }
    }
}

/// Cached host directory listing with a folded-name index.
#[derive(Debug, Default)]
struct HostDir {
    entries: Vec<DirEntryMeta>,
    /// Folded component name -> raw entry names carrying that fold.
    by_fold: BTreeMap<String, Vec<Vec<u8>>>,
}

impl HostDir {
    fn new(entries: Vec<DirEntryMeta>) -> Self {
        let mut by_fold: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
        for entry in &entries {
            let folded = match &entry.fold_name {
                Some(f) => Some(f.clone()),
                None => std::str::from_utf8(entry.name.as_bytes())
                    .ok()
                    .map(fold_component),
            };
            if let Some(f) = folded {
                by_fold
                    .entry(f)
                    .or_default()
                    .push(entry.name.as_bytes().to_vec());
            }
        }
        Self { entries, by_fold }
    }
}

/// Result of walking the ancestors of a target path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ancestry {
    /// Every ancestor is (virtually) a directory.
    Present,
    /// Some ancestor is absent, so the target is absent (non-creating walks only).
    Missing,
}

struct Sim<'a> {
    changeset: &'a ChangeSet,
    base: &'a dyn BaseSnapshot,
    limits: &'a Limits,
    /// Virtual overrides keyed by folded path.
    nodes: BTreeMap<String, VNode>,
    /// Folded paths whose host subtree is hidden (replaced or removed).
    opaque_replaced_dirs: BTreeSet<String>,
    /// Parent fold key -> child fold key -> original child component of present delta entries.
    dir_children_folded: BTreeMap<String, BTreeMap<String, String>>,
    /// Folded path -> canonical path of explicit operation targets (duplicate detection).
    touched: BTreeMap<String, String>,
    /// Canonical paths of host entries virtually removed by `Delete`, `Rename`, or `ReplaceDir`.
    removed_host: BTreeSet<String>,
    lstat_cache: BTreeMap<String, Result<Option<BaseMeta>, BaseFail>>,
    list_cache: BTreeMap<String, Result<Rc<HostDir>, BaseFail>>,
    /// Fallback hardlink inventory counted from `UpsertFile` inode references.
    inode_op_counts: BTreeMap<(u64, u64), u64>,
    /// Folded paths created or modified earlier in the delta (explicit targets and implicit
    /// parents); never purged, so later `Delete` / `Rename` sources can be order-checked.
    created: BTreeSet<String>,
    /// Folded `Rename` source paths seen earlier in the delta.
    rename_sources: BTreeSet<String>,
    /// Folded targets of earlier `ReplaceDir` operations.
    replace_roots: BTreeSet<String>,
    /// Distinct non-root ancestor directories inspected during simulation.
    seen_ancestors: BTreeSet<String>,
    /// Upper bound on distinct ancestor directories before simulation short-circuits.
    ancestor_dir_cap: usize,
    scan_entries: usize,
    outcome: VTreeOutcome,
}

fn display(path: &RelPath) -> String {
    escape_raw_bytes(path.as_str().as_bytes())
}

fn parent_fold(path: &RelPath) -> &str {
    path.fold_key()
        .rsplit_once('/')
        .map_or("", |(parent, _)| parent)
}

/// Returns all proper ancestors of `path`, shallowest first.
fn ancestors(path: &RelPath) -> Vec<RelPath> {
    let mut out = Vec::with_capacity(path.depth().saturating_sub(1));
    let mut cur = path.parent();
    while let Some(p) = cur {
        cur = p.parent();
        out.push(p);
    }
    out.reverse();
    out
}

fn retain_outside<V>(map: &mut BTreeMap<String, V>, prefix: &str) {
    map.retain(|k, _| !k.starts_with(prefix));
}

impl<'a> Sim<'a> {
    fn new(changeset: &'a ChangeSet, base: &'a dyn BaseSnapshot, limits: &'a Limits) -> Self {
        let mut inode_op_counts: BTreeMap<(u64, u64), u64> = BTreeMap::new();
        for op in &changeset.ops {
            if let DeltaOp::UpsertFile { inode: Some(r), .. } = op {
                let slot = inode_op_counts.entry((r.dev, r.ino)).or_insert(0);
                *slot = slot.saturating_add(1);
            }
        }
        Self {
            changeset,
            base,
            limits,
            nodes: BTreeMap::new(),
            opaque_replaced_dirs: BTreeSet::new(),
            dir_children_folded: BTreeMap::new(),
            touched: BTreeMap::new(),
            removed_host: BTreeSet::new(),
            lstat_cache: BTreeMap::new(),
            list_cache: BTreeMap::new(),
            inode_op_counts,
            created: BTreeSet::new(),
            rename_sources: BTreeSet::new(),
            replace_roots: BTreeSet::new(),
            seen_ancestors: BTreeSet::new(),
            ancestor_dir_cap: (crate::analyzers::manifest_candidate_cap(limits) / 2).max(1),
            scan_entries: 0,
            outcome: VTreeOutcome::default(),
        }
    }

    // ----- findings -------------------------------------------------------------------------

    fn push(&mut self, idx: usize, finding: Finding) {
        self.outcome.errors.push((idx, finding));
    }

    fn structural(&mut self, idx: usize, rule: &str, path: String, message: String) {
        self.push(
            idx,
            Finding::new(
                rule,
                Tier::StructuralError,
                Severity::Error,
                Verdict::Error,
                path,
                message,
            ),
        );
    }

    fn base_fail(&mut self, idx: usize, path: &RelPath, fail: &BaseFail) {
        match fail {
            BaseFail::SymlinkChain(msg) => self.structural(
                idx,
                RULE_SYMLINK_CHAIN,
                display(path),
                format!("host path traverses a symbolic link: {msg}"),
            ),
            BaseFail::Io(msg) => self.structural(
                idx,
                RULE_BASE_IO,
                display(path),
                format!("host snapshot query failed: {msg}"),
            ),
        }
    }

    // ----- host snapshot access -------------------------------------------------------------

    fn lstat_cached(&mut self, path: &RelPath) -> Result<Option<BaseMeta>, BaseFail> {
        if let Some(cached) = self.lstat_cache.get(path.as_str()) {
            return cached.clone();
        }
        let res = self
            .base
            .lstat(path)
            .map_err(|err| BaseFail::from_gate(&err));
        self.lstat_cache
            .insert(path.as_str().to_owned(), res.clone());
        res
    }

    fn list_cached(&mut self, dir: &DirTarget) -> Result<Rc<HostDir>, BaseFail> {
        if let Some(cached) = self.list_cache.get(dir.as_str()) {
            return cached.clone();
        }
        let res = self
            .base
            .list_dir(dir)
            .map(|entries| Rc::new(HostDir::new(entries)))
            .map_err(|err| BaseFail::from_gate(&err));
        self.list_cache.insert(dir.as_str().to_owned(), res.clone());
        res
    }

    /// Returns `true` if the host subtree at `fold` is hidden by an opaque (replaced/removed)
    /// proper ancestor, or by `fold` itself when `include_self` is set.
    fn hidden(&self, fold: &str, include_self: bool) -> bool {
        if fold.is_empty() {
            return false;
        }
        for (i, b) in fold.bytes().enumerate() {
            if b == b'/' && self.opaque_replaced_dirs.contains(&fold[..i]) {
                return true;
            }
        }
        include_self && self.opaque_replaced_dirs.contains(fold)
    }

    /// Resolves the current virtual state of `path`; the flag is `true` if the state was read
    /// from the untouched host snapshot.
    fn resolve(&mut self, path: &RelPath) -> Result<(VNode, bool), BaseFail> {
        if let Some(node) = self.nodes.get(path.fold_key()) {
            return Ok((node.clone(), false));
        }
        if self.hidden(path.fold_key(), false) {
            return Ok((VNode::Absent, false));
        }
        let node = match self.lstat_cached(path)? {
            None => VNode::Absent,
            Some(meta) => match meta.kind {
                BaseEntryKind::File => VNode::File(VFile {
                    origin: FileOrigin::Host(path.clone()),
                    mode: meta.mode,
                    pristine_host: true,
                }),
                BaseEntryKind::Dir => VNode::Dir,
                BaseEntryKind::Symlink => VNode::Symlink,
                BaseEntryKind::Special(_) => VNode::Special,
            },
        };
        let from_host = !matches!(node, VNode::Absent);
        Ok((node, from_host))
    }

    // ----- structural checks ----------------------------------------------------------------

    /// Checks the final component of `path` for case-fold collisions against earlier delta
    /// entries and live host siblings. Returns `false` if a finding was recorded.
    fn check_case_collision(&mut self, idx: usize, path: &RelPath) -> bool {
        let pfold = parent_fold(path).to_owned();
        let comp = path.file_name();
        let comp_fold = path.folded_file_name();

        let delta_conflict = self
            .dir_children_folded
            .get(&pfold)
            .and_then(|children| children.get(comp_fold))
            .filter(|existing| existing.as_str() != comp)
            .cloned();
        if let Some(existing) = delta_conflict {
            self.structural(
                idx,
                RULE_CASE_COLLISION,
                display(path),
                format!(
                    "component case-folds onto earlier delta entry '{}'",
                    escape_raw_bytes(existing.as_bytes())
                ),
            );
            return false;
        }

        if self.hidden(&pfold, true) {
            return true;
        }
        let listing = match self.list_cached(&path.parent_dir()) {
            Ok(listing) => listing,
            Err(fail) => {
                let target = path.parent().unwrap_or_else(|| path.clone());
                self.base_fail(idx, &target, &fail);
                return false;
            }
        };
        let Some(raw_names) = listing.by_fold.get(comp_fold) else {
            return true;
        };
        let parent_canonical = path.parent().map(|p| p.as_str().to_owned());
        for raw in raw_names {
            if raw.as_slice() == comp.as_bytes() {
                continue;
            }
            let name = String::from_utf8_lossy(raw);
            let host_canonical = match &parent_canonical {
                Some(p) => format!("{p}/{name}"),
                None => name.into_owned(),
            };
            if self.removed_host.contains(&host_canonical) {
                continue;
            }
            self.structural(
                idx,
                RULE_CASE_COLLISION,
                display(path),
                format!(
                    "component case-folds onto existing host entry '{}'",
                    escape_raw_bytes(raw)
                ),
            );
            return false;
        }
        true
    }

    /// Walks every proper ancestor of `path`, rejecting symlink chains, non-directory
    /// ancestors, and case-fold collisions. When `create` is set, absent ancestors become
    /// implicit virtual directories. Returns `None` if a finding was recorded.
    fn walk_ancestors(&mut self, idx: usize, path: &RelPath, create: bool) -> Option<Ancestry> {
        for anc in ancestors(path) {
            if !self.seen_ancestors.contains(anc.fold_key()) {
                if self.seen_ancestors.len() >= self.ancestor_dir_cap {
                    self.outcome.ancestor_capped = true;
                    self.structural(
                        idx,
                        RULE_LIMIT_SCAN_ENTRIES,
                        display(path),
                        format!(
                            "distinct ancestor directories exceed inspection budget ({}); simulation aborted",
                            self.ancestor_dir_cap
                        ),
                    );
                    return None;
                }
                self.seen_ancestors.insert(anc.fold_key().to_owned());
            }
            if !self.check_case_collision(idx, &anc) {
                return None;
            }
            let state = match self.resolve(&anc) {
                Ok((state, _)) => state,
                Err(fail) => {
                    self.base_fail(idx, &anc, &fail);
                    return None;
                }
            };
            match state {
                VNode::Dir => {}
                VNode::Symlink => {
                    self.structural(
                        idx,
                        RULE_SYMLINK_CHAIN,
                        display(path),
                        format!(
                            "ancestor '{}' is a symbolic link (CVE-2023-23946 class)",
                            display(&anc)
                        ),
                    );
                    return None;
                }
                VNode::File(_) | VNode::Special => {
                    self.structural(
                        idx,
                        RULE_NOT_A_DIR,
                        display(path),
                        format!("ancestor '{}' is a {}", display(&anc), state.label()),
                    );
                    return None;
                }
                VNode::Absent => {
                    if !create {
                        return Some(Ancestry::Missing);
                    }
                    self.nodes.insert(anc.fold_key().to_owned(), VNode::Dir);
                    self.record_child(&anc);
                    self.created.insert(anc.fold_key().to_owned());
                    self.outcome
                        .implicit_created_dirs
                        .entry(idx)
                        .or_default()
                        .push(anc);
                }
            }
        }
        Some(Ancestry::Present)
    }

    /// Rejects a second explicit target of the same folded path. Returns `false` on finding.
    fn check_duplicate(&mut self, idx: usize, path: &RelPath) -> bool {
        let Some(existing) = self.touched.get(path.fold_key()).cloned() else {
            return true;
        };
        if existing == path.as_str() {
            self.structural(
                idx,
                RULE_DUPLICATE_PATH,
                display(path),
                "path is targeted more than once without an intervening Delete or ReplaceDir"
                    .to_owned(),
            );
        } else {
            self.structural(
                idx,
                RULE_CASE_COLLISION,
                display(path),
                format!(
                    "path case-folds onto earlier delta target '{}'",
                    escape_raw_bytes(existing.as_bytes())
                ),
            );
        }
        false
    }

    /// Ancestor walk + leaf case-collision (+ optional duplicate) checks for a target path.
    fn prepare_target(
        &mut self,
        idx: usize,
        path: &RelPath,
        create: bool,
        check_dup: bool,
    ) -> Option<Ancestry> {
        let ancestry = self.walk_ancestors(idx, path, create)?;
        if ancestry == Ancestry::Missing {
            return Some(ancestry);
        }
        if !self.check_case_collision(idx, path) {
            return None;
        }
        if check_dup && !self.check_duplicate(idx, path) {
            return None;
        }
        Some(ancestry)
    }

    fn check_hardlink(&mut self, idx: usize, display_path: &str, inode: Option<&InodeRef>) {
        let Some(r) = inode else {
            return;
        };
        if r.nlink <= 1 {
            return;
        }
        let key = (r.dev, r.ino);
        let observed = self
            .changeset
            .hardlink_counts
            .get(&key)
            .or_else(|| self.inode_op_counts.get(&key))
            .copied()
            .unwrap_or(0);
        if observed < r.nlink {
            self.structural(
                idx,
                RULE_EXTERNAL_HARDLINK,
                display_path.to_owned(),
                format!(
                    "file has {} hard links but only {observed} are inside the sandbox",
                    r.nlink
                ),
            );
        }
    }

    /// Returns `true` if the directory at `path` has no remaining virtual or host children.
    fn dir_is_virtually_empty(&mut self, path: &RelPath) -> Result<bool, BaseFail> {
        if self
            .dir_children_folded
            .get(path.fold_key())
            .is_some_and(|children| !children.is_empty())
        {
            return Ok(false);
        }
        if self.hidden(path.fold_key(), true) {
            return Ok(true);
        }
        let listing = self.list_cached(&DirTarget::Subdir(path.clone()))?;
        for entry in &listing.entries {
            let name = String::from_utf8_lossy(entry.name.as_bytes());
            let canonical = format!("{}/{name}", path.as_str());
            if !self.removed_host.contains(&canonical) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    // ----- virtual state mutation -----------------------------------------------------------

    fn record_child(&mut self, path: &RelPath) {
        self.dir_children_folded
            .entry(parent_fold(path).to_owned())
            .or_default()
            .insert(
                path.folded_file_name().to_owned(),
                path.file_name().to_owned(),
            );
    }

    fn remove_child(&mut self, path: &RelPath) {
        let pfold = parent_fold(path).to_owned();
        if let Some(children) = self.dir_children_folded.get_mut(&pfold) {
            children.remove(path.folded_file_name());
            if children.is_empty() {
                self.dir_children_folded.remove(&pfold);
            }
        }
    }

    /// Drops all virtual descendants of `path`.
    fn purge_descendants(&mut self, path: &RelPath) {
        let prefix = format!("{}/", path.fold_key());
        retain_outside(&mut self.nodes, &prefix);
        retain_outside(&mut self.touched, &prefix);
        retain_outside(&mut self.dir_children_folded, &prefix);
        self.dir_children_folded.remove(path.fold_key());
    }

    /// Records an explicitly created/updated target.
    fn commit_present(&mut self, path: &RelPath, node: VNode) {
        self.nodes.insert(path.fold_key().to_owned(), node);
        self.record_child(path);
        self.touched
            .insert(path.fold_key().to_owned(), path.as_str().to_owned());
        self.created.insert(path.fold_key().to_owned());
    }

    /// Returns the first folded entry of `set` that lies strictly beneath `path`.
    fn first_descendant_in(set: &BTreeSet<String>, path: &RelPath) -> Option<String> {
        let prefix = format!("{}/", path.fold_key());
        set.range(prefix.clone()..)
            .next()
            .filter(|key| key.starts_with(&prefix))
            .cloned()
    }

    /// Returns the folded target of an earlier `ReplaceDir` that is a proper ancestor of `path`.
    fn replace_root_of(&self, path: &RelPath) -> Option<String> {
        let fold = path.fold_key();
        fold.bytes()
            .enumerate()
            .filter(|&(_, b)| b == b'/')
            .map(|(i, _)| &fold[..i])
            .find(|anc| self.replace_roots.contains(*anc))
            .map(str::to_owned)
    }

    /// Rejects a non-`MustNotExist`/`Unchecked` expectation on a path beneath an earlier
    /// `ReplaceDir` (its host subtree is deleted before any child is created).
    fn check_replace_child_expectation(
        &mut self,
        idx: usize,
        path: &RelPath,
        expected: &BaseExpectation,
    ) {
        if matches!(
            expected,
            BaseExpectation::MustNotExist | BaseExpectation::Unchecked
        ) {
            return;
        }
        if let Some(root) = self.replace_root_of(path) {
            self.structural(
                idx,
                RULE_REPLACE_CHILD_EXPECTATION,
                display(path),
                format!(
                    "path lies beneath ReplaceDir '{}' earlier in the delta; its base \
                     expectation must be MustNotExist (or Unchecked)",
                    escape_raw_bytes(root.as_bytes())
                ),
            );
        }
    }

    /// Rejects removing `path` when that would reorder the delta physically (deletes run before
    /// creations and renames). Returns `false` if a finding was recorded.
    fn check_removal_order(&mut self, idx: usize, path: &RelPath, what: &str) -> bool {
        if self.created.contains(path.fold_key()) {
            self.structural(
                idx,
                RULE_INTRA_DELTA_ORDER,
                display(path),
                format!(
                    "{what} was created or modified earlier in the same delta; removals must \
                     precede creations (deletes are applied before writes)"
                ),
            );
            return false;
        }
        if self.rename_sources.contains(path.fold_key()) {
            self.structural(
                idx,
                RULE_INTRA_DELTA_ORDER,
                display(path),
                format!("{what} was already renamed away earlier in the same delta"),
            );
            return false;
        }
        true
    }

    /// Rejects removing the directory `path` when a descendant was renamed away earlier in the
    /// delta (the directory deletion would run before the rename). Returns `false` on finding.
    fn check_no_renamed_descendant(&mut self, idx: usize, path: &RelPath) -> bool {
        let Some(source) = Self::first_descendant_in(&self.rename_sources, path) else {
            return true;
        };
        self.structural(
            idx,
            RULE_INTRA_DELTA_ORDER,
            display(path),
            format!(
                "descendant '{}' is renamed away earlier in the same delta; removing its \
                 directory would run before the rename",
                escape_raw_bytes(source.as_bytes())
            ),
        );
        false
    }

    /// Marks `path` (and its subtree) virtually absent.
    fn mark_removed(&mut self, path: &RelPath) {
        self.purge_descendants(path);
        self.nodes.insert(path.fold_key().to_owned(), VNode::Absent);
        self.opaque_replaced_dirs.insert(path.fold_key().to_owned());
        self.removed_host.insert(path.as_str().to_owned());
        self.remove_child(path);
        self.touched.remove(path.fold_key());
    }

    /// Resolves the full content of a virtual file for a `Rename` source.
    fn materialize(&mut self, idx: usize, file: &VFile) -> Option<(ContentSource, [u8; 32], u32)> {
        match &file.origin {
            FileOrigin::Op(op_idx) => match self.changeset.ops.get(*op_idx) {
                Some(DeltaOp::UpsertFile {
                    content, sha256, ..
                }) => Some((content.clone(), *sha256, file.mode)),
                _ => None,
            },
            FileOrigin::Host(origin) => {
                match self
                    .base
                    .read_file_nofollow(origin, self.limits.max_file_bytes)
                {
                    Ok(Some(bf)) => Some((ContentSource::InMemory(bf.bytes), bf.sha256, file.mode)),
                    Ok(None) => {
                        self.structural(
                            idx,
                            RULE_BASE_IO,
                            display(origin),
                            "host file vanished while resolving rename source".to_owned(),
                        );
                        None
                    }
                    Err(err) => {
                        self.base_fail(idx, origin, &BaseFail::from_gate(&err));
                        None
                    }
                }
            }
        }
    }

    // ----- per-operation simulation ---------------------------------------------------------

    fn parse_path(&mut self, idx: usize, raw: &RawPath) -> Option<RelPath> {
        match RelPath::parse(raw, self.limits) {
            Ok(p) => Some(p),
            Err(err) => {
                self.structural(
                    idx,
                    RULE_PATH_INVALID,
                    escape_raw_bytes(raw.as_bytes()),
                    format!("path rejected by canonical validation: {err}"),
                );
                None
            }
        }
    }

    fn validated(path: RelPath, expected: &BaseExpectation) -> ValidatedOp {
        ValidatedOp {
            rel_path: path,
            from_path: None,
            host_expectation: expected.clone(),
            virtual_rename_content: None,
        }
    }

    fn type_change(&mut self, idx: usize, path: &RelPath, from: &VNode, to: &str) {
        self.structural(
            idx,
            RULE_TYPE_CHANGE,
            display(path),
            format!(
                "implicit type change from {} to {to} requires an explicit Delete or ReplaceDir \
                 (RUSTSEC-2026-0067 class)",
                from.label()
            ),
        );
    }

    fn simulate_op(&mut self, idx: usize, op: &DeltaOp) -> Option<ValidatedOp> {
        match op {
            DeltaOp::UpsertFile {
                rel_path,
                mode,
                expected,
                inode,
                ..
            } => {
                self.check_hardlink(idx, &escape_raw_bytes(rel_path.as_bytes()), inode.as_ref());
                let path = self.parse_path(idx, rel_path)?;
                self.check_replace_child_expectation(idx, &path, expected);
                self.op_upsert(idx, &path, *mode);
                Some(Self::validated(path, expected))
            }
            DeltaOp::Delete { rel_path, expected } => {
                let path = self.parse_path(idx, rel_path)?;
                self.op_delete(idx, &path, expected);
                Some(Self::validated(path, expected))
            }
            DeltaOp::CreateDir { rel_path, expected } => {
                let path = self.parse_path(idx, rel_path)?;
                self.check_replace_child_expectation(idx, &path, expected);
                self.op_create_dir(idx, &path);
                Some(Self::validated(path, expected))
            }
            DeltaOp::ReplaceDir { rel_path, expected } => {
                let path = self.parse_path(idx, rel_path)?;
                self.op_replace_dir(idx, &path, expected);
                Some(Self::validated(path, expected))
            }
            DeltaOp::Symlink {
                rel_path, expected, ..
            } => {
                self.structural(
                    idx,
                    RULE_SYMLINK,
                    escape_raw_bytes(rel_path.as_bytes()),
                    "symbolic links are never materialized onto the host in v0.1".to_owned(),
                );
                let path = self.parse_path(idx, rel_path)?;
                self.op_link_like(idx, &path, VNode::Symlink);
                Some(Self::validated(path, expected))
            }
            DeltaOp::Gitlink {
                rel_path, expected, ..
            } => {
                self.push(
                    idx,
                    Finding::new(
                        RULE_GITLINK,
                        Tier::QuarantineHard,
                        Severity::Error,
                        Verdict::Error,
                        escape_raw_bytes(rel_path.as_bytes()),
                        "gitlinks (submodule entries) are never materialized onto the host in v0.1",
                    ),
                );
                let path = self.parse_path(idx, rel_path)?;
                self.op_link_like(idx, &path, VNode::Special);
                Some(Self::validated(path, expected))
            }
            DeltaOp::Special { rel_path, kind } => {
                self.structural(
                    idx,
                    RULE_SPECIAL,
                    escape_raw_bytes(rel_path.as_bytes()),
                    format!(
                        "special filesystem node ({}) is not permitted",
                        kind.as_str()
                    ),
                );
                let path = self.parse_path(idx, rel_path)?;
                self.op_link_like(idx, &path, VNode::Special);
                Some(Self::validated(path, &BaseExpectation::Unchecked))
            }
            DeltaOp::ModeChange {
                rel_path,
                new_mode,
                expected,
                ..
            } => {
                let path = self.parse_path(idx, rel_path)?;
                self.op_mode_change(idx, &path, *new_mode);
                Some(Self::validated(path, expected))
            }
            DeltaOp::Rename {
                from,
                to,
                expected_from,
                expected_to,
            } => self.op_rename(idx, from, to, expected_from, expected_to),
        }
    }

    fn op_upsert(&mut self, idx: usize, path: &RelPath, mode: u32) {
        if self.prepare_target(idx, path, true, true).is_none() {
            return;
        }
        match self.resolve(path) {
            Err(fail) => self.base_fail(idx, path, &fail),
            Ok((state @ (VNode::Dir | VNode::Symlink | VNode::Special), _)) => {
                self.type_change(idx, path, &state, "regular file");
            }
            Ok((VNode::Absent | VNode::File(_), _)) => self.commit_present(
                path,
                VNode::File(VFile {
                    origin: FileOrigin::Op(idx),
                    mode,
                    pristine_host: false,
                }),
            ),
        }
    }

    /// Resolves a non-creating target, returning `None` if a finding was recorded.
    fn resolve_existing(&mut self, idx: usize, path: &RelPath, check_dup: bool) -> Option<VNode> {
        let ancestry = self.prepare_target(idx, path, false, check_dup)?;
        if ancestry == Ancestry::Missing {
            return Some(VNode::Absent);
        }
        match self.resolve(path) {
            Ok((state, _)) => Some(state),
            Err(fail) => {
                self.base_fail(idx, path, &fail);
                None
            }
        }
    }

    fn op_delete(&mut self, idx: usize, path: &RelPath, expected: &BaseExpectation) {
        if !self.check_removal_order(idx, path, "delete target") {
            return;
        }
        let Some(state) = self.resolve_existing(idx, path, false) else {
            return;
        };
        if matches!(state, VNode::Dir) && !self.check_no_renamed_descendant(idx, path) {
            return;
        }
        match state {
            VNode::Absent => {
                if *expected != BaseExpectation::Unchecked {
                    self.structural(
                        idx,
                        RULE_DELETE_MISSING,
                        display(path),
                        "delete target exists neither on the host nor in the virtual tree"
                            .to_owned(),
                    );
                }
            }
            VNode::Dir => match self.dir_is_virtually_empty(path) {
                Ok(true) => self.mark_removed(path),
                Ok(false) => self.structural(
                    idx,
                    RULE_DELETE_NONEMPTY_DIR,
                    display(path),
                    "directory is not empty; use ReplaceDir or delete its children first"
                        .to_owned(),
                ),
                Err(fail) => self.base_fail(idx, path, &fail),
            },
            VNode::Special => self.structural(
                idx,
                RULE_SPECIAL,
                display(path),
                "deleting a special filesystem node cannot be bound to a base expectation"
                    .to_owned(),
            ),
            VNode::File(_) | VNode::Symlink => self.mark_removed(path),
        }
    }

    fn op_create_dir(&mut self, idx: usize, path: &RelPath) {
        if self.prepare_target(idx, path, true, true).is_none() {
            return;
        }
        match self.resolve(path) {
            Err(fail) => self.base_fail(idx, path, &fail),
            Ok((VNode::Absent | VNode::Dir, _)) => self.commit_present(path, VNode::Dir),
            Ok((state, _)) => self.type_change(idx, path, &state, "directory"),
        }
    }

    fn op_link_like(&mut self, idx: usize, path: &RelPath, node: VNode) {
        if self.prepare_target(idx, path, true, true).is_none() {
            return;
        }
        match self.resolve(path) {
            Err(fail) => self.base_fail(idx, path, &fail),
            Ok((state, _)) => {
                if matches!(node, VNode::Symlink) && matches!(state, VNode::Dir) {
                    self.type_change(idx, path, &state, "symlink");
                }
                // Record the node even on error so later operations behind it are rejected
                // cumulatively (symlink chain / not-a-directory).
                self.commit_present(path, node);
            }
        }
    }

    fn op_mode_change(&mut self, idx: usize, path: &RelPath, new_mode: u32) {
        let Some(state) = self.resolve_existing(idx, path, true) else {
            return;
        };
        match state {
            VNode::File(file) => self.commit_present(
                path,
                VNode::File(VFile {
                    origin: file.origin,
                    mode: new_mode,
                    pristine_host: false,
                }),
            ),
            VNode::Absent => self.structural(
                idx,
                RULE_MODE_MISSING,
                display(path),
                "mode change target exists neither on the host nor in the virtual tree".to_owned(),
            ),
            other => self.type_change(idx, path, &other, "mode-changed regular file"),
        }
    }

    /// Returns the SHA-256 digest of a virtual regular file (`None` if it cannot be resolved; a
    /// host read failure is recorded as a finding).
    fn virtual_file_digest(&mut self, idx: usize, file: &VFile) -> Option<[u8; 32]> {
        match &file.origin {
            FileOrigin::Op(op_idx) => match self.changeset.ops.get(*op_idx) {
                Some(DeltaOp::UpsertFile { sha256, .. }) => Some(*sha256),
                _ => None,
            },
            FileOrigin::Host(origin) => {
                match self
                    .base
                    .read_file_nofollow(origin, self.limits.max_file_bytes)
                {
                    Ok(Some(bf)) => Some(bf.sha256),
                    Ok(None) => {
                        self.structural(
                            idx,
                            RULE_BASE_IO,
                            display(origin),
                            "host file vanished while verifying a ReplaceDir expectation"
                                .to_owned(),
                        );
                        None
                    }
                    Err(err) => {
                        self.base_fail(idx, origin, &BaseFail::from_gate(&err));
                        None
                    }
                }
            }
        }
    }

    /// Verifies the declared `ReplaceDir` base expectation against the virtual pre-state of its
    /// target. Returns `false` (recording `PS-VTREE-REPLACE-PRECONDITION`) on mismatch.
    ///
    /// `Unchecked` is accepted here only for absent targets and directories; whether the
    /// directory expansion would delete existing host entries is checked after expansion.
    fn check_replace_precondition(
        &mut self,
        idx: usize,
        path: &RelPath,
        state: &VNode,
        from_host: bool,
        expected: &BaseExpectation,
    ) -> bool {
        let (ok, label) = match expected {
            BaseExpectation::MustNotExist => (matches!(state, VNode::Absent), "MustNotExist"),
            BaseExpectation::MustBeDir => (matches!(state, VNode::Dir), "MustBeDir"),
            BaseExpectation::MustMatchFile { sha256, mode } => {
                let ok = match state {
                    VNode::File(file) => {
                        normalize_file_mode(file.mode) == normalize_file_mode(*mode)
                            && self.virtual_file_digest(idx, file).as_ref() == Some(sha256)
                    }
                    _ => false,
                };
                (ok, "MustMatchFile")
            }
            BaseExpectation::MustMatchSymlink { target } => {
                let ok = match state {
                    VNode::Symlink if from_host => match self.base.read_link(path) {
                        Ok(Some(actual)) => actual == *target,
                        Ok(None) => false,
                        Err(err) => {
                            self.base_fail(idx, path, &BaseFail::from_gate(&err));
                            false
                        }
                    },
                    _ => false,
                };
                (ok, "MustMatchSymlink")
            }
            BaseExpectation::Unchecked => (
                !matches!(state, VNode::File(_) | VNode::Symlink),
                "Unchecked",
            ),
        };
        if !ok {
            self.structural(
                idx,
                RULE_REPLACE_PRECONDITION,
                display(path),
                format!(
                    "ReplaceDir base expectation {label} does not hold for the virtual pre-state \
                     of its target ({}); no host entries are removed",
                    state.label()
                ),
            );
        }
        ok
    }

    fn op_replace_dir(&mut self, idx: usize, path: &RelPath, expected: &BaseExpectation) {
        if self.prepare_target(idx, path, true, false).is_none() {
            return;
        }
        if let Some(child) = Self::first_descendant_in(&self.created, path) {
            self.structural(
                idx,
                RULE_INTRA_DELTA_ORDER,
                display(path),
                format!(
                    "descendant '{}' was created or modified earlier in the same delta; \
                     ReplaceDir must precede its children",
                    escape_raw_bytes(child.as_bytes())
                ),
            );
            return;
        }
        if !self.check_no_renamed_descendant(idx, path) {
            return;
        }
        let (state, from_host) = match self.resolve(path) {
            Ok(res) => res,
            Err(fail) => {
                self.base_fail(idx, path, &fail);
                return;
            }
        };
        let mut expanded: Vec<ExpandedDelete> = Vec::new();
        if matches!(state, VNode::Special) {
            self.structural(
                idx,
                RULE_SPECIAL,
                display(path),
                "cannot replace a special filesystem node".to_owned(),
            );
            return;
        }
        // The declared expectation is bound into `op_digest`, so it must hold for the virtual
        // pre-state before any host entry is scheduled for deletion.
        if self.check_replace_precondition(idx, path, &state, from_host, expected) {
            match (&state, expected) {
                (VNode::Dir, _) => {
                    let top_level_git = path.depth() == 1 && path.fold_key() == ".git";
                    if !top_level_git && !self.hidden(path.fold_key(), true) {
                        // On failure a finding is already recorded; keep the partial expansion
                        // so the virtual state stays consistent for later operations.
                        let _ = self.expand_host_dir(idx, path, &mut expanded);
                    }
                }
                // Verified host file/symlink: the self-delete carries the declared expectation.
                (VNode::File(_), BaseExpectation::MustMatchFile { sha256, mode }) if from_host => {
                    expanded.push(ExpandedDelete {
                        rel_path: path.clone(),
                        expected: BaseExpectation::must_match_file(*sha256, *mode),
                        is_dir: false,
                        is_symlink: false,
                    });
                }
                (VNode::Symlink, BaseExpectation::MustMatchSymlink { .. }) if from_host => {
                    expanded.push(ExpandedDelete {
                        rel_path: path.clone(),
                        expected: expected.clone(),
                        is_dir: false,
                        is_symlink: true,
                    });
                }
                _ => {}
            }
            if *expected == BaseExpectation::Unchecked && !expanded.is_empty() {
                self.structural(
                    idx,
                    RULE_REPLACE_PRECONDITION,
                    display(path),
                    format!(
                        "ReplaceDir with an Unchecked base expectation would delete {} existing \
                         host entr{}; declare MustBeDir instead",
                        expanded.len(),
                        if expanded.len() == 1 { "y" } else { "ies" }
                    ),
                );
                expanded.clear();
            }
        }
        // Reverse byte order guarantees every descendant precedes its parent directory.
        expanded.sort_by(|a, b| {
            b.rel_path
                .as_str()
                .as_bytes()
                .cmp(a.rel_path.as_str().as_bytes())
        });

        if matches!(state, VNode::File(_) | VNode::Symlink) {
            self.removed_host.insert(path.as_str().to_owned());
        }
        self.purge_descendants(path);
        self.opaque_replaced_dirs.insert(path.fold_key().to_owned());
        self.commit_present(path, VNode::Dir);
        self.replace_roots.insert(path.fold_key().to_owned());
        self.outcome.expanded_replace_dirs.insert(idx, expanded);
    }

    /// Recursively collects host descendants of `dir` for removal. Returns `Ok(true)` if some
    /// descendant is retained (excluded by scope), so `dir` itself must not be deleted.
    fn expand_host_dir(
        &mut self,
        idx: usize,
        dir: &RelPath,
        out: &mut Vec<ExpandedDelete>,
    ) -> Result<bool, ()> {
        let listing = match self.list_cached(&DirTarget::Subdir(dir.clone())) {
            Ok(listing) => listing,
            Err(fail) => {
                self.base_fail(idx, dir, &fail);
                return Err(());
            }
        };
        let mut retained = false;
        for entry in &listing.entries {
            self.scan_entries = self.scan_entries.saturating_add(1);
            if self.scan_entries > self.limits.max_scan_entries {
                self.structural(
                    idx,
                    RULE_LIMIT_SCAN_ENTRIES,
                    display(dir),
                    format!(
                        "ReplaceDir expansion exceeded max_scan_entries ({})",
                        self.limits.max_scan_entries
                    ),
                );
                return Err(());
            }
            let child = match dir.join_component(&entry.name, self.limits) {
                Ok(child) => child,
                Err(err) => {
                    let mut raw = dir.as_str().as_bytes().to_vec();
                    raw.push(b'/');
                    raw.extend_from_slice(entry.name.as_bytes());
                    self.structural(
                        idx,
                        RULE_PATH_INVALID,
                        escape_raw_bytes(&raw),
                        format!("host entry inside replaced directory is not representable: {err}"),
                    );
                    return Err(());
                }
            };
            // Entries already removed explicitly earlier in the delta are not deleted twice.
            if self.removed_host.contains(child.as_str()) {
                continue;
            }
            match entry.kind {
                BaseEntryKind::Dir => {
                    if self.changeset.scope.is_path_excluded(&child, true) {
                        retained = true;
                        continue;
                    }
                    if self.expand_host_dir(idx, &child, out)? {
                        retained = true;
                    } else {
                        out.push(ExpandedDelete {
                            rel_path: child,
                            expected: BaseExpectation::MustBeDir,
                            is_dir: true,
                            is_symlink: false,
                        });
                    }
                }
                BaseEntryKind::File => {
                    if self.changeset.scope.is_path_excluded(&child, false) {
                        retained = true;
                        continue;
                    }
                    match self
                        .base
                        .read_file_nofollow(&child, self.limits.max_file_bytes)
                    {
                        Ok(Some(bf)) => out.push(ExpandedDelete {
                            rel_path: child,
                            expected: BaseExpectation::must_match_file(bf.sha256, bf.meta.mode),
                            is_dir: false,
                            is_symlink: false,
                        }),
                        Ok(None) => {
                            self.structural(
                                idx,
                                RULE_BASE_IO,
                                display(&child),
                                "host file vanished during ReplaceDir expansion".to_owned(),
                            );
                            return Err(());
                        }
                        Err(err) => {
                            self.base_fail(idx, &child, &BaseFail::from_gate(&err));
                            return Err(());
                        }
                    }
                }
                BaseEntryKind::Symlink => match self.base.read_link(&child) {
                    Ok(Some(target)) => out.push(ExpandedDelete {
                        rel_path: child,
                        expected: BaseExpectation::MustMatchSymlink { target },
                        is_dir: false,
                        is_symlink: true,
                    }),
                    Ok(None) => {
                        self.structural(
                            idx,
                            RULE_BASE_IO,
                            display(&child),
                            "host symlink vanished during ReplaceDir expansion".to_owned(),
                        );
                        return Err(());
                    }
                    Err(err) => {
                        self.base_fail(idx, &child, &BaseFail::from_gate(&err));
                        return Err(());
                    }
                },
                BaseEntryKind::Special(kind) => {
                    self.structural(
                        idx,
                        RULE_SPECIAL,
                        display(&child),
                        format!(
                            "host special node ({}) inside replaced directory cannot be removed safely",
                            kind.as_str()
                        ),
                    );
                    return Err(());
                }
            }
        }
        Ok(retained)
    }

    fn op_rename(
        &mut self,
        idx: usize,
        from_raw: &RawPath,
        to_raw: &RawPath,
        expected_from: &BaseExpectation,
        expected_to: &BaseExpectation,
    ) -> Option<ValidatedOp> {
        let from = self.parse_path(idx, from_raw);
        let to = self.parse_path(idx, to_raw);
        let (from, to) = (from?, to?);

        if !matches!(expected_from, BaseExpectation::MustMatchFile { .. }) {
            self.structural(
                idx,
                RULE_RENAME_NONFILE,
                display(&from),
                "rename source expectation must be a regular file (MustMatchFile) in v0.1"
                    .to_owned(),
            );
        }
        self.check_removal_order(idx, &from, "rename source");
        self.check_replace_child_expectation(idx, &to, expected_to);

        // Source resolution.
        let mut source: Option<(VFile, bool)> = None;
        if let Some(ancestry) = self.prepare_target(idx, &from, false, false) {
            let resolved = if ancestry == Ancestry::Missing {
                Ok((VNode::Absent, false))
            } else {
                self.resolve(&from)
            };
            match resolved {
                Err(fail) => self.base_fail(idx, &from, &fail),
                Ok((VNode::File(file), from_host)) => source = Some((file, from_host)),
                Ok((VNode::Absent, _)) => self.structural(
                    idx,
                    RULE_RENAME_MISSING,
                    display(&from),
                    "rename source exists neither on the host nor in the virtual tree".to_owned(),
                ),
                Ok((other, _)) => self.structural(
                    idx,
                    RULE_RENAME_NONFILE,
                    display(&from),
                    format!(
                        "rename source is a {}; only regular files may be renamed in v0.1",
                        other.label()
                    ),
                ),
            }
        }

        let mut virtual_rename_content = None;
        if let Some((file, from_host)) = &source {
            if !(*from_host && file.pristine_host) {
                virtual_rename_content = self.materialize(idx, file);
            }
            self.mark_removed(&from);
            self.rename_sources.insert(from.fold_key().to_owned());
        }

        // Destination resolution.
        if self.prepare_target(idx, &to, true, true).is_some() {
            match self.resolve(&to) {
                Err(fail) => self.base_fail(idx, &to, &fail),
                Ok((VNode::Absent | VNode::File(_), _)) => {
                    if let Some((file, _)) = source {
                        self.commit_present(
                            &to,
                            VNode::File(VFile {
                                origin: file.origin,
                                mode: file.mode,
                                pristine_host: false,
                            }),
                        );
                    }
                }
                Ok((other, _)) => self.type_change(idx, &to, &other, "renamed regular file"),
            }
        }

        Some(ValidatedOp {
            rel_path: to,
            from_path: Some(from),
            host_expectation: expected_from.clone(),
            virtual_rename_content,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{BaseFile, SpecialKind, SyncMode, TransferScope, sha256_bytes};

    #[derive(Clone)]
    enum M {
        File(Vec<u8>, u32),
        Dir,
        Link(Vec<u8>),
        Fifo,
    }

    #[derive(Default)]
    struct Mock {
        entries: BTreeMap<String, M>,
        fail_on: Option<String>,
    }

    impl Mock {
        fn new(list: &[(&str, M)]) -> Self {
            Self {
                entries: list
                    .iter()
                    .map(|(p, m)| ((*p).to_owned(), m.clone()))
                    .collect(),
                fail_on: None,
            }
        }

        fn walk(&self, path: &str) -> Result<Option<&M>, GateError> {
            if self.fail_on.as_deref() == Some(path) {
                return Err(GateError::Internal("injected failure".to_owned()));
            }
            let comps: Vec<&str> = path.split('/').collect();
            let mut prefix = String::new();
            for (i, c) in comps.iter().enumerate() {
                if i > 0 {
                    prefix.push('/');
                }
                prefix.push_str(c);
                if i + 1 == comps.len() {
                    return Ok(self.entries.get(&prefix));
                }
                match self.entries.get(&prefix) {
                    None => return Ok(None),
                    Some(M::Link(_)) => return Err(GateError::SymlinkTraversal(prefix.clone())),
                    Some(M::Dir) => {}
                    Some(_) => return Ok(None),
                }
            }
            Ok(None)
        }

        fn meta(m: &M) -> BaseMeta {
            let (kind, mode, len) = match m {
                M::File(b, mode) => (BaseEntryKind::File, *mode, b.len() as u64),
                M::Dir => (BaseEntryKind::Dir, 0o755, 0),
                M::Link(t) => (BaseEntryKind::Symlink, 0o777, t.len() as u64),
                M::Fifo => (BaseEntryKind::Special(SpecialKind::Fifo), 0o644, 0),
            };
            BaseMeta {
                kind,
                mode,
                len,
                dev: 1,
                ino: 1,
                nlink: 1,
            }
        }
    }

    impl BaseSnapshot for Mock {
        fn lstat(&self, rel_path: &RelPath) -> Result<Option<BaseMeta>, GateError> {
            Ok(self.walk(rel_path.as_str())?.map(Self::meta))
        }
        fn read_file_nofollow(
            &self,
            rel_path: &RelPath,
            _max: u64,
        ) -> Result<Option<BaseFile>, GateError> {
            match self.walk(rel_path.as_str())? {
                Some(m @ M::File(b, _)) => Ok(Some(BaseFile {
                    meta: Self::meta(m),
                    bytes: b.clone(),
                    sha256: sha256_bytes(b),
                })),
                Some(M::Link(_)) => Err(GateError::SymlinkTraversal(rel_path.to_string())),
                _ => Ok(None),
            }
        }
        fn read_link(&self, rel_path: &RelPath) -> Result<Option<Vec<u8>>, GateError> {
            match self.walk(rel_path.as_str())? {
                Some(M::Link(t)) => Ok(Some(t.clone())),
                _ => Ok(None),
            }
        }
        fn list_dir(&self, dir: &DirTarget) -> Result<Vec<DirEntryMeta>, GateError> {
            let prefix = match dir {
                DirTarget::Root => String::new(),
                DirTarget::Subdir(p) => match self.walk(p.as_str())? {
                    Some(M::Dir) => format!("{}/", p.as_str()),
                    Some(M::Link(_)) => {
                        return Err(GateError::SymlinkTraversal(p.to_string()));
                    }
                    _ => return Ok(Vec::new()),
                },
            };
            Ok(self
                .entries
                .iter()
                .filter_map(|(k, m)| {
                    let rest = k.strip_prefix(&prefix)?;
                    if rest.contains('/') {
                        return None;
                    }
                    Some(DirEntryMeta {
                        name: RawPath::from_str_bytes(rest),
                        fold_name: None,
                        kind: Self::meta(m).kind,
                    })
                })
                .collect())
        }
    }

    fn upsert(path: &str, bytes: &[u8]) -> DeltaOp {
        DeltaOp::UpsertFile {
            rel_path: path.into(),
            mode: 0o644,
            content: ContentSource::InMemory(bytes.to_vec()),
            sha256: sha256_bytes(bytes),
            expected: BaseExpectation::MustNotExist,
            inode: None,
        }
    }

    fn upsert_inode(path: &str, ino: u64, nlink: u64) -> DeltaOp {
        DeltaOp::UpsertFile {
            rel_path: path.into(),
            mode: 0o644,
            content: ContentSource::InMemory(b"x".to_vec()),
            sha256: sha256_bytes(b"x"),
            expected: BaseExpectation::MustNotExist,
            inode: Some(InodeRef { dev: 7, ino, nlink }),
        }
    }

    fn file_exp(bytes: &[u8]) -> BaseExpectation {
        BaseExpectation::must_match_file(sha256_bytes(bytes), 0o644)
    }

    fn delete(path: &str, expected: BaseExpectation) -> DeltaOp {
        DeltaOp::Delete {
            rel_path: path.into(),
            expected,
        }
    }

    fn mkdir(path: &str) -> DeltaOp {
        DeltaOp::CreateDir {
            rel_path: path.into(),
            expected: BaseExpectation::MustNotExist,
        }
    }

    fn run(ops: Vec<DeltaOp>, base: &Mock) -> VTreeOutcome {
        let cs = ChangeSet::manual(SyncMode::TwoWayNoBaseline, TransferScope::default(), ops);
        simulate(&cs, base, &Policy::default())
    }

    fn rules(out: &VTreeOutcome) -> Vec<(usize, String)> {
        out.errors
            .iter()
            .map(|(i, f)| (*i, f.rule_id.clone()))
            .collect()
    }

    fn has(out: &VTreeOutcome, idx: usize, rule: &str) -> bool {
        out.errors
            .iter()
            .any(|(i, f)| *i == idx && f.rule_id == rule)
    }

    #[test]
    fn all_findings_are_non_approvable_errors() {
        let out = run(
            vec![
                DeltaOp::Symlink {
                    rel_path: "l".into(),
                    target: b"/etc".to_vec(),
                    expected: BaseExpectation::MustNotExist,
                },
                upsert("l/passwd", b"x"),
            ],
            &Mock::default(),
        );
        assert!(!out.errors.is_empty());
        for (_, f) in &out.errors {
            assert_eq!(f.verdict, Verdict::Error);
            assert!(!f.approvable);
        }
    }

    #[test]
    fn symlink_then_write_behind_symlink_is_blocked() {
        let out = run(
            vec![
                DeltaOp::Symlink {
                    rel_path: "link".into(),
                    target: b"../../.git/hooks".to_vec(),
                    expected: BaseExpectation::MustNotExist,
                },
                upsert("link/pre-commit", b"#!/bin/sh\n"),
            ],
            &Mock::default(),
        );
        assert!(has(&out, 0, RULE_SYMLINK));
        assert!(has(&out, 1, RULE_SYMLINK_CHAIN));
        assert_eq!(out.errors[0].1.tier, Tier::StructuralError);
        assert!(out.validated_ops.iter().all(Option::is_some));
    }

    #[test]
    fn host_symlink_parent_is_blocked() {
        let base = Mock::new(&[
            ("evil", M::Link(b"/home".to_vec())),
            ("a", M::Dir),
            ("a/l", M::Link(b"/tmp".to_vec())),
        ]);
        let out = run(vec![upsert("evil/x", b"x"), upsert("a/l/b/c", b"x")], &base);
        assert!(has(&out, 0, RULE_SYMLINK_CHAIN));
        assert!(has(&out, 1, RULE_SYMLINK_CHAIN));
        assert_eq!(out.errors.len(), 2);
    }

    #[test]
    fn non_traversal_base_errors_map_to_base_io() {
        let mut base = Mock::new(&[("a", M::Dir)]);
        base.fail_on = Some("a/b".to_owned());
        let out = run(vec![upsert("a/b", b"x")], &base);
        assert_eq!(rules(&out), vec![(0, RULE_BASE_IO.to_owned())]);
    }

    #[test]
    fn implicit_type_changes_are_blocked_but_explicit_delete_allows() {
        let base = Mock::new(&[
            ("f", M::File(b"old".to_vec(), 0o644)),
            ("d", M::Dir),
            ("g", M::File(b"g".to_vec(), 0o644)),
        ]);
        let out = run(
            vec![
                mkdir("f"),
                upsert("d", b"x"),
                upsert("g/child", b"x"),
                DeltaOp::ModeChange {
                    rel_path: "d".into(),
                    old_mode: 0o755,
                    new_mode: 0o700,
                    expected: BaseExpectation::MustBeDir,
                },
            ],
            &base,
        );
        assert!(has(&out, 0, RULE_TYPE_CHANGE));
        assert!(has(&out, 1, RULE_TYPE_CHANGE));
        assert!(has(&out, 2, RULE_NOT_A_DIR));
        assert!(has(&out, 3, RULE_TYPE_CHANGE));

        let out = run(
            vec![
                delete("f", file_exp(b"old")),
                mkdir("f"),
                upsert("f/inner.txt", b"x"),
                delete("d", BaseExpectation::MustBeDir),
                upsert("d", b"now a file"),
            ],
            &base,
        );
        assert!(out.errors.is_empty(), "{:?}", rules(&out));
    }

    #[test]
    fn virtual_file_then_dir_is_blocked() {
        let out = run(vec![upsert("x", b"1"), mkdir("x")], &Mock::default());
        assert!(has(&out, 1, RULE_TYPE_CHANGE) || has(&out, 1, RULE_DUPLICATE_PATH));
        let out = run(vec![mkdir("y"), upsert("y", b"1")], &Mock::default());
        assert!(has(&out, 1, RULE_TYPE_CHANGE) || has(&out, 1, RULE_DUPLICATE_PATH));
    }

    #[test]
    fn case_fold_collisions_inside_delta_and_against_host() {
        let out = run(
            vec![upsert("foo", b"1"), upsert("FOO", b"2")],
            &Mock::default(),
        );
        assert_eq!(rules(&out), vec![(1, RULE_CASE_COLLISION.to_owned())]);

        let out = run(
            vec![upsert("foo", b"1"), upsert("foo", b"2")],
            &Mock::default(),
        );
        assert_eq!(rules(&out), vec![(1, RULE_DUPLICATE_PATH.to_owned())]);

        let out = run(
            vec![upsert("Src/a.rs", b"1"), upsert("src/b.rs", b"2")],
            &Mock::default(),
        );
        assert_eq!(rules(&out), vec![(1, RULE_CASE_COLLISION.to_owned())]);

        let base = Mock::new(&[
            ("README.md", M::File(b"r".to_vec(), 0o644)),
            ("Docs", M::Dir),
        ]);
        let out = run(
            vec![upsert("readme.md", b"x"), upsert("docs/guide.md", b"x")],
            &base,
        );
        assert!(has(&out, 0, RULE_CASE_COLLISION));
        assert!(has(&out, 1, RULE_CASE_COLLISION));

        // Exact host name modification is fine.
        let out = run(vec![upsert("README.md", b"x")], &base);
        assert!(out.errors.is_empty(), "{:?}", rules(&out));

        // Explicit removal of the host entry permits the case variant.
        let out = run(
            vec![
                delete("README.md", file_exp(b"r")),
                upsert("readme.md", b"x"),
            ],
            &base,
        );
        assert!(out.errors.is_empty(), "{:?}", rules(&out));
    }

    #[test]
    fn delete_separates_duplicate_targets() {
        // Valid pattern: remove the host entry first, then create it again.
        let base = Mock::new(&[("a", M::File(b"0".to_vec(), 0o644))]);
        let out = run(vec![delete("a", file_exp(b"0")), upsert("a", b"2")], &base);
        assert!(out.errors.is_empty(), "{:?}", rules(&out));

        // Create-then-delete cannot be preserved by the physical plan (deletes run first).
        let out = run(
            vec![
                upsert("a", b"1"),
                delete("a", BaseExpectation::Unchecked),
                upsert("a", b"2"),
            ],
            &Mock::default(),
        );
        assert!(has(&out, 1, RULE_INTRA_DELTA_ORDER), "{:?}", rules(&out));
    }

    #[test]
    fn intra_delta_order_guards() {
        let base = Mock::new(&[
            ("old", M::Dir),
            ("old/a.rs", M::File(b"a".to_vec(), 0o644)),
            ("f.txt", M::File(b"f".to_vec(), 0o644)),
            ("run.sh", M::File(b"s".to_vec(), 0o644)),
            ("d", M::Dir),
            ("d/x", M::File(b"x".to_vec(), 0o644)),
        ]);
        let rename_op = |from: &str, to: &str, bytes: &[u8]| DeltaOp::Rename {
            from: from.into(),
            to: to.into(),
            expected_from: file_exp(bytes),
            expected_to: BaseExpectation::MustNotExist,
        };

        // Rename old/a.rs -> new/a.rs, then Delete old: DeleteDir would run before Rename.
        let out = run(
            vec![
                rename_op("old/a.rs", "new/a.rs", b"a"),
                delete("old", BaseExpectation::MustBeDir),
            ],
            &base,
        );
        assert!(has(&out, 1, RULE_INTRA_DELTA_ORDER), "{:?}", rules(&out));

        // Renamed-away path deleted again (Unchecked would plan a DeleteFile before Rename).
        let out = run(
            vec![
                rename_op("f.txt", "g.txt", b"f"),
                delete("f.txt", BaseExpectation::Unchecked),
            ],
            &base,
        );
        assert!(has(&out, 1, RULE_INTRA_DELTA_ORDER), "{:?}", rules(&out));

        // Delete of a mode-changed path, and Rename of a created/modified source.
        let out = run(
            vec![
                DeltaOp::ModeChange {
                    rel_path: "run.sh".into(),
                    old_mode: 0o644,
                    new_mode: 0o755,
                    expected: file_exp(b"s"),
                },
                delete("run.sh", file_exp(b"s")),
                upsert("n.txt", b"n"),
                rename_op("n.txt", "m.txt", b"n"),
            ],
            &base,
        );
        assert!(has(&out, 1, RULE_INTRA_DELTA_ORDER), "{:?}", rules(&out));
        assert!(has(&out, 3, RULE_INTRA_DELTA_ORDER), "{:?}", rules(&out));

        // ReplaceDir over descendants created / renamed away earlier in the delta.
        let out = run(
            vec![
                upsert("d/new.txt", b"n"),
                DeltaOp::ReplaceDir {
                    rel_path: "d".into(),
                    expected: BaseExpectation::MustBeDir,
                },
            ],
            &base,
        );
        assert!(has(&out, 1, RULE_INTRA_DELTA_ORDER), "{:?}", rules(&out));
        let out = run(
            vec![
                rename_op("d/x", "y", b"x"),
                DeltaOp::ReplaceDir {
                    rel_path: "d".into(),
                    expected: BaseExpectation::MustBeDir,
                },
            ],
            &base,
        );
        assert!(has(&out, 1, RULE_INTRA_DELTA_ORDER), "{:?}", rules(&out));

        // Explicitly deleted children are not expanded a second time by ReplaceDir.
        let out = run(
            vec![
                delete("d/x", file_exp(b"x")),
                DeltaOp::ReplaceDir {
                    rel_path: "d".into(),
                    expected: BaseExpectation::MustBeDir,
                },
            ],
            &base,
        );
        assert!(out.errors.is_empty(), "{:?}", rules(&out));
        assert!(out.expanded_replace_dirs[&1].is_empty());
    }

    #[test]
    fn replace_dir_children_require_must_not_exist() {
        let base = Mock::new(&[
            ("pkg", M::Dir),
            ("pkg/a.txt", M::File(b"a".to_vec(), 0o644)),
            ("pkg/sub", M::Dir),
            ("src.txt", M::File(b"s".to_vec(), 0o644)),
        ]);
        let replace = DeltaOp::ReplaceDir {
            rel_path: "pkg".into(),
            expected: BaseExpectation::MustBeDir,
        };
        let out = run(
            vec![
                replace.clone(),
                DeltaOp::UpsertFile {
                    rel_path: "pkg/a.txt".into(),
                    mode: 0o644,
                    content: ContentSource::InMemory(b"n".to_vec()),
                    sha256: sha256_bytes(b"n"),
                    expected: file_exp(b"a"),
                    inode: None,
                },
                DeltaOp::CreateDir {
                    rel_path: "pkg/sub".into(),
                    expected: BaseExpectation::MustBeDir,
                },
                DeltaOp::Rename {
                    from: "src.txt".into(),
                    to: "pkg/moved.txt".into(),
                    expected_from: file_exp(b"s"),
                    expected_to: file_exp(b"old"),
                },
            ],
            &base,
        );
        assert!(
            has(&out, 1, RULE_REPLACE_CHILD_EXPECTATION),
            "{:?}",
            rules(&out)
        );
        assert!(
            has(&out, 2, RULE_REPLACE_CHILD_EXPECTATION),
            "{:?}",
            rules(&out)
        );
        assert!(
            has(&out, 3, RULE_REPLACE_CHILD_EXPECTATION),
            "{:?}",
            rules(&out)
        );

        let out = run(
            vec![
                replace,
                upsert("pkg/a.txt", b"n"),
                mkdir("pkg/sub"),
                DeltaOp::UpsertFile {
                    rel_path: "pkg/sub/u.txt".into(),
                    mode: 0o644,
                    content: ContentSource::InMemory(b"u".to_vec()),
                    sha256: sha256_bytes(b"u"),
                    expected: BaseExpectation::Unchecked,
                    inode: None,
                },
            ],
            &base,
        );
        assert!(out.errors.is_empty(), "{:?}", rules(&out));
    }

    #[test]
    fn implicit_parents_and_replace_dir_pre_state_are_recorded() {
        let base = Mock::new(&[
            ("a", M::Dir),
            ("pkg", M::Dir),
            ("pkg/x", M::File(b"x".to_vec(), 0o644)),
            ("cfg", M::File(b"c".to_vec(), 0o644)),
            ("gone", M::Dir),
        ]);
        let out = run(
            vec![
                upsert("a/b/c/d.txt", b"1"),
                upsert("a/b/c/e.txt", b"2"),
                DeltaOp::ReplaceDir {
                    rel_path: "pkg".into(),
                    expected: BaseExpectation::MustBeDir,
                },
                upsert("pkg/sub/y.txt", b"y"),
                DeltaOp::ReplaceDir {
                    rel_path: "cfg".into(),
                    expected: file_exp(b"c"),
                },
                delete("gone", BaseExpectation::MustBeDir),
                DeltaOp::ReplaceDir {
                    rel_path: "gone".into(),
                    expected: BaseExpectation::MustNotExist,
                },
                DeltaOp::ReplaceDir {
                    rel_path: "fresh".into(),
                    expected: BaseExpectation::MustNotExist,
                },
            ],
            &base,
        );
        assert!(out.errors.is_empty(), "{:?}", rules(&out));
        let implicit: Vec<(usize, Vec<&str>)> = out
            .implicit_created_dirs
            .iter()
            .map(|(i, v)| (*i, v.iter().map(RelPath::as_str).collect()))
            .collect();
        assert_eq!(
            implicit,
            vec![(0, vec!["a/b", "a/b/c"]), (3, vec!["pkg/sub"])]
        );
        let expanded: Vec<(usize, Vec<&str>)> = out
            .expanded_replace_dirs
            .iter()
            .map(|(i, v)| (*i, v.iter().map(|e| e.rel_path.as_str()).collect()))
            .collect();
        assert_eq!(
            expanded,
            vec![
                (2, vec!["pkg/x"]),
                (4, vec!["cfg"]),
                (6, Vec::new()),
                (7, Vec::new())
            ]
        );
    }

    fn replace(path: &str, expected: BaseExpectation) -> DeltaOp {
        DeltaOp::ReplaceDir {
            rel_path: path.into(),
            expected,
        }
    }

    #[test]
    fn replace_dir_precondition_must_hold_for_virtual_pre_state() {
        let base = Mock::new(&[
            ("d", M::Dir),
            ("d/a.txt", M::File(b"a".to_vec(), 0o644)),
            ("empty", M::Dir),
            ("f", M::File(b"f".to_vec(), 0o644)),
            ("l", M::Link(b"target".to_vec())),
        ]);
        let reject = |op: DeltaOp| {
            let out = run(vec![op.clone()], &base);
            assert!(
                has(&out, 0, RULE_REPLACE_PRECONDITION),
                "{op:?}: {:?}",
                rules(&out)
            );
            let finding = out
                .errors
                .iter()
                .find(|(_, f)| f.rule_id == RULE_REPLACE_PRECONDITION)
                .map(|(_, f)| f.clone())
                .unwrap();
            assert_eq!(finding.tier, Tier::StructuralError);
            assert_eq!(finding.severity, Severity::Error);
            assert_eq!(finding.verdict, Verdict::Error);
            assert!(!finding.approvable);
            // No host entry is ever scheduled for deletion on a failed precondition.
            assert!(out.expanded_replace_dirs[&0].is_empty(), "{op:?}");
        };
        // MustNotExist only holds for absent targets.
        reject(replace("d", BaseExpectation::MustNotExist));
        reject(replace("f", BaseExpectation::MustNotExist));
        reject(replace("l", BaseExpectation::MustNotExist));
        // MustBeDir only holds for directories.
        reject(replace("missing", BaseExpectation::MustBeDir));
        reject(replace("f", BaseExpectation::MustBeDir));
        reject(replace("l", BaseExpectation::MustBeDir));
        // MustMatchFile requires a regular file with matching digest and normalized mode.
        reject(replace("d", file_exp(b"f")));
        reject(replace("f", file_exp(b"other")));
        reject(replace(
            "f",
            BaseExpectation::must_match_file(sha256_bytes(b"f"), 0o755),
        ));
        reject(replace("missing", file_exp(b"f")));
        // MustMatchSymlink requires a symlink with the exact target.
        reject(replace(
            "l",
            BaseExpectation::MustMatchSymlink {
                target: b"elsewhere".to_vec(),
            },
        ));
        reject(replace(
            "f",
            BaseExpectation::MustMatchSymlink {
                target: b"target".to_vec(),
            },
        ));
        // Unchecked never deletes existing host entries.
        reject(replace("d", BaseExpectation::Unchecked));
        reject(replace("f", BaseExpectation::Unchecked));
        reject(replace("l", BaseExpectation::Unchecked));

        // Matching expectations are accepted.
        let out = run(
            vec![
                replace("d", BaseExpectation::MustBeDir),
                replace("missing", BaseExpectation::MustNotExist),
                replace(
                    "f",
                    BaseExpectation::must_match_file(sha256_bytes(b"f"), 0o100_644),
                ),
                replace(
                    "l",
                    BaseExpectation::MustMatchSymlink {
                        target: b"target".to_vec(),
                    },
                ),
                replace("fresh", BaseExpectation::Unchecked),
                replace("empty", BaseExpectation::Unchecked),
            ],
            &base,
        );
        assert!(out.errors.is_empty(), "{:?}", rules(&out));
        assert_eq!(out.expanded_replace_dirs[&0].len(), 1);
        assert!(out.expanded_replace_dirs[&1].is_empty());
        assert_eq!(out.expanded_replace_dirs[&2][0].expected, file_exp(b"f"));
        assert!(out.expanded_replace_dirs[&3][0].is_symlink);
        assert!(out.expanded_replace_dirs[&4].is_empty());
        assert!(out.expanded_replace_dirs[&5].is_empty());

        // A virtual file created earlier in the delta is verified against its declared digest.
        let out = run(
            vec![
                upsert("v", b"virtual"),
                replace("v", file_exp(b"different")),
            ],
            &Mock::default(),
        );
        assert!(has(&out, 1, RULE_REPLACE_PRECONDITION), "{:?}", rules(&out));
    }

    #[test]
    fn hardlink_inventory_detects_external_links() {
        let mut cs = ChangeSet::manual(
            SyncMode::TwoWayNoBaseline,
            TransferScope::default(),
            vec![upsert_inode("a", 42, 2)],
        );
        cs.hardlink_counts.insert((7, 42), 1);
        let out = simulate(&cs, &Mock::default(), &Policy::default());
        assert!(has(&out, 0, RULE_EXTERNAL_HARDLINK));

        let mut cs = ChangeSet::manual(
            SyncMode::TwoWayNoBaseline,
            TransferScope::default(),
            vec![upsert_inode("a", 42, 2), upsert_inode("b", 42, 2)],
        );
        cs.hardlink_counts.insert((7, 42), 2);
        let out = simulate(&cs, &Mock::default(), &Policy::default());
        assert!(out.errors.is_empty(), "{:?}", rules(&out));

        // Fallback: count inode references among ops when no inventory is supplied.
        let out = run(
            vec![upsert_inode("a", 9, 3), upsert_inode("b", 9, 3)],
            &Mock::default(),
        );
        assert!(has(&out, 0, RULE_EXTERNAL_HARDLINK));
        assert!(has(&out, 1, RULE_EXTERNAL_HARDLINK));
        let out = run(
            vec![upsert_inode("a", 9, 2), upsert_inode("b", 9, 2)],
            &Mock::default(),
        );
        assert!(out.errors.is_empty(), "{:?}", rules(&out));
    }

    #[test]
    fn replace_dir_expands_deepest_first_and_allows_new_children() {
        let base = Mock::new(&[
            ("pkg", M::Dir),
            ("pkg/a.txt", M::File(b"a".to_vec(), 0o644)),
            ("pkg/run.sh", M::File(b"r".to_vec(), 0o755)),
            ("pkg/sub", M::Dir),
            ("pkg/sub/b.txt", M::File(b"b".to_vec(), 0o644)),
            ("pkg/sub/deep", M::Dir),
            ("pkg/sub/deep/c.txt", M::File(b"c".to_vec(), 0o644)),
            ("pkg/sub/link", M::Link(b"../a.txt".to_vec())),
            ("pkg/node_modules", M::Dir),
            ("pkg/node_modules/x.js", M::File(b"x".to_vec(), 0o644)),
        ]);
        let out = run(
            vec![
                DeltaOp::ReplaceDir {
                    rel_path: "pkg".into(),
                    expected: BaseExpectation::MustBeDir,
                },
                upsert("pkg/A.txt", b"new"),
                mkdir("pkg/sub"),
                upsert("pkg/sub/b.txt", b"new b"),
            ],
            &base,
        );
        assert!(out.errors.is_empty(), "{:?}", rules(&out));
        let expanded = &out.expanded_replace_dirs[&0];
        let paths: Vec<&str> = expanded.iter().map(|e| e.rel_path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "pkg/sub/link",
                "pkg/sub/deep/c.txt",
                "pkg/sub/deep",
                "pkg/sub/b.txt",
                "pkg/sub",
                "pkg/run.sh",
                "pkg/a.txt",
            ]
        );
        assert_eq!(
            expanded[0].expected,
            BaseExpectation::MustMatchSymlink {
                target: b"../a.txt".to_vec()
            }
        );
        assert!(expanded[0].is_symlink);
        assert_eq!(expanded[2].expected, BaseExpectation::MustBeDir);
        assert!(expanded[2].is_dir);
        assert_eq!(
            expanded[5].expected,
            BaseExpectation::MustMatchFile {
                sha256: sha256_bytes(b"r"),
                mode: 0o755
            }
        );
    }

    #[test]
    fn replace_dir_over_host_file_records_single_delete() {
        let base = Mock::new(&[("cfg", M::File(b"c".to_vec(), 0o644))]);
        let out = run(
            vec![
                DeltaOp::ReplaceDir {
                    rel_path: "cfg".into(),
                    expected: file_exp(b"c"),
                },
                upsert("cfg/x", b"1"),
            ],
            &base,
        );
        assert!(out.errors.is_empty(), "{:?}", rules(&out));
        let expanded = &out.expanded_replace_dirs[&0];
        assert_eq!(expanded.len(), 1);
        assert_eq!(expanded[0].rel_path.as_str(), "cfg");
        assert_eq!(expanded[0].expected, file_exp(b"c"));
    }

    #[test]
    fn replace_dir_with_host_special_child_is_rejected() {
        let base = Mock::new(&[("d", M::Dir), ("d/fifo", M::Fifo)]);
        let out = run(
            vec![DeltaOp::ReplaceDir {
                rel_path: "d".into(),
                expected: BaseExpectation::MustBeDir,
            }],
            &base,
        );
        assert!(has(&out, 0, RULE_SPECIAL));
    }

    #[test]
    fn replace_dir_respects_scan_entry_limit() {
        let base = Mock::new(&[
            ("d", M::Dir),
            ("d/a", M::File(b"a".to_vec(), 0o644)),
            ("d/b", M::File(b"b".to_vec(), 0o644)),
        ]);
        let mut policy = Policy::default();
        policy.limits.max_scan_entries = 1;
        let cs = ChangeSet::manual(
            SyncMode::TwoWayNoBaseline,
            TransferScope::default(),
            vec![DeltaOp::ReplaceDir {
                rel_path: "d".into(),
                expected: BaseExpectation::MustBeDir,
            }],
        );
        let out = simulate(&cs, &base, &policy);
        assert!(has(&out, 0, RULE_LIMIT_SCAN_ENTRIES));
    }

    #[test]
    fn delete_nonempty_dir_blocked_empty_dir_allowed() {
        let base = Mock::new(&[
            ("full", M::Dir),
            ("full/f", M::File(b"f".to_vec(), 0o644)),
            ("empty", M::Dir),
        ]);
        let out = run(
            vec![
                delete("full", BaseExpectation::MustBeDir),
                delete("empty", BaseExpectation::MustBeDir),
            ],
            &base,
        );
        assert_eq!(rules(&out), vec![(0, RULE_DELETE_NONEMPTY_DIR.to_owned())]);

        // Deleting children first makes the directory deletable.
        let out = run(
            vec![
                delete("full/f", file_exp(b"f")),
                delete("full", BaseExpectation::MustBeDir),
            ],
            &base,
        );
        assert!(out.errors.is_empty(), "{:?}", rules(&out));

        // Virtual children also count.
        let out = run(
            vec![
                upsert("empty/new", b"x"),
                delete("empty", BaseExpectation::MustBeDir),
            ],
            &base,
        );
        assert!(has(&out, 1, RULE_DELETE_NONEMPTY_DIR));
    }

    #[test]
    fn delete_missing_rejected_unless_unchecked() {
        let out = run(
            vec![
                delete("nope", file_exp(b"x")),
                delete("nope2", BaseExpectation::Unchecked),
                delete("missing/deeper", BaseExpectation::MustBeDir),
            ],
            &Mock::default(),
        );
        assert_eq!(
            rules(&out),
            vec![
                (0, RULE_DELETE_MISSING.to_owned()),
                (2, RULE_DELETE_MISSING.to_owned())
            ]
        );
    }

    #[test]
    fn rename_directory_blocked_regular_file_allowed() {
        let base = Mock::new(&[
            ("tmp", M::Dir),
            ("tmp/w.yml", M::File(b"w".to_vec(), 0o644)),
            ("a.txt", M::File(b"a".to_vec(), 0o644)),
        ]);
        let out = run(
            vec![DeltaOp::Rename {
                from: "tmp".into(),
                to: ".github".into(),
                expected_from: BaseExpectation::MustBeDir,
                expected_to: BaseExpectation::MustNotExist,
            }],
            &base,
        );
        assert!(has(&out, 0, RULE_RENAME_NONFILE));

        // Expectation claims a file but the virtual source is a directory.
        let out = run(
            vec![DeltaOp::Rename {
                from: "tmp".into(),
                to: "tmp2".into(),
                expected_from: file_exp(b"w"),
                expected_to: BaseExpectation::MustNotExist,
            }],
            &base,
        );
        assert!(has(&out, 0, RULE_RENAME_NONFILE));

        // Pristine host source: the engine reads content from the base snapshot.
        let out = run(
            vec![DeltaOp::Rename {
                from: "a.txt".into(),
                to: "b.txt".into(),
                expected_from: file_exp(b"a"),
                expected_to: BaseExpectation::MustNotExist,
            }],
            &base,
        );
        assert!(out.errors.is_empty(), "{:?}", rules(&out));
        let v = out.validated_ops[0].as_ref().unwrap();
        assert_eq!(v.rel_path.as_str(), "b.txt");
        assert_eq!(v.from_path.as_ref().map(RelPath::as_str), Some("a.txt"));
        assert_eq!(v.host_expectation, file_exp(b"a"));
        assert!(v.virtual_rename_content.is_none());

        // Source created earlier in the delta: rejected, since the physical plan cannot
        // guarantee the write lands before the rename (intra-delta ordering guard).
        let out = run(
            vec![
                upsert("new.txt", b"fresh"),
                DeltaOp::Rename {
                    from: "new.txt".into(),
                    to: "moved/new.txt".into(),
                    expected_from: file_exp(b"fresh"),
                    expected_to: BaseExpectation::MustNotExist,
                },
                upsert("moved/other.txt", b"o"),
            ],
            &base,
        );
        assert_eq!(rules(&out), vec![(1, RULE_INTRA_DELTA_ORDER.to_owned())]);
        let v = out.validated_ops[1].as_ref().unwrap();
        assert_eq!(v.from_path.as_ref().map(RelPath::as_str), Some("new.txt"));
    }

    #[test]
    fn rename_onto_dir_or_missing_source_rejected() {
        let base = Mock::new(&[("a", M::File(b"a".to_vec(), 0o644)), ("d", M::Dir)]);
        let out = run(
            vec![
                DeltaOp::Rename {
                    from: "a".into(),
                    to: "d".into(),
                    expected_from: file_exp(b"a"),
                    expected_to: BaseExpectation::MustBeDir,
                },
                DeltaOp::Rename {
                    from: "ghost".into(),
                    to: "z".into(),
                    expected_from: file_exp(b"g"),
                    expected_to: BaseExpectation::MustNotExist,
                },
            ],
            &base,
        );
        assert!(has(&out, 0, RULE_TYPE_CHANGE));
        assert!(has(&out, 1, RULE_RENAME_MISSING));
    }

    #[test]
    fn chained_rename_is_rejected_as_intra_delta_order() {
        let base = Mock::new(&[("a", M::File(b"host".to_vec(), 0o644))]);
        let out = run(
            vec![
                DeltaOp::Rename {
                    from: "a".into(),
                    to: "b".into(),
                    expected_from: file_exp(b"host"),
                    expected_to: BaseExpectation::MustNotExist,
                },
                DeltaOp::Rename {
                    from: "b".into(),
                    to: "c".into(),
                    expected_from: file_exp(b"host"),
                    expected_to: BaseExpectation::MustNotExist,
                },
            ],
            &base,
        );
        assert_eq!(rules(&out), vec![(1, RULE_INTRA_DELTA_ORDER.to_owned())]);
        // The rejected source content is still resolved virtually for cumulative analysis.
        let v = out.validated_ops[1].as_ref().unwrap();
        let (content, sha, _) = v.virtual_rename_content.clone().unwrap();
        assert_eq!(content, ContentSource::InMemory(b"host".to_vec()));
        assert_eq!(sha, sha256_bytes(b"host"));
    }

    #[test]
    fn gitlink_special_and_invalid_paths() {
        let out = run(
            vec![
                DeltaOp::Gitlink {
                    rel_path: "vendor/sub".into(),
                    commit_oid: "0".repeat(40),
                    expected: BaseExpectation::MustNotExist,
                },
                upsert("vendor/sub/file", b"x"),
                DeltaOp::Special {
                    rel_path: "pipe".into(),
                    kind: SpecialKind::Fifo,
                },
                upsert("../escape", b"x"),
            ],
            &Mock::default(),
        );
        assert!(has(&out, 0, RULE_GITLINK));
        assert_eq!(
            out.errors
                .iter()
                .find(|(_, f)| f.rule_id == RULE_GITLINK)
                .map(|(_, f)| (f.tier, f.verdict)),
            Some((Tier::QuarantineHard, Verdict::Error))
        );
        assert!(has(&out, 1, RULE_NOT_A_DIR));
        assert!(has(&out, 2, RULE_SPECIAL));
        assert!(has(&out, 3, RULE_PATH_INVALID));
        assert!(out.validated_ops[3].is_none());
        assert_eq!(out.validated_ops.len(), 4);
    }

    #[test]
    fn mode_change_preserves_expectation_and_requires_existing_file() {
        let base = Mock::new(&[("run.sh", M::File(b"s".to_vec(), 0o644))]);
        let exp = file_exp(b"s");
        let out = run(
            vec![
                DeltaOp::ModeChange {
                    rel_path: "run.sh".into(),
                    old_mode: 0o644,
                    new_mode: 0o755,
                    expected: exp.clone(),
                },
                DeltaOp::ModeChange {
                    rel_path: "missing.sh".into(),
                    old_mode: 0o644,
                    new_mode: 0o755,
                    expected: exp.clone(),
                },
            ],
            &base,
        );
        assert_eq!(rules(&out), vec![(1, RULE_MODE_MISSING.to_owned())]);
        assert_eq!(out.validated_ops[0].as_ref().unwrap().host_expectation, exp);
    }
}
