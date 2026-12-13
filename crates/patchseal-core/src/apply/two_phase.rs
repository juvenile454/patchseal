//! Two-phase apply executor with Phase-1 precondition verification, Phase-2 re-verification,
//! same-filesystem `0700` backup directory, and reverse-order rollback.
//!
//! Execution order (see [`ApplyHooks`] for the observable hook sequence):
//!
//! 1. Acquire the cooperative root lock (held for the whole call) and verify root identity.
//! 2. Verify the sealed plan: `plan_sha256` pinning, the strict approval matrix over **every**
//!    sealed operation summary, the `TwoWayNoBaseline` prohibition of destructive actions
//!    (deletions and renames, always) and of overwriting or changing the mode of existing host
//!    files (unless explicitly opted in via `ApprovalSet::allow_two_way_overwrite` with a pinned
//!    `plan_sha256`), the sealed `TransferScope` for every physical action, and that no
//!    action carries a [`BaseExpectation::Unchecked`] or an unsupported expectation kind. Then
//!    re-verify the sealed evaluation context against the live host (evaluation root identity,
//!    consulted host manifests, checked-absent manifests) using the sealed policy `Limits`.
//! 3. Create the private same-filesystem transaction directory (or, for `--dry-run`, only prove
//!    that it could be placed) and invoke `on_transaction_dir_setup()`.
//! 4. Phase 1: verify every `BaseExpectation` against the live host on first touch of a path and
//!    against a sequential virtual overlay for later actions on the same path; check host
//!    case-fold collisions and symlinked parents; refuse in-place mode changes on multiply-linked
//!    files; re-verify root identity.
//! 5. Phase 2: per action, re-verify against the live host, back up replaced/deleted content into
//!    the transaction directory, re-verify existing targets once more after the backup, mutate
//!    through FD-confined primitives, and record an undo entry. Creations rely on the kernel's
//!    atomic `RENAME_NOREPLACE` / `mkdirat(EEXIST)` as the final check. Any failure triggers
//!    best-effort reverse-order rollback that never overwrites content or modes changed
//!    concurrently; the transaction directory is preserved whenever rollback could not restore
//!    every target.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use crate::apply::platform::{self, TxnDir};
use crate::apply::root::ApplyRoot;
use crate::error::{ApplyError, GateError, escape_raw_bytes};
use crate::report::{
    ApplyPlan, ApplySummary, PlannedAction, PlannedActionKind, RollbackFailure, RollbackStatus,
    Verdict,
};
use crate::types::{
    ApprovalSet, BaseEntryKind, BaseExpectation, BaseFile, BaseMeta, ContentSource, DirEntryMeta,
    DirTarget, Limits, RelPath, SyncMode, encode_hex, normalize_file_mode, sha256_bytes,
};

/// Fault injection signal returned by [`ApplyHooks`] in deterministic concurrency/rollback tests.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyHookFault {
    /// Simulate an unexpected I/O error with the given diagnostic message.
    InjectIoError(String),
    /// Simulate an `EXDEV` cross-device error during transaction directory placement.
    InjectCrossDevice,
}

/// Deterministic barrier and fault-injection hooks for TOCTOU and rollback testing.
///
/// Invocation sequence:
/// 1. `on_transaction_dir_setup()`
/// 2. Phase 1 checks across all actions
/// 3. `after_phase1_before_phase2()`
/// 4. Per Phase-2 action `i`:
///    - `before_phase2_action(i, action)` (before Phase-2 re-verification)
///    - Phase-2 re-verification
///    - Backup existing target (if replacing/deleting)
///    - `after_backup_before_mutate(i, action)` (always called, including creations)
///    - Post-backup re-verification of existing targets (overwrite, delete, mode change, rename
///      source/replaced destination); creations rely on atomic `RENAME_NOREPLACE`/`EEXIST`
///    - Execute mutation
/// 5. On failure, for each reverted action `j`: `before_rollback_action(j)` -> restore
///
/// The plan digest and approval matrix are verified before the transaction directory is created,
/// so unapproved plans never touch the filesystem. `on_transaction_dir_setup()` is also invoked
/// for `--dry-run` (after proving same-filesystem placement), whereas
/// `after_phase1_before_phase2()` and later hooks only run when mutations are performed.
///
/// Hooks cannot bypass Phase-1 validation, `plan_sha256` verification, approval checks, or
/// FD-relative path confinement.
#[doc(hidden)]
pub trait ApplyHooks {
    /// Invoked after transaction directory setup (allows simulating `EXDEV`).
    fn on_transaction_dir_setup(&self) -> Result<(), ApplyHookFault> {
        Ok(())
    }

    /// Invoked after Phase 1 succeeds and immediately before Phase 2 starts.
    fn after_phase1_before_phase2(&self) -> Result<(), ApplyHookFault> {
        Ok(())
    }

    /// Invoked immediately before Phase-2 re-verification of action `index`.
    fn before_phase2_action(
        &self,
        _index: usize,
        _action: &PlannedAction,
    ) -> Result<(), ApplyHookFault> {
        Ok(())
    }

    /// Invoked after backup (when applicable) and immediately before mutating action `index`.
    /// Always invoked for every Phase-2 action, including new file/directory creations.
    fn after_backup_before_mutate(
        &self,
        _index: usize,
        _action: &PlannedAction,
    ) -> Result<(), ApplyHookFault> {
        Ok(())
    }

    /// Invoked immediately before reverting action `index` during reverse-order rollback.
    fn before_rollback_action(&self, _index: usize) -> Result<(), ApplyHookFault> {
        Ok(())
    }
}

struct NoopHooks;
impl ApplyHooks for NoopHooks {}

/// Applies a sealed [`ApplyPlan`] onto `root` using two-phase verification and backup rollback.
///
/// With `dry_run == true`, every Phase-1 check runs (including same-filesystem transaction
/// directory placement) but nothing is created or mutated on disk.
pub fn apply(
    root: &ApplyRoot,
    plan: &ApplyPlan,
    approvals: &ApprovalSet,
    dry_run: bool,
) -> Result<ApplySummary, ApplyError> {
    apply_with_hooks(root, plan, approvals, dry_run, &NoopHooks)
}

/// Internal/test entrypoint allowing deterministic barrier and fault-injection hooks.
#[doc(hidden)]
pub fn apply_with_hooks(
    root: &ApplyRoot,
    plan: &ApplyPlan,
    approvals: &ApprovalSet,
    dry_run: bool,
    hooks: &dyn ApplyHooks,
) -> Result<ApplySummary, ApplyError> {
    // Step 1: cooperative root lock (held until return) and root identity.
    let _lock = root.acquire_lock()?;
    root.verify_identity()?;

    // Step 2: sealed plan digest, approval matrix, and static plan constraints.
    // Approvals are verified first so that missing Quarantine/SemanticReview approvals are
    // reported consistently before any `BaselineRequired` refusal from the static checks.
    verify_approvals(plan, approvals)?;
    verify_plan_static(plan, approvals)?;
    let budget = Budget::from_limits(plan.limits());

    // Step 2b: live revalidation of the sealed evaluation context under the root lock
    // (evaluation root identity, consulted host manifests, checked-absent and directory-shaped
    // manifest candidates, active host policy).
    revalidate_live_context(root, plan, &budget)?;

    // Step 3: same-filesystem transaction directory.
    let txn = if dry_run {
        platform::probe_txn_parent_same_fs(root.safe_dir(), root.root_path())?;
        None
    } else {
        Some(platform::create_txn_dir_same_fs(
            root.safe_dir(),
            root.root_path(),
        )?)
    };

    // Step 4: Phase 1 with sequential same-path simulation.
    let prepared = hooks
        .on_transaction_dir_setup()
        .map_err(hook_error)
        .and_then(|()| phase1(root, plan, &budget))
        .and_then(|()| root.verify_identity());
    if let Err(err) = prepared {
        discard_txn(txn.as_ref());
        return Err(err);
    }
    let summary = summarize(plan, dry_run);
    let Some(txn) = txn else {
        return Ok(summary);
    };
    if let Err(fault) = hooks.after_phase1_before_phase2() {
        discard_txn(Some(&txn));
        return Err(hook_error(fault));
    }

    // Step 5: Phase 2 with re-verification, backup, and reverse-order rollback.
    let engine = Phase2 {
        root,
        txn: &txn,
        hooks,
        budget: &budget,
    };
    let mut completed: Vec<UndoEntry> = Vec::new();
    for (idx, action) in plan.actions().iter().enumerate() {
        if let Err(cause) = engine.execute_action(idx, action, &mut completed) {
            let rollback = engine.run_rollback(completed);
            return Err(ApplyError::Phase2Failed {
                failed_action_index: idx,
                cause: Box::new(cause),
                rollback,
            });
        }
    }
    platform::remove_txn_dir(&txn).map_err(|detail| ApplyError::CleanupFailed {
        backup_dir: txn.path().to_path_buf(),
        detail,
    })?;
    Ok(summary)
}

// ----------------------------------------------------------------------------------------------
// Shared helpers
// ----------------------------------------------------------------------------------------------

/// Host read/list budgets used during apply verification, taken from the sealed policy
/// [`Limits`] of the evaluation (so verification and rollback honour the same bounds).
struct Budget {
    max_file_bytes: u64,
    max_scan_entries: usize,
    max_manifest_bytes: u64,
}

impl Budget {
    fn from_limits(limits: &Limits) -> Self {
        Self {
            max_file_bytes: limits.max_file_bytes,
            max_scan_entries: limits.max_scan_entries,
            max_manifest_bytes: u64::try_from(limits.max_manifest_bytes).unwrap_or(u64::MAX),
        }
    }
}

fn display(rel: &RelPath) -> String {
    escape_raw_bytes(rel.as_str().as_bytes())
}

fn drift(rel: &RelPath, detail: impl Into<String>) -> ApplyError {
    ApplyError::BaseDrift {
        rel_path: display(rel),
        detail: detail.into(),
    }
}

/// Maps snapshot-layer errors onto apply semantics for `rel`.
fn map_gate(err: GateError, rel: &RelPath) -> ApplyError {
    match err {
        GateError::SymlinkTraversal(_) => ApplyError::SymlinkEscape {
            rel_path: display(rel),
        },
        GateError::SourceUnstable(detail) => drift(rel, detail),
        other => ApplyError::Gate(other),
    }
}

fn hook_error(fault: ApplyHookFault) -> ApplyError {
    match fault {
        ApplyHookFault::InjectIoError(msg) => {
            ApplyError::io(msg.clone(), std::io::Error::other(msg))
        }
        ApplyHookFault::InjectCrossDevice => ApplyError::CrossDeviceTransactionDir {
            detail: "injected cross-device (EXDEV) transaction directory fault".to_owned(),
        },
    }
}

fn kind_label(kind: BaseEntryKind) -> &'static str {
    match kind {
        BaseEntryKind::File => "regular file",
        BaseEntryKind::Dir => "directory",
        BaseEntryKind::Symlink => "symlink",
        BaseEntryKind::Special(special) => special.as_str(),
    }
}

const fn action_label(kind: &PlannedActionKind) -> &'static str {
    match kind {
        PlannedActionKind::DeleteFile { .. } => "delete_file",
        PlannedActionKind::DeleteSymlink { .. } => "delete_symlink",
        PlannedActionKind::DeleteDir { .. } => "delete_dir",
        PlannedActionKind::CreateDir { .. } => "create_dir",
        PlannedActionKind::WriteFile { .. } => "write_file",
        PlannedActionKind::SetMode { .. } => "set_mode",
        PlannedActionKind::Rename { .. } => "rename",
    }
}

fn backup_name(idx: usize) -> String {
    format!("b{idx}")
}

fn temp_name(idx: usize) -> String {
    format!("t{idx}")
}

/// Best-effort removal of a transaction directory that never received any backup content.
fn discard_txn(txn: Option<&TxnDir>) {
    if let Some(txn) = txn {
        let _ = platform::remove_txn_dir(txn);
    }
}

/// Re-reads frozen content and re-verifies its digest against the sealed action.
fn verify_content<'a>(
    content: &'a ContentSource,
    sha256: &[u8; 32],
    rel: &RelPath,
) -> Result<Cow<'a, [u8]>, ApplyError> {
    let bytes = content.read_bytes(content.len())?;
    if sha256_bytes(&bytes) != *sha256 {
        return Err(ApplyError::Gate(GateError::SourceUnstable(format!(
            "content digest of '{}' no longer matches the sealed plan",
            display(rel)
        ))));
    }
    Ok(bytes)
}

/// Computes the (would-be) summary counters of a fully applied plan.
fn summarize(plan: &ApplyPlan, dry_run: bool) -> ApplySummary {
    let mut summary = ApplySummary {
        plan_sha256: plan.plan_sha256(),
        dry_run,
        applied_actions: plan.actions().len(),
        files_written: 0,
        files_deleted: 0,
        dirs_created: 0,
        dirs_deleted: 0,
        modes_changed: 0,
        renames_applied: 0,
        rollback: RollbackStatus::NotNeeded,
    };
    for action in plan.actions() {
        match &action.kind {
            PlannedActionKind::DeleteFile { .. } | PlannedActionKind::DeleteSymlink { .. } => {
                summary.files_deleted += 1;
            }
            PlannedActionKind::DeleteDir { .. } => summary.dirs_deleted += 1,
            PlannedActionKind::CreateDir { expected, .. } => {
                if *expected == BaseExpectation::MustNotExist {
                    summary.dirs_created += 1;
                }
            }
            PlannedActionKind::WriteFile { .. } => summary.files_written += 1,
            PlannedActionKind::SetMode { .. } => summary.modes_changed += 1,
            PlannedActionKind::Rename { .. } => summary.renames_applied += 1,
        }
    }
    summary
}

// ----------------------------------------------------------------------------------------------
// Step 2: approvals and static plan constraints
// ----------------------------------------------------------------------------------------------

/// Enforces `plan_sha256` pinning and the strict approval matrix over every sealed operation.
///
/// Any approval (`approve_semantic`, `approved_ops`) and the two-way overwrite opt-in
/// (`allow_two_way_overwrite`) require a pinned `expect_plan_sha256`.
///
/// Missing approvals are reported with a deterministic, verdict-ordered precedence across
/// **all** sealed operations (first matching operation within each class):
/// 1. any non-approvable / `Verdict::Error` operation -> [`ApplyError::NotApprovable`];
/// 2. any unpinned `Verdict::Quarantine` operation -> [`ApplyError::ApprovalRequired`];
/// 3. any unapproved `Verdict::SemanticReview` operation ->
///    [`ApplyError::SemanticApprovalRequired`].
fn verify_approvals(plan: &ApplyPlan, approvals: &ApprovalSet) -> Result<(), ApplyError> {
    let plan_sha256 = plan.plan_sha256();
    if (approvals.approve_semantic
        || !approvals.approved_ops.is_empty()
        || approvals.allow_two_way_overwrite)
        && approvals.expect_plan_sha256.is_none()
    {
        return Err(ApplyError::PlanDigestRequired);
    }
    if let Some(expected) = approvals.expect_plan_sha256
        && expected != plan_sha256
    {
        return Err(ApplyError::PlanDigestMismatch {
            expected: encode_hex(&expected),
            actual: encode_hex(&plan_sha256),
        });
    }
    let known: BTreeSet<[u8; 32]> = plan.op_summaries().iter().map(|op| op.op_digest).collect();
    if let Some(pin) = approvals
        .approved_ops
        .iter()
        .find(|pin| !known.contains(*pin))
    {
        return Err(ApplyError::UnknownApprovalPin {
            op_digest: encode_hex(pin),
        });
    }
    if plan.verdict() == Verdict::Error {
        return Err(ApplyError::NotApprovable {
            rel_path: String::new(),
            reason: "plan verdict is non-approvable Error".to_owned(),
        });
    }
    let policy_pins: BTreeSet<[u8; 32]> = plan.policy_approved_ops().iter().copied().collect();
    let pinned =
        |digest: &[u8; 32]| approvals.approved_ops.contains(digest) || policy_pins.contains(digest);
    let ops = plan.op_summaries();
    // Precedence 1: non-approvable `Error` operations always win.
    if let Some(op) = ops
        .iter()
        .find(|op| !op.approvable || op.verdict == Verdict::Error)
    {
        return Err(ApplyError::NotApprovable {
            rel_path: op.rel_path.clone(),
            reason: "verdict is non-approvable Error".to_owned(),
        });
    }
    // Precedence 2: any unpinned `Quarantine` operation, regardless of its position relative to
    // `SemanticReview` operations.
    if let Some(op) = ops
        .iter()
        .find(|op| op.verdict == Verdict::Quarantine && !pinned(&op.op_digest))
    {
        return Err(ApplyError::ApprovalRequired {
            rel_path: op.rel_path.clone(),
            op_digest: encode_hex(&op.op_digest),
            tier: op.tier.as_str().to_owned(),
        });
    }
    // Precedence 3: unapproved `SemanticReview` operations.
    if ops.iter().any(|op| {
        op.verdict == Verdict::SemanticReview
            && !(approvals.approve_semantic || pinned(&op.op_digest))
    }) {
        return Err(ApplyError::SemanticApprovalRequired {
            plan_sha256: encode_hex(&plan_sha256),
        });
    }
    // Defense in depth: every physical action must belong to an approved sealed operation.
    for action in plan.actions() {
        let rel = action.kind.primary_path();
        if !action.approvable || action.verdict == Verdict::Error {
            return Err(ApplyError::NotApprovable {
                rel_path: display(rel),
                reason: "action belongs to a non-approvable operation".to_owned(),
            });
        }
        if !known.contains(&action.op_digest) {
            return Err(ApplyError::NotApprovable {
                rel_path: display(rel),
                reason: "action is not bound to a sealed operation summary".to_owned(),
            });
        }
    }
    Ok(())
}

/// Enforces plan constraints that do not depend on host state.
///
/// Under [`SyncMode::TwoWayNoBaseline`]:
/// - destructive actions (deletions and renames) are **always** refused with
///   [`GateError::BaselineRequired`], even with `allow_two_way_overwrite`;
/// - overwriting or changing the mode of existing host files
///   ([`PlannedActionKind::is_existing_target_mutation`]) is refused with
///   [`GateError::BaselineRequired`] unless `approvals.allow_two_way_overwrite` is set (whose
///   plan-digest requirement is enforced by [`verify_approvals`]);
/// - pure creations (`WriteFile` with `MustNotExist`, `CreateDir`) remain allowed.
fn verify_plan_static(plan: &ApplyPlan, approvals: &ApprovalSet) -> Result<(), ApplyError> {
    if plan.sync_mode() == SyncMode::TwoWayNoBaseline {
        if plan.actions().iter().any(|a| a.kind.is_destructive()) {
            return Err(ApplyError::Gate(GateError::BaselineRequired(
                "destructive operations (deletions and renames) require a complete \
                 BaselineManifest (three-way sync)"
                    .to_owned(),
            )));
        }
        if !approvals.allow_two_way_overwrite && plan.has_existing_target_mutations() {
            return Err(ApplyError::Gate(GateError::BaselineRequired(
                "overwriting or changing the mode of existing host files without a \
                 BaselineManifest requires --baseline (recommended) or explicit opt-in via \
                 --allow-two-way-overwrite with --expect-plan <plan_sha256>"
                    .to_owned(),
            )));
        }
    }
    verify_scope(plan)?;
    for action in plan.actions() {
        let checks: Vec<(&RelPath, &BaseExpectation, &[ExpKind])> = match &action.kind {
            PlannedActionKind::DeleteFile { rel_path, expected } => {
                vec![(rel_path, expected, &[ExpKind::File])]
            }
            PlannedActionKind::DeleteSymlink { rel_path, expected } => {
                vec![(rel_path, expected, &[ExpKind::Symlink])]
            }
            PlannedActionKind::DeleteDir { rel_path, expected } => {
                vec![(rel_path, expected, &[ExpKind::Dir])]
            }
            PlannedActionKind::CreateDir { rel_path, expected } => {
                vec![(rel_path, expected, &[ExpKind::Absent, ExpKind::Dir])]
            }
            PlannedActionKind::WriteFile {
                rel_path, expected, ..
            } => vec![(rel_path, expected, &[ExpKind::Absent, ExpKind::File])],
            PlannedActionKind::SetMode {
                rel_path, expected, ..
            } => vec![(rel_path, expected, &[ExpKind::File])],
            PlannedActionKind::Rename {
                from,
                to,
                expected_from,
                expected_to,
            } => {
                if from.fold_key() == to.fold_key() {
                    return Err(ApplyError::NotApprovable {
                        rel_path: display(to),
                        reason: "rename source and destination fold to the same path".to_owned(),
                    });
                }
                vec![
                    (from, expected_from, &[ExpKind::File]),
                    (to, expected_to, &[ExpKind::Absent, ExpKind::File]),
                ]
            }
        };
        for (rel, expected, allowed) in checks {
            let kind = match expected {
                BaseExpectation::Unchecked => {
                    return Err(ApplyError::UncheckedExpectationForbidden {
                        rel_path: display(rel),
                    });
                }
                BaseExpectation::MustNotExist => ExpKind::Absent,
                BaseExpectation::MustMatchFile { .. } => ExpKind::File,
                BaseExpectation::MustMatchSymlink { .. } => ExpKind::Symlink,
                BaseExpectation::MustBeDir => ExpKind::Dir,
            };
            if !allowed.contains(&kind) {
                return Err(ApplyError::NotApprovable {
                    rel_path: display(rel),
                    reason: format!(
                        "unsupported base expectation for {} in v0.1",
                        action_label(&action.kind)
                    ),
                });
            }
        }
    }
    Ok(())
}

/// Coarse expectation kind used for static plan validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpKind {
    Absent,
    File,
    Symlink,
    Dir,
}

/// Rejects any physical action touching a path outside the sealed [`TransferScope`].
///
/// [`TransferScope`]: crate::types::TransferScope
fn verify_scope(plan: &ApplyPlan) -> Result<(), ApplyError> {
    let scope = plan.scope();
    for action in plan.actions() {
        let paths: Vec<(&RelPath, bool)> = match &action.kind {
            PlannedActionKind::DeleteFile { rel_path, .. }
            | PlannedActionKind::DeleteSymlink { rel_path, .. }
            | PlannedActionKind::WriteFile { rel_path, .. }
            | PlannedActionKind::SetMode { rel_path, .. } => vec![(rel_path, false)],
            PlannedActionKind::DeleteDir { rel_path, .. }
            | PlannedActionKind::CreateDir { rel_path, .. } => vec![(rel_path, true)],
            PlannedActionKind::Rename { from, to, .. } => vec![(from, false), (to, false)],
        };
        for (rel, is_dir) in paths {
            if scope.is_path_excluded(rel, is_dir) {
                return Err(ApplyError::Gate(GateError::ScopeMismatch {
                    expected: encode_hex(&scope.scope_digest()),
                    actual: format!(
                        "{} action on '{}' lies outside the sealed TransferScope",
                        action_label(&action.kind),
                        display(rel)
                    ),
                }));
            }
        }
    }
    Ok(())
}

// ----------------------------------------------------------------------------------------------
// Step 2b: live revalidation of the sealed evaluation context
// ----------------------------------------------------------------------------------------------

/// Re-verifies, under the cooperative root lock and before any mutation (also on `--dry-run`),
/// that the host still matches the context the plan was evaluated against:
///
/// - the evaluation root `(st_dev, st_ino)` equals the pinned apply root;
/// - every consulted [`HostRefManifest`] still has its sealed digest (or, for an unreadable
///   manifest, is still present and still unreadable);
/// - every checked-absent manifest candidate is still absent;
/// - every directory-shaped manifest candidate is still a directory;
/// - the active host policy is unchanged: an external `--policy` file and an in-workspace
///   policy file still hash to the sealed `policy_file_sha256`, and no in-workspace policy file
///   appeared after a default-policy evaluation.
///
/// Manifests are re-read with the same budget the evaluation snapshot used
/// (`min(max_file_bytes, max_manifest_bytes)`), so a manifest sealed as unreadable because of
/// its size is never misreported as drift.
///
/// [`HostRefManifest`]: crate::types::HostRefManifest
fn revalidate_live_context(
    root: &ApplyRoot,
    plan: &ApplyPlan,
    budget: &Budget,
) -> Result<(), ApplyError> {
    let sd = root.safe_dir();
    if let Some((eval_dev, eval_ino)) = plan.root_identity()
        && (sd.dev() != eval_dev || sd.ino() != eval_ino)
    {
        return Err(ApplyError::RootIdentityChanged);
    }
    let manifest_limit = budget.max_file_bytes.min(budget.max_manifest_bytes);
    for manifest in plan.host_ref_manifests() {
        let rel = &manifest.rel_path;
        let changed = || drift(rel, "host manifest changed since evaluation");
        let live = sd.read_file_verified(rel, manifest_limit);
        if manifest.parse_ok || manifest.sha256 != [0u8; 32] {
            match live {
                Ok(Some(file)) if file.sha256 == manifest.sha256 => {}
                _ => return Err(changed()),
            }
        } else {
            // Recorded as present but unreadable: it must still be present and unreadable.
            if live.is_ok() {
                return Err(changed());
            }
            match sd.lstat_rel(rel) {
                Ok(Some(meta)) if meta.kind != BaseEntryKind::Dir => {}
                Ok(_) => return Err(changed()),
                // Still not inspectable (e.g. a symlinked ancestor): unchanged conservative state.
                Err(_) => {}
            }
        }
    }
    for absent in plan.checked_absent_manifests() {
        match sd.lstat_rel(absent) {
            Ok(None) => {}
            Ok(Some(_)) | Err(GateError::SymlinkTraversal(_)) => {
                return Err(drift(absent, "new host manifest appeared since evaluation"));
            }
            Err(err) => return Err(map_gate(err, absent)),
        }
    }
    for dir_path in plan.checked_dir_manifests() {
        match sd.lstat_rel(dir_path) {
            Ok(Some(meta)) if meta.kind == BaseEntryKind::Dir => {}
            Ok(Some(meta)) => {
                return Err(drift(
                    dir_path,
                    format!(
                        "directory-shaped host manifest candidate became {} since evaluation",
                        kind_label(meta.kind)
                    ),
                ));
            }
            Ok(None) => {
                return Err(drift(
                    dir_path,
                    "directory-shaped host manifest candidate disappeared since evaluation",
                ));
            }
            Err(_) => {
                return Err(drift(
                    dir_path,
                    "directory-shaped host manifest candidate is no longer inspectable",
                ));
            }
        }
    }
    revalidate_live_policy(root, plan, budget)
}

/// Byte budget for re-reading a policy file: never below the default manifest budget, so a
/// policy whose own `[limits]` shrink `max_manifest_bytes` still re-reads its own file.
fn policy_read_limit(budget: &Budget) -> u64 {
    let default_limit = u64::try_from(Limits::default().max_manifest_bytes).unwrap_or(u64::MAX);
    budget.max_manifest_bytes.max(default_limit)
}

/// Display path reported when the external policy file drifted.
fn policy_drift_rel_path(plan: &ApplyPlan) -> String {
    plan.active_policy_rel_path().map_or_else(
        || {
            RelPath::parse_str(".patchseal.toml", plan.limits())
                .map_or_else(|_| ".patchseal.toml".to_owned(), |rel| display(&rel))
        },
        display,
    )
}

/// Re-verifies, under the root lock, that the host policy the plan was evaluated with is still
/// the active one (see [`revalidate_live_context`]).
fn revalidate_live_policy(
    root: &ApplyRoot,
    plan: &ApplyPlan,
    budget: &Budget,
) -> Result<(), ApplyError> {
    let max = policy_read_limit(budget);
    if let Some(ext_path) = plan.external_policy_path() {
        let unchanged = crate::fs_safe::read_regular_file_bounded(ext_path, max)
            .is_ok_and(|bytes| plan.policy_file_sha256() == Some(sha256_bytes(&bytes)));
        if !unchanged {
            return Err(ApplyError::BaseDrift {
                rel_path: policy_drift_rel_path(plan),
                detail: "external policy file changed or disappeared since plan evaluation"
                    .to_owned(),
            });
        }
        return Ok(());
    }
    let Some(policy_rel) = plan.active_policy_rel_path() else {
        return Ok(());
    };
    let sd = root.safe_dir();
    if let Some(expected_sha) = plan.policy_file_sha256() {
        match sd.read_file_verified(policy_rel, max) {
            Ok(Some(file)) if file.sha256 == expected_sha => Ok(()),
            _ => Err(drift(
                policy_rel,
                "active host policy changed or disappeared since plan evaluation",
            )),
        }
    } else {
        match sd.lstat_rel(policy_rel) {
            Ok(None) => Ok(()),
            Ok(Some(_)) | Err(_) => Err(drift(
                policy_rel,
                "host policy file appeared after default-policy evaluation",
            )),
        }
    }
}

// ----------------------------------------------------------------------------------------------
// Live host observation (shared by Phase 1 and Phase 2)
// ----------------------------------------------------------------------------------------------

/// Live host state observed while verifying an expectation.
struct Observed {
    meta: Option<BaseMeta>,
    file: Option<BaseFile>,
}

/// Verifies `expected` against the live host entry at `rel` (never following symlinks).
fn check_expectation_live(
    root: &ApplyRoot,
    rel: &RelPath,
    expected: &BaseExpectation,
    budget: &Budget,
) -> Result<Observed, ApplyError> {
    let sd = root.safe_dir();
    let meta = sd.lstat_rel(rel).map_err(|err| map_gate(err, rel))?;
    let found = |meta: Option<BaseMeta>| meta.map_or("no entry", |m| kind_label(m.kind));
    match expected {
        BaseExpectation::Unchecked => Err(ApplyError::UncheckedExpectationForbidden {
            rel_path: display(rel),
        }),
        BaseExpectation::MustNotExist => match meta {
            None => Ok(Observed {
                meta: None,
                file: None,
            }),
            Some(m) => Err(drift(
                rel,
                format!("expected no entry, found {}", kind_label(m.kind)),
            )),
        },
        BaseExpectation::MustBeDir => match meta {
            Some(m) if m.kind == BaseEntryKind::Dir => Ok(Observed {
                meta: Some(m),
                file: None,
            }),
            other => Err(drift(
                rel,
                format!("expected directory, found {}", found(other)),
            )),
        },
        BaseExpectation::MustMatchSymlink { target } => match meta {
            Some(m) if m.kind == BaseEntryKind::Symlink => {
                let actual = sd.read_link_rel(rel).map_err(|err| map_gate(err, rel))?;
                if actual.as_deref() == Some(target.as_slice()) {
                    Ok(Observed {
                        meta: Some(m),
                        file: None,
                    })
                } else {
                    Err(drift(rel, "symlink target differs from expectation"))
                }
            }
            other => Err(drift(
                rel,
                format!("expected symlink, found {}", found(other)),
            )),
        },
        BaseExpectation::MustMatchFile { sha256, mode } => match meta {
            Some(m) if m.kind == BaseEntryKind::File => {
                let file = sd
                    .read_file_verified(rel, budget.max_file_bytes)
                    .map_err(|err| map_gate(err, rel))?
                    .ok_or_else(|| drift(rel, "file vanished during verification"))?;
                if file.sha256 != *sha256 {
                    return Err(drift(rel, "file content digest differs from expectation"));
                }
                if normalize_file_mode(file.meta.mode) != normalize_file_mode(*mode) {
                    return Err(drift(rel, "file mode differs from expectation"));
                }
                Ok(Observed {
                    meta: Some(file.meta),
                    file: Some(file),
                })
            }
            other => Err(drift(
                rel,
                format!("expected regular file, found {}", found(other)),
            )),
        },
    }
}

/// Refuses in-place mode changes on host files with additional hard links: `fchmod` acts on the
/// inode, so every other link (possibly outside the workspace root) would change too.
fn require_single_link(rel: &RelPath, meta: Option<&BaseMeta>) -> Result<(), ApplyError> {
    match meta {
        Some(m) if m.kind == BaseEntryKind::File && m.nlink == 1 => Ok(()),
        Some(m) if m.kind == BaseEntryKind::File => Err(drift(
            rel,
            "refusing in-place mode change on multiply-linked host file (nlink > 1)",
        )),
        _ => Err(drift(rel, "expected a regular file for the mode change")),
    }
}

/// Verifies that the live parent of `rel` is a real directory (no symlink on any component).
fn check_parent_live(root: &ApplyRoot, rel: &RelPath) -> Result<(), ApplyError> {
    let Some(parent) = rel.parent() else {
        return Ok(());
    };
    match root
        .safe_dir()
        .lstat_rel(&parent)
        .map_err(|err| map_gate(err, rel))?
    {
        Some(m) if m.kind == BaseEntryKind::Dir => Ok(()),
        Some(m) if m.kind == BaseEntryKind::Symlink => Err(ApplyError::SymlinkEscape {
            rel_path: display(rel),
        }),
        Some(m) => Err(drift(
            rel,
            format!("parent is a {}, not a directory", kind_label(m.kind)),
        )),
        None => Err(drift(rel, "parent directory is missing")),
    }
}

/// Lists a live host directory for case-fold collision checks.
fn host_listing(
    root: &ApplyRoot,
    dir: &DirTarget,
    budget: &Budget,
    rel: &RelPath,
) -> Result<Vec<DirEntryMeta>, ApplyError> {
    root.safe_dir()
        .list_dir_rel(dir, budget.max_scan_entries)
        .map_err(|err| map_gate(err, rel))
}

/// Returns a colliding host entry: same folded name as `rel`'s leaf but different raw bytes,
/// unless that exact entry was removed earlier in the simulated plan.
fn find_case_collision(
    entries: &[DirEntryMeta],
    rel: &RelPath,
    sim: Option<&BTreeMap<String, SimEntry>>,
) -> Option<ApplyError> {
    let leaf = rel.file_name().as_bytes();
    let folded = rel.folded_file_name();
    for entry in entries {
        if entry.fold_name.as_deref() != Some(folded) || entry.name.as_bytes() == leaf {
            continue;
        }
        let removed_earlier = sim.and_then(|s| s.get(rel.fold_key())).is_some_and(|e| {
            e.node == SimNode::Absent && e.leaf.as_bytes() == entry.name.as_bytes()
        });
        if removed_earlier {
            continue;
        }
        let existing = match rel.parent() {
            Some(parent) => {
                let mut raw = parent.as_str().as_bytes().to_vec();
                raw.push(b'/');
                raw.extend_from_slice(entry.name.as_bytes());
                escape_raw_bytes(&raw)
            }
            None => escape_raw_bytes(entry.name.as_bytes()),
        };
        return Some(ApplyError::CaseCollision {
            rel_path: display(rel),
            existing,
        });
    }
    None
}

// ----------------------------------------------------------------------------------------------
// Phase 1: sequential verification with a virtual same-path overlay
// ----------------------------------------------------------------------------------------------

/// Simulated post-state of a path mutated earlier in the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SimNode {
    Absent,
    File { sha256: [u8; 32], mode: u32 },
    Dir,
}

/// Simulated entry keyed by folded path, remembering the raw leaf name that was touched.
#[derive(Debug, Clone)]
struct SimEntry {
    leaf: String,
    node: SimNode,
}

struct Phase1<'a> {
    root: &'a ApplyRoot,
    budget: &'a Budget,
    sim: BTreeMap<String, SimEntry>,
    listings: BTreeMap<String, Vec<DirEntryMeta>>,
}

impl Phase1<'_> {
    fn set(&mut self, rel: &RelPath, node: SimNode) {
        self.sim.insert(
            rel.fold_key().to_owned(),
            SimEntry {
                leaf: rel.file_name().to_owned(),
                node,
            },
        );
    }

    fn check_parent(&self, rel: &RelPath) -> Result<(), ApplyError> {
        let Some(parent) = rel.parent() else {
            return Ok(());
        };
        match self.sim.get(parent.fold_key()).map(|e| &e.node) {
            Some(SimNode::Dir) => Ok(()),
            Some(SimNode::Absent) => Err(drift(
                rel,
                "parent directory is removed earlier in this plan",
            )),
            Some(_) => Err(drift(rel, "parent is not a directory")),
            None => check_parent_live(self.root, rel),
        }
    }

    fn check_expectation(
        &self,
        rel: &RelPath,
        expected: &BaseExpectation,
    ) -> Result<(), ApplyError> {
        match self.sim.get(rel.fold_key()) {
            Some(entry) => check_sim(&entry.node, rel, expected),
            None => check_expectation_live(self.root, rel, expected, self.budget).map(|_| ()),
        }
    }

    /// Cached live listing of `dir` (Phase 1 only; mutations are tracked through `sim`).
    fn listing(&mut self, dir: &DirTarget, rel: &RelPath) -> Result<&[DirEntryMeta], ApplyError> {
        let key = dir.as_str().to_owned();
        if !self.listings.contains_key(&key) {
            let entries = host_listing(self.root, dir, self.budget, rel)?;
            self.listings.insert(key.clone(), entries);
        }
        Ok(self.listings.get(&key).map_or(&[], Vec::as_slice))
    }

    fn check_creation(&mut self, rel: &RelPath) -> Result<(), ApplyError> {
        let dir = rel.parent_dir();
        let entries = self.listing(&dir, rel)?.to_vec();
        match find_case_collision(&entries, rel, Some(&self.sim)) {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn check_dir_empty(&mut self, rel: &RelPath) -> Result<(), ApplyError> {
        let dir = DirTarget::Subdir(rel.clone());
        let entries = self.listing(&dir, rel)?.to_vec();
        for entry in &entries {
            let removed = entry.fold_name.as_ref().is_some_and(|fold| {
                let key = format!("{}/{fold}", rel.fold_key());
                self.sim
                    .get(&key)
                    .is_some_and(|e| e.node == SimNode::Absent)
            });
            if !removed {
                return Err(drift(
                    rel,
                    format!(
                        "directory is not empty (contains '{}')",
                        escape_raw_bytes(entry.name.as_bytes())
                    ),
                ));
            }
        }
        Ok(())
    }

    fn check_action(&mut self, action: &PlannedAction) -> Result<(), ApplyError> {
        match &action.kind {
            PlannedActionKind::DeleteFile { rel_path, expected }
            | PlannedActionKind::DeleteSymlink { rel_path, expected } => {
                self.check_parent(rel_path)?;
                self.check_expectation(rel_path, expected)?;
                self.set(rel_path, SimNode::Absent);
            }
            PlannedActionKind::DeleteDir { rel_path, expected } => {
                self.check_parent(rel_path)?;
                self.check_expectation(rel_path, expected)?;
                self.check_dir_empty(rel_path)?;
                self.set(rel_path, SimNode::Absent);
            }
            PlannedActionKind::CreateDir { rel_path, expected } => {
                self.check_parent(rel_path)?;
                if *expected == BaseExpectation::MustNotExist {
                    self.check_creation(rel_path)?;
                }
                self.check_expectation(rel_path, expected)?;
                self.set(rel_path, SimNode::Dir);
            }
            PlannedActionKind::WriteFile {
                rel_path,
                mode,
                content,
                sha256,
                expected,
            } => {
                verify_content(content, sha256, rel_path)?;
                self.check_parent(rel_path)?;
                if *expected == BaseExpectation::MustNotExist {
                    self.check_creation(rel_path)?;
                }
                self.check_expectation(rel_path, expected)?;
                self.set(
                    rel_path,
                    SimNode::File {
                        sha256: *sha256,
                        mode: normalize_file_mode(*mode),
                    },
                );
            }
            PlannedActionKind::SetMode {
                rel_path,
                new_mode,
                expected,
                ..
            } => {
                self.check_parent(rel_path)?;
                match self.sim.get(rel_path.fold_key()) {
                    Some(entry) => check_sim(&entry.node, rel_path, expected)?,
                    None => {
                        let observed =
                            check_expectation_live(self.root, rel_path, expected, self.budget)?;
                        require_single_link(rel_path, observed.meta.as_ref())?;
                    }
                }
                let BaseExpectation::MustMatchFile { sha256, .. } = expected else {
                    return Err(drift(rel_path, "mode change requires a file expectation"));
                };
                self.set(
                    rel_path,
                    SimNode::File {
                        sha256: *sha256,
                        mode: normalize_file_mode(*new_mode),
                    },
                );
            }
            PlannedActionKind::Rename {
                from,
                to,
                expected_from,
                expected_to,
            } => {
                self.check_parent(from)?;
                self.check_expectation(from, expected_from)?;
                self.check_parent(to)?;
                if *expected_to == BaseExpectation::MustNotExist {
                    self.check_creation(to)?;
                }
                self.check_expectation(to, expected_to)?;
                let BaseExpectation::MustMatchFile { sha256, mode } = expected_from else {
                    return Err(drift(from, "rename requires a file expectation"));
                };
                let moved = SimNode::File {
                    sha256: *sha256,
                    mode: normalize_file_mode(*mode),
                };
                self.set(from, SimNode::Absent);
                self.set(to, moved);
            }
        }
        Ok(())
    }
}

/// Verifies an expectation against a simulated post-state.
fn check_sim(node: &SimNode, rel: &RelPath, expected: &BaseExpectation) -> Result<(), ApplyError> {
    let ok = match (expected, node) {
        (BaseExpectation::Unchecked, _) => {
            return Err(ApplyError::UncheckedExpectationForbidden {
                rel_path: display(rel),
            });
        }
        (BaseExpectation::MustNotExist, SimNode::Absent)
        | (BaseExpectation::MustBeDir, SimNode::Dir) => true,
        (
            BaseExpectation::MustMatchFile { sha256, mode },
            SimNode::File {
                sha256: sim_sha,
                mode: sim_mode,
            },
        ) => sha256 == sim_sha && normalize_file_mode(*mode) == *sim_mode,
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(drift(
            rel,
            "expectation does not match the state produced by an earlier action in this plan",
        ))
    }
}

/// Phase 1: verifies every action against live host state plus the sequential overlay.
fn phase1(root: &ApplyRoot, plan: &ApplyPlan, budget: &Budget) -> Result<(), ApplyError> {
    let mut ctx = Phase1 {
        root,
        budget,
        sim: BTreeMap::new(),
        listings: BTreeMap::new(),
    };
    for action in plan.actions() {
        ctx.check_action(action)?;
    }
    Ok(())
}

// ----------------------------------------------------------------------------------------------
// Phase 2: re-verify, backup, mutate, and reverse-order rollback
// ----------------------------------------------------------------------------------------------

/// Exact undo instruction for a completed Phase-2 mutation.
///
/// Every "only if unchanged" guard compares both the content digest and the exact permission
/// bits this apply produced, so a concurrent content- or mode-only edit is never overwritten.
#[derive(Debug)]
enum Undo {
    /// Remove a newly created file (only if it still has the written content and mode).
    RemoveCreatedFile {
        rel: RelPath,
        sha256: [u8; 32],
        mode: u32,
    },
    /// Move the backup of an overwritten file back (only if the written content and mode are
    /// unchanged).
    RestoreOverwrittenFile {
        rel: RelPath,
        backup: String,
        written_sha256: [u8; 32],
        written_mode: u32,
    },
    /// Move the backup of a deleted file back (`NOREPLACE`).
    RestoreDeletedFile { rel: RelPath, backup: String },
    /// Re-create a deleted host symlink with its original raw target.
    RestoreDeletedSymlink { rel: RelPath, target: Vec<u8> },
    /// Re-create a deleted directory with its original permission bits.
    RestoreDeletedDir { rel: RelPath, mode: u32 },
    /// Remove a newly created (still empty) directory.
    RemoveCreatedDir { rel: RelPath },
    /// Restore the previous permission bits (only if content and the new mode are unchanged).
    RestoreMode {
        rel: RelPath,
        old_mode: u32,
        new_mode: u32,
        sha256: [u8; 32],
    },
    /// Move a renamed file back and restore any replaced destination from backup.
    RevertRename {
        from: RelPath,
        to: RelPath,
        sha256: [u8; 32],
        mode: u32,
        to_backup: Option<String>,
    },
}

impl Undo {
    fn rel(&self) -> &RelPath {
        match self {
            Self::RemoveCreatedFile { rel, .. }
            | Self::RestoreOverwrittenFile { rel, .. }
            | Self::RestoreDeletedFile { rel, .. }
            | Self::RestoreDeletedSymlink { rel, .. }
            | Self::RestoreDeletedDir { rel, .. }
            | Self::RemoveCreatedDir { rel }
            | Self::RestoreMode { rel, .. } => rel,
            Self::RevertRename { to, .. } => to,
        }
    }
}

#[derive(Debug)]
struct UndoEntry {
    action_index: usize,
    undo: Undo,
}

struct Phase2<'a> {
    root: &'a ApplyRoot,
    txn: &'a TxnDir,
    hooks: &'a dyn ApplyHooks,
    budget: &'a Budget,
}

impl Phase2<'_> {
    /// Phase-2 live re-verification: parent confinement, case-fold collisions for creations,
    /// and the exact `BaseExpectation`.
    fn verify(&self, rel: &RelPath, expected: &BaseExpectation) -> Result<Observed, ApplyError> {
        check_parent_live(self.root, rel)?;
        if *expected == BaseExpectation::MustNotExist {
            let entries = host_listing(self.root, &rel.parent_dir(), self.budget, rel)?;
            if let Some(err) = find_case_collision(&entries, rel, None) {
                return Err(err);
            }
        }
        check_expectation_live(self.root, rel, expected, self.budget)
    }

    /// Fast final post-backup re-verification of an *existing* target immediately before the
    /// mutating syscall (parent confinement + exact `BaseExpectation`). Catches concurrent edits
    /// made while the backup was written, before they could be overwritten or deleted.
    fn reverify_single_action_live(
        &self,
        rel: &RelPath,
        expected: &BaseExpectation,
    ) -> Result<Observed, ApplyError> {
        check_parent_live(self.root, rel)?;
        check_expectation_live(self.root, rel, expected, self.budget)
    }

    fn after_backup(&self, idx: usize, action: &PlannedAction) -> Result<(), ApplyError> {
        self.hooks
            .after_backup_before_mutate(idx, action)
            .map_err(hook_error)
    }

    fn parent(&self, rel: &RelPath) -> Result<platform::ConfinedDir, ApplyError> {
        platform::open_parent_dir_confined(self.root.safe_dir(), rel)
    }

    fn backup_file(&self, idx: usize, file: &BaseFile) -> Result<String, ApplyError> {
        let name = backup_name(idx);
        platform::write_txn_file(self.txn, &name, &file.bytes, file.meta.mode)?;
        Ok(name)
    }

    #[allow(clippy::too_many_lines)]
    fn execute_action(
        &self,
        idx: usize,
        action: &PlannedAction,
        completed: &mut Vec<UndoEntry>,
    ) -> Result<(), ApplyError> {
        self.hooks
            .before_phase2_action(idx, action)
            .map_err(hook_error)?;
        self.root.verify_identity()?;
        let push = |completed: &mut Vec<UndoEntry>, undo: Undo| {
            completed.push(UndoEntry {
                action_index: idx,
                undo,
            });
        };
        match &action.kind {
            PlannedActionKind::DeleteFile { rel_path, expected } => {
                let file = self
                    .verify(rel_path, expected)?
                    .file
                    .ok_or_else(|| drift(rel_path, "expected regular file content"))?;
                let backup = self.backup_file(idx, &file)?;
                self.after_backup(idx, action)?;
                self.reverify_single_action_live(rel_path, expected)?;
                let parent = self.parent(rel_path)?;
                platform::unlink_file_confined(&parent, rel_path.file_name(), rel_path)?;
                push(
                    completed,
                    Undo::RestoreDeletedFile {
                        rel: rel_path.clone(),
                        backup,
                    },
                );
            }
            PlannedActionKind::DeleteSymlink { rel_path, expected } => {
                self.verify(rel_path, expected)?;
                let BaseExpectation::MustMatchSymlink { target } = expected else {
                    return Err(drift(
                        rel_path,
                        "symlink deletion requires a symlink expectation",
                    ));
                };
                self.after_backup(idx, action)?;
                self.reverify_single_action_live(rel_path, expected)?;
                let parent = self.parent(rel_path)?;
                platform::unlink_file_confined(&parent, rel_path.file_name(), rel_path)?;
                push(
                    completed,
                    Undo::RestoreDeletedSymlink {
                        rel: rel_path.clone(),
                        target: target.clone(),
                    },
                );
            }
            PlannedActionKind::DeleteDir { rel_path, expected } => {
                let observed = self.verify(rel_path, expected)?;
                let mode = observed.meta.map_or(0o755, |m| m.mode);
                self.after_backup(idx, action)?;
                self.reverify_single_action_live(rel_path, expected)?;
                let parent = self.parent(rel_path)?;
                platform::rmdir_confined(&parent, rel_path.file_name(), rel_path)?;
                push(
                    completed,
                    Undo::RestoreDeletedDir {
                        rel: rel_path.clone(),
                        mode,
                    },
                );
            }
            PlannedActionKind::CreateDir { rel_path, expected } => {
                self.verify(rel_path, expected)?;
                self.after_backup(idx, action)?;
                if *expected == BaseExpectation::MustNotExist {
                    let parent = self.parent(rel_path)?;
                    let leaf = rel_path.file_name();
                    platform::create_dir_confined(&parent, leaf, rel_path)?;
                    push(
                        completed,
                        Undo::RemoveCreatedDir {
                            rel: rel_path.clone(),
                        },
                    );
                    platform::set_dir_mode_confined(&parent, leaf, 0o755, rel_path)?;
                }
            }
            PlannedActionKind::WriteFile {
                rel_path,
                mode,
                content,
                sha256,
                expected,
            } => {
                let bytes = verify_content(content, sha256, rel_path)?;
                let observed = self.verify(rel_path, expected)?;
                let tmp = temp_name(idx);
                platform::write_txn_file(self.txn, &tmp, &bytes, normalize_file_mode(*mode))?;
                let backup = match &observed.file {
                    Some(old) => Some(self.backup_file(idx, old)?),
                    None => None,
                };
                self.after_backup(idx, action)?;
                let parent = self.parent(rel_path)?;
                let leaf = rel_path.file_name();
                let written_mode = normalize_file_mode(*mode);
                match backup {
                    None => {
                        // Creation: the kernel's atomic `RENAME_NOREPLACE` is the final check.
                        platform::restore_from_txn(self.txn, &tmp, &parent, leaf, true, rel_path)?;
                        push(
                            completed,
                            Undo::RemoveCreatedFile {
                                rel: rel_path.clone(),
                                sha256: *sha256,
                                mode: written_mode,
                            },
                        );
                    }
                    Some(backup) => {
                        // Overwrite: re-verify the existing target after the (slow) backup.
                        self.reverify_single_action_live(rel_path, expected)?;
                        platform::restore_from_txn(self.txn, &tmp, &parent, leaf, false, rel_path)?;
                        push(
                            completed,
                            Undo::RestoreOverwrittenFile {
                                rel: rel_path.clone(),
                                backup,
                                written_sha256: *sha256,
                                written_mode,
                            },
                        );
                    }
                }
            }
            PlannedActionKind::SetMode {
                rel_path,
                new_mode,
                expected,
                ..
            } => {
                let observed = self.verify(rel_path, expected)?;
                require_single_link(rel_path, observed.meta.as_ref())?;
                let file = observed
                    .file
                    .ok_or_else(|| drift(rel_path, "expected regular file content"))?;
                self.after_backup(idx, action)?;
                let post = self.reverify_single_action_live(rel_path, expected)?;
                require_single_link(rel_path, post.meta.as_ref())?;
                let parent = self.parent(rel_path)?;
                let applied_mode = normalize_file_mode(*new_mode);
                platform::set_file_mode_confined(
                    &parent,
                    rel_path.file_name(),
                    applied_mode,
                    rel_path,
                )?;
                push(
                    completed,
                    Undo::RestoreMode {
                        rel: rel_path.clone(),
                        old_mode: file.meta.mode,
                        new_mode: applied_mode,
                        sha256: file.sha256,
                    },
                );
            }
            PlannedActionKind::Rename {
                from,
                to,
                expected_from,
                expected_to,
            } => {
                let source = self
                    .verify(from, expected_from)?
                    .file
                    .ok_or_else(|| drift(from, "expected regular file content"))?;
                let destination = self.verify(to, expected_to)?;
                let to_backup = match &destination.file {
                    Some(old) => Some(self.backup_file(idx, old)?),
                    None => None,
                };
                self.after_backup(idx, action)?;
                self.reverify_single_action_live(from, expected_from)?;
                if to_backup.is_some() {
                    self.reverify_single_action_live(to, expected_to)?;
                }
                let from_parent = self.parent(from)?;
                let to_parent = self.parent(to)?;
                platform::rename_confined(
                    &from_parent,
                    from.file_name(),
                    &to_parent,
                    to.file_name(),
                    to_backup.is_none(),
                    to,
                )?;
                push(
                    completed,
                    Undo::RevertRename {
                        from: from.clone(),
                        to: to.clone(),
                        sha256: source.sha256,
                        mode: source.meta.mode,
                        to_backup,
                    },
                );
            }
        }
        Ok(())
    }

    /// Verifies that `rel` still holds exactly the content **and** permission bits this apply
    /// produced or expected (a concurrent content- or mode-only edit blocks the rollback step).
    fn expect_current_file(
        &self,
        rel: &RelPath,
        sha256: &[u8; 32],
        mode: u32,
    ) -> Result<(), ApplyError> {
        let current = self
            .root
            .safe_dir()
            .read_file_verified(rel, self.budget.max_file_bytes)
            .map_err(|err| map_gate(err, rel))?;
        match current {
            Some(file) if file.sha256 != *sha256 => Err(drift(
                rel,
                "target content changed after this apply touched it; refusing to roll back over it",
            )),
            // Exact bits (strictly stronger than the normalized `0o644`/`0o755` comparison): this
            // apply always knows the exact mode it produced via `fchmod`/`rename`.
            Some(file) if file.meta.mode & 0o7777 != mode & 0o7777 => Err(drift(
                rel,
                "target mode changed after this apply touched it; refusing to roll back over it",
            )),
            Some(_) => Ok(()),
            None => Err(drift(
                rel,
                "target vanished after this apply touched it; refusing to roll back over it",
            )),
        }
    }

    fn undo(&self, undo: &Undo) -> Result<(), ApplyError> {
        match undo {
            Undo::RemoveCreatedFile { rel, sha256, mode } => {
                self.expect_current_file(rel, sha256, *mode)?;
                let parent = self.parent(rel)?;
                platform::unlink_file_confined(&parent, rel.file_name(), rel)
            }
            Undo::RestoreOverwrittenFile {
                rel,
                backup,
                written_sha256,
                written_mode,
            } => {
                self.expect_current_file(rel, written_sha256, *written_mode)?;
                let parent = self.parent(rel)?;
                platform::restore_from_txn(self.txn, backup, &parent, rel.file_name(), false, rel)
            }
            Undo::RestoreDeletedFile { rel, backup } => {
                let parent = self.parent(rel)?;
                platform::restore_from_txn(self.txn, backup, &parent, rel.file_name(), true, rel)
            }
            Undo::RestoreDeletedSymlink { rel, target } => {
                let parent = self.parent(rel)?;
                platform::symlink_confined(target, &parent, rel.file_name(), rel)
            }
            Undo::RestoreDeletedDir { rel, mode } => {
                let parent = self.parent(rel)?;
                platform::create_dir_confined(&parent, rel.file_name(), rel)?;
                platform::set_dir_mode_confined(&parent, rel.file_name(), *mode, rel)
            }
            Undo::RemoveCreatedDir { rel } => {
                let parent = self.parent(rel)?;
                platform::rmdir_confined(&parent, rel.file_name(), rel)
            }
            Undo::RestoreMode {
                rel,
                old_mode,
                new_mode,
                sha256,
            } => {
                self.expect_current_file(rel, sha256, *new_mode)?;
                let parent = self.parent(rel)?;
                platform::set_file_mode_confined(&parent, rel.file_name(), *old_mode, rel)
            }
            Undo::RevertRename {
                from,
                to,
                sha256,
                mode,
                to_backup,
            } => {
                self.expect_current_file(to, sha256, *mode)?;
                let to_parent = self.parent(to)?;
                let from_parent = self.parent(from)?;
                platform::rename_confined(
                    &to_parent,
                    to.file_name(),
                    &from_parent,
                    from.file_name(),
                    true,
                    from,
                )?;
                match to_backup {
                    Some(backup) => platform::restore_from_txn(
                        self.txn,
                        backup,
                        &to_parent,
                        to.file_name(),
                        true,
                        to,
                    ),
                    None => Ok(()),
                }
            }
        }
    }

    /// Best-effort reverse-order rollback over all completed actions.
    ///
    /// Never stops at the first failure. The transaction directory is removed only when every
    /// entry was restored; otherwise it is preserved for manual recovery.
    fn run_rollback(&self, completed: Vec<UndoEntry>) -> RollbackStatus {
        let mut restored_count = 0usize;
        let mut failed: Vec<RollbackFailure> = Vec::new();
        for entry in completed.into_iter().rev() {
            let result = self
                .hooks
                .before_rollback_action(entry.action_index)
                .map_err(hook_error)
                .and_then(|()| self.undo(&entry.undo));
            match result {
                Ok(()) => restored_count += 1,
                Err(err) => failed.push(RollbackFailure {
                    rel_path: display(entry.undo.rel()),
                    reason: err.to_string(),
                }),
            }
        }
        if failed.is_empty() {
            match platform::remove_txn_dir(self.txn) {
                Ok(()) => RollbackStatus::Succeeded { restored_count },
                Err(detail) => RollbackStatus::PartialFailure {
                    restored_count,
                    failed: vec![RollbackFailure {
                        rel_path: String::new(),
                        reason: format!("transaction directory cleanup failed: {detail}"),
                    }],
                    backup_dir_preserved: self.txn.path().to_path_buf(),
                },
            }
        } else {
            RollbackStatus::PartialFailure {
                restored_count,
                failed,
                backup_dir_preserved: self.txn.path().to_path_buf(),
            }
        }
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Barrier};

    use super::*;
    use crate::apply::platform::TXN_DIR_PREFIX;
    use crate::engine::evaluate;
    use crate::policy::{Policy, PolicyPin};
    use crate::report::{Report, SealedOpSummary, Tier};
    use crate::snapshot::HostFsSnapshot;
    use crate::types::{
        ChangeSet, DeltaOp, HostManifestKind, HostRefManifest, RawPath, TransferScope,
    };

    // ----- fixtures ---------------------------------------------------------------------------

    struct Fx {
        _td: tempfile::TempDir,
        base: PathBuf,
        host: PathBuf,
    }

    impl Fx {
        fn new() -> Self {
            let td = tempfile::TempDir::new().unwrap();
            let base = std::fs::canonicalize(td.path()).unwrap();
            let host = base.join("host");
            std::fs::create_dir(&host).unwrap();
            Self {
                _td: td,
                base,
                host,
            }
        }

        fn path(&self, rel: &str) -> PathBuf {
            self.host.join(rel)
        }

        fn write(&self, rel: &str, bytes: &[u8], mode: u32) {
            let path = self.path(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&path, bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }

        fn mkdir(&self, rel: &str) {
            std::fs::create_dir_all(self.path(rel)).unwrap();
        }

        fn read(&self, rel: &str) -> Vec<u8> {
            std::fs::read(self.path(rel)).unwrap()
        }

        fn exists(&self, rel: &str) -> bool {
            std::fs::symlink_metadata(self.path(rel)).is_ok()
        }

        fn root_entries(&self) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(&self.host)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        }

        fn mode(&self, rel: &str) -> u32 {
            mode_of(&self.path(rel))
        }

        fn file_exp(&self, rel: &str) -> BaseExpectation {
            BaseExpectation::must_match_file(sha256_bytes(&self.read(rel)), self.mode(rel))
        }

        fn evaluate_with(&self, sync_mode: SyncMode, ops: Vec<DeltaOp>, policy: &Policy) -> Report {
            let snapshot = HostFsSnapshot::open(&self.host, policy.limits.clone()).unwrap();
            let changeset = ChangeSet::manual(sync_mode, TransferScope::default(), ops);
            evaluate(&changeset, &snapshot, policy)
        }

        fn plan(&self, ops: Vec<DeltaOp>) -> ApplyPlan {
            plan_of(&self.evaluate_with(three_way(), ops, &Policy::default()))
        }

        fn root(&self) -> ApplyRoot {
            ApplyRoot::open(&self.host).unwrap()
        }

        fn txn_leftovers(&self) -> Vec<PathBuf> {
            std::fs::read_dir(&self.base)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| {
                    p.file_name()
                        .is_some_and(|n| n.to_string_lossy().starts_with(TXN_DIR_PREFIX))
                })
                .collect()
        }
    }

    fn mode_of(path: &Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    }

    fn rel(s: &str) -> RelPath {
        RelPath::parse_str(s, &Limits::default()).unwrap()
    }

    const fn three_way() -> SyncMode {
        SyncMode::ThreeWay {
            baseline_sha256: [9; 32],
        }
    }

    fn upsert(path: &str, bytes: &[u8], mode: u32, expected: BaseExpectation) -> DeltaOp {
        DeltaOp::UpsertFile {
            rel_path: RawPath::from(path),
            mode,
            content: ContentSource::InMemory(bytes.to_vec()),
            sha256: sha256_bytes(bytes),
            expected,
            inode: None,
        }
    }

    fn delete(path: &str, expected: BaseExpectation) -> DeltaOp {
        DeltaOp::Delete {
            rel_path: RawPath::from(path),
            expected,
        }
    }

    fn plan_of(report: &Report) -> ApplyPlan {
        report
            .plan()
            .cloned()
            .unwrap_or_else(|| panic!("evaluation produced no plan: {report:#?}"))
    }

    /// Pins every non-`Allow` operation and the plan digest.
    fn approve_all(plan: &ApplyPlan) -> ApprovalSet {
        ApprovalSet {
            expect_plan_sha256: Some(plan.plan_sha256()),
            approve_semantic: true,
            approved_ops: plan
                .op_summaries()
                .iter()
                .filter(|op| op.verdict == Verdict::Quarantine)
                .map(|op| op.op_digest)
                .collect(),
            allow_two_way_overwrite: false,
        }
    }

    fn summary_op(op_digest: [u8; 32], verdict: Verdict, approvable: bool) -> SealedOpSummary {
        SealedOpSummary {
            op_index: 0,
            rel_path: "x.txt".to_owned(),
            op_digest,
            verdict,
            tier: if approvable {
                Tier::Allow
            } else {
                Tier::StructuralError
            },
            approvable,
        }
    }

    fn sealed(sync_mode: SyncMode, kind: PlannedActionKind) -> ApplyPlan {
        let digest = [7u8; 32];
        ApplyPlan::seal(
            [3u8; 32],
            Verdict::Allow,
            sync_mode,
            TransferScope::default(),
            [0u8; 32],
            Limits::default(),
            None,
            vec![],
            vec![],
            vec![],
            None,
            None,
            None,
            vec![],
            vec![summary_op(digest, Verdict::Allow, true)],
            vec![PlannedAction {
                op_index: 0,
                op_digest: digest,
                verdict: Verdict::Allow,
                tier: Tier::Allow,
                approvable: true,
                kind,
            }],
        )
    }

    // ----- hooks ------------------------------------------------------------------------------

    type HookResult = Result<(), ApplyHookFault>;
    type SimpleHook = Box<dyn Fn() -> HookResult + Send + Sync>;
    type ActionHook = Box<dyn Fn(usize, &PlannedAction) -> HookResult + Send + Sync>;
    type IndexHook = Box<dyn Fn(usize) -> HookResult + Send + Sync>;

    #[derive(Default)]
    struct Hooks {
        setup: Option<SimpleHook>,
        phase1: Option<SimpleHook>,
        before: Option<ActionHook>,
        backup: Option<ActionHook>,
        rollback: Option<IndexHook>,
    }

    impl ApplyHooks for Hooks {
        fn on_transaction_dir_setup(&self) -> HookResult {
            self.setup.as_ref().map_or(Ok(()), |h| h())
        }
        fn after_phase1_before_phase2(&self) -> HookResult {
            self.phase1.as_ref().map_or(Ok(()), |h| h())
        }
        fn before_phase2_action(&self, index: usize, action: &PlannedAction) -> HookResult {
            self.before.as_ref().map_or(Ok(()), |h| h(index, action))
        }
        fn after_backup_before_mutate(&self, index: usize, action: &PlannedAction) -> HookResult {
            self.backup.as_ref().map_or(Ok(()), |h| h(index, action))
        }
        fn before_rollback_action(&self, index: usize) -> HookResult {
            self.rollback.as_ref().map_or(Ok(()), |h| h(index))
        }
    }

    fn io_fault_at(target: usize) -> ActionHook {
        Box::new(move |idx, _| {
            if idx == target {
                Err(ApplyHookFault::InjectIoError(
                    "injected I/O fault".to_owned(),
                ))
            } else {
                Ok(())
            }
        })
    }

    fn expect_phase2(err: ApplyError) -> (usize, ApplyError, RollbackStatus) {
        match err {
            ApplyError::Phase2Failed {
                failed_action_index,
                cause,
                rollback,
            } => (failed_action_index, *cause, rollback),
            other => panic!("expected Phase2Failed, got {other:?}"),
        }
    }

    // ----- happy paths ------------------------------------------------------------------------

    #[test]
    fn happy_path_applies_every_action_kind_with_exact_modes() {
        let fx = Fx::new();
        fx.write("old.txt", b"old", 0o644);
        fx.mkdir("olddir");
        symlink("old.txt", fx.path("link")).unwrap();
        fx.write("over.txt", b"v1", 0o664);
        fx.write("run.sh", b"#!/bin/sh\necho hi\n", 0o644);
        fx.write("mv_from.txt", b"move me", 0o644);
        fx.write("rep/a.txt", b"a", 0o644);
        fx.write("rep/sub/b.txt", b"b", 0o644);

        let ops = vec![
            upsert(
                "bin/tool.txt",
                b"tool",
                0o644,
                BaseExpectation::MustNotExist,
            ),
            delete(
                "link",
                BaseExpectation::MustMatchSymlink {
                    target: b"old.txt".to_vec(),
                },
            ),
            DeltaOp::Rename {
                from: RawPath::from("mv_from.txt"),
                to: RawPath::from("mv_to.txt"),
                expected_from: fx.file_exp("mv_from.txt"),
                expected_to: BaseExpectation::MustNotExist,
            },
            DeltaOp::CreateDir {
                rel_path: RawPath::from("newdir"),
                expected: BaseExpectation::MustNotExist,
            },
            upsert("newdir/n.txt", b"n", 0o600, BaseExpectation::MustNotExist),
            delete("old.txt", fx.file_exp("old.txt")),
            delete("olddir", BaseExpectation::MustBeDir),
            upsert("over.txt", b"v2", 0o644, fx.file_exp("over.txt")),
            DeltaOp::ReplaceDir {
                rel_path: RawPath::from("rep"),
                expected: BaseExpectation::MustBeDir,
            },
            upsert("rep/new.txt", b"new", 0o644, BaseExpectation::MustNotExist),
            DeltaOp::ModeChange {
                rel_path: RawPath::from("run.sh"),
                old_mode: 0o644,
                new_mode: 0o755,
                expected: fx.file_exp("run.sh"),
            },
        ];
        let plan = fx.plan(ops);
        let summary = apply(&fx.root(), &plan, &approve_all(&plan), false).unwrap();

        assert!(!summary.dry_run);
        assert_eq!(summary.rollback, RollbackStatus::NotNeeded);
        assert_eq!(summary.applied_actions, plan.actions().len());
        assert_eq!(summary.files_written, 4);
        assert_eq!(summary.files_deleted, 4); // link, old.txt, rep/a.txt, rep/sub/b.txt
        assert_eq!(summary.dirs_deleted, 2); // olddir, rep/sub
        assert_eq!(summary.dirs_created, 2); // bin, newdir
        assert_eq!(summary.modes_changed, 1);
        assert_eq!(summary.renames_applied, 1);
        assert_eq!(summary.host_mutation_count(), 4 + 4 + 2 + 2 + 1 + 1);

        assert!(!fx.exists("old.txt") && !fx.exists("olddir") && !fx.exists("link"));
        assert_eq!(fx.read("over.txt"), b"v2");
        assert_eq!(fx.mode("over.txt"), 0o644);
        assert_eq!(fx.mode("run.sh"), 0o755);
        assert!(!fx.exists("mv_from.txt"));
        assert_eq!(fx.read("mv_to.txt"), b"move me");
        assert!(!fx.exists("rep/a.txt") && !fx.exists("rep/sub"));
        assert_eq!(fx.read("rep/new.txt"), b"new");
        assert_eq!(fx.mode("newdir"), 0o755);
        assert_eq!(fx.mode("newdir/n.txt"), 0o644);
        assert_eq!(fx.mode("bin"), 0o755);
        assert_eq!(fx.read("bin/tool.txt"), b"tool");
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn executable_write_gets_exact_0755_mode() {
        let fx = Fx::new();
        let plan = fx.plan(vec![upsert(
            "scripts/build.sh",
            b"#!/bin/sh\n",
            0o775,
            BaseExpectation::MustNotExist,
        )]);
        apply(&fx.root(), &plan, &approve_all(&plan), false).unwrap();
        assert_eq!(fx.mode("scripts/build.sh"), 0o755);
        assert_eq!(fx.mode("scripts"), 0o755);
    }

    #[test]
    fn sequential_same_path_simulation_replaces_file_with_directory() {
        let fx = Fx::new();
        fx.write("cfg", b"flat file", 0o644);
        let ops = vec![
            DeltaOp::ReplaceDir {
                rel_path: RawPath::from("cfg"),
                expected: fx.file_exp("cfg"),
            },
            upsert("cfg/a.txt", b"a", 0o644, BaseExpectation::MustNotExist),
        ];
        let plan = fx.plan(ops);
        apply(&fx.root(), &plan, &approve_all(&plan), false).unwrap();
        assert_eq!(fx.mode("cfg"), 0o755);
        assert!(std::fs::symlink_metadata(fx.path("cfg")).unwrap().is_dir());
        assert_eq!(fx.read("cfg/a.txt"), b"a");
    }

    #[test]
    fn dry_run_verifies_without_any_filesystem_writes() {
        let fx = Fx::new();
        fx.write("a.txt", b"orig", 0o644);
        let plan = fx.plan(vec![
            upsert("a.txt", b"new", 0o644, fx.file_exp("a.txt")),
            upsert("d/b.txt", b"b", 0o644, BaseExpectation::MustNotExist),
        ]);
        let summary = apply(&fx.root(), &plan, &ApprovalSet::default(), true).unwrap();
        assert!(summary.dry_run);
        assert_eq!(summary.files_written, 2);
        assert_eq!(summary.dirs_created, 1);
        assert_eq!(fx.read("a.txt"), b"orig");
        assert!(!fx.exists("d"));
        assert!(fx.txn_leftovers().is_empty());

        // Dry-run still runs Phase 1 against the live host.
        fx.write("a.txt", b"drifted", 0o644);
        let err = apply(&fx.root(), &plan, &ApprovalSet::default(), true).unwrap_err();
        assert!(matches!(err, ApplyError::BaseDrift { .. }), "{err:?}");
        assert!(fx.txn_leftovers().is_empty());
    }

    // ----- approval matrix --------------------------------------------------------------------

    fn semantic_fixture() -> (Fx, ApplyPlan) {
        let fx = Fx::new();
        fx.write("run.sh", b"#!/bin/sh\necho hi\n", 0o644);
        let report = fx.evaluate_with(
            three_way(),
            vec![DeltaOp::ModeChange {
                rel_path: RawPath::from("run.sh"),
                old_mode: 0o644,
                new_mode: 0o755,
                expected: fx.file_exp("run.sh"),
            }],
            &Policy::default(),
        );
        assert_eq!(report.verdict, Verdict::SemanticReview, "{report:#?}");
        let plan = plan_of(&report);
        (fx, plan)
    }

    #[test]
    fn semantic_review_requires_pinned_approval() {
        let (fx, plan) = semantic_fixture();
        let root = fx.root();
        let digest = plan.op_summaries()[0].op_digest;

        let err = apply(&root, &plan, &ApprovalSet::default(), false).unwrap_err();
        assert!(
            matches!(err, ApplyError::SemanticApprovalRequired { .. }),
            "{err:?}"
        );
        let no_digest = ApprovalSet {
            approve_semantic: true,
            ..ApprovalSet::default()
        };
        let err = apply(&root, &plan, &no_digest, false).unwrap_err();
        assert!(matches!(err, ApplyError::PlanDigestRequired), "{err:?}");
        let pin_without_digest = ApprovalSet {
            approved_ops: [digest].into_iter().collect(),
            ..ApprovalSet::default()
        };
        let err = apply(&root, &plan, &pin_without_digest, false).unwrap_err();
        assert!(matches!(err, ApplyError::PlanDigestRequired), "{err:?}");
        let wrong = ApprovalSet {
            expect_plan_sha256: Some([0xAB; 32]),
            approve_semantic: true,
            ..ApprovalSet::default()
        };
        let err = apply(&root, &plan, &wrong, false).unwrap_err();
        assert!(
            matches!(err, ApplyError::PlanDigestMismatch { .. }),
            "{err:?}"
        );
        assert_eq!(fx.mode("run.sh"), 0o644);
        assert!(fx.txn_leftovers().is_empty());

        let ok = ApprovalSet {
            expect_plan_sha256: Some(plan.plan_sha256()),
            approve_semantic: true,
            ..ApprovalSet::default()
        };
        apply(&root, &plan, &ok, false).unwrap();
        assert_eq!(fx.mode("run.sh"), 0o755);
    }

    #[test]
    fn semantic_review_accepts_exact_op_digest_pin() {
        let (fx, plan) = semantic_fixture();
        let approvals = ApprovalSet {
            expect_plan_sha256: Some(plan.plan_sha256()),
            approve_semantic: false,
            approved_ops: [plan.op_summaries()[0].op_digest].into_iter().collect(),
            allow_two_way_overwrite: false,
        };
        apply(&fx.root(), &plan, &approvals, false).unwrap();
        assert_eq!(fx.mode("run.sh"), 0o755);
    }

    fn quarantine_ops() -> Vec<DeltaOp> {
        vec![upsert(
            ".github/workflows/ci.yml",
            b"on: push\njobs: {}\n",
            0o644,
            BaseExpectation::MustNotExist,
        )]
    }

    #[test]
    fn quarantine_requires_exact_op_digest_pin() {
        let fx = Fx::new();
        let report = fx.evaluate_with(three_way(), quarantine_ops(), &Policy::default());
        assert_eq!(report.verdict, Verdict::Quarantine, "{report:#?}");
        let plan = plan_of(&report);
        let root = fx.root();
        let digest = plan.op_summaries()[0].op_digest;

        let err = apply(&root, &plan, &ApprovalSet::default(), false).unwrap_err();
        assert!(
            matches!(err, ApplyError::ApprovalRequired { .. }),
            "{err:?}"
        );
        let semantic_only = ApprovalSet {
            expect_plan_sha256: Some(plan.plan_sha256()),
            approve_semantic: true,
            ..ApprovalSet::default()
        };
        let err = apply(&root, &plan, &semantic_only, false).unwrap_err();
        assert!(
            matches!(err, ApplyError::ApprovalRequired { .. }),
            "{err:?}"
        );
        let unknown = ApprovalSet {
            expect_plan_sha256: Some(plan.plan_sha256()),
            approve_semantic: false,
            approved_ops: [digest, [0xEE; 32]].into_iter().collect(),
            allow_two_way_overwrite: false,
        };
        let err = apply(&root, &plan, &unknown, false).unwrap_err();
        assert!(
            matches!(err, ApplyError::UnknownApprovalPin { ref op_digest } if *op_digest == encode_hex(&[0xEE; 32])),
            "{err:?}"
        );
        assert!(!fx.exists(".github"));

        let pinned = ApprovalSet {
            expect_plan_sha256: Some(plan.plan_sha256()),
            approve_semantic: false,
            approved_ops: [digest].into_iter().collect(),
            allow_two_way_overwrite: false,
        };
        apply(&root, &plan, &pinned, false).unwrap();
        assert_eq!(fx.read(".github/workflows/ci.yml"), b"on: push\njobs: {}\n");
        assert_eq!(fx.mode(".github/workflows/ci.yml"), 0o644);
        assert_eq!(fx.mode(".github/workflows"), 0o755);
    }

    #[test]
    fn quarantine_accepts_host_policy_pin_without_cli_flags() {
        let fx = Fx::new();
        let first = fx.evaluate_with(three_way(), quarantine_ops(), &Policy::default());
        let digest = first.operations[0].op_digest;
        let mut policy = Policy::default();
        policy.approved_pins.push(PolicyPin {
            op_digest: digest,
            reason: Some("reviewed CI workflow".to_owned()),
        });
        let plan = plan_of(&fx.evaluate_with(three_way(), quarantine_ops(), &policy));
        assert!(plan.policy_approved_ops().contains(&digest));
        apply(&fx.root(), &plan, &ApprovalSet::default(), false).unwrap();
        assert!(fx.exists(".github/workflows/ci.yml"));
    }

    #[test]
    fn non_approvable_operation_is_rejected_even_with_pins() {
        let fx = Fx::new();
        let digest = [5u8; 32];
        let plan = ApplyPlan::seal(
            [1u8; 32],
            Verdict::Quarantine,
            three_way(),
            TransferScope::default(),
            [0u8; 32],
            Limits::default(),
            None,
            vec![],
            vec![],
            vec![],
            None,
            None,
            None,
            vec![digest],
            vec![summary_op(digest, Verdict::Error, false)],
            vec![],
        );
        let approvals = ApprovalSet {
            expect_plan_sha256: Some([1u8; 32]),
            approve_semantic: true,
            approved_ops: [digest].into_iter().collect(),
            allow_two_way_overwrite: false,
        };
        let err = apply(&fx.root(), &plan, &approvals, false).unwrap_err();
        assert!(matches!(err, ApplyError::NotApprovable { .. }), "{err:?}");
    }

    #[test]
    fn two_way_plan_with_delete_requires_baseline() {
        let fx = Fx::new();
        fx.write("a.txt", b"a", 0o644);
        let plan = sealed(
            SyncMode::TwoWayNoBaseline,
            PlannedActionKind::DeleteFile {
                rel_path: rel("a.txt"),
                expected: fx.file_exp("a.txt"),
            },
        );
        let err = apply(&fx.root(), &plan, &ApprovalSet::default(), false).unwrap_err();
        assert!(
            matches!(err, ApplyError::Gate(GateError::BaselineRequired(_))),
            "{err:?}"
        );
        assert!(fx.exists("a.txt"));
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn unchecked_expectation_is_forbidden() {
        let fx = Fx::new();
        let report = fx.evaluate_with(
            three_way(),
            vec![upsert("a.txt", b"a", 0o644, BaseExpectation::Unchecked)],
            &Policy::default(),
        );
        let plan = plan_of(&report);
        let err = apply(&fx.root(), &plan, &approve_all(&plan), false).unwrap_err();
        assert!(
            matches!(err, ApplyError::UncheckedExpectationForbidden { .. }),
            "{err:?}"
        );
        assert!(!fx.exists("a.txt"));
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn tampered_content_digest_fails_closed() {
        let fx = Fx::new();
        let plan = sealed(
            three_way(),
            PlannedActionKind::WriteFile {
                rel_path: rel("a.txt"),
                mode: 0o644,
                content: ContentSource::InMemory(b"evil".to_vec()),
                sha256: sha256_bytes(b"benign"),
                expected: BaseExpectation::MustNotExist,
            },
        );
        let err = apply(&fx.root(), &plan, &ApprovalSet::default(), false).unwrap_err();
        assert!(
            matches!(err, ApplyError::Gate(GateError::SourceUnstable(_))),
            "{err:?}"
        );
        assert!(!fx.exists("a.txt"));
        assert!(fx.txn_leftovers().is_empty());
    }

    // ----- locking & Phase-1 host checks ------------------------------------------------------

    #[test]
    fn concurrent_apply_fails_with_lock_unavailable() {
        let fx = Fx::new();
        let plan = fx.plan(vec![upsert(
            "b.txt",
            b"b",
            0o644,
            BaseExpectation::MustNotExist,
        )]);
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let (entered2, release2) = (Arc::clone(&entered), Arc::clone(&release));
        let host = fx.host.clone();
        let plan2 = plan.clone();
        let worker = std::thread::spawn(move || {
            let root = ApplyRoot::open(&host).unwrap();
            let hooks = Hooks {
                phase1: Some(Box::new(move || {
                    entered2.wait();
                    release2.wait();
                    Ok(())
                })),
                ..Hooks::default()
            };
            apply_with_hooks(&root, &plan2, &ApprovalSet::default(), false, &hooks)
        });
        entered.wait();
        let err = apply(&fx.root(), &plan, &ApprovalSet::default(), false).unwrap_err();
        release.wait();
        assert!(matches!(err, ApplyError::LockUnavailable { .. }), "{err:?}");
        worker.join().unwrap().unwrap();
        assert_eq!(fx.read("b.txt"), b"b");
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn phase1_detects_host_drift_after_evaluation() {
        let fx = Fx::new();
        fx.write("a.txt", b"orig", 0o644);
        let plan = fx.plan(vec![upsert("a.txt", b"new", 0o644, fx.file_exp("a.txt"))]);
        fx.write("a.txt", b"host edit", 0o644);
        let err = apply(&fx.root(), &plan, &ApprovalSet::default(), false).unwrap_err();
        assert!(matches!(err, ApplyError::BaseDrift { .. }), "{err:?}");
        assert_eq!(fx.read("a.txt"), b"host edit");
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn phase1_detects_case_fold_collision_with_host_entry() {
        let fx = Fx::new();
        let plan = fx.plan(vec![upsert(
            "notes.txt",
            b"n",
            0o644,
            BaseExpectation::MustNotExist,
        )]);
        fx.write("NOTES.txt", b"host", 0o644);
        let err = apply(&fx.root(), &plan, &ApprovalSet::default(), false).unwrap_err();
        assert!(
            matches!(err, ApplyError::CaseCollision { ref existing, .. } if existing == "NOTES.txt"),
            "{err:?}"
        );
        assert_eq!(fx.root_entries(), vec!["NOTES.txt"]);
        assert_eq!(fx.read("NOTES.txt"), b"host");
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn phase1_detects_symlinked_parent_directory() {
        let fx = Fx::new();
        fx.mkdir("sub");
        let plan = fx.plan(vec![upsert(
            "sub/x.txt",
            b"x",
            0o644,
            BaseExpectation::MustNotExist,
        )]);
        let outside = fx.base.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::remove_dir(fx.path("sub")).unwrap();
        symlink(&outside, fx.path("sub")).unwrap();
        let err = apply(&fx.root(), &plan, &ApprovalSet::default(), false).unwrap_err();
        // When the evaluation sealed `sub/Cargo.toml`/`sub/package.json` as checked-absent
        // manifest candidates, the live context revalidation reports the symlinked ancestor as
        // `BaseDrift` before Phase 1 reports it as `SymlinkEscape`; both fail closed.
        assert!(
            matches!(
                err,
                ApplyError::SymlinkEscape { .. } | ApplyError::BaseDrift { .. }
            ),
            "{err:?}"
        );
        assert!(!outside.join("x.txt").exists());
        assert!(fx.txn_leftovers().is_empty());

        // Phase 1 itself classifies the symlinked parent precisely.
        let plan = ApplyPlan::seal(
            plan.plan_sha256(),
            plan.verdict(),
            plan.sync_mode(),
            plan.scope().clone(),
            plan.policy_sha256(),
            plan.limits().clone(),
            plan.root_identity(),
            vec![],
            vec![],
            plan.checked_dir_manifests().to_vec(),
            plan.active_policy_rel_path().cloned(),
            plan.policy_file_sha256(),
            plan.external_policy_path()
                .map(std::path::Path::to_path_buf),
            plan.policy_approved_ops().to_vec(),
            plan.op_summaries().to_vec(),
            plan.actions().to_vec(),
        );
        let err = apply(&fx.root(), &plan, &ApprovalSet::default(), false).unwrap_err();
        assert!(matches!(err, ApplyError::SymlinkEscape { .. }), "{err:?}");
        assert!(!outside.join("x.txt").exists());
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn cross_device_transaction_dir_fails_closed_without_mutation() {
        let fx = Fx::new();
        fx.write("a.txt", b"orig", 0o644);
        let plan = fx.plan(vec![
            upsert("a.txt", b"new", 0o644, fx.file_exp("a.txt")),
            upsert("b.txt", b"b", 0o644, BaseExpectation::MustNotExist),
        ]);
        let hooks = Hooks {
            setup: Some(Box::new(|| Err(ApplyHookFault::InjectCrossDevice))),
            ..Hooks::default()
        };
        let err = apply_with_hooks(&fx.root(), &plan, &ApprovalSet::default(), false, &hooks)
            .unwrap_err();
        assert!(
            matches!(err, ApplyError::CrossDeviceTransactionDir { .. }),
            "{err:?}"
        );
        assert_eq!(fx.read("a.txt"), b"orig");
        assert!(!fx.exists("b.txt"));
        assert!(fx.txn_leftovers().is_empty());
    }

    // ----- Phase-2 re-verification & rollback -------------------------------------------------

    #[test]
    fn phase2_drift_rolls_back_earlier_actions() {
        let fx = Fx::new();
        fx.write("b.txt", b"v1", 0o644);
        let plan = fx.plan(vec![
            upsert("a.txt", b"a", 0o644, BaseExpectation::MustNotExist),
            upsert("b.txt", b"v2", 0o644, fx.file_exp("b.txt")),
        ]);
        let drift_path = fx.path("b.txt");
        let hooks = Hooks {
            before: Some(Box::new(move |idx, _| {
                if idx == 1 {
                    std::fs::write(&drift_path, b"concurrent edit").unwrap();
                }
                Ok(())
            })),
            ..Hooks::default()
        };
        let err = apply_with_hooks(&fx.root(), &plan, &ApprovalSet::default(), false, &hooks)
            .unwrap_err();
        let (idx, cause, rollback) = expect_phase2(err);
        assert_eq!(idx, 1);
        assert!(matches!(cause, ApplyError::BaseDrift { .. }), "{cause:?}");
        assert_eq!(rollback, RollbackStatus::Succeeded { restored_count: 1 });
        assert!(!fx.exists("a.txt"));
        assert_eq!(fx.read("b.txt"), b"concurrent edit");
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn phase2_io_fault_restores_overwritten_file() {
        let fx = Fx::new();
        fx.write("a.txt", b"orig", 0o664);
        let plan = fx.plan(vec![
            upsert("a.txt", b"new", 0o755, fx.file_exp("a.txt")),
            upsert("c.txt", b"c", 0o644, BaseExpectation::MustNotExist),
        ]);
        let hooks = Hooks {
            backup: Some(io_fault_at(1)),
            ..Hooks::default()
        };
        let err =
            apply_with_hooks(&fx.root(), &plan, &approve_all(&plan), false, &hooks).unwrap_err();
        let (idx, cause, rollback) = expect_phase2(err);
        assert_eq!(idx, 1);
        assert!(matches!(cause, ApplyError::Io { .. }), "{cause:?}");
        assert_eq!(rollback, RollbackStatus::Succeeded { restored_count: 1 });
        assert_eq!(fx.read("a.txt"), b"orig");
        assert_eq!(fx.mode("a.txt"), 0o664);
        assert!(!fx.exists("c.txt"));
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn rollback_restores_deleted_entries_modes_and_renames() {
        let fx = Fx::new();
        fx.write("d/f.txt", b"keep me", 0o755);
        symlink("raw-target", fx.path("ln")).unwrap();
        fx.write("mv_from.txt", b"A", 0o644);
        fx.write("mv_to.txt", b"B", 0o644);
        fx.write("run.sh", b"#!/bin/sh\n", 0o644);
        let ops = vec![
            delete("d/f.txt", fx.file_exp("d/f.txt")),
            delete("d", BaseExpectation::MustBeDir),
            delete(
                "ln",
                BaseExpectation::MustMatchSymlink {
                    target: b"raw-target".to_vec(),
                },
            ),
            DeltaOp::Rename {
                from: RawPath::from("mv_from.txt"),
                to: RawPath::from("mv_to.txt"),
                expected_from: fx.file_exp("mv_from.txt"),
                expected_to: fx.file_exp("mv_to.txt"),
            },
            DeltaOp::ModeChange {
                rel_path: RawPath::from("run.sh"),
                old_mode: 0o644,
                new_mode: 0o755,
                expected: fx.file_exp("run.sh"),
            },
            upsert("z.txt", b"z", 0o644, BaseExpectation::MustNotExist),
        ];
        let plan = fx.plan(ops);
        let last = plan.actions().len() - 1;
        assert!(matches!(
            plan.actions()[last].kind,
            PlannedActionKind::WriteFile { .. }
        ));
        let hooks = Hooks {
            backup: Some(io_fault_at(last)),
            ..Hooks::default()
        };
        let err =
            apply_with_hooks(&fx.root(), &plan, &approve_all(&plan), false, &hooks).unwrap_err();
        let (idx, _cause, rollback) = expect_phase2(err);
        assert_eq!(idx, last);
        assert_eq!(
            rollback,
            RollbackStatus::Succeeded {
                restored_count: last
            }
        );
        assert_eq!(fx.read("d/f.txt"), b"keep me");
        assert_eq!(fx.mode("d/f.txt"), 0o755);
        assert_eq!(
            std::fs::read_link(fx.path("ln")).unwrap(),
            PathBuf::from("raw-target")
        );
        assert_eq!(fx.read("mv_from.txt"), b"A");
        assert_eq!(fx.read("mv_to.txt"), b"B");
        assert_eq!(fx.mode("run.sh"), 0o644);
        assert!(!fx.exists("z.txt"));
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn partial_rollback_failure_preserves_backup_directory() {
        let fx = Fx::new();
        fx.write("a.txt", b"orig", 0o644);
        let plan = fx.plan(vec![
            upsert("a.txt", b"new", 0o644, fx.file_exp("a.txt")),
            upsert("c.txt", b"c", 0o644, BaseExpectation::MustNotExist),
        ]);
        let hooks = Hooks {
            backup: Some(io_fault_at(1)),
            rollback: Some(Box::new(|idx| {
                if idx == 0 {
                    Err(ApplyHookFault::InjectIoError(
                        "injected rollback fault".to_owned(),
                    ))
                } else {
                    Ok(())
                }
            })),
            ..Hooks::default()
        };
        let err = apply_with_hooks(&fx.root(), &plan, &ApprovalSet::default(), false, &hooks)
            .unwrap_err();
        let (idx, _cause, rollback) = expect_phase2(err);
        assert_eq!(idx, 1);
        let RollbackStatus::PartialFailure {
            restored_count,
            failed,
            backup_dir_preserved,
        } = rollback
        else {
            panic!("expected partial rollback failure, got {rollback:?}");
        };
        assert_eq!(restored_count, 0);
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].rel_path, "a.txt");
        assert!(failed[0].reason.contains("injected rollback fault"));
        assert!(backup_dir_preserved.is_dir());
        assert_eq!(mode_of(&backup_dir_preserved), 0o700);
        assert_eq!(
            std::fs::read(backup_dir_preserved.join("b0")).unwrap(),
            b"orig"
        );
        assert_eq!(fx.read("a.txt"), b"new");
        assert_eq!(fx.txn_leftovers(), vec![backup_dir_preserved]);
    }

    #[test]
    fn noreplace_race_reports_target_exists_and_keeps_racer() {
        let fx = Fx::new();
        let plan = fx.plan(vec![upsert(
            "new.txt",
            b"ours",
            0o644,
            BaseExpectation::MustNotExist,
        )]);
        let race_path = fx.path("new.txt");
        let hooks = Hooks {
            backup: Some(Box::new(move |_, _| {
                std::fs::write(&race_path, b"raced").unwrap();
                Ok(())
            })),
            ..Hooks::default()
        };
        let err = apply_with_hooks(&fx.root(), &plan, &ApprovalSet::default(), false, &hooks)
            .unwrap_err();
        let (idx, cause, rollback) = expect_phase2(err);
        assert_eq!(idx, 0);
        assert!(
            matches!(cause, ApplyError::TargetExists { .. }),
            "{cause:?}"
        );
        assert_eq!(rollback, RollbackStatus::Succeeded { restored_count: 0 });
        assert_eq!(fx.read("new.txt"), b"raced");
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn phase2_detects_symlink_swap_and_case_collision() {
        let fx = Fx::new();
        fx.mkdir("sub");
        let outside = fx.base.join("outside");
        std::fs::create_dir(&outside).unwrap();
        let plan = fx.plan(vec![
            upsert("a.txt", b"a", 0o644, BaseExpectation::MustNotExist),
            upsert("sub/x.txt", b"x", 0o644, BaseExpectation::MustNotExist),
        ]);
        let (sub, real, target) = (fx.path("sub"), fx.path("sub_real"), outside.clone());
        let hooks = Hooks {
            before: Some(Box::new(move |idx, _| {
                if idx == 1 {
                    std::fs::rename(&sub, &real).unwrap();
                    symlink(&target, &sub).unwrap();
                }
                Ok(())
            })),
            ..Hooks::default()
        };
        let err = apply_with_hooks(&fx.root(), &plan, &ApprovalSet::default(), false, &hooks)
            .unwrap_err();
        let (idx, cause, rollback) = expect_phase2(err);
        assert_eq!(idx, 1);
        assert!(
            matches!(cause, ApplyError::SymlinkEscape { .. }),
            "{cause:?}"
        );
        assert_eq!(rollback, RollbackStatus::Succeeded { restored_count: 1 });
        assert!(!fx.exists("a.txt"));
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);

        // Case-fold collision introduced between Phase 1 and the mutation.
        let fx = Fx::new();
        let plan = fx.plan(vec![upsert(
            "readme.txt",
            b"r",
            0o644,
            BaseExpectation::MustNotExist,
        )]);
        let colliding = fx.path("README.TXT");
        let hooks = Hooks {
            before: Some(Box::new(move |_, _| {
                std::fs::write(&colliding, b"host").unwrap();
                Ok(())
            })),
            ..Hooks::default()
        };
        let err = apply_with_hooks(&fx.root(), &plan, &ApprovalSet::default(), false, &hooks)
            .unwrap_err();
        let (_, cause, _) = expect_phase2(err);
        assert!(
            matches!(cause, ApplyError::CaseCollision { .. }),
            "{cause:?}"
        );
        assert_eq!(fx.root_entries(), vec!["README.TXT"]);
        assert_eq!(fx.read("README.TXT"), b"host");
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn rollback_refuses_to_clobber_concurrently_modified_target() {
        let fx = Fx::new();
        let plan = fx.plan(vec![
            upsert("a.txt", b"ours", 0o644, BaseExpectation::MustNotExist),
            upsert("b.txt", b"b", 0o644, BaseExpectation::MustNotExist),
        ]);
        let a_path = fx.path("a.txt");
        let hooks = Hooks {
            backup: Some(Box::new(move |idx, _| {
                if idx == 1 {
                    std::fs::write(&a_path, b"user edit").unwrap();
                    return Err(ApplyHookFault::InjectIoError("fault".to_owned()));
                }
                Ok(())
            })),
            ..Hooks::default()
        };
        let err = apply_with_hooks(&fx.root(), &plan, &ApprovalSet::default(), false, &hooks)
            .unwrap_err();
        let (_, _, rollback) = expect_phase2(err);
        assert!(
            matches!(
                rollback,
                RollbackStatus::PartialFailure {
                    restored_count: 0,
                    ..
                }
            ),
            "{rollback:?}"
        );
        assert_eq!(fx.read("a.txt"), b"user edit");
    }

    // ----- two-phase apply security hardening -------------------------------------------------

    /// Re-seals `plan` with an explicit live-context binding (test-only plan surgery).
    fn reseal_context(
        plan: &ApplyPlan,
        root_identity: Option<(u64, u64)>,
        host_ref_manifests: Vec<HostRefManifest>,
        checked_absent_manifests: Vec<RelPath>,
    ) -> ApplyPlan {
        ApplyPlan::seal(
            plan.plan_sha256(),
            plan.verdict(),
            plan.sync_mode(),
            plan.scope().clone(),
            plan.policy_sha256(),
            plan.limits().clone(),
            root_identity,
            host_ref_manifests,
            checked_absent_manifests,
            plan.checked_dir_manifests().to_vec(),
            plan.active_policy_rel_path().cloned(),
            plan.policy_file_sha256(),
            plan.external_policy_path()
                .map(std::path::Path::to_path_buf),
            plan.policy_approved_ops().to_vec(),
            plan.op_summaries().to_vec(),
            plan.actions().to_vec(),
        )
    }

    fn assert_drift_contains(err: &ApplyError, needle: &str) {
        assert!(
            matches!(err, ApplyError::BaseDrift { detail, .. } if detail.contains(needle)),
            "{err:?}"
        );
    }

    #[test]
    fn a1_c1_set_mode_rejects_multiply_linked_host_file_in_phase1() {
        let (fx, plan) = semantic_fixture();
        let outside = fx.base.join("alias.sh");
        std::fs::hard_link(fx.path("run.sh"), &outside).unwrap();
        let err = apply(&fx.root(), &plan, &approve_all(&plan), false).unwrap_err();
        assert_drift_contains(&err, "nlink > 1");
        let err = apply(&fx.root(), &plan, &approve_all(&plan), true).unwrap_err();
        assert_drift_contains(&err, "nlink > 1");
        assert_eq!(mode_of(&outside), 0o644);
        assert_eq!(fx.mode("run.sh"), 0o644);
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn a1_c1_set_mode_rejects_hardlink_added_during_phase2() {
        for inject_after_backup in [false, true] {
            let (fx, plan) = semantic_fixture();
            let outside = fx.base.join("alias.sh");
            let (src, dst) = (fx.path("run.sh"), outside.clone());
            let link: ActionHook = Box::new(move |_, _| {
                std::fs::hard_link(&src, &dst).unwrap();
                Ok(())
            });
            let hooks = if inject_after_backup {
                Hooks {
                    backup: Some(link),
                    ..Hooks::default()
                }
            } else {
                Hooks {
                    before: Some(link),
                    ..Hooks::default()
                }
            };
            let err = apply_with_hooks(&fx.root(), &plan, &approve_all(&plan), false, &hooks)
                .unwrap_err();
            let (idx, cause, rollback) = expect_phase2(err);
            assert_eq!(idx, 0);
            assert_drift_contains(&cause, "nlink > 1");
            assert_eq!(rollback, RollbackStatus::Succeeded { restored_count: 0 });
            assert_eq!(
                mode_of(&outside),
                0o644,
                "after_backup={inject_after_backup}"
            );
            assert_eq!(fx.mode("run.sh"), 0o644);
            assert!(fx.txn_leftovers().is_empty());
        }
    }

    #[test]
    fn a1_c4_new_host_manifest_after_evaluation_is_rejected() {
        let fx = Fx::new();
        let evaluated = fx.plan(vec![upsert(
            "src/index.js",
            b"console.log(1);\n",
            0o644,
            BaseExpectation::MustNotExist,
        )]);
        let mut absent = evaluated.checked_absent_manifests().to_vec();
        if !absent.iter().any(|r| r.as_str() == "package.json") {
            absent.push(rel("package.json"));
        }
        let plan = reseal_context(
            &evaluated,
            evaluated.root_identity(),
            evaluated.host_ref_manifests().to_vec(),
            absent,
        );
        apply(&fx.root(), &plan, &approve_all(&plan), true).unwrap();

        fx.write(
            "package.json",
            b"{\"scripts\":{\"postinstall\":\"x\"}}",
            0o644,
        );
        for dry_run in [true, false] {
            let err = apply(&fx.root(), &plan, &approve_all(&plan), dry_run).unwrap_err();
            assert!(
                matches!(
                    err,
                    ApplyError::BaseDrift { ref rel_path, ref detail }
                        if rel_path == "package.json" && detail.contains("appeared")
                ),
                "{err:?}"
            );
        }
        assert!(!fx.exists("src"));
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn a1_c4_changed_or_unreadable_host_ref_manifest_is_rejected() {
        let fx = Fx::new();
        let original = b"{\"name\":\"demo\"}";
        fx.write("package.json", original, 0o644);
        let evaluated = fx.plan(vec![upsert(
            "src/index.js",
            b"console.log(1);\n",
            0o644,
            BaseExpectation::MustNotExist,
        )]);
        let readable = HostRefManifest {
            rel_path: rel("package.json"),
            sha256: sha256_bytes(original),
            kind: HostManifestKind::PackageJson,
            parse_ok: true,
        };
        let plan = reseal_context(
            &evaluated,
            evaluated.root_identity(),
            vec![readable],
            vec![],
        );
        apply(&fx.root(), &plan, &approve_all(&plan), true).unwrap();
        fx.write("package.json", b"{\"name\":\"demo\",\"scripts\":{}}", 0o644);
        let err = apply(&fx.root(), &plan, &approve_all(&plan), false).unwrap_err();
        assert_drift_contains(&err, "host manifest changed");
        std::fs::remove_file(fx.path("package.json")).unwrap();
        let err = apply(&fx.root(), &plan, &approve_all(&plan), false).unwrap_err();
        assert_drift_contains(&err, "host manifest changed");

        // Present-but-unreadable manifest (a symlink): must stay present and unreadable.
        symlink("elsewhere.json", fx.path("package.json")).unwrap();
        let unreadable = HostRefManifest {
            rel_path: rel("package.json"),
            sha256: [0u8; 32],
            kind: HostManifestKind::PackageJson,
            parse_ok: false,
        };
        let plan = reseal_context(
            &evaluated,
            evaluated.root_identity(),
            vec![unreadable],
            vec![],
        );
        apply(&fx.root(), &plan, &approve_all(&plan), true).unwrap();
        std::fs::remove_file(fx.path("package.json")).unwrap();
        fx.write("package.json", original, 0o644);
        let err = apply(&fx.root(), &plan, &approve_all(&plan), false).unwrap_err();
        assert_drift_contains(&err, "host manifest changed");
        assert!(!fx.exists("src"));
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn a1_c4_plan_evaluated_on_other_root_is_rejected() {
        let fx_a = Fx::new();
        let fx_b = Fx::new();
        let plan = fx_a.plan(vec![upsert(
            "new.txt",
            b"n",
            0o644,
            BaseExpectation::MustNotExist,
        )]);
        assert!(plan.root_identity().is_some());
        for dry_run in [true, false] {
            let err = apply(&fx_b.root(), &plan, &approve_all(&plan), dry_run).unwrap_err();
            assert!(matches!(err, ApplyError::RootIdentityChanged), "{err:?}");
        }
        assert!(!fx_b.exists("new.txt"));
        assert!(fx_b.txn_leftovers().is_empty());
        apply(&fx_a.root(), &plan, &approve_all(&plan), false).unwrap();
        assert_eq!(fx_a.read("new.txt"), b"n");
    }

    #[test]
    fn a1_c5_post_backup_reverify_catches_concurrent_overwrite_edit() {
        let fx = Fx::new();
        fx.write("b.txt", b"v1", 0o644);
        let plan = fx.plan(vec![
            upsert("a.txt", b"a", 0o644, BaseExpectation::MustNotExist),
            upsert("b.txt", b"v2", 0o644, fx.file_exp("b.txt")),
        ]);
        let target = plan
            .actions()
            .iter()
            .position(|a| a.kind.primary_path().as_str() == "b.txt")
            .unwrap();
        let b_path = fx.path("b.txt");
        let hooks = Hooks {
            backup: Some(Box::new(move |idx, _| {
                if idx == target {
                    std::fs::write(&b_path, b"concurrent edit").unwrap();
                }
                Ok(())
            })),
            ..Hooks::default()
        };
        let err = apply_with_hooks(&fx.root(), &plan, &ApprovalSet::default(), false, &hooks)
            .unwrap_err();
        let (idx, cause, rollback) = expect_phase2(err);
        assert_eq!(idx, target);
        assert!(matches!(cause, ApplyError::BaseDrift { .. }), "{cause:?}");
        assert_eq!(
            rollback,
            RollbackStatus::Succeeded {
                restored_count: target
            }
        );
        assert_eq!(fx.read("b.txt"), b"concurrent edit");
        assert!(!fx.exists("a.txt"));
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn a1_c5_post_backup_reverify_catches_concurrent_edit_before_delete() {
        let fx = Fx::new();
        fx.write("c.txt", b"to delete", 0o644);
        let plan = fx.plan(vec![delete("c.txt", fx.file_exp("c.txt"))]);
        let c_path = fx.path("c.txt");
        let hooks = Hooks {
            backup: Some(Box::new(move |_, _| {
                std::fs::write(&c_path, b"concurrent edit").unwrap();
                Ok(())
            })),
            ..Hooks::default()
        };
        let err =
            apply_with_hooks(&fx.root(), &plan, &approve_all(&plan), false, &hooks).unwrap_err();
        let (idx, cause, rollback) = expect_phase2(err);
        assert_eq!(idx, 0);
        assert!(matches!(cause, ApplyError::BaseDrift { .. }), "{cause:?}");
        assert_eq!(rollback, RollbackStatus::Succeeded { restored_count: 0 });
        assert_eq!(fx.read("c.txt"), b"concurrent edit");
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn a1_m7_rollback_refuses_to_overwrite_mode_only_edit() {
        let fx = Fx::new();
        fx.write("a.txt", b"orig", 0o644);
        let plan = fx.plan(vec![
            upsert("a.txt", b"new", 0o644, fx.file_exp("a.txt")),
            upsert("c.txt", b"c", 0o644, BaseExpectation::MustNotExist),
        ]);
        let a_path = fx.path("a.txt");
        let hooks = Hooks {
            backup: Some(Box::new(move |idx, _| {
                if idx == 1 {
                    std::fs::set_permissions(&a_path, std::fs::Permissions::from_mode(0o755))
                        .unwrap();
                    return Err(ApplyHookFault::InjectIoError("fault".to_owned()));
                }
                Ok(())
            })),
            ..Hooks::default()
        };
        let err = apply_with_hooks(&fx.root(), &plan, &ApprovalSet::default(), false, &hooks)
            .unwrap_err();
        let (idx, _cause, rollback) = expect_phase2(err);
        assert_eq!(idx, 1);
        let RollbackStatus::PartialFailure {
            restored_count,
            failed,
            backup_dir_preserved,
        } = rollback
        else {
            panic!("expected partial rollback failure, got {rollback:?}");
        };
        assert_eq!(restored_count, 0);
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].rel_path, "a.txt");
        assert!(failed[0].reason.contains("mode changed"), "{failed:?}");
        assert_eq!(
            std::fs::read(backup_dir_preserved.join("b0")).unwrap(),
            b"orig"
        );
        assert_eq!(fx.read("a.txt"), b"new");
        assert_eq!(fx.mode("a.txt"), 0o755);
        assert!(!fx.exists("c.txt"));
        assert_eq!(fx.txn_leftovers(), vec![backup_dir_preserved]);
    }

    #[test]
    fn a1_m7_sealed_policy_limits_allow_large_files_and_rollback() {
        let fx = Fx::new();
        let big_len = usize::try_from(Limits::default().max_file_bytes).unwrap() + 1024;
        let old = vec![b'a'; big_len];
        let new = vec![b'b'; big_len];
        fx.write("big.txt", &old, 0o644);
        let mut policy = Policy::default();
        policy.limits.max_file_bytes = 32 * 1024 * 1024;
        let ops = vec![
            upsert("big.txt", &new, 0o644, fx.file_exp("big.txt")),
            upsert("z.txt", b"z", 0o644, BaseExpectation::MustNotExist),
        ];
        let plan = plan_of(&fx.evaluate_with(three_way(), ops, &policy));
        assert_eq!(plan.limits().max_file_bytes, 32 * 1024 * 1024);

        let hooks = Hooks {
            backup: Some(io_fault_at(1)),
            ..Hooks::default()
        };
        let err =
            apply_with_hooks(&fx.root(), &plan, &approve_all(&plan), false, &hooks).unwrap_err();
        let (idx, _cause, rollback) = expect_phase2(err);
        assert_eq!(idx, 1);
        assert_eq!(rollback, RollbackStatus::Succeeded { restored_count: 1 });
        assert!(fx.read("big.txt") == old);

        apply(&fx.root(), &plan, &approve_all(&plan), false).unwrap();
        assert!(fx.read("big.txt") == new);
        assert_eq!(fx.read("z.txt"), b"z");
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn a1_m9_two_way_plan_with_rename_requires_baseline() {
        let fx = Fx::new();
        fx.write("a.txt", b"a", 0o644);
        let plan = sealed(
            SyncMode::TwoWayNoBaseline,
            PlannedActionKind::Rename {
                from: rel("a.txt"),
                to: rel("b.txt"),
                expected_from: fx.file_exp("a.txt"),
                expected_to: BaseExpectation::MustNotExist,
            },
        );
        let err = apply(&fx.root(), &plan, &ApprovalSet::default(), false).unwrap_err();
        assert!(
            matches!(err, ApplyError::Gate(GateError::BaselineRequired(_))),
            "{err:?}"
        );
        assert!(fx.exists("a.txt") && !fx.exists("b.txt"));
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn a1_m9_out_of_scope_action_is_rejected() {
        let fx = Fx::new();
        let plan = sealed(
            three_way(),
            PlannedActionKind::WriteFile {
                rel_path: rel("node_modules/pkg/index.js"),
                mode: 0o644,
                content: ContentSource::InMemory(b"x".to_vec()),
                sha256: sha256_bytes(b"x"),
                expected: BaseExpectation::MustNotExist,
            },
        );
        let err = apply(&fx.root(), &plan, &ApprovalSet::default(), true).unwrap_err();
        assert!(
            matches!(err, ApplyError::Gate(GateError::ScopeMismatch { .. })),
            "{err:?}"
        );
        assert!(!fx.exists("node_modules"));
        assert!(fx.txn_leftovers().is_empty());
    }

    // ----- E2-A: two-way mode without baseline ------------------------------------------------

    fn two_way_plan(fx: &Fx, ops: Vec<DeltaOp>) -> ApplyPlan {
        let report = fx.evaluate_with(SyncMode::TwoWayNoBaseline, ops, &Policy::default());
        assert_eq!(report.sync_mode, SyncMode::TwoWayNoBaseline);
        plan_of(&report)
    }

    /// [`approve_all`] plus the explicit two-way overwrite opt-in.
    fn approve_all_two_way_overwrite(plan: &ApplyPlan) -> ApprovalSet {
        ApprovalSet {
            allow_two_way_overwrite: true,
            ..approve_all(plan)
        }
    }

    fn assert_baseline_required(err: &ApplyError) {
        assert!(
            matches!(err, ApplyError::Gate(GateError::BaselineRequired(_))),
            "{err:?}"
        );
    }

    #[test]
    fn e2a_two_way_overwrite_of_existing_file_requires_baseline_or_opt_in() {
        let fx = Fx::new();
        fx.write("a.txt", b"orig", 0o644);
        let plan = two_way_plan(
            &fx,
            vec![upsert("a.txt", b"new", 0o644, fx.file_exp("a.txt"))],
        );
        assert_eq!(plan.verdict(), Verdict::Allow);
        assert!(plan.has_existing_target_mutations());
        let root = fx.root();

        for dry_run in [true, false] {
            // Neither the default approvals nor a pinned plan without the opt-in suffice.
            for approvals in [ApprovalSet::default(), approve_all(&plan)] {
                let err = apply(&root, &plan, &approvals, dry_run).unwrap_err();
                assert_baseline_required(&err);
                let ApplyError::Gate(GateError::BaselineRequired(msg)) = &err else {
                    unreachable!()
                };
                assert!(msg.contains("--allow-two-way-overwrite"), "{msg}");
                assert!(msg.contains("--expect-plan"), "{msg}");
            }
            // Opt-in without a pinned plan digest.
            let unpinned = ApprovalSet {
                allow_two_way_overwrite: true,
                ..ApprovalSet::default()
            };
            let err = apply(&root, &plan, &unpinned, dry_run).unwrap_err();
            assert!(matches!(err, ApplyError::PlanDigestRequired), "{err:?}");
            assert!(err.to_string().contains("--allow-two-way-overwrite"));
            assert_eq!(fx.read("a.txt"), b"orig");
            assert!(fx.txn_leftovers().is_empty());
        }

        // Opt-in with a pinned plan digest: dry run verifies only, real apply overwrites.
        let opted_in = approve_all_two_way_overwrite(&plan);
        let summary = apply(&root, &plan, &opted_in, true).unwrap();
        assert!(summary.dry_run);
        assert_eq!(fx.read("a.txt"), b"orig");
        let summary = apply(&root, &plan, &opted_in, false).unwrap();
        assert_eq!(summary.files_written, 1);
        assert_eq!(summary.host_mutation_count(), 1);
        assert_eq!(fx.read("a.txt"), b"new");
        assert_eq!(fx.mode("a.txt"), 0o644);
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn e2a_two_way_mode_change_requires_baseline_or_opt_in() {
        let fx = Fx::new();
        fx.write("run.sh", b"#!/bin/sh\necho hi\n", 0o644);
        let plan = two_way_plan(
            &fx,
            vec![DeltaOp::ModeChange {
                rel_path: RawPath::from("run.sh"),
                old_mode: 0o644,
                new_mode: 0o755,
                expected: fx.file_exp("run.sh"),
            }],
        );
        assert!(
            plan.actions()
                .iter()
                .all(|a| matches!(a.kind, PlannedActionKind::SetMode { .. }))
        );
        assert!(plan.has_existing_target_mutations());
        let root = fx.root();

        for dry_run in [true, false] {
            // Fully approved (plan pin + semantic/pins) but without the opt-in.
            let err = apply(&root, &plan, &approve_all(&plan), dry_run).unwrap_err();
            assert_baseline_required(&err);
            let unpinned = ApprovalSet {
                approve_semantic: true,
                allow_two_way_overwrite: true,
                ..ApprovalSet::default()
            };
            let err = apply(&root, &plan, &unpinned, dry_run).unwrap_err();
            assert!(matches!(err, ApplyError::PlanDigestRequired), "{err:?}");
            assert_eq!(fx.mode("run.sh"), 0o644);
            assert!(fx.txn_leftovers().is_empty());
        }

        let opted_in = approve_all_two_way_overwrite(&plan);
        apply(&root, &plan, &opted_in, true).unwrap();
        assert_eq!(fx.mode("run.sh"), 0o644);
        let summary = apply(&root, &plan, &opted_in, false).unwrap();
        assert_eq!(summary.modes_changed, 1);
        assert_eq!(summary.host_mutation_count(), 1);
        assert_eq!(fx.mode("run.sh"), 0o755);
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn e2a_two_way_destructive_actions_require_baseline_even_with_opt_in() {
        let fx = Fx::new();
        fx.write("a.txt", b"a", 0o644);
        let kinds = [
            PlannedActionKind::DeleteFile {
                rel_path: rel("a.txt"),
                expected: fx.file_exp("a.txt"),
            },
            PlannedActionKind::Rename {
                from: rel("a.txt"),
                to: rel("b.txt"),
                expected_from: fx.file_exp("a.txt"),
                expected_to: BaseExpectation::MustNotExist,
            },
        ];
        for kind in kinds {
            let plan = sealed(SyncMode::TwoWayNoBaseline, kind);
            let approvals = ApprovalSet {
                expect_plan_sha256: Some(plan.plan_sha256()),
                allow_two_way_overwrite: true,
                ..ApprovalSet::default()
            };
            for dry_run in [true, false] {
                let err = apply(&fx.root(), &plan, &approvals, dry_run).unwrap_err();
                assert_baseline_required(&err);
            }
        }
        assert_eq!(fx.read("a.txt"), b"a");
        assert!(!fx.exists("b.txt"));
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn e2a_two_way_pure_creations_need_neither_baseline_nor_opt_in() {
        let fx = Fx::new();
        let plan = two_way_plan(
            &fx,
            vec![
                DeltaOp::CreateDir {
                    rel_path: RawPath::from("newdir"),
                    expected: BaseExpectation::MustNotExist,
                },
                upsert("newdir/a.txt", b"a", 0o644, BaseExpectation::MustNotExist),
                upsert("b.txt", b"b", 0o644, BaseExpectation::MustNotExist),
            ],
        );
        assert_eq!(plan.verdict(), Verdict::Allow);
        assert!(!plan.has_existing_target_mutations());
        let root = fx.root();

        let summary = apply(&root, &plan, &ApprovalSet::default(), true).unwrap();
        assert!(summary.dry_run);
        assert!(!fx.exists("newdir") && !fx.exists("b.txt"));
        let summary = apply(&root, &plan, &ApprovalSet::default(), false).unwrap();
        assert_eq!(summary.files_written, 2);
        assert_eq!(summary.dirs_created, 1);
        assert_eq!(summary.host_mutation_count(), 3);
        assert_eq!(fx.read("newdir/a.txt"), b"a");
        assert_eq!(fx.read("b.txt"), b"b");
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn e2a_missing_approvals_are_reported_before_baseline_required() {
        // SemanticReview existing-file mode change.
        let fx = Fx::new();
        fx.write("run.sh", b"#!/bin/sh\necho hi\n", 0o644);
        let semantic = two_way_plan(
            &fx,
            vec![DeltaOp::ModeChange {
                rel_path: RawPath::from("run.sh"),
                old_mode: 0o644,
                new_mode: 0o755,
                expected: fx.file_exp("run.sh"),
            }],
        );
        assert_eq!(semantic.verdict(), Verdict::SemanticReview);
        for dry_run in [true, false] {
            let err = apply(&fx.root(), &semantic, &ApprovalSet::default(), dry_run).unwrap_err();
            assert!(
                matches!(err, ApplyError::SemanticApprovalRequired { .. }),
                "{err:?}"
            );
        }
        assert_eq!(fx.mode("run.sh"), 0o644);

        // Quarantine existing-file overwrite.
        let fx = Fx::new();
        fx.write(".github/workflows/ci.yml", b"on: push\n", 0o644);
        let quarantine = two_way_plan(
            &fx,
            vec![upsert(
                ".github/workflows/ci.yml",
                b"on: push\njobs: {}\n",
                0o644,
                fx.file_exp(".github/workflows/ci.yml"),
            )],
        );
        assert_eq!(quarantine.verdict(), Verdict::Quarantine);
        let root = fx.root();
        let semantic_only = ApprovalSet {
            expect_plan_sha256: Some(quarantine.plan_sha256()),
            approve_semantic: true,
            ..ApprovalSet::default()
        };
        for dry_run in [true, false] {
            for approvals in [ApprovalSet::default(), semantic_only.clone()] {
                let err = apply(&root, &quarantine, &approvals, dry_run).unwrap_err();
                assert!(
                    matches!(err, ApplyError::ApprovalRequired { .. }),
                    "{err:?}"
                );
            }
            // Pinned, but no opt-in: only now does the baseline gate apply.
            let err = apply(&root, &quarantine, &approve_all(&quarantine), dry_run).unwrap_err();
            assert_baseline_required(&err);
        }
        assert_eq!(fx.read(".github/workflows/ci.yml"), b"on: push\n");
        apply(
            &root,
            &quarantine,
            &approve_all_two_way_overwrite(&quarantine),
            false,
        )
        .unwrap();
        assert_eq!(fx.read(".github/workflows/ci.yml"), b"on: push\njobs: {}\n");
        assert!(fx.txn_leftovers().is_empty());
    }

    // ----- H01: mixed-verdict approval precedence ---------------------------------------------

    /// Seals an action-free plan with the given operation summaries (in this exact order).
    fn sealed_summaries(verdict: Verdict, summaries: Vec<SealedOpSummary>) -> ApplyPlan {
        ApplyPlan::seal(
            [4u8; 32],
            verdict,
            three_way(),
            TransferScope::default(),
            [0u8; 32],
            Limits::default(),
            None,
            vec![],
            vec![],
            vec![],
            None,
            None,
            None,
            vec![],
            summaries,
            vec![],
        )
    }

    fn op_summary(index: usize, digest: [u8; 32], verdict: Verdict, tier: Tier) -> SealedOpSummary {
        SealedOpSummary {
            op_index: index,
            rel_path: format!("op{index}.txt"),
            op_digest: digest,
            verdict,
            tier,
            approvable: verdict != Verdict::Error,
        }
    }

    #[test]
    fn h01_quarantine_wins_over_earlier_semantic_review() {
        let fx = Fx::new();
        let (semantic, quarantine) = ([0x51; 32], [0x52; 32]);
        let plan = sealed_summaries(
            Verdict::Quarantine,
            vec![
                op_summary(0, semantic, Verdict::SemanticReview, Tier::SemanticReview),
                op_summary(1, quarantine, Verdict::Quarantine, Tier::QuarantineHard),
            ],
        );
        let root = fx.root();
        let pinned_plan = Some(plan.plan_sha256());

        // Nothing approved: the Quarantine op wins (exit 2), not SemanticReview (exit 1).
        let err = apply(&root, &plan, &ApprovalSet::default(), false).unwrap_err();
        assert!(
            matches!(&err, ApplyError::ApprovalRequired { op_digest, .. }
                if *op_digest == encode_hex(&quarantine)),
            "{err:?}"
        );
        // Semantic approval alone still leaves the Quarantine op unapproved.
        let semantic_only = ApprovalSet {
            expect_plan_sha256: pinned_plan,
            approve_semantic: true,
            ..ApprovalSet::default()
        };
        let err = apply(&root, &plan, &semantic_only, false).unwrap_err();
        assert!(
            matches!(err, ApplyError::ApprovalRequired { .. }),
            "{err:?}"
        );
        // Quarantine pinned without semantic approval: SemanticApprovalRequired (exit 1).
        let quarantine_only = ApprovalSet {
            expect_plan_sha256: pinned_plan,
            approved_ops: [quarantine].into_iter().collect(),
            ..ApprovalSet::default()
        };
        let err = apply(&root, &plan, &quarantine_only, false).unwrap_err();
        assert!(
            matches!(err, ApplyError::SemanticApprovalRequired { .. }),
            "{err:?}"
        );
        // Both approved (semantic flag or exact pin).
        let both = ApprovalSet {
            approve_semantic: true,
            ..quarantine_only.clone()
        };
        apply(&root, &plan, &both, false).unwrap();
        let both_pinned = ApprovalSet {
            expect_plan_sha256: pinned_plan,
            approved_ops: [semantic, quarantine].into_iter().collect(),
            ..ApprovalSet::default()
        };
        apply(&root, &plan, &both_pinned, true).unwrap();
        assert!(fx.txn_leftovers().is_empty());
    }

    #[test]
    fn h01_non_approvable_error_wins_over_earlier_quarantine_and_semantic() {
        let fx = Fx::new();
        let plan = sealed_summaries(
            Verdict::Quarantine,
            vec![
                op_summary(0, [0x61; 32], Verdict::SemanticReview, Tier::SemanticReview),
                op_summary(1, [0x62; 32], Verdict::Quarantine, Tier::QuarantineHard),
                op_summary(2, [0x63; 32], Verdict::Error, Tier::StructuralError),
            ],
        );
        let err = apply(&fx.root(), &plan, &ApprovalSet::default(), false).unwrap_err();
        assert!(
            matches!(&err, ApplyError::NotApprovable { rel_path, .. } if rel_path == "op2.txt"),
            "{err:?}"
        );
    }

    #[test]
    fn h01_first_unpinned_quarantine_is_reported_deterministically() {
        let fx = Fx::new();
        let (q1, q2) = ([0x71; 32], [0x72; 32]);
        let plan = sealed_summaries(
            Verdict::Quarantine,
            vec![
                op_summary(0, [0x70; 32], Verdict::SemanticReview, Tier::SemanticReview),
                op_summary(1, q1, Verdict::Quarantine, Tier::QuarantineHard),
                op_summary(2, q2, Verdict::Quarantine, Tier::AgentInstruction),
            ],
        );
        let root = fx.root();
        let err = apply(&root, &plan, &ApprovalSet::default(), false).unwrap_err();
        assert!(
            matches!(&err, ApplyError::ApprovalRequired { op_digest, .. }
                if *op_digest == encode_hex(&q1)),
            "{err:?}"
        );
        let first_pinned = ApprovalSet {
            expect_plan_sha256: Some(plan.plan_sha256()),
            approve_semantic: true,
            approved_ops: [q1].into_iter().collect(),
            ..ApprovalSet::default()
        };
        let err = apply(&root, &plan, &first_pinned, false).unwrap_err();
        assert!(
            matches!(&err, ApplyError::ApprovalRequired { op_digest, .. }
                if *op_digest == encode_hex(&q2)),
            "{err:?}"
        );
    }

    // ----- A01: host mutation count -----------------------------------------------------------

    #[test]
    fn a01_verify_only_create_dir_counts_as_action_but_not_as_host_mutation() {
        let fx = Fx::new();
        fx.mkdir("d");
        let plan = sealed(
            three_way(),
            PlannedActionKind::CreateDir {
                rel_path: rel("d"),
                expected: BaseExpectation::MustBeDir,
            },
        );
        for dry_run in [true, false] {
            let summary = apply(&fx.root(), &plan, &ApprovalSet::default(), dry_run).unwrap();
            assert_eq!(summary.applied_actions, 1);
            assert_eq!(summary.dirs_created, 0);
            assert_eq!(summary.host_mutation_count(), 0);
        }
        assert!(std::fs::symlink_metadata(fx.path("d")).unwrap().is_dir());
        assert!(fx.txn_leftovers().is_empty());
    }
}
