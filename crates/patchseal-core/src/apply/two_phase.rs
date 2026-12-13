//! Two-phase apply executor with Phase-1 precondition verification, Phase-2 re-verification,
//! same-filesystem `0700` backup directory, and reverse-order rollback.

use crate::apply::root::ApplyRoot;
use crate::error::ApplyError;
use crate::report::{ApplyPlan, ApplySummary, PlannedAction};
use crate::types::ApprovalSet;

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
///    - Execute mutation
/// 5. On failure, for each reverted action `j`: `before_rollback_action(j)` -> restore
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
    _root: &ApplyRoot,
    _plan: &ApplyPlan,
    _approvals: &ApprovalSet,
    _dry_run: bool,
    _hooks: &dyn ApplyHooks,
) -> Result<ApplySummary, ApplyError> {
    Err(ApplyError::UnsupportedPlatformPrimitive(
        "apply::apply_with_hooks is not yet implemented".to_owned(),
    ))
}
