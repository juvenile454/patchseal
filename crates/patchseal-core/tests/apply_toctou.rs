#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Deterministic concurrency, TOCTOU, barrier, rollback, `EXDEV`, root-lock, end-to-end apply,
//! and approval-pin integration tests for [`patchseal_core::apply`].
//!
//! Every race is sequenced with [`std::sync::Barrier`] rendezvous points driven from
//! [`ApplyHooks`] callbacks; no test relies on sleeps or scheduler timing.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread::JoinHandle;

use common::WorkspacePair;
use patchseal_core::apply::{ApplyHookFault, ApplyHooks, apply_with_hooks};
use patchseal_core::{
    ApplyError, ApplyPlan, ApplyRoot, ApprovalSet, BaseExpectation, ChangeSet, ContentSource,
    DeltaOp, DirDeltaOptions, GateError, HostManifestKind, Limits, PlannedAction,
    PlannedActionKind, Policy, PolicyPin, RawPath, RelPath, Report, RollbackStatus, SafeDir,
    SyncMode, TarDeltaOptions, TransferScope, Verdict, apply, encode_hex, evaluate,
    from_tar_archive, load_from_host, load_from_trusted_path, sha256_bytes,
};

// ------------------------------------------------------------------------------------------------
// Shared helpers
// ------------------------------------------------------------------------------------------------

/// Name prefix of the private same-filesystem transaction directory created next to the root.
const TXN_PREFIX: &str = ".patchseal-txn-";

type HookResult = Result<(), ApplyHookFault>;
type SimpleHook = Box<dyn Fn() -> HookResult + Send + Sync>;
type ActionHook = Box<dyn Fn(usize, &PlannedAction) -> HookResult + Send + Sync>;
type IndexHook = Box<dyn Fn(usize) -> HookResult + Send + Sync>;

/// Closure-backed [`ApplyHooks`] implementation.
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

/// Hook adapter that borrows a scoped (non-`'static`) closure for `after_phase1_before_phase2`.
struct ScopedPhase1Hook<'a> {
    on_phase1: &'a (dyn Fn() + Sync),
}

impl ApplyHooks for ScopedPhase1Hook<'_> {
    fn after_phase1_before_phase2(&self) -> HookResult {
        (self.on_phase1)();
        Ok(())
    }
}

/// Two-barrier rendezvous between a parked apply thread and the test thread.
///
/// The rendezvous runs at most once: either from the hook (normal path) or from `Drop` (the
/// worker returned or panicked before ever reaching the hook). This guarantees that the test
/// thread waiting on the same barriers is always released, so a regression fails the test
/// cleanly instead of hanging it.
struct RendezvousGuard<'a> {
    entered: &'a Barrier,
    release: &'a Barrier,
    done: AtomicBool,
}

impl<'a> RendezvousGuard<'a> {
    const fn new(entered: &'a Barrier, release: &'a Barrier) -> Self {
        Self {
            entered,
            release,
            done: AtomicBool::new(false),
        }
    }

    /// Meets the test thread at `entered`, then waits until it signals `release`.
    fn rendezvous(&self) {
        if !self.done.swap(true, Ordering::SeqCst) {
            self.entered.wait();
            self.release.wait();
        }
    }
}

impl Drop for RendezvousGuard<'_> {
    fn drop(&mut self) {
        self.rendezvous();
    }
}

/// Hook-side handle that hands control to a [`Racer`] thread and waits until it has finished.
#[derive(Clone)]
struct RaceTrigger {
    go: Arc<Barrier>,
    done: Arc<Barrier>,
    fired: Arc<AtomicBool>,
}

impl RaceTrigger {
    /// Releases the racer thread and blocks until its concurrent mutation is complete.
    ///
    /// Only the first call has an effect, so a trigger may be wired into a hook that runs for
    /// several actions.
    fn fire(&self) {
        if self.fired.swap(true, Ordering::SeqCst) {
            return;
        }
        self.go.wait();
        self.done.wait();
    }
}

/// A second thread that performs one concurrent host mutation at an exact hook point.
///
/// Sequencing uses two 2-party barriers: `go` (hook -> racer) and `done` (racer -> hook), so the
/// apply thread is parked while the racer mutates the host and resumes only afterwards.
struct Racer {
    trigger: RaceTrigger,
    handle: Option<JoinHandle<()>>,
}

impl Racer {
    fn spawn<F: FnOnce() + Send + 'static>(mutation: F) -> (Self, RaceTrigger) {
        let trigger = RaceTrigger {
            go: Arc::new(Barrier::new(2)),
            done: Arc::new(Barrier::new(2)),
            fired: Arc::new(AtomicBool::new(false)),
        };
        let (go, done) = (Arc::clone(&trigger.go), Arc::clone(&trigger.done));
        let handle = std::thread::spawn(move || {
            go.wait();
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(mutation));
            done.wait();
            if let Err(payload) = outcome {
                std::panic::resume_unwind(payload);
            }
        });
        let racer = Self {
            trigger: trigger.clone(),
            handle: Some(handle),
        };
        (racer, trigger)
    }

    /// Joins the racer thread; fails the test if the hook point was never reached.
    fn finish(mut self) {
        let fired = self.trigger.fired.load(Ordering::SeqCst);
        if !fired {
            // Unblock the racer so it can be joined, then report the missed hook point.
            self.trigger.fire();
        }
        self.handle
            .take()
            .expect("racer handle")
            .join()
            .expect("racer thread panicked");
        assert!(fired, "the racing hook point was never reached");
    }
}

/// Observable state of one host filesystem entry (for exact before/after comparisons).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    File { mode: u32, bytes: Vec<u8> },
    Dir { mode: u32 },
    Symlink { target: PathBuf },
}

/// Recursively captures every entry below `root` (never following symlinks).
fn snapshot_tree(root: &Path) -> BTreeMap<String, Node> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Node>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .expect("read dir")
            .map(|e| e.expect("dir entry").path())
            .collect();
        entries.sort();
        for path in entries {
            let rel = path
                .strip_prefix(root)
                .expect("strip prefix")
                .to_string_lossy()
                .into_owned();
            let meta = fs::symlink_metadata(&path).expect("lstat");
            let mode = meta.permissions().mode() & 0o7777;
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&path).expect("read link");
                out.insert(rel, Node::Symlink { target });
            } else if meta.is_dir() {
                out.insert(rel, Node::Dir { mode });
                walk(root, &path, out);
            } else {
                let bytes = fs::read(&path).expect("read file");
                out.insert(rel, Node::File { mode, bytes });
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// Lists leftover `.patchseal-txn-*` transaction directories next to the host root.
fn txn_leftovers(pair: &WorkspacePair) -> Vec<PathBuf> {
    let parent = fs::canonicalize(pair.root.path()).expect("canonicalize pair root");
    fs::read_dir(parent)
        .expect("read pair root")
        .map(|e| e.expect("dir entry").path())
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with(TXN_PREFIX))
        })
        .collect()
}

fn mode_of(path: &Path) -> u32 {
    fs::symlink_metadata(path)
        .expect("lstat")
        .permissions()
        .mode()
        & 0o7777
}

fn exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

const fn three_way() -> SyncMode {
    SyncMode::ThreeWay {
        baseline_sha256: [0x42; 32],
    }
}

fn dir_opts(detect_deletes: bool) -> DirDeltaOptions {
    DirDeltaOptions {
        scope: TransferScope::default(),
        detect_deletes,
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

/// `MustMatchFile` expectation for the current host file at `rel`.
fn host_file_exp(pair: &WorkspacePair, rel: &str) -> BaseExpectation {
    let path = pair.host.join(rel);
    let bytes = fs::read(&path).expect("read host file");
    BaseExpectation::must_match_file(sha256_bytes(&bytes), mode_of(&path))
}

/// Evaluates manual operations against a live `HostFsSnapshot` of `host/`.
fn eval_host_manual(
    pair: &WorkspacePair,
    sync_mode: SyncMode,
    ops: Vec<DeltaOp>,
    policy: &Policy,
) -> Report {
    let snap = pair.host_snapshot(policy.limits.clone());
    let cs = ChangeSet::manual(sync_mode, TransferScope::default(), ops);
    evaluate(&cs, &snap, policy)
}

fn plan_of(report: &Report) -> ApplyPlan {
    report
        .plan()
        .cloned()
        .unwrap_or_else(|| panic!("evaluation produced no plan: {report:#?}"))
}

/// Pins the plan digest, approves semantic review, and pins every quarantined `op_digest`.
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

fn action_paths(plan: &ApplyPlan) -> Vec<String> {
    plan.actions()
        .iter()
        .map(|a| a.kind.primary_path().as_str().to_owned())
        .collect()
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

fn open_root(pair: &WorkspacePair) -> ApplyRoot {
    ApplyRoot::open(&pair.host).expect("open ApplyRoot")
}

fn io_fault_at(target: usize, message: &'static str) -> ActionHook {
    Box::new(move |idx, _| {
        if idx == target {
            Err(ApplyHookFault::InjectIoError(message.to_owned()))
        } else {
            Ok(())
        }
    })
}

// ------------------------------------------------------------------------------------------------
// (a) Mid-Phase-2 host drift and RENAME_NOREPLACE race
// ------------------------------------------------------------------------------------------------

#[test]
fn scenario_a_mid_phase2_drift_triggers_rollback() {
    let pair = WorkspacePair::new();
    let policy = Policy::default();
    pair.write_both("a.txt", b"alpha original\n", 0o644);
    pair.write_both("b.txt", b"bravo original\n", 0o644);
    let baseline = pair.capture_baseline(TransferScope::default(), &policy.limits);
    pair.write_sandbox_file("a.txt", b"alpha from sandbox\n", 0o644);
    pair.write_sandbox_file("b.txt", b"bravo from sandbox\n", 0o644);

    let report = pair
        .eval_dir_delta(Some(&baseline), &dir_opts(false), &policy)
        .unwrap();
    assert_eq!(report.verdict, Verdict::Allow, "{report:#?}");
    let plan = plan_of(&report);
    assert_eq!(action_paths(&plan), ["a.txt", "b.txt"]);

    let b_host = pair.host.join("b.txt");
    let (racer, trigger) = Racer::spawn(move || {
        fs::write(&b_host, b"bravo concurrent host edit\n").unwrap();
    });
    let a_host = pair.host.join("a.txt");
    let a_mutated_before_race = Arc::new(AtomicBool::new(false));
    let observed = Arc::clone(&a_mutated_before_race);
    let hooks = Hooks {
        before: Some(Box::new(move |idx, action| {
            if idx == 1 && action.kind.primary_path().as_str() == "b.txt" {
                // Action 0 has already been applied when the concurrent host edit lands.
                let current = fs::read(&a_host).unwrap_or_default();
                observed.store(current == b"alpha from sandbox\n", Ordering::SeqCst);
                trigger.fire();
            }
            Ok(())
        })),
        ..Hooks::default()
    };

    let root = open_root(&pair);
    let err = apply_with_hooks(&root, &plan, &approve_all(&plan), false, &hooks).unwrap_err();
    racer.finish();
    assert!(a_mutated_before_race.load(Ordering::SeqCst));

    let (idx, cause, rollback) = expect_phase2(err);
    assert_eq!(idx, 1);
    assert!(
        matches!(cause, ApplyError::BaseDrift { ref rel_path, .. } if rel_path == "b.txt"),
        "{cause:?}"
    );
    let RollbackStatus::Succeeded { restored_count } = rollback else {
        panic!("expected successful rollback, got {rollback:?}");
    };
    assert!(restored_count >= 1);
    assert_eq!(restored_count, 1);

    assert_eq!(
        fs::read(pair.host.join("a.txt")).unwrap(),
        b"alpha original\n"
    );
    assert_eq!(mode_of(&pair.host.join("a.txt")), 0o644);
    assert_eq!(
        fs::read(pair.host.join("b.txt")).unwrap(),
        b"bravo concurrent host edit\n"
    );
    assert!(txn_leftovers(&pair).is_empty());
}

#[test]
fn scenario_a2_noreplace_race_on_new_file() {
    let pair = WorkspacePair::new();
    let policy = Policy::default();
    pair.write_both("a.txt", b"alpha original\n", 0o644);
    let baseline = pair.capture_baseline(TransferScope::default(), &policy.limits);
    pair.write_sandbox_file("a.txt", b"alpha from sandbox\n", 0o644);
    pair.write_sandbox_file("new.txt", b"new from sandbox\n", 0o644);

    let report = pair
        .eval_dir_delta(Some(&baseline), &dir_opts(false), &policy)
        .unwrap();
    let plan = plan_of(&report);
    assert_eq!(action_paths(&plan), ["a.txt", "new.txt"]);

    let new_host = pair.host.join("new.txt");
    let (racer, trigger) = Racer::spawn(move || {
        fs::write(&new_host, b"raced host file\n").unwrap();
    });
    let hooks = Hooks {
        backup: Some(Box::new(move |idx, _| {
            if idx == 1 {
                trigger.fire();
            }
            Ok(())
        })),
        ..Hooks::default()
    };
    let err =
        apply_with_hooks(&open_root(&pair), &plan, &approve_all(&plan), false, &hooks).unwrap_err();
    racer.finish();

    let (idx, cause, rollback) = expect_phase2(err);
    assert_eq!(idx, 1);
    assert!(
        matches!(cause, ApplyError::TargetExists { ref rel_path } if rel_path == "new.txt"),
        "{cause:?}"
    );
    assert_eq!(rollback, RollbackStatus::Succeeded { restored_count: 1 });
    assert_eq!(
        fs::read(pair.host.join("a.txt")).unwrap(),
        b"alpha original\n"
    );
    assert_eq!(
        fs::read(pair.host.join("new.txt")).unwrap(),
        b"raced host file\n"
    );
    assert!(txn_leftovers(&pair).is_empty());
}

// ------------------------------------------------------------------------------------------------
// (b) Symlink swap between Phase 1 and Phase 2
// ------------------------------------------------------------------------------------------------

#[test]
fn scenario_b_symlink_swap_blocked_and_outside_untouched() {
    let pair = WorkspacePair::new();
    let policy = Policy::default();
    pair.write_both("sub/target.txt", b"target original\n", 0o644);
    let baseline = pair.capture_baseline(TransferScope::default(), &policy.limits);
    pair.write_sandbox_file("a.txt", b"top-level addition\n", 0o644);
    pair.write_sandbox_file("sub/new.txt", b"new nested file\n", 0o644);
    pair.write_sandbox_file("sub/target.txt", b"target from sandbox\n", 0o644);

    // Canary tree outside the workspace root, including a decoy that would satisfy the
    // `sub/target.txt` base expectation if the swapped symlink were ever followed.
    let outside = pair.root.path().join("outside");
    common::write_file_with_mode(&outside.join("secret.txt"), b"top secret\n", 0o600);
    common::write_file_with_mode(&outside.join("target.txt"), b"target original\n", 0o644);
    let outside_before = snapshot_tree(&outside);

    let report = pair
        .eval_dir_delta(Some(&baseline), &dir_opts(false), &policy)
        .unwrap();
    let plan = plan_of(&report);
    assert_eq!(
        action_paths(&plan),
        ["a.txt", "sub/new.txt", "sub/target.txt"]
    );

    let (sub, stash, link_target) = (
        pair.host.join("sub"),
        pair.root.path().join("stashed-sub"),
        outside.clone(),
    );
    let (racer, trigger) = Racer::spawn(move || {
        fs::rename(&sub, &stash).unwrap();
        symlink(&link_target, &sub).unwrap();
    });
    let hooks = Hooks {
        phase1: Some(Box::new(move || {
            trigger.fire();
            Ok(())
        })),
        ..Hooks::default()
    };
    let err =
        apply_with_hooks(&open_root(&pair), &plan, &approve_all(&plan), false, &hooks).unwrap_err();
    racer.finish();

    let (idx, cause, rollback) = expect_phase2(err);
    assert_eq!(idx, 1, "first action below the swapped directory must fail");
    assert!(
        matches!(
            cause,
            ApplyError::SymlinkEscape { .. } | ApplyError::BaseDrift { .. }
        ),
        "{cause:?}"
    );
    assert_eq!(rollback, RollbackStatus::Succeeded { restored_count: 1 });
    assert!(!exists(&pair.host.join("a.txt")));
    assert!(
        fs::symlink_metadata(pair.host.join("sub"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(snapshot_tree(&outside), outside_before);
    assert_eq!(
        fs::read(pair.root.path().join("stashed-sub/target.txt")).unwrap(),
        b"target original\n"
    );
    assert!(txn_leftovers(&pair).is_empty());
}

// ------------------------------------------------------------------------------------------------
// (c) Deterministic Phase-2 I/O faults and partial rollback
// ------------------------------------------------------------------------------------------------

#[test]
fn scenario_c1_full_rollback_on_injected_io_fault() {
    let pair = WorkspacePair::new();
    let policy = Policy::default();
    pair.write_both("a.txt", b"original bytes\n", 0o664);
    let baseline = pair.capture_baseline(TransferScope::default(), &policy.limits);
    pair.write_sandbox_file("a.txt", b"overwritten bytes\n", 0o664);
    pair.write_sandbox_file("d/new.txt", b"brand new\n", 0o644);

    let report = pair
        .eval_dir_delta(Some(&baseline), &dir_opts(false), &policy)
        .unwrap();
    let plan = plan_of(&report);
    assert_eq!(action_paths(&plan), ["d", "a.txt", "d/new.txt"]);
    assert!(matches!(
        plan.actions()[0].kind,
        PlannedActionKind::CreateDir { .. }
    ));

    let hooks = Hooks {
        backup: Some(io_fault_at(2, "injected phase-2 I/O fault")),
        ..Hooks::default()
    };
    let err =
        apply_with_hooks(&open_root(&pair), &plan, &approve_all(&plan), false, &hooks).unwrap_err();
    let (idx, cause, rollback) = expect_phase2(err);
    assert_eq!(idx, 2);
    assert!(matches!(cause, ApplyError::Io { .. }), "{cause:?}");
    assert_eq!(rollback, RollbackStatus::Succeeded { restored_count: 2 });

    assert_eq!(
        fs::read(pair.host.join("a.txt")).unwrap(),
        b"original bytes\n"
    );
    assert_eq!(mode_of(&pair.host.join("a.txt")), 0o664);
    assert!(!exists(&pair.host.join("d/new.txt")));
    assert!(!exists(&pair.host.join("d")));
    assert!(txn_leftovers(&pair).is_empty());
}

#[test]
fn scenario_c2_partial_rollback_preserves_backup_dir() {
    let pair = WorkspacePair::new();
    let policy = Policy::default();
    pair.write_both("a.txt", b"alpha original\n", 0o644);
    pair.write_both("b.txt", b"bravo original\n", 0o644);
    let baseline = pair.capture_baseline(TransferScope::default(), &policy.limits);
    pair.write_sandbox_file("a.txt", b"alpha new\n", 0o644);
    pair.write_sandbox_file("b.txt", b"bravo new\n", 0o644);

    let report = pair
        .eval_dir_delta(Some(&baseline), &dir_opts(false), &policy)
        .unwrap();
    let plan = plan_of(&report);
    assert_eq!(action_paths(&plan), ["a.txt", "b.txt"]);

    let hooks = Hooks {
        backup: Some(io_fault_at(1, "injected phase-2 I/O fault")),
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
    let err =
        apply_with_hooks(&open_root(&pair), &plan, &approve_all(&plan), false, &hooks).unwrap_err();
    let (idx, cause, rollback) = expect_phase2(err);
    assert_eq!(idx, 1);
    assert!(matches!(cause, ApplyError::Io { .. }), "{cause:?}");
    let RollbackStatus::PartialFailure {
        restored_count,
        failed,
        backup_dir_preserved,
    } = rollback
    else {
        panic!("expected partial rollback failure, got {rollback:?}");
    };
    assert_eq!(restored_count, 0);
    assert!(!failed.is_empty());
    assert_eq!(failed[0].rel_path, "a.txt");
    assert!(failed[0].reason.contains("injected rollback fault"));

    // The preserved backup directory is private, sits next to the root, and holds the
    // original pre-apply bytes of `a.txt` for manual recovery.
    assert!(backup_dir_preserved.is_dir());
    assert_eq!(mode_of(&backup_dir_preserved), 0o700);
    assert!(
        backup_dir_preserved
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with(TXN_PREFIX)
    );
    let backed_up: Vec<Vec<u8>> = fs::read_dir(&backup_dir_preserved)
        .unwrap()
        .map(|e| fs::read(e.unwrap().path()).unwrap())
        .collect();
    assert!(
        backed_up.iter().any(|b| b == b"alpha original\n"),
        "backup directory lacks the original bytes of a.txt"
    );
    assert_eq!(txn_leftovers(&pair), vec![backup_dir_preserved]);

    // `a.txt` could not be restored; `b.txt` was never mutated.
    assert_eq!(fs::read(pair.host.join("a.txt")).unwrap(), b"alpha new\n");
    assert_eq!(
        fs::read(pair.host.join("b.txt")).unwrap(),
        b"bravo original\n"
    );
    // The preserved directory lives inside the pair's `TempDir` and is removed on drop.
}

// ------------------------------------------------------------------------------------------------
// (d) Same-filesystem transaction directory / EXDEV
// ------------------------------------------------------------------------------------------------

#[test]
fn scenario_d_exdev_fails_closed_without_mutation() {
    let pair = WorkspacePair::new();
    let policy = Policy::default();
    pair.write_both("a.txt", b"alpha original\n", 0o644);
    let baseline = pair.capture_baseline(TransferScope::default(), &policy.limits);
    pair.write_sandbox_file("a.txt", b"alpha new\n", 0o644);
    pair.write_sandbox_file("dir/new.txt", b"new\n", 0o644);
    let plan = plan_of(
        &pair
            .eval_dir_delta(Some(&baseline), &dir_opts(false), &policy)
            .unwrap(),
    );
    let before = snapshot_tree(&pair.host);

    let phase1_reached = Arc::new(AtomicBool::new(false));
    let reached = Arc::clone(&phase1_reached);
    let hooks = Hooks {
        setup: Some(Box::new(|| Err(ApplyHookFault::InjectCrossDevice))),
        phase1: Some(Box::new(move || {
            reached.store(true, Ordering::SeqCst);
            Ok(())
        })),
        ..Hooks::default()
    };
    let err =
        apply_with_hooks(&open_root(&pair), &plan, &approve_all(&plan), false, &hooks).unwrap_err();
    assert!(
        matches!(err, ApplyError::CrossDeviceTransactionDir { .. }),
        "{err:?}"
    );
    assert!(!phase1_reached.load(Ordering::SeqCst));
    assert_eq!(snapshot_tree(&pair.host), before);
    assert!(txn_leftovers(&pair).is_empty());
}

// ------------------------------------------------------------------------------------------------
// (e) Cooperative exclusive root lock
// ------------------------------------------------------------------------------------------------

#[test]
fn scenario_e_concurrent_apply_lock_unavailable() {
    let pair = WorkspacePair::new();
    let policy = Policy::default();
    let first = plan_of(&eval_host_manual(
        &pair,
        three_way(),
        vec![upsert(
            "first.txt",
            b"first\n",
            0o644,
            BaseExpectation::MustNotExist,
        )],
        &policy,
    ));
    let second = plan_of(&eval_host_manual(
        &pair,
        three_way(),
        vec![upsert(
            "second.txt",
            b"second\n",
            0o644,
            BaseExpectation::MustNotExist,
        )],
        &policy,
    ));

    let root = open_root(&pair);
    let entered = Barrier::new(2);
    let release = Barrier::new(2);
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            // Dropped on every exit path (including a panic inside `apply_with_hooks`), so the
            // main thread below can never block forever on `entered` / `release`.
            let guard = RendezvousGuard::new(&entered, &release);
            let reached = AtomicBool::new(false);
            let on_phase1 = || {
                reached.store(true, Ordering::SeqCst);
                guard.rendezvous();
            };
            let hooks = ScopedPhase1Hook {
                on_phase1: &on_phase1,
            };
            let result = apply_with_hooks(&root, &first, &ApprovalSet::default(), false, &hooks);
            (reached.load(Ordering::SeqCst), result)
        });

        entered.wait();
        // Thread 1 holds the root lock while parked inside `after_phase1_before_phase2`.
        let contended = apply(&root, &second, &ApprovalSet::default(), false);
        let separate_handle = apply(&open_root(&pair), &second, &ApprovalSet::default(), false);
        release.wait();

        let (reached, first_result) = worker.join().expect("worker panicked");
        assert!(
            reached,
            "after_phase1_before_phase2 was never reached: {first_result:?}"
        );
        assert!(
            matches!(contended, Err(ApplyError::LockUnavailable { .. })),
            "{contended:?}"
        );
        assert!(
            matches!(separate_handle, Err(ApplyError::LockUnavailable { .. })),
            "{separate_handle:?}"
        );
        let summary = first_result.expect("first apply");
        assert_eq!(summary.files_written, 1);
    });

    assert_eq!(fs::read(pair.host.join("first.txt")).unwrap(), b"first\n");
    assert!(!exists(&pair.host.join("second.txt")));

    // The lock is released once thread 1 returns: the same root applies cleanly again.
    let summary = apply(&root, &second, &ApprovalSet::default(), false).unwrap();
    assert_eq!(summary.rollback, RollbackStatus::NotNeeded);
    assert_eq!(fs::read(pair.host.join("second.txt")).unwrap(), b"second\n");
    assert!(txn_leftovers(&pair).is_empty());
}

// ------------------------------------------------------------------------------------------------
// (f) End-to-end DirectoryDelta / GNU tar / manual ChangeSet -> evaluate -> apply
// ------------------------------------------------------------------------------------------------

#[test]
fn scenario_f1_three_way_dir_delta_preserves_concurrent_host_edits() {
    let pair = WorkspacePair::new();
    let policy = Policy::default();
    pair.write_both("keep.rs", b"pub fn keep() {}\n", 0o644);
    pair.write_both("edit.rs", b"pub fn edit() {}\n", 0o644);
    pair.write_both("remove.rs", b"pub fn remove() {}\n", 0o644);
    pair.write_both("chmod.sh", b"#!/bin/sh\necho chmod\n", 0o644);
    pair.write_both("old_dir/child.txt", b"old child\n", 0o644);
    let baseline = pair.capture_baseline(TransferScope::default(), &policy.limits);

    // Concurrent host edit on a file the sandbox never touches (`B == S`, `H != B`).
    pair.write_host_file("keep.rs", b"pub fn keep() { /* host edit */ }\n", 0o644);

    pair.write_sandbox_file("edit.rs", b"pub fn edit() { /* sandbox */ }\n", 0o644);
    fs::remove_file(pair.sandbox.join("remove.rs")).unwrap();
    fs::set_permissions(
        pair.sandbox.join("chmod.sh"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    pair.write_sandbox_file("nested/new.rs", b"pub fn nested() {}\n", 0o644);

    let report = pair
        .eval_dir_delta(Some(&baseline), &dir_opts(true), &policy)
        .unwrap();
    assert!(matches!(report.sync_mode, SyncMode::ThreeWay { .. }));
    assert_eq!(report.verdict, Verdict::SemanticReview, "{report:#?}");
    assert!(
        report.operations.iter().all(|op| op.rel_path != "keep.rs"),
        "B == S must be a no-op"
    );
    let plan = plan_of(&report);

    let approvals = ApprovalSet {
        expect_plan_sha256: Some(plan.plan_sha256()),
        approve_semantic: true,
        approved_ops: std::collections::BTreeSet::new(),
        allow_two_way_overwrite: false,
    };
    let summary = apply(&open_root(&pair), &plan, &approvals, false).unwrap();
    assert!(!summary.dry_run);
    assert_eq!(summary.plan_sha256, plan.plan_sha256());
    assert_eq!(summary.rollback, RollbackStatus::NotNeeded);
    assert_eq!(summary.files_deleted, 1);
    assert_eq!(summary.modes_changed, 1);
    assert_eq!(summary.dirs_created, 1);

    let host = &pair.host;
    assert_eq!(
        fs::read(host.join("keep.rs")).unwrap(),
        b"pub fn keep() { /* host edit */ }\n"
    );
    assert_eq!(
        fs::read(host.join("edit.rs")).unwrap(),
        b"pub fn edit() { /* sandbox */ }\n"
    );
    assert!(!exists(&host.join("remove.rs")));
    assert_eq!(mode_of(&host.join("chmod.sh")), 0o755);
    assert_eq!(
        fs::read(host.join("chmod.sh")).unwrap(),
        b"#!/bin/sh\necho chmod\n"
    );
    assert_eq!(
        fs::read(host.join("nested/new.rs")).unwrap(),
        b"pub fn nested() {}\n"
    );
    assert_eq!(mode_of(&host.join("nested/new.rs")), 0o644);
    assert_eq!(mode_of(&host.join("nested")), 0o755);
    assert_eq!(
        fs::read(host.join("old_dir/child.txt")).unwrap(),
        b"old child\n"
    );
    assert!(txn_leftovers(&pair).is_empty());
}

#[test]
fn scenario_f2_real_gnu_tar_prune_and_apply() {
    let pair = WorkspacePair::new();
    let policy = Policy::default();
    pair.write_both("README.md", b"# demo\n", 0o644);
    pair.write_both("src/lib.rs", b"pub fn lib() {}\n", 0o644);
    pair.write_both("src/old.rs", b"pub fn old() {}\n", 0o644);
    pair.write_both("docs/guide.md", b"guide\n", 0o644);
    // Host-only state that must survive pruning: top-level `.git` and an excluded dir.
    pair.write_host_file(".git/HEAD", b"ref: refs/heads/main\n", 0o644);
    pair.write_host_file(".git/config", b"[core]\n\tbare = false\n", 0o644);
    pair.write_host_file("node_modules/pkg/index.js", b"module.exports = 1;\n", 0o644);
    let baseline = pair.capture_baseline(TransferScope::default(), &policy.limits);

    pair.write_sandbox_file("src/lib.rs", b"pub fn lib() { /* sandbox */ }\n", 0o644);
    pair.write_sandbox_file("src/new.rs", b"pub fn new() {}\n", 0o644);
    fs::remove_file(pair.sandbox.join("src/old.rs")).unwrap();
    fs::remove_dir_all(pair.sandbox.join("docs")).unwrap();

    // Exactly what `smolvm-agent` runs inside the guest (ambient `TAR_OPTIONS` cleared so the
    // archive format cannot be altered by the environment running the tests).
    let output = Command::new("tar")
        .env_remove("TAR_OPTIONS")
        .arg("-cf")
        .arg("-")
        .arg("-C")
        .arg(&pair.sandbox)
        .arg(".")
        .output()
        .expect("spawn GNU tar");
    assert!(
        output.status.success(),
        "tar failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let archive = output.stdout;
    assert_eq!(&archive[257..265], b"ustar  \0", "expected GNU tar header");

    let snap = pair.host_snapshot(policy.limits.clone());
    let opts = TarDeltaOptions {
        scope: TransferScope::default(),
        prune_missing_as_deletes: true,
    };
    let cs = from_tar_archive(&archive[..], &snap, Some(&baseline), &opts, &policy.limits)
        .expect("parse GNU tar archive");
    let report = evaluate(&cs, &snap, &policy);
    drop(snap);
    assert!(matches!(report.sync_mode, SyncMode::ThreeWay { .. }));
    // Ordinary source edits, additions, and baseline-backed prunes are positively benign.
    assert_eq!(report.verdict, Verdict::Allow, "{report:#?}");
    let plan = plan_of(&report);
    let paths = action_paths(&plan);
    assert!(
        paths
            .iter()
            .all(|p| !p.starts_with(".git") && !p.starts_with("node_modules")),
        "{paths:?}"
    );

    let summary = apply(&open_root(&pair), &plan, &approve_all(&plan), false).unwrap();
    assert_eq!(summary.rollback, RollbackStatus::NotNeeded);

    let host = &pair.host;
    assert_eq!(
        fs::read(host.join("src/lib.rs")).unwrap(),
        b"pub fn lib() { /* sandbox */ }\n"
    );
    assert_eq!(
        fs::read(host.join("src/new.rs")).unwrap(),
        b"pub fn new() {}\n"
    );
    assert_eq!(mode_of(&host.join("src/new.rs")), 0o644);
    assert!(!exists(&host.join("src/old.rs")));
    assert!(!exists(&host.join("docs/guide.md")));
    assert!(!exists(&host.join("docs")));
    assert_eq!(fs::read(host.join("README.md")).unwrap(), b"# demo\n");
    assert_eq!(
        fs::read(host.join(".git/HEAD")).unwrap(),
        b"ref: refs/heads/main\n"
    );
    assert_eq!(
        fs::read(host.join(".git/config")).unwrap(),
        b"[core]\n\tbare = false\n"
    );
    assert_eq!(
        fs::read(host.join("node_modules/pkg/index.js")).unwrap(),
        b"module.exports = 1;\n"
    );
    assert!(txn_leftovers(&pair).is_empty());
}

#[test]
fn scenario_f3_replace_dir_and_rename_e2e() {
    let pair = WorkspacePair::new();
    let policy = Policy::default();
    pair.write_host_file("rep/a.txt", b"a\n", 0o644);
    pair.write_host_file("rep/sub/b.txt", b"b\n", 0o644);
    pair.write_host_file("rep/sub/deeper/c.txt", b"c\n", 0o755);
    pair.write_host_file("mv_from.txt", b"move me\n", 0o644);
    pair.write_host_file("untouched.txt", b"stay\n", 0o644);

    let ops = vec![
        DeltaOp::ReplaceDir {
            rel_path: RawPath::from("rep"),
            expected: BaseExpectation::MustBeDir,
        },
        upsert(
            "rep/fresh.txt",
            b"fresh\n",
            0o644,
            BaseExpectation::MustNotExist,
        ),
        DeltaOp::Rename {
            from: RawPath::from("mv_from.txt"),
            to: RawPath::from("mv_to.txt"),
            expected_from: host_file_exp(&pair, "mv_from.txt"),
            expected_to: BaseExpectation::MustNotExist,
        },
    ];
    let rep_mode = mode_of(&pair.host.join("rep"));
    let report = eval_host_manual(&pair, three_way(), ops, &policy);
    let plan = plan_of(&report);
    let summary = apply(&open_root(&pair), &plan, &approve_all(&plan), false).unwrap();
    assert_eq!(summary.renames_applied, 1);
    assert_eq!(summary.files_deleted, 3);
    assert_eq!(summary.dirs_deleted, 2);

    let file = |mode: u32, bytes: &[u8]| Node::File {
        mode,
        bytes: bytes.to_vec(),
    };
    let expected: BTreeMap<String, Node> = [
        ("mv_to.txt", file(0o644, b"move me\n")),
        // `ReplaceDir` with `MustBeDir` keeps the directory itself (and its permission bits).
        ("rep", Node::Dir { mode: rep_mode }),
        ("rep/fresh.txt", file(0o644, b"fresh\n")),
        ("untouched.txt", file(0o644, b"stay\n")),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect();
    assert_eq!(snapshot_tree(&pair.host), expected);
    assert!(txn_leftovers(&pair).is_empty());
}

#[test]
fn scenario_f4_two_way_delete_forbidden_in_apply() {
    let pair = WorkspacePair::new();
    let policy = Policy::default();
    pair.write_host_file("doomed.txt", b"keep me\n", 0o644);
    let ops = vec![DeltaOp::Delete {
        rel_path: RawPath::from("doomed.txt"),
        expected: host_file_exp(&pair, "doomed.txt"),
    }];
    let report = eval_host_manual(&pair, SyncMode::TwoWayNoBaseline, ops, &policy);
    assert_eq!(report.sync_mode, SyncMode::TwoWayNoBaseline);
    let plan = plan_of(&report);
    let before = snapshot_tree(&pair.host);

    for dry_run in [false, true] {
        let err = apply(&open_root(&pair), &plan, &approve_all(&plan), dry_run).unwrap_err();
        assert!(
            matches!(err, ApplyError::Gate(GateError::BaselineRequired(_))),
            "{err:?}"
        );
    }
    assert_eq!(snapshot_tree(&pair.host), before);
    assert!(txn_leftovers(&pair).is_empty());
}

// ------------------------------------------------------------------------------------------------
// (g) Approval matrix, digest pinning, HostRefManifest binding, dry-run
// ------------------------------------------------------------------------------------------------

fn quarantine_ops() -> Vec<DeltaOp> {
    vec![upsert(
        ".github/workflows/ci.yml",
        b"on: push\njobs: {}\n",
        0o644,
        BaseExpectation::MustNotExist,
    )]
}

#[test]
fn scenario_g_approval_matrix_and_digest_pinning() {
    let policy = Policy::default();
    g_semantic_review_requires_approval(&policy);
    g_quarantine_pin_matrix(&policy);
    g_quarantine_host_policy_pin();
    g_error_verdict_never_approvable(&policy);
    g_host_ref_manifest_invalidates_stale_plan_pin(&policy);
    g_dry_run_leaves_host_untouched(&policy);
}

fn g_semantic_review_requires_approval(policy: &Policy) {
    let pair = WorkspacePair::new();
    pair.write_host_file("run.sh", b"#!/bin/sh\necho hi\n", 0o644);
    let ops = vec![DeltaOp::ModeChange {
        rel_path: RawPath::from("run.sh"),
        old_mode: 0o644,
        new_mode: 0o755,
        expected: host_file_exp(&pair, "run.sh"),
    }];
    let report = eval_host_manual(&pair, three_way(), ops, policy);
    assert_eq!(report.verdict, Verdict::SemanticReview, "{report:#?}");
    let plan = plan_of(&report);
    let err = apply(&open_root(&pair), &plan, &ApprovalSet::default(), false).unwrap_err();
    assert!(
        matches!(err, ApplyError::SemanticApprovalRequired { .. }),
        "{err:?}"
    );
    assert_eq!(mode_of(&pair.host.join("run.sh")), 0o644);
    assert!(txn_leftovers(&pair).is_empty());
}

fn g_quarantine_pin_matrix(policy: &Policy) {
    let pair = WorkspacePair::new();
    let report = eval_host_manual(&pair, three_way(), quarantine_ops(), policy);
    assert_eq!(report.verdict, Verdict::Quarantine, "{report:#?}");
    let plan = plan_of(&report);
    let plan_sha = plan.plan_sha256();
    let digest = plan.op_summaries()[0].op_digest;
    let root = open_root(&pair);

    // `--approve-semantic` + `--expect-plan` never approves Quarantine.
    let semantic_only = ApprovalSet {
        expect_plan_sha256: Some(plan_sha),
        approve_semantic: true,
        approved_ops: std::collections::BTreeSet::new(),
        allow_two_way_overwrite: false,
    };
    let err = apply(&root, &plan, &semantic_only, false).unwrap_err();
    assert!(
        matches!(err, ApplyError::ApprovalRequired { ref op_digest, .. }
            if *op_digest == encode_hex(&digest)),
        "{err:?}"
    );

    // Exact `op_digest` without `--expect-plan`.
    let pin_without_plan = ApprovalSet {
        expect_plan_sha256: None,
        approve_semantic: false,
        approved_ops: [digest].into_iter().collect(),
        allow_two_way_overwrite: false,
    };
    let err = apply(&root, &plan, &pin_without_plan, false).unwrap_err();
    assert!(matches!(err, ApplyError::PlanDigestRequired), "{err:?}");

    // Exact `op_digest` with a wrong `--expect-plan`.
    let wrong_plan = ApprovalSet {
        expect_plan_sha256: Some([0xAB; 32]),
        approve_semantic: false,
        approved_ops: [digest].into_iter().collect(),
        allow_two_way_overwrite: false,
    };
    let err = apply(&root, &plan, &wrong_plan, false).unwrap_err();
    assert!(
        matches!(err, ApplyError::PlanDigestMismatch { ref expected, ref actual }
            if *expected == encode_hex(&[0xAB; 32]) && *actual == encode_hex(&plan_sha)),
        "{err:?}"
    );

    // Unmatched `op_digest` with a valid `--expect-plan`.
    let unknown_pin = ApprovalSet {
        expect_plan_sha256: Some(plan_sha),
        approve_semantic: false,
        approved_ops: [[0xEE; 32]].into_iter().collect(),
        allow_two_way_overwrite: false,
    };
    let err = apply(&root, &plan, &unknown_pin, false).unwrap_err();
    assert!(
        matches!(err, ApplyError::UnknownApprovalPin { ref op_digest }
            if *op_digest == encode_hex(&[0xEE; 32])),
        "{err:?}"
    );
    assert!(
        !exists(&pair.host.join(".github")),
        "rejected approvals must not touch the host"
    );
    assert!(txn_leftovers(&pair).is_empty());

    // Exact `op_digest` + exact `plan_sha256`.
    let exact = ApprovalSet {
        expect_plan_sha256: Some(plan_sha),
        approve_semantic: false,
        approved_ops: [digest].into_iter().collect(),
        allow_two_way_overwrite: false,
    };
    let summary = apply(&root, &plan, &exact, false).unwrap();
    assert_eq!(summary.plan_sha256, plan_sha);
    assert_eq!(
        fs::read(pair.host.join(".github/workflows/ci.yml")).unwrap(),
        b"on: push\njobs: {}\n"
    );
    assert_eq!(mode_of(&pair.host.join(".github/workflows/ci.yml")), 0o644);
    assert!(txn_leftovers(&pair).is_empty());
}

fn g_quarantine_host_policy_pin() {
    let pair = WorkspacePair::new();
    let first = eval_host_manual(&pair, three_way(), quarantine_ops(), &Policy::default());
    let digest = first.operations[0].op_digest;
    let mut pinned_policy = Policy::default();
    pinned_policy.approved_pins.push(PolicyPin {
        op_digest: digest,
        reason: Some("reviewed CI workflow".to_owned()),
    });
    let report = eval_host_manual(&pair, three_way(), quarantine_ops(), &pinned_policy);
    let plan = plan_of(&report);
    assert!(plan.policy_approved_ops().contains(&digest));
    apply(&open_root(&pair), &plan, &ApprovalSet::default(), false).unwrap();
    assert!(exists(&pair.host.join(".github/workflows/ci.yml")));
    assert!(txn_leftovers(&pair).is_empty());
}

fn g_error_verdict_never_approvable(policy: &Policy) {
    let pair = WorkspacePair::new();
    let escape = eval_host_manual(
        &pair,
        three_way(),
        vec![DeltaOp::Symlink {
            rel_path: RawPath::from("escape"),
            target: b"../../etc".to_vec(),
            expected: BaseExpectation::MustNotExist,
        }],
        policy,
    );
    assert_eq!(escape.verdict, Verdict::Error, "{escape:#?}");
    assert!(escape.plan().is_none());

    let tagged = "Be helpful.\u{E0041}\u{E0042}\n";
    let agents = eval_host_manual(
        &pair,
        three_way(),
        vec![upsert(
            "AGENTS.md",
            tagged.as_bytes(),
            0o644,
            BaseExpectation::MustNotExist,
        )],
        policy,
    );
    assert_eq!(agents.verdict, Verdict::Error, "{agents:#?}");
    assert!(agents.plan().is_none());
}

fn g_host_ref_manifest_invalidates_stale_plan_pin(policy: &Policy) {
    let pair = WorkspacePair::new();
    pair.write_host_file(
        "package.json",
        br#"{"name":"demo","version":"1.0.0","scripts":{"postinstall":"node scripts/setup.js"}}"#,
        0o644,
    );
    pair.write_host_file("scripts/setup.js", b"console.log('setup');\n", 0o644);
    let ops = || {
        vec![upsert(
            "scripts/setup.js",
            b"console.log('changed setup');\n",
            0o644,
            host_file_exp(&pair, "scripts/setup.js"),
        )]
    };
    let report_1 = eval_host_manual(&pair, three_way(), ops(), policy);
    assert_eq!(report_1.verdict, Verdict::Quarantine, "{report_1:#?}");
    assert!(
        report_1
            .host_ref_manifests
            .iter()
            .any(|m| m.rel_path.as_str() == "package.json"
                && m.kind == HostManifestKind::PackageJson
                && m.parse_ok),
        "{:?}",
        report_1.host_ref_manifests
    );
    let plan_1 = plan_of(&report_1);
    let plan_sha256_1 = plan_1.plan_sha256();

    // An unrelated host manifest edit (version bump) must change the plan digest.
    pair.write_host_file(
        "package.json",
        br#"{"name":"demo","version":"1.0.1","scripts":{"postinstall":"node scripts/setup.js"}}"#,
        0o644,
    );
    let report_2 = eval_host_manual(&pair, three_way(), ops(), policy);
    let plan_2 = plan_of(&report_2);
    let plan_sha256_2 = plan_2.plan_sha256();
    assert_ne!(plan_sha256_1, plan_sha256_2);

    let stale = ApprovalSet {
        expect_plan_sha256: Some(plan_sha256_1),
        approve_semantic: false,
        approved_ops: plan_2.op_summaries().iter().map(|o| o.op_digest).collect(),
        allow_two_way_overwrite: false,
    };
    let err = apply(&open_root(&pair), &plan_2, &stale, false).unwrap_err();
    assert!(
        matches!(err, ApplyError::PlanDigestMismatch { ref expected, .. }
            if *expected == encode_hex(&plan_sha256_1)),
        "{err:?}"
    );
    assert_eq!(
        fs::read(pair.host.join("scripts/setup.js")).unwrap(),
        b"console.log('setup');\n"
    );

    let fresh = ApprovalSet {
        expect_plan_sha256: Some(plan_sha256_2),
        ..stale
    };
    apply(&open_root(&pair), &plan_2, &fresh, false).unwrap();
    assert_eq!(
        fs::read(pair.host.join("scripts/setup.js")).unwrap(),
        b"console.log('changed setup');\n"
    );
    assert!(txn_leftovers(&pair).is_empty());
}

fn g_dry_run_leaves_host_untouched(policy: &Policy) {
    let pair = WorkspacePair::new();
    pair.write_host_file("a.txt", b"orig\n", 0o644);
    let ops = vec![
        upsert("a.txt", b"new\n", 0o644, host_file_exp(&pair, "a.txt")),
        upsert("d/b.txt", b"b\n", 0o644, BaseExpectation::MustNotExist),
    ];
    let plan = plan_of(&eval_host_manual(&pair, three_way(), ops, policy));
    let before = snapshot_tree(&pair.host);

    let setup_calls = Arc::new(AtomicUsize::new(0));
    let mutation_hook_calls = Arc::new(AtomicUsize::new(0));
    let (setup, phase1, phase2) = (
        Arc::clone(&setup_calls),
        Arc::clone(&mutation_hook_calls),
        Arc::clone(&mutation_hook_calls),
    );
    let hooks = Hooks {
        setup: Some(Box::new(move || {
            setup.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })),
        phase1: Some(Box::new(move || {
            phase1.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })),
        before: Some(Box::new(move |_, _| {
            phase2.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })),
        ..Hooks::default()
    };
    let summary =
        apply_with_hooks(&open_root(&pair), &plan, &approve_all(&plan), true, &hooks).unwrap();
    assert!(summary.dry_run);
    assert_eq!(summary.plan_sha256, plan.plan_sha256());
    assert_eq!(summary.files_written, 2);
    assert_eq!(summary.dirs_created, 1);
    assert_eq!(setup_calls.load(Ordering::SeqCst), 1);
    assert_eq!(mutation_hook_calls.load(Ordering::SeqCst), 0);
    assert_eq!(snapshot_tree(&pair.host), before);
    assert!(txn_leftovers(&pair).is_empty());

    // Dry-run still runs Phase 1 against the live host.
    pair.write_host_file("a.txt", b"drifted\n", 0o644);
    let err = apply(&open_root(&pair), &plan, &approve_all(&plan), true).unwrap_err();
    assert!(matches!(err, ApplyError::BaseDrift { .. }), "{err:?}");
    assert_eq!(fs::read(pair.host.join("a.txt")).unwrap(), b"drifted\n");
    assert!(!exists(&pair.host.join("d")));
    assert!(txn_leftovers(&pair).is_empty());
}

// ------------------------------------------------------------------------------------------------
// (h) Regression tests: hard links, ReplaceDir preconditions, live context revalidation,
//     post-backup re-verification, rollback safety, and two-way destructive actions
// ------------------------------------------------------------------------------------------------

/// Evaluates a `0o644 -> 0o755` mode change on host `script.sh` (plus an optional new file that
/// is written before it), returning the sealed plan.
fn mode_change_plan(pair: &WorkspacePair, with_leading_write: bool) -> ApplyPlan {
    let mut ops = Vec::new();
    if with_leading_write {
        ops.push(upsert(
            "a_first.txt",
            b"written before the mode change\n",
            0o644,
            BaseExpectation::MustNotExist,
        ));
    }
    ops.push(DeltaOp::ModeChange {
        rel_path: RawPath::from("script.sh"),
        old_mode: 0o644,
        new_mode: 0o755,
        expected: host_file_exp(pair, "script.sh"),
    });
    let report = eval_host_manual(pair, three_way(), ops, &Policy::default());
    assert_eq!(report.verdict, Verdict::SemanticReview, "{report:#?}");
    plan_of(&report)
}

/// Index of the first planned action whose primary path is `rel`.
fn action_index(plan: &ApplyPlan, rel: &str) -> usize {
    action_paths(plan)
        .iter()
        .position(|p| p == rel)
        .unwrap_or_else(|| panic!("no planned action for {rel}: {:?}", action_paths(plan)))
}

#[test]
fn regression_c1_host_hardlink_blocks_set_mode() {
    // A hard link that exists by the time `apply` runs: `fchmod` would act on the shared inode
    // and silently change the out-of-root alias as well. Phase 1 must refuse.
    let pair = WorkspacePair::new();
    pair.write_host_file("script.sh", b"#!/bin/sh\necho hi\n", 0o644);
    let outside = pair.root.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let linked = outside.join("linked.sh");
    let plan = mode_change_plan(&pair, false);
    fs::hard_link(pair.host.join("script.sh"), &linked).unwrap();

    for dry_run in [true, false] {
        let err = apply(&open_root(&pair), &plan, &approve_all(&plan), dry_run).unwrap_err();
        assert!(
            matches!(err, ApplyError::BaseDrift { ref rel_path, .. } if rel_path == "script.sh"),
            "dry_run={dry_run}: {err:?}"
        );
    }
    assert_eq!(mode_of(&linked), 0o644, "out-of-root alias was chmodded");
    assert_eq!(mode_of(&pair.host.join("script.sh")), 0o644);
    assert!(txn_leftovers(&pair).is_empty());

    // Removing the alias restores the single-link precondition: the same sealed plan applies.
    fs::remove_file(&linked).unwrap();
    apply(&open_root(&pair), &plan, &approve_all(&plan), false).unwrap();
    assert_eq!(mode_of(&pair.host.join("script.sh")), 0o755);
    assert!(txn_leftovers(&pair).is_empty());

    // A hard link created mid-Phase-2 (before the action, or after its backup step) is caught
    // by the Phase-2 re-verification; the earlier write is rolled back.
    for after_backup in [false, true] {
        let pair = WorkspacePair::new();
        pair.write_host_file("script.sh", b"#!/bin/sh\necho hi\n", 0o644);
        let linked = pair.root.path().join("outside/linked.sh");
        fs::create_dir_all(linked.parent().unwrap()).unwrap();
        let plan = mode_change_plan(&pair, true);
        let target = action_index(&plan, "script.sh");
        assert_eq!(action_index(&plan, "a_first.txt"), 0);
        assert_eq!(target, 1);

        let (src, dst) = (pair.host.join("script.sh"), linked.clone());
        let link_once: ActionHook = Box::new(move |idx, _| {
            if idx == target {
                fs::hard_link(&src, &dst).unwrap();
            }
            Ok(())
        });
        let hooks = if after_backup {
            Hooks {
                backup: Some(link_once),
                ..Hooks::default()
            }
        } else {
            Hooks {
                before: Some(link_once),
                ..Hooks::default()
            }
        };
        let err = apply_with_hooks(&open_root(&pair), &plan, &approve_all(&plan), false, &hooks)
            .unwrap_err();
        let (idx, cause, rollback) = expect_phase2(err);
        assert_eq!(idx, target, "after_backup={after_backup}");
        assert!(
            matches!(cause, ApplyError::BaseDrift { ref rel_path, .. } if rel_path == "script.sh"),
            "after_backup={after_backup}: {cause:?}"
        );
        assert_eq!(rollback, RollbackStatus::Succeeded { restored_count: 1 });
        assert_eq!(mode_of(&linked), 0o644, "after_backup={after_backup}");
        assert_eq!(mode_of(&pair.host.join("script.sh")), 0o644);
        assert!(!exists(&pair.host.join("a_first.txt")));
        assert!(txn_leftovers(&pair).is_empty());
    }
}

#[test]
fn regression_c3_replace_dir_precondition_enforced() {
    let pair = WorkspacePair::new();
    pair.write_host_file("cfg/settings.txt", b"keep\n", 0o644);
    pair.write_host_file("cfg/nested/deep.txt", b"deep\n", 0o644);
    let before = snapshot_tree(&pair.host);

    // `MustNotExist` on an existing host directory: the declared pre-state is false, so the
    // implied subtree deletion must never become an approvable plan.
    let ops = vec![
        DeltaOp::ReplaceDir {
            rel_path: RawPath::from("cfg"),
            expected: BaseExpectation::MustNotExist,
        },
        upsert(
            "cfg/fresh.txt",
            b"fresh\n",
            0o644,
            BaseExpectation::MustNotExist,
        ),
    ];
    let report = eval_host_manual(&pair, three_way(), ops, &Policy::default());
    assert_eq!(report.verdict, Verdict::Error, "{report:#?}");
    assert!(report.plan().is_none());
    let replace_op = report
        .operations
        .iter()
        .find(|op| op.rel_path == "cfg")
        .expect("operation for cfg");
    assert_eq!(replace_op.verdict, Verdict::Error, "{replace_op:#?}");
    assert!(!replace_op.approvable);
    assert_eq!(snapshot_tree(&pair.host), before);
    assert!(txn_leftovers(&pair).is_empty());
}

#[test]
fn regression_c4_live_host_manifest_drift_blocked_without_reeval() {
    // (1) A host `package.json` that appears after evaluation would turn the new file into a
    // lifecycle hook target. The already-sealed plan must not be applied without re-evaluation.
    let pair = WorkspacePair::new();
    let policy = Policy::default();
    let ops = || {
        vec![upsert(
            "scripts/setup.js",
            b"console.log('setup');\n",
            0o644,
            BaseExpectation::MustNotExist,
        )]
    };
    let report = eval_host_manual(&pair, three_way(), ops(), &policy);
    assert_eq!(report.verdict, Verdict::Allow, "{report:#?}");
    let plan = plan_of(&report);
    assert!(
        plan.checked_absent_manifests()
            .iter()
            .any(|p| p.as_str() == "package.json"),
        "{:?}",
        plan.checked_absent_manifests()
    );

    pair.write_host_file(
        "package.json",
        br#"{"name":"demo","version":"1.0.0","scripts":{"postinstall":"node scripts/setup.js"}}"#,
        0o644,
    );
    for dry_run in [true, false] {
        let err = apply(&open_root(&pair), &plan, &ApprovalSet::default(), dry_run).unwrap_err();
        assert!(
            matches!(err, ApplyError::BaseDrift { ref rel_path, .. } if rel_path == "package.json"),
            "dry_run={dry_run}: {err:?}"
        );
    }
    assert!(!exists(&pair.host.join("scripts/setup.js")));
    assert!(!exists(&pair.host.join("scripts")));
    assert!(txn_leftovers(&pair).is_empty());
    // A fresh evaluation sees the host reference and quarantines the same operation.
    let reeval = eval_host_manual(&pair, three_way(), ops(), &policy);
    assert_eq!(reeval.verdict, Verdict::Quarantine, "{reeval:#?}");
    assert_ne!(reeval.plan_sha256, plan.plan_sha256());

    // (2) A plan evaluated on root A is never applicable to a different root B, even when B
    // holds byte-identical content.
    let pair_a = WorkspacePair::new();
    let pair_b = WorkspacePair::new();
    for p in [&pair_a, &pair_b] {
        p.write_host_file("README.md", b"# same\n", 0o644);
    }
    let plan_a = plan_of(&eval_host_manual(
        &pair_a,
        three_way(),
        vec![upsert(
            "new.txt",
            b"new\n",
            0o644,
            BaseExpectation::MustNotExist,
        )],
        &policy,
    ));
    let b_before = snapshot_tree(&pair_b.host);
    for dry_run in [true, false] {
        let err = apply(
            &open_root(&pair_b),
            &plan_a,
            &ApprovalSet::default(),
            dry_run,
        )
        .unwrap_err();
        assert!(
            matches!(err, ApplyError::RootIdentityChanged),
            "dry_run={dry_run}: {err:?}"
        );
    }
    assert_eq!(snapshot_tree(&pair_b.host), b_before);
    assert!(txn_leftovers(&pair_b).is_empty());
    apply(&open_root(&pair_a), &plan_a, &ApprovalSet::default(), false).unwrap();
    assert_eq!(fs::read(pair_a.host.join("new.txt")).unwrap(), b"new\n");
}

#[test]
fn regression_c5_post_backup_reverify_catches_concurrent_edit() {
    let policy = Policy::default();

    // (1) Overwrite: a concurrent edit to `b.txt` lands after its backup was taken.
    let pair = WorkspacePair::new();
    pair.write_both("a.txt", b"alpha original\n", 0o644);
    pair.write_both("b.txt", b"bravo original\n", 0o644);
    let baseline = pair.capture_baseline(TransferScope::default(), &policy.limits);
    pair.write_sandbox_file("a.txt", b"alpha from sandbox\n", 0o644);
    pair.write_sandbox_file("b.txt", b"bravo from sandbox\n", 0o644);
    let report = pair
        .eval_dir_delta(Some(&baseline), &dir_opts(false), &policy)
        .unwrap();
    assert_eq!(report.verdict, Verdict::Allow, "{report:#?}");
    let plan = plan_of(&report);
    assert_eq!(action_paths(&plan), ["a.txt", "b.txt"]);

    let b_host = pair.host.join("b.txt");
    let (racer, trigger) = Racer::spawn(move || {
        fs::write(&b_host, b"bravo concurrent host edit\n").unwrap();
    });
    let hooks = Hooks {
        backup: Some(Box::new(move |idx, _| {
            if idx == 1 {
                trigger.fire();
            }
            Ok(())
        })),
        ..Hooks::default()
    };
    let err =
        apply_with_hooks(&open_root(&pair), &plan, &approve_all(&plan), false, &hooks).unwrap_err();
    racer.finish();
    let (idx, cause, rollback) = expect_phase2(err);
    assert_eq!(idx, 1);
    assert!(
        matches!(cause, ApplyError::BaseDrift { ref rel_path, .. } if rel_path == "b.txt"),
        "{cause:?}"
    );
    assert_eq!(rollback, RollbackStatus::Succeeded { restored_count: 1 });
    assert_eq!(
        fs::read(pair.host.join("a.txt")).unwrap(),
        b"alpha original\n"
    );
    assert_eq!(
        fs::read(pair.host.join("b.txt")).unwrap(),
        b"bravo concurrent host edit\n"
    );
    assert!(txn_leftovers(&pair).is_empty());

    // (2) Delete: a concurrent edit to `victim.txt` lands after its backup was taken.
    let pair = WorkspacePair::new();
    pair.write_both("victim.txt", b"victim original\n", 0o644);
    let baseline = pair.capture_baseline(TransferScope::default(), &policy.limits);
    fs::remove_file(pair.sandbox.join("victim.txt")).unwrap();
    let report = pair
        .eval_dir_delta(Some(&baseline), &dir_opts(true), &policy)
        .unwrap();
    let plan = plan_of(&report);
    assert_eq!(action_paths(&plan), ["victim.txt"]);
    assert!(matches!(
        plan.actions()[0].kind,
        PlannedActionKind::DeleteFile { .. }
    ));

    let victim = pair.host.join("victim.txt");
    let (racer, trigger) = Racer::spawn(move || {
        fs::write(&victim, b"victim concurrent host edit\n").unwrap();
    });
    let hooks = Hooks {
        backup: Some(Box::new(move |idx, _| {
            if idx == 0 {
                trigger.fire();
            }
            Ok(())
        })),
        ..Hooks::default()
    };
    let err =
        apply_with_hooks(&open_root(&pair), &plan, &approve_all(&plan), false, &hooks).unwrap_err();
    racer.finish();
    let (idx, cause, rollback) = expect_phase2(err);
    assert_eq!(idx, 0);
    assert!(
        matches!(cause, ApplyError::BaseDrift { ref rel_path, .. } if rel_path == "victim.txt"),
        "{cause:?}"
    );
    assert_eq!(rollback, RollbackStatus::Succeeded { restored_count: 0 });
    assert_eq!(
        fs::read(pair.host.join("victim.txt")).unwrap(),
        b"victim concurrent host edit\n"
    );
    assert!(txn_leftovers(&pair).is_empty());
}

#[test]
fn regression_m7_rollback_preserves_concurrent_mode_edit() {
    let pair = WorkspacePair::new();
    pair.write_host_file("a.txt", b"alpha original\n", 0o644);
    let ops = vec![
        upsert(
            "a.txt",
            b"alpha new\n",
            0o644,
            host_file_exp(&pair, "a.txt"),
        ),
        upsert("c.txt", b"charlie\n", 0o644, BaseExpectation::MustNotExist),
    ];
    let plan = plan_of(&eval_host_manual(
        &pair,
        three_way(),
        ops,
        &Policy::default(),
    ));
    assert_eq!(action_paths(&plan), ["a.txt", "c.txt"]);

    let a_host = pair.host.join("a.txt");
    let hooks = Hooks {
        backup: Some(io_fault_at(1, "injected phase-2 I/O fault")),
        rollback: Some(Box::new(move |idx| {
            if idx == 0 {
                // A concurrent mode-only edit to the freshly written file.
                fs::set_permissions(&a_host, fs::Permissions::from_mode(0o755)).unwrap();
            }
            Ok(())
        })),
        ..Hooks::default()
    };
    let err =
        apply_with_hooks(&open_root(&pair), &plan, &approve_all(&plan), false, &hooks).unwrap_err();
    let (idx, cause, rollback) = expect_phase2(err);
    assert_eq!(idx, 1);
    assert!(matches!(cause, ApplyError::Io { .. }), "{cause:?}");
    let RollbackStatus::PartialFailure {
        restored_count,
        failed,
        backup_dir_preserved,
    } = rollback
    else {
        panic!("expected partial rollback failure, got {rollback:?}");
    };
    assert_eq!(restored_count, 0);
    assert_eq!(failed.len(), 1, "{failed:?}");
    assert_eq!(failed[0].rel_path, "a.txt");

    // The mode-modified file is left alone; the original bytes survive in the private backup.
    assert_eq!(fs::read(pair.host.join("a.txt")).unwrap(), b"alpha new\n");
    assert_eq!(mode_of(&pair.host.join("a.txt")), 0o755);
    assert!(!exists(&pair.host.join("c.txt")));
    assert!(backup_dir_preserved.is_dir());
    assert_eq!(mode_of(&backup_dir_preserved), 0o700);
    let backed_up: Vec<Vec<u8>> = fs::read_dir(&backup_dir_preserved)
        .unwrap()
        .map(|e| fs::read(e.unwrap().path()).unwrap())
        .collect();
    assert!(
        backed_up.iter().any(|b| b == b"alpha original\n"),
        "backup directory lacks the original bytes of a.txt"
    );
    assert_eq!(txn_leftovers(&pair), vec![backup_dir_preserved]);
}

#[test]
fn regression_m9_two_way_rename_forbidden() {
    let pair = WorkspacePair::new();
    pair.write_host_file("mv_from.txt", b"move me\n", 0o644);
    let ops = vec![DeltaOp::Rename {
        from: RawPath::from("mv_from.txt"),
        to: RawPath::from("mv_to.txt"),
        expected_from: host_file_exp(&pair, "mv_from.txt"),
        expected_to: BaseExpectation::MustNotExist,
    }];
    let report = eval_host_manual(&pair, SyncMode::TwoWayNoBaseline, ops, &Policy::default());
    assert_eq!(report.sync_mode, SyncMode::TwoWayNoBaseline);
    let plan = plan_of(&report);
    assert!(
        plan.actions()
            .iter()
            .any(|a| matches!(a.kind, PlannedActionKind::Rename { .. })),
        "{:?}",
        plan.actions()
    );
    let before = snapshot_tree(&pair.host);
    for dry_run in [true, false] {
        let err = apply(&open_root(&pair), &plan, &approve_all(&plan), dry_run).unwrap_err();
        assert!(
            matches!(err, ApplyError::Gate(GateError::BaselineRequired(_))),
            "dry_run={dry_run}: {err:?}"
        );
    }
    assert_eq!(snapshot_tree(&pair.host), before);
    assert!(txn_leftovers(&pair).is_empty());
}

/// Asserts `err` is a `BaseDrift` reported on `rel`.
fn assert_drift_at(err: &ApplyError, rel: &str, context: &str) {
    assert!(
        matches!(err, ApplyError::BaseDrift { rel_path, .. } if rel_path == rel),
        "{context}: {err:?}"
    );
}

#[test]
fn regression_c4_host_policy_revocation_and_creation_blocked() {
    let limits = Limits::default();
    let policy_rel = RelPath::parse_str(".patchseal.toml", &limits).unwrap();

    // (1) In-workspace `.patchseal.toml` carrying an `[[approved_pins]]` entry: once the
    // sealed plan exists, editing or deleting the policy revokes the approval context.
    let pair = WorkspacePair::new();
    let digest = eval_host_manual(&pair, three_way(), quarantine_ops(), &Policy::default())
        .operations[0]
        .op_digest;
    let policy_text = format!(
        "schema_version = 1\n\n[[approved_pins]]\nop_digest = \"{}\"\nreason = \"reviewed CI\"\n",
        encode_hex(&digest)
    );
    pair.write_host_file(".patchseal.toml", policy_text.as_bytes(), 0o644);
    let host_policy = load_from_host(
        &SafeDir::open_root(&pair.host).unwrap(),
        &policy_rel,
        &limits,
    )
    .unwrap();
    assert_eq!(
        host_policy.policy_file_sha256,
        Some(sha256_bytes(policy_text.as_bytes()))
    );
    let plan = plan_of(&eval_host_manual(
        &pair,
        three_way(),
        quarantine_ops(),
        &host_policy,
    ));
    assert!(plan.policy_approved_ops().contains(&digest));
    assert_eq!(
        plan.active_policy_rel_path().map(RelPath::as_str),
        Some(".patchseal.toml")
    );
    // Unchanged policy: the pin alone authorizes the quarantined write (dry run).
    apply(&open_root(&pair), &plan, &ApprovalSet::default(), true).unwrap();

    pair.write_host_file(".patchseal.toml", b"schema_version = 1\n", 0o644);
    for dry_run in [true, false] {
        let err = apply(&open_root(&pair), &plan, &ApprovalSet::default(), dry_run).unwrap_err();
        assert_drift_at(
            &err,
            ".patchseal.toml",
            &format!("edited, dry_run={dry_run}"),
        );
    }
    fs::remove_file(pair.host.join(".patchseal.toml")).unwrap();
    let err = apply(&open_root(&pair), &plan, &ApprovalSet::default(), false).unwrap_err();
    assert_drift_at(&err, ".patchseal.toml", "deleted");
    assert!(!exists(&pair.host.join(".github")));
    assert!(snapshot_tree(&pair.host).is_empty());
    assert!(txn_leftovers(&pair).is_empty());

    // (2) External trusted `--policy` file outside the host root: modifying or deleting it
    // after evaluation blocks the sealed plan.
    let pair = WorkspacePair::new();
    let external = pair.root.path().join("trusted-policy.toml");
    fs::write(&external, b"schema_version = 1\n").unwrap();
    let ext_policy = load_from_trusted_path(&external, None, &limits).unwrap();
    assert!(ext_policy.external_policy_path.is_some());
    let new_file = || {
        vec![upsert(
            "new.txt",
            b"new\n",
            0o644,
            BaseExpectation::MustNotExist,
        )]
    };
    let plan = plan_of(&eval_host_manual(
        &pair,
        three_way(),
        new_file(),
        &ext_policy,
    ));
    assert!(plan.external_policy_path().is_some());
    apply(&open_root(&pair), &plan, &ApprovalSet::default(), true).unwrap();
    fs::write(
        &external,
        b"schema_version = 1\n\n[rules]\nallow_exec_paths = [\"bin/x\"]\n",
    )
    .unwrap();
    for dry_run in [true, false] {
        let err = apply(&open_root(&pair), &plan, &ApprovalSet::default(), dry_run).unwrap_err();
        assert!(
            matches!(err, ApplyError::BaseDrift { ref detail, .. }
                if detail.contains("external policy file")),
            "external edited, dry_run={dry_run}: {err:?}"
        );
    }
    fs::remove_file(&external).unwrap();
    let err = apply(&open_root(&pair), &plan, &ApprovalSet::default(), false).unwrap_err();
    assert!(matches!(err, ApplyError::BaseDrift { .. }), "{err:?}");
    assert!(!exists(&pair.host.join("new.txt")));
    assert!(txn_leftovers(&pair).is_empty());

    // (3) Default policy evaluated with no host `.patchseal.toml`: a policy file appearing
    // afterwards blocks the sealed plan until it is removed again.
    let pair = WorkspacePair::new();
    let plan = plan_of(&eval_host_manual(
        &pair,
        three_way(),
        new_file(),
        &Policy::default(),
    ));
    assert_eq!(plan.policy_file_sha256(), None);
    pair.write_host_file(".patchseal.toml", b"schema_version = 1\n", 0o644);
    for dry_run in [true, false] {
        let err = apply(&open_root(&pair), &plan, &ApprovalSet::default(), dry_run).unwrap_err();
        assert_drift_at(
            &err,
            ".patchseal.toml",
            &format!("created, dry_run={dry_run}"),
        );
    }
    assert!(!exists(&pair.host.join("new.txt")));
    fs::remove_file(pair.host.join(".patchseal.toml")).unwrap();
    apply(&open_root(&pair), &plan, &ApprovalSet::default(), false).unwrap();
    assert_eq!(fs::read(pair.host.join("new.txt")).unwrap(), b"new\n");
    assert!(txn_leftovers(&pair).is_empty());
}

#[test]
fn regression_c4_dir_shaped_manifest_replaced_by_file_blocked() {
    let pair = WorkspacePair::new();
    fs::create_dir_all(pair.host.join("package.json")).unwrap();
    let ops = || {
        vec![upsert(
            "scripts/setup.js",
            b"console.log('setup');\n",
            0o644,
            BaseExpectation::MustNotExist,
        )]
    };
    let report = eval_host_manual(&pair, three_way(), ops(), &Policy::default());
    assert_eq!(report.verdict, Verdict::Allow, "{report:#?}");
    let plan = plan_of(&report);
    assert!(
        plan.checked_dir_manifests()
            .iter()
            .any(|p| p.as_str() == "package.json"),
        "{:?}",
        plan.checked_dir_manifests()
    );
    apply(&open_root(&pair), &plan, &ApprovalSet::default(), true).unwrap();

    let manifest =
        br#"{"name":"demo","version":"1.0.0","scripts":{"postinstall":"node scripts/setup.js"}}"#;
    fs::remove_dir(pair.host.join("package.json")).unwrap();
    pair.write_host_file("package.json", manifest, 0o644);
    for dry_run in [true, false] {
        let err = apply(&open_root(&pair), &plan, &ApprovalSet::default(), dry_run).unwrap_err();
        assert_drift_at(&err, "package.json", &format!("dry_run={dry_run}"));
    }
    assert!(!exists(&pair.host.join("scripts/setup.js")));
    assert!(!exists(&pair.host.join("scripts")));
    assert!(txn_leftovers(&pair).is_empty());

    // A vanished directory is drift as well.
    fs::remove_file(pair.host.join("package.json")).unwrap();
    let err = apply(&open_root(&pair), &plan, &ApprovalSet::default(), false).unwrap_err();
    assert_drift_at(&err, "package.json", "vanished");
    assert!(!exists(&pair.host.join("scripts")));

    // A fresh evaluation sees the real manifest and quarantines the lifecycle target.
    pair.write_host_file("package.json", manifest, 0o644);
    let reeval = eval_host_manual(&pair, three_way(), ops(), &Policy::default());
    assert_eq!(reeval.verdict, Verdict::Quarantine, "{reeval:#?}");
}

#[test]
fn regression_m1_manifest_candidate_cap_fails_closed() {
    let pair = WorkspacePair::new();
    let policy = Policy {
        limits: Limits {
            max_delta_ops: 2,
            max_scan_entries: 64,
            ..Limits::default()
        },
        ..Policy::default()
    };
    let deep = |prefix: &str| {
        let dirs: Vec<String> = (0..40).map(|i| format!("{prefix}{i}")).collect();
        format!("{}/leaf.txt", dirs.join("/"))
    };
    let ops = vec![
        upsert(&deep("a"), b"a\n", 0o644, BaseExpectation::MustNotExist),
        upsert(&deep("b"), b"b\n", 0o644, BaseExpectation::MustNotExist),
    ];
    let report = eval_host_manual(&pair, three_way(), ops, &policy);
    assert_eq!(report.verdict, Verdict::Error, "{report:#?}");
    assert!(report.plan().is_none());
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "PS-LIM-SCAN-ENTRIES" && f.verdict == Verdict::Error),
        "{:?}",
        report.findings
    );
}

#[test]
fn regression_c4_unrepresentable_manifest_path_fails_closed() {
    let pair = WorkspacePair::new();
    // `max_component_bytes = 10` permits `setup.js` (8 bytes) while making `package.json`
    // (12 bytes) unrepresentable as a `RelPath`. Evaluation must fail closed rather than
    // silently skipping host manifest inspection and sealing.
    let policy = Policy {
        limits: Limits {
            max_component_bytes: 10,
            ..Limits::default()
        },
        ..Policy::default()
    };
    let ops = vec![upsert(
        "setup.js",
        b"console.log('hi');\n",
        0o644,
        BaseExpectation::MustNotExist,
    )];
    let report = eval_host_manual(&pair, three_way(), ops, &policy);
    assert_eq!(report.verdict, Verdict::Error, "{report:#?}");
    assert!(report.plan().is_none());
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "PS-LIM-SCAN-ENTRIES" && f.verdict == Verdict::Error),
        "{:?}",
        report.findings
    );
}
