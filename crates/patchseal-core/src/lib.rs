#![forbid(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]
//! `patchseal-core` — Deterministic host-boundary patch gate library.
//!
//! `patchseal-core` verifies untrusted workspace deltas (`DirectoryDelta`, `TarArchive`) against a
//! trusted host workspace snapshot (`BaseSnapshot` / `BaselineManifest`) and host-only policy
//! (`.patchseal.toml`), producing a deterministic [`Report`] and a cryptographically sealed
//! [`ApplyPlan`] that can be applied via two-phase FD-confined `apply::ApplyRoot` (with the
//! `apply` feature).
//!
//! # Quick Example (`tar` + `apply` features)
//!
//! Recommended host-safe flow: a pre-session [`BaselineManifest`] (three-way sync, so drift and
//! deletions are checked against the state the agent started from) plus the host-owned
//! `.patchseal.toml` policy when present. Without a baseline (`SyncMode::TwoWayNoBaseline`),
//! apply refuses deletions/renames and refuses to overwrite or change the mode of existing host
//! files unless [`ApprovalSet::allow_two_way_overwrite`] is set together with a pinned
//! `plan_sha256`.
//!
//! ```no_run
//! # #[cfg(all(feature = "tar", feature = "apply"))]
//! # fn demo(
//! #     tar_bytes: &[u8],
//! #     host: &std::path::Path,
//! #     baseline: &patchseal_core::BaselineManifest,
//! # ) -> Result<(), Box<dyn std::error::Error>> {
//! use patchseal_core::{
//!     ApplyRoot, ApprovalSet, HostFsSnapshot, Limits, Policy, RelPath, SafeDir,
//!     TarDeltaOptions, TransferScope, Verdict, apply, evaluate, from_tar_archive, load_from_host,
//! };
//!
//! // Load the host-owned policy only if it exists; never fall back on arbitrary load errors.
//! let root = SafeDir::open_root(host)?;
//! let policy_rel = RelPath::parse_str(".patchseal.toml", &Limits::default())?;
//! let policy = if root.lstat_rel(&policy_rel)?.is_some() {
//!     load_from_host(&root, &policy_rel, &Limits::default())?
//! } else {
//!     Policy::default()
//! };
//! let snap = HostFsSnapshot::open(host, policy.limits.clone())?;
//! let opts = TarDeltaOptions {
//!     scope: TransferScope::default(),
//!     prune_missing_as_deletes: true,
//! };
//! let cs = from_tar_archive(tar_bytes, &snap, Some(baseline), &opts, &policy.limits)?;
//! let report = evaluate(&cs, &snap, &policy);
//! if let (Verdict::Allow, Some(plan)) = (report.verdict, report.plan()) {
//!     apply(&ApplyRoot::open(host)?, plan, &ApprovalSet::default(), false)?;
//! }
//! # Ok(())
//! # }
//! ```
//!
//! See [`examples/smolvm_tar_gate.rs`](https://github.com/juvenile454/patchseal/blob/main/crates/patchseal-core/examples/smolvm_tar_gate.rs)
//! for a complete offline walkthrough.
//!
//! # Custom `BaseSnapshot` (feature-free core)
//!
//! ```
//! use patchseal_core::{
//!     BaseFile, BaseMeta, BaseSnapshot, ChangeSet, DirEntryMeta, DirTarget, GateError, Policy,
//!     RelPath, SyncMode, TransferScope, Verdict, evaluate,
//! };
//!
//! struct EmptyHost;
//! impl BaseSnapshot for EmptyHost {
//!     fn lstat(&self, _: &RelPath) -> Result<Option<BaseMeta>, GateError> { Ok(None) }
//!     fn read_file_nofollow(&self, _: &RelPath, _: u64) -> Result<Option<BaseFile>, GateError> {
//!         Ok(None)
//!     }
//!     fn read_link(&self, _: &RelPath) -> Result<Option<Vec<u8>>, GateError> { Ok(None) }
//!     fn list_dir(&self, _: &DirTarget) -> Result<Vec<DirEntryMeta>, GateError> { Ok(Vec::new()) }
//! }
//!
//! let changeset = ChangeSet::manual(SyncMode::TwoWayNoBaseline, TransferScope::default(), vec![]);
//! let report = evaluate(&changeset, &EmptyHost, &Policy::default());
//! assert_eq!(report.verdict, Verdict::Allow);
//! assert!(report.plan().is_some());
//! ```

pub mod adapters;
pub mod analyzers;
#[cfg(feature = "apply")]
pub mod apply;
pub mod engine;
pub mod error;
pub mod fs_safe;
pub mod path;
pub mod policy;
pub mod report;
pub mod snapshot;
pub mod types;
pub mod unicode;
pub mod vtree;

#[cfg(feature = "dir-delta")]
pub use adapters::dir_delta::{DirDeltaOptions, from_directory_delta};
#[cfg(feature = "tar")]
pub use adapters::tar_archive::{TarDeltaOptions, from_tar_archive};
#[cfg(feature = "apply")]
pub use apply::{ApplyRoot, apply};
pub use engine::evaluate;
pub use error::{ApplyError, GateError, LimitKind, PathRejectReason};
pub use fs_safe::{FileLockGuard, SafeDir};
pub use policy::{
    LockfilePolicy, Policy, PolicyDefaults, PolicyPin, RuleOverrides, load_from_host,
    load_from_trusted_path, parse_policy_toml,
};
pub use report::{
    ApplyPlan, ApplySummary, Finding, OpDecision, PlannedAction, PlannedActionKind, Report,
    RollbackFailure, RollbackStatus, SealedOpSummary, Severity, SurfaceDelta, Tier, Verdict,
};
pub use snapshot::{BaselineEntry, BaselineManifest, HostFsSnapshot};
pub use types::{
    ApprovalSet, BaseEntryKind, BaseExpectation, BaseFile, BaseMeta, BaseSnapshot, ChangeSet,
    ContentSource, DEFAULT_EXCLUDED_DIRS, DeltaOp, DirEntryMeta, DirTarget, HostManifestKind,
    HostRefManifest, InodeRef, Limits, OpKind, RawPath, RelPath, SourceKind, SpecialKind,
    StagedHandle, SyncMode, TransferScope, decode_hex_32, encode_hex, normalize_file_mode,
    sha256_bytes,
};

#[cfg(test)]
mod contract_tests {
    use super::*;

    struct EmptyBase;
    impl BaseSnapshot for EmptyBase {
        fn lstat(&self, _: &RelPath) -> Result<Option<BaseMeta>, GateError> {
            Ok(None)
        }
        fn read_file_nofollow(&self, _: &RelPath, _: u64) -> Result<Option<BaseFile>, GateError> {
            Ok(None)
        }
        fn read_link(&self, _: &RelPath) -> Result<Option<Vec<u8>>, GateError> {
            Ok(None)
        }
        fn list_dir(&self, _: &DirTarget) -> Result<Vec<DirEntryMeta>, GateError> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn hex_roundtrip_and_invalid_rejected() {
        let digest = sha256_bytes(b"patchseal");
        let encoded = encode_hex(&digest);
        assert_eq!(encoded.len(), 64);
        assert_eq!(decode_hex_32(&encoded), Some(digest));
        assert_eq!(decode_hex_32("deadbeef"), None);
        assert_eq!(decode_hex_32(&"z".repeat(64)), None);
    }

    #[test]
    fn scope_digest_is_order_independent_and_file_not_excluded_by_dir_name() {
        let limits = Limits::default();
        let a = TransferScope {
            include_gitignored: false,
            excluded_dirs: vec!["target".to_owned(), "node_modules".to_owned()],
            worktree_mode: false,
        };
        let b = TransferScope {
            include_gitignored: false,
            excluded_dirs: vec!["NODE_MODULES".to_owned(), "target".to_owned()],
            worktree_mode: false,
        };
        assert_eq!(a.scope_digest(), b.scope_digest());

        let file_named_target = RelPath::parse_str("target", &limits).unwrap();
        let nested_in_target = RelPath::parse_str("target/debug/bin", &limits).unwrap();
        assert!(!a.is_path_excluded(&file_named_target, false));
        assert!(a.is_path_excluded(&file_named_target, true));
        assert!(a.is_path_excluded(&nested_in_target, false));
    }

    #[test]
    fn rel_path_rejects_traversal_and_control_bytes() {
        let limits = Limits::default();
        assert!(RelPath::parse_str("../etc/passwd", &limits).is_err());
        assert!(RelPath::parse_str("/abs/path", &limits).is_err());
        assert!(RelPath::parse_str("a\\b", &limits).is_err());
        assert!(RelPath::parse_str("a:stream", &limits).is_err());
        assert!(RelPath::parse(&RawPath::new(b"a\x00b".to_vec()), &limits).is_err());
        assert!(RelPath::parse_str("src/lib.rs", &limits).is_ok());
    }

    #[test]
    fn verdict_ordering_and_approvability() {
        assert!(Verdict::Allow < Verdict::SemanticReview);
        assert!(Verdict::SemanticReview < Verdict::Quarantine);
        assert!(Verdict::Quarantine < Verdict::Error);
        assert!(Verdict::Allow.is_approvable());
        assert!(Verdict::SemanticReview.is_approvable());
        assert!(Verdict::Quarantine.is_approvable());
        assert!(!Verdict::Error.is_approvable());
    }

    #[test]
    fn report_json_serialization_succeeds_without_derive() {
        let cs = ChangeSet::manual(SyncMode::TwoWayNoBaseline, TransferScope::default(), vec![]);
        let report = evaluate(&cs, &EmptyBase, &Policy::default());
        let text = serde_json::to_string(&report).unwrap();
        assert!(text.contains("\"schema_version\":1"));
        assert!(text.contains("\"verdict\":\"allow\""));
        assert!(text.contains("\"plan_sha256\""));
        assert!(text.contains("\"warnings\":["));
        assert!(text.contains("two-way mode without baseline manifest"));
    }

    #[test]
    fn unicode_normalization_crate_matches_unicode_18_0_0() {
        assert_eq!(
            unicode_normalization::UNICODE_VERSION,
            path::unicode_tables::UNICODE_VERSION
        );
    }

    #[test]
    fn op_digest_binds_delete_pre_image_and_rename_both_expectations() {
        let h1 = sha256_bytes(b"v1");
        let h2 = sha256_bytes(b"v2");
        let d1 = report::compute_op_digest(
            OpKind::Delete,
            b".claude/settings.json",
            None,
            &BaseExpectation::must_match_file(h1, 0o664),
            None,
            None,
            None,
            &[],
        );
        let d2 = report::compute_op_digest(
            OpKind::Delete,
            b".claude/settings.json",
            None,
            &BaseExpectation::must_match_file(h2, 0o644),
            None,
            None,
            None,
            &[],
        );
        assert_ne!(d1, d2);

        let r1 = report::compute_op_digest(
            OpKind::Rename,
            b".github/workflows/ci.yml",
            Some(b"a.yml"),
            &BaseExpectation::must_match_file(h1, 0o644),
            Some(&BaseExpectation::MustNotExist),
            None,
            None,
            &[],
        );
        let r2 = report::compute_op_digest(
            OpKind::Rename,
            b".github/workflows/ci.yml",
            Some(b"a.yml"),
            &BaseExpectation::must_match_file(h1, 0o644),
            Some(&BaseExpectation::must_match_file(h2, 0o644)),
            None,
            None,
            &[],
        );
        assert_ne!(r1, r2);
    }

    #[test]
    fn policy_digest_tracks_mutations_dynamically() {
        let mut p = Policy::default();
        let d1 = p.policy_sha256();
        p.defaults.reject_binary_files = false;
        let d2 = p.policy_sha256();
        assert_ne!(d1, d2);
    }

    #[test]
    fn truncated_report_forces_error_and_drops_plan() {
        let plan_sha = [7u8; 32];
        let plan = ApplyPlan::seal(
            plan_sha,
            Verdict::Allow,
            SyncMode::TwoWayNoBaseline,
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
            vec![],
            vec![],
        );
        let rep = Report::new_sealed(
            Verdict::Allow,
            SyncMode::TwoWayNoBaseline,
            TransferScope::default(),
            [0u8; 32],
            plan_sha,
            vec![],
            vec![],
            vec![],
            true,
            vec![],
            Some(plan),
        );
        assert_eq!(rep.verdict, Verdict::Error);
        assert!(rep.plan().is_none());
    }
}
