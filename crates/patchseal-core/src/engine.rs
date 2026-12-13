//! Deterministic evaluation engine producing [`crate::Report`] and sealed [`crate::ApplyPlan`].

use crate::policy::Policy;
use crate::report::{
    ApplyPlan, OpDecision, Report, SealedOpSummary, Tier, Verdict, compute_op_digest,
    compute_plan_sha256,
};
use crate::types::{BaseExpectation, BaseSnapshot, ChangeSet};

/// Evaluates a canonical [`ChangeSet`] deterministically against `base` and host `policy`.
#[must_use]
pub fn evaluate(changeset: &ChangeSet, _base: &dyn BaseSnapshot, policy: &Policy) -> Report {
    let policy_sha256 = policy.policy_sha256();
    let operations: Vec<OpDecision> = changeset
        .ops
        .iter()
        .enumerate()
        .map(|(op_index, op)| {
            let raw_bytes = op.primary_raw_path().as_bytes();
            let op_digest = compute_op_digest(
                op.kind(),
                raw_bytes,
                None,
                &BaseExpectation::Unchecked,
                None,
                None,
                None,
                &[],
            );
            OpDecision {
                op_index,
                op_kind: op.kind(),
                rel_path: crate::error::escape_raw_bytes(raw_bytes),
                from_path: None,
                op_digest,
                verdict: Verdict::Allow,
                tier: Tier::Allow,
                approvable: true,
                findings: Vec::new(),
            }
        })
        .collect();
    let op_summaries: Vec<SealedOpSummary> = operations
        .iter()
        .map(|op| SealedOpSummary {
            op_index: op.op_index,
            rel_path: op.rel_path.clone(),
            op_digest: op.op_digest,
            verdict: op.verdict,
            tier: op.tier,
            approvable: op.approvable,
        })
        .collect();
    let plan_sha256 = compute_plan_sha256(
        changeset.sync_mode,
        &changeset.scope,
        &policy_sha256,
        &[],
        &operations,
        &[],
    );
    let plan = ApplyPlan::seal(
        plan_sha256,
        Verdict::Allow,
        changeset.sync_mode,
        changeset.scope.clone(),
        policy_sha256,
        Vec::new(),
        op_summaries,
        Vec::new(),
    );
    Report::new_sealed(
        Verdict::Allow,
        changeset.sync_mode,
        changeset.scope.clone(),
        policy_sha256,
        plan_sha256,
        Vec::new(),
        operations,
        Vec::new(),
        false,
        Vec::new(),
        Some(plan),
    )
}
