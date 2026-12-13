//! Evaluation verdicts, cumulative findings, sealed [`ApplyPlan`], and apply summaries.

use std::fmt;
use std::path::PathBuf;

use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};

use crate::types::{
    BaseExpectation, ContentSource, HashWriter, HostRefManifest, OpKind, RelPath, SyncMode,
    TransferScope, encode_hex, normalize_file_mode,
};

/// Final gate verdict ordered from least to most restrictive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Verdict {
    /// Clean or positively proven benign delta (`Exit 0`).
    Allow = 0,
    /// Gray-zone semantic delta requiring human review (`Exit 1`).
    SemanticReview = 1,
    /// High-risk trigger, quarantine, or agent instruction (`Exit 2`).
    Quarantine = 2,
    /// Structural, parser, path, symlink, or forbidden-Unicode reject (`Exit 3`, non-approvable).
    Error = 3,
}

impl Verdict {
    /// Maps this verdict to the standardized CLI exit code (`0`, `1`, `2`, `3`).
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        self as u8
    }

    /// Returns `true` if this verdict may be approved via pins or `--approve-semantic`.
    /// [`Verdict::Error`] is never approvable in v0.1.
    #[must_use]
    pub const fn is_approvable(self) -> bool {
        !matches!(self, Self::Error)
    }

    /// Stable machine-readable string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::SemanticReview => "semantic_review",
            Self::Quarantine => "quarantine",
            Self::Error => "error",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Verdict {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// Host-trigger classification tier (4-tier taxonomy + structural error).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// Stage 0: ordinary source/docs/assets or proven-benign semantic delta.
    Allow,
    /// Stage 2: build/install/test execution surface requiring semantic review.
    SemanticReview,
    /// Stage 1b: authoritative AI agent instruction/context file.
    AgentInstruction,
    /// Stage 1: hard quarantine trigger (auto-exec on open/git/shell/agent/CI).
    QuarantineHard,
    /// Structural/parser/path/symlink/Unicode reject (non-approvable).
    StructuralError,
}

impl Tier {
    /// Stable string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::SemanticReview => "semantic_review",
            Self::AgentInstruction => "agent_instruction",
            Self::QuarantineHard => "quarantine_hard",
            Self::StructuralError => "structural_error",
        }
    }

    pub(crate) const fn domain_tag(self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::SemanticReview => 1,
            Self::AgentInstruction => 2,
            Self::QuarantineHard => 3,
            Self::StructuralError => 4,
        }
    }
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Tier {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// Finding severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Proven-benign informational note.
    Info,
    /// Minor review item (e.g. new registry package or downgrade).
    Low,
    /// Gray-zone execution surface change requiring semantic review.
    Medium,
    /// High-risk execution trigger (escalates to `Verdict::Quarantine`).
    High,
    /// Non-approvable structural or security rejection (`Verdict::Error`).
    Error,
}

impl Severity {
    /// Stable string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Error => "error",
        }
    }

    /// Maps severity to its implied [`Verdict`].
    #[must_use]
    pub const fn to_verdict(self) -> Verdict {
        match self {
            Self::Info => Verdict::Allow,
            Self::Low | Self::Medium => Verdict::SemanticReview,
            Self::High => Verdict::Quarantine,
            Self::Error => Verdict::Error,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Severity {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// Compact structured summary of execution-surface changes produced by a semantic analyzer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SurfaceDelta {
    /// Name of the semantic analyzer (e.g. `"package.json"`, `"Cargo.toml"`, `"build.rs"`).
    pub analyzer: String,
    /// Newly introduced execution/dependency entries.
    pub added: Vec<String>,
    /// Modified execution/dependency entries.
    pub modified: Vec<String>,
    /// Removed entries (e.g. removed integrity hashes or allow-lists).
    pub removed: Vec<String>,
    /// Escalation tokens matched (strictly escalation-only).
    pub escalation_tokens: Vec<String>,
}

impl Serialize for SurfaceDelta {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut st = serializer.serialize_struct("SurfaceDelta", 5)?;
        st.serialize_field("analyzer", &self.analyzer)?;
        st.serialize_field("added", &self.added)?;
        st.serialize_field("modified", &self.modified)?;
        st.serialize_field("removed", &self.removed)?;
        st.serialize_field("escalation_tokens", &self.escalation_tokens)?;
        st.end()
    }
}

/// Single diagnostic finding produced during evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Stable rule code (e.g. `"PS-TIER1-GIT"`, `"PS-PKG-LIFECYCLE"`, `"PS-UNI-BIDI"`).
    pub rule_id: String,
    /// Policy tier that produced this finding.
    pub tier: Tier,
    /// Finding severity.
    pub severity: Severity,
    /// Implied verdict for this finding (always `>= severity.to_verdict()`).
    pub verdict: Verdict,
    /// Display-safe relative path (with invisible/control characters escaped).
    pub rel_path: String,
    /// Concise human-readable explanation.
    pub message: String,
    /// Optional structured execution-surface diff summary.
    pub surface_delta: Option<SurfaceDelta>,
    /// Optional 1-based line number (e.g. for Unicode scanner hits).
    pub line: Option<usize>,
    /// Optional 1-based column number.
    pub column: Option<usize>,
    /// Whether this finding can be overridden by an approval pin (`false` for `Verdict::Error`).
    pub approvable: bool,
}

impl Finding {
    /// Constructs a new [`Finding`], enforcing `verdict >= severity.to_verdict()`.
    #[must_use]
    pub fn new(
        rule_id: impl Into<String>,
        tier: Tier,
        severity: Severity,
        verdict: Verdict,
        rel_path: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        let effective_verdict = if severity.to_verdict() > verdict {
            severity.to_verdict()
        } else {
            verdict
        };
        Self {
            rule_id: rule_id.into(),
            tier,
            severity,
            verdict: effective_verdict,
            rel_path: rel_path.into(),
            message: message.into(),
            surface_delta: None,
            line: None,
            column: None,
            approvable: effective_verdict.is_approvable(),
        }
    }

    /// Attaches a [`SurfaceDelta`] summary.
    #[must_use]
    pub fn with_surface_delta(mut self, delta: SurfaceDelta) -> Self {
        self.surface_delta = Some(delta);
        self
    }

    /// Attaches a 1-based `(line, column)` location.
    #[must_use]
    pub const fn with_location(mut self, line: usize, column: usize) -> Self {
        self.line = Some(line);
        self.column = Some(column);
        self
    }
}

impl Serialize for Finding {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut st = serializer.serialize_struct("Finding", 10)?;
        st.serialize_field("rule_id", &self.rule_id)?;
        st.serialize_field("tier", &self.tier)?;
        st.serialize_field("severity", &self.severity)?;
        st.serialize_field("verdict", &self.verdict)?;
        st.serialize_field("rel_path", &self.rel_path)?;
        st.serialize_field("message", &self.message)?;
        st.serialize_field("surface_delta", &self.surface_delta)?;
        st.serialize_field("line", &self.line)?;
        st.serialize_field("column", &self.column)?;
        st.serialize_field("approvable", &self.approvable)?;
        st.end()
    }
}

/// Per-operation evaluation outcome with its cryptographic [`Self::op_digest`] approval handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpDecision {
    /// Zero-based index in [`crate::ChangeSet::ops`].
    pub op_index: usize,
    /// Kind of logical operation.
    pub op_kind: OpKind,
    /// Escaped display path for this operation (`to` path for `Rename`).
    pub rel_path: String,
    /// Escaped source path for `Rename` operations.
    pub from_path: Option<String>,
    /// Cryptographic digest binding path(s), op kind, pre-image(s), post-image, and expanded subtree.
    pub op_digest: [u8; 32],
    /// Maximum verdict across all cumulative findings for this operation (computed before cap).
    pub verdict: Verdict,
    /// Highest tier triggered by this operation (computed before cap).
    pub tier: Tier,
    /// `true` iff `verdict.is_approvable()` and the operation can be materialized in v0.1.
    pub approvable: bool,
    /// Cumulative findings associated with this operation (always retains decisive finding).
    pub findings: Vec<Finding>,
}

impl Serialize for OpDecision {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut st = serializer.serialize_struct("OpDecision", 9)?;
        st.serialize_field("op_index", &self.op_index)?;
        st.serialize_field("op_kind", &self.op_kind)?;
        st.serialize_field("rel_path", &self.rel_path)?;
        st.serialize_field("from_path", &self.from_path)?;
        st.serialize_field("op_digest", &encode_hex(&self.op_digest))?;
        st.serialize_field("verdict", &self.verdict)?;
        st.serialize_field("tier", &self.tier)?;
        st.serialize_field("approvable", &self.approvable)?;
        st.serialize_field("findings", &self.findings)?;
        st.end()
    }
}

/// Sealed per-operation approval summary carried inside [`ApplyPlan`].
///
/// Ensures approval enforcement always covers every logical operation, even operations that
/// expand to zero physical mutations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedOpSummary {
    /// Zero-based index in [`crate::ChangeSet::ops`].
    pub op_index: usize,
    /// Escaped display path for diagnostics.
    pub rel_path: String,
    /// Cryptographic `op_digest` for approval matching.
    pub op_digest: [u8; 32],
    /// Operation verdict.
    pub verdict: Verdict,
    /// Operation tier.
    pub tier: Tier,
    /// Whether this operation is approvable.
    pub approvable: bool,
}

/// Complete, deterministic evaluation report produced by [`crate::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Highest verdict across all operations and global checks (forced to `Error` if truncated).
    pub verdict: Verdict,
    /// Whether evaluation ran in three-way mode or two-way quickstart mode.
    pub sync_mode: SyncMode,
    /// Host-defined transfer scope enforced for this evaluation.
    pub scope: TransferScope,
    /// Digest of the active host policy.
    pub policy_sha256: [u8; 32],
    /// Domain-separated digest over the entire evaluated plan (used with `--expect-plan`).
    pub plan_sha256: [u8; 32],
    /// All unchanged host manifests inspected by `HostRefIndex` (bound into `plan_sha256`).
    pub host_ref_manifests: Vec<HostRefManifest>,
    /// Per-operation evaluation decisions.
    pub operations: Vec<OpDecision>,
    /// Flattened cumulative findings (capped at `limits.max_report_findings`).
    pub findings: Vec<Finding>,
    /// `true` if `findings` reached `limits.max_report_findings` (forces `Verdict::Error`).
    pub findings_truncated: bool,
    /// Non-fatal operational warnings (e.g. `TwoWayNoBaseline`).
    pub warnings: Vec<String>,
    /// Sealed apply plan, present exclusively when `verdict != Verdict::Error`.
    plan: Option<ApplyPlan>,
}

impl Report {
    /// Internal constructor used exclusively by [`crate::engine::evaluate`].
    ///
    /// Enforces the invariant that any `Verdict::Error`, non-approvable op, or truncated findings
    /// forces `verdict = Verdict::Error` and discards `plan`.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub(crate) fn new_sealed(
        mut verdict: Verdict,
        sync_mode: SyncMode,
        scope: TransferScope,
        policy_sha256: [u8; 32],
        plan_sha256: [u8; 32],
        host_ref_manifests: Vec<HostRefManifest>,
        operations: Vec<OpDecision>,
        findings: Vec<Finding>,
        findings_truncated: bool,
        warnings: Vec<String>,
        plan: Option<ApplyPlan>,
    ) -> Self {
        let has_non_approvable = operations.iter().any(|op| !op.approvable);
        if findings_truncated || has_non_approvable {
            verdict = Verdict::Error;
        }
        let sealed_plan = if verdict == Verdict::Error {
            None
        } else {
            plan
        };
        Self {
            verdict,
            sync_mode,
            scope,
            policy_sha256,
            plan_sha256,
            host_ref_manifests,
            operations,
            findings,
            findings_truncated,
            warnings,
            plan: sealed_plan,
        }
    }

    /// Returns the sealed [`ApplyPlan`], or `None` if evaluation ended in [`Verdict::Error`].
    #[must_use]
    pub fn plan(&self) -> Option<&ApplyPlan> {
        self.plan.as_ref()
    }
}

impl Serialize for Report {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut st = serializer.serialize_struct("Report", 12)?;
        st.serialize_field("schema_version", &1u32)?;
        st.serialize_field("verdict", &self.verdict)?;
        st.serialize_field("exit_code", &self.verdict.exit_code())?;
        st.serialize_field("sync_mode", &self.sync_mode)?;
        st.serialize_field("scope", &self.scope)?;
        st.serialize_field("policy_sha256", &encode_hex(&self.policy_sha256))?;
        st.serialize_field("plan_sha256", &encode_hex(&self.plan_sha256))?;
        st.serialize_field("host_ref_manifests", &self.host_ref_manifests)?;
        st.serialize_field("operations", &self.operations)?;
        st.serialize_field("findings", &self.findings)?;
        st.serialize_field("findings_truncated", &self.findings_truncated)?;
        st.serialize_field("warnings", &self.warnings)?;
        st.end()
    }
}

/// Physical filesystem mutation step inside a sealed [`ApplyPlan`].
///
/// Ordered safely by [`crate::engine::evaluate`]:
/// 1. Deletes (deepest children before parents)
/// 2. Directory creations (shallowest parents before children, mode `0o755`)
/// 3. File writes, mode changes, and renames (canonical order)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedAction {
    /// Source logical operation index in [`Report::operations`].
    pub op_index: usize,
    /// `op_digest` of the owning logical operation.
    pub op_digest: [u8; 32],
    /// Verdict of the owning logical operation.
    pub verdict: Verdict,
    /// Tier of the owning logical operation.
    pub tier: Tier,
    /// Whether this action is approvable (`false` for non-approvable ops).
    pub approvable: bool,
    /// Concrete physical mutation to perform.
    pub kind: PlannedActionKind,
}

impl PlannedAction {
    pub(crate) fn encode_into(&self, h: &mut HashWriter) {
        h.write_u64(self.op_index as u64);
        h.write_fixed(&self.op_digest);
        h.write_u8(self.verdict.exit_code());
        h.write_u8(self.tier.domain_tag());
        h.write_bool(self.approvable);
        self.kind.encode_into(h);
    }
}

/// Concrete physical mutation kinds supported by two-phase `crate::apply::apply` (with the
/// `apply` feature).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlannedActionKind {
    /// Delete an existing regular file.
    DeleteFile {
        /// Validated relative path.
        rel_path: RelPath,
        /// Expected host file state at execution time.
        expected: BaseExpectation,
    },
    /// Delete an existing symbolic link (without following it).
    DeleteSymlink {
        /// Validated relative path.
        rel_path: RelPath,
        /// Expected host symlink target at execution time.
        expected: BaseExpectation,
    },
    /// Remove an empty directory.
    DeleteDir {
        /// Validated relative path.
        rel_path: RelPath,
        /// Expected host directory state at execution time.
        expected: BaseExpectation,
    },
    /// Create a directory (mode `0o755`) or verify-only when `expected == MustBeDir`.
    CreateDir {
        /// Validated relative path.
        rel_path: RelPath,
        /// Expected host state at execution time.
        expected: BaseExpectation,
    },
    /// Write or replace a regular file with normalized POSIX mode (`0o644`/`0o755`).
    WriteFile {
        /// Validated relative path.
        rel_path: RelPath,
        /// Normalized POSIX mode (`0o644` or `0o755`).
        mode: u32,
        /// Frozen content bytes.
        content: ContentSource,
        /// SHA-256 digest of `content`.
        sha256: [u8; 32],
        /// Expected host state prior to write at execution time.
        expected: BaseExpectation,
    },
    /// Update POSIX mode bits (`0o644` <-> `0o755`) on an existing file.
    SetMode {
        /// Validated relative path.
        rel_path: RelPath,
        /// Previous normalized mode.
        old_mode: u32,
        /// Target normalized mode (`0o644` or `0o755`).
        new_mode: u32,
        /// Expected host file state at execution time.
        expected: BaseExpectation,
    },
    /// Rename an existing regular file from `from` to `to`.
    Rename {
        /// Validated source path.
        from: RelPath,
        /// Validated destination path.
        to: RelPath,
        /// Expected host state at `from` (`MustMatchFile`).
        expected_from: BaseExpectation,
        /// Expected host state at `to`.
        expected_to: BaseExpectation,
    },
}

impl PlannedActionKind {
    /// Returns the primary relative path affected by this physical action.
    #[must_use]
    pub fn primary_path(&self) -> &RelPath {
        match self {
            Self::DeleteFile { rel_path, .. }
            | Self::DeleteSymlink { rel_path, .. }
            | Self::DeleteDir { rel_path, .. }
            | Self::CreateDir { rel_path, .. }
            | Self::WriteFile { rel_path, .. }
            | Self::SetMode { rel_path, .. } => rel_path,
            Self::Rename { to, .. } => to,
        }
    }

    /// Returns `true` if this action deletes an existing host entry.
    #[must_use]
    pub const fn is_delete(&self) -> bool {
        matches!(
            self,
            Self::DeleteFile { .. } | Self::DeleteSymlink { .. } | Self::DeleteDir { .. }
        )
    }

    /// Returns `true` if this action is destructive (deletes an entry or removes/replaces via `Rename`),
    /// requiring a complete pre-session baseline (`SyncMode::ThreeWay`).
    #[must_use]
    pub const fn is_destructive(&self) -> bool {
        self.is_delete() || matches!(self, Self::Rename { .. })
    }

    /// Returns `true` if this action mutates the content or mode of an **existing** host file:
    /// a [`Self::WriteFile`] replacing a file (`expected` is
    /// [`BaseExpectation::MustMatchFile`]) or any [`Self::SetMode`].
    ///
    /// Under [`SyncMode::TwoWayNoBaseline`] such actions are refused by apply unless the caller
    /// explicitly opts in via [`crate::ApprovalSet::allow_two_way_overwrite`] together with a
    /// pinned `plan_sha256`. Pure creations (`WriteFile` with `MustNotExist`, `CreateDir`) and
    /// destructive actions (see [`Self::is_destructive`]) are not covered by this predicate.
    #[must_use]
    pub const fn is_existing_target_mutation(&self) -> bool {
        matches!(
            self,
            Self::WriteFile {
                expected: BaseExpectation::MustMatchFile { .. },
                ..
            } | Self::SetMode { .. }
        )
    }

    pub(crate) fn encode_into(&self, h: &mut HashWriter) {
        match self {
            Self::DeleteFile { rel_path, expected } => {
                h.write_u8(1);
                h.write_bytes(rel_path.as_str().as_bytes());
                expected.encode_into(h);
            }
            Self::DeleteSymlink { rel_path, expected } => {
                h.write_u8(2);
                h.write_bytes(rel_path.as_str().as_bytes());
                expected.encode_into(h);
            }
            Self::DeleteDir { rel_path, expected } => {
                h.write_u8(3);
                h.write_bytes(rel_path.as_str().as_bytes());
                expected.encode_into(h);
            }
            Self::CreateDir { rel_path, expected } => {
                h.write_u8(4);
                h.write_bytes(rel_path.as_str().as_bytes());
                expected.encode_into(h);
            }
            Self::WriteFile {
                rel_path,
                mode,
                sha256,
                expected,
                ..
            } => {
                h.write_u8(5);
                h.write_bytes(rel_path.as_str().as_bytes());
                h.write_u32(normalize_file_mode(*mode));
                h.write_fixed(sha256);
                expected.encode_into(h);
            }
            Self::SetMode {
                rel_path,
                old_mode,
                new_mode,
                expected,
            } => {
                h.write_u8(6);
                h.write_bytes(rel_path.as_str().as_bytes());
                h.write_u32(normalize_file_mode(*old_mode));
                h.write_u32(normalize_file_mode(*new_mode));
                expected.encode_into(h);
            }
            Self::Rename {
                from,
                to,
                expected_from,
                expected_to,
            } => {
                h.write_u8(7);
                h.write_bytes(from.as_str().as_bytes());
                h.write_bytes(to.as_str().as_bytes());
                expected_from.encode_into(h);
                expected_to.encode_into(h);
            }
        }
    }
}

/// Immutable, sealed execution plan constructible exclusively by [`crate::engine::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyPlan {
    plan_sha256: [u8; 32],
    verdict: Verdict,
    sync_mode: SyncMode,
    scope: TransferScope,
    policy_sha256: [u8; 32],
    limits: crate::types::Limits,
    root_identity: Option<(u64, u64)>,
    host_ref_manifests: Vec<HostRefManifest>,
    checked_absent_manifests: Vec<RelPath>,
    checked_dir_manifests: Vec<RelPath>,
    active_policy_rel_path: Option<RelPath>,
    policy_file_sha256: Option<[u8; 32]>,
    external_policy_path: Option<PathBuf>,
    policy_approved_ops: Vec<[u8; 32]>,
    op_summaries: Vec<SealedOpSummary>,
    actions: Vec<PlannedAction>,
}

impl ApplyPlan {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub(crate) fn seal(
        plan_sha256: [u8; 32],
        verdict: Verdict,
        sync_mode: SyncMode,
        scope: TransferScope,
        policy_sha256: [u8; 32],
        limits: crate::types::Limits,
        root_identity: Option<(u64, u64)>,
        host_ref_manifests: Vec<HostRefManifest>,
        checked_absent_manifests: Vec<RelPath>,
        checked_dir_manifests: Vec<RelPath>,
        active_policy_rel_path: Option<RelPath>,
        policy_file_sha256: Option<[u8; 32]>,
        external_policy_path: Option<PathBuf>,
        policy_approved_ops: Vec<[u8; 32]>,
        op_summaries: Vec<SealedOpSummary>,
        actions: Vec<PlannedAction>,
    ) -> Self {
        Self {
            plan_sha256,
            verdict,
            sync_mode,
            scope,
            policy_sha256,
            limits,
            root_identity,
            host_ref_manifests,
            checked_absent_manifests,
            checked_dir_manifests,
            active_policy_rel_path,
            policy_file_sha256,
            external_policy_path,
            policy_approved_ops,
            op_summaries,
            actions,
        }
    }

    /// Returns the canonical domain-separated `plan_sha256` digest.
    #[must_use]
    pub const fn plan_sha256(&self) -> [u8; 32] {
        self.plan_sha256
    }

    /// Returns the overall verdict of this plan.
    #[must_use]
    pub const fn verdict(&self) -> Verdict {
        self.verdict
    }

    /// Returns the synchronization mode (three-way vs. two-way).
    #[must_use]
    pub const fn sync_mode(&self) -> SyncMode {
        self.sync_mode
    }

    /// Returns the transfer scope bound to this plan.
    #[must_use]
    pub fn scope(&self) -> &TransferScope {
        &self.scope
    }

    /// Returns the active host policy digest bound to this plan.
    #[must_use]
    pub const fn policy_sha256(&self) -> [u8; 32] {
        self.policy_sha256
    }

    /// Returns the policy resource budgets sealed at evaluation time.
    #[must_use]
    pub const fn limits(&self) -> &crate::types::Limits {
        &self.limits
    }

    /// Returns the `(st_dev, st_ino)` identity of the host root evaluated for this plan, if any.
    #[must_use]
    pub const fn root_identity(&self) -> Option<(u64, u64)> {
        self.root_identity
    }

    /// Returns the host reference manifests consulted during evaluation for live apply revalidation.
    #[must_use]
    pub fn host_ref_manifests(&self) -> &[HostRefManifest] {
        &self.host_ref_manifests
    }

    /// Returns candidate host manifest paths observed absent during evaluation for live apply revalidation.
    #[must_use]
    pub fn checked_absent_manifests(&self) -> &[RelPath] {
        &self.checked_absent_manifests
    }

    /// Returns candidate host manifest paths observed as directories during evaluation for live apply revalidation.
    #[must_use]
    pub fn checked_dir_manifests(&self) -> &[RelPath] {
        &self.checked_dir_manifests
    }

    /// Returns the workspace-relative active policy path sealed at evaluation time, if any.
    #[must_use]
    pub fn active_policy_rel_path(&self) -> Option<&RelPath> {
        self.active_policy_rel_path.as_ref()
    }

    /// Returns the raw SHA-256 of the loaded policy file bytes (`None` if default in-memory policy).
    #[must_use]
    pub const fn policy_file_sha256(&self) -> Option<[u8; 32]> {
        self.policy_file_sha256
    }

    /// Returns the trusted external `--policy` file path outside the workspace root, if any.
    #[must_use]
    pub fn external_policy_path(&self) -> Option<&std::path::Path> {
        self.external_policy_path.as_deref()
    }

    /// Returns pre-approved `op_digest` pins sourced from the trusted host `.patchseal.toml`.
    #[must_use]
    pub fn policy_approved_ops(&self) -> &[[u8; 32]] {
        &self.policy_approved_ops
    }

    /// Returns sealed per-operation approval summaries for every logical operation in this plan.
    #[must_use]
    pub fn op_summaries(&self) -> &[SealedOpSummary] {
        &self.op_summaries
    }

    /// Returns the physically ordered list of mutations to execute.
    #[must_use]
    pub fn actions(&self) -> &[PlannedAction] {
        &self.actions
    }

    /// Returns `true` if any physical action overwrites or changes the mode of an existing host
    /// file (see [`PlannedActionKind::is_existing_target_mutation`]).
    #[must_use]
    pub fn has_existing_target_mutations(&self) -> bool {
        self.actions
            .iter()
            .any(|a| a.kind.is_existing_target_mutation())
    }
}

/// Single restoration failure encountered during best-effort reverse-order rollback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackFailure {
    /// Relative path whose restoration failed.
    pub rel_path: String,
    /// Human-readable reason why restoration failed.
    pub reason: String,
}

impl Serialize for RollbackFailure {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut st = serializer.serialize_struct("RollbackFailure", 2)?;
        st.serialize_field("rel_path", &self.rel_path)?;
        st.serialize_field("reason", &self.reason)?;
        st.end()
    }
}

/// Outcome of reverse-order rollback after a Phase-2 failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollbackStatus {
    /// No rollback was required (apply succeeded or failed before Phase 2).
    NotNeeded,
    /// All Phase-2 mutations were cleanly reverted.
    Succeeded {
        /// Number of actions reverted.
        restored_count: usize,
    },
    /// Rollback could not restore every mutated target; backup directory was preserved.
    PartialFailure {
        /// Number of actions successfully reverted.
        restored_count: usize,
        /// Actions that could not be safely restored.
        failed: Vec<RollbackFailure>,
        /// On-disk path of the preserved `0700` backup directory for manual recovery.
        backup_dir_preserved: PathBuf,
    },
}

impl fmt::Display for RollbackStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotNeeded => f.write_str("not_needed"),
            Self::Succeeded { restored_count } => {
                write!(f, "succeeded ({restored_count} restored)")
            }
            Self::PartialFailure {
                restored_count,
                failed,
                backup_dir_preserved,
            } => write!(
                f,
                "partial_failure ({restored_count} restored, {} failed; backup preserved at '{}')",
                failed.len(),
                backup_dir_preserved.display()
            ),
        }
    }
}

impl Serialize for RollbackStatus {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::NotNeeded => {
                let mut st = serializer.serialize_struct("RollbackStatus", 1)?;
                st.serialize_field("status", "not_needed")?;
                st.end()
            }
            Self::Succeeded { restored_count } => {
                let mut st = serializer.serialize_struct("RollbackStatus", 2)?;
                st.serialize_field("status", "succeeded")?;
                st.serialize_field("restored_count", restored_count)?;
                st.end()
            }
            Self::PartialFailure {
                restored_count,
                failed,
                backup_dir_preserved,
            } => {
                let mut st = serializer.serialize_struct("RollbackStatus", 4)?;
                st.serialize_field("status", "partial_failure")?;
                st.serialize_field("restored_count", restored_count)?;
                st.serialize_field("failed", failed)?;
                st.serialize_field(
                    "backup_dir_preserved",
                    &backup_dir_preserved.display().to_string(),
                )?;
                st.end()
            }
        }
    }
}

/// Summary of a completed (or dry-run) `crate::apply::apply` execution (with the `apply`
/// feature).
///
/// Serialized as JSON with a leading `"schema_version": 1` field (like [`Report`] and
/// [`crate::BaselineManifest`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplySummary {
    /// Digest of the applied sealed plan.
    pub plan_sha256: [u8; 32],
    /// `true` if Phase 1 checks passed and Phase 2 writes were skipped (`--dry-run`).
    pub dry_run: bool,
    /// Total physical actions processed, including verify-only actions (e.g. `CreateDir` with
    /// `MustBeDir`) that do not mutate the host. Use [`Self::host_mutation_count`] to decide
    /// whether the host was (or, for a dry run, would be) modified.
    pub applied_actions: usize,
    /// Regular files written or replaced.
    pub files_written: usize,
    /// Regular files or symlinks deleted.
    pub files_deleted: usize,
    /// Directories created.
    pub dirs_created: usize,
    /// Directories deleted.
    pub dirs_deleted: usize,
    /// File mode-only updates applied.
    pub modes_changed: usize,
    /// Renames applied.
    pub renames_applied: usize,
    /// Rollback status (`NotNeeded` on success).
    pub rollback: RollbackStatus,
}

impl ApplySummary {
    /// Returns the number of real host mutations (files written/replaced, files or symlinks
    /// deleted, directories created/deleted, mode changes, and renames).
    ///
    /// Unlike [`Self::applied_actions`], verify-only actions (e.g. `CreateDir` with `MustBeDir`)
    /// are not counted. For a dry run this is the number of mutations that *would* be performed.
    #[must_use]
    pub const fn host_mutation_count(&self) -> usize {
        self.files_written
            .saturating_add(self.files_deleted)
            .saturating_add(self.dirs_created)
            .saturating_add(self.dirs_deleted)
            .saturating_add(self.modes_changed)
            .saturating_add(self.renames_applied)
    }
}

impl Serialize for ApplySummary {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut st = serializer.serialize_struct("ApplySummary", 11)?;
        st.serialize_field("schema_version", &1u32)?;
        st.serialize_field("plan_sha256", &encode_hex(&self.plan_sha256))?;
        st.serialize_field("dry_run", &self.dry_run)?;
        st.serialize_field("applied_actions", &self.applied_actions)?;
        st.serialize_field("files_written", &self.files_written)?;
        st.serialize_field("files_deleted", &self.files_deleted)?;
        st.serialize_field("dirs_created", &self.dirs_created)?;
        st.serialize_field("dirs_deleted", &self.dirs_deleted)?;
        st.serialize_field("modes_changed", &self.modes_changed)?;
        st.serialize_field("renames_applied", &self.renames_applied)?;
        st.serialize_field("rollback", &self.rollback)?;
        st.end()
    }
}

/// Computes the deterministic domain-separated `op_digest` for a logical operation.
///
/// Binds operation kind, canonical path (or raw bytes if invalid), optional rename source path,
/// primary pre-image expectation, optional secondary pre-image expectation (`expected_to` for
/// `Rename`), post-image metadata/digest, and any expanded `ReplaceDir` child deletes.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub(crate) fn compute_op_digest(
    op_kind: OpKind,
    rel_path_bytes: &[u8],
    from_path_bytes: Option<&[u8]>,
    primary_expectation: &BaseExpectation,
    secondary_expectation: Option<&BaseExpectation>,
    post_mode: Option<u32>,
    post_digest_or_target: Option<&[u8]>,
    expanded_deletes: &[(&str, &BaseExpectation)],
) -> [u8; 32] {
    let mut h = HashWriter::new(b"patchseal.op_digest.v1\0");
    h.write_u8(op_kind.domain_tag());
    h.write_bytes(rel_path_bytes);
    match from_path_bytes {
        Some(from) => {
            h.write_u8(1);
            h.write_bytes(from);
        }
        None => h.write_u8(0),
    }
    primary_expectation.encode_into(&mut h);
    match secondary_expectation {
        Some(exp) => {
            h.write_u8(1);
            exp.encode_into(&mut h);
        }
        None => h.write_u8(0),
    }
    match post_mode {
        Some(m) => {
            h.write_u8(1);
            h.write_u32(normalize_file_mode(m));
        }
        None => h.write_u8(0),
    }
    match post_digest_or_target {
        Some(bytes) => {
            h.write_u8(1);
            h.write_bytes(bytes);
        }
        None => h.write_u8(0),
    }
    h.write_u64(expanded_deletes.len() as u64);
    for (child_path, child_expected) in expanded_deletes {
        h.write_bytes(child_path.as_bytes());
        child_expected.encode_into(&mut h);
    }
    h.finish()
}

/// Computes the deterministic domain-separated `plan_sha256` digest over all plan inputs.
///
/// Sorts `host_ref_manifests` canonically internally so caller ordering cannot alter the digest.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub(crate) fn compute_plan_sha256(
    sync_mode: SyncMode,
    scope: &TransferScope,
    policy_sha256: &[u8; 32],
    host_ref_manifests: &[HostRefManifest],
    checked_absent_manifests: &[RelPath],
    checked_dir_manifests: &[RelPath],
    op_decisions: &[OpDecision],
    actions: &[PlannedAction],
) -> [u8; 32] {
    let mut h = HashWriter::new(b"patchseal.plan.v1\0");
    match sync_mode {
        SyncMode::ThreeWay { baseline_sha256 } => {
            h.write_u8(1);
            h.write_fixed(&baseline_sha256);
        }
        SyncMode::TwoWayNoBaseline => {
            h.write_u8(0);
        }
    }
    h.write_fixed(&scope.scope_digest());
    h.write_fixed(policy_sha256);

    let mut sorted_manifests: Vec<&HostRefManifest> = host_ref_manifests.iter().collect();
    sorted_manifests.sort();
    h.write_u64(sorted_manifests.len() as u64);
    for m in sorted_manifests {
        h.write_bytes(m.rel_path.as_str().as_bytes());
        h.write_fixed(&m.sha256);
        h.write_u8(m.kind.domain_tag());
        h.write_bool(m.parse_ok);
    }

    let mut sorted_absent: Vec<&RelPath> = checked_absent_manifests.iter().collect();
    sorted_absent.sort();
    sorted_absent.dedup();
    h.write_u64(sorted_absent.len() as u64);
    for p in sorted_absent {
        h.write_bytes(p.as_str().as_bytes());
    }

    let mut sorted_dirs: Vec<&RelPath> = checked_dir_manifests.iter().collect();
    sorted_dirs.sort();
    sorted_dirs.dedup();
    h.write_u64(sorted_dirs.len() as u64);
    for p in sorted_dirs {
        h.write_bytes(p.as_str().as_bytes());
    }

    h.write_u64(op_decisions.len() as u64);
    for op in op_decisions {
        h.write_u64(op.op_index as u64);
        h.write_fixed(&op.op_digest);
        h.write_u8(op.verdict.exit_code());
        h.write_u8(op.tier.domain_tag());
        h.write_bool(op.approvable);
    }

    h.write_u64(actions.len() as u64);
    for act in actions {
        act.encode_into(&mut h);
    }

    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary() -> ApplySummary {
        ApplySummary {
            plan_sha256: [0xAB; 32],
            dry_run: false,
            applied_actions: 9,
            files_written: 1,
            files_deleted: 2,
            dirs_created: 1,
            dirs_deleted: 1,
            modes_changed: 1,
            renames_applied: 1,
            rollback: RollbackStatus::NotNeeded,
        }
    }

    #[test]
    fn host_mutation_count_sums_real_mutations_only() {
        let s = summary();
        assert_eq!(s.host_mutation_count(), 7);
        let verify_only = ApplySummary {
            applied_actions: 1,
            files_written: 0,
            files_deleted: 0,
            dirs_created: 0,
            dirs_deleted: 0,
            modes_changed: 0,
            renames_applied: 0,
            ..summary()
        };
        assert_eq!(verify_only.host_mutation_count(), 0);
        let huge = ApplySummary {
            files_written: usize::MAX,
            ..summary()
        };
        assert_eq!(huge.host_mutation_count(), usize::MAX);
    }

    #[test]
    fn apply_summary_json_leads_with_schema_version_1() {
        let text = serde_json::to_string(&summary()).unwrap();
        assert!(text.starts_with("{\"schema_version\":1,"), "{text}");
        assert!(text.contains("\"applied_actions\":9"), "{text}");
        assert!(
            text.contains("\"rollback\":{\"status\":\"not_needed\"}"),
            "{text}"
        );
    }

    #[test]
    fn existing_target_mutation_predicate_covers_overwrites_and_mode_changes_only() {
        let limits = crate::types::Limits::default();
        let rel = RelPath::parse_str("a.txt", &limits).unwrap();
        let existing = BaseExpectation::must_match_file([1; 32], 0o644);
        let write = |expected: BaseExpectation| PlannedActionKind::WriteFile {
            rel_path: rel.clone(),
            mode: 0o644,
            content: ContentSource::InMemory(b"x".to_vec()),
            sha256: crate::types::sha256_bytes(b"x"),
            expected,
        };
        assert!(write(existing.clone()).is_existing_target_mutation());
        assert!(!write(BaseExpectation::MustNotExist).is_existing_target_mutation());
        assert!(
            PlannedActionKind::SetMode {
                rel_path: rel.clone(),
                old_mode: 0o644,
                new_mode: 0o755,
                expected: existing.clone(),
            }
            .is_existing_target_mutation()
        );
        for expected in [BaseExpectation::MustNotExist, BaseExpectation::MustBeDir] {
            assert!(
                !PlannedActionKind::CreateDir {
                    rel_path: rel.clone(),
                    expected,
                }
                .is_existing_target_mutation()
            );
        }
        let delete = PlannedActionKind::DeleteFile {
            rel_path: rel.clone(),
            expected: existing.clone(),
        };
        assert!(delete.is_destructive() && !delete.is_existing_target_mutation());
        let rename = PlannedActionKind::Rename {
            from: rel.clone(),
            to: RelPath::parse_str("b.txt", &limits).unwrap(),
            expected_from: existing,
            expected_to: BaseExpectation::MustNotExist,
        };
        assert!(rename.is_destructive() && !rename.is_existing_target_mutation());
    }
}
