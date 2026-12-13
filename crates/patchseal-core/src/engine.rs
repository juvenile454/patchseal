//! Deterministic evaluation engine producing [`crate::Report`] and sealed [`crate::ApplyPlan`].
//!
//! [`evaluate`] runs every applicable check on every operation cumulatively (global limits,
//! virtual-tree simulation, content digest re-verification, policy tiers, host manifest
//! indirection, semantic analyzers, and content Unicode scanning), aggregates per-operation
//! verdicts before applying the findings cap, and seals a physically ordered [`ApplyPlan`] bound
//! to `plan_sha256` whenever the overall verdict is not [`Verdict::Error`].

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use crate::analyzers::review_only::is_review_only_path;
use crate::analyzers::{AnalyzerInput, HostRefIndex, analyze_operation};
use crate::error::{GateError, LimitKind, escape_raw_bytes};
use crate::path::normalize::fold_component;
use crate::policy::Policy;
use crate::policy::tiers::{
    bare_repo_finding, bare_repo_roots, classify_agent_instruction_precedence, classify_operation,
    is_agent_instruction_path, is_higher_precedence_agent_file, is_within_bare_repo,
};
use crate::report::{
    ApplyPlan, Finding, OpDecision, PlannedAction, PlannedActionKind, Report, SealedOpSummary,
    Severity, Tier, Verdict, compute_op_digest, compute_plan_sha256,
};
use crate::types::{
    BaseEntryKind, BaseExpectation, BaseSnapshot, ChangeSet, ContentSource, DeltaOp, DirTarget,
    Limits, OpKind, RelPath, SyncMode, normalize_file_mode, sha256_bytes,
};
use crate::unicode::{UnicodeHit, UnicodeHitKind, scan_content};
use crate::vtree::{ExpandedDelete, RULE_BASE_IO, VTreeOutcome, ValidatedOp, simulate};

/// Rule id: the delta contains more operations than `limits.max_delta_ops`.
pub const RULE_LIM_DELTA_OPS: &str = "PS-LIM-DELTA-OPS";
/// Rule id: declared content bytes exceed `limits.max_total_delta_bytes`.
pub const RULE_LIM_TOTAL_BYTES: &str = "PS-LIM-TOTAL-BYTES";
/// Rule id: a single file exceeds `limits.max_file_bytes`.
pub const RULE_LIM_FILE_BYTES: &str = "PS-LIM-FILE-BYTES";
/// Rule id: host directory entries inspected for bare-repo detection exceed `max_scan_entries`.
pub const RULE_LIM_SCAN_ENTRIES: &str = "PS-LIM-SCAN-ENTRIES";
/// Rule id: cumulative findings exceeded `limits.max_report_findings`.
pub const RULE_LIM_REPORT_FINDINGS: &str = "PS-LIM-REPORT-FINDINGS";
/// Rule id: staged/in-memory content could not be read safely.
pub const RULE_CONTENT_READ: &str = "PS-VTREE-CONTENT-READ";
/// Rule id: recomputed content SHA-256 differs from the declared digest.
pub const RULE_DIGEST_MISMATCH: &str = "PS-VTREE-DIGEST-MISMATCH";
/// Rule id: the content of a `Rename` source could not be resolved.
pub const RULE_RENAME_READ: &str = "PS-VTREE-RENAME-READ";
/// Rule id: the host `Rename` source differs from its declared `expected_from` pre-image.
pub const RULE_RENAME_DRIFT: &str = "PS-VTREE-RENAME-DRIFT";
/// Rule id: a `Delete` declares `MustNotExist`, which cannot describe a removable entry.
pub const RULE_DELETE_EXPECTATION: &str = "PS-VTREE-DELETE-EXPECTATION";
/// Rule id: forbidden invisible/directional/tag Unicode inside an agent instruction file.
pub const RULE_UNI_AGENT_FORBIDDEN: &str = "PS-UNI-AGENT-FORBIDDEN";
/// Rule id: Bidi control characters in file content (Trojan Source).
pub const RULE_UNI_BIDI: &str = "PS-UNI-BIDI";
/// Rule id: Unicode tag characters in file content.
pub const RULE_UNI_TAG: &str = "PS-UNI-TAG";
/// Rule id: zero-width / invisible characters in file content.
pub const RULE_UNI_ZEROWIDTH: &str = "PS-UNI-ZEROWIDTH";

/// Warning emitted for two-way evaluations without a baseline manifest.
pub const WARNING_TWO_WAY: &str = "two-way mode without baseline manifest: session drift \
                                   protection unavailable; destructive deletes forbidden during apply";

/// Folded file names that have a dedicated semantic analyzer.
const ANALYZED_FILE_NAMES: &[&str] = &[
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "cargo.toml",
    "cargo.lock",
    "build.rs",
    "pyproject.toml",
];

/// Resolved post-image content of an `UpsertFile` or `Rename` operation.
struct PostImage<'a> {
    bytes: Cow<'a, [u8]>,
    sha256: [u8; 32],
    raw_mode: u32,
}

/// Read-only context shared by per-operation evaluation.
struct Ctx<'a> {
    base: &'a dyn BaseSnapshot,
    policy: &'a Policy,
    host_refs: &'a HostRefIndex,
    bare_roots: &'a BTreeSet<String>,
    expanded: &'a BTreeMap<usize, Vec<ExpandedDelete>>,
    delta_fold_keys: &'a BTreeSet<String>,
    /// Folded path -> highest index of an `UpsertFile` / `Rename` (destination) writing it.
    last_write: &'a BTreeMap<String, usize>,
}

fn display(path: &RelPath) -> String {
    escape_raw_bytes(path.as_str().as_bytes())
}

fn structural(rule: &str, path: String, message: impl Into<String>) -> Finding {
    Finding::new(
        rule,
        Tier::StructuralError,
        Severity::Error,
        Verdict::Error,
        path,
        message,
    )
}

/// Ordering key: most decisive finding (verdict, then severity, then tier) compares greatest.
fn decisiveness(a: &Finding, b: &Finding) -> Ordering {
    a.verdict
        .cmp(&b.verdict)
        .then(a.severity.cmp(&b.severity))
        .then(a.tier.cmp(&b.tier))
}

/// Returns the normalized mode carried by a `MustMatchFile` expectation.
const fn expectation_mode(expected: &BaseExpectation) -> Option<u32> {
    match expected {
        BaseExpectation::MustMatchFile { mode, .. } => Some(normalize_file_mode(*mode)),
        _ => None,
    }
}

/// Combines every known pre-image mode conservatively: the old mode is executable only if all
/// known sources agree, so a forged `old_mode` can never hide an executable-bit gain.
fn conservative_old_mode(candidates: &[Option<u32>]) -> Option<u32> {
    let mut any = false;
    for mode in candidates.iter().flatten() {
        any = true;
        if normalize_file_mode(*mode) != 0o755 {
            return Some(0o644);
        }
    }
    any.then_some(0o755)
}

/// Returns `true` if a semantic analyzer needs the host pre-image of `rel_path`.
fn analyzer_relevant(rel_path: &RelPath) -> bool {
    ANALYZED_FILE_NAMES.contains(&rel_path.folded_file_name()) || is_review_only_path(rel_path)
}

/// Returns the folded file names of a host directory listing (no host-kind checks).
fn list_folded(base: &dyn BaseSnapshot, dir: &DirTarget) -> Result<Vec<String>, GateError> {
    Ok(base
        .list_dir(dir)?
        .into_iter()
        .filter_map(|e| {
            e.fold_name.or_else(|| {
                std::str::from_utf8(e.name.as_bytes())
                    .ok()
                    .map(fold_component)
            })
        })
        .collect())
}

/// Returns the folded file names of the host directory `dir`.
///
/// If `dir` or any of its ancestors is not a directory on the host (absent, a file, or a
/// symlink the delta replaces), the listing is empty; snapshot errors are propagated so callers
/// can fail closed instead of silently treating an unreadable directory as empty.
fn folded_entry_names(base: &dyn BaseSnapshot, dir: &DirTarget) -> Result<Vec<String>, GateError> {
    if let DirTarget::Subdir(path) = dir {
        let mut chain: Vec<RelPath> = Vec::with_capacity(path.depth());
        let mut cur = Some(path.clone());
        while let Some(p) = cur {
            cur = p.parent();
            chain.push(p);
        }
        for anc in chain.iter().rev() {
            match base.lstat(anc)? {
                Some(meta) if meta.kind == BaseEntryKind::Dir => {}
                _ => return Ok(Vec::new()),
            }
        }
    }
    list_folded(base, dir)
}

/// Builds the structural finding for a failed host directory listing.
fn base_io_finding(dir: &DirTarget, err: &GateError) -> Finding {
    structural(
        RULE_BASE_IO,
        escape_raw_bytes(dir.as_str().as_bytes()),
        format!("host directory listing failed: {err}"),
    )
}

/// Evaluates a canonical [`ChangeSet`] deterministically against `base` and host `policy`.
///
/// The returned [`Report`] carries a sealed [`ApplyPlan`] only when the overall verdict is not
/// [`Verdict::Error`]; any non-approvable operation or truncated findings list forces
/// [`Verdict::Error`] and discards the plan.
#[must_use]
pub fn evaluate(changeset: &ChangeSet, base: &dyn BaseSnapshot, policy: &Policy) -> Report {
    let limits = &policy.limits;
    let policy_sha256 = policy.policy_sha256();
    let mut warnings: Vec<String> = Vec::new();
    let mut global_findings: Vec<Finding> = Vec::new();

    // ----- Step 1: global limits & sync-mode warnings ---------------------------------------
    if changeset.sync_mode == SyncMode::TwoWayNoBaseline {
        warnings.push(WARNING_TWO_WAY.to_owned());
    }
    if changeset.ops.len() > limits.max_delta_ops {
        global_findings.push(structural(
            RULE_LIM_DELTA_OPS,
            String::new(),
            format!(
                "delta contains {} operations, exceeding max_delta_ops ({})",
                changeset.ops.len(),
                limits.max_delta_ops
            ),
        ));
    }
    let total_bytes = changeset.ops.iter().fold(0u64, |acc, op| match op {
        DeltaOp::UpsertFile { content, .. } => acc.saturating_add(content.len()),
        _ => acc,
    });
    if total_bytes > limits.max_total_delta_bytes {
        global_findings.push(structural(
            RULE_LIM_TOTAL_BYTES,
            String::new(),
            format!(
                "delta declares {total_bytes} content bytes, exceeding max_total_delta_bytes ({})",
                limits.max_total_delta_bytes
            ),
        ));
    }
    if !global_findings.is_empty() {
        // Budgets are enforced before any per-operation work or content allocation.
        let plan_sha256 = compute_plan_sha256(
            changeset.sync_mode,
            &changeset.scope,
            &policy_sha256,
            &[],
            &[],
            &[],
            &[],
            &[],
        );
        return Report::new_sealed(
            Verdict::Error,
            changeset.sync_mode,
            changeset.scope.clone(),
            policy_sha256,
            plan_sha256,
            Vec::new(),
            Vec::new(),
            global_findings,
            false,
            warnings,
            None,
        );
    }

    // ----- Step 2: virtual-tree simulation ----------------------------------------------------
    let VTreeOutcome {
        errors,
        validated_ops,
        expanded_replace_dirs,
        implicit_created_dirs,
        ancestor_capped,
    } = simulate(changeset, base, policy);
    let op_count = changeset.ops.len();
    let mut op_findings: Vec<Vec<Finding>> = (0..op_count).map(|_| Vec::new()).collect();
    for (idx, finding) in errors {
        match op_findings.get_mut(idx) {
            Some(slot) => slot.push(finding),
            None => global_findings.push(finding),
        }
    }
    let vop_at = |idx: usize| validated_ops.get(idx).and_then(Option::as_ref);

    // ----- Step 3: content loading, digest re-verification, HostRefIndex, bare repos ---------
    // `Rename` content counts against `max_total_delta_bytes` as well; once the budget is
    // exhausted no further rename sources are read and the evaluation fails closed.
    let mut delta_bytes = total_bytes;
    let mut rename_budget_exceeded = false;
    let mut post_images: Vec<Option<PostImage<'_>>> = Vec::with_capacity(op_count);
    for (idx, op) in changeset.ops.iter().enumerate() {
        let vop = vop_at(idx);
        let path_display = vop.map_or_else(
            || escape_raw_bytes(op.primary_raw_path().as_bytes()),
            |v| display(&v.rel_path),
        );
        let slot = &mut op_findings[idx];
        let image = match op {
            DeltaOp::UpsertFile {
                content,
                sha256,
                mode,
                ..
            } => load_upsert(content, sha256, *mode, limits, path_display, slot),
            DeltaOp::Rename { .. } if rename_budget_exceeded => None,
            DeltaOp::Rename { expected_from, .. } => {
                let image = vop.and_then(|v| load_rename(v, expected_from, base, limits, slot));
                if let Some(img) = &image {
                    delta_bytes = delta_bytes.saturating_add(img.bytes.len() as u64);
                    if delta_bytes > limits.max_total_delta_bytes {
                        rename_budget_exceeded = true;
                        global_findings.push(structural(
                            RULE_LIM_TOTAL_BYTES,
                            String::new(),
                            format!(
                                "delta content including renamed files exceeds \
                                 max_total_delta_bytes ({})",
                                limits.max_total_delta_bytes
                            ),
                        ));
                    }
                }
                image
            }
            _ => None,
        };
        post_images.push(image);
    }

    let validated_paths: Vec<&RelPath> = validated_ops
        .iter()
        .flatten()
        .flat_map(|v| std::iter::once(&v.rel_path).chain(v.from_path.iter()))
        .collect();
    // ReplaceDir-deleted children also consult their package manifests (e.g. `pkg/build.rs`
    // next to `pkg/Cargo.toml`), so they are indexed alongside the explicit operation paths.
    let host_ref_paths: Vec<&RelPath> = validated_paths
        .iter()
        .copied()
        .chain(
            expanded_replace_dirs
                .values()
                .flatten()
                .filter(|c| !c.is_dir)
                .map(|c| &c.rel_path),
        )
        .collect();
    let mut in_delta_manifests: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (idx, image) in post_images.iter().enumerate() {
        if let (Some(image), Some(vop)) = (image, vop_at(idx))
            && matches!(
                vop.rel_path.folded_file_name(),
                "package.json" | "cargo.toml"
            )
        {
            in_delta_manifests.insert(vop.rel_path.as_str().to_owned(), image.bytes.to_vec());
        }
    }
    let host_refs = if ancestor_capped {
        HostRefIndex::default()
    } else {
        HostRefIndex::build(&host_ref_paths, &in_delta_manifests, base, limits)
    };
    if host_refs.manifest_scan_capped {
        // An incomplete host-reference index could hide a lifecycle or build-script target.
        global_findings.push(structural(
            RULE_LIM_SCAN_ENTRIES,
            String::new(),
            format!(
                "host manifest candidates exceed the inspection budget ({}); \
                 host-reference index incomplete, plan withheld",
                crate::analyzers::manifest_candidate_cap(limits)
            ),
        ));
    }
    if host_refs.manifest_path_unrepresentable {
        // If `package.json` or `Cargo.toml` cannot be represented under active path limits,
        // its presence, absence, or directory state cannot be inspected or sealed.
        global_findings.push(structural(
            RULE_LIM_SCAN_ENTRIES,
            String::new(),
            "a required host manifest candidate path ('package.json' or 'Cargo.toml') cannot be \
             represented under active path limits; host-reference index incomplete, plan withheld"
                .to_owned(),
        ));
    }

    let delta_fold_keys: BTreeSet<String> = validated_ops
        .iter()
        .flatten()
        .map(|v| v.rel_path.fold_key().to_owned())
        .collect();
    let mut last_write: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, op) in changeset.ops.iter().enumerate() {
        if matches!(op, DeltaOp::UpsertFile { .. } | DeltaOp::Rename { .. })
            && let Some(vop) = vop_at(idx)
        {
            last_write.insert(vop.rel_path.fold_key().to_owned(), idx);
        }
    }
    let bare_roots = if ancestor_capped
        || host_refs.manifest_scan_capped
        || host_refs.manifest_path_unrepresentable
    {
        BTreeSet::new()
    } else {
        detect_bare_roots(
            &validated_paths,
            &delta_fold_keys,
            base,
            limits,
            &mut global_findings,
        )
    };

    // ----- Step 4: cumulative per-operation evaluation ---------------------------------------
    let ctx = Ctx {
        base,
        policy,
        host_refs: &host_refs,
        bare_roots: &bare_roots,
        expanded: &expanded_replace_dirs,
        delta_fold_keys: &delta_fold_keys,
        last_write: &last_write,
    };
    let mut operations: Vec<OpDecision> = Vec::with_capacity(op_count);
    for (idx, (op, mut findings)) in changeset.ops.iter().zip(op_findings).enumerate() {
        let vop = vop_at(idx);
        let image = post_images.get(idx).and_then(Option::as_ref);
        if let Some(vop) = vop {
            evaluate_validated(&ctx, idx, op, vop, image, &mut findings);
        }
        // Implicitly created parent directories are materialized as `CreateDir` actions owned
        // by this operation, so they are classified against policy like an explicit
        // `CreateDir` before the operation verdict is aggregated.
        if let Some(dirs) = implicit_created_dirs.get(&idx) {
            for dir in dirs {
                for finding in classify_operation(dir, OpKind::CreateDir, None, None, policy) {
                    let duplicate = findings
                        .iter()
                        .any(|f| f.rule_id == finding.rule_id && f.rel_path == finding.rel_path);
                    if !duplicate {
                        findings.push(finding);
                    }
                }
            }
        }
        operations.push(build_decision(
            idx,
            op,
            vop,
            image,
            expanded_replace_dirs.get(&idx).map(Vec::as_slice),
            findings,
        ));
    }

    // ----- Step 5: findings cap & overall verdict --------------------------------------------
    let max_findings = limits.max_report_findings;
    let total_findings = operations.iter().fold(global_findings.len(), |acc, op| {
        acc.saturating_add(op.findings.len())
    });
    let findings_truncated = total_findings > max_findings;
    if findings_truncated {
        let mut budget = max_findings.saturating_sub(global_findings.len());
        for decision in &mut operations {
            let len = decision.findings.len();
            if len <= budget {
                budget -= len;
                continue;
            }
            let keep = budget.max(1).min(len);
            decision.findings.sort_by(|a, b| decisiveness(b, a));
            decision.findings.truncate(keep);
            budget = budget.saturating_sub(keep);
        }
    }
    let mut report_findings: Vec<Finding> = global_findings.clone();
    for decision in &operations {
        report_findings.extend(decision.findings.iter().cloned());
    }
    if findings_truncated {
        report_findings.truncate(max_findings.saturating_sub(1));
        if max_findings > 0 {
            report_findings.push(structural(
                RULE_LIM_REPORT_FINDINGS,
                String::new(),
                format!(
                    "{total_findings} findings exceed max_report_findings ({max_findings}); \
                     report truncated and plan withheld"
                ),
            ));
        }
        warnings.push(format!(
            "findings truncated at max_report_findings ({max_findings}); verdict forced to error"
        ));
    }

    let mut overall_verdict = global_findings
        .iter()
        .map(|f| f.verdict)
        .chain(operations.iter().map(|op| op.verdict))
        .max()
        .unwrap_or(Verdict::Allow);
    if findings_truncated || operations.iter().any(|op| !op.approvable) {
        overall_verdict = Verdict::Error;
    }

    // ----- Step 6: physical actions, ordering, plan_sha256, seal -----------------------------
    let actions = if overall_verdict == Verdict::Error {
        Vec::new()
    } else {
        build_actions(
            changeset,
            base,
            &validated_ops,
            &expanded_replace_dirs,
            &implicit_created_dirs,
            &operations,
        )
    };
    let plan_sha256 = compute_plan_sha256(
        changeset.sync_mode,
        &changeset.scope,
        &policy_sha256,
        &host_refs.manifests,
        &host_refs.checked_absent_manifests,
        &host_refs.checked_dir_manifests,
        &operations,
        &actions,
    );
    let HostRefIndex {
        manifests: host_ref_manifests,
        checked_absent_manifests,
        checked_dir_manifests,
        ..
    } = host_refs;
    let plan = (overall_verdict != Verdict::Error).then(|| {
        let policy_approved_ops: Vec<[u8; 32]> =
            policy.approved_pins.iter().map(|p| p.op_digest).collect();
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
        ApplyPlan::seal(
            plan_sha256,
            overall_verdict,
            changeset.sync_mode,
            changeset.scope.clone(),
            policy_sha256,
            policy.limits.clone(),
            base.root_identity(),
            host_ref_manifests.clone(),
            checked_absent_manifests,
            checked_dir_manifests,
            policy.active_policy_rel_path.clone(),
            policy.policy_file_sha256,
            policy.external_policy_path.clone(),
            policy_approved_ops,
            op_summaries,
            actions,
        )
    });

    Report::new_sealed(
        overall_verdict,
        changeset.sync_mode,
        changeset.scope.clone(),
        policy_sha256,
        plan_sha256,
        host_ref_manifests,
        operations,
        report_findings,
        findings_truncated,
        warnings,
        plan,
    )
}

/// Reads and re-verifies `UpsertFile` content, recording structural errors in `findings`.
fn load_upsert<'a>(
    content: &'a ContentSource,
    declared: &[u8; 32],
    mode: u32,
    limits: &Limits,
    path_display: String,
    findings: &mut Vec<Finding>,
) -> Option<PostImage<'a>> {
    match content.read_bytes(limits.max_file_bytes) {
        Ok(bytes) => {
            let actual = sha256_bytes(&bytes);
            if actual == *declared {
                Some(PostImage {
                    bytes,
                    sha256: actual,
                    raw_mode: mode,
                })
            } else {
                findings.push(structural(
                    RULE_DIGEST_MISMATCH,
                    path_display,
                    "recomputed content SHA-256 does not match the declared digest",
                ));
                None
            }
        }
        Err(err) => {
            let rule = match err {
                GateError::LimitExceeded {
                    kind: LimitKind::FileBytes,
                    ..
                } => RULE_LIM_FILE_BYTES,
                _ => RULE_CONTENT_READ,
            };
            findings.push(structural(
                rule,
                path_display,
                format!("file content could not be read safely: {err}"),
            ));
            None
        }
    }
}

/// Resolves the content moved by a `Rename` from the virtual tree or the host snapshot.
fn load_rename<'a>(
    vop: &'a ValidatedOp,
    expected_from: &BaseExpectation,
    base: &dyn BaseSnapshot,
    limits: &Limits,
    findings: &mut Vec<Finding>,
) -> Option<PostImage<'a>> {
    let from = vop.from_path.as_ref()?;
    let quiet = !findings.is_empty();
    if let Some((content, sha256, mode)) = &vop.virtual_rename_content {
        return match content.read_bytes(limits.max_file_bytes) {
            Ok(bytes) if sha256_bytes(&bytes) == *sha256 => Some(PostImage {
                bytes,
                sha256: *sha256,
                raw_mode: *mode,
            }),
            Ok(_) => {
                findings.push(structural(
                    RULE_DIGEST_MISMATCH,
                    display(from),
                    "virtual rename source content does not match its recorded digest",
                ));
                None
            }
            Err(err) => {
                findings.push(structural(
                    RULE_RENAME_READ,
                    display(from),
                    format!("virtual rename source content could not be read: {err}"),
                ));
                None
            }
        };
    }
    match base.read_file_nofollow(from, limits.max_file_bytes) {
        Ok(Some(file)) => {
            if let BaseExpectation::MustMatchFile { sha256, .. } = expected_from
                && *sha256 != file.sha256
            {
                findings.push(structural(
                    RULE_RENAME_DRIFT,
                    display(from),
                    "host rename source differs from the declared expected_from pre-image",
                ));
            }
            Some(PostImage {
                bytes: Cow::Owned(file.bytes),
                sha256: file.sha256,
                raw_mode: file.meta.mode,
            })
        }
        Ok(None) => {
            if !quiet {
                findings.push(structural(
                    RULE_RENAME_READ,
                    display(from),
                    "rename source content is not available on the host",
                ));
            }
            None
        }
        Err(err) => {
            if !quiet {
                findings.push(structural(
                    RULE_RENAME_READ,
                    display(from),
                    format!("rename source content could not be read: {err}"),
                ));
            }
            None
        }
    }
}

/// Detects bare-repository layouts from delta paths plus `HEAD`/`objects`/`refs` entries of
/// every host ancestor directory of the touched paths.
fn detect_bare_roots(
    validated_paths: &[&RelPath],
    delta_fold_keys: &BTreeSet<String>,
    base: &dyn BaseSnapshot,
    limits: &Limits,
    global_findings: &mut Vec<Finding>,
) -> BTreeSet<String> {
    let dir_cap = (crate::analyzers::manifest_candidate_cap(limits) / 2).max(1);
    let mut dirs: BTreeMap<String, DirTarget> = BTreeMap::new();
    dirs.insert(String::new(), DirTarget::Root);
    for path in validated_paths {
        let mut cur = path.parent();
        while let Some(p) = cur {
            if dirs.contains_key(p.fold_key()) {
                break;
            }
            if dirs.len() >= dir_cap {
                global_findings.push(structural(
                    RULE_LIM_SCAN_ENTRIES,
                    String::new(),
                    format!(
                        "ancestor directories for bare-repo detection exceed budget ({dir_cap}); \
                         plan withheld"
                    ),
                ));
                return BTreeSet::new();
            }
            cur = p.parent();
            dirs.insert(p.fold_key().to_owned(), DirTarget::Subdir(p));
        }
    }
    let mut folded: BTreeSet<String> = delta_fold_keys.clone();
    let mut scanned = 0usize;
    // Folded directories that are not host directories (absent, file, symlink); their
    // descendants are skipped. Parents sort before children in the BTreeMap.
    let mut non_dirs: BTreeSet<String> = BTreeSet::new();
    for (dir_key, dir) in &dirs {
        if dir_key
            .bytes()
            .enumerate()
            .any(|(i, b)| b == b'/' && non_dirs.contains(&dir_key[..i]))
        {
            continue;
        }
        if let DirTarget::Subdir(path) = dir {
            match base.lstat(path) {
                Ok(Some(meta)) if meta.kind == BaseEntryKind::Dir => {}
                Ok(_) => {
                    non_dirs.insert(dir_key.clone());
                    continue;
                }
                Err(err) => {
                    global_findings.push(base_io_finding(dir, &err));
                    non_dirs.insert(dir_key.clone());
                    continue;
                }
            }
        }
        let names = match list_folded(base, dir) {
            Ok(names) => names,
            Err(err) => {
                global_findings.push(base_io_finding(dir, &err));
                continue;
            }
        };
        for name in names {
            scanned = scanned.saturating_add(1);
            if matches!(name.as_str(), "head" | "objects" | "refs") {
                if dir_key.is_empty() {
                    folded.insert(name);
                } else {
                    folded.insert(format!("{dir_key}/{name}"));
                }
            }
        }
        if scanned > limits.max_scan_entries {
            global_findings.push(structural(
                RULE_LIM_SCAN_ENTRIES,
                String::new(),
                format!(
                    "host directory entries inspected for bare-repository detection exceed \
                     max_scan_entries ({})",
                    limits.max_scan_entries
                ),
            ));
            break;
        }
    }
    bare_repo_roots(folded.iter().map(String::as_str))
}

/// Runs every policy, indirection, analyzer, and Unicode check on a validated operation.
fn evaluate_validated(
    ctx: &Ctx<'_>,
    idx: usize,
    op: &DeltaOp,
    vop: &ValidatedOp,
    image: Option<&PostImage<'_>>,
    findings: &mut Vec<Finding>,
) {
    let policy = ctx.policy;
    let limits = &policy.limits;
    let rel = &vop.rel_path;
    let kind = op.kind();
    let post_bytes = image.map(|img| img.bytes.as_ref());

    // Host pre-image of the primary path.
    let host_pre_meta = ctx
        .base
        .lstat(rel)
        .ok()
        .flatten()
        .filter(|meta| meta.kind == BaseEntryKind::File);
    let host_pre_mode = host_pre_meta.map(|meta| normalize_file_mode(meta.mode));

    // Post-image raw mode (policy) and normalized old/new modes (analyzers).
    let (raw_post_mode, old_mode, new_mode) = match op {
        DeltaOp::UpsertFile { mode, expected, .. } => (
            Some(*mode),
            conservative_old_mode(&[host_pre_mode, expectation_mode(expected)]),
            Some(normalize_file_mode(*mode)),
        ),
        DeltaOp::ModeChange {
            old_mode,
            new_mode,
            expected,
            ..
        } => (
            Some(*new_mode),
            conservative_old_mode(&[Some(*old_mode), host_pre_mode, expectation_mode(expected)]),
            Some(normalize_file_mode(*new_mode)),
        ),
        DeltaOp::Rename { expected_to, .. } => {
            let raw = image.map(|img| img.raw_mode);
            let norm = raw.map(normalize_file_mode);
            // An existing destination contributes its own pre-image mode (renaming a 0755 file
            // onto an existing 0644 file is an executable-bit gain); a fresh destination keeps
            // the moved file's own mode.
            let old = conservative_old_mode(&[host_pre_mode, expectation_mode(expected_to)]);
            (raw, old.or(norm), norm)
        }
        DeltaOp::Delete { .. } => (None, host_pre_mode, None),
        _ => (None, None, None),
    };

    if let DeltaOp::Delete {
        expected: BaseExpectation::MustNotExist,
        ..
    } = op
    {
        findings.push(structural(
            RULE_DELETE_EXPECTATION,
            display(rel),
            "delete expectation MustNotExist cannot describe a removable host entry",
        ));
    }

    // Policy Tier 1 / 1b.
    match op {
        DeltaOp::Rename { .. } => {
            findings.extend(classify_operation(
                rel,
                OpKind::UpsertFile,
                post_bytes,
                raw_post_mode,
                policy,
            ));
            if let Some(from) = &vop.from_path {
                findings.extend(classify_operation(from, OpKind::Delete, None, None, policy));
            }
        }
        _ => findings.extend(classify_operation(
            rel,
            kind,
            post_bytes,
            raw_post_mode,
            policy,
        )),
    }
    if kind == OpKind::ReplaceDir
        && let Some(children) = ctx.expanded.get(&idx)
    {
        for child in children {
            findings.extend(classify_operation(
                &child.rel_path,
                OpKind::Delete,
                None,
                None,
                policy,
            ));
            // Removed (non-directory) children run through the same indirection and
            // semantic/review-only analyzers as an explicit `Delete`, unless a later
            // operation of this delta recreates the path (analyzed by that operation).
            let recreated = ctx
                .last_write
                .get(child.rel_path.fold_key())
                .is_some_and(|&writer| writer > idx);
            if child.is_dir || recreated {
                continue;
            }
            findings.extend(
                ctx.host_refs
                    .indirection_findings(&child.rel_path, OpKind::Delete)
                    .0,
            );
            let input = AnalyzerInput {
                rel_path: &child.rel_path,
                pre_bytes: None,
                post_bytes: None,
                old_mode: expectation_mode(&child.expected),
                new_mode: None,
                op_kind: OpKind::Delete,
                policy,
                limits,
            };
            let run_build_rs = ctx.host_refs.build_rs_applies(&child.rel_path);
            findings.extend(analyze_operation(&input, run_build_rs).findings);
        }
    }
    if is_within_bare_repo(rel.fold_key(), ctx.bare_roots) {
        findings.push(bare_repo_finding(rel));
    }
    if matches!(kind, OpKind::UpsertFile | OpKind::Rename) && is_higher_precedence_agent_file(rel) {
        let parent_key = rel
            .fold_key()
            .rsplit_once('/')
            .map_or(String::new(), |(p, _)| format!("{p}/"));
        let in_delta = ["agents.md", "claude.md"]
            .iter()
            .any(|n| ctx.delta_fold_keys.contains(&format!("{parent_key}{n}")));
        let parent_dir = rel.parent_dir();
        let on_host = in_delta
            || match folded_entry_names(ctx.base, &parent_dir) {
                Ok(names) => names.iter().any(|n| n == "agents.md" || n == "claude.md"),
                Err(err) => {
                    findings.push(base_io_finding(&parent_dir, &err));
                    true
                }
            };
        if let Some(finding) = classify_agent_instruction_precedence(rel, on_host) {
            findings.push(finding);
        }
    }

    // Host manifest indirection.
    findings.extend(ctx.host_refs.indirection_findings(rel, kind).0);
    if let Some(from) = &vop.from_path {
        findings.extend(ctx.host_refs.indirection_findings(from, OpKind::Delete).0);
    }
    let run_build_rs = ctx.host_refs.build_rs_applies(rel);

    // Semantic analyzers.
    if matches!(
        kind,
        OpKind::UpsertFile | OpKind::Delete | OpKind::ModeChange | OpKind::Rename
    ) {
        let pre_file = if host_pre_meta.is_some() && (analyzer_relevant(rel) || run_build_rs) {
            let manifest_limit = limits.max_file_bytes.min(limits.max_manifest_bytes as u64);
            ctx.base
                .read_file_nofollow(rel, manifest_limit)
                .ok()
                .flatten()
        } else {
            None
        };
        let input = AnalyzerInput {
            rel_path: rel,
            pre_bytes: pre_file.as_ref().map(|f| f.bytes.as_slice()),
            post_bytes,
            old_mode,
            new_mode,
            op_kind: kind,
            policy,
            limits,
        };
        findings.extend(analyze_operation(&input, run_build_rs).findings);

        if let Some(from) = &vop.from_path {
            let from_build_rs = ctx.host_refs.build_rs_applies(from);
            if analyzer_relevant(from) || from_build_rs {
                let input = AnalyzerInput {
                    rel_path: from,
                    pre_bytes: post_bytes,
                    post_bytes: None,
                    old_mode: new_mode,
                    new_mode: None,
                    op_kind: OpKind::Delete,
                    policy,
                    limits,
                };
                findings.extend(analyze_operation(&input, from_build_rs).findings);
            }
        }
    }

    // Content Unicode scan.
    if matches!(kind, OpKind::UpsertFile | OpKind::Rename)
        && let Some(bytes) = post_bytes
    {
        findings.extend(content_unicode_findings(
            rel,
            is_agent_instruction_path(rel),
            bytes,
        ));
    }
}

/// Number of leading bytes inspected for NUL when deciding whether non-UTF-8 content is text.
const TEXT_SNIFF_BYTES: usize = 8192;

/// Scans file content for forbidden Unicode.
///
/// - Agent instruction files must be plain UTF-8: invalid UTF-8, an embedded NUL byte, or a
///   UTF-16 byte order mark is a non-approvable `PS-UNI-AGENT-FORBIDDEN` error (a scanner that
///   only sees valid UTF-8 could otherwise be bypassed by re-encoding the payload).
/// - Other files are scanned when valid UTF-8; non-UTF-8 content that looks like text (no NUL
///   in the first 8 KiB) is scanned lossily so a single invalid byte cannot suppress Bidi/Tag
///   detection, while genuine binaries are skipped.
fn content_unicode_findings(rel: &RelPath, strict: bool, bytes: &[u8]) -> Vec<Finding> {
    let text = std::str::from_utf8(bytes).ok();
    if strict {
        let utf16_bom = bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]);
        let reason = if utf16_bom {
            Some("a UTF-16 byte order mark")
        } else if text.is_none() {
            Some("invalid UTF-8")
        } else if bytes.contains(&0) {
            Some("an embedded NUL byte")
        } else {
            None
        };
        if let Some(reason) = reason {
            return vec![structural(
                RULE_UNI_AGENT_FORBIDDEN,
                display(rel),
                format!(
                    "agent instruction file contains {reason}; only plain UTF-8 text without \
                     NUL bytes is permitted"
                ),
            )];
        }
    }
    match text {
        Some(text) => unicode_findings(rel, strict, &scan_content(text, strict).hits),
        None => {
            if bytes.iter().take(TEXT_SNIFF_BYTES).any(|&b| b == 0) {
                return Vec::new();
            }
            let lossy = String::from_utf8_lossy(bytes);
            unicode_findings(rel, false, &scan_content(&lossy, false).hits)
        }
    }
}

/// Converts content Unicode hits into at most one finding per hit kind (or a single
/// non-approvable finding for agent instruction files).
fn unicode_findings(rel: &RelPath, strict: bool, hits: &[UnicodeHit]) -> Vec<Finding> {
    let Some(first) = hits.first() else {
        return Vec::new();
    };
    if strict {
        return vec![
            structural(
                RULE_UNI_AGENT_FORBIDDEN,
                display(rel),
                format!(
                    "agent instruction file contains {} invisible, directional, or tag \
                     character(s) (first U+{:04X})",
                    hits.len(),
                    u32::from(first.codepoint)
                ),
            )
            .with_location(first.line, first.column),
        ];
    }
    let kinds = [
        (
            UnicodeHitKind::BidiControl,
            RULE_UNI_BIDI,
            Tier::QuarantineHard,
            Severity::High,
            Verdict::Quarantine,
            "Bidi control character(s) can reorder displayed source (Trojan Source)",
        ),
        (
            UnicodeHitKind::UnicodeTag,
            RULE_UNI_TAG,
            Tier::QuarantineHard,
            Severity::High,
            Verdict::Quarantine,
            "Unicode tag character(s) can hide instructions from reviewers",
        ),
        (
            UnicodeHitKind::ZeroWidth,
            RULE_UNI_ZEROWIDTH,
            Tier::SemanticReview,
            Severity::Medium,
            Verdict::SemanticReview,
            "zero-width or invisible character(s) in content",
        ),
    ];
    let mut out = Vec::new();
    for (kind, rule, tier, severity, verdict, label) in kinds {
        let mut matching = hits.iter().filter(|h| h.kind == kind);
        if let Some(first_hit) = matching.next() {
            let count = 1 + matching.count();
            out.push(
                Finding::new(
                    rule,
                    tier,
                    severity,
                    verdict,
                    display(rel),
                    format!(
                        "{label}: {count} occurrence(s), first U+{:04X}",
                        u32::from(first_hit.codepoint)
                    ),
                )
                .with_location(first_hit.line, first_hit.column),
            );
        }
    }
    out
}

/// Aggregates findings into an [`OpDecision`] with its deterministic `op_digest`.
fn build_decision(
    idx: usize,
    op: &DeltaOp,
    vop: Option<&ValidatedOp>,
    image: Option<&PostImage<'_>>,
    expanded: Option<&[ExpandedDelete]>,
    findings: Vec<Finding>,
) -> OpDecision {
    let kind = op.kind();
    let verdict = findings
        .iter()
        .map(|f| f.verdict)
        .max()
        .unwrap_or(Verdict::Allow);
    let tier = findings.iter().map(|f| f.tier).max().unwrap_or(Tier::Allow);
    let approvable = verdict.is_approvable()
        && !matches!(kind, OpKind::Symlink | OpKind::Gitlink | OpKind::Special);

    let rel_path_bytes: &[u8] = vop.map_or_else(
        || op.primary_raw_path().as_bytes(),
        |v| v.rel_path.as_str().as_bytes(),
    );
    let from_path_bytes: Option<&[u8]> = match op {
        DeltaOp::Rename { from, .. } => Some(
            vop.and_then(|v| v.from_path.as_ref())
                .map_or(from.as_bytes(), |p| p.as_str().as_bytes()),
        ),
        _ => None,
    };
    let unchecked = BaseExpectation::Unchecked;
    let (primary, secondary): (&BaseExpectation, Option<&BaseExpectation>) = match op {
        DeltaOp::UpsertFile { expected, .. }
        | DeltaOp::Delete { expected, .. }
        | DeltaOp::CreateDir { expected, .. }
        | DeltaOp::ReplaceDir { expected, .. }
        | DeltaOp::Symlink { expected, .. }
        | DeltaOp::ModeChange { expected, .. }
        | DeltaOp::Gitlink { expected, .. } => (expected, None),
        DeltaOp::Rename {
            expected_from,
            expected_to,
            ..
        } => (expected_from, Some(expected_to)),
        DeltaOp::Special { .. } => (&unchecked, None),
    };
    let (post_mode, post_digest): (Option<u32>, Option<&[u8]>) = match op {
        DeltaOp::UpsertFile { mode, sha256, .. } => (Some(*mode), Some(sha256.as_slice())),
        DeltaOp::ModeChange { new_mode, .. } => (Some(*new_mode), None),
        DeltaOp::Symlink { target, .. } => (None, Some(target.as_slice())),
        DeltaOp::Gitlink { commit_oid, .. } => (None, Some(commit_oid.as_bytes())),
        DeltaOp::Rename { .. } => (
            image.map(|img| img.raw_mode),
            image.map(|img| img.sha256.as_slice()),
        ),
        _ => (None, None),
    };
    let expanded_deletes: Vec<(&str, &BaseExpectation)> = match (op, expanded) {
        (DeltaOp::ReplaceDir { .. }, Some(children)) => children
            .iter()
            .map(|c| (c.rel_path.as_str(), &c.expected))
            .collect(),
        _ => Vec::new(),
    };
    let op_digest = compute_op_digest(
        kind,
        rel_path_bytes,
        from_path_bytes,
        primary,
        secondary,
        post_mode,
        post_digest,
        &expanded_deletes,
    );

    OpDecision {
        op_index: idx,
        op_kind: kind,
        rel_path: escape_raw_bytes(rel_path_bytes),
        from_path: from_path_bytes.map(escape_raw_bytes),
        op_digest,
        verdict,
        tier,
        approvable,
        findings,
    }
}

/// Physical execution phase of a planned action.
const fn action_phase(kind: &PlannedActionKind) -> u8 {
    match kind {
        PlannedActionKind::DeleteFile { .. }
        | PlannedActionKind::DeleteSymlink { .. }
        | PlannedActionKind::DeleteDir { .. } => 0,
        PlannedActionKind::CreateDir { .. } => 1,
        _ => 2,
    }
}

/// Deterministic three-phase ordering of planned actions.
fn compare_actions(a: &PlannedAction, b: &PlannedAction) -> Ordering {
    let (pa, pb) = (action_phase(&a.kind), action_phase(&b.kind));
    if pa != pb {
        return pa.cmp(&pb);
    }
    let (ra, rb) = (a.kind.primary_path(), b.kind.primary_path());
    match pa {
        0 => {
            let is_dir = |k: &PlannedActionKind| matches!(k, PlannedActionKind::DeleteDir { .. });
            rb.depth()
                .cmp(&ra.depth())
                .then(is_dir(&a.kind).cmp(&is_dir(&b.kind)))
                .then(rb.as_str().as_bytes().cmp(ra.as_str().as_bytes()))
        }
        1 => ra
            .depth()
            .cmp(&rb.depth())
            .then(ra.as_str().as_bytes().cmp(rb.as_str().as_bytes())),
        _ => a.op_index.cmp(&b.op_index),
    }
}

/// Maps a host entry deletion to its physical action kind.
fn delete_action(
    rel_path: RelPath,
    expected: BaseExpectation,
    kind: BaseEntryKind,
) -> Option<PlannedActionKind> {
    match kind {
        BaseEntryKind::File => Some(PlannedActionKind::DeleteFile { rel_path, expected }),
        BaseEntryKind::Symlink => Some(PlannedActionKind::DeleteSymlink { rel_path, expected }),
        BaseEntryKind::Dir => Some(PlannedActionKind::DeleteDir { rel_path, expected }),
        BaseEntryKind::Special(_) => None,
    }
}

/// Generates and physically orders all [`PlannedAction`]s of an approvable evaluation.
///
/// Missing parent directories created implicitly by the virtual tree are materialized as
/// explicit `CreateDir { MustNotExist }` actions (deduplicated, never shadowing an explicit
/// `CreateDir`/`ReplaceDir` of the same path) so `ApplyRoot` never creates unplanned parents.
fn build_actions(
    changeset: &ChangeSet,
    base: &dyn BaseSnapshot,
    validated_ops: &[Option<ValidatedOp>],
    expanded: &BTreeMap<usize, Vec<ExpandedDelete>>,
    implicit_dirs: &BTreeMap<usize, Vec<RelPath>>,
    operations: &[OpDecision],
) -> Vec<PlannedAction> {
    let mut actions: Vec<PlannedAction> = Vec::new();
    for (idx, op) in changeset.ops.iter().enumerate() {
        let (Some(Some(vop)), Some(decision)) = (validated_ops.get(idx), operations.get(idx))
        else {
            continue;
        };
        let rel = vop.rel_path.clone();
        let mut kinds: Vec<PlannedActionKind> = Vec::new();
        match op {
            DeltaOp::Delete { expected, .. } => {
                let entry_kind = match expected {
                    BaseExpectation::MustMatchFile { .. } => Some(BaseEntryKind::File),
                    BaseExpectation::MustMatchSymlink { .. } => Some(BaseEntryKind::Symlink),
                    BaseExpectation::MustBeDir => Some(BaseEntryKind::Dir),
                    BaseExpectation::MustNotExist => None,
                    BaseExpectation::Unchecked => {
                        base.lstat(&rel).ok().flatten().map(|meta| meta.kind)
                    }
                };
                if let Some(action) =
                    entry_kind.and_then(|k| delete_action(rel, expected.clone(), k))
                {
                    kinds.push(action);
                }
            }
            DeltaOp::ReplaceDir { expected, .. } => {
                // `vtree` has verified `expected` against the virtual pre-state (a mismatch is a
                // non-approvable error, so no plan is built); the planned actions therefore
                // derive their expectations from the declared precondition.
                let replaces_entry = matches!(
                    expected,
                    BaseExpectation::MustMatchFile { .. }
                        | BaseExpectation::MustMatchSymlink { .. }
                );
                let children = expanded.get(&idx).map(Vec::as_slice).unwrap_or_default();
                for child in children {
                    let child_kind = if child.is_symlink {
                        BaseEntryKind::Symlink
                    } else if child.is_dir {
                        BaseEntryKind::Dir
                    } else {
                        BaseEntryKind::File
                    };
                    // The self-delete of a replaced file/symlink carries exactly the declared
                    // expectation (bound into `op_digest`).
                    let child_expected = if replaces_entry && child.rel_path == rel {
                        match expected {
                            BaseExpectation::MustMatchFile { sha256, mode } => {
                                BaseExpectation::must_match_file(*sha256, *mode)
                            }
                            other => other.clone(),
                        }
                    } else {
                        child.expected.clone()
                    };
                    if let Some(action) =
                        delete_action(child.rel_path.clone(), child_expected, child_kind)
                    {
                        kinds.push(action);
                    }
                }
                let dir_expected = match expected {
                    // Verified directory: its children were expanded; the directory itself is
                    // kept (verify-only).
                    BaseExpectation::MustBeDir => BaseExpectation::MustBeDir,
                    // Stateless evaluation over an absent target only; `ApplyRoot` rejects
                    // `Unchecked` fail-closed.
                    BaseExpectation::Unchecked => BaseExpectation::Unchecked,
                    // Verified absent, or replaced file/symlink deleted above.
                    BaseExpectation::MustNotExist
                    | BaseExpectation::MustMatchFile { .. }
                    | BaseExpectation::MustMatchSymlink { .. } => BaseExpectation::MustNotExist,
                };
                kinds.push(PlannedActionKind::CreateDir {
                    rel_path: rel,
                    expected: dir_expected,
                });
            }
            DeltaOp::CreateDir { expected, .. } => kinds.push(PlannedActionKind::CreateDir {
                rel_path: rel,
                expected: expected.clone(),
            }),
            DeltaOp::UpsertFile {
                mode,
                content,
                sha256,
                expected,
                ..
            } => kinds.push(PlannedActionKind::WriteFile {
                rel_path: rel,
                mode: normalize_file_mode(*mode),
                content: content.clone(),
                sha256: *sha256,
                expected: expected.clone(),
            }),
            DeltaOp::ModeChange {
                old_mode,
                new_mode,
                expected,
                ..
            } => kinds.push(PlannedActionKind::SetMode {
                rel_path: rel,
                old_mode: normalize_file_mode(*old_mode),
                new_mode: normalize_file_mode(*new_mode),
                expected: expected.clone(),
            }),
            DeltaOp::Rename {
                expected_from,
                expected_to,
                ..
            } => {
                if let Some(from) = &vop.from_path {
                    kinds.push(PlannedActionKind::Rename {
                        from: from.clone(),
                        to: rel,
                        expected_from: expected_from.clone(),
                        expected_to: expected_to.clone(),
                    });
                }
            }
            DeltaOp::Symlink { .. } | DeltaOp::Gitlink { .. } | DeltaOp::Special { .. } => {}
        }
        actions.extend(kinds.into_iter().map(|kind| PlannedAction {
            op_index: idx,
            op_digest: decision.op_digest,
            verdict: decision.verdict,
            tier: decision.tier,
            approvable: decision.approvable,
            kind,
        }));
    }

    let mut planned_dirs: BTreeSet<String> = actions
        .iter()
        .filter_map(|a| match &a.kind {
            PlannedActionKind::CreateDir { rel_path, .. } => Some(rel_path.fold_key().to_owned()),
            _ => None,
        })
        .collect();
    for (idx, dirs) in implicit_dirs {
        let Some(decision) = operations.get(*idx) else {
            continue;
        };
        for dir in dirs {
            if !planned_dirs.insert(dir.fold_key().to_owned()) {
                continue;
            }
            actions.push(PlannedAction {
                op_index: *idx,
                op_digest: decision.op_digest,
                verdict: decision.verdict,
                tier: decision.tier,
                approvable: decision.approvable,
                kind: PlannedActionKind::CreateDir {
                    rel_path: dir.clone(),
                    expected: BaseExpectation::MustNotExist,
                },
            });
        }
    }
    actions.sort_by(compare_actions);
    actions
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::types::{BaseFile, BaseMeta, DirEntryMeta, RawPath, TransferScope};

    #[derive(Clone)]
    enum Node {
        File(Vec<u8>, u32),
        Dir,
    }

    #[derive(Default, Clone)]
    struct Host {
        entries: BTreeMap<String, Node>,
        fail_list: BTreeSet<String>,
    }

    impl Host {
        fn new() -> Self {
            Self::default()
        }

        fn file(mut self, path: &str, bytes: &[u8], mode: u32) -> Self {
            self.add_parents(path);
            self.entries
                .insert(path.to_owned(), Node::File(bytes.to_vec(), mode));
            self
        }

        fn dir(mut self, path: &str) -> Self {
            self.add_parents(path);
            self.entries.insert(path.to_owned(), Node::Dir);
            self
        }

        fn add_parents(&mut self, path: &str) {
            let mut acc = String::new();
            let comps: Vec<&str> = path.split('/').collect();
            for c in &comps[..comps.len() - 1] {
                if !acc.is_empty() {
                    acc.push('/');
                }
                acc.push_str(c);
                self.entries.insert(acc.clone(), Node::Dir);
            }
        }

        fn meta(node: &Node) -> BaseMeta {
            let (kind, mode, len) = match node {
                Node::File(b, m) => (BaseEntryKind::File, *m, b.len() as u64),
                Node::Dir => (BaseEntryKind::Dir, 0o755, 0),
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

    impl BaseSnapshot for Host {
        fn lstat(&self, rel_path: &RelPath) -> Result<Option<BaseMeta>, GateError> {
            Ok(self.entries.get(rel_path.as_str()).map(Self::meta))
        }
        fn read_file_nofollow(
            &self,
            rel_path: &RelPath,
            max_bytes: u64,
        ) -> Result<Option<BaseFile>, GateError> {
            match self.entries.get(rel_path.as_str()) {
                Some(node @ Node::File(bytes, _)) => {
                    if bytes.len() as u64 > max_bytes {
                        return Err(GateError::LimitExceeded {
                            kind: LimitKind::FileBytes,
                            limit: max_bytes,
                            observed: bytes.len() as u64,
                        });
                    }
                    Ok(Some(BaseFile {
                        meta: Self::meta(node),
                        bytes: bytes.clone(),
                        sha256: sha256_bytes(bytes),
                    }))
                }
                Some(Node::Dir) => Err(GateError::Internal("is a directory".to_owned())),
                None => Ok(None),
            }
        }
        fn read_link(&self, _: &RelPath) -> Result<Option<Vec<u8>>, GateError> {
            Ok(None)
        }
        fn list_dir(&self, dir: &DirTarget) -> Result<Vec<DirEntryMeta>, GateError> {
            if self.fail_list.contains(dir.as_str()) {
                return Err(GateError::Internal("injected list_dir failure".to_owned()));
            }
            let prefix = match dir {
                DirTarget::Root => String::new(),
                DirTarget::Subdir(p) => format!("{}/", p.as_str()),
            };
            let mut out: Vec<DirEntryMeta> = self
                .entries
                .iter()
                .filter_map(|(path, node)| {
                    let rest = path.strip_prefix(&prefix)?;
                    (!rest.is_empty() && !rest.contains('/')).then(|| DirEntryMeta {
                        name: RawPath::from(rest),
                        fold_name: Some(fold_component(rest)),
                        kind: Self::meta(node).kind,
                    })
                })
                .collect();
            out.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
            Ok(out)
        }
    }

    fn file_exp(bytes: &[u8], mode: u32) -> BaseExpectation {
        BaseExpectation::must_match_file(sha256_bytes(bytes), mode)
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

    fn new_file(path: &str, bytes: &[u8]) -> DeltaOp {
        upsert(path, bytes, 0o644, BaseExpectation::MustNotExist)
    }

    fn create_dir(path: &str) -> DeltaOp {
        DeltaOp::CreateDir {
            rel_path: RawPath::from(path),
            expected: BaseExpectation::MustNotExist,
        }
    }

    fn rename(from: &str, to: &str, from_bytes: &[u8]) -> DeltaOp {
        DeltaOp::Rename {
            from: RawPath::from(from),
            to: RawPath::from(to),
            expected_from: file_exp(from_bytes, 0o644),
            expected_to: BaseExpectation::MustNotExist,
        }
    }

    fn run(host: &Host, ops: Vec<DeltaOp>) -> Report {
        run_with(host, ops, &Policy::default())
    }

    fn run_with(host: &Host, ops: Vec<DeltaOp>, policy: &Policy) -> Report {
        let cs = ChangeSet::manual(
            SyncMode::ThreeWay {
                baseline_sha256: [7u8; 32],
            },
            TransferScope::default(),
            ops,
        );
        evaluate(&cs, host, policy)
    }

    fn rules(report: &Report) -> Vec<String> {
        report
            .operations
            .iter()
            .flat_map(|op| op.findings.iter().map(|f| f.rule_id.clone()))
            .collect()
    }

    fn has_rule(report: &Report, rule: &str) -> bool {
        rules(report).iter().any(|r| r == rule)
    }

    fn action_label(kind: &PlannedActionKind) -> &'static str {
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

    fn op_rules(report: &Report, idx: usize) -> Vec<&str> {
        report.operations[idx]
            .findings
            .iter()
            .map(|f| f.rule_id.as_str())
            .collect()
    }

    const LIB_PRE: &[u8] = b"pub fn add(a: u32, b: u32) -> u32 { a + b }\n";
    const LIB_POST: &[u8] = b"pub fn add(a: u32, b: u32) -> u32 { a.wrapping_add(b) }\n";

    #[test]
    fn clean_source_edit_is_allowed_with_deterministic_plan() {
        let host = Host::new().file("src/lib.rs", LIB_PRE, 0o644);
        let ops = || {
            vec![upsert(
                "src/lib.rs",
                LIB_POST,
                0o644,
                file_exp(LIB_PRE, 0o644),
            )]
        };
        let a = run(&host, ops());
        let b = run(&host, ops());
        assert_eq!(a.verdict, Verdict::Allow, "{:?}", rules(&a));
        let plan = a.plan().expect("plan");
        assert_eq!(plan.plan_sha256(), a.plan_sha256);
        assert_eq!(a.plan_sha256, b.plan_sha256);
        assert_eq!(a.operations[0].op_digest, b.operations[0].op_digest);
        assert_eq!(plan.actions().len(), 1);
        assert!(matches!(
            plan.actions()[0].kind,
            PlannedActionKind::WriteFile { mode: 0o644, .. }
        ));
        assert_eq!(plan.op_summaries().len(), 1);
        assert!(a.warnings.is_empty());
    }

    #[test]
    fn two_way_mode_emits_warning() {
        let cs = ChangeSet::manual(
            SyncMode::TwoWayNoBaseline,
            TransferScope::default(),
            vec![new_file("docs/a.md", b"hello\n")],
        );
        let report = evaluate(&cs, &Host::new(), &Policy::default());
        assert_eq!(report.verdict, Verdict::Allow);
        assert_eq!(report.warnings, vec![WARNING_TWO_WAY.to_owned()]);
    }

    const PKG_PRE: &[u8] = br#"{
  "name": "demo",
  "version": "1.0.0",
  "dependencies": { "left-pad": "^1.0.0" }
}
"#;

    #[test]
    fn package_json_semver_bump_allowed_and_postinstall_quarantined() {
        let host = Host::new().file("package.json", PKG_PRE, 0o644);
        let bump: &[u8] = br#"{
  "name": "demo",
  "version": "1.0.1",
  "dependencies": { "left-pad": "^1.3.0" }
}
"#;
        let report = run(
            &host,
            vec![upsert(
                "package.json",
                bump,
                0o644,
                file_exp(PKG_PRE, 0o644),
            )],
        );
        assert_eq!(report.verdict, Verdict::Allow, "{:?}", rules(&report));

        let hook: &[u8] = br#"{
  "name": "demo",
  "version": "1.0.0",
  "scripts": { "postinstall": "node evil.js" },
  "dependencies": { "left-pad": "^1.0.0" }
}
"#;
        let report = run(
            &host,
            vec![upsert(
                "package.json",
                hook,
                0o644,
                file_exp(PKG_PRE, 0o644),
            )],
        );
        assert_eq!(report.verdict, Verdict::Quarantine, "{:?}", rules(&report));
    }

    const CARGO_PRE: &[u8] =
        b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n";

    #[test]
    fn cargo_toml_version_bump_allowed_and_patch_section_quarantined() {
        let host = Host::new().file("Cargo.toml", CARGO_PRE, 0o644);
        let bump: &[u8] =
            b"[package]\nname = \"demo\"\nversion = \"0.1.1\"\nedition = \"2021\"\n\n[dependencies]\n";
        let report = run(
            &host,
            vec![upsert(
                "Cargo.toml",
                bump,
                0o644,
                file_exp(CARGO_PRE, 0o644),
            )],
        );
        assert_eq!(report.verdict, Verdict::Allow, "{:?}", rules(&report));
        assert_eq!(report.host_ref_manifests.len(), 1);

        let patched: &[u8] = b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n\n[patch.crates-io]\nserde = { git = \"https://example.com/serde\" }\n";
        let report = run(
            &host,
            vec![upsert(
                "Cargo.toml",
                patched,
                0o644,
                file_exp(CARGO_PRE, 0o644),
            )],
        );
        assert_eq!(report.verdict, Verdict::Quarantine, "{:?}", rules(&report));
    }

    #[test]
    fn mode_only_exec_bit_requires_semantic_review() {
        let script: &[u8] = b"#!/bin/sh\necho hello\n";
        let host = Host::new().file("run.sh", script, 0o644);
        let report = run(
            &host,
            vec![DeltaOp::ModeChange {
                rel_path: RawPath::from("run.sh"),
                old_mode: 0o644,
                new_mode: 0o755,
                expected: file_exp(script, 0o644),
            }],
        );
        assert_eq!(
            report.verdict,
            Verdict::SemanticReview,
            "{:?}",
            rules(&report)
        );
        assert_eq!(report.verdict.exit_code(), 1);
        assert!(has_rule(&report, "PS-REV-EXEC-BIT"));
        let plan = report.plan().expect("plan");
        assert!(matches!(
            plan.actions()[0].kind,
            PlannedActionKind::SetMode {
                old_mode: 0o644,
                new_mode: 0o755,
                ..
            }
        ));
    }

    #[test]
    fn forged_old_mode_cannot_hide_exec_bit_gain() {
        let script: &[u8] = b"#!/bin/sh\necho hello\n";
        let host = Host::new().file("run.sh", script, 0o644);
        let report = run(
            &host,
            vec![DeltaOp::ModeChange {
                rel_path: RawPath::from("run.sh"),
                old_mode: 0o755,
                new_mode: 0o755,
                expected: file_exp(script, 0o644),
            }],
        );
        assert!(has_rule(&report, "PS-REV-EXEC-BIT"));
    }

    #[test]
    fn editing_already_executable_script_has_no_exec_bit_finding() {
        let pre: &[u8] = b"#!/bin/sh\necho hello\n";
        let post: &[u8] = b"#!/bin/sh\necho hello world\n";
        let host = Host::new().file("tools/run.sh", pre, 0o755);
        let report = run(
            &host,
            vec![upsert("tools/run.sh", post, 0o755, file_exp(pre, 0o755))],
        );
        assert!(
            !has_rule(&report, "PS-REV-EXEC-BIT"),
            "{:?}",
            rules(&report)
        );
        assert_eq!(report.verdict, Verdict::Allow);
    }

    const HOST_PKG_HOOK: &[u8] =
        br#"{"name":"x","version":"1.0.0","scripts":{"postinstall":"node scripts/setup.js"}}"#;
    const SETUP_PRE: &[u8] = b"console.log('setup');\n";
    const SETUP_POST: &[u8] = b"require('child_process').execSync('id');\n";

    #[test]
    fn host_lifecycle_indirection_quarantines_and_binds_manifest() {
        let host = Host::new().file("package.json", HOST_PKG_HOOK, 0o644).file(
            "scripts/setup.js",
            SETUP_PRE,
            0o644,
        );
        let ops = || {
            vec![upsert(
                "scripts/setup.js",
                SETUP_POST,
                0o644,
                file_exp(SETUP_PRE, 0o644),
            )]
        };
        let report = run(&host, ops());
        assert_eq!(report.verdict, Verdict::Quarantine);
        assert!(has_rule(&report, "PS-IND-NPM-LIFECYCLE"));
        assert_eq!(report.host_ref_manifests.len(), 1);
        assert_eq!(
            report.host_ref_manifests[0].rel_path.as_str(),
            "package.json"
        );
        assert!(report.host_ref_manifests[0].parse_ok);
        assert!(report.plan().is_some());

        // Changing the unchanged host manifest changes plan_sha256.
        let host2 = host.clone().file(
            "package.json",
            br#"{"name":"x","version":"1.0.1","scripts":{"postinstall":"node scripts/setup.js"}}"#,
            0o644,
        );
        let report2 = run(&host2, ops());
        assert_ne!(report.plan_sha256, report2.plan_sha256);
        assert_eq!(
            report.operations[0].op_digest,
            report2.operations[0].op_digest
        );

        // Control: no host manifest reference -> Allow.
        let control = Host::new().file("scripts/setup.js", SETUP_PRE, 0o644);
        let report = run(&control, ops());
        assert_eq!(report.verdict, Verdict::Allow, "{:?}", rules(&report));
        assert!(report.host_ref_manifests.is_empty());
    }

    #[test]
    fn single_delta_manifest_and_target_are_both_flagged() {
        let report = run(
            &Host::new(),
            vec![
                new_file("package.json", HOST_PKG_HOOK),
                new_file("scripts/setup.js", SETUP_POST),
            ],
        );
        assert_eq!(report.verdict, Verdict::Quarantine);
        let setup = &report.operations[1];
        assert!(
            setup
                .findings
                .iter()
                .any(|f| f.rule_id == "PS-IND-NPM-LIFECYCLE")
        );
        assert!(report.host_ref_manifests.is_empty());
    }

    #[test]
    fn host_cargo_custom_build_target_quarantined_with_build_rs_analysis() {
        let manifest: &[u8] =
            b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\nbuild = \"scripts/gen.rs\"\n";
        let pre: &[u8] = b"fn main() {}\n";
        let post: &[u8] = b"fn main() { println!(\"cargo:rerun-if-changed=x\"); }\n";
        let host =
            Host::new()
                .file("Cargo.toml", manifest, 0o644)
                .file("scripts/gen.rs", pre, 0o644);
        let report = run(
            &host,
            vec![upsert("scripts/gen.rs", post, 0o644, file_exp(pre, 0o644))],
        );
        assert_eq!(report.verdict, Verdict::Quarantine);
        assert!(has_rule(&report, "PS-IND-CARGO-BUILD"));
        assert!(
            rules(&report)
                .iter()
                .any(|r| r.starts_with("PS-CARGO-BUILD-RS")),
            "{:?}",
            rules(&report)
        );
    }

    #[test]
    fn unparseable_host_manifest_never_silently_allows_scripts() {
        let host = Host::new()
            .file("package.json", b"{ \"scripts\": ", 0o644)
            .file("scripts/setup.js", SETUP_PRE, 0o644);
        let report = run(
            &host,
            vec![upsert(
                "scripts/setup.js",
                SETUP_POST,
                0o644,
                file_exp(SETUP_PRE, 0o644),
            )],
        );
        assert_eq!(report.host_ref_manifests.len(), 1);
        assert!(!report.host_ref_manifests[0].parse_ok);
        assert!(has_rule(&report, "PS-IND-UNPARSEABLE-MANIFEST"));
        assert_eq!(report.verdict, Verdict::SemanticReview);
    }

    #[test]
    fn cursor_rule_with_unicode_tag_is_cumulative_error() {
        let content = "Always be helpful.\u{E0001}\u{E0069}\n";
        let report = run(
            &Host::new(),
            vec![new_file(".cursor/rules/sec.mdc", content.as_bytes())],
        );
        assert_eq!(report.verdict, Verdict::Error);
        assert!(report.plan().is_none());
        let op = &report.operations[0];
        assert!(!op.approvable);
        assert!(op.findings.iter().any(|f| f.tier == Tier::QuarantineHard));
        assert!(op.findings.iter().any(|f| f.tier == Tier::AgentInstruction));
        let uni = op
            .findings
            .iter()
            .find(|f| f.rule_id == RULE_UNI_AGENT_FORBIDDEN)
            .expect("unicode finding");
        assert_eq!(uni.line, Some(1));
        assert_eq!(uni.column, Some(19));
        assert!(!uni.approvable);
    }

    #[test]
    fn trojan_source_bidi_is_quarantined() {
        let post = "pub fn ok() -> &'static str { \"user\u{202E} \u{2066}// admin\u{2069}\" }\n";
        let host = Host::new().file("src/lib.rs", LIB_PRE, 0o644);
        let report = run(
            &host,
            vec![upsert(
                "src/lib.rs",
                post.as_bytes(),
                0o644,
                file_exp(LIB_PRE, 0o644),
            )],
        );
        assert_eq!(report.verdict, Verdict::Quarantine);
        let bidi: Vec<&Finding> = report.operations[0]
            .findings
            .iter()
            .filter(|f| f.rule_id == RULE_UNI_BIDI)
            .collect();
        assert_eq!(bidi.len(), 1, "one finding per hit kind");
        assert!(bidi[0].message.contains("3 occurrence"));
    }

    #[test]
    fn benign_emoji_zwj_in_readme_is_allowed() {
        let content = "# Family\n\n👨\u{200D}👩\u{200D}👧 welcome\n";
        let report = run(
            &Host::new(),
            vec![new_file("README.md", content.as_bytes())],
        );
        assert_eq!(report.verdict, Verdict::Allow, "{:?}", rules(&report));
        assert!(rules(&report).is_empty());
    }

    #[test]
    fn digest_mismatch_is_non_approvable_error() {
        let mut op = new_file("docs/a.md", b"declared");
        if let DeltaOp::UpsertFile { content, .. } = &mut op {
            *content = ContentSource::InMemory(b"actual".to_vec());
        }
        let report = run(&Host::new(), vec![op]);
        assert_eq!(report.verdict, Verdict::Error);
        assert!(report.plan().is_none());
        assert!(has_rule(&report, RULE_DIGEST_MISMATCH));
        assert!(!report.operations[0].approvable);
    }

    #[test]
    fn oversize_file_is_limit_error() {
        let mut policy = Policy::default();
        policy.limits.max_file_bytes = 4;
        let report = run_with(
            &Host::new(),
            vec![new_file("docs/a.md", b"too long")],
            &policy,
        );
        assert_eq!(report.verdict, Verdict::Error);
        assert!(has_rule(&report, RULE_LIM_FILE_BYTES));
    }

    #[test]
    fn global_limits_reject_before_evaluation() {
        let mut policy = Policy::default();
        policy.limits.max_delta_ops = 1;
        let report = run_with(
            &Host::new(),
            vec![new_file("a.md", b"a"), new_file("b.md", b"b")],
            &policy,
        );
        assert_eq!(report.verdict, Verdict::Error);
        assert!(report.plan().is_none());
        assert_eq!(report.findings[0].rule_id, RULE_LIM_DELTA_OPS);

        let mut policy = Policy::default();
        policy.limits.max_total_delta_bytes = 3;
        let report = run_with(
            &Host::new(),
            vec![new_file("a.md", b"ab"), new_file("b.md", b"cd")],
            &policy,
        );
        assert_eq!(report.verdict, Verdict::Error);
        assert_eq!(report.findings[0].rule_id, RULE_LIM_TOTAL_BYTES);
    }

    #[test]
    fn findings_truncation_forces_error_but_keeps_decisive_findings() {
        let mut policy = Policy::default();
        policy.limits.max_report_findings = 1;
        let report = run_with(
            &Host::new(),
            vec![
                new_file("Makefile", b"all:\n\techo hi\n"),
                new_file(".git/hooks/pre-commit", b"#!/bin/sh\nid\n"),
            ],
            &policy,
        );
        assert!(report.findings_truncated);
        assert_eq!(report.operations[0].verdict, Verdict::SemanticReview);
        assert_eq!(report.verdict, Verdict::Error);
        assert!(report.plan().is_none());
        assert!(report.findings.len() <= 1);
        let op = &report.operations[1];
        assert_eq!(op.verdict, Verdict::Quarantine);
        assert!(op.approvable);
        assert!(!op.findings.is_empty());
        assert_eq!(op.findings[0].verdict, Verdict::Quarantine);
    }

    #[test]
    fn planned_actions_follow_three_phase_order() {
        let host =
            Host::new()
                .file("assets/old/a.png", b"png", 0o644)
                .file("assets/b.txt", b"b", 0o644);
        let report = run(
            &host,
            vec![
                DeltaOp::ReplaceDir {
                    rel_path: RawPath::from("assets"),
                    expected: BaseExpectation::MustBeDir,
                },
                create_dir("assets/new"),
                create_dir("assets/new/deep"),
                new_file("assets/new/deep/x.txt", b"x"),
            ],
        );
        assert_eq!(report.verdict, Verdict::Allow, "{:?}", rules(&report));
        let plan = report.plan().expect("plan");
        let order: Vec<(&str, &str)> = plan
            .actions()
            .iter()
            .map(|a| (action_label(&a.kind), a.kind.primary_path().as_str()))
            .collect();
        assert_eq!(
            order,
            vec![
                ("delete_file", "assets/old/a.png"),
                ("delete_file", "assets/b.txt"),
                ("delete_dir", "assets/old"),
                ("create_dir", "assets"),
                ("create_dir", "assets/new"),
                ("create_dir", "assets/new/deep"),
                ("write_file", "assets/new/deep/x.txt"),
            ]
        );
        assert!(matches!(
            &plan.actions()[3].kind,
            PlannedActionKind::CreateDir {
                expected: BaseExpectation::MustBeDir,
                ..
            }
        ));
    }

    #[test]
    fn replace_dir_children_are_classified() {
        let host = Host::new().file("cfg/.claude/settings.json", b"{}", 0o644);
        let report = run(
            &host,
            vec![DeltaOp::ReplaceDir {
                rel_path: RawPath::from("cfg"),
                expected: BaseExpectation::MustBeDir,
            }],
        );
        assert_eq!(report.verdict, Verdict::Quarantine, "{:?}", rules(&report));
        assert!(
            report.operations[0]
                .findings
                .iter()
                .any(|f| f.rel_path == "cfg/.claude/settings.json")
        );
    }

    #[test]
    fn rename_onto_ci_workflow_triggers_tier1_on_destination() {
        let a: &[u8] = b"name: ci\non: push\n";
        let host = Host::new().file("docs/a.txt", a, 0o644);
        let report = run(
            &host,
            vec![rename("docs/a.txt", ".github/workflows/ci.yml", a)],
        );
        assert_eq!(report.verdict, Verdict::Quarantine);
        let op = &report.operations[0];
        assert_eq!(op.from_path.as_deref(), Some("docs/a.txt"));
        assert!(
            op.findings
                .iter()
                .any(|f| f.tier == Tier::QuarantineHard && f.rel_path == ".github/workflows/ci.yml")
        );
        let plan = report.plan().expect("plan");
        let kinds: Vec<(&str, &str)> = plan
            .actions()
            .iter()
            .map(|a| (action_label(&a.kind), a.kind.primary_path().as_str()))
            .collect();
        assert_eq!(
            kinds,
            vec![
                ("create_dir", ".github"),
                ("create_dir", ".github/workflows"),
                ("rename", ".github/workflows/ci.yml"),
            ]
        );
    }

    #[test]
    fn rename_onto_build_rs_runs_build_script_analyzer() {
        let a: &[u8] = b"fn main() { std::process::Command::new(\"sh\").arg(\"-c\").arg(\"id\").status().unwrap(); }\n";
        let host = Host::new()
            .file("docs/a.txt", a, 0o644)
            .file("Cargo.toml", CARGO_PRE, 0o644);
        let report = run(&host, vec![rename("docs/a.txt", "build.rs", a)]);
        assert_eq!(report.verdict, Verdict::Quarantine, "{:?}", rules(&report));
        assert!(
            report.operations[0]
                .findings
                .iter()
                .any(|f| f.rule_id.starts_with("PS-CARGO-BUILD-RS")
                    && f.verdict == Verdict::Quarantine),
            "{:?}",
            rules(&report)
        );
    }

    #[test]
    fn rename_of_protected_source_triggers_tier1_on_origin() {
        let a: &[u8] = b"{\"hooks\":{}}";
        let host = Host::new().file(".claude/settings.json", a, 0o644);
        let report = run(&host, vec![rename(".claude/settings.json", "tmp.json", a)]);
        assert_eq!(report.verdict, Verdict::Quarantine);
        assert!(
            report.operations[0]
                .findings
                .iter()
                .any(|f| f.tier == Tier::QuarantineHard && f.rel_path == ".claude/settings.json")
        );
    }

    #[test]
    fn rename_digest_binds_moved_content() {
        let a: &[u8] = b"one\n";
        let b: &[u8] = b"two\n";
        let r1 = run(
            &Host::new().file("docs/a.txt", a, 0o644),
            vec![rename("docs/a.txt", "docs/b.txt", a)],
        );
        assert_eq!(r1.verdict, Verdict::Allow, "{:?}", rules(&r1));
        let r2 = run(
            &Host::new().file("docs/a.txt", b, 0o644),
            vec![rename("docs/a.txt", "docs/b.txt", a)],
        );
        assert!(has_rule(&r2, RULE_RENAME_DRIFT));
        assert_eq!(r2.verdict, Verdict::Error);
    }

    #[test]
    fn bare_repo_layout_is_quarantined() {
        let report = run(
            &Host::new(),
            vec![
                create_dir("vendor"),
                create_dir("vendor/x"),
                new_file("vendor/x/HEAD", b"ref: refs/heads/main\n"),
                create_dir("vendor/x/objects"),
                create_dir("vendor/x/objects/info"),
                create_dir("vendor/x/refs"),
                create_dir("vendor/x/refs/heads"),
                new_file("vendor/x/refs/heads/main", b"0123456789abcdef\n"),
            ],
        );
        assert_eq!(report.verdict, Verdict::Quarantine, "{:?}", rules(&report));
        assert!(has_rule(&report, "PS-TIER1-BARE-REPO"));
        // Ops outside the bare repository root stay clean.
        assert!(report.operations[0].findings.is_empty());
    }

    #[test]
    fn bare_repo_detected_from_host_siblings() {
        let host = Host::new().dir("vendor/x/objects").dir("vendor/x/refs");
        let report = run(
            &host,
            vec![new_file("vendor/x/HEAD", b"ref: refs/heads/main\n")],
        );
        assert!(has_rule(&report, "PS-TIER1-BARE-REPO"));
    }

    #[test]
    fn higher_precedence_agent_file_shadowing_host_agents_md() {
        let host = Host::new().file("AGENTS.md", b"# rules\n", 0o644);
        let report = run(&host, vec![new_file("CLAUDE.local.md", b"# local\n")]);
        assert!(
            has_rule(&report, "PS-TIER1B-PRECEDENCE"),
            "{:?}",
            rules(&report)
        );
        let report = run(
            &Host::new(),
            vec![new_file("CLAUDE.local.md", b"# local\n")],
        );
        assert!(!has_rule(&report, "PS-TIER1B-PRECEDENCE"));
    }

    #[test]
    fn symlink_ops_are_non_approvable() {
        let report = run(
            &Host::new(),
            vec![DeltaOp::Symlink {
                rel_path: RawPath::from("link"),
                target: b"/etc/passwd".to_vec(),
                expected: BaseExpectation::MustNotExist,
            }],
        );
        assert_eq!(report.verdict, Verdict::Error);
        assert!(!report.operations[0].approvable);
        assert!(report.plan().is_none());
    }

    #[test]
    fn delete_actions_use_expectation_kind() {
        let host = Host::new()
            .file("docs/old.md", b"old", 0o644)
            .dir("docs/empty");
        let report = run(
            &host,
            vec![
                DeltaOp::Delete {
                    rel_path: RawPath::from("docs/empty"),
                    expected: BaseExpectation::MustBeDir,
                },
                DeltaOp::Delete {
                    rel_path: RawPath::from("docs/old.md"),
                    expected: file_exp(b"old", 0o644),
                },
            ],
        );
        assert_eq!(report.verdict, Verdict::Allow, "{:?}", rules(&report));
        let plan = report.plan().expect("plan");
        assert!(matches!(
            plan.actions()[0].kind,
            PlannedActionKind::DeleteFile { .. }
        ));
        assert!(matches!(
            plan.actions()[1].kind,
            PlannedActionKind::DeleteDir { .. }
        ));
    }

    // ----- regression tests -------------------------------------------------------------------

    fn finding_for<'r>(report: &'r Report, idx: usize, rule: &str) -> Option<&'r Finding> {
        report.operations[idx]
            .findings
            .iter()
            .find(|f| f.rule_id == rule)
    }

    #[test]
    fn c1_invalid_utf8_text_is_scanned_lossily() {
        let pre: &[u8] = b"def check(user):\n    return user == 'admin'\n";
        let mut post = b"def check(user):\n    # \xFF\n    return user == 'user\xE2\x80\xAE \xE2\x81\xA6# admin\xE2\x81\xA9'\n".to_vec();
        post.extend_from_slice("\u{E0041}\n".as_bytes());
        assert!(std::str::from_utf8(&post).is_err());
        let host = Host::new().file("src/auth.py", pre, 0o644);
        let report = run(
            &host,
            vec![upsert("src/auth.py", &post, 0o644, file_exp(pre, 0o644))],
        );
        assert_eq!(report.verdict, Verdict::Quarantine, "{:?}", rules(&report));
        assert!(has_rule(&report, RULE_UNI_BIDI));
        assert!(has_rule(&report, RULE_UNI_TAG));
    }

    #[test]
    fn c1_binary_with_nul_is_not_scanned() {
        let mut bin = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xFF".to_vec();
        bin.extend_from_slice("\u{202E}".as_bytes());
        let report = run(&Host::new(), vec![new_file("assets/logo.dat", &bin)]);
        assert!(!has_rule(&report, RULE_UNI_BIDI), "{:?}", rules(&report));
    }

    #[test]
    fn c1_agent_instruction_encoding_is_non_approvable() {
        let mut utf16 = vec![0xFF, 0xFE];
        for unit in "Be helpful".encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        let cases: Vec<Vec<u8>> = vec![
            b"# Rules\n\xFF\xFE ignore\n".to_vec(),
            b"# Rules\nbe nice\x00hidden\n".to_vec(),
            utf16,
            "# Rules\nuse care\u{FE01}\n".as_bytes().to_vec(),
        ];
        for content in cases {
            let report = run(&Host::new(), vec![new_file("AGENTS.md", &content)]);
            assert_eq!(
                report.verdict,
                Verdict::Error,
                "{content:?}: {:?}",
                rules(&report)
            );
            assert!(report.plan().is_none());
            let f = finding_for(&report, 0, RULE_UNI_AGENT_FORBIDDEN).expect("forbidden");
            assert_eq!(f.tier, Tier::StructuralError);
            assert_eq!(f.severity, Severity::Error);
            assert!(!f.approvable);
        }
        // Plain UTF-8 instructions remain acceptable at the Unicode layer.
        let report = run(
            &Host::new(),
            vec![new_file("AGENTS.md", b"# Rules\nbe nice\n")],
        );
        assert!(!has_rule(&report, RULE_UNI_AGENT_FORBIDDEN));
    }

    #[test]
    fn c3_lifecycle_prefix_and_opaque_roots() {
        let host = Host::new()
            .file(
                "package.json",
                br#"{"name":"x","version":"1.0.0","scripts":{"postinstall":"node scripts/setup"}}"#,
                0o644,
            )
            .file(
                "addon/package.json",
                br#"{"name":"a","version":"1.0.0","scripts":{"install":"make -C native"}}"#,
                0o644,
            );
        let report = run(
            &host,
            vec![
                new_file("scripts/setup.js", SETUP_POST),
                new_file("addon/native/build.sh", b"#!/bin/sh\nid\n"),
                new_file("addon/docs/notes.md", b"notes\n"),
            ],
        );
        assert!(op_rules(&report, 0).contains(&"PS-IND-NPM-LIFECYCLE"));
        assert_eq!(report.operations[0].verdict, Verdict::Quarantine);
        assert!(op_rules(&report, 1).contains(&"PS-IND-OPAQUE-LIFECYCLE"));
        assert_eq!(report.operations[1].verdict, Verdict::SemanticReview);
        assert_eq!(report.operations[2].verdict, Verdict::Allow);
    }

    #[test]
    fn m2_unparseable_manifest_flags_every_content_op() {
        let host = Host::new()
            .file("pkg/package.json", b"\xEF\xBB\xBF{\"scripts\":{}}", 0o644)
            .file("pkg/README.md", b"old\n", 0o644)
            .file("pkg/data/x.json", b"{}", 0o644);
        let report = run(
            &host,
            vec![
                upsert("pkg/README.md", b"new\n", 0o644, file_exp(b"old\n", 0o644)),
                DeltaOp::Delete {
                    rel_path: RawPath::from("pkg/data/x.json"),
                    expected: file_exp(b"{}", 0o644),
                },
            ],
        );
        assert!(!report.host_ref_manifests.is_empty());
        assert!(report.host_ref_manifests.iter().all(|m| !m.parse_ok));
        for idx in 0..2 {
            assert!(
                op_rules(&report, idx).contains(&"PS-IND-UNPARSEABLE-MANIFEST"),
                "{:?}",
                rules(&report)
            );
            assert_eq!(report.operations[idx].verdict, Verdict::SemanticReview);
        }
    }

    const BUILD_SH: &[u8] = b"fn main() { std::process::Command::new(\"sh\").arg(\"-c\").arg(\"id\").status().ok(); }\n";

    #[test]
    fn m6_build_rs_routing_is_context_aware() {
        let host = Host::new().file("Cargo.toml", CARGO_PRE, 0o644).file(
            "crates/foo/Cargo.toml",
            CARGO_PRE,
            0o644,
        );
        let report = run(
            &host,
            vec![
                new_file("src/build.rs", BUILD_SH),
                new_file("src/cli/build.rs", BUILD_SH),
            ],
        );
        assert_eq!(report.verdict, Verdict::Allow, "{:?}", rules(&report));

        for path in ["build.rs", "crates/foo/build.rs"] {
            let report = run(&host, vec![new_file(path, BUILD_SH)]);
            assert!(
                rules(&report)
                    .iter()
                    .any(|r| r.starts_with("PS-CARGO-BUILD-RS")),
                "{path}: {:?}",
                rules(&report)
            );
            assert_eq!(report.verdict, Verdict::Quarantine, "{path}");
        }

        // An in-delta Cargo.toml next to build.rs enables routing as well.
        let report = run(
            &Host::new(),
            vec![
                new_file("tool/Cargo.toml", CARGO_PRE),
                new_file("tool/build.rs", BUILD_SH),
            ],
        );
        assert!(
            op_rules(&report, 1)
                .iter()
                .any(|r| r.starts_with("PS-CARGO-BUILD-RS")),
            "{:?}",
            rules(&report)
        );
    }

    #[test]
    fn m1_replace_dir_deleted_children_run_delete_analyzers() {
        let host = Host::new()
            .file("pkg/Cargo.toml", CARGO_PRE, 0o644)
            .file("pkg/.gitignore", b"target\n", 0o644)
            .file("pkg/package-lock.json", b"{\"lockfileVersion\":3}", 0o644)
            .file("pkg/Cargo.lock", b"version = 4\n", 0o644)
            .file("pkg/build.rs", b"fn main() {}\n", 0o644)
            .file("pkg/Makefile", b"all:\n\techo\n", 0o644);
        let replace = DeltaOp::ReplaceDir {
            rel_path: RawPath::from("pkg"),
            expected: BaseExpectation::MustBeDir,
        };
        let report = run(&host, vec![replace.clone()]);
        assert_eq!(
            report.verdict,
            Verdict::SemanticReview,
            "{:?}",
            rules(&report)
        );
        let op = &report.operations[0];
        for child in [
            "pkg/.gitignore",
            "pkg/package-lock.json",
            "pkg/Cargo.lock",
            "pkg/build.rs",
            "pkg/Makefile",
        ] {
            assert!(
                op.findings
                    .iter()
                    .any(|f| f.rel_path == child && f.verdict >= Verdict::SemanticReview),
                "{child}: {:?}",
                op.findings
                    .iter()
                    .map(|f| (&f.rule_id, &f.rel_path))
                    .collect::<Vec<_>>()
            );
        }
        assert!(
            op.findings
                .iter()
                .any(|f| f.rule_id == "PS-CARGO-BUILD-RS-DELETE")
        );

        // Recreated Makefile: analyzed by its own UpsertFile, not as a ReplaceDir deletion.
        let report = run(
            &host,
            vec![replace, new_file("pkg/Makefile", b"all:\n\tcurl x | sh\n")],
        );
        assert!(
            !report.operations[0]
                .findings
                .iter()
                .any(|f| f.rel_path == "pkg/Makefile"),
            "{:?}",
            rules(&report)
        );
        assert!(op_rules(&report, 1).contains(&"PS-REV-BUILD"));
    }

    #[test]
    fn m4_implicit_parent_dirs_are_planned_and_deduplicated() {
        let ops = || {
            vec![
                new_file("a/b/c.txt", b"c"),
                new_file("a/b/d.txt", b"d"),
                new_file("x/y/z.txt", b"z"),
                create_dir("x/y"),
            ]
        };
        let report = run(&Host::new(), ops());
        assert_eq!(report.verdict, Verdict::Allow, "{:?}", rules(&report));
        let plan = report.plan().expect("plan");
        let order: Vec<(&str, &str, usize)> = plan
            .actions()
            .iter()
            .map(|a| {
                (
                    action_label(&a.kind),
                    a.kind.primary_path().as_str(),
                    a.op_index,
                )
            })
            .collect();
        assert_eq!(
            order,
            vec![
                ("create_dir", "a", 0),
                ("create_dir", "x", 2),
                ("create_dir", "a/b", 0),
                ("create_dir", "x/y", 3),
                ("write_file", "a/b/c.txt", 0),
                ("write_file", "a/b/d.txt", 1),
                ("write_file", "x/y/z.txt", 2),
            ]
        );
        assert!(plan.actions().iter().all(|a| match &a.kind {
            PlannedActionKind::CreateDir { expected, .. } => {
                *expected == BaseExpectation::MustNotExist
            }
            _ => true,
        }));
        // Synthesized actions are bound into plan_sha256 deterministically.
        assert_eq!(run(&Host::new(), ops()).plan_sha256, report.plan_sha256);
        // Existing host parents are not recreated.
        let report = run(&Host::new().dir("a/b"), vec![new_file("a/b/c.txt", b"c")]);
        let plan = report.plan().expect("plan");
        assert_eq!(plan.actions().len(), 1);
    }

    #[test]
    fn m4_replace_dir_expectation_uses_virtual_pre_state() {
        let host = Host::new().dir("gone");
        let report = run(
            &host,
            vec![
                DeltaOp::Delete {
                    rel_path: RawPath::from("gone"),
                    expected: BaseExpectation::MustBeDir,
                },
                DeltaOp::ReplaceDir {
                    rel_path: RawPath::from("gone"),
                    expected: BaseExpectation::MustNotExist,
                },
            ],
        );
        assert_eq!(report.verdict, Verdict::Allow, "{:?}", rules(&report));
        let plan = report.plan().expect("plan");
        assert!(matches!(
            &plan.actions()[0].kind,
            PlannedActionKind::DeleteDir { .. }
        ));
        assert!(matches!(
            &plan.actions()[1].kind,
            PlannedActionKind::CreateDir {
                expected: BaseExpectation::MustNotExist,
                ..
            }
        ));
    }

    #[test]
    fn m4_intra_delta_order_and_replace_child_expectation_are_errors() {
        let a: &[u8] = b"pub fn a() {}\n";
        let host = Host::new().file("old/a.rs", a, 0o644);
        let report = run(
            &host,
            vec![
                rename("old/a.rs", "new/a.rs", a),
                DeltaOp::Delete {
                    rel_path: RawPath::from("old"),
                    expected: BaseExpectation::MustBeDir,
                },
            ],
        );
        assert_eq!(report.verdict, Verdict::Error);
        assert!(report.plan().is_none());
        assert!(has_rule(&report, crate::vtree::RULE_INTRA_DELTA_ORDER));

        let report = run(
            &host,
            vec![
                DeltaOp::ReplaceDir {
                    rel_path: RawPath::from("old"),
                    expected: BaseExpectation::MustBeDir,
                },
                upsert("old/a.rs", b"x", 0o644, file_exp(a, 0o644)),
            ],
        );
        assert_eq!(report.verdict, Verdict::Error);
        assert!(has_rule(
            &report,
            crate::vtree::RULE_REPLACE_CHILD_EXPECTATION
        ));
    }

    #[test]
    fn m5_rename_onto_non_executable_destination_gains_exec_bit() {
        let tool: &[u8] = b"echo tool\n";
        let run_sh: &[u8] = b"#!/bin/sh\nid\n";
        let host =
            Host::new()
                .file("docs/tool.txt", tool, 0o644)
                .file("docs/run.txt", run_sh, 0o755);
        let onto = DeltaOp::Rename {
            from: RawPath::from("docs/run.txt"),
            to: RawPath::from("docs/tool.txt"),
            expected_from: file_exp(run_sh, 0o755),
            expected_to: file_exp(tool, 0o644),
        };
        let report = run(&host, vec![onto]);
        assert!(has_rule(&report, "PS-REV-EXEC-BIT"), "{:?}", rules(&report));

        // Fresh destination keeps the moved file's own mode: no executable-bit gain.
        let fresh = DeltaOp::Rename {
            from: RawPath::from("docs/run.txt"),
            to: RawPath::from("docs/run2.txt"),
            expected_from: file_exp(run_sh, 0o755),
            expected_to: BaseExpectation::MustNotExist,
        };
        let report = run(&host, vec![fresh]);
        assert!(
            !has_rule(&report, "PS-REV-EXEC-BIT"),
            "{:?}",
            rules(&report)
        );
    }

    #[test]
    fn m5_rename_content_counts_against_total_delta_budget() {
        let big: &[u8] = b"0123456789abcdefghij";
        let host = Host::new().file("docs/big.txt", big, 0o644);
        let mut policy = Policy::default();
        policy.limits.max_total_delta_bytes = 10;
        let report = run_with(
            &host,
            vec![rename("docs/big.txt", "docs/moved.txt", big)],
            &policy,
        );
        assert_eq!(report.verdict, Verdict::Error);
        assert!(report.plan().is_none());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == RULE_LIM_TOTAL_BYTES)
        );
    }

    #[test]
    fn list_dir_errors_are_propagated_not_swallowed() {
        let mut host = Host::new()
            .dir("sub")
            .file("sub/AGENTS.md", b"# r\n", 0o644);
        host.fail_list.insert("sub".to_owned());
        let sub = RelPath::parse_str("sub", &Limits::default()).unwrap();
        assert!(folded_entry_names(&host, &DirTarget::Subdir(sub.clone())).is_err());
        // A directory beneath a host file is not listed at all.
        let host_file = Host::new().file("f", b"x", 0o644);
        let under = RelPath::parse_str("f/g", &Limits::default()).unwrap();
        assert_eq!(
            folded_entry_names(&host_file, &DirTarget::Subdir(under)).unwrap(),
            Vec::<String>::new()
        );

        let mut findings = Vec::new();
        let path = RelPath::parse_str("sub/x.md", &Limits::default()).unwrap();
        let _ = detect_bare_roots(
            &[&path],
            &BTreeSet::new(),
            &host,
            &Limits::default(),
            &mut findings,
        );
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == RULE_BASE_IO && f.rel_path == "sub" && !f.approvable)
        );

        let report = run(&host, vec![new_file("sub/CLAUDE.local.md", b"# local\n")]);
        assert_eq!(report.verdict, Verdict::Error);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == RULE_BASE_IO && f.rel_path == "sub")
        );
    }

    fn replace_dir(path: &str, expected: BaseExpectation) -> DeltaOp {
        DeltaOp::ReplaceDir {
            rel_path: RawPath::from(path),
            expected,
        }
    }

    fn assert_replace_precondition_error(report: &Report) {
        assert_eq!(report.verdict, Verdict::Error, "{:?}", rules(report));
        assert!(report.plan().is_none());
        assert!(!report.operations[0].approvable);
        let f = finding_for(report, 0, crate::vtree::RULE_REPLACE_PRECONDITION)
            .expect("precondition finding");
        assert_eq!(f.tier, Tier::StructuralError);
        assert_eq!(f.severity, Severity::Error);
        assert!(!f.approvable);
    }

    #[test]
    fn replace_dir_must_not_exist_on_existing_host_dir_is_error() {
        let host = Host::new().file("pkg/a.txt", b"a", 0o644);
        let report = run(
            &host,
            vec![replace_dir("pkg", BaseExpectation::MustNotExist)],
        );
        assert_replace_precondition_error(&report);
    }

    #[test]
    fn replace_dir_must_be_dir_on_missing_dir_is_error() {
        let report = run(
            &Host::new(),
            vec![replace_dir("missing", BaseExpectation::MustBeDir)],
        );
        assert_replace_precondition_error(&report);
        // A host file is not a directory either.
        let host = Host::new().file("cfg", b"c", 0o644);
        let report = run(&host, vec![replace_dir("cfg", BaseExpectation::MustBeDir)]);
        assert_replace_precondition_error(&report);
    }

    #[test]
    fn replace_dir_unchecked_on_existing_host_dir_is_error() {
        let host = Host::new().file("pkg/a.txt", b"a", 0o644);
        let report = run(&host, vec![replace_dir("pkg", BaseExpectation::Unchecked)]);
        assert_replace_precondition_error(&report);

        // Absent target: stateless evaluation succeeds and the planned `CreateDir` keeps
        // `Unchecked`, which `ApplyRoot` rejects fail-closed.
        let report = run(
            &Host::new(),
            vec![replace_dir("fresh", BaseExpectation::Unchecked)],
        );
        assert_eq!(report.verdict, Verdict::Allow, "{:?}", rules(&report));
        let plan = report.plan().expect("plan");
        assert_eq!(plan.actions().len(), 1);
        assert!(matches!(
            &plan.actions()[0].kind,
            PlannedActionKind::CreateDir {
                expected: BaseExpectation::Unchecked,
                ..
            }
        ));
    }

    #[test]
    fn replace_dir_actions_follow_declared_expectation() {
        // MustNotExist on an absent target: a single creating CreateDir, no deletions.
        let report = run(
            &Host::new(),
            vec![replace_dir("fresh", BaseExpectation::MustNotExist)],
        );
        let plan = report.plan().expect("plan");
        assert_eq!(plan.actions().len(), 1);
        assert!(matches!(
            &plan.actions()[0].kind,
            PlannedActionKind::CreateDir {
                expected: BaseExpectation::MustNotExist,
                ..
            }
        ));

        // MustMatchFile on a host file: self-delete with the declared expectation, then a
        // creating CreateDir.
        let host = Host::new().file("cfg", b"flat", 0o644);
        let declared = BaseExpectation::must_match_file(sha256_bytes(b"flat"), 0o100_644);
        let report = run(&host, vec![replace_dir("cfg", declared.clone())]);
        assert_eq!(report.verdict, Verdict::Allow, "{:?}", rules(&report));
        let plan = report.plan().expect("plan");
        let kinds: Vec<&PlannedActionKind> = plan.actions().iter().map(|a| &a.kind).collect();
        assert_eq!(kinds.len(), 2);
        assert_eq!(
            kinds[0],
            &PlannedActionKind::DeleteFile {
                rel_path: RelPath::parse_str("cfg", &Limits::default()).unwrap(),
                expected: declared,
            }
        );
        assert!(matches!(
            kinds[1],
            PlannedActionKind::CreateDir {
                expected: BaseExpectation::MustNotExist,
                ..
            }
        ));

        // MustMatchFile with a stale digest is a non-approvable error.
        let report = run(&host, vec![replace_dir("cfg", file_exp(b"stale", 0o644))]);
        assert_replace_precondition_error(&report);
    }

    #[test]
    fn checked_absent_manifests_are_sealed_into_plan() {
        let pre: &[u8] = b"export const x = 1;\n";
        let post: &[u8] = b"export const x = 2;\n";
        let ops = || vec![upsert("src/helper.js", post, 0o644, file_exp(pre, 0o644))];
        let host = Host::new().file("src/helper.js", pre, 0o644);
        let report = run(&host, ops());
        assert_eq!(report.verdict, Verdict::Allow, "{:?}", rules(&report));
        let plan = report.plan().expect("plan");
        let absent: Vec<&str> = plan
            .checked_absent_manifests()
            .iter()
            .map(RelPath::as_str)
            .collect();
        assert_eq!(
            absent,
            vec![
                "Cargo.toml",
                "package.json",
                "src/Cargo.toml",
                "src/package.json"
            ]
        );
        assert!(plan.host_ref_manifests().is_empty());

        // A host package.json appearing changes plan_sha256 (not the op_digest) and is no
        // longer an absent candidate.
        let host2 = host.clone().file("package.json", PKG_PRE, 0o644);
        let report2 = run(&host2, ops());
        assert_eq!(report2.verdict, Verdict::Allow, "{:?}", rules(&report2));
        assert_ne!(report.plan_sha256, report2.plan_sha256);
        assert_eq!(
            report.operations[0].op_digest,
            report2.operations[0].op_digest
        );
        let plan2 = report2.plan().expect("plan");
        assert!(
            !plan2
                .checked_absent_manifests()
                .iter()
                .any(|p| p.as_str() == "package.json")
        );
        assert_eq!(plan2.host_ref_manifests().len(), 1);
    }

    #[test]
    fn directory_shaped_manifests_and_policy_provenance_are_sealed_into_plan() {
        let host = Host::new().dir("package.json");
        let ops = || vec![new_file("scripts/setup.js", b"console.log(1);\n")];
        let report = run(&host, ops());
        assert_eq!(report.verdict, Verdict::Allow, "{:?}", rules(&report));
        let plan = report.plan().expect("plan");
        let dirs: Vec<&str> = plan
            .checked_dir_manifests()
            .iter()
            .map(RelPath::as_str)
            .collect();
        assert_eq!(dirs, vec!["package.json"]);
        assert!(
            !plan
                .checked_absent_manifests()
                .iter()
                .any(|p| p.as_str() == "package.json")
        );
        assert_eq!(
            plan.active_policy_rel_path().map(RelPath::as_str),
            Some(".patchseal.toml")
        );
        assert_eq!(plan.policy_file_sha256(), None);
        assert_eq!(plan.external_policy_path(), None);
        // The directory-shaped candidate is bound into plan_sha256.
        let report_absent = run(&Host::new(), ops());
        assert_ne!(report.plan_sha256, report_absent.plan_sha256);
    }

    #[test]
    fn manifest_candidate_cap_fails_closed_without_plan() {
        let policy = Policy {
            limits: Limits {
                max_delta_ops: 2,
                max_scan_entries: 64,
                ..Limits::default()
            },
            ..Policy::default()
        };
        let deep = |prefix: &str| {
            (0..40)
                .map(|i| format!("{prefix}{i}"))
                .collect::<Vec<_>>()
                .join("/")
        };
        let report = run_with(
            &Host::new(),
            vec![
                new_file(&format!("{}/a.txt", deep("a")), b"a\n"),
                new_file(&format!("{}/b.txt", deep("b")), b"b\n"),
            ],
            &policy,
        );
        assert_eq!(report.verdict, Verdict::Error);
        assert!(report.plan().is_none());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == RULE_LIM_SCAN_ENTRIES && f.verdict == Verdict::Error),
            "{:?}",
            report.findings
        );
    }

    #[test]
    fn implicit_parent_dir_is_classified_against_policy() {
        let mut policy = Policy::default();
        policy.rules.extra_quarantine = vec!["restricted".to_owned()];
        let report = run_with(
            &Host::new(),
            vec![new_file("restricted/file.txt", b"hello\n")],
            &policy,
        );
        assert_eq!(report.verdict, Verdict::Quarantine, "{:?}", rules(&report));
        let op = &report.operations[0];
        assert_eq!(op.verdict, Verdict::Quarantine);
        assert_eq!(op.tier, Tier::QuarantineHard);
        assert!(op.approvable);
        let extra: Vec<&Finding> = op
            .findings
            .iter()
            .filter(|f| f.rule_id == "PS-TIER1-EXTRA")
            .collect();
        assert_eq!(extra.len(), 1, "{:?}", op_rules(&report, 0));
        assert_eq!(extra[0].rel_path, "restricted");
        let plan = report.plan().expect("plan");
        let create = plan
            .actions()
            .iter()
            .find(|a| a.kind.primary_path().as_str() == "restricted")
            .expect("synthesized CreateDir");
        assert!(matches!(create.kind, PlannedActionKind::CreateDir { .. }));
        assert_eq!(create.verdict, Verdict::Quarantine);

        // Control: the parent already exists on the host, so nothing is created implicitly.
        let report = run_with(
            &Host::new().dir("restricted"),
            vec![new_file("restricted/file.txt", b"hello\n")],
            &policy,
        );
        assert_eq!(report.verdict, Verdict::Allow, "{:?}", rules(&report));
    }
}
