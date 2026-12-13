//! Injection-safe human-readable text and deterministic JSON report/summary formatters.
//!
//! Every untrusted string (paths, finding messages, surface-delta entries, rollback reasons,
//! error messages) is routed through [`escape_text_once`] before it is written to the text
//! output, so no ANSI escape, control character, newline, line/paragraph separator, Bidi
//! override, zero-width, default-ignorable, format (`Cf`) or Unicode tag character can reach the
//! terminal. Strings that `patchseal-core` already escaped (for example invalid raw paths
//! rendered via `escape_raw_bytes`) are not escaped a second time.
//!
//! Paths are always printed inside double quotes (with `"` escaped as `\"`), and every
//! operation line prints its `op_digest` *before* the quoted path, so an attacker-chosen file
//! name can neither blend into the surrounding text nor visually spoof a digest. Suggested
//! approval commands only ever contain 64-character lowercase hex digests; file paths are never
//! embedded into copy-pasteable shell commands.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

use patchseal_core::path::unicode_tables;
use patchseal_core::{
    ApplyPlan, ApplySummary, Finding, OpDecision, Report, RollbackStatus, SurfaceDelta, SyncMode,
    Verdict, encode_hex,
};

/// Number of leading hex characters shown for host manifest digests.
const MANIFEST_SHA_PREFIX_LEN: usize = 12;

/// Supported output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// Human-readable text summary with escaped paths and injection-safe digest pins.
    Text,
    /// Deterministic JSON output.
    Json,
}

/// Formats an evaluation [`Report`] according to `format`.
///
/// # Errors
///
/// Returns a message if JSON serialization fails.
pub fn format_report(report: &Report, format: OutputFormat) -> Result<String, String> {
    match format {
        OutputFormat::Text => Ok(render_report_text(report)),
        OutputFormat::Json => serde_json::to_string_pretty(report)
            .map(with_trailing_newline)
            .map_err(|e| format!("JSON format error: {e}")),
    }
}

/// Formats a completed [`ApplySummary`] according to `format`.
///
/// # Errors
///
/// Returns a message if JSON serialization fails.
pub fn format_apply_summary(
    summary: &ApplySummary,
    format: OutputFormat,
) -> Result<String, String> {
    match format {
        OutputFormat::Text => Ok(render_summary_text(summary)),
        OutputFormat::Json => serde_json::to_string_pretty(summary)
            .map(with_trailing_newline)
            .map_err(|e| format!("JSON format error: {e}")),
    }
}

/// Formats an error message cleanly according to `format`.
///
/// Text output escapes the message (once) so untrusted bytes cannot reach the terminal; JSON
/// output is a pretty-printed `{"schema_version": 1, "error": ...}` object plus a newline.
#[must_use]
pub fn format_error(message: &str, format: OutputFormat) -> String {
    match format {
        OutputFormat::Text => format!("error: {}\n", escape_text_once(message)),
        OutputFormat::Json => {
            pretty_json(&serde_json::json!({ "schema_version": 1, "error": message }))
        }
    }
}

/// Formats a Phase-2 apply failure together with its rollback outcome according to `format`.
///
/// Text output is the escaped `error:` line, followed (when the rollback only partially
/// succeeded) by one `error:` line per unrestored action with its quoted, escaped `rel_path` and
/// escaped reason, plus the quoted remaining transaction directory for manual inspection. JSON
/// output is a pretty-printed `{"schema_version": 1, "error": ..., "rollback": {...}}` object
/// plus a newline.
#[must_use]
pub fn format_error_with_rollback(
    message: &str,
    rollback: &RollbackStatus,
    format: OutputFormat,
) -> String {
    match format {
        OutputFormat::Text => {
            let mut text = format_error(message, OutputFormat::Text);
            if let RollbackStatus::PartialFailure {
                restored_count,
                failed,
                backup_dir_preserved,
            } = rollback
            {
                let _ = writeln!(
                    text,
                    "error: rollback incomplete: {restored_count} action(s) restored, {} failed",
                    failed.len()
                );
                for f in failed {
                    let _ = writeln!(
                        text,
                        "error: rollback failed for {}: {}",
                        quote_for_display(&f.rel_path),
                        escape_text_once(&f.reason)
                    );
                }
                let _ = writeln!(
                    text,
                    "error: remaining transaction directory for manual inspection at {} (backup \
                     files may have been partially cleaned up)",
                    quote_for_display(&backup_dir_preserved.to_string_lossy())
                );
            }
            text
        }
        OutputFormat::Json => match serde_json::to_value(rollback) {
            Ok(rollback_value) => pretty_json(&serde_json::json!({
                "schema_version": 1,
                "error": message,
                "rollback": rollback_value,
            })),
            Err(_) => format_error(message, OutputFormat::Json),
        },
    }
}

/// Formats a [`patchseal_core::ApplyError::CleanupFailed`] error according to `format`.
///
/// Phase 2 completed (the host may have been modified as planned), but removing the private
/// transaction directory failed; cleanup may already have removed part of its contents (temporary
/// or backup files), so no complete backup is promised. Text output is the escaped `error:` line
/// plus a line naming the quoted,
/// escaped remaining transaction path to inspect manually. JSON output is a pretty-printed
/// `{"schema_version": 1, "error": ..., "phase2_completed": true, "txn_dir_to_inspect": ...}`
/// object plus a newline.
#[must_use]
pub fn format_error_cleanup_failed(
    message: &str,
    backup_dir: &Path,
    format: OutputFormat,
) -> String {
    let txn_dir = backup_dir.to_string_lossy();
    match format {
        OutputFormat::Text => {
            let mut text = format_error(message, OutputFormat::Text);
            let _ = writeln!(
                text,
                "error: phase-2 apply completed; inspect remaining transaction path {} manually \
                 before retrying",
                quote_for_display(&txn_dir)
            );
            text
        }
        OutputFormat::Json => pretty_json(&serde_json::json!({
            "schema_version": 1,
            "error": message,
            "phase2_completed": true,
            "txn_dir_to_inspect": txn_dir,
        })),
    }
}

/// Formats an escaped, single-line `warning:` diagnostic for `stderr`.
#[must_use]
pub fn format_warning(message: &str) -> String {
    format!("warning: {}\n", escape_text_once(message))
}

/// Escapes `text` for single-line terminal display without double-escaping.
///
/// Control characters, `U+2028`/`U+2029`, Bidi controls, zero-width/invisible characters,
/// format (`Cf`) and default-ignorable scalars, and Unicode tag characters are rendered as
/// `\u{XXXX}`. A backslash that already starts an escape sequence produced by `patchseal-core`
/// (`\\`, `\u{X..}`, `\xHH`) is passed through unchanged; any other backslash is doubled. Both
/// already-escaped core strings and raw strings can therefore be passed, and the result never
/// contains a raw flagged scalar.
#[must_use]
pub fn escape_text_once(text: &str) -> String {
    escape_impl(text, false)
}

/// Returns `text` escaped via [`escape_text_once`], with `"` additionally escaped as `\"`,
/// wrapped in double quotes, so the extent of an untrusted path is unambiguous.
#[must_use]
pub fn quote_for_display(text: &str) -> String {
    format!("\"{}\"", escape_impl(text, true))
}

/// Returns `true` for scalars that must never reach a terminal unescaped.
fn is_unsafe_scalar(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{2028}' | '\u{2029}')
        || unicode_tables::is_bidi_control(c)
        || unicode_tables::is_zero_width_or_invisible(c)
        || unicode_tables::is_unicode_tag(c)
        || unicode_tables::is_format_cf(c)
        || unicode_tables::is_default_ignorable(c)
}

/// Returns the byte length of an existing escape sequence (after its leading backslash) at the
/// start of `rest`: `\` (escaped backslash), `u{<1-6 hex>}`, or `x<2 hex>`.
fn existing_escape_len(rest: &str) -> Option<usize> {
    let bytes = rest.as_bytes();
    match bytes.first()? {
        b'\\' => Some(1),
        b'u' => {
            if bytes.get(1) != Some(&b'{') {
                return None;
            }
            let digits = bytes
                .iter()
                .skip(2)
                .take_while(|b| b.is_ascii_hexdigit())
                .count();
            ((1..=6).contains(&digits) && bytes.get(2 + digits) == Some(&b'}'))
                .then_some(3 + digits)
        }
        b'x' => {
            let hex2 = bytes.get(1).is_some_and(u8::is_ascii_hexdigit)
                && bytes.get(2).is_some_and(u8::is_ascii_hexdigit);
            hex2.then_some(3)
        }
        _ => None,
    }
}

/// Shared implementation of [`escape_text_once`] and [`quote_for_display`].
fn escape_impl(text: &str, escape_quotes: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let width = c.len_utf8();
        let tail = rest.get(width..).unwrap_or("");
        if c == '\\' {
            if let Some(len) = existing_escape_len(tail) {
                // Already an ASCII-only escape sequence: keep it verbatim (no double escaping).
                out.push('\\');
                out.push_str(tail.get(..len).unwrap_or(""));
                rest = tail.get(len..).unwrap_or("");
                continue;
            }
            out.push_str("\\\\");
        } else if escape_quotes && c == '"' {
            out.push_str("\\\"");
        } else if is_unsafe_scalar(c) {
            let _ = write!(out, "\\u{{{:04X}}}", u32::from(c));
        } else {
            out.push(c);
        }
        rest = tail;
    }
    out
}

/// Pretty-prints a JSON value followed by a newline.
fn pretty_json(value: &serde_json::Value) -> String {
    match serde_json::to_string_pretty(value) {
        Ok(text) => with_trailing_newline(text),
        // Serializing an in-memory `Value` cannot fail; keep a compact fallback regardless.
        Err(_) => with_trailing_newline(value.to_string()),
    }
}

/// Appends a trailing newline to `s`.
fn with_trailing_newline(mut s: String) -> String {
    s.push('\n');
    s
}

/// Minimal line-oriented text builder.
#[derive(Default)]
struct Lines(String);

impl Lines {
    fn line(&mut self, text: impl AsRef<str>) {
        self.0.push_str(text.as_ref());
        self.0.push('\n');
    }

    fn blank(&mut self) {
        self.0.push('\n');
    }
}

/// Returns `true` iff `s` is exactly 64 lowercase hexadecimal characters.
fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Hex-encodes a digest and returns it only if it is a valid 64-char lowercase hex string.
fn pin_hex(digest: &[u8; 32]) -> Option<String> {
    let hex = encode_hex(digest);
    is_hex64(&hex).then_some(hex)
}

fn verdict_label(v: Verdict) -> String {
    v.as_str().to_ascii_uppercase()
}

fn render_report_text(report: &Report) -> String {
    let plan_hex = encode_hex(&report.plan_sha256);
    let mut out = Lines::default();

    // ---- Header ----
    out.line(format!(
        "Verdict: {} (exit {})",
        verdict_label(report.verdict),
        report.verdict.exit_code()
    ));
    match report.sync_mode {
        SyncMode::ThreeWay { baseline_sha256 } => out.line(format!(
            "Sync mode: three_way (baseline {})",
            encode_hex(&baseline_sha256)
        )),
        SyncMode::TwoWayNoBaseline => out.line("Sync mode: two_way_no_baseline"),
    }
    out.line(format!(
        "Policy SHA-256: {}",
        encode_hex(&report.policy_sha256)
    ));
    out.line(format!("Plan SHA-256:   {plan_hex}"));
    for w in &report.warnings {
        out.line(format!("Warning: {}", escape_text_once(w)));
    }
    if !report.host_ref_manifests.is_empty() {
        out.line(format!(
            "Host reference manifests: {}",
            report.host_ref_manifests.len()
        ));
        for m in &report.host_ref_manifests {
            let full = encode_hex(&m.sha256);
            let prefix = full.get(..MANIFEST_SHA_PREFIX_LEN).unwrap_or(&full);
            out.line(format!(
                "  - {} (kind: {}, sha256: {}, parse_ok: {})",
                quote_for_display(m.rel_path.as_str()),
                escape_text_once(m.kind.as_str()),
                prefix,
                m.parse_ok
            ));
        }
    }

    // ---- Operations & findings ----
    let attached: BTreeSet<FindingKey<'_>> = report
        .operations
        .iter()
        .flat_map(|op| op.findings.iter())
        .map(finding_key)
        .collect();
    let global: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| !attached.contains(&finding_key(f)))
        .collect();
    let shown_ops: Vec<&OpDecision> = report
        .operations
        .iter()
        .filter(|op| !op.findings.is_empty() || op.verdict != Verdict::Allow || !op.approvable)
        .collect();

    out.blank();
    out.line(format!(
        "Operations: {} total, {} with findings or review required",
        report.operations.len(),
        shown_ops.len()
    ));
    if !global.is_empty() {
        out.line("Global findings:");
        for f in &global {
            render_finding(&mut out, f, None);
        }
    }
    for op in shown_ops {
        render_operation(&mut out, op);
    }
    if report.findings_truncated {
        out.line(
            "Notice: the findings list was truncated at the configured cap; \
             the verdict is forced to ERROR and no plan can be applied.",
        );
    }

    // ---- Approval hints ----
    out.blank();
    render_approval_hints(&mut out, report, &plan_hex);
    out.0
}

type FindingKey<'a> = (
    &'a str,
    &'static str,
    &'a str,
    &'a str,
    Option<usize>,
    Option<usize>,
);

fn finding_key(f: &Finding) -> FindingKey<'_> {
    (
        f.rule_id.as_str(),
        f.tier.as_str(),
        f.rel_path.as_str(),
        f.message.as_str(),
        f.line,
        f.column,
    )
}

/// Renders one operation as `  [TIER / VERDICT] op_digest=<hex64> <op_kind> "<path>"`.
///
/// The digest precedes the quoted, escaped path so an attacker-chosen file name can never
/// visually spoof the digest column; renames print `"<from>" -> "<to>"`.
fn render_operation(out: &mut Lines, op: &OpDecision) {
    let path = match &op.from_path {
        Some(from) => format!(
            "{} -> {}",
            quote_for_display(from),
            quote_for_display(&op.rel_path)
        ),
        None => quote_for_display(&op.rel_path),
    };
    out.line(format!(
        "  [{} / {}] op_digest={} {} {}",
        op.tier.as_str().to_ascii_uppercase(),
        verdict_label(op.verdict),
        encode_hex(&op.op_digest),
        op.op_kind.as_str(),
        path
    ));
    for f in &op.findings {
        render_finding(out, f, Some(&op.rel_path));
    }
    if !op.approvable {
        out.line("    (non-approvable structural rejection — fix source and re-run)");
    }
}

fn render_finding(out: &mut Lines, f: &Finding, op_path: Option<&str>) {
    let location = match (f.line, f.column) {
        (Some(l), Some(c)) => format!(" {l}:{c}"),
        (Some(l), None) => format!(" {l}"),
        _ => String::new(),
    };
    let path_note = if op_path == Some(f.rel_path.as_str()) {
        String::new()
    } else {
        format!(" [path: {}]", quote_for_display(&f.rel_path))
    };
    out.line(format!(
        "    - [{}] {}{}{}: {}",
        f.severity.as_str(),
        escape_text_once(&f.rule_id),
        location,
        path_note,
        escape_text_once(&f.message)
    ));
    if let Some(delta) = &f.surface_delta {
        render_surface_delta(out, delta);
    }
}

fn render_surface_delta(out: &mut Lines, delta: &SurfaceDelta) {
    out.line(format!(
        "      surface delta ({}):",
        escape_text_once(&delta.analyzer)
    ));
    let groups: [(&str, &[String]); 4] = [
        ("added", &delta.added),
        ("modified", &delta.modified),
        ("removed", &delta.removed),
        ("escalation_tokens", &delta.escalation_tokens),
    ];
    for (label, entries) in groups {
        for entry in entries {
            out.line(format!("        {label}: {}", escape_text_once(entry)));
        }
    }
}

/// Flag that opts in to overwriting / mode changes of existing host files without a baseline.
const TWO_WAY_OPT_IN_FLAG: &str = "--allow-two-way-overwrite";

/// Note printed below an approval command that carries [`TWO_WAY_OPT_IN_FLAG`].
const TWO_WAY_BASELINE_NOTE: &str = "Note: this plan overwrites or changes the mode of existing \
     host files without a baseline; re-running check and apply with --baseline <manifest> \
     (recommended) avoids --allow-two-way-overwrite.";

fn render_approval_hints(out: &mut Lines, report: &Report, plan_hex: &str) {
    let needs_two_way_opt_in = report.sync_mode == SyncMode::TwoWayNoBaseline
        && report
            .plan()
            .is_some_and(ApplyPlan::has_existing_target_mutations);
    match report.verdict {
        Verdict::Allow if !needs_two_way_opt_in => out.line("No approval required."),
        Verdict::Allow => {
            out.line(
                "No review approval required, but this plan overwrites or changes the mode of \
                 existing host files without a baseline (two-way sync).",
            );
            out.line(
                "Re-run check and apply with --baseline <manifest> (recommended), or opt in \
                 explicitly with the pinned plan digest:",
            );
            out.line(format!(
                "  patchseal apply ... --expect-plan {plan_hex} {TWO_WAY_OPT_IN_FLAG}"
            ));
        }
        Verdict::SemanticReview => {
            out.line("To apply after review, pin the plan digest:");
            let mut cmd =
                format!("  patchseal apply ... --expect-plan {plan_hex} --approve-semantic");
            if needs_two_way_opt_in {
                cmd.push(' ');
                cmd.push_str(TWO_WAY_OPT_IN_FLAG);
            }
            out.line(cmd);
            if needs_two_way_opt_in {
                out.line(TWO_WAY_BASELINE_NOTE);
            }
        }
        Verdict::Quarantine => {
            out.line("To apply after review, pin the plan digest and each quarantined op_digest:");
            let mut cmd = format!("  patchseal apply ... --expect-plan {plan_hex}");
            for op in report
                .operations
                .iter()
                .filter(|op| op.verdict == Verdict::Quarantine && op.approvable)
            {
                if let Some(hex) = pin_hex(&op.op_digest) {
                    cmd.push_str(" --approve ");
                    cmd.push_str(&hex);
                }
            }
            if report
                .operations
                .iter()
                .any(|op| op.verdict == Verdict::SemanticReview)
            {
                cmd.push_str(" --approve-semantic");
            }
            if needs_two_way_opt_in {
                cmd.push(' ');
                cmd.push_str(TWO_WAY_OPT_IN_FLAG);
            }
            out.line(cmd);
            if needs_two_way_opt_in {
                out.line(TWO_WAY_BASELINE_NOTE);
            }
        }
        Verdict::Error => {
            out.line("Verdict ERROR cannot be approved or applied; fix the source and re-run.");
        }
    }
}

fn render_summary_text(summary: &ApplySummary) -> String {
    let mut out = Lines::default();
    out.line(if summary.dry_run {
        "Apply summary (dry run, no changes written)"
    } else {
        "Apply summary"
    });
    out.line(format!(
        "Plan SHA-256: {}",
        encode_hex(&summary.plan_sha256)
    ));
    out.line(format!("Dry run: {}", summary.dry_run));
    out.line(format!("Actions: {}", summary.applied_actions));
    out.line(format!("  files written:   {}", summary.files_written));
    out.line(format!("  files deleted:   {}", summary.files_deleted));
    out.line(format!("  dirs created:    {}", summary.dirs_created));
    out.line(format!("  dirs deleted:    {}", summary.dirs_deleted));
    out.line(format!("  modes changed:   {}", summary.modes_changed));
    out.line(format!("  renames applied: {}", summary.renames_applied));
    out.line(format!(
        "Rollback: {}",
        escape_text_once(&summary.rollback.to_string())
    ));
    if let RollbackStatus::PartialFailure { failed, .. } = &summary.rollback {
        for f in failed {
            out.line(format!(
                "  - {}: {}",
                quote_for_display(&f.rel_path),
                escape_text_once(&f.reason)
            ));
        }
    }
    out.0
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use patchseal_core::{
        BaseExpectation, BaseFile, BaseMeta, BaseSnapshot, ChangeSet, ContentSource, DeltaOp,
        DirEntryMeta, DirTarget, GateError, HostManifestKind, HostRefManifest, Limits, OpKind,
        Policy, RawPath, RelPath, RollbackFailure, Severity, Tier, TransferScope, evaluate,
        sha256_bytes,
    };
    use std::path::PathBuf;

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

    const NASTY: &str = "evil/$(touch /tmp/pwn)`id`; rm -rf /\u{1b}[31m\r\n\u{202E}gpj.sh";

    fn rel(path: &str) -> RelPath {
        RelPath::parse_str(path, &Limits::default()).unwrap()
    }

    fn upsert(path: &str) -> DeltaOp {
        let content = format!("content of {path}").into_bytes();
        DeltaOp::UpsertFile {
            rel_path: RawPath::from_str_bytes(path),
            mode: 0o644,
            sha256: sha256_bytes(&content),
            content: ContentSource::InMemory(content),
            expected: BaseExpectation::MustNotExist,
            inode: None,
        }
    }

    /// Evaluates benign upserts, producing a real report (with a private sealed plan).
    fn base_report(paths: &[&str]) -> Report {
        let ops = paths.iter().map(|p| upsert(p)).collect();
        let cs = ChangeSet::manual(SyncMode::TwoWayNoBaseline, TransferScope::default(), ops);
        evaluate(&cs, &EmptyBase, &Policy::default())
    }

    /// Rewrites operation `idx` so that it carries the given verdict and a single finding.
    fn mark_op(
        report: &mut Report,
        idx: usize,
        verdict: Verdict,
        tier: Tier,
        severity: Severity,
        rel_path: &str,
        message: &str,
    ) {
        let finding = Finding::new("PS-TEST-RULE", tier, severity, verdict, rel_path, message);
        let op = &mut report.operations[idx];
        op.verdict = verdict;
        op.tier = tier;
        op.approvable = verdict.is_approvable();
        op.rel_path = rel_path.to_string();
        op.findings = vec![finding.clone()];
        report.findings.push(finding);
        if verdict > report.verdict {
            report.verdict = verdict;
        }
    }

    fn hex_of(byte: u8) -> String {
        encode_hex(&[byte; 32])
    }

    fn command_lines(text: &str) -> Vec<&str> {
        text.lines()
            .filter(|l| l.trim_start().starts_with("patchseal apply"))
            .collect()
    }

    #[test]
    fn format_report_text_and_json() {
        let report = base_report(&[]);
        assert!(format_report(&report, OutputFormat::Text).is_ok());
        assert!(format_report(&report, OutputFormat::Json).is_ok());
    }

    #[test]
    fn text_allow_report() {
        let report = base_report(&["src/main.rs", "docs/readme.md"]);
        let text = format_report(&report, OutputFormat::Text).unwrap();
        assert!(text.starts_with("Verdict: ALLOW (exit 0)\n"), "{text}");
        assert!(text.contains("Sync mode: two_way_no_baseline"));
        assert!(text.contains(&format!(
            "Policy SHA-256: {}",
            encode_hex(&report.policy_sha256)
        )));
        assert!(text.contains(&format!(
            "Plan SHA-256:   {}",
            encode_hex(&report.plan_sha256)
        )));
        assert!(text.contains("Warning: "), "two-way warning expected");
        assert!(text.contains("No approval required."));
        assert!(!text.contains("--approve"));
        assert!(!text.contains("--expect-plan"));
    }

    #[test]
    fn text_three_way_header_and_manifests() {
        let mut report = base_report(&[]);
        report.sync_mode = SyncMode::ThreeWay {
            baseline_sha256: [0xab; 32],
        };
        report.host_ref_manifests.push(HostRefManifest {
            rel_path: rel("pkg/package.json"),
            sha256: [0x12; 32],
            kind: HostManifestKind::PackageJson,
            parse_ok: false,
        });
        let text = format_report(&report, OutputFormat::Text).unwrap();
        assert!(text.contains(&format!("Sync mode: three_way (baseline {})", hex_of(0xab))));
        assert!(text.contains("Host reference manifests: 1"));
        assert!(text.contains(
            "  - \"pkg/package.json\" (kind: package.json, sha256: 121212121212, parse_ok: false)"
        ));
    }

    #[test]
    fn text_semantic_review_report() {
        let mut report = base_report(&["docs/b.md"]);
        mark_op(
            &mut report,
            0,
            Verdict::SemanticReview,
            Tier::SemanticReview,
            Severity::Medium,
            "docs/b.md",
            "new lifecycle script",
        );
        let text = format_report(&report, OutputFormat::Text).unwrap();
        let plan_hex = encode_hex(&report.plan_sha256);
        let digest = encode_hex(&report.operations[0].op_digest);
        assert!(text.contains("Verdict: SEMANTIC_REVIEW (exit 1)"));
        assert!(text.contains(&format!(
            "  [SEMANTIC_REVIEW / SEMANTIC_REVIEW] op_digest={digest} upsert_file \"docs/b.md\"\n"
        )));
        assert!(text.contains("  - [medium] PS-TEST-RULE: new lifecycle script"));
        assert!(text.contains("To apply after review, pin the plan digest:"));
        assert!(text.contains(&format!(
            "  patchseal apply ... --expect-plan {plan_hex} --approve-semantic"
        )));
        assert!(!text.contains("--approve "));
        assert!(!text.contains("non-approvable"));
    }

    #[test]
    fn text_quarantine_report_with_surface_delta_and_pins() {
        let mut report = base_report(&["docs/a.md", "docs/b.md", "src/lib.rs"]);
        mark_op(
            &mut report,
            0,
            Verdict::Quarantine,
            Tier::QuarantineHard,
            Severity::High,
            "docs/a.md",
            "CI workflow",
        );
        mark_op(
            &mut report,
            1,
            Verdict::SemanticReview,
            Tier::SemanticReview,
            Severity::Medium,
            "docs/b.md",
            "script changed",
        );
        let delta = SurfaceDelta {
            analyzer: "package.json".into(),
            added: vec!["scripts.postinstall".into()],
            modified: vec!["scripts.test".into()],
            removed: vec!["integrity".into()],
            escalation_tokens: vec!["curl".into()],
        };
        report.operations[1].findings[0] = report.operations[1].findings[0]
            .clone()
            .with_surface_delta(delta)
            .with_location(3, 9);

        let text = format_report(&report, OutputFormat::Text).unwrap();
        let plan_hex = encode_hex(&report.plan_sha256);
        let q_digest = encode_hex(&report.operations[0].op_digest);
        let s_digest = encode_hex(&report.operations[1].op_digest);
        assert!(text.contains("Verdict: QUARANTINE (exit 2)"));
        assert!(text.contains(&format!(
            "  [QUARANTINE_HARD / QUARANTINE] op_digest={q_digest} upsert_file \"docs/a.md\"\n"
        )));
        assert!(text.contains("  - [medium] PS-TEST-RULE 3:9: script changed"));
        assert!(text.contains("surface delta (package.json):"));
        assert!(text.contains("added: scripts.postinstall"));
        assert!(text.contains("modified: scripts.test"));
        assert!(text.contains("removed: integrity"));
        assert!(text.contains("escalation_tokens: curl"));
        assert!(text.contains(
            "To apply after review, pin the plan digest and each quarantined op_digest:"
        ));
        let cmds = command_lines(&text);
        assert_eq!(
            cmds,
            vec![format!(
                "  patchseal apply ... --expect-plan {plan_hex} --approve {q_digest} --approve-semantic"
            )]
        );
        assert!(
            !cmds[0].contains(&s_digest),
            "semantic op must not be pinned"
        );
        // The benign third op is not listed.
        assert!(!text.contains("src/lib.rs"));
    }

    #[test]
    fn text_error_report_has_no_approval_hint() {
        let mut report = base_report(&["bad"]);
        mark_op(
            &mut report,
            0,
            Verdict::Error,
            Tier::StructuralError,
            Severity::Error,
            "bad",
            "symlink rejected",
        );
        let text = format_report(&report, OutputFormat::Text).unwrap();
        assert!(text.contains("Verdict: ERROR (exit 3)"));
        assert!(text.contains("(non-approvable structural rejection — fix source and re-run)"));
        assert!(text.contains("cannot be approved or applied"));
        assert!(!text.contains("--approve"));
        assert!(!text.contains("--expect-plan"));
        assert!(!text.contains("patchseal apply"));
    }

    #[test]
    fn text_truncation_notice_and_global_findings() {
        let mut report = base_report(&["x"]);
        report.verdict = Verdict::Error;
        report.findings_truncated = true;
        report.findings.push(Finding::new(
            "PS-LIMIT",
            Tier::StructuralError,
            Severity::Error,
            Verdict::Error,
            "",
            "too many entries",
        ));
        let text = format_report(&report, OutputFormat::Text).unwrap();
        assert!(text.contains("Global findings:"));
        assert!(text.contains("PS-LIMIT"));
        assert!(text.contains("truncated"));
    }

    #[test]
    fn text_rename_shows_both_paths() {
        let mut report = base_report(&["new.txt"]);
        mark_op(
            &mut report,
            0,
            Verdict::SemanticReview,
            Tier::SemanticReview,
            Severity::Low,
            "new.txt",
            "renamed",
        );
        report.operations[0].op_kind = OpKind::Rename;
        report.operations[0].from_path = Some("old\u{202E}.txt".into());
        let text = format_report(&report, OutputFormat::Text).unwrap();
        assert!(text.contains("rename \"old\\u{202E}.txt\" -> \"new.txt\""));
    }

    #[test]
    fn text_output_is_injection_safe() {
        let mut report = base_report(&["a", "b"]);
        mark_op(
            &mut report,
            0,
            Verdict::Quarantine,
            Tier::QuarantineHard,
            Severity::High,
            NASTY,
            &format!("msg {NASTY}"),
        );
        report.operations[0].from_path = Some(NASTY.to_string());
        report.operations[0].findings[0] = report.operations[0].findings[0]
            .clone()
            .with_surface_delta(SurfaceDelta {
                analyzer: NASTY.into(),
                added: vec![NASTY.into()],
                modified: vec![NASTY.into()],
                removed: vec![NASTY.into()],
                escalation_tokens: vec![NASTY.into()],
            });
        report.warnings.push(format!("warn {NASTY}"));
        report.host_ref_manifests.push(HostRefManifest {
            rel_path: rel("ok/package.json"),
            sha256: [1; 32],
            kind: HostManifestKind::PackageJson,
            parse_ok: true,
        });
        let text = format_report(&report, OutputFormat::Text).unwrap();

        // No raw ESC, CR, Bidi override, or control char besides the line separators.
        assert!(!text.contains('\u{1b}'));
        assert!(!text.contains('\r'));
        assert!(!text.contains('\u{202E}'));
        assert!(
            text.chars().all(|c| c == '\n' || !c.is_control()),
            "control character leaked"
        );
        assert!(text.contains("\\u{001B}[31m"));
        assert!(text.contains("\\u{000D}\\u{000A}"));
        assert!(text.contains("\\u{202E}gpj.sh"));

        // The hint line only carries hex digests; the untrusted path never appears in it.
        let plan_hex = encode_hex(&report.plan_sha256);
        let digest = encode_hex(&report.operations[0].op_digest);
        let cmds = command_lines(&text);
        assert_eq!(cmds.len(), 1);
        let cmd = cmds[0];
        assert_eq!(
            cmd,
            format!("  patchseal apply ... --expect-plan {plan_hex} --approve {digest}")
        );
        for forbidden in ["$(", "`", "rm -rf", "touch", "evil", "pwn", "gpj"] {
            assert!(!cmd.contains(forbidden), "hint leaked {forbidden:?}");
        }
        // Every argument after the fixed prefix is a flag or a 64-hex digest.
        let args: Vec<&str> = cmd.split_whitespace().skip(3).collect();
        for pair in args.chunks(2) {
            assert!(matches!(pair[0], "--expect-plan" | "--approve"));
            assert!(is_hex64(pair[1]), "non-hex argument {:?}", pair[1]);
        }
        // No line mixing untrusted shell metacharacters with a command invocation.
        for line in text.lines() {
            if line.contains("$(touch") {
                assert!(!line.contains("patchseal apply"));
            }
        }
    }

    #[test]
    fn error_text_is_escaped() {
        let out = format_error("bad\u{1b}[2J\npath\u{202E}", OutputFormat::Text);
        assert_eq!(out, "error: bad\\u{001B}[2J\\u{000A}path\\u{202E}\n");
    }

    #[test]
    fn error_json_has_schema_version() {
        let out = format_error("boom \"quoted\"\n", OutputFormat::Json);
        assert!(out.ends_with('\n'));
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["error"], "boom \"quoted\"\n");
        assert_eq!(out, format_error("boom \"quoted\"\n", OutputFormat::Json));
    }

    #[test]
    fn json_report_is_deterministic_and_complete() {
        let mut report = base_report(&["src/main.rs"]);
        mark_op(
            &mut report,
            0,
            Verdict::SemanticReview,
            Tier::SemanticReview,
            Severity::Medium,
            "src/main.rs",
            "m",
        );
        let a = format_report(&report, OutputFormat::Json).unwrap();
        let b = format_report(&report, OutputFormat::Json).unwrap();
        assert_eq!(a, b);
        assert!(a.ends_with("}\n"));
        let v: serde_json::Value = serde_json::from_str(&a).unwrap();
        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["verdict"], "semantic_review");
        assert_eq!(v["plan_sha256"], encode_hex(&report.plan_sha256));
        assert_eq!(v["operations"].as_array().unwrap().len(), 1);
        assert_eq!(v["findings"].as_array().unwrap().len(), 1);
    }

    fn sample_summary(rollback: RollbackStatus, dry_run: bool) -> ApplySummary {
        ApplySummary {
            plan_sha256: [0x77; 32],
            dry_run,
            applied_actions: 9,
            files_written: 1,
            files_deleted: 2,
            dirs_created: 3,
            dirs_deleted: 4,
            modes_changed: 5,
            renames_applied: 6,
            rollback,
        }
    }

    #[test]
    fn apply_summary_text_and_json() {
        let s = sample_summary(RollbackStatus::NotNeeded, true);
        let text = format_apply_summary(&s, OutputFormat::Text).unwrap();
        assert!(text.contains(&format!("Plan SHA-256: {}", hex_of(0x77))));
        assert!(text.contains("Dry run: true"));
        assert!(text.contains("Actions: 9"));
        for needle in [
            "files written:   1",
            "files deleted:   2",
            "dirs created:    3",
            "dirs deleted:    4",
            "modes changed:   5",
            "renames applied: 6",
            "Rollback: not_needed",
        ] {
            assert!(text.contains(needle), "missing {needle:?} in {text}");
        }

        let a = format_apply_summary(&s, OutputFormat::Json).unwrap();
        assert_eq!(a, format_apply_summary(&s, OutputFormat::Json).unwrap());
        assert!(a.ends_with('\n'));
        let v: serde_json::Value = serde_json::from_str(&a).unwrap();
        assert_eq!(v["plan_sha256"], hex_of(0x77));
        assert_eq!(v["dry_run"], true);
        assert_eq!(v["rollback"]["status"], "not_needed");
    }

    #[test]
    fn apply_summary_rollback_failure_is_escaped() {
        let s = sample_summary(
            RollbackStatus::PartialFailure {
                restored_count: 1,
                failed: vec![RollbackFailure {
                    rel_path: NASTY.into(),
                    reason: "denied\u{1b}[0m\n".into(),
                }],
                backup_dir_preserved: PathBuf::from("/tmp/bk\u{1b}[31m"),
            },
            false,
        );
        let text = format_apply_summary(&s, OutputFormat::Text).unwrap();
        assert!(text.contains("Rollback: partial_failure"));
        assert!(!text.contains('\u{1b}'));
        assert!(!text.contains('\u{202E}'));
        assert!(!text.contains('\r'));
        assert!(text.chars().all(|c| c == '\n' || !c.is_control()));
        assert!(text.contains("denied\\u{001B}[0m\\u{000A}"));
    }

    /// Scalars that must never appear raw in text output.
    const INVISIBLE: &str = "\u{2028}\u{2029}\u{E0100}\u{3164}\u{034F}\u{202E}\u{200B}\u{E0041}";

    fn assert_no_raw_unsafe(text: &str) {
        for c in text.chars() {
            assert!(
                c == '\n' || !is_unsafe_scalar(c),
                "raw unsafe scalar U+{:04X} leaked into {text:?}",
                u32::from(c)
            );
        }
    }

    #[test]
    fn escape_text_once_escapes_raw_input() {
        assert_eq!(
            escape_text_once("a\u{202E}\u{2028}\u{E0100}b"),
            "a\\u{202E}\\u{2028}\\u{E0100}b"
        );
        assert_eq!(
            escape_text_once("\u{2029}\u{3164}\u{034F}\u{1b}[0m\r\n\t"),
            "\\u{2029}\\u{3164}\\u{034F}\\u{001B}[0m\\u{000D}\\u{000A}\\u{0009}"
        );
        // A lone backslash is doubled; ordinary multi-script text is untouched.
        assert_eq!(escape_text_once("a\\b"), "a\\\\b");
        assert_eq!(escape_text_once("trailing\\"), "trailing\\\\");
        assert_eq!(escape_text_once("äöü 日本 🦀"), "äöü 日本 🦀");
        assert_eq!(escape_text_once("say \"hi\""), "say \"hi\"");
    }

    #[test]
    fn escape_text_once_does_not_double_escape_core_output() {
        // `patchseal-core` already rendered these via `escape_raw_bytes`/`escape_for_display`.
        assert_eq!(escape_text_once("a\\u{202E}b"), "a\\u{202E}b");
        assert_eq!(escape_text_once("x\\xFFy"), "x\\xFFy");
        assert_eq!(escape_text_once("dir\\\\name"), "dir\\\\name");
        assert_eq!(escape_text_once("\\u{E0100}\\u{1B}"), "\\u{E0100}\\u{1B}");
        // Malformed sequences are not trusted as escapes.
        assert_eq!(escape_text_once("\\u{}"), "\\\\u{}");
        assert_eq!(escape_text_once("\\u{1234567}"), "\\\\u{1234567}");
        assert_eq!(escape_text_once("\\xZZ"), "\\\\xZZ");
        assert_eq!(escape_text_once("\\x4"), "\\\\x4");
        // Round trip: escaping core output is idempotent.
        let raw = "p\u{202E}\u{2028}\\q\u{E0100}";
        let core = patchseal_core::unicode::escape_for_display(raw);
        assert_eq!(escape_text_once(&core), core);
        assert_eq!(
            escape_text_once(&escape_text_once(raw)),
            escape_text_once(raw)
        );
    }

    #[test]
    fn quote_for_display_escapes_quotes_and_backslashes() {
        assert_eq!(quote_for_display("a\"b"), "\"a\\\"b\"");
        assert_eq!(quote_for_display("x\\\"y"), "\"x\\\\\\\"y\"");
        assert_eq!(quote_for_display("e\u{202E}"), "\"e\\u{202E}\"");
    }

    #[test]
    fn op_digest_precedes_quoted_path() {
        let mut report = base_report(&["a"]);
        let fake = hex_of(0xee);
        let spoof = format!("evil (op_digest: {fake}) op_digest={fake}");
        mark_op(
            &mut report,
            0,
            Verdict::Quarantine,
            Tier::QuarantineHard,
            Severity::High,
            &spoof,
            "m",
        );
        let text = format_report(&report, OutputFormat::Text).unwrap();
        let digest = encode_hex(&report.operations[0].op_digest);
        let line = text
            .lines()
            .find(|l| l.starts_with("  [QUARANTINE_HARD / QUARANTINE]"))
            .unwrap();
        let digest_at = line.find(&format!("op_digest={digest}")).unwrap();
        let quote_at = line.find('"').unwrap();
        assert!(digest_at < quote_at, "{line}");
        assert_eq!(
            line,
            format!("  [QUARANTINE_HARD / QUARANTINE] op_digest={digest} upsert_file \"{spoof}\"")
        );
        // The first `op_digest=` token on the line is always the real digest.
        assert_eq!(
            line.split("op_digest=").nth(1).unwrap().get(..64).unwrap(),
            digest
        );
    }

    #[test]
    fn invisible_scalars_in_paths_and_surface_delta_are_escaped() {
        let path = format!("dir/a{INVISIBLE}b");
        let mut report = base_report(&["a", "b"]);
        mark_op(
            &mut report,
            0,
            Verdict::SemanticReview,
            Tier::SemanticReview,
            Severity::Medium,
            &path,
            &format!("msg {INVISIBLE}"),
        );
        report.operations[0].from_path = Some(format!("from{INVISIBLE}"));
        report.operations[0].findings[0] = report.operations[0].findings[0]
            .clone()
            .with_surface_delta(SurfaceDelta {
                analyzer: format!("an{INVISIBLE}"),
                added: vec![format!("scripts.{INVISIBLE}")],
                modified: vec![format!("m{INVISIBLE}")],
                removed: vec![format!("r{INVISIBLE}")],
                escalation_tokens: vec![format!("t{INVISIBLE}")],
            });
        report.findings.push(Finding::new(
            "PS-GLOBAL",
            Tier::SemanticReview,
            Severity::Low,
            Verdict::SemanticReview,
            format!("g{INVISIBLE}"),
            format!("global {INVISIBLE}"),
        ));
        report.warnings.push(format!("warn {INVISIBLE}"));
        let text = format_report(&report, OutputFormat::Text).unwrap();
        assert_no_raw_unsafe(&text);
        let escaped = "\\u{2028}\\u{2029}\\u{E0100}\\u{3164}\\u{034F}\\u{202E}\\u{200B}\\u{E0041}";
        assert!(text.contains(&format!("\"dir/a{escaped}b\"")), "{text}");
        assert!(text.contains(&format!("\"from{escaped}\" -> \"dir/a{escaped}b\"")));
        assert!(text.contains(&format!("added: scripts.{escaped}")));
        assert!(text.contains(&format!("surface delta (an{escaped}):")));
        assert!(text.contains(&format!("[path: \"g{escaped}\"]")));
        assert!(text.contains(&format!("Warning: warn {escaped}")));
        // Every line is a single line: no raw separators split the output.
        assert!(text.lines().all(|l| !l.contains('\u{2028}')));
    }

    #[test]
    fn pre_escaped_core_paths_are_not_double_escaped() {
        let mut report = base_report(&["a"]);
        // Invalid raw paths arrive from core already escaped (e.g. via `escape_raw_bytes`).
        mark_op(
            &mut report,
            0,
            Verdict::Error,
            Tier::StructuralError,
            Severity::Error,
            "bad\\u{202E}name\\xFF",
            "invalid path (forbidden): bad\\u{202E}name\\xFF",
        );
        let text = format_report(&report, OutputFormat::Text).unwrap();
        assert!(text.contains("\"bad\\u{202E}name\\xFF\""), "{text}");
        assert!(text.contains(": invalid path (forbidden): bad\\u{202E}name\\xFF"));
        assert!(!text.contains("\\\\u{202E}"), "double-escaped: {text}");
        assert!(!text.contains("\\\\xFF"), "double-escaped: {text}");
        let err = format_error("invalid path: bad\\u{202E}", OutputFormat::Text);
        assert_eq!(err, "error: invalid path: bad\\u{202E}\n");
    }

    #[test]
    fn error_json_is_pretty_printed() {
        let out = format_error("boom", OutputFormat::Json);
        assert!(out.starts_with("{\n  \""), "{out}");
        assert!(out.ends_with("}\n"));
    }

    fn partial_failure() -> RollbackStatus {
        RollbackStatus::PartialFailure {
            restored_count: 2,
            failed: vec![
                RollbackFailure {
                    rel_path: format!("src/a{INVISIBLE}\"x"),
                    reason: "EACCES\u{1b}[0m\n".into(),
                },
                RollbackFailure {
                    rel_path: "pre\\u{202E}escaped".into(),
                    reason: "busy".into(),
                },
            ],
            backup_dir_preserved: PathBuf::from("/host/.patchseal-tx\u{202E}"),
        }
    }

    #[test]
    fn rollback_failure_text_lists_escaped_details() {
        let text = format_error_with_rollback(
            "phase-2 apply failed",
            &partial_failure(),
            OutputFormat::Text,
        );
        assert_no_raw_unsafe(&text);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "error: phase-2 apply failed");
        assert_eq!(
            lines[1],
            "error: rollback incomplete: 2 action(s) restored, 2 failed"
        );
        assert!(lines[2].starts_with("error: rollback failed for \"src/a\\u{2028}"));
        assert!(
            lines[2].ends_with("\\\"x\": EACCES\\u{001B}[0m\\u{000A}"),
            "{}",
            lines[2]
        );
        assert_eq!(
            lines[3],
            "error: rollback failed for \"pre\\u{202E}escaped\": busy"
        );
        assert_eq!(
            lines[4],
            "error: remaining transaction directory for manual inspection at \
             \"/host/.patchseal-tx\\u{202E}\" (backup files may have been partially cleaned up)"
        );
        assert_eq!(lines.len(), 5);
        // Complete rollbacks add no detail lines.
        let ok = format_error_with_rollback(
            "phase-2 apply failed",
            &RollbackStatus::Succeeded { restored_count: 3 },
            OutputFormat::Text,
        );
        assert_eq!(ok, "error: phase-2 apply failed\n");
    }

    #[test]
    fn rollback_failure_json_is_structured() {
        let out = format_error_with_rollback("boom", &partial_failure(), OutputFormat::Json);
        assert!(out.ends_with("}\n"));
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["error"], "boom");
        assert_eq!(v["rollback"]["status"], "partial_failure");
        assert_eq!(v["rollback"]["restored_count"], 2);
        assert_eq!(v["rollback"]["failed"].as_array().unwrap().len(), 2);
        assert_eq!(v["rollback"]["failed"][1]["reason"], "busy");
        assert_eq!(
            v["rollback"]["backup_dir_preserved"],
            "/host/.patchseal-tx\u{202E}"
        );
    }

    // ---- A01: cleanup failure and warnings -----------------------------------------------

    #[test]
    fn cleanup_failed_text_escapes_hostile_path_bytes() {
        use std::os::unix::ffi::OsStrExt as _;

        let hostile = std::ffi::OsStr::from_bytes(
            b"/host/.patchseal-tx-\xff\x1b[31m\r\n\xe2\x80\xae\"q\\x\xe2\x80\xa8",
        );
        let txn = Path::new(hostile);
        let text = format_error_cleanup_failed(
            "phase-2 apply completed, but cleanup failed\u{1b}[2J",
            txn,
            OutputFormat::Text,
        );
        assert_no_raw_unsafe(&text);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text:?}");
        assert_eq!(
            lines[0],
            "error: phase-2 apply completed, but cleanup failed\\u{001B}[2J"
        );
        assert_eq!(
            lines[1],
            "error: phase-2 apply completed; inspect remaining transaction path \
             \"/host/.patchseal-tx-\u{FFFD}\\u{001B}[31m\\u{000D}\\u{000A}\\u{202E}\\\"q\\\\x\
             \\u{2028}\" manually before retrying"
        );
        assert_eq!(
            text,
            format!(
                "error: phase-2 apply completed, but cleanup failed\\u{{001B}}[2J\n\
                 error: phase-2 apply completed; inspect remaining transaction path {} manually \
                 before retrying\n",
                quote_for_display(&txn.to_string_lossy())
            )
        );
    }

    #[test]
    fn cleanup_failed_json_is_valid_and_complete() {
        let txn = PathBuf::from(format!("/host/.patchseal-tx-{NASTY}"));
        let out = format_error_cleanup_failed("boom \"q\"\n", &txn, OutputFormat::Json);
        assert!(out.starts_with("{\n  \""), "{out}");
        assert!(out.ends_with("}\n"));
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "error",
                "phase2_completed",
                "schema_version",
                "txn_dir_to_inspect"
            ]
        );
        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["error"], "boom \"q\"\n");
        assert_eq!(v["phase2_completed"], true);
        assert_eq!(
            v["txn_dir_to_inspect"],
            format!("/host/.patchseal-tx-{NASTY}")
        );
        assert_eq!(
            out,
            format_error_cleanup_failed("boom \"q\"\n", &txn, OutputFormat::Json)
        );
    }

    #[test]
    fn warning_is_single_escaped_line() {
        assert_eq!(
            format_warning("two-way\u{1b}[31m\n\u{202E}"),
            "warning: two-way\\u{001B}[31m\\u{000A}\\u{202E}\n"
        );
        assert_eq!(format_warning("plain"), "warning: plain\n");
    }

    // ---- A04 / E2-A: approval hints for two-way overwrites -------------------------------

    /// Evaluates a real two-way directory delta that mutates the existing host file
    /// `src/lib.rs` (content overwrite) or `run.sh` (mode `0755` -> `0644`).
    fn two_way_existing_target_report(mode_change: bool) -> Report {
        use patchseal_core::{DirDeltaOptions, HostFsSnapshot, from_directory_delta};
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::TempDir::new().unwrap();
        let host = tmp.path().join("host");
        let sandbox = tmp.path().join("sandbox");
        for base in [&host, &sandbox] {
            std::fs::create_dir_all(base.join("src")).unwrap();
            std::fs::write(base.join("src/lib.rs"), "pub fn a() {}\n").unwrap();
            std::fs::write(base.join("run.sh"), "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(base.join("run.sh"), PermissionsExt::from_mode(0o755))
                .unwrap();
        }
        if mode_change {
            std::fs::set_permissions(sandbox.join("run.sh"), PermissionsExt::from_mode(0o644))
                .unwrap();
        } else {
            std::fs::write(sandbox.join("src/lib.rs"), "pub fn b() {}\n").unwrap();
        }
        let policy = Policy::default();
        let snap = HostFsSnapshot::open(&host, policy.limits.clone()).unwrap();
        let opts = DirDeltaOptions {
            scope: TransferScope::default(),
            detect_deletes: false,
        };
        let cs = from_directory_delta(&sandbox, &snap, None, &opts, &policy.limits).unwrap();
        let report = evaluate(&cs, &snap, &policy);
        assert_eq!(report.verdict, Verdict::Allow);
        assert_eq!(report.operations.len(), 1);
        let op_kind = if mode_change {
            OpKind::ModeChange
        } else {
            OpKind::UpsertFile
        };
        assert_eq!(report.operations[0].op_kind, op_kind);
        assert!(report.plan().unwrap().has_existing_target_mutations());
        report
    }

    #[test]
    fn two_way_existing_target_allow_hint_requires_baseline_or_opt_in() {
        for mode_change in [false, true] {
            let report = two_way_existing_target_report(mode_change);
            let plan_hex = encode_hex(&report.plan_sha256);
            let text = format_report(&report, OutputFormat::Text).unwrap();
            assert!(!text.contains("No approval required."), "{text}");
            assert!(
                text.contains("existing host files without a baseline"),
                "{text}"
            );
            assert!(
                text.contains("--baseline <manifest> (recommended)"),
                "{text}"
            );
            assert_eq!(
                command_lines(&text),
                vec![format!(
                    "  patchseal apply ... --expect-plan {plan_hex} --allow-two-way-overwrite"
                )]
            );
            // With a baseline the same mutation needs no opt-in hint.
            let mut three_way = report;
            three_way.sync_mode = SyncMode::ThreeWay {
                baseline_sha256: [1; 32],
            };
            let text = format_report(&three_way, OutputFormat::Text).unwrap();
            assert!(text.contains("No approval required."), "{text}");
            assert!(!text.contains("--allow-two-way-overwrite"), "{text}");
        }
    }

    #[test]
    fn two_way_existing_target_review_hints_include_opt_in() {
        for mode_change in [false, true] {
            let mut report = two_way_existing_target_report(mode_change);
            let path = report.operations[0].rel_path.clone();
            mark_op(
                &mut report,
                0,
                Verdict::SemanticReview,
                Tier::SemanticReview,
                Severity::Medium,
                &path,
                "review",
            );
            let plan_hex = encode_hex(&report.plan_sha256);
            let text = format_report(&report, OutputFormat::Text).unwrap();
            assert_eq!(
                command_lines(&text),
                vec![format!(
                    "  patchseal apply ... --expect-plan {plan_hex} --approve-semantic \
                     --allow-two-way-overwrite"
                )]
            );
            assert!(text.contains(TWO_WAY_BASELINE_NOTE), "{text}");

            let mut report = two_way_existing_target_report(mode_change);
            let path = report.operations[0].rel_path.clone();
            mark_op(
                &mut report,
                0,
                Verdict::Quarantine,
                Tier::QuarantineHard,
                Severity::High,
                &path,
                "quarantine",
            );
            let plan_hex = encode_hex(&report.plan_sha256);
            let digest = encode_hex(&report.operations[0].op_digest);
            let text = format_report(&report, OutputFormat::Text).unwrap();
            let cmds = command_lines(&text);
            assert_eq!(
                cmds,
                vec![format!(
                    "  patchseal apply ... --expect-plan {plan_hex} --approve {digest} \
                     --allow-two-way-overwrite"
                )]
            );
            assert!(text.contains(TWO_WAY_BASELINE_NOTE), "{text}");
            // Still only flags and 64-hex digests on the command line.
            for token in cmds[0].split_whitespace().skip(3) {
                assert!(token.starts_with("--") || is_hex64(token), "{token}");
            }
        }
    }

    #[test]
    fn pure_creation_in_two_way_needs_no_opt_in_hint() {
        let report = base_report(&["src/new.rs"]);
        assert_eq!(report.sync_mode, SyncMode::TwoWayNoBaseline);
        assert!(!report.plan().unwrap().has_existing_target_mutations());
        let text = format_report(&report, OutputFormat::Text).unwrap();
        assert!(text.contains("No approval required."), "{text}");
        assert!(!text.contains("--allow-two-way-overwrite"), "{text}");
        let mut report = base_report(&["docs/a.md"]);
        mark_op(
            &mut report,
            0,
            Verdict::Quarantine,
            Tier::QuarantineHard,
            Severity::High,
            "docs/a.md",
            "q",
        );
        let text = format_report(&report, OutputFormat::Text).unwrap();
        assert!(!text.contains("--allow-two-way-overwrite"), "{text}");
        assert!(!text.contains(TWO_WAY_BASELINE_NOTE), "{text}");
    }
}
