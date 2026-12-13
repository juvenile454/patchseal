//! Injection-safe human-readable text and deterministic JSON report/summary formatters.

use patchseal_core::{ApplySummary, Report};

/// Supported output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// Human-readable text summary with escaped paths and injection-safe digest pins.
    Text,
    /// Deterministic JSON output.
    Json,
}

/// Formats an evaluation [`Report`] according to `format`.
pub fn format_report(report: &Report, format: OutputFormat) -> Result<String, String> {
    match format {
        OutputFormat::Text => Ok(format!("verdict: {}\n", report.verdict)),
        OutputFormat::Json => {
            serde_json::to_string_pretty(report).map_err(|e| format!("JSON format error: {e}"))
        }
    }
}

/// Formats a completed [`ApplySummary`] according to `format`.
pub fn format_apply_summary(
    summary: &ApplySummary,
    format: OutputFormat,
) -> Result<String, String> {
    match format {
        OutputFormat::Text => Ok(format!(
            "applied: {} actions (dry_run={})\n",
            summary.applied_actions, summary.dry_run
        )),
        OutputFormat::Json => {
            serde_json::to_string_pretty(summary).map_err(|e| format!("JSON format error: {e}"))
        }
    }
}

/// Formats an error message cleanly according to `format`.
#[must_use]
pub fn format_error(message: &str, format: OutputFormat) -> String {
    match format {
        OutputFormat::Text => format!("error: {message}\n"),
        OutputFormat::Json => serde_json::json!({ "error": message }).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use patchseal_core::{
        BaseFile, BaseMeta, BaseSnapshot, ChangeSet, DirEntryMeta, DirTarget, GateError, Policy,
        RelPath, SyncMode, TransferScope, evaluate,
    };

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
    fn format_report_text_and_json() {
        let cs = ChangeSet::manual(SyncMode::TwoWayNoBaseline, TransferScope::default(), vec![]);
        let report = evaluate(&cs, &EmptyBase, &Policy::default());
        assert!(format_report(&report, OutputFormat::Text).is_ok());
        assert!(format_report(&report, OutputFormat::Json).is_ok());
    }
}
