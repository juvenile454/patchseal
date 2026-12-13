//! Error types and resource-limit identifiers for `patchseal-core`.

use std::fmt;
use std::path::PathBuf;

use crate::report::RollbackStatus;

/// Identifies which pre-allocation or safety budget was exceeded.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LimitKind {
    /// Maximum directory entries visited while scanning a tree.
    ScanEntries,
    /// Maximum operations permitted in a single [`crate::ChangeSet`].
    DeltaOps,
    /// Maximum size of a single file in bytes.
    FileBytes,
    /// Maximum combined byte size across all operations in a delta.
    TotalDeltaBytes,
    /// Maximum UTF-8 byte length of a relative path.
    PathBytes,
    /// Maximum byte length of a single path component.
    ComponentBytes,
    /// Maximum number of components in a relative path.
    PathDepth,
    /// Maximum total bytes read from a tar stream.
    TarStreamBytes,
    /// Maximum byte size of a PAX extended header block.
    PaxBytes,
    /// Maximum nesting depth for strict JSON parsing.
    JsonDepth,
    /// Maximum byte size of a manifest or policy file.
    ManifestBytes,
    /// Maximum nesting depth for `build.rs` token stream traversal.
    TokenDepth,
    /// Maximum findings stored in a single [`crate::Report`].
    ReportFindings,
}

impl LimitKind {
    /// Returns a stable machine-readable identifier for this limit kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ScanEntries => "max_scan_entries",
            Self::DeltaOps => "max_delta_ops",
            Self::FileBytes => "max_file_bytes",
            Self::TotalDeltaBytes => "max_total_delta_bytes",
            Self::PathBytes => "max_path_bytes",
            Self::ComponentBytes => "max_component_bytes",
            Self::PathDepth => "max_depth",
            Self::TarStreamBytes => "max_tar_stream_bytes",
            Self::PaxBytes => "max_pax_bytes",
            Self::JsonDepth => "max_json_depth",
            Self::ManifestBytes => "max_manifest_bytes",
            Self::TokenDepth => "max_token_depth",
            Self::ReportFindings => "max_report_findings",
        }
    }
}

impl fmt::Display for LimitKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reason why a [`crate::RawPath`] failed canonical path validation.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathRejectReason {
    /// Path or one of its components is empty.
    Empty,
    /// Path starts with `/` or a drive/UNC prefix.
    Absolute,
    /// Path contains a backslash (`\`).
    Backslash,
    /// Path contains a colon (`:`), indicating a drive prefix or NTFS ADS.
    ColonOrAds,
    /// Path contains `.` or `..` as a component.
    DotOrDotDot,
    /// Path contains an embedded NUL (`0x00`) byte.
    NulByte,
    /// Path contains an ASCII control character (`< 0x20` or `0x7F`).
    ControlChar,
    /// Path bytes are not valid UTF-8.
    NonUtf8,
    /// Path component contains forbidden Unicode format, Bidi, zero-width, or tag characters.
    ForbiddenUnicode,
    /// Path component folds to an empty string after ignorable stripping.
    EmptyAfterFold,
    /// Path component ends with a dot (`.`) or space (` `).
    TrailingDotOrSpace,
    /// Path component matches the conservative NTFS 8.3 short-name grammar or Git short alias.
    ShortName83,
    /// Path component matches a reserved Windows device name (including superscript variants).
    WindowsDeviceName,
    /// Path exceeds a configured length or depth limit.
    ExceedsLimit(LimitKind),
}

impl fmt::Display for PathRejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty path or component"),
            Self::Absolute => f.write_str("absolute path"),
            Self::Backslash => f.write_str("backslash separator not allowed"),
            Self::ColonOrAds => f.write_str("colon / alternate data stream not allowed"),
            Self::DotOrDotDot => f.write_str("dot or parent traversal component"),
            Self::NulByte => f.write_str("embedded NUL byte"),
            Self::ControlChar => f.write_str("ASCII control character in path"),
            Self::NonUtf8 => f.write_str("invalid UTF-8 bytes in path"),
            Self::ForbiddenUnicode => {
                f.write_str("forbidden invisible, format, bidi, or tag Unicode codepoint")
            }
            Self::EmptyAfterFold => f.write_str("component becomes empty after Unicode folding"),
            Self::TrailingDotOrSpace => f.write_str("trailing dot or space in path component"),
            Self::ShortName83 => f.write_str("NTFS 8.3 short-name alias pattern"),
            Self::WindowsDeviceName => f.write_str("reserved Windows device name"),
            Self::ExceedsLimit(kind) => write!(f, "path exceeds limit {kind}"),
        }
    }
}

/// Errors returned by path validation, snapshots, policy loading, and input adapters.
#[non_exhaustive]
#[derive(Debug)]
pub enum GateError {
    /// A raw path failed canonical safety validation.
    InvalidPath {
        /// Lossless original bytes of the rejected path.
        raw: Vec<u8>,
        /// Specific validation rule that failed.
        reason: PathRejectReason,
    },
    /// A configured resource limit was exceeded before allocation or completion.
    LimitExceeded {
        /// Which budget was exceeded.
        kind: LimitKind,
        /// Configured upper bound.
        limit: u64,
        /// Observed value or minimum required size.
        observed: u64,
    },
    /// A destructive sync operation was requested without a complete baseline manifest.
    BaselineRequired(String),
    /// A baseline manifest was incomplete or failed integrity checks.
    BaselineIncomplete(String),
    /// A manifest or adapter `TransferScope` did not match the requested scope.
    ScopeMismatch {
        /// Expected scope digest (hex).
        expected: String,
        /// Actual scope digest (hex).
        actual: String,
    },
    /// Input tar archive violated the fail-closed GNU+POSIX producer profile.
    TarFormat(String),
    /// Host policy file (`.patchseal.toml`) could not be parsed or contained invalid fields.
    PolicyParse(String),
    /// Baseline manifest JSON could not be parsed or violated schema v1.
    ManifestParse(String),
    /// Source tree changed while reading (pre/post metadata mismatch, B23).
    SourceUnstable(String),
    /// A symlink or forbidden file type was encountered during safe FD traversal.
    SymlinkTraversal(String),
    /// A required OS security primitive is unavailable on this platform/kernel.
    UnsupportedPlatformPrimitive(String),
    /// Underlying I/O error with context.
    Io {
        /// Human-readable operation context.
        context: String,
        /// Underlying OS I/O error.
        source: std::io::Error,
    },
    /// Internal invariant error.
    Internal(String),
}

impl GateError {
    /// Wraps an I/O error with descriptive context.
    #[must_use]
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath { raw, reason } => {
                write!(f, "invalid path ({reason}): {}", escape_raw_bytes(raw))
            }
            Self::LimitExceeded {
                kind,
                limit,
                observed,
            } => write!(
                f,
                "limit exceeded ({kind}): observed {observed} > limit {limit}"
            ),
            Self::BaselineRequired(msg) => write!(f, "baseline manifest required: {msg}"),
            Self::BaselineIncomplete(msg) => write!(f, "incomplete baseline manifest: {msg}"),
            Self::ScopeMismatch { expected, actual } => {
                write!(
                    f,
                    "transfer scope mismatch: expected {expected}, got {actual}"
                )
            }
            Self::TarFormat(msg) => write!(f, "tar archive rejected: {msg}"),
            Self::PolicyParse(msg) => write!(f, "policy parse error: {msg}"),
            Self::ManifestParse(msg) => write!(f, "manifest parse error: {msg}"),
            Self::SourceUnstable(msg) => write!(f, "unstable source tree (TOCTOU): {msg}"),
            Self::SymlinkTraversal(msg) => write!(f, "symlink traversal blocked: {msg}"),
            Self::UnsupportedPlatformPrimitive(msg) => {
                write!(f, "unsupported OS security primitive: {msg}")
            }
            Self::Io { context, source } => write!(f, "I/O error ({context}): {source}"),
            Self::Internal(msg) => write!(f, "internal error: {msg}"),
        }
    }
}

impl std::error::Error for GateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Errors returned by two-phase host application (`crate::apply::apply`, with the `apply`
/// feature).
#[non_exhaustive]
#[derive(Debug)]
pub enum ApplyError {
    /// Caller supplied approval flags (`--approve` / `--approve-semantic`, i.e.
    /// [`crate::ApprovalSet::approved_ops`] / [`crate::ApprovalSet::approve_semantic`]) or the
    /// two-way overwrite opt-in (`--allow-two-way-overwrite`, i.e.
    /// [`crate::ApprovalSet::allow_two_way_overwrite`]) without pinning
    /// `--expect-plan <plan_sha256>` ([`crate::ApprovalSet::expect_plan_sha256`]).
    PlanDigestRequired,
    /// Expected `plan_sha256` did not match the sealed [`crate::ApplyPlan`].
    PlanDigestMismatch {
        /// Expected digest provided by the caller.
        expected: String,
        /// Actual digest of the sealed plan.
        actual: String,
    },
    /// Caller supplied an `--approve <op_digest>` pin that matches no operation in the plan.
    UnknownApprovalPin {
        /// Unmatched 64-character hex `op_digest`.
        op_digest: String,
    },
    /// An operation has `Verdict::Error` or is otherwise non-approvable in v0.1.
    NotApprovable {
        /// Escaped relative path of the offending operation.
        rel_path: String,
        /// Reason why this operation cannot be approved or applied.
        reason: String,
    },
    /// A quarantined operation lacked a matching `op_digest` pin (plus `--expect-plan`).
    ApprovalRequired {
        /// Escaped relative path of the operation.
        rel_path: String,
        /// Hex-encoded `op_digest` required to approve this exact operation.
        op_digest: String,
        /// Policy tier label.
        tier: String,
    },
    /// Plan contains `SemanticReview` operations requiring `--approve-semantic` + `--expect-plan`
    /// or per-operation `op_digest` pins.
    SemanticApprovalRequired {
        /// Hex-encoded `plan_sha256` that must be pinned.
        plan_sha256: String,
    },
    /// Host target state diverged from the expected [`crate::BaseExpectation`].
    BaseDrift {
        /// Relative path where drift occurred.
        rel_path: String,
        /// Detailed mismatch description.
        detail: String,
    },
    /// Case-folded collision against an existing entry in the host directory.
    CaseCollision {
        /// Incoming relative path.
        rel_path: String,
        /// Colliding existing host entry.
        existing: String,
    },
    /// A symlink was detected along a target path during apply confinement checks.
    SymlinkEscape {
        /// Relative path where symlink traversal was blocked.
        rel_path: String,
    },
    /// Creating a new file failed because a target already existed (`RENAME_NOREPLACE` / `O_EXCL`).
    TargetExists {
        /// Relative path that unexpectedly existed.
        rel_path: String,
    },
    /// Transaction/backup directory could not be created on the same filesystem (`EXDEV`).
    CrossDeviceTransactionDir {
        /// Diagnostic detail.
        detail: String,
    },
    /// Exclusive cooperative lock for this target root is already held.
    LockUnavailable {
        /// Lock context.
        detail: String,
    },
    /// Target root `(st_dev, st_ino)` identity changed between open and apply.
    RootIdentityChanged,
    /// Plan contained an `Unchecked` expectation which is forbidden for host mutation.
    UncheckedExpectationForbidden {
        /// Relative path with unchecked expectation.
        rel_path: String,
    },
    /// Required OS primitive (`openat2`, `RENAME_NOREPLACE`, etc.) is unavailable.
    UnsupportedPlatformPrimitive(String),
    /// Any Phase-2 failure after mutation started (base drift, NOREPLACE, symlink escape, I/O),
    /// carrying the concrete underlying cause and the reverse-order rollback outcome.
    Phase2Failed {
        /// Zero-based index into `plan.actions()` where execution failed.
        failed_action_index: usize,
        /// Underlying failure cause.
        cause: Box<ApplyError>,
        /// Outcome of reverse-order rollback (with preserved backup path on partial failure).
        rollback: RollbackStatus,
    },
    /// I/O error prior to Phase-2 mutations (or wrapped inside [`Self::Phase2Failed`]).
    Io {
        /// Operation context.
        context: String,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// Wrapped [`GateError`].
    Gate(GateError),
    /// Phase-2 apply completed (the host may have been modified as planned), but removing the
    /// private transaction directory afterwards failed (cleanup may have partially removed
    /// temporary or backup files).
    ///
    /// Because cleanup may already have removed some temporary and backup files, the
    /// remaining directory is **not** guaranteed to hold a complete backup. Inspect (and remove)
    /// the remaining path manually; do not blindly re-run the apply.
    CleanupFailed {
        /// Remaining transaction directory path to inspect manually (contents may be partial).
        backup_dir: PathBuf,
        /// Failure detail.
        detail: String,
    },
}

impl ApplyError {
    /// Wraps an I/O error with context.
    #[must_use]
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}

impl From<GateError> for ApplyError {
    fn from(value: GateError) -> Self {
        Self::Gate(value)
    }
}

impl fmt::Display for ApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PlanDigestRequired => f.write_str(
                "approvals and --allow-two-way-overwrite require --expect-plan <plan_sha256>",
            ),
            Self::PlanDigestMismatch { expected, actual } => {
                write!(f, "plan_sha256 mismatch: expected {expected}, got {actual}")
            }
            Self::UnknownApprovalPin { op_digest } => {
                write!(f, "approval pin does not match any operation: {op_digest}")
            }
            Self::NotApprovable { rel_path, reason } => {
                write!(f, "operation on '{rel_path}' is not approvable: {reason}")
            }
            Self::ApprovalRequired {
                rel_path: _,
                op_digest,
                tier,
            } => write!(
                f,
                "approval required ({tier}): pin op_digest {op_digest} (see report for path)"
            ),
            Self::SemanticApprovalRequired { plan_sha256 } => write!(
                f,
                "semantic review approval required for plan {plan_sha256}"
            ),
            Self::BaseDrift { rel_path, detail } => {
                write!(f, "base drift detected at '{rel_path}': {detail}")
            }
            Self::CaseCollision { rel_path, existing } => {
                write!(
                    f,
                    "case-fold collision for '{rel_path}' against existing '{existing}'"
                )
            }
            Self::SymlinkEscape { rel_path } => {
                write!(f, "symlink escape blocked at '{rel_path}'")
            }
            Self::TargetExists { rel_path } => {
                write!(f, "target already exists (NOREPLACE): '{rel_path}'")
            }
            Self::CrossDeviceTransactionDir { detail } => {
                write!(
                    f,
                    "cross-device transaction directory forbidden (EXDEV): {detail}"
                )
            }
            Self::LockUnavailable { detail } => {
                write!(f, "apply lock unavailable: {detail}")
            }
            Self::RootIdentityChanged => {
                f.write_str("target root directory identity (dev/ino) changed")
            }
            Self::UncheckedExpectationForbidden { rel_path } => {
                write!(
                    f,
                    "BaseExpectation::Unchecked forbidden during apply at '{rel_path}'"
                )
            }
            Self::UnsupportedPlatformPrimitive(msg) => {
                write!(f, "unsupported OS security primitive: {msg}")
            }
            Self::Phase2Failed {
                failed_action_index,
                cause,
                rollback,
            } => write!(
                f,
                "phase-2 apply failed at action #{failed_action_index} ({cause}); rollback: {rollback}"
            ),
            Self::Io { context, source } => write!(f, "apply I/O error ({context}): {source}"),
            Self::Gate(err) => write!(f, "gate error during apply: {err}"),
            Self::CleanupFailed { backup_dir, detail } => write!(
                f,
                "phase-2 apply completed, but transaction directory cleanup failed (inspect \
                 remaining path '{}' manually; cleanup may have partially removed temporary and \
                 backup files): {detail}",
                backup_dir.display()
            ),
        }
    }
}

impl std::error::Error for ApplyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Phase2Failed { cause, .. } => Some(cause.as_ref()),
            Self::Gate(err) => Some(err),
            _ => None,
        }
    }
}

/// Safely escapes arbitrary raw bytes into a printable ASCII representation for error messages.
#[must_use]
pub fn escape_raw_bytes(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => crate::unicode::escape_for_display(s),
        Err(_) => {
            let mut out = String::with_capacity(bytes.len());
            for &b in bytes {
                if b == b'\\' {
                    out.push_str("\\\\");
                } else if b.is_ascii_graphic() || b == b' ' {
                    out.push(b as char);
                } else {
                    use fmt::Write as _;
                    let _ = write!(out, "\\x{b:02X}");
                }
            }
            out
        }
    }
}
