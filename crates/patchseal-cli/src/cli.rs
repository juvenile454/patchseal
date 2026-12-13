//! `lexopt`-based CLI argument parsing, trusted `--policy` resolution, and command dispatch.
//!
//! The entrypoint [`run_with_args_io`] never touches the process-global streams: callers inject
//! `stdout` and `stderr` writers so every exit code and stream contract is unit-testable.
//!
//! Stream contract (see `docs/CONTRACT.md` §6): `stdout` carries only structured report /
//! summary output (plus a JSON error object when `--format json` is active), `stderr` carries
//! diagnostics. The active policy is only ever read from the trusted host (`--policy` or
//! `<to>/.patchseal.toml`), never from the untrusted `--from` / `--tar` input.
//!
//! Control-file provenance (see `docs/CONTRACT.md` §6): `--policy`, `--baseline`, and
//! `--approve-file` are rejected fail-closed (exit `3`) if they resolve inside the untrusted
//! `--from` sandbox (checked on the canonical parent directory *and* on the fully resolved
//! target, so neither `..` tricks nor symlinks into the sandbox pass). `--baseline` and
//! `--approve-file` are also rejected inside the `--to` host workspace, and so is the output
//! path of `baseline --out`. Control files and `--tar` archives are opened
//! without following a final symlink and without ever blocking on a FIFO.

use std::ffi::OsString;
use std::fs::{self, File, Metadata, OpenOptions};
use std::hash::{BuildHasher as _, RandomState};
use std::io::{self, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use lexopt::prelude::{Long, Short, Value as PositionalValue};
use lexopt::{Parser, ValueExt as _};
use patchseal_core::analyzers::json_strict::parse_json_strict;
use patchseal_core::fs_safe::{open_regular_file_nofollow, read_regular_file_bounded};
use patchseal_core::{
    ApplyError, ApplyPlan, ApplyRoot, ApplySummary, ApprovalSet, BaselineManifest, ChangeSet,
    DirDeltaOptions, HostFsSnapshot, Limits, Policy, RelPath, Report, SafeDir, SyncMode,
    TarDeltaOptions, TransferScope, Verdict, apply, decode_hex_32, encode_hex, evaluate,
    from_directory_delta, from_tar_archive, load_from_host, load_from_trusted_path,
};

use crate::format::{
    OutputFormat, format_apply_summary, format_error, format_error_cleanup_failed,
    format_error_with_rollback, format_report, format_warning, quote_for_display,
};

/// Exit code for CLI usage errors, I/O errors, parse errors, `Verdict::Error`, Phase-2 apply
/// failures, and post-apply cleanup / output failures (see `docs/CONTRACT.md` §6).
const EXIT_ERROR: u8 = 3;

/// `stderr` warning printed after a real two-way apply that overwrote or changed the mode of
/// existing host files (`--allow-two-way-overwrite`).
const TWO_WAY_OVERWRITE_WARNING: &str = "applied in two-way mode without baseline \
     (--allow-two-way-overwrite): session drift protection was disabled";

/// Maximum attempts to create a uniquely named temporary file for `baseline --out`.
const TEMP_CREATE_ATTEMPTS: usize = 32;

/// Host-relative file name of the self-protected policy file.
const POLICY_FILE_NAME: &str = ".patchseal.toml";

/// Top-level usage text.
const USAGE: &str = "\
patchseal - deterministic host-boundary patch gate for untrusted agent sandbox deltas

USAGE:
    patchseal <COMMAND> [OPTIONS]

COMMANDS:
    baseline    Capture a trusted pre-session manifest of the host workspace
    check       Evaluate a sandbox delta against the host workspace (read-only)
    apply       Evaluate and, if approvals are satisfied, apply a sandbox delta

OPTIONS:
    -h, --help       Print help
    -V, --version    Print version

Run 'patchseal <COMMAND> --help' for command-specific options.

EXIT CODES:
    0  allow / success
    1  semantic review required (nothing applied)
    2  quarantine approval required (nothing applied)
    3  error: input/usage/policy/verdict errors before apply (host unchanged), phase-2 apply
       failures (stderr/JSON report the rollback status), or post-apply cleanup/output
       failures (the host may already be modified); check stderr/JSON before retrying
";

/// Usage text of `patchseal baseline`.
const USAGE_BASELINE: &str = "\
USAGE:
    patchseal baseline --to <host-dir> --out <manifest.json> [OPTIONS]

OPTIONS:
        --to <host-dir>        Trusted host workspace to capture
        --out <manifest.json>  Output path of the baseline manifest
        --include-gitignored   Also capture build/dependency directories
        --worktree             Treat a top-level 'gitdir: ' .git file as a worktree boundary
        --policy <file>        Trusted host policy file (default: <host-dir>/.patchseal.toml)
        --format <text|json>   Output format (default: text)
    -h, --help                 Print help
";

/// Usage text of `patchseal check`.
const USAGE_CHECK: &str = "\
USAGE:
    patchseal check (--from <sandbox-dir> | --tar <archive.tar>) --to <host-dir> [OPTIONS]

OPTIONS:
        --from <sandbox-dir>   Untrusted sandbox directory
        --tar <archive.tar>    Untrusted tar archive ('-' reads standard input)
        --to <host-dir>        Trusted host workspace
        --baseline <file>      Trusted baseline manifest (enables three-way sync)
        --policy <file>        Trusted host policy file (default: <host-dir>/.patchseal.toml)
        --prune-missing        Treat baseline entries missing from the input as deletions (needs --baseline)
        --worktree             Treat a top-level 'gitdir: ' .git file as a worktree boundary
        --include-gitignored   Include build/dependency directories in the transfer scope
        --format <text|json>   Output format (default: text)
    -h, --help                 Print help
";

/// Usage text of `patchseal apply`.
const USAGE_APPLY: &str = "\
USAGE:
    patchseal apply (--from <sandbox-dir> | --tar <archive.tar>) --to <host-dir> [OPTIONS]

OPTIONS:
        --from <sandbox-dir>   Untrusted sandbox directory
        --tar <archive.tar>    Untrusted tar archive ('-' reads standard input)
        --to <host-dir>        Trusted host workspace
        --baseline <file>      Trusted baseline manifest (enables three-way sync)
        --policy <file>        Trusted host policy file (default: <host-dir>/.patchseal.toml)
        --prune-missing        Treat baseline entries missing from the input as deletions (needs --baseline)
        --worktree             Treat a top-level 'gitdir: ' .git file as a worktree boundary
        --include-gitignored   Include build/dependency directories in the transfer scope
        --expect-plan <hex64>  Pin the plan_sha256 reported by a prior 'check'
        --approve <hex64>      Approve one op_digest (repeatable; needs --expect-plan)
        --approve-file <json>  JSON file with expect_plan_sha256 / approve_semantic / approved_ops / pins
        --approve-semantic     Approve all semantic-review operations (needs --expect-plan)
        --allow-two-way-overwrite
                               Without --baseline, allow overwriting or changing the mode of
                               existing host files (needs --expect-plan or expect_plan_sha256
                               in --approve-file; never allows deletions or renames; prefer
                               --baseline). Only accepted on the command line.
        --dry-run              Run every check but do not modify the host
        --format <text|json>   Output format (default: text)
    -h, --help                 Print help

EXIT CODES:
    0  applied (or dry run passed)
    1  semantic review required; nothing applied
    2  quarantine approval required; nothing applied
    3  error: a pre-apply error (host unchanged), a phase-2 apply error (stderr/JSON report
       whether the rollback succeeded), or a post-apply cleanup/output failure (the host may
       already be modified); check stderr/JSON before retrying
";

/// Selected subcommand, used to pick the right help text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Subcommand {
    /// `patchseal baseline`.
    Baseline,
    /// `patchseal check`.
    Check,
    /// `patchseal apply`.
    Apply,
}

/// Input source of a delta.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    /// Untrusted sandbox directory (`--from`).
    Dir(PathBuf),
    /// Untrusted tar archive (`--tar`); `-` means standard input.
    Tar(PathBuf),
}

/// Parsed arguments of `patchseal baseline`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BaselineArgs {
    /// Trusted host workspace.
    to: PathBuf,
    /// Manifest output path.
    out: PathBuf,
    /// Optional trusted policy path.
    policy: Option<PathBuf>,
    /// `--include-gitignored`.
    include_gitignored: bool,
    /// `--worktree`.
    worktree: bool,
    /// Output format.
    format: OutputFormat,
}

/// Parsed arguments shared by `patchseal check` and `patchseal apply`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ScanArgs {
    /// Delta input.
    source: Source,
    /// Trusted host workspace.
    to: PathBuf,
    /// Optional trusted baseline manifest.
    baseline: Option<PathBuf>,
    /// Optional trusted policy path.
    policy: Option<PathBuf>,
    /// `--prune-missing`.
    prune_missing: bool,
    /// `--worktree`.
    worktree: bool,
    /// `--include-gitignored`.
    include_gitignored: bool,
    /// Output format.
    format: OutputFormat,
    /// `--expect-plan` (apply only).
    expect_plan: Option<[u8; 32]>,
    /// Repeated `--approve` digests (apply only).
    approve: Vec<[u8; 32]>,
    /// `--approve-file` (apply only).
    approve_file: Option<PathBuf>,
    /// `--approve-semantic` (apply only).
    approve_semantic: bool,
    /// `--allow-two-way-overwrite` (apply only; deliberately not settable via `--approve-file`).
    allow_two_way_overwrite: bool,
    /// `--dry-run` (apply only).
    dry_run: bool,
}

/// Fully parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    /// Print help (top level or per subcommand).
    Help(Option<Subcommand>),
    /// Print version.
    Version,
    /// `patchseal baseline`.
    Baseline(BaselineArgs),
    /// `patchseal check`.
    Check(ScanArgs),
    /// `patchseal apply`.
    Apply(ScanArgs),
}

/// Result alias using human-readable error strings.
type Res<T> = Result<T, String>;

/// Converts a `lexopt` error into a diagnostic string.
fn lx(err: lexopt::Error) -> String {
    err.to_string()
}

/// Stores `value` in `slot`, rejecting a second occurrence of `name`.
fn set_once<T>(slot: &mut Option<T>, value: T, name: &str) -> Res<()> {
    if slot.is_some() {
        return Err(format!("option '{name}' was given more than once"));
    }
    *slot = Some(value);
    Ok(())
}

/// Reads the next option value as a path.
fn path_value(parser: &mut Parser) -> Res<PathBuf> {
    Ok(PathBuf::from(parser.value().map_err(lx)?))
}

/// Reads and validates the next option value as a 64-character hex digest.
fn hex_value(parser: &mut Parser, name: &str) -> Res<[u8; 32]> {
    let text = parser.value().map_err(lx)?.string().map_err(lx)?;
    decode_hex_32(&text).ok_or_else(|| format!("option '{name}' expects a 64-character hex digest"))
}

/// Reads and validates the next option value as an [`OutputFormat`].
fn format_value(parser: &mut Parser) -> Res<OutputFormat> {
    let text = parser.value().map_err(lx)?.string().map_err(lx)?;
    match text.as_str() {
        "text" => Ok(OutputFormat::Text),
        "json" => Ok(OutputFormat::Json),
        _ => Err("option '--format' expects 'text' or 'json'".to_owned()),
    }
}

/// Parses the full argument list into a [`Command`].
fn parse_args<I, S>(args: I) -> Res<Command>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let mut parser = Parser::from_args(args);
    let sub = match parser.next().map_err(lx)? {
        None => {
            return Err("missing subcommand (expected 'baseline', 'check' or 'apply')".to_owned());
        }
        Some(Short('h') | Long("help")) => return Ok(Command::Help(None)),
        Some(Short('V') | Long("version")) => return Ok(Command::Version),
        Some(PositionalValue(name)) => name,
        Some(other) => return Err(lx(other.unexpected())),
    };
    match sub.to_str() {
        Some("baseline") => Ok(match parse_baseline(&mut parser)? {
            Some(args) => Command::Baseline(args),
            None => Command::Help(Some(Subcommand::Baseline)),
        }),
        Some("check") => Ok(match parse_scan(&mut parser, false)? {
            Some(args) => Command::Check(args),
            None => Command::Help(Some(Subcommand::Check)),
        }),
        Some("apply") => Ok(match parse_scan(&mut parser, true)? {
            Some(args) => Command::Apply(args),
            None => Command::Help(Some(Subcommand::Apply)),
        }),
        _ => Err(format!(
            "unknown subcommand {sub:?} (expected 'baseline', 'check' or 'apply')"
        )),
    }
}

/// Parses `patchseal baseline` options. Returns `None` if help was requested.
fn parse_baseline(parser: &mut Parser) -> Res<Option<BaselineArgs>> {
    let mut to = None;
    let mut out = None;
    let mut policy = None;
    let mut include_gitignored = false;
    let mut worktree = false;
    let mut format = None;
    while let Some(arg) = parser.next().map_err(lx)? {
        match arg {
            Short('h') | Long("help") => return Ok(None),
            Long("to") => set_once(&mut to, path_value(parser)?, "--to")?,
            Long("out") => set_once(&mut out, path_value(parser)?, "--out")?,
            Long("policy") => set_once(&mut policy, path_value(parser)?, "--policy")?,
            Long("format") => set_once(&mut format, format_value(parser)?, "--format")?,
            Long("include-gitignored") => include_gitignored = true,
            Long("worktree") => worktree = true,
            other => return Err(lx(other.unexpected())),
        }
    }
    Ok(Some(BaselineArgs {
        to: to.ok_or("option '--to <host-dir>' is required")?,
        out: out.ok_or("option '--out <manifest.json>' is required")?,
        policy,
        include_gitignored,
        worktree,
        format: format.unwrap_or(OutputFormat::Text),
    }))
}

/// Parses `patchseal check` / `patchseal apply` options. Returns `None` if help was requested.
fn parse_scan(parser: &mut Parser, is_apply: bool) -> Res<Option<ScanArgs>> {
    let mut from = None;
    let mut tar = None;
    let mut to = None;
    let mut baseline = None;
    let mut policy = None;
    let mut format = None;
    let mut prune_missing = false;
    let mut worktree = false;
    let mut include_gitignored = false;
    let mut expect_plan = None;
    let mut approve = Vec::new();
    let mut approve_file = None;
    let mut approve_semantic = false;
    let mut allow_two_way_overwrite = false;
    let mut dry_run = false;
    while let Some(arg) = parser.next().map_err(lx)? {
        match arg {
            Short('h') | Long("help") => return Ok(None),
            Long("from") => set_once(&mut from, path_value(parser)?, "--from")?,
            Long("tar") => set_once(&mut tar, path_value(parser)?, "--tar")?,
            Long("to") => set_once(&mut to, path_value(parser)?, "--to")?,
            Long("baseline") => set_once(&mut baseline, path_value(parser)?, "--baseline")?,
            Long("policy") => set_once(&mut policy, path_value(parser)?, "--policy")?,
            Long("format") => set_once(&mut format, format_value(parser)?, "--format")?,
            Long("prune-missing") => prune_missing = true,
            Long("worktree") => worktree = true,
            Long("include-gitignored") => include_gitignored = true,
            Long("expect-plan") if is_apply => {
                let digest = hex_value(parser, "--expect-plan")?;
                set_once(&mut expect_plan, digest, "--expect-plan")?;
            }
            Long("approve") if is_apply => approve.push(hex_value(parser, "--approve")?),
            Long("approve-file") if is_apply => {
                set_once(&mut approve_file, path_value(parser)?, "--approve-file")?;
            }
            Long("approve-semantic") if is_apply => approve_semantic = true,
            Long("allow-two-way-overwrite") if is_apply => allow_two_way_overwrite = true,
            Long("dry-run") if is_apply => dry_run = true,
            other => return Err(lx(other.unexpected())),
        }
    }
    let source = match (from, tar) {
        (Some(_), Some(_)) => {
            return Err("options '--from' and '--tar' are mutually exclusive".to_owned());
        }
        (Some(dir), None) => Source::Dir(dir),
        (None, Some(archive)) => Source::Tar(archive),
        (None, None) => return Err("exactly one of '--from' or '--tar' is required".to_owned()),
    };
    Ok(Some(ScanArgs {
        source,
        to: to.ok_or("option '--to <host-dir>' is required")?,
        baseline,
        policy,
        prune_missing,
        worktree,
        include_gitignored,
        format: format.unwrap_or(OutputFormat::Text),
        expect_plan,
        approve,
        approve_file,
        approve_semantic,
        allow_two_way_overwrite,
        dry_run,
    }))
}

/// Injected output streams.
struct Streams<'a> {
    /// Structured output (`stdout`).
    out: &'a mut dyn Write,
    /// Diagnostics (`stderr`).
    err: &'a mut dyn Write,
}

impl Streams<'_> {
    /// Writes `text` plus a trailing newline (if missing) to `stdout` and flushes it.
    ///
    /// Stops at the first failing `write` / `flush` call: after an error, no further write is
    /// attempted on `stdout`.
    fn write_stdout(&mut self, text: &str) -> io::Result<()> {
        self.out.write_all(text.as_bytes())?;
        if !text.ends_with('\n') {
            self.out.write_all(b"\n")?;
        }
        self.out.flush()
    }

    /// Writes `text` plus a trailing newline (if missing) to `stdout`.
    fn emit(&mut self, text: &str) -> Res<()> {
        self.write_stdout(text)
            .map_err(|e| format!("failed to write to stdout: {e}"))
    }

    /// Writes a `warning:` line to `stderr` (write failures are ignored).
    fn warn(&mut self, message: &str) {
        let _ = self.err.write_all(format_warning(message).as_bytes());
    }

    /// Writes a diagnostic line to `stderr` (write failures are ignored: nowhere left to report).
    fn diag(&mut self, message: &str) {
        let _ = self
            .err
            .write_all(format_error(message, OutputFormat::Text).as_bytes());
    }

    /// Reports a fatal error on `stderr` and, in JSON mode, as a JSON object on `stdout`.
    fn fail(&mut self, message: &str, format: OutputFormat) -> u8 {
        self.diag(message);
        if format == OutputFormat::Json {
            let _ = self.emit(&format_error(message, OutputFormat::Json));
        }
        EXIT_ERROR
    }

    /// Prints `report` to `stdout` in `format`.
    fn emit_report(&mut self, report: &Report, format: OutputFormat) -> Res<()> {
        let text = format_report(report, format)?;
        self.emit(&text)
    }
}

/// Runs the CLI with `args` (excluding the program name), writing to the injected streams.
///
/// Returns the process exit code: `0` success / allow, `1` semantic review, `2` quarantine,
/// `3` error (usage, I/O, parse, or `Verdict::Error`).
pub fn run_with_args_io<I, S>(args: I, out: &mut dyn Write, err: &mut dyn Write) -> u8
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let mut streams = Streams { out, err };
    let command = match parse_args(args) {
        Ok(command) => command,
        Err(message) => {
            streams.diag(&message);
            let _ = streams.err.write_all(b"Try 'patchseal --help'.\n");
            return EXIT_ERROR;
        }
    };
    let (format, result) = match command {
        Command::Help(topic) => {
            let text = match topic {
                None => USAGE,
                Some(Subcommand::Baseline) => USAGE_BASELINE,
                Some(Subcommand::Check) => USAGE_CHECK,
                Some(Subcommand::Apply) => USAGE_APPLY,
            };
            return match streams.out.write_all(text.as_bytes()) {
                Ok(()) => 0,
                Err(_) => EXIT_ERROR,
            };
        }
        Command::Version => {
            let line = format!("patchseal {}\n", env!("CARGO_PKG_VERSION"));
            return match streams.out.write_all(line.as_bytes()) {
                Ok(()) => 0,
                Err(_) => EXIT_ERROR,
            };
        }
        Command::Baseline(args) => (args.format, run_baseline(&args, &mut streams)),
        Command::Check(args) => (args.format, run_check(&args, &mut streams)),
        Command::Apply(args) => (args.format, run_apply(&args, &mut streams)),
    };
    match result {
        Ok(code) => code,
        Err(message) => streams.fail(&message, format),
    }
}

/// A trusted control file path (`--policy`, `--baseline`, `--approve-file`) resolved for
/// provenance checks and race-safe reading.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ControlPath {
    /// Path exactly as given on the command line (diagnostics only).
    given: PathBuf,
    /// Canonical parent directory (every symlink and `..` resolved).
    parent: PathBuf,
    /// Final path component, never resolved, so a final symlink stays visible as such.
    leaf: OsString,
    /// `parent.join(leaf)`: the location that is actually opened.
    location: PathBuf,
    /// Fully canonicalized target if `location` currently resolves (follows a final symlink).
    target: Option<PathBuf>,
}

/// Resolves the control file `path` given via `flag`.
///
/// The parent directory is canonicalized (it must exist); the final component is kept
/// unresolved, and additionally the fully resolved target is recorded if it exists, so that
/// provenance checks see through both `..` components and symlinks.
fn resolve_control_path(path: &Path, flag: &str) -> Res<ControlPath> {
    let leaf = path
        .file_name()
        .ok_or_else(|| format!("{flag} {} does not name a file", path.display()))?
        .to_os_string();
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let parent = fs::canonicalize(parent).map_err(|e| {
        format!(
            "cannot resolve the parent directory of {flag} {}: {e}",
            path.display()
        )
    })?;
    let location = parent.join(&leaf);
    let target = fs::canonicalize(&location).ok();
    Ok(ControlPath {
        given: path.to_path_buf(),
        parent,
        leaf,
        location,
        target,
    })
}

/// Resolves an output path (`baseline --out`) that may not exist yet.
///
/// The nearest existing ancestor of the parent directory is canonicalized (every symlink and
/// `..` resolved); missing trailing directories are appended verbatim. Components that exist
/// but cannot be resolved (dangling symlinks, permission errors) and non-normal components
/// (`..`, `.`, root) after a missing directory are rejected fail-closed, so a symlinked parent
/// into a protected tree can never be mistaken for an outside location.
fn resolve_output_path(path: &Path, flag: &str) -> Res<ControlPath> {
    let shown = path.display();
    let leaf = path
        .file_name()
        .ok_or_else(|| format!("{flag} {shown} does not name a file"))?
        .to_os_string();
    let mut existing = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let mut missing: Vec<OsString> = Vec::new();
    let canonical = loop {
        match fs::canonicalize(existing) {
            Ok(canonical) => break canonical,
            Err(e) => {
                let unresolvable =
                    || format!("cannot resolve the parent directory of {flag} {shown}: {e}");
                if fs::symlink_metadata(existing).is_ok() {
                    return Err(unresolvable());
                }
                // `file_name` is `None` for `..` and the root, so those fail closed here.
                let name = existing.file_name().ok_or_else(unresolvable)?;
                missing.push(name.to_os_string());
                existing = match existing.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => parent,
                    _ => Path::new("."),
                };
            }
        }
    };
    let mut parent = canonical;
    for name in missing.iter().rev() {
        parent.push(name);
    }
    let location = parent.join(&leaf);
    let target = fs::canonicalize(&location).ok();
    Ok(ControlPath {
        given: path.to_path_buf(),
        parent,
        leaf,
        location,
        target,
    })
}

/// Rejects `control` (given via `flag`) if it resolves inside the canonical directory `root`.
fn ensure_outside(control: &ControlPath, flag: &str, root: &Path, rule: &str) -> Res<()> {
    let inside = control.location.starts_with(root)
        || control
            .target
            .as_deref()
            .is_some_and(|target| target.starts_with(root));
    if inside {
        return Err(format!(
            "{flag} {} resolves inside {rule}; refusing to use it (fail-closed)",
            control.given.display()
        ));
    }
    Ok(())
}

/// Canonicalizes the directory `path` given via `flag`.
fn canonical_dir(path: &Path, flag: &str) -> Res<PathBuf> {
    fs::canonicalize(path)
        .map_err(|e| format!("cannot resolve {flag} path {}: {e}", path.display()))
}

/// Resolved trusted control files of `check` / `apply`.
#[derive(Debug, Default)]
struct ScanControls {
    /// Resolved `--policy`.
    policy: Option<ControlPath>,
    /// Resolved `--baseline`.
    baseline: Option<ControlPath>,
    /// Resolved `--approve-file`.
    approve_file: Option<ControlPath>,
}

/// Resolves the control files of `args` and enforces the provenance boundary.
///
/// `--policy`, `--baseline`, and `--approve-file` must not resolve inside the untrusted
/// `--from` sandbox; `--baseline` and `--approve-file` must additionally not resolve inside the
/// `--to` host workspace (a file there is part of the transferred tree and could be planted or
/// rewritten by an earlier apply). A `--policy` inside `--to` is allowed (it is self-protected
/// via `active_policy_rel_path`).
fn resolve_scan_controls(args: &ScanArgs) -> Res<ScanControls> {
    let resolve = |path: &Option<PathBuf>, flag: &str| {
        path.as_deref()
            .map(|p| resolve_control_path(p, flag))
            .transpose()
    };
    let controls = ScanControls {
        policy: resolve(&args.policy, "--policy")?,
        baseline: resolve(&args.baseline, "--baseline")?,
        approve_file: resolve(&args.approve_file, "--approve-file")?,
    };
    let named = [
        (controls.policy.as_ref(), "--policy"),
        (controls.baseline.as_ref(), "--baseline"),
        (controls.approve_file.as_ref(), "--approve-file"),
    ];
    if let Source::Dir(from) = &args.source
        && named.iter().any(|(control, _)| control.is_some())
    {
        let sandbox = canonical_dir(from, "--from")?;
        for (control, flag) in named {
            if let Some(control) = control {
                ensure_outside(
                    control,
                    flag,
                    &sandbox,
                    "the untrusted --from sandbox directory",
                )?;
            }
        }
    }
    let host_named = [
        (
            controls.baseline.as_ref(),
            "--baseline",
            "the --to host workspace (baseline manifests must live in trusted host storage \
             outside the transferred workspace)",
        ),
        (
            controls.approve_file.as_ref(),
            "--approve-file",
            "the --to host workspace (approval files must live in trusted host storage outside \
             the transferred workspace)",
        ),
    ];
    if host_named.iter().any(|(control, _, _)| control.is_some()) {
        let host = canonical_dir(&args.to, "--to")?;
        for (control, flag, rule) in host_named {
            if let Some(control) = control {
                ensure_outside(control, flag, &host, rule)?;
            }
        }
    }
    Ok(controls)
}

/// Loads the trusted host policy.
///
/// With `--policy`, the file is read via the trusted-path loader from its resolved location; if
/// it lives inside `to`, its workspace-relative path is recorded so it is self-protected.
/// Without `--policy`, a `.patchseal.toml` in the host root is loaded fail-closed (malformed,
/// symlink, BOM -> error), and an absent file yields [`Policy::default`]. The untrusted input is
/// never consulted.
fn load_policy(to: &Path, policy_flag: Option<&ControlPath>) -> Res<Policy> {
    let limits = Limits::default();
    if let Some(control) = policy_flag {
        let canonical_to = canonical_dir(to, "--to")?;
        let active_rel = match control.location.strip_prefix(&canonical_to) {
            Ok(rel) if !rel.as_os_str().is_empty() => {
                let rel = rel
                    .to_str()
                    .ok_or("--policy path inside --to is not valid UTF-8")?;
                Some(RelPath::parse_str(rel, &limits).map_err(|e| e.to_string())?)
            }
            _ => None,
        };
        return load_from_trusted_path(&control.location, active_rel, &limits)
            .map_err(|e| e.to_string());
    }
    let host = SafeDir::open_root(to).map_err(|e| e.to_string())?;
    let rel = RelPath::parse_str(POLICY_FILE_NAME, &limits).map_err(|e| e.to_string())?;
    match host.lstat_rel(&rel).map_err(|e| e.to_string())? {
        Some(_) => load_from_host(&host, &rel, &limits).map_err(|e| e.to_string()),
        None => Ok(Policy::default()),
    }
}

/// Opens the regular file at `path` for reading without ever blocking or following a symlink.
///
/// Delegates to [`open_regular_file_nofollow`]: a pre-open `lstat` regular-file check, then
/// `open(O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC)`, then a post-open `fstat`
/// regular-file and `(st_dev, st_ino)` identity check. A FIFO swapped in after the caller's
/// `lstat` therefore fails immediately instead of blocking the process.
fn open_regular_nonblocking(path: &Path, what: &str) -> Res<File> {
    open_regular_file_nofollow(path).map_err(|e| format!("cannot open {what}: {e}"))
}

/// `lstat`s `path` and requires a regular file (rejecting symlinks, FIFOs, sockets, devices and
/// directories *before* any `open`).
fn lstat_regular(path: &Path, what: &str) -> Res<Metadata> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("cannot open {what}: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err(format!("{what} is a symlink; refusing to follow it"));
    }
    if !meta.is_file() {
        return Err(format!("{what} is not a regular file"));
    }
    Ok(meta)
}

/// Reads a trusted control file of at most `max_bytes` bytes, symlink- and FIFO-safe.
///
/// A pre-open `lstat` rejects symlinks and special nodes and enforces the size limit. The file
/// is then read relative to an `O_DIRECTORY | O_NOFOLLOW` handle on its canonical parent via
/// [`SafeDir::read_file_verified`] (`openat2` / `O_NOFOLLOW | O_NONBLOCK`, pre/post `fstat`).
/// File names that are not valid [`RelPath`] components fall back to
/// [`read_regular_file_bounded`] (`O_NOFOLLOW | O_NONBLOCK`, size checked before allocation,
/// bounded read, post-read identity check). No control path ever reaches a blocking `open`.
fn read_control_file(control: &ControlPath, flag: &str, max_bytes: usize) -> Res<Vec<u8>> {
    let what = format!("{flag} {}", control.given.display());
    let pre = lstat_regular(&control.location, &what)?;
    let max = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if pre.len() > max {
        return Err(format!(
            "{what} is {} bytes, exceeding the limit of {max_bytes} bytes",
            pre.len()
        ));
    }
    let leaf = control
        .leaf
        .to_str()
        .and_then(|leaf| RelPath::parse_str(leaf, &Limits::default()).ok());
    if let Some(rel) = leaf {
        let dir = SafeDir::open_root(&control.parent)
            .map_err(|e| format!("cannot open the parent directory of {what}: {e}"))?;
        return match dir.read_file_verified(&rel, max) {
            Ok(Some(file)) => Ok(file.bytes),
            Ok(None) => Err(format!("{what} disappeared while it was being opened")),
            Err(e) => Err(format!("cannot read {what}: {e}")),
        };
    }
    read_regular_file_bounded(&control.location, max)
        .map_err(|e| format!("cannot read {what}: {e}"))
}

/// Builds the [`TransferScope`] from CLI flags and the trusted policy defaults.
fn build_scope(include_gitignored: bool, worktree: bool, policy: &Policy) -> TransferScope {
    TransferScope {
        include_gitignored: include_gitignored || policy.defaults.include_gitignored,
        worktree_mode: worktree,
        ..TransferScope::default()
    }
}

/// Owned temporary file that is removed on drop unless disarmed.
///
/// Only ever constructed *after* `create_new(true)` succeeded, so it can never unlink a file
/// this process did not create.
struct TempFileGuard {
    /// Path of the temporary file this process created.
    path: PathBuf,
    /// `true` while the file still needs cleanup.
    active: bool,
}

impl TempFileGuard {
    /// Marks the temporary file as consumed (renamed into place).
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Returns 128 unpredictable bits as 32 lowercase hex characters.
///
/// Uses two freshly (randomly) keyed [`RandomState`] hashers mixed with the time, the process
/// id, and a process-wide counter; no extra dependency is required.
fn random_hex() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let count = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seed = (nanos, std::process::id(), count);
    let high = RandomState::new().hash_one((seed, 0u8));
    let low = RandomState::new().hash_one((seed, 1u8));
    format!("{high:016x}{low:016x}")
}

/// Returns a fresh temporary file name for `baseline --out`.
fn temp_file_name() -> String {
    format!(
        ".patchseal-baseline-{}-{}.tmp",
        std::process::id(),
        random_hex()
    )
}

/// Writes `bytes` to `out` via a same-directory temporary file and an atomic rename.
fn write_atomic(out: &Path, bytes: &[u8]) -> Res<()> {
    write_atomic_with(out, bytes, &mut temp_file_name)
}

/// Implementation of [`write_atomic`] with an injectable temporary-name generator.
///
/// The temporary file is created with `create_new(true)` (retrying on `AlreadyExists` up to
/// [`TEMP_CREATE_ATTEMPTS`] times) and is owned by a [`TempFileGuard`] that removes it on any
/// later failure; pre-existing files are never touched.
fn write_atomic_with(out: &Path, bytes: &[u8], next_name: &mut dyn FnMut() -> String) -> Res<()> {
    let shown = out.display();
    if out.file_name().is_none() {
        return Err(format!("--out {shown} does not name a file"));
    }
    let parent = match out.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let mut created = None;
    for _ in 0..TEMP_CREATE_ATTEMPTS {
        let candidate = parent.join(next_name());
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                created = Some((
                    file,
                    TempFileGuard {
                        path: candidate,
                        active: true,
                    },
                ));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("cannot create a temporary file for {shown}: {e}")),
        }
    }
    let Some((mut file, mut guard)) = created else {
        return Err(format!(
            "cannot create a unique temporary file for {shown} after {TEMP_CREATE_ATTEMPTS} attempts"
        ));
    };
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("cannot write {shown}: {e}"))?;
    drop(file);
    fs::rename(&guard.path, out).map_err(|e| format!("cannot write {shown}: {e}"))?;
    guard.disarm();
    Ok(())
}

/// Implements `patchseal baseline`.
///
/// `--out` must not resolve inside the `--to` host workspace: the manifest is the trusted
/// reference for later three-way syncs and must not become part of the tree it describes (where
/// an apply could plant or rewrite it). The manifest is written to the resolved location.
fn run_baseline(args: &BaselineArgs, streams: &mut Streams) -> Res<u8> {
    let out = resolve_output_path(&args.out, "--out")?;
    let host = canonical_dir(&args.to, "--to")?;
    ensure_outside(
        &out,
        "--out",
        &host,
        "the --to host workspace (baseline manifests must live in trusted host storage outside \
         the workspace they describe)",
    )?;
    let policy_control = args
        .policy
        .as_deref()
        .map(|p| resolve_control_path(p, "--policy"))
        .transpose()?;
    let policy = load_policy(&args.to, policy_control.as_ref())?;
    let scope = build_scope(args.include_gitignored, args.worktree, &policy);
    let root = SafeDir::open_root(&args.to).map_err(|e| e.to_string())?;
    let manifest =
        BaselineManifest::capture(&root, scope, &policy.limits).map_err(|e| e.to_string())?;
    let bytes = manifest
        .to_json_bytes_bounded(policy.limits.max_manifest_bytes)
        .map_err(|e| e.to_string())?;
    // The complete summary is formatted *before* the manifest is written, so no formatting
    // error can occur after the disk write.
    let entries = manifest.entries.len();
    let digest = encode_hex(&manifest.manifest_sha256());
    let out_display = args.out.to_string_lossy();
    let text = match args.format {
        OutputFormat::Text => format!(
            "baseline written: {} ({entries} entries, sha256 {digest})\n",
            quote_for_display(&out_display)
        ),
        OutputFormat::Json => {
            let value = serde_json::json!({
                "schema_version": 1,
                "out": out_display,
                "entries": entries,
                "baseline_sha256": digest,
            });
            let mut text = serde_json::to_string_pretty(&value)
                .map_err(|e| format!("JSON format error: {e}"))?;
            text.push('\n');
            text
        }
    };
    write_atomic(&out.location, &bytes)?;
    if let Err(err) = streams.write_stdout(&text) {
        // Never routed through `Streams::fail`: that would retry the broken `stdout`.
        streams.diag(&format!(
            "baseline manifest was ALREADY WRITTEN to {} (sha256 {digest}); failed to write \
             summary to stdout: {err} (stdout may be empty or truncated)",
            quote_for_display(&out_display)
        ));
        return Ok(EXIT_ERROR);
    }
    Ok(0)
}

/// Loads and validates the optional baseline manifest.
fn load_baseline(control: Option<&ControlPath>, policy: &Policy) -> Res<Option<BaselineManifest>> {
    let Some(control) = control else {
        return Ok(None);
    };
    let bytes = read_control_file(control, "--baseline", policy.limits.max_manifest_bytes)?;
    BaselineManifest::from_json_bytes(&bytes, &policy.limits)
        .map(Some)
        .map_err(|e| format!("invalid baseline manifest {}: {e}", control.given.display()))
}

/// Builds the [`ChangeSet`] for the selected input source against the host snapshot.
fn build_changeset(
    args: &ScanArgs,
    snapshot: &HostFsSnapshot,
    baseline: Option<&BaselineManifest>,
    policy: &Policy,
) -> Res<ChangeSet> {
    let scope = build_scope(args.include_gitignored, args.worktree, policy);
    match &args.source {
        Source::Dir(dir) => {
            let opts = DirDeltaOptions {
                scope,
                detect_deletes: args.prune_missing,
            };
            from_directory_delta(dir, snapshot, baseline, &opts, &policy.limits)
        }
        Source::Tar(path) => {
            let opts = TarDeltaOptions {
                scope,
                prune_missing_as_deletes: args.prune_missing,
            };
            if path.as_os_str() == "-" {
                from_tar_archive(
                    io::stdin().lock(),
                    snapshot,
                    baseline,
                    &opts,
                    &policy.limits,
                )
            } else {
                let what = format!("tar archive {}", path.display());
                lstat_regular(path, &what)?;
                let file = open_regular_nonblocking(path, &what)?;
                let reader = BufReader::with_capacity(64 * 1024, file);
                from_tar_archive(reader, snapshot, baseline, &opts, &policy.limits)
            }
        }
    }
    .map_err(|e| e.to_string())
}

/// Evaluates the delta described by `args` against the host under `policy`.
fn evaluate_inputs(args: &ScanArgs, controls: &ScanControls, policy: &Policy) -> Res<Report> {
    let baseline = load_baseline(controls.baseline.as_ref(), policy)?;
    let snapshot =
        HostFsSnapshot::open(&args.to, policy.limits.clone()).map_err(|e| e.to_string())?;
    let changeset = build_changeset(args, &snapshot, baseline.as_ref(), policy)?;
    Ok(evaluate(&changeset, &snapshot, policy))
}

/// Implements `patchseal check`.
fn run_check(args: &ScanArgs, streams: &mut Streams) -> Res<u8> {
    let controls = resolve_scan_controls(args)?;
    let policy = load_policy(&args.to, controls.policy.as_ref())?;
    let report = evaluate_inputs(args, &controls, &policy)?;
    streams.emit_report(&report, args.format)?;
    Ok(report.verdict.exit_code())
}

/// Contents of a parsed `--approve-file`.
#[derive(Debug, Default, PartialEq, Eq)]
struct ApproveFile {
    /// Optional `expect_plan_sha256`.
    expect_plan: Option<[u8; 32]>,
    /// `approve_semantic` (default `false`).
    approve_semantic: bool,
    /// Union of `approved_ops` and `pins[].op_digest`.
    approved_ops: Vec<[u8; 32]>,
}

/// Parses a hex digest JSON value.
fn json_hex(value: &serde_json::Value, what: &str) -> Res<[u8; 32]> {
    value
        .as_str()
        .and_then(decode_hex_32)
        .ok_or_else(|| format!("approve file: {what} must be a 64-character hex string"))
}

/// Parses and strictly validates an approval JSON document.
///
/// Rejects BOM, invalid UTF-8, duplicate keys, unknown keys, wrong types, malformed digests, and
/// `schema_version` other than `1`.
fn parse_approve_file(bytes: &[u8], limits: &Limits) -> Res<ApproveFile> {
    let value = parse_json_strict(bytes, limits).map_err(|e| format!("approve file: {e}"))?;
    let object = value
        .as_object()
        .ok_or("approve file: top-level value must be a JSON object")?;
    let mut parsed = ApproveFile::default();
    for (key, entry) in object {
        match key.as_str() {
            "schema_version" => {
                if entry.as_u64() != Some(1) {
                    return Err("approve file: schema_version must be 1".to_owned());
                }
            }
            "expect_plan_sha256" => {
                parsed.expect_plan = Some(json_hex(entry, "expect_plan_sha256")?);
            }
            "approve_semantic" => {
                parsed.approve_semantic = entry
                    .as_bool()
                    .ok_or("approve file: approve_semantic must be a boolean")?;
            }
            "approved_ops" => {
                let items = entry
                    .as_array()
                    .ok_or("approve file: approved_ops must be an array")?;
                for item in items {
                    parsed
                        .approved_ops
                        .push(json_hex(item, "approved_ops entry")?);
                }
            }
            "pins" => {
                let items = entry
                    .as_array()
                    .ok_or("approve file: pins must be an array")?;
                for item in items {
                    let pin = item
                        .as_object()
                        .ok_or("approve file: each pin must be an object")?;
                    let mut digest = None;
                    for (pin_key, pin_value) in pin {
                        match pin_key.as_str() {
                            "op_digest" => digest = Some(json_hex(pin_value, "pin op_digest")?),
                            "reason" => {
                                if !pin_value.is_string() {
                                    return Err(
                                        "approve file: pin reason must be a string".to_owned()
                                    );
                                }
                            }
                            _ => {
                                return Err(format!("approve file: unknown pin key {pin_key:?}"));
                            }
                        }
                    }
                    parsed
                        .approved_ops
                        .push(digest.ok_or("approve file: pin is missing op_digest")?);
                }
            }
            _ => return Err(format!("approve file: unknown key {key:?}")),
        }
    }
    Ok(parsed)
}

/// Merges CLI approval flags and the optional `--approve-file` into an [`ApprovalSet`].
fn build_approvals(
    args: &ScanArgs,
    approve_file: Option<&ControlPath>,
    limits: &Limits,
) -> Res<ApprovalSet> {
    let mut approvals = ApprovalSet {
        expect_plan_sha256: args.expect_plan,
        approve_semantic: args.approve_semantic,
        approved_ops: args.approve.iter().copied().collect(),
        // Only ever set from the command line, so the opt-in is always visible in the call.
        allow_two_way_overwrite: args.allow_two_way_overwrite,
    };
    if let Some(control) = approve_file {
        let bytes = read_control_file(control, "--approve-file", limits.max_manifest_bytes)?;
        let file = parse_approve_file(&bytes, limits)?;
        match (approvals.expect_plan_sha256, file.expect_plan) {
            (Some(cli), Some(from_file)) if cli != from_file => {
                return Err(
                    "--expect-plan conflicts with expect_plan_sha256 in --approve-file".to_owned(),
                );
            }
            (None, Some(from_file)) => approvals.expect_plan_sha256 = Some(from_file),
            _ => {}
        }
        approvals.approve_semantic |= file.approve_semantic;
        approvals.approved_ops.extend(file.approved_ops);
    }
    Ok(approvals)
}

/// Implements `patchseal apply`.
fn run_apply(args: &ScanArgs, streams: &mut Streams) -> Res<u8> {
    let controls = resolve_scan_controls(args)?;
    let policy = load_policy(&args.to, controls.policy.as_ref())?;
    let approvals = build_approvals(args, controls.approve_file.as_ref(), &policy.limits)?;
    let report = evaluate_inputs(args, &controls, &policy)?;
    let plan = match report.plan() {
        Some(plan) if report.verdict != Verdict::Error => plan,
        _ => {
            streams.emit_report(&report, args.format)?;
            streams.diag("evaluation ended in verdict 'error'; nothing was applied");
            return Ok(EXIT_ERROR);
        }
    };
    let warn_two_way = two_way_overwrite_warn(args, plan);
    let root = match ApplyRoot::open(&args.to) {
        Ok(root) => root,
        Err(err) => return apply_failure(&err, &report, args.format, warn_two_way, streams),
    };
    match apply(&root, plan, &approvals, args.dry_run) {
        Ok(summary) => Ok(apply_success(args, plan, &summary, streams)),
        Err(err) => apply_failure(&err, &report, args.format, warn_two_way, streams),
    }
}

/// Whether a completed phase 2 of `plan` must print [`TWO_WAY_OVERWRITE_WARNING`]: a real
/// (non-dry-run) apply without a baseline that mutates existing host files.
fn two_way_overwrite_warn(args: &ScanArgs, plan: &ApplyPlan) -> bool {
    !args.dry_run
        && plan.sync_mode() == SyncMode::TwoWayNoBaseline
        && plan.has_existing_target_mutations()
}

/// Reports a successful [`apply()`] (real or dry run) and returns the exit code.
///
/// Prints the two-way overwrite warning on `stderr` when a real apply without a baseline
/// mutated existing host files. If formatting or writing the summary to `stdout` fails, the
/// host may already be modified: the failure is never routed through [`Streams::fail`] (which
/// would retry the broken `stdout`) but reported once on `stderr` with exit `3`, stating
/// whether and how many host mutations already happened.
fn apply_success(
    args: &ScanArgs,
    plan: &ApplyPlan,
    summary: &ApplySummary,
    streams: &mut Streams,
) -> u8 {
    if two_way_overwrite_warn(args, plan) {
        streams.warn(TWO_WAY_OVERWRITE_WARNING);
    }
    let written = format_apply_summary(summary, args.format)
        .and_then(|text| streams.write_stdout(&text).map_err(|e| e.to_string()));
    let Err(err) = written else {
        return 0;
    };
    let plan_hex = encode_hex(&summary.plan_sha256);
    let mutations = summary.host_mutation_count();
    let message = if args.dry_run {
        format!(
            "dry-run succeeded (no changes written to the host); failed to write summary to \
             stdout: {err} (stdout may be empty or truncated)"
        )
    } else if mutations > 0 {
        format!(
            "phase-2 apply ALREADY MODIFIED the host (plan {plan_hex}, {mutations} \
             mutation(s)); failed to write summary to stdout: {err} (stdout may be empty or \
             truncated; do not blindly re-run)"
        )
    } else {
        format!(
            "apply completed with 0 host mutations (plan {plan_hex}); failed to write summary \
             to stdout: {err} (stdout may be empty or truncated)"
        )
    };
    streams.diag(&message);
    EXIT_ERROR
}

/// Maps an [`ApplyError`] to streams and an exit code.
///
/// Approval diagnostics on `stderr` are digest-only: the untrusted path is never printed next to
/// the copy-pasteable `--expect-plan` / `--approve` flags (it is shown, quoted and escaped, in
/// the report on `stdout`). Phase-2 failures additionally list every rollback failure and the
/// preserved backup directory (text on `stderr`, structured `rollback` object in JSON mode).
/// [`ApplyError::CleanupFailed`] means Phase 2 completed (the host may have been modified as
/// planned; cleanup may have partially removed temporary or backup files) and names the
/// remaining transaction directory to inspect; with `two_way_overwrite_warn` it is preceded by
/// the two-way overwrite warning, exactly like a successful real apply. For both, a failing
/// JSON write to `stdout` is reported once on `stderr` and never retried.
fn apply_failure(
    err: &ApplyError,
    report: &Report,
    format: OutputFormat,
    two_way_overwrite_warn: bool,
    streams: &mut Streams,
) -> Res<u8> {
    let plan_hex = encode_hex(&report.plan_sha256);
    match err {
        ApplyError::SemanticApprovalRequired { plan_sha256: _ } => {
            streams.emit_report(report, format)?;
            streams.diag(&format!(
                "semantic review required; nothing was applied. Review the report, then re-run with \
                 --expect-plan {plan_hex} and --approve-semantic (or --approve <op_digest>)"
            ));
            Ok(1)
        }
        ApplyError::ApprovalRequired {
            rel_path: _,
            op_digest,
            tier,
        } => {
            streams.emit_report(report, format)?;
            let message = if decode_hex_32(op_digest).is_some() {
                format!(
                    "approval required ({tier}); nothing was applied. Re-run with --expect-plan \
                     {plan_hex} --approve {op_digest} (see report above for path)"
                )
            } else {
                format!("approval required ({tier}); nothing was applied (see report above)")
            };
            streams.diag(&message);
            Ok(2)
        }
        ApplyError::Phase2Failed { rollback, .. } => {
            let message = err.to_string();
            let _ = streams.err.write_all(
                format_error_with_rollback(&message, rollback, OutputFormat::Text).as_bytes(),
            );
            if format == OutputFormat::Json {
                let json = format_error_with_rollback(&message, rollback, OutputFormat::Json);
                report_json_error(streams, &json);
            }
            Ok(EXIT_ERROR)
        }
        ApplyError::CleanupFailed { backup_dir, .. } => {
            // Phase 2 completed here too, so the overwrite warning applies as on success.
            if two_way_overwrite_warn {
                streams.warn(TWO_WAY_OVERWRITE_WARNING);
            }
            let message = err.to_string();
            let _ = streams.err.write_all(
                format_error_cleanup_failed(&message, backup_dir, OutputFormat::Text).as_bytes(),
            );
            if format == OutputFormat::Json {
                let json = format_error_cleanup_failed(&message, backup_dir, OutputFormat::Json);
                report_json_error(streams, &json);
            }
            Ok(EXIT_ERROR)
        }
        other => Ok(streams.fail(&other.to_string(), format)),
    }
}

/// Writes the JSON error object `json` to `stdout`; if that fails, reports the failure once on
/// `stderr` without any further `stdout` write attempt.
fn report_json_error(streams: &mut Streams, json: &str) {
    if let Err(write_err) = streams.write_stdout(json) {
        streams.diag(&format!(
            "failed to write JSON error to stdout: {write_err} (stdout may be empty or truncated)"
        ));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use tempfile::TempDir;

    /// Captured result of one CLI invocation.
    struct Out {
        code: u8,
        stdout: String,
        stderr: String,
    }

    fn run(args: &[&str]) -> Out {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_args_io(args.iter().map(|a| (*a).to_owned()), &mut out, &mut err);
        Out {
            code,
            stdout: String::from_utf8(out).unwrap(),
            stderr: String::from_utf8(err).unwrap(),
        }
    }

    fn s(path: &Path) -> &str {
        path.to_str().unwrap()
    }

    fn write(base: &Path, rel: &str, content: &str) {
        let path = base.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn set_mode(base: &Path, rel: &str, mode: u32) {
        fs::set_permissions(base.join(rel), fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Host and sandbox workspaces that start out identical.
    struct Fx {
        tmp: TempDir,
        host: PathBuf,
        sandbox: PathBuf,
    }

    impl Fx {
        fn new() -> Self {
            let tmp = TempDir::new().unwrap();
            let host = tmp.path().join("host");
            let sandbox = tmp.path().join("sandbox");
            for base in [&host, &sandbox] {
                write(base, "src/lib.rs", "pub fn a() {}\n");
            }
            Self { tmp, host, sandbox }
        }

        fn args<'a>(&'a self, cmd: &'a str, extra: &[&'a str]) -> Vec<&'a str> {
            let mut args = vec![cmd, "--from", s(&self.sandbox), "--to", s(&self.host)];
            args.extend_from_slice(extra);
            args
        }

        fn check(&self, extra: &[&str]) -> Out {
            run(&self.args("check", extra))
        }

        fn apply(&self, extra: &[&str]) -> Out {
            run(&self.args("apply", extra))
        }

        fn check_json(&self) -> serde_json::Value {
            self.check_json_with(&[])
        }

        fn check_json_with(&self, extra: &[&str]) -> serde_json::Value {
            let mut args = vec!["--format", "json"];
            args.extend_from_slice(extra);
            let out = self.check(&args);
            serde_json::from_str(&out.stdout).unwrap()
        }

        /// Captures a trusted baseline of the host (outside both trees) and returns its path.
        fn baseline(&self) -> PathBuf {
            let manifest = self.tmp.path().join("fx-baseline.json");
            let out = run(&["baseline", "--to", s(&self.host), "--out", s(&manifest)]);
            assert_eq!(out.code, 0, "stderr: {}", out.stderr);
            manifest
        }

        fn host_read(&self, rel: &str) -> String {
            fs::read_to_string(self.host.join(rel)).unwrap()
        }
    }

    /// Asserts that human-readable report text names `verdict` (tolerant of casing/separators).
    fn assert_verdict_text(text: &str, verdict: &str) {
        let normalized = text.to_lowercase().replace('_', " ");
        let wanted = verdict.replace('_', " ");
        assert!(
            normalized.contains("verdict") && normalized.contains(&wanted),
            "report text does not name verdict {verdict}: {text}"
        );
    }

    fn plan_of(report: &serde_json::Value) -> String {
        report["plan_sha256"].as_str().unwrap().to_owned()
    }

    fn digests_not_allow(report: &serde_json::Value) -> Vec<String> {
        report["operations"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|op| op["verdict"] != "allow")
            .map(|op| op["op_digest"].as_str().unwrap().to_owned())
            .collect()
    }

    fn quarantine_fixture() -> Fx {
        let fx = Fx::new();
        write(
            &fx.sandbox,
            ".vscode/tasks.json",
            "{\"version\":\"2.0.0\"}\n",
        );
        fx
    }

    fn semantic_fixture() -> Fx {
        let fx = Fx::new();
        write(&fx.host, "run.sh", "#!/bin/sh\necho hi\n");
        write(&fx.sandbox, "run.sh", "#!/bin/sh\necho hi\n");
        set_mode(&fx.host, "run.sh", 0o644);
        set_mode(&fx.sandbox, "run.sh", 0o755);
        fx
    }

    fn tar_with_file(name: &str, content: &[u8]) -> Vec<u8> {
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        header[124..136].copy_from_slice(format!("{:011o}\0", content.len()).as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].fill(b' ');
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let sum: u32 = header.iter().map(|b| u32::from(*b)).sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        let mut tar = header.to_vec();
        tar.extend_from_slice(content);
        tar.resize(512 + content.len().div_ceil(512) * 512, 0);
        tar.extend_from_slice(&[0u8; 1024]);
        tar
    }

    // ---- top-level parsing --------------------------------------------------------------

    #[test]
    fn help_prints_usage_to_stdout_only() {
        for flag in ["--help", "-h"] {
            let out = run(&[flag]);
            assert_eq!(out.code, 0);
            assert!(out.stdout.contains("USAGE:"));
            assert!(out.stderr.is_empty());
        }
        let out = run(&["apply", "--help"]);
        assert_eq!(out.code, 0);
        assert!(out.stdout.contains("--expect-plan"));
        assert!(run(&["baseline", "-h"]).stdout.contains("--out"));
        assert!(run(&["check", "--help"]).stdout.contains("--prune-missing"));
    }

    #[test]
    fn version_prints_to_stdout_only() {
        for flag in ["--version", "-V"] {
            let out = run(&[flag]);
            assert_eq!(out.code, 0);
            assert_eq!(
                out.stdout,
                format!("patchseal {}\n", env!("CARGO_PKG_VERSION"))
            );
            assert!(out.stderr.is_empty());
        }
    }

    #[test]
    fn missing_subcommand_is_exit_3() {
        let out = run(&[]);
        assert_eq!(out.code, 3);
        assert!(out.stdout.is_empty());
        assert!(out.stderr.contains("missing subcommand"));
    }

    #[test]
    fn unknown_flags_subcommands_and_positionals_are_exit_3() {
        for args in [
            vec!["--bogus"],
            vec!["frobnicate"],
            vec!["check", "--bogus"],
            vec!["check", "stray-positional"],
            vec!["baseline", "--to", "x", "--out", "y", "--dry-run"],
            vec!["check", "--from", "a", "--to", "b", "--dry-run"],
            vec!["check", "--from", "a", "--to", "b", "--approve-semantic"],
            vec!["check", "--from", "a", "--to", "b", "--format", "yaml"],
            vec!["check", "--from", "a", "--from", "c", "--to", "b"],
            vec!["check", "--from"],
        ] {
            let out = run(&args);
            assert_eq!(out.code, 3, "args: {args:?}");
            assert!(out.stdout.is_empty(), "args: {args:?}");
            assert!(!out.stderr.is_empty(), "args: {args:?}");
        }
    }

    #[test]
    fn from_and_tar_are_mutually_exclusive_and_one_is_required() {
        let both = run(&["check", "--from", "a", "--tar", "b", "--to", "c"]);
        assert_eq!(both.code, 3);
        assert!(both.stderr.contains("mutually exclusive"));
        let neither = run(&["check", "--to", "c"]);
        assert_eq!(neither.code, 3);
        assert!(neither.stderr.contains("--from"));
        let no_to = run(&["check", "--from", "a"]);
        assert_eq!(no_to.code, 3);
        assert!(no_to.stderr.contains("--to"));
        assert_eq!(run(&["baseline", "--to", "x"]).code, 3);
        assert_eq!(run(&["baseline", "--out", "x"]).code, 3);
    }

    // ---- check verdicts -----------------------------------------------------------------

    #[test]
    fn check_clean_is_exit_0() {
        let fx = Fx::new();
        write(&fx.sandbox, "src/lib.rs", "pub fn b() {}\n");
        let out = fx.check(&[]);
        assert_eq!(out.code, 0, "stderr: {}", out.stderr);
        assert_verdict_text(&out.stdout, "allow");
        assert!(out.stderr.is_empty());
        assert_eq!(fx.host_read("src/lib.rs"), "pub fn a() {}\n");
    }

    #[test]
    fn check_quarantine_is_exit_2() {
        let fx = quarantine_fixture();
        let out = fx.check(&[]);
        assert_eq!(out.code, 2, "stderr: {}", out.stderr);
        assert_verdict_text(&out.stdout, "quarantine");
        assert!(!fx.host.join(".vscode").exists());
    }

    #[test]
    fn check_semantic_review_is_exit_1() {
        let fx = semantic_fixture();
        let out = fx.check(&[]);
        assert_eq!(out.code, 1, "stdout: {} stderr: {}", out.stdout, out.stderr);
        assert_verdict_text(&out.stdout, "semantic_review");
    }

    #[test]
    fn check_error_is_exit_3_with_report_on_stdout() {
        let fx = Fx::new();
        symlink("/etc/passwd", fx.sandbox.join("link")).unwrap();
        let out = fx.check(&[]);
        assert_eq!(out.code, 3);
        assert_verdict_text(&out.stdout, "error");
    }

    #[test]
    fn check_json_is_parseable_and_stderr_is_empty() {
        let fx = Fx::new();
        let out = fx.check(&["--format", "json"]);
        assert_eq!(out.code, 0);
        assert!(out.stderr.is_empty());
        let json: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(json["verdict"], "allow");
        assert_eq!(plan_of(&json).len(), 64);
    }

    #[test]
    fn check_missing_host_dir_is_exit_3_with_json_error_on_stdout() {
        let fx = Fx::new();
        let missing = fx.tmp.path().join("nope");
        let out = run(&[
            "check",
            "--from",
            s(&fx.sandbox),
            "--to",
            s(&missing),
            "--format",
            "json",
        ]);
        assert_eq!(out.code, 3);
        assert!(out.stderr.starts_with("error: "));
        let json: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
        assert!(json["error"].is_string());
        let text = run(&["check", "--from", s(&fx.sandbox), "--to", s(&missing)]);
        assert_eq!(text.code, 3);
        assert!(text.stdout.is_empty());
    }

    // ---- baseline -----------------------------------------------------------------------

    #[test]
    fn baseline_writes_manifest_and_reports_json() {
        let fx = Fx::new();
        let manifest = fx.tmp.path().join("baseline.json");
        let out = run(&[
            "baseline",
            "--to",
            s(&fx.host),
            "--out",
            s(&manifest),
            "--format",
            "json",
        ]);
        assert_eq!(out.code, 0, "stderr: {}", out.stderr);
        assert!(out.stderr.is_empty());
        let json: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
        assert!(json["entries"].as_u64().unwrap() >= 1);
        assert_eq!(json["baseline_sha256"].as_str().unwrap().len(), 64);
        assert_eq!(json["out"], s(&manifest));
        let bytes = fs::read(&manifest).unwrap();
        assert!(BaselineManifest::from_json_bytes(&bytes, &Limits::default()).is_ok());
        // Re-running replaces the existing file atomically and leaves no temporary file behind.
        let again = run(&["baseline", "--to", s(&fx.host), "--out", s(&manifest)]);
        assert_eq!(again.code, 0);
        assert!(again.stdout.starts_with("baseline written: \""));
        let leftovers: Vec<_> = fs::read_dir(fx.tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".patchseal-baseline-") || n.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn baseline_json_has_schema_version_and_is_pretty() {
        let fx = Fx::new();
        let manifest = fx.tmp.path().join("baseline.json");
        let out = run(&[
            "baseline",
            "--to",
            s(&fx.host),
            "--out",
            s(&manifest),
            "--format",
            "json",
        ]);
        assert_eq!(out.code, 0, "stderr: {}", out.stderr);
        assert!(out.stdout.starts_with("{\n  \""), "{}", out.stdout);
        assert!(out.stdout.ends_with("}\n"));
        let json: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(json["schema_version"], 1);
    }

    #[test]
    fn baseline_error_keeps_existing_out_file() {
        let fx = Fx::new();
        let manifest = fx.tmp.path().join("b.json");
        fs::write(&manifest, "old").unwrap();
        let missing = fx.tmp.path().join("nope");
        let out = run(&["baseline", "--to", s(&missing), "--out", s(&manifest)]);
        assert_eq!(out.code, 3);
        assert_eq!(fs::read_to_string(&manifest).unwrap(), "old");
    }

    #[test]
    fn write_atomic_never_removes_files_it_did_not_create() {
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("baseline.json");
        let squatter = tmp.path().join("squat.tmp");
        fs::write(&squatter, "precious").unwrap();

        // Every candidate name collides with a pre-existing file: give up, touch nothing.
        let err = write_atomic_with(&out, b"{}", &mut || "squat.tmp".to_owned()).unwrap_err();
        assert!(err.contains("unique temporary file"), "{err}");
        assert_eq!(fs::read_to_string(&squatter).unwrap(), "precious");
        assert!(!out.exists());

        // A collision followed by a fresh name succeeds; the squatter survives.
        let mut calls = 0;
        let mut names = || {
            calls += 1;
            if calls == 1 { "squat.tmp" } else { "fresh.tmp" }.to_owned()
        };
        write_atomic_with(&out, b"{}", &mut names).unwrap();
        assert_eq!(fs::read(&out).unwrap(), b"{}");
        assert_eq!(fs::read_to_string(&squatter).unwrap(), "precious");
        assert!(!tmp.path().join("fresh.tmp").exists());

        // A rename failure (target is a non-empty directory) removes only our own temp file.
        let dir_out = tmp.path().join("is-dir");
        fs::create_dir(&dir_out).unwrap();
        fs::write(dir_out.join("keep"), "k").unwrap();
        assert!(write_atomic_with(&dir_out, b"{}", &mut || "own.tmp".to_owned()).is_err());
        assert!(!tmp.path().join("own.tmp").exists());
        assert!(dir_out.join("keep").exists());
        assert_eq!(fs::read_to_string(&squatter).unwrap(), "precious");
    }

    #[test]
    fn temp_names_are_unpredictable_and_unique() {
        let a = random_hex();
        let b = random_hex();
        assert_eq!(a.len(), 32);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
        let name = temp_file_name();
        assert!(name.starts_with(&format!(".patchseal-baseline-{}-", std::process::id())));
        assert!(name.ends_with(".tmp"));
    }

    #[test]
    fn baseline_missing_host_is_exit_3() {
        let fx = Fx::new();
        let missing = fx.tmp.path().join("nope");
        let manifest = fx.tmp.path().join("b.json");
        let out = run(&["baseline", "--to", s(&missing), "--out", s(&manifest)]);
        assert_eq!(out.code, 3);
        assert!(!manifest.exists());
    }

    #[test]
    fn three_way_prune_missing_deletes_only_with_baseline() {
        let fx = Fx::new();
        write(&fx.host, "old.txt", "stale\n");
        write(&fx.sandbox, "src/lib.rs", "pub fn b() {}\n");
        // Destructive sync without a baseline fails closed.
        let no_baseline = fx.check(&["--prune-missing"]);
        assert_eq!(no_baseline.code, 3);
        let manifest = fx.tmp.path().join("baseline.json");
        assert_eq!(
            run(&["baseline", "--to", s(&fx.host), "--out", s(&manifest)]).code,
            0
        );
        let extra = [
            "--baseline",
            s(&manifest),
            "--prune-missing",
            "--format",
            "json",
        ];
        let report = fx.check(&extra);
        assert_eq!(report.code, 0, "stderr: {}", report.stderr);
        let json: serde_json::Value = serde_json::from_str(&report.stdout).unwrap();
        let applied = fx.apply(&["--baseline", s(&manifest), "--prune-missing"]);
        assert_eq!(applied.code, 0, "stderr: {}", applied.stderr);
        assert!(!fx.host.join("old.txt").exists());
        assert_eq!(fx.host_read("src/lib.rs"), "pub fn b() {}\n");
        assert_eq!(plan_of(&json).len(), 64);
    }

    #[test]
    fn baseline_scope_mismatch_is_exit_3() {
        let fx = Fx::new();
        let manifest = fx.tmp.path().join("baseline.json");
        assert_eq!(
            run(&[
                "baseline",
                "--to",
                s(&fx.host),
                "--out",
                s(&manifest),
                "--include-gitignored",
            ])
            .code,
            0
        );
        let mismatch = fx.check(&["--baseline", s(&manifest)]);
        assert_eq!(mismatch.code, 3);
        assert!(mismatch.stderr.contains("scope"));
        let matching = fx.check(&["--baseline", s(&manifest), "--include-gitignored"]);
        assert_eq!(matching.code, 0, "stderr: {}", matching.stderr);
    }

    #[test]
    fn corrupt_baseline_is_exit_3() {
        let fx = Fx::new();
        let manifest = fx.tmp.path().join("baseline.json");
        fs::write(&manifest, b"{not json").unwrap();
        let out = fx.check(&["--baseline", s(&manifest)]);
        assert_eq!(out.code, 3);
        assert!(out.stderr.contains("invalid baseline manifest"));
    }

    // ---- apply --------------------------------------------------------------------------

    #[test]
    fn apply_dry_run_leaves_host_untouched() {
        let fx = Fx::new();
        let manifest = fx.baseline();
        write(&fx.sandbox, "src/lib.rs", "pub fn b() {}\n");
        let out = fx.apply(&["--baseline", s(&manifest), "--dry-run"]);
        assert_eq!(out.code, 0, "stderr: {}", out.stderr);
        assert!(out.stdout.to_lowercase().contains("dry"), "{}", out.stdout);
        assert!(out.stderr.is_empty());
        assert_eq!(fx.host_read("src/lib.rs"), "pub fn a() {}\n");
    }

    #[test]
    fn apply_allow_writes_without_approvals() {
        let fx = Fx::new();
        let manifest = fx.baseline();
        write(&fx.sandbox, "src/lib.rs", "pub fn b() {}\n");
        write(&fx.sandbox, "src/new.rs", "pub fn n() {}\n");
        let out = fx.apply(&["--baseline", s(&manifest), "--format", "json"]);
        assert_eq!(out.code, 0, "stderr: {}", out.stderr);
        assert!(out.stderr.is_empty(), "{}", out.stderr);
        let json: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["dry_run"], false);
        assert_eq!(fx.host_read("src/lib.rs"), "pub fn b() {}\n");
        assert_eq!(fx.host_read("src/new.rs"), "pub fn n() {}\n");
    }

    #[test]
    fn apply_allow_checks_expect_plan_when_supplied() {
        let fx = Fx::new();
        let manifest = fx.baseline();
        write(&fx.sandbox, "src/lib.rs", "pub fn b() {}\n");
        let wrong = "0".repeat(64);
        let out = fx.apply(&["--baseline", s(&manifest), "--expect-plan", &wrong]);
        assert_eq!(out.code, 3);
        assert!(out.stderr.contains("plan_sha256 mismatch"));
        assert_eq!(fx.host_read("src/lib.rs"), "pub fn a() {}\n");
        let plan = plan_of(&fx.check_json_with(&["--baseline", s(&manifest)]));
        let ok = fx.apply(&["--baseline", s(&manifest), "--expect-plan", &plan]);
        assert_eq!(ok.code, 0, "stderr: {}", ok.stderr);
        assert_eq!(fx.host_read("src/lib.rs"), "pub fn b() {}\n");
    }

    fn mode_of(fx: &Fx, rel: &str) -> u32 {
        fs::metadata(fx.host.join(rel))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    }

    #[test]
    fn apply_semantic_requires_approval() {
        let fx = semantic_fixture();
        let manifest = fx.baseline();
        let b = ["--baseline", s(&manifest)];
        let out = fx.apply(&b);
        assert_eq!(out.code, 1);
        assert_verdict_text(&out.stdout, "semantic_review");
        assert!(out.stderr.contains("--approve-semantic"));
        assert_eq!(mode_of(&fx, "run.sh"), 0o644);
        // Approval without --expect-plan fails closed.
        let no_plan = fx.apply(&[b[0], b[1], "--approve-semantic"]);
        assert_eq!(no_plan.code, 3);
        assert!(no_plan.stderr.contains("--expect-plan"));
        let plan = plan_of(&fx.check_json_with(&b));
        let ok = fx.apply(&[b[0], b[1], "--expect-plan", &plan, "--approve-semantic"]);
        assert_eq!(ok.code, 0, "stderr: {}", ok.stderr);
        assert!(ok.stderr.is_empty(), "{}", ok.stderr);
        assert_eq!(mode_of(&fx, "run.sh"), 0o755);
    }

    #[test]
    fn apply_quarantine_requires_expect_plan_and_exact_pin() {
        let fx = quarantine_fixture();
        let unapproved = fx.apply(&[]);
        assert_eq!(unapproved.code, 2);
        assert_verdict_text(&unapproved.stdout, "quarantine");
        assert!(unapproved.stderr.contains("--approve"));
        assert!(!fx.host.join(".vscode").exists());

        let report = fx.check_json();
        let plan = plan_of(&report);
        let digests = digests_not_allow(&report);
        assert!(!digests.is_empty());
        let mut pins: Vec<&str> = Vec::new();
        for digest in &digests {
            pins.push("--approve");
            pins.push(digest);
        }

        // Missing --expect-plan.
        let missing_plan = fx.apply(&pins);
        assert_eq!(missing_plan.code, 3);
        assert!(missing_plan.stderr.contains("--expect-plan"));
        assert!(!fx.host.join(".vscode").exists());

        // Wrong --expect-plan.
        let wrong = "f".repeat(64);
        let mut wrong_args = vec!["--expect-plan", wrong.as_str()];
        wrong_args.extend_from_slice(&pins);
        let wrong_plan = fx.apply(&wrong_args);
        assert_eq!(wrong_plan.code, 3);
        assert!(!fx.host.join(".vscode").exists());

        // Unknown pin.
        let unknown = "a".repeat(64);
        let mut unknown_args = vec![
            "--expect-plan",
            plan.as_str(),
            "--approve",
            unknown.as_str(),
        ];
        unknown_args.extend_from_slice(&pins);
        let unknown_pin = fx.apply(&unknown_args);
        assert_eq!(unknown_pin.code, 3);
        assert!(unknown_pin.stderr.contains("does not match"));

        // Valid plan digest + exact pins.
        let mut ok_args = vec!["--expect-plan", plan.as_str()];
        ok_args.extend_from_slice(&pins);
        let ok = fx.apply(&ok_args);
        assert_eq!(ok.code, 0, "stderr: {}", ok.stderr);
        assert!(ok.stderr.is_empty());
        assert_eq!(
            fx.host_read(".vscode/tasks.json"),
            "{\"version\":\"2.0.0\"}\n"
        );
    }

    #[test]
    fn apply_error_verdict_prints_report_and_exits_3() {
        let fx = Fx::new();
        symlink("/etc/passwd", fx.sandbox.join("link")).unwrap();
        let out = fx.apply(&["--format", "json"]);
        assert_eq!(out.code, 3);
        let json: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(json["verdict"], "error");
        assert!(out.stderr.contains("nothing was applied"));
        assert!(!fx.host.join("link").exists());
    }

    #[test]
    fn apply_failure_in_json_mode_writes_error_object_and_stderr() {
        let fx = Fx::new();
        write(&fx.sandbox, "src/lib.rs", "pub fn b() {}\n");
        let wrong = "1".repeat(64);
        let out = fx.apply(&["--expect-plan", &wrong, "--format", "json"]);
        assert_eq!(out.code, 3);
        assert!(out.stderr.starts_with("error: "));
        let json: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
        assert!(json["error"].as_str().unwrap().contains("mismatch"));
    }

    #[test]
    fn malformed_approval_flags_are_exit_3() {
        for args in [
            vec!["--expect-plan", "deadbeef"],
            vec!["--expect-plan", "../../etc/passwd"],
            vec!["--approve", "src/lib.rs"],
            vec!["--approve", "xyz"],
            vec!["--approve", ""],
        ] {
            let mut full = vec!["apply", "--from", "a", "--to", "b"];
            full.extend_from_slice(&args);
            let out = run(&full);
            assert_eq!(out.code, 3, "args: {args:?}");
            assert!(out.stderr.contains("64-character hex"), "args: {args:?}");
        }
    }

    // ---- --approve-file -----------------------------------------------------------------

    fn approve_file_apply(fx: &Fx, json: &str) -> Out {
        let path = fx.tmp.path().join("approve.json");
        fs::write(&path, json).unwrap();
        fx.apply(&["--approve-file", s(&path)])
    }

    #[test]
    fn approve_file_valid_applies_quarantined_delta() {
        let fx = quarantine_fixture();
        let report = fx.check_json();
        let plan = plan_of(&report);
        let digests = digests_not_allow(&report);
        let (first, rest) = digests.split_first().unwrap();
        let pins: Vec<String> = rest
            .iter()
            .map(|d| format!("{{\"op_digest\":\"{d}\",\"reason\":\"reviewed\"}}"))
            .collect();
        let json = format!(
            "{{\"schema_version\":1,\"expect_plan_sha256\":\"{plan}\",\"approve_semantic\":false,\
             \"approved_ops\":[\"{first}\"],\"pins\":[{}]}}",
            pins.join(",")
        );
        let out = approve_file_apply(&fx, &json);
        assert_eq!(out.code, 0, "stderr: {}", out.stderr);
        assert!(fx.host.join(".vscode/tasks.json").exists());
    }

    #[test]
    fn approve_file_conflicting_expect_plan_is_exit_3() {
        let fx = quarantine_fixture();
        let plan = plan_of(&fx.check_json());
        let path = fx.tmp.path().join("approve.json");
        fs::write(&path, format!("{{\"expect_plan_sha256\":\"{plan}\"}}")).unwrap();
        let other = "9".repeat(64);
        let out = fx.apply(&["--approve-file", s(&path), "--expect-plan", &other]);
        assert_eq!(out.code, 3);
        assert!(out.stderr.contains("conflicts"));
        // An identical CLI value is accepted (and then fails only for missing approvals).
        let same = fx.apply(&["--approve-file", s(&path), "--expect-plan", &plan]);
        assert_eq!(same.code, 2);
    }

    #[test]
    fn approve_file_rejects_bom_unknown_keys_bad_hex_and_duplicates() {
        let fx = quarantine_fixture();
        let good = "a".repeat(64);
        let cases: Vec<(String, &str)> = vec![
            (format!("\u{feff}{{\"approved_ops\":[\"{good}\"]}}"), "BOM"),
            ("{\"surprise\":true}".to_owned(), "unknown key"),
            (
                "{\"approved_ops\":[\"../../etc/passwd\"]}".to_owned(),
                "hex",
            ),
            ("{\"approved_ops\":[\"abc\"]}".to_owned(), "hex"),
            ("{\"expect_plan_sha256\":12}".to_owned(), "hex"),
            ("{\"approve_semantic\":\"yes\"}".to_owned(), "boolean"),
            ("{\"schema_version\":2}".to_owned(), "schema_version"),
            (
                format!("{{\"pins\":[{{\"op_digest\":\"{good}\",\"extra\":1}}]}}"),
                "pin key",
            ),
            ("{\"pins\":[{\"reason\":\"x\"}]}".to_owned(), "missing"),
            (
                format!("{{\"approved_ops\":[\"{good}\"],\"approved_ops\":[]}}"),
                "duplicate",
            ),
            ("[]".to_owned(), "object"),
            ("{".to_owned(), "invalid JSON"),
        ];
        for (json, needle) in cases {
            let out = approve_file_apply(&fx, &json);
            assert_eq!(out.code, 3, "json: {json}");
            assert!(out.stdout.is_empty(), "json: {json}");
            assert!(
                out.stderr.contains(needle),
                "json: {json}\nstderr: {}",
                out.stderr
            );
        }
        assert!(!fx.host.join(".vscode").exists());
    }

    #[test]
    fn approve_file_missing_or_oversized_is_exit_3() {
        let fx = Fx::new();
        let missing = fx.tmp.path().join("missing.json");
        assert_eq!(fx.apply(&["--approve-file", s(&missing)]).code, 3);
        let big = fx.tmp.path().join("big.json");
        let limit = Limits::default().max_manifest_bytes;
        fs::write(&big, vec![b' '; limit + 1]).unwrap();
        let out = fx.apply(&["--approve-file", s(&big)]);
        assert_eq!(out.code, 3);
        assert!(out.stderr.contains("exceeding the limit"));
    }

    #[test]
    fn parse_approve_file_accepts_minimal_and_empty_documents() {
        let limits = Limits::default();
        assert_eq!(
            parse_approve_file(b"{}", &limits).unwrap(),
            ApproveFile::default()
        );
        let digest = "b".repeat(64);
        let parsed = parse_approve_file(
            format!("{{\"approve_semantic\":true,\"approved_ops\":[\"{digest}\"]}}").as_bytes(),
            &limits,
        )
        .unwrap();
        assert!(parsed.approve_semantic);
        assert_eq!(parsed.approved_ops, vec![decode_hex_32(&digest).unwrap()]);
        assert_eq!(parsed.expect_plan, None);
    }

    // ---- trusted policy -----------------------------------------------------------------

    #[test]
    fn sandbox_policy_file_is_never_loaded() {
        let fx = Fx::new();
        // If this malformed policy were loaded, evaluation would fail with exit 3. Instead it
        // is treated as ordinary delta content and quarantined as a self-protected file.
        write(&fx.sandbox, ".patchseal.toml", "this is = = not toml\n");
        let out = fx.check(&[]);
        assert_eq!(out.code, 2, "stderr: {}", out.stderr);
        // A sandbox policy that would relax limits cannot take effect either.
        write(
            &fx.sandbox,
            ".patchseal.toml",
            "schema_version = 1\n[limits]\nmax_delta_ops = 100000\n",
        );
        assert_eq!(fx.check(&[]).code, 2);
        assert!(!fx.host.join(".patchseal.toml").exists());
    }

    #[test]
    fn host_policy_is_loaded_fail_closed() {
        let fx = Fx::new();
        write(&fx.host, ".patchseal.toml", "this is = = not toml\n");
        write(&fx.sandbox, ".patchseal.toml", "this is = = not toml\n");
        let out = fx.check(&[]);
        assert_eq!(out.code, 3);
        assert!(out.stderr.contains("policy parse error"), "{}", out.stderr);
        assert!(out.stdout.is_empty());

        // Valid host policy is honoured.
        write(&fx.host, ".patchseal.toml", "schema_version = 1\n");
        fs::remove_file(fx.sandbox.join(".patchseal.toml")).unwrap();
        let json = fx.check_json();
        let expected = patchseal_core::parse_policy_toml(
            b"schema_version = 1\n",
            Some(RelPath::parse_str(".patchseal.toml", &Limits::default()).unwrap()),
            &Limits::default(),
        )
        .unwrap()
        .policy_sha256();
        assert_eq!(json["policy_sha256"], encode_hex(&expected));
    }

    #[test]
    fn host_policy_symlink_is_rejected() {
        let fx = Fx::new();
        let real = fx.tmp.path().join("real.toml");
        fs::write(&real, "schema_version = 1\n").unwrap();
        symlink(&real, fx.host.join(".patchseal.toml")).unwrap();
        assert_eq!(fx.check(&[]).code, 3);
    }

    #[test]
    fn explicit_policy_flag_overrides_host_policy_and_is_trusted() {
        let fx = Fx::new();
        write(&fx.host, ".patchseal.toml", "this is = = not toml\n");
        let policy = fx.tmp.path().join("trusted.toml");
        fs::write(
            &policy,
            "schema_version = 1\n[defaults]\nreject_binary_files = false\n",
        )
        .unwrap();
        let out = fx.check(&["--policy", s(&policy), "--format", "json"]);
        assert_eq!(out.code, 0, "stderr: {}", out.stderr);
        let json: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
        let expected = patchseal_core::load_from_trusted_path(&policy, None, &Limits::default())
            .unwrap()
            .policy_sha256();
        assert_eq!(json["policy_sha256"], encode_hex(&expected));
        assert_ne!(expected, Policy::default().policy_sha256());
    }

    #[test]
    fn policy_inside_host_records_active_rel_path() {
        let fx = Fx::new();
        write(
            &fx.host,
            "config/custom-policy.toml",
            "schema_version = 1\n",
        );
        let policy = fx.host.join("config/custom-policy.toml");
        // The custom active policy is self-protected, so modifying it is quarantined.
        write(
            &fx.sandbox,
            "config/custom-policy.toml",
            "schema_version = 1\n# edit\n",
        );
        let out = fx.check(&["--policy", s(&policy)]);
        assert_eq!(out.code, 2, "stderr: {}", out.stderr);
        // Without the flag the same edit is an ordinary file change.
        assert_eq!(fx.check(&[]).code, 0);
    }

    #[test]
    fn missing_or_symlinked_policy_flag_is_exit_3() {
        let fx = Fx::new();
        let missing = fx.tmp.path().join("missing.toml");
        assert_eq!(fx.check(&["--policy", s(&missing)]).code, 3);
        let real = fx.tmp.path().join("real.toml");
        fs::write(&real, "schema_version = 1\n").unwrap();
        let link = fx.tmp.path().join("link.toml");
        symlink(&real, &link).unwrap();
        assert_eq!(fx.check(&["--policy", s(&link)]).code, 3);
    }

    // ---- tar input ----------------------------------------------------------------------

    #[test]
    fn tar_archive_check_and_apply() {
        let fx = Fx::new();
        let archive = fx.tmp.path().join("delta.tar");
        fs::write(&archive, tar_with_file("notes.txt", b"hello\n")).unwrap();
        let check = run(&["check", "--tar", s(&archive), "--to", s(&fx.host)]);
        assert_eq!(check.code, 0, "stderr: {}", check.stderr);
        assert!(!fx.host.join("notes.txt").exists());
        let applied = run(&["apply", "--tar", s(&archive), "--to", s(&fx.host)]);
        assert_eq!(applied.code, 0, "stderr: {}", applied.stderr);
        assert_eq!(fx.host_read("notes.txt"), "hello\n");
    }

    #[test]
    fn tar_failures_are_exit_3() {
        let fx = Fx::new();
        let missing = fx.tmp.path().join("missing.tar");
        assert_eq!(
            run(&["check", "--tar", s(&missing), "--to", s(&fx.host)]).code,
            3
        );
        let garbage = fx.tmp.path().join("garbage.tar");
        fs::write(&garbage, vec![0x41u8; 1024]).unwrap();
        let out = run(&["check", "--tar", s(&garbage), "--to", s(&fx.host)]);
        assert_eq!(out.code, 3);
        assert!(
            out.stderr.contains("tar archive rejected"),
            "{}",
            out.stderr
        );
        let valid = fx.tmp.path().join("valid.tar");
        fs::write(&valid, tar_with_file("notes.txt", b"x")).unwrap();
        let link = fx.tmp.path().join("link.tar");
        symlink(&valid, &link).unwrap();
        assert_eq!(
            run(&["check", "--tar", s(&link), "--to", s(&fx.host)]).code,
            3
        );
        let prune = run(&[
            "check",
            "--tar",
            s(&valid),
            "--to",
            s(&fx.host),
            "--prune-missing",
        ]);
        assert_eq!(prune.code, 3);
        let dir = run(&["check", "--tar", s(&fx.sandbox), "--to", s(&fx.host)]);
        assert_eq!(dir.code, 3);
    }

    // ---- parser internals ---------------------------------------------------------------

    #[test]
    fn parse_args_builds_expected_structures() {
        let digest = "c".repeat(64);
        let command = parse_args([
            "apply",
            "--tar",
            "-",
            "--to",
            "/h",
            "--approve",
            &digest,
            "--approve",
            &digest,
            "--dry-run",
            "--format",
            "json",
            "--worktree",
        ])
        .unwrap();
        let Command::Apply(args) = command else {
            panic!("expected apply");
        };
        assert_eq!(args.source, Source::Tar(PathBuf::from("-")));
        assert_eq!(args.approve.len(), 2);
        assert!(args.dry_run && args.worktree && !args.include_gitignored);
        assert_eq!(args.format, OutputFormat::Json);
        assert_eq!(parse_args(["--help"]).unwrap(), Command::Help(None));
        assert_eq!(
            parse_args(["check", "-h"]).unwrap(),
            Command::Help(Some(Subcommand::Check))
        );
    }

    #[test]
    fn scope_applies_flags_and_policy_defaults() {
        let mut policy = Policy::default();
        assert!(!build_scope(false, false, &policy).include_gitignored);
        assert!(build_scope(true, false, &policy).include_gitignored);
        assert!(build_scope(false, true, &policy).worktree_mode);
        policy.defaults.include_gitignored = true;
        assert!(build_scope(false, false, &policy).include_gitignored);
    }

    #[test]
    fn stdout_and_stderr_stay_separate_on_approval_failure() {
        let fx = quarantine_fixture();
        let out = fx.apply(&["--format", "json"]);
        assert_eq!(out.code, 2);
        // stdout is exactly one JSON report; stderr holds only the diagnostic.
        let json: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(json["verdict"], "quarantine");
        assert!(out.stderr.starts_with("error: approval required"));
        assert!(!out.stderr.contains("\"verdict\""));
    }

    // ---- control-file provenance ---------------------------------------------------------

    #[test]
    fn control_files_inside_from_are_rejected() {
        let fx = Fx::new();
        write(&fx.sandbox, "ctl/p.toml", "schema_version = 1\n");
        write(&fx.sandbox, "ctl/b.json", "{}");
        write(&fx.sandbox, "ctl/a.json", "{}");
        let policy = fx.sandbox.join("ctl/p.toml");
        let baseline = fx.sandbox.join("ctl/b.json");
        let approve = fx.sandbox.join("ctl/a.json");
        let cases = [
            ("check", "--policy", &policy),
            ("check", "--baseline", &baseline),
            ("apply", "--policy", &policy),
            ("apply", "--baseline", &baseline),
            ("apply", "--approve-file", &approve),
        ];
        for (cmd, flag, path) in cases {
            let out = run(&fx.args(cmd, &[flag, s(path)]));
            assert_eq!(out.code, 3, "{cmd} {flag}: {}", out.stderr);
            assert!(
                out.stderr.contains(&format!("{flag} "))
                    && out.stderr.contains("inside the untrusted --from sandbox"),
                "{cmd} {flag}: {}",
                out.stderr
            );
            assert!(out.stdout.is_empty());
        }

        // Not-yet-existing files, `..` detours, and symlinks into the sandbox are caught too.
        let link = fx.tmp.path().join("link.json");
        symlink(&baseline, &link).unwrap();
        let dir_link = fx.tmp.path().join("ctl-link");
        symlink(fx.sandbox.join("ctl"), &dir_link).unwrap();
        for path in [
            fx.sandbox.join("ctl/missing.json"),
            fx.host.join("../sandbox/ctl/b.json"),
            link,
            dir_link.join("b.json"),
        ] {
            let out = fx.check(&["--baseline", s(&path)]);
            assert_eq!(out.code, 3, "{}: {}", path.display(), out.stderr);
            assert!(
                out.stderr.contains("inside the untrusted --from sandbox"),
                "{}: {}",
                path.display(),
                out.stderr
            );
        }

        // JSON mode reports the error as a JSON object on stdout.
        let out = fx.check(&["--policy", s(&policy), "--format", "json"]);
        assert_eq!(out.code, 3);
        let json: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
        assert!(json["error"].as_str().unwrap().contains("--from"));
        assert!(!fx.host.join("ctl").exists());
    }

    #[test]
    fn approve_file_inside_to_is_rejected() {
        let fx = quarantine_fixture();
        write(&fx.host, "approvals/a.json", "{}");
        let report = fx.check_json();
        let digests = digests_not_allow(&report);
        let json = serde_json::json!({
            "expect_plan_sha256": plan_of(&report),
            "approved_ops": digests,
        })
        .to_string();
        write(&fx.host, "approvals/a.json", &json);
        let inside = fx.host.join("approvals/a.json");
        let out = fx.apply(&["--approve-file", s(&inside)]);
        assert_eq!(out.code, 3, "{}", out.stderr);
        assert!(
            out.stderr.contains("inside the --to host workspace"),
            "{}",
            out.stderr
        );
        assert!(!fx.host.join(".vscode").exists());

        // Also with a tar source, and via a symlink from trusted storage into the host.
        let archive = fx.tmp.path().join("delta.tar");
        fs::write(&archive, tar_with_file("notes.txt", b"x")).unwrap();
        let tar = run(&[
            "apply",
            "--tar",
            s(&archive),
            "--to",
            s(&fx.host),
            "--approve-file",
            s(&inside),
        ]);
        assert_eq!(tar.code, 3);
        assert!(!fx.host.join("notes.txt").exists());
        let link = fx.tmp.path().join("approve-link.json");
        symlink(&inside, &link).unwrap();
        let out = fx.apply(&["--approve-file", s(&link)]);
        assert_eq!(out.code, 3);
        assert!(out.stderr.contains("inside the --to host workspace"));

        // The identical file in trusted storage outside both trees is accepted.
        let outside = fx.tmp.path().join("a.json");
        fs::write(&outside, &json).unwrap();
        let ok = fx.apply(&["--approve-file", s(&outside)]);
        assert_eq!(ok.code, 0, "stderr: {}", ok.stderr);
        assert!(fx.host.join(".vscode/tasks.json").exists());
    }

    #[test]
    fn baseline_inside_to_is_rejected_for_check_and_apply() {
        let fx = Fx::new();
        let outside = fx.tmp.path().join("baseline.json");
        let made = run(&["baseline", "--to", s(&fx.host), "--out", s(&outside)]);
        assert_eq!(made.code, 0, "stderr: {}", made.stderr);
        fs::copy(&outside, fx.host.join("baseline.json")).unwrap();
        let host_link = fx.tmp.path().join("host-link");
        symlink(&fx.host, &host_link).unwrap();
        let file_link = fx.tmp.path().join("baseline-link.json");
        symlink(fx.host.join("baseline.json"), &file_link).unwrap();
        for path in [
            fx.host.join("baseline.json"),
            fx.sandbox.join("../host/baseline.json"),
            fx.host.join("not-yet.json"),
            host_link.join("baseline.json"),
            file_link,
        ] {
            for cmd in ["check", "apply"] {
                let out = run(&fx.args(cmd, &["--baseline", s(&path)]));
                assert_eq!(out.code, 3, "{cmd} {}: {}", path.display(), out.stderr);
                assert!(
                    out.stderr.contains("--baseline ")
                        && out.stderr.contains("inside the --to host workspace"),
                    "{cmd} {}: {}",
                    path.display(),
                    out.stderr
                );
                assert!(out.stdout.is_empty());
            }
        }
        // Also with a tar source (no `--from` directory to compare against).
        let archive = fx.tmp.path().join("delta.tar");
        fs::write(&archive, tar_with_file("notes.txt", b"x")).unwrap();
        let inside = fx.host.join("baseline.json");
        let tar = run(&[
            "check",
            "--tar",
            s(&archive),
            "--to",
            s(&fx.host),
            "--baseline",
            s(&inside),
        ]);
        assert_eq!(tar.code, 3, "{}", tar.stderr);
        assert!(tar.stderr.contains("inside the --to host workspace"));
        // The identical manifest in trusted storage outside both trees is accepted.
        let ok = fx.check(&["--baseline", s(&outside)]);
        assert_eq!(ok.code, 0, "stderr: {}", ok.stderr);
    }

    #[test]
    fn baseline_out_inside_to_is_rejected() {
        let fx = Fx::new();
        let host_link = fx.tmp.path().join("host-link");
        symlink(&fx.host, &host_link).unwrap();
        let outside = fx.tmp.path().join("elsewhere.json");
        let file_link = fx.tmp.path().join("out-link.json");
        symlink(fx.host.join("src/lib.rs"), &file_link).unwrap();
        let cases = [
            fx.host.join("baseline.json"),
            fx.host.join("src/baseline.json"),
            fx.host.join("new/dir/baseline.json"),
            host_link.join("baseline.json"),
            host_link.join("src/baseline.json"),
            fx.sandbox.join("../host/baseline.json"),
            file_link.clone(),
        ];
        for path in cases {
            let out = run(&["baseline", "--to", s(&fx.host), "--out", s(&path)]);
            assert_eq!(out.code, 3, "{}: {}", path.display(), out.stderr);
            assert!(
                out.stderr.contains("--out ")
                    && out.stderr.contains("inside the --to host workspace"),
                "{}: {}",
                path.display(),
                out.stderr
            );
            assert!(out.stdout.is_empty());
        }
        assert!(!fx.host.join("baseline.json").exists());
        assert!(!fx.host.join("src/baseline.json").exists());
        assert!(!fx.host.join("new").exists());
        assert_eq!(fx.host_read("src/lib.rs"), "pub fn a() {}\n");
        assert!(fs::symlink_metadata(&file_link).unwrap().is_symlink());

        // A sibling path outside the host workspace succeeds.
        let ok = run(&["baseline", "--to", s(&fx.host), "--out", s(&outside)]);
        assert_eq!(ok.code, 0, "stderr: {}", ok.stderr);
        assert!(outside.is_file());
    }

    #[test]
    fn resolve_output_path_handles_missing_and_symlinked_parents() {
        let fx = Fx::new();
        let canonical_tmp = fs::canonicalize(fx.tmp.path()).unwrap();
        let missing = resolve_output_path(&fx.tmp.path().join("a/b/out.json"), "--out").unwrap();
        assert_eq!(missing.location, canonical_tmp.join("a/b/out.json"));
        assert_eq!(missing.target, None);

        let link = fx.tmp.path().join("link");
        symlink(&fx.host, &link).unwrap();
        let through = resolve_output_path(&link.join("x/out.json"), "--out").unwrap();
        assert_eq!(
            through.location,
            fs::canonicalize(&fx.host).unwrap().join("x/out.json")
        );

        // `..` after a missing directory and dangling symlinked parents fail closed.
        assert!(resolve_output_path(&fx.tmp.path().join("nope/../out.json"), "--out").is_err());
        let dangling = fx.tmp.path().join("dangling");
        symlink(fx.host.join("does-not-exist"), &dangling).unwrap();
        assert!(resolve_output_path(&dangling.join("out.json"), "--out").is_err());
        assert!(resolve_output_path(Path::new("/"), "--out").is_err());
    }

    #[test]
    fn load_policy_records_provenance() {
        let fx = Fx::new();
        // No host policy and no flag: default policy keeps the self-protected default path and
        // carries no file digest, so a newly planted `.patchseal.toml` is still caught.
        let default = load_policy(&fx.host, None).unwrap();
        assert_eq!(
            default.active_policy_rel_path.as_ref().map(RelPath::as_str),
            Some(POLICY_FILE_NAME)
        );
        assert_eq!(default.policy_file_sha256, None);
        assert_eq!(default.external_policy_path, None);

        // In-workspace host policy: relative path and digest are recorded.
        write(&fx.host, POLICY_FILE_NAME, "schema_version = 1\n");
        let host = load_policy(&fx.host, None).unwrap();
        assert_eq!(
            host.active_policy_rel_path.as_ref().map(RelPath::as_str),
            Some(POLICY_FILE_NAME)
        );
        assert!(host.policy_file_sha256.is_some());
        assert_eq!(host.external_policy_path, None);

        // `--policy` inside `--to`: recorded as workspace-relative, not external.
        write(&fx.host, "cfg/gate.toml", "schema_version = 1\n");
        let inside = resolve_control_path(&fx.host.join("cfg/gate.toml"), "--policy").unwrap();
        let flagged = load_policy(&fx.host, Some(&inside)).unwrap();
        assert_eq!(
            flagged.active_policy_rel_path.as_ref().map(RelPath::as_str),
            Some("cfg/gate.toml")
        );
        assert!(flagged.policy_file_sha256.is_some());
        assert_eq!(flagged.external_policy_path, None);

        // External `--policy`: no workspace-relative path, external path and digest recorded.
        let external_path = fx.tmp.path().join("external.toml");
        fs::write(&external_path, "schema_version = 1\n").unwrap();
        let external = resolve_control_path(&external_path, "--policy").unwrap();
        let ext = load_policy(&fx.host, Some(&external)).unwrap();
        assert_eq!(ext.active_policy_rel_path, None);
        assert!(ext.policy_file_sha256.is_some());
        assert_eq!(
            ext.external_policy_path,
            Some(fs::canonicalize(&external_path).unwrap())
        );
    }

    #[test]
    fn approval_diagnostic_never_echoes_untrusted_path() {
        let fx = Fx::new();
        let nasty = ".vscode/x --approve-semantic #";
        write(&fx.sandbox, nasty, "{}\n");
        for format in ["text", "json"] {
            let out = fx.apply(&["--format", format]);
            assert_eq!(out.code, 2, "{format}: {} / {}", out.stdout, out.stderr);
            let stderr = out.stderr.as_str();
            assert!(stderr.starts_with("error: approval required ("), "{stderr}");
            for forbidden in ["x --approve-semantic", ".vscode", "#", "--approve-semantic"] {
                assert!(
                    !stderr.contains(forbidden),
                    "stderr leaks {forbidden:?}: {stderr}"
                );
            }
            assert!(stderr.contains("(see report above for path)"), "{stderr}");
            let hint = stderr
                .split("Re-run with ")
                .nth(1)
                .and_then(|rest| rest.split(" (see report").next())
                .unwrap();
            let tokens: Vec<&str> = hint.split_whitespace().collect();
            assert_eq!(tokens.len(), 4, "{hint}");
            for pair in tokens.chunks(2) {
                assert!(matches!(pair[0], "--expect-plan" | "--approve"), "{hint}");
                assert!(decode_hex_32(pair[1]).is_some(), "{hint}");
            }
        }
        // The report on stdout still shows the path, quoted, after its digest.
        let text = fx.apply(&[]);
        assert!(
            text.stdout.contains("\".vscode/x --approve-semantic #\""),
            "{}",
            text.stdout
        );
        assert!(!fx.host.join(".vscode").exists());
    }

    // ---- FIFO / symlink safe openers -----------------------------------------------------

    fn mkfifo(path: &Path) {
        let status = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .unwrap();
        assert!(status.success());
    }

    /// Runs the CLI on a helper thread and fails (instead of hanging) after a timeout.
    fn run_bounded(args: Vec<String>) -> Out {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let _ = tx.send(run(&refs));
        });
        rx.recv_timeout(std::time::Duration::from_secs(30))
            .expect("CLI blocked on a FIFO")
    }

    #[test]
    fn fifo_control_files_and_tar_are_rejected_without_hanging() {
        let fx = Fx::new();
        let fifo = fx.tmp.path().join("fifo.json");
        mkfifo(&fifo);
        // A trailing space forces the non-`RelPath` fallback opener.
        let fifo_odd = fx.tmp.path().join("fifo.json ");
        mkfifo(&fifo_odd);
        let host = s(&fx.host).to_owned();
        let sandbox = s(&fx.sandbox).to_owned();
        let mut cases: Vec<Vec<String>> = Vec::new();
        for f in [&fifo, &fifo_odd] {
            let f = s(f).to_owned();
            cases.push(vec!["check".into(), "--from".into(), sandbox.clone()]);
            cases.last_mut().unwrap().extend([
                "--to".into(),
                host.clone(),
                "--baseline".into(),
                f.clone(),
            ]);
            cases.push(vec![
                "apply".into(),
                "--from".into(),
                sandbox.clone(),
                "--to".into(),
                host.clone(),
                "--approve-file".into(),
                f.clone(),
            ]);
            cases.push(vec![
                "check".into(),
                "--tar".into(),
                f.clone(),
                "--to".into(),
                host.clone(),
            ]);
            cases.push(vec![
                "check".into(),
                "--from".into(),
                sandbox.clone(),
                "--to".into(),
                host.clone(),
                "--policy".into(),
                f.clone(),
            ]);
        }
        for args in cases {
            let out = run_bounded(args.clone());
            assert_eq!(out.code, 3, "{args:?}: {}", out.stderr);
            assert!(out.stdout.is_empty(), "{args:?}");
            if !args.contains(&"--policy".to_owned()) {
                assert!(
                    out.stderr.contains("not a regular file"),
                    "{args:?}: {}",
                    out.stderr
                );
            }
        }
    }

    #[test]
    fn symlinked_control_files_are_rejected() {
        let fx = quarantine_fixture();
        let real = fx.tmp.path().join("real.json");
        fs::write(&real, "{}").unwrap();
        let link = fx.tmp.path().join("link.json");
        symlink(&real, &link).unwrap();
        for flag in ["--baseline", "--approve-file"] {
            let out = fx.apply(&[flag, s(&link)]);
            assert_eq!(out.code, 3, "{flag}");
            assert!(out.stderr.contains("symlink"), "{flag}: {}", out.stderr);
        }
    }

    #[test]
    fn non_relpath_control_file_name_uses_fallback_reader() {
        let fx = quarantine_fixture();
        // A trailing space is not a valid `RelPath` component, but is a legal host file name.
        let odd = fx.tmp.path().join("approve.json ");
        fs::write(&odd, "{\"surprise\":true}").unwrap();
        let out = fx.apply(&["--approve-file", s(&odd)]);
        assert_eq!(out.code, 3);
        assert!(out.stderr.contains("unknown key"), "{}", out.stderr);
    }

    // ---- Phase-2 rollback failure details ------------------------------------------------

    #[test]
    fn phase2_partial_rollback_failure_is_reported_in_detail() {
        use patchseal_core::{RollbackFailure, RollbackStatus};

        let fx = Fx::new();
        let Command::Check(args) = parse_args(fx.args("check", &[])).unwrap() else {
            panic!("expected check");
        };
        let report = evaluate_inputs(&args, &ScanControls::default(), &Policy::default()).unwrap();
        let err = ApplyError::Phase2Failed {
            failed_action_index: 1,
            cause: Box::new(ApplyError::TargetExists {
                rel_path: "src/a\\u{202E}".into(),
            }),
            rollback: RollbackStatus::PartialFailure {
                restored_count: 1,
                failed: vec![RollbackFailure {
                    rel_path: "src/lib\u{202E}.rs".into(),
                    reason: "EACCES".into(),
                }],
                backup_dir_preserved: PathBuf::from("/host/.patchseal-tx-1"),
            },
        };
        for format in [OutputFormat::Text, OutputFormat::Json] {
            let mut out = Vec::new();
            let mut err_buf = Vec::new();
            let code = {
                let mut streams = Streams {
                    out: &mut out,
                    err: &mut err_buf,
                };
                apply_failure(&err, &report, format, false, &mut streams).unwrap()
            };
            assert_eq!(code, 3);
            let stderr = String::from_utf8(err_buf).unwrap();
            assert!(
                stderr.starts_with("error: phase-2 apply failed at action #1"),
                "{stderr}"
            );
            assert!(stderr.contains("'src/a\\u{202E}'"), "{stderr}");
            assert!(!stderr.contains("\\\\u{202E}"), "double-escaped: {stderr}");
            assert!(stderr.contains("error: rollback incomplete: 1 action(s) restored, 1 failed"));
            assert!(stderr.contains("error: rollback failed for \"src/lib\\u{202E}.rs\": EACCES"));
            assert!(stderr.contains(
                "error: remaining transaction directory for manual inspection at \
                 \"/host/.patchseal-tx-1\" (backup files may have been partially cleaned up)"
            ));
            assert!(!stderr.contains('\u{202E}'));
            let stdout = String::from_utf8(out).unwrap();
            if format == OutputFormat::Json {
                let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
                assert_eq!(json["schema_version"], 1);
                assert_eq!(json["rollback"]["status"], "partial_failure");
                assert_eq!(json["rollback"]["failed"][0]["reason"], "EACCES");
                assert_eq!(
                    json["rollback"]["backup_dir_preserved"],
                    "/host/.patchseal-tx-1"
                );
            } else {
                assert!(stdout.is_empty());
            }
        }
    }

    // ---- A01: post-mutation stdout failures ----------------------------------------------

    /// Failure mode of a [`StubOut`] `stdout` writer.
    #[derive(Clone, Copy, Debug)]
    enum StubMode {
        /// Every `write` fails with `BrokenPipe`.
        AlwaysFail,
        /// Accepts the first `n` bytes, then every `write` fails with `StorageFull` (ENOSPC).
        Partial(usize),
        /// Every `write` succeeds; `flush` fails.
        FlushFail,
    }

    const STUB_MODES: [StubMode; 3] = [
        StubMode::AlwaysFail,
        StubMode::Partial(7),
        StubMode::FlushFail,
    ];

    /// Broken `stdout` stub that counts every `write` / `flush` call after its first failure.
    struct StubOut {
        mode: StubMode,
        accepted: Vec<u8>,
        write_calls: usize,
        failures: usize,
        calls_after_failure: usize,
    }

    impl StubOut {
        fn new(mode: StubMode) -> Self {
            Self {
                mode,
                accepted: Vec::new(),
                write_calls: 0,
                failures: 0,
                calls_after_failure: 0,
            }
        }

        fn note_call(&mut self) {
            if self.failures > 0 {
                self.calls_after_failure += 1;
            }
        }

        fn fail(&mut self, kind: io::ErrorKind) -> io::Error {
            self.failures += 1;
            io::Error::new(kind, "injected stdout failure")
        }
    }

    impl Write for StubOut {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.note_call();
            self.write_calls += 1;
            match self.mode {
                StubMode::AlwaysFail => Err(self.fail(io::ErrorKind::BrokenPipe)),
                StubMode::Partial(limit) => {
                    let room = limit.saturating_sub(self.accepted.len());
                    if room == 0 {
                        return Err(self.fail(io::ErrorKind::StorageFull));
                    }
                    let n = room.min(buf.len());
                    self.accepted.extend_from_slice(&buf[..n]);
                    Ok(n)
                }
                StubMode::FlushFail => {
                    self.accepted.extend_from_slice(buf);
                    Ok(buf.len())
                }
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            self.note_call();
            match self.mode {
                StubMode::FlushFail => Err(self.fail(io::ErrorKind::Other)),
                StubMode::AlwaysFail | StubMode::Partial(_) => Ok(()),
            }
        }
    }

    /// Result of one CLI invocation against a broken `stdout` stub.
    struct StubRun {
        code: u8,
        stdout: StubOut,
        stderr: String,
    }

    fn run_stub(args: &[&str], mode: StubMode) -> StubRun {
        let mut out = StubOut::new(mode);
        let mut err = Vec::new();
        let code = run_with_args_io(args.iter().map(|a| (*a).to_owned()), &mut out, &mut err);
        StubRun {
            code,
            stdout: out,
            stderr: String::from_utf8(err).unwrap(),
        }
    }

    /// Asserts exactly one failing `stdout` call and no retry afterwards.
    #[track_caller]
    fn assert_single_stdout_failure(stub: &StubOut, context: &str) {
        assert_eq!(
            stub.failures, 1,
            "{context}: expected exactly one failing call"
        );
        assert_eq!(
            stub.calls_after_failure, 0,
            "{context}: a second stdout write/flush was attempted after the failure"
        );
        if let StubMode::Partial(limit) = stub.mode {
            assert!(stub.accepted.len() <= limit, "{context}");
        }
    }

    /// Like [`assert_single_stdout_failure`], and additionally asserts that no error object was
    /// appended to the (possibly truncated) summary bytes on `stdout`.
    #[track_caller]
    fn assert_post_success_stdout_failure(stub: &StubOut, context: &str) {
        assert_single_stdout_failure(stub, context);
        let accepted = String::from_utf8_lossy(&stub.accepted);
        assert!(!accepted.contains("\"error\""), "{context}: {accepted}");
        assert!(!accepted.contains("error:"), "{context}: {accepted}");
    }

    #[test]
    fn apply_stdout_failure_after_real_mutation_reports_already_modified() {
        for mode in STUB_MODES {
            for format in ["text", "json"] {
                let ctx = format!("{mode:?} --format {format}");
                let fx = Fx::new();
                write(&fx.sandbox, "src/new.rs", "pub fn n() {}\n");
                let plan = plan_of(&fx.check_json());
                let run = run_stub(&fx.args("apply", &["--format", format]), mode);
                assert_eq!(run.code, 3, "{ctx}: {}", run.stderr);
                assert_post_success_stdout_failure(&run.stdout, &ctx);
                // The host was modified despite exit 3.
                assert_eq!(fx.host_read("src/new.rs"), "pub fn n() {}\n", "{ctx}");
                assert!(
                    run.stderr.starts_with(&format!(
                        "error: phase-2 apply ALREADY MODIFIED the host (plan {plan}, 1 \
                         mutation(s)); failed to write summary to stdout: "
                    )),
                    "{ctx}: {}",
                    run.stderr
                );
                assert!(run.stderr.contains("injected stdout failure"), "{ctx}");
                assert!(
                    run.stderr
                        .trim_end()
                        .ends_with("(stdout may be empty or truncated; do not blindly re-run)"),
                    "{ctx}: {}",
                    run.stderr
                );
                assert_eq!(run.stderr.lines().count(), 1, "{ctx}: {}", run.stderr);
            }
        }
    }

    #[test]
    fn apply_stdout_failure_with_zero_mutations_does_not_claim_modification() {
        for mode in STUB_MODES {
            for format in ["text", "json"] {
                let ctx = format!("{mode:?} --format {format}");
                // Identical trees: an empty plan, applied for real (transaction directory only).
                let fx = Fx::new();
                let plan = plan_of(&fx.check_json());
                let run = run_stub(&fx.args("apply", &["--format", format]), mode);
                assert_eq!(run.code, 3, "{ctx}: {}", run.stderr);
                assert_post_success_stdout_failure(&run.stdout, &ctx);
                assert!(
                    run.stderr.starts_with(&format!(
                        "error: apply completed with 0 host mutations (plan {plan}); failed to \
                         write summary to stdout: "
                    )),
                    "{ctx}: {}",
                    run.stderr
                );
                assert!(!run.stderr.contains("ALREADY MODIFIED"), "{ctx}");
                assert_eq!(run.stderr.lines().count(), 1, "{ctx}: {}", run.stderr);
                assert_eq!(fx.host_read("src/lib.rs"), "pub fn a() {}\n");
            }
        }
    }

    #[test]
    fn apply_dry_run_stdout_failure_reports_no_host_change() {
        for mode in STUB_MODES {
            for format in ["text", "json"] {
                let ctx = format!("{mode:?} --format {format}");
                let fx = Fx::new();
                write(&fx.sandbox, "src/new.rs", "pub fn n() {}\n");
                let run = run_stub(&fx.args("apply", &["--dry-run", "--format", format]), mode);
                assert_eq!(run.code, 3, "{ctx}: {}", run.stderr);
                assert_post_success_stdout_failure(&run.stdout, &ctx);
                assert!(!fx.host.join("src/new.rs").exists(), "{ctx}");
                assert!(
                    run.stderr.starts_with(
                        "error: dry-run succeeded (no changes written to the host); failed to \
                         write summary to stdout: "
                    ),
                    "{ctx}: {}",
                    run.stderr
                );
                assert!(!run.stderr.contains("ALREADY MODIFIED"), "{ctx}");
                assert_eq!(run.stderr.lines().count(), 1, "{ctx}: {}", run.stderr);
            }
        }
    }

    #[test]
    fn two_way_overwrite_warning_precedes_post_apply_stdout_failure() {
        let fx = Fx::new();
        write(&fx.sandbox, "src/lib.rs", "pub fn b() {}\n");
        let plan = plan_of(&fx.check_json());
        let args = fx.args(
            "apply",
            &[
                "--allow-two-way-overwrite",
                "--expect-plan",
                &plan,
                "--format",
                "json",
            ],
        );
        let run = run_stub(&args, StubMode::AlwaysFail);
        assert_eq!(run.code, 3, "{}", run.stderr);
        assert_post_success_stdout_failure(&run.stdout, "two-way");
        assert_eq!(fx.host_read("src/lib.rs"), "pub fn b() {}\n");
        let lines: Vec<&str> = run.stderr.lines().collect();
        assert_eq!(lines.len(), 2, "{}", run.stderr);
        assert_eq!(lines[0], format!("warning: {TWO_WAY_OVERWRITE_WARNING}"));
        assert!(
            lines[1].starts_with(&format!(
                "error: phase-2 apply ALREADY MODIFIED the host (plan {plan}, 1 mutation(s))"
            )),
            "{}",
            run.stderr
        );
    }

    #[test]
    fn baseline_stdout_failure_reports_already_written_manifest() {
        for mode in STUB_MODES {
            for format in ["text", "json"] {
                let ctx = format!("{mode:?} --format {format}");
                let fx = Fx::new();
                let manifest = fx.tmp.path().join("baseline.json");
                let args = [
                    "baseline",
                    "--to",
                    s(&fx.host),
                    "--out",
                    s(&manifest),
                    "--format",
                    format,
                ];
                let run = run_stub(&args, mode);
                assert_eq!(run.code, 3, "{ctx}: {}", run.stderr);
                assert_post_success_stdout_failure(&run.stdout, &ctx);
                // The manifest is complete and valid on disk.
                let bytes = fs::read(&manifest).unwrap();
                let parsed = BaselineManifest::from_json_bytes(&bytes, &Limits::default()).unwrap();
                let digest = encode_hex(&parsed.manifest_sha256());
                assert!(
                    run.stderr.starts_with(&format!(
                        "error: baseline manifest was ALREADY WRITTEN to \"{}\" (sha256 \
                         {digest}); failed to write summary to stdout: ",
                        s(&manifest)
                    )),
                    "{ctx}: {}",
                    run.stderr
                );
                assert!(
                    run.stderr
                        .trim_end()
                        .ends_with("(stdout may be empty or truncated)"),
                    "{ctx}: {}",
                    run.stderr
                );
                assert_eq!(run.stderr.lines().count(), 1, "{ctx}: {}", run.stderr);
            }
        }
    }

    // ---- A01 / H01: injected CleanupFailed and Phase2Failed ------------------------------

    /// A real (empty) report to pass to [`apply_failure`].
    fn sample_report() -> Report {
        let fx = Fx::new();
        let Command::Check(args) = parse_args(fx.args("check", &[])).unwrap() else {
            panic!("expected check");
        };
        evaluate_inputs(&args, &ScanControls::default(), &Policy::default()).unwrap()
    }

    /// Runs [`apply_failure`] with `out` as `stdout`; returns the exit code and `stderr`.
    fn apply_failure_into<W: Write>(
        err: &ApplyError,
        report: &Report,
        format: OutputFormat,
        out: &mut W,
    ) -> (u8, String) {
        apply_failure_warn_into(err, report, format, false, out)
    }

    /// Like [`apply_failure_into`], with an explicit `two_way_overwrite_warn` flag.
    fn apply_failure_warn_into<W: Write>(
        err: &ApplyError,
        report: &Report,
        format: OutputFormat,
        two_way_overwrite_warn: bool,
        out: &mut W,
    ) -> (u8, String) {
        let mut err_buf = Vec::new();
        let code = {
            let mut streams = Streams {
                out,
                err: &mut err_buf,
            };
            apply_failure(err, report, format, two_way_overwrite_warn, &mut streams).unwrap()
        };
        (code, String::from_utf8(err_buf).unwrap())
    }

    fn json_keys(value: &serde_json::Value) -> Vec<&str> {
        let mut keys: Vec<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        keys
    }

    #[test]
    fn cleanup_failed_reports_completed_phase2_and_txn_dir() {
        let report = sample_report();
        let txn = PathBuf::from("/host/.patchseal-tx-\u{202E}1\n");
        let err = ApplyError::CleanupFailed {
            backup_dir: txn.clone(),
            detail: "EBUSY".into(),
        };
        let message = err.to_string();

        // Text: two escaped stderr lines, nothing on stdout.
        let mut out = Vec::new();
        let (code, text_stderr) = apply_failure_into(&err, &report, OutputFormat::Text, &mut out);
        assert_eq!(code, 3);
        assert!(out.is_empty());
        let lines: Vec<&str> = text_stderr.lines().collect();
        assert_eq!(lines.len(), 2, "{text_stderr}");
        assert!(
            lines[0].starts_with(
                "error: phase-2 apply completed, but transaction directory cleanup failed"
            ),
            "{text_stderr}"
        );
        assert!(lines[0].ends_with(": EBUSY"), "{text_stderr}");
        assert_eq!(
            lines[1],
            "error: phase-2 apply completed; inspect remaining transaction path \
             \"/host/.patchseal-tx-\\u{202E}1\\u{000A}\" manually before retrying"
        );
        assert!(!text_stderr.contains('\u{202E}'));

        // JSON: identical stderr, exact error object on stdout.
        let mut out = Vec::new();
        let (code, stderr) = apply_failure_into(&err, &report, OutputFormat::Json, &mut out);
        assert_eq!(code, 3);
        assert_eq!(stderr, text_stderr);
        let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            json_keys(&json),
            [
                "error",
                "phase2_completed",
                "schema_version",
                "txn_dir_to_inspect"
            ]
        );
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["error"], message.as_str());
        assert_eq!(json["phase2_completed"], true);
        assert_eq!(
            json["txn_dir_to_inspect"],
            "/host/.patchseal-tx-\u{202E}1\n"
        );

        // JSON with a broken stdout: one failing call, no retry, reported on stderr.
        for mode in STUB_MODES {
            let mut stub = StubOut::new(mode);
            let (code, stderr) = apply_failure_into(&err, &report, OutputFormat::Json, &mut stub);
            assert_eq!(code, 3, "{mode:?}");
            assert_single_stdout_failure(&stub, &format!("{mode:?}"));
            assert!(stderr.starts_with(&text_stderr), "{mode:?}: {stderr}");
            let last = stderr.lines().last().unwrap();
            assert!(
                last.starts_with("error: failed to write JSON error to stdout: ")
                    && last.ends_with("(stdout may be empty or truncated)"),
                "{mode:?}: {stderr}"
            );
            assert_eq!(stderr.lines().count(), 3, "{mode:?}: {stderr}");
        }

        // Text mode never touches stdout, even a broken one.
        let mut stub = StubOut::new(StubMode::AlwaysFail);
        let (code, _) = apply_failure_into(&err, &report, OutputFormat::Text, &mut stub);
        assert_eq!(code, 3);
        assert_eq!(stub.write_calls, 0);
    }

    #[test]
    fn cleanup_failed_after_two_way_overwrite_emits_overwrite_warning() {
        let report = sample_report();
        let err = ApplyError::CleanupFailed {
            backup_dir: PathBuf::from("/host/.patchseal-tx-1"),
            detail: "EBUSY".into(),
        };
        let warning = format!("warning: {TWO_WAY_OVERWRITE_WARNING}");
        for format in [OutputFormat::Text, OutputFormat::Json] {
            // Phase 2 completed: the warning comes first, then the two cleanup error lines.
            let mut out = Vec::new();
            let (code, stderr) = apply_failure_warn_into(&err, &report, format, true, &mut out);
            assert_eq!(code, 3, "{format:?}");
            let lines: Vec<&str> = stderr.lines().collect();
            assert_eq!(lines.len(), 3, "{format:?}: {stderr}");
            assert_eq!(lines[0], warning, "{format:?}");
            assert!(
                lines[1].starts_with(
                    "error: phase-2 apply completed, but transaction directory cleanup failed"
                ),
                "{format:?}: {stderr}"
            );
            assert!(
                lines[2].starts_with("error: phase-2 apply completed; inspect remaining"),
                "{format:?}: {stderr}"
            );
            if format == OutputFormat::Json {
                let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
                assert_eq!(json["phase2_completed"], true);
            } else {
                assert!(out.is_empty());
            }

            // Without the flag (dry run, baseline, or no existing-target mutation): no warning.
            let mut out = Vec::new();
            let (_, stderr) = apply_failure_warn_into(&err, &report, format, false, &mut out);
            assert!(
                !stderr.contains(TWO_WAY_OVERWRITE_WARNING),
                "{format:?}: {stderr}"
            );
        }

        // Pre-phase-2 failures never warn, even with the flag set.
        let gate = ApplyError::SemanticApprovalRequired {
            plan_sha256: encode_hex(&report.plan_sha256),
        };
        let mut out = Vec::new();
        let (code, stderr) =
            apply_failure_warn_into(&gate, &report, OutputFormat::Text, true, &mut out);
        assert_eq!(code, 1);
        assert!(!stderr.contains(TWO_WAY_OVERWRITE_WARNING), "{stderr}");
    }

    #[test]
    fn phase2_failed_json_schema_is_exact_for_both_rollback_outcomes() {
        use patchseal_core::{RollbackFailure, RollbackStatus};

        let report = sample_report();
        let cases = [
            (
                RollbackStatus::Succeeded { restored_count: 2 },
                "succeeded",
                vec!["restored_count", "status"],
            ),
            (
                RollbackStatus::PartialFailure {
                    restored_count: 1,
                    failed: vec![RollbackFailure {
                        rel_path: "src/lib.rs".into(),
                        reason: "EACCES".into(),
                    }],
                    backup_dir_preserved: PathBuf::from("/host/.patchseal-tx-2"),
                },
                "partial_failure",
                vec!["backup_dir_preserved", "failed", "restored_count", "status"],
            ),
        ];
        for (rollback, status, rollback_keys) in cases {
            let err = ApplyError::Phase2Failed {
                failed_action_index: 0,
                cause: Box::new(ApplyError::TargetExists {
                    rel_path: "src/x".into(),
                }),
                rollback: rollback.clone(),
            };
            let mut out = Vec::new();
            let (code, text_stderr) =
                apply_failure_into(&err, &report, OutputFormat::Text, &mut out);
            assert_eq!(code, 3, "{status}");
            assert!(out.is_empty(), "{status}");
            assert!(
                text_stderr.starts_with("error: phase-2 apply failed at action #0"),
                "{status}: {text_stderr}"
            );

            let mut out = Vec::new();
            let (code, stderr) = apply_failure_into(&err, &report, OutputFormat::Json, &mut out);
            assert_eq!(code, 3, "{status}");
            assert_eq!(stderr, text_stderr, "{status}");
            let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
            assert_eq!(json_keys(&json), ["error", "rollback", "schema_version"]);
            assert_eq!(json["schema_version"], 1);
            assert_eq!(json["error"], err.to_string().as_str());
            assert_eq!(json["rollback"]["status"], status);
            assert_eq!(json_keys(&json["rollback"]), rollback_keys, "{status}");
            assert_eq!(json["rollback"], serde_json::to_value(&rollback).unwrap());

            for mode in STUB_MODES {
                let mut stub = StubOut::new(mode);
                let (code, stderr) =
                    apply_failure_into(&err, &report, OutputFormat::Json, &mut stub);
                assert_eq!(code, 3, "{status} {mode:?}");
                assert_single_stdout_failure(&stub, &format!("{status} {mode:?}"));
                assert!(stderr.starts_with(&text_stderr), "{status} {mode:?}");
                assert!(
                    stderr
                        .lines()
                        .last()
                        .unwrap()
                        .starts_with("error: failed to write JSON error to stdout: "),
                    "{status} {mode:?}: {stderr}"
                );
            }
        }
    }

    // ---- A04 / E2-A: --allow-two-way-overwrite --------------------------------------------

    #[test]
    fn two_way_overwrite_needs_opt_in_with_plan_digest_and_warns_only_on_real_apply() {
        let fx = Fx::new();
        write(&fx.sandbox, "src/lib.rs", "pub fn b() {}\n");
        let plan = plan_of(&fx.check_json());
        let refused = fx.apply(&[]);
        assert_eq!(refused.code, 3);
        assert!(
            refused.stderr.contains("baseline manifest required")
                && refused.stderr.contains("--allow-two-way-overwrite"),
            "{}",
            refused.stderr
        );
        let no_pin = fx.apply(&["--allow-two-way-overwrite"]);
        assert_eq!(no_pin.code, 3);
        assert!(no_pin.stderr.contains("--expect-plan"), "{}", no_pin.stderr);
        assert_eq!(fx.host_read("src/lib.rs"), "pub fn a() {}\n");

        let dry = fx.apply(&[
            "--allow-two-way-overwrite",
            "--expect-plan",
            &plan,
            "--dry-run",
        ]);
        assert_eq!(dry.code, 0, "{}", dry.stderr);
        assert!(dry.stderr.is_empty(), "{}", dry.stderr);
        assert_eq!(fx.host_read("src/lib.rs"), "pub fn a() {}\n");

        let ok = fx.apply(&["--allow-two-way-overwrite", "--expect-plan", &plan]);
        assert_eq!(ok.code, 0, "{}", ok.stderr);
        assert_eq!(ok.stderr, format!("warning: {TWO_WAY_OVERWRITE_WARNING}\n"));
        assert_eq!(fx.host_read("src/lib.rs"), "pub fn b() {}\n");

        // Pure creations need no opt-in and print no warning.
        let fresh = Fx::new();
        write(&fresh.sandbox, "src/new.rs", "pub fn n() {}\n");
        let created = fresh.apply(&[]);
        assert_eq!(created.code, 0, "{}", created.stderr);
        assert!(created.stderr.is_empty(), "{}", created.stderr);
    }

    #[test]
    fn allow_two_way_overwrite_is_apply_only_and_never_read_from_approve_file() {
        let check = run(&[
            "check",
            "--from",
            "a",
            "--to",
            "b",
            "--allow-two-way-overwrite",
        ]);
        assert_eq!(check.code, 3);
        assert!(check.stderr.contains("--allow-two-way-overwrite"));
        let Command::Apply(args) = parse_args([
            "apply",
            "--from",
            "a",
            "--to",
            "b",
            "--allow-two-way-overwrite",
        ])
        .unwrap() else {
            panic!("expected apply");
        };
        assert!(args.allow_two_way_overwrite);
        let Command::Apply(args) = parse_args(["apply", "--from", "a", "--to", "b"]).unwrap()
        else {
            panic!("expected apply");
        };
        assert!(!args.allow_two_way_overwrite);
        assert!(
            run(&["apply", "--help"])
                .stdout
                .contains("--allow-two-way-overwrite")
        );

        let fx = Fx::new();
        write(&fx.sandbox, "src/lib.rs", "pub fn b() {}\n");
        let plan = plan_of(&fx.check_json());
        let smuggled =
            format!("{{\"expect_plan_sha256\":\"{plan}\",\"allow_two_way_overwrite\":true}}");
        let out = approve_file_apply(&fx, &smuggled);
        assert_eq!(out.code, 3);
        assert!(out.stderr.contains("unknown key"), "{}", out.stderr);
        // A plan pin from the file alone does not opt in.
        let pinned = format!("{{\"expect_plan_sha256\":\"{plan}\"}}");
        let out = approve_file_apply(&fx, &pinned);
        assert_eq!(out.code, 3);
        assert!(
            out.stderr.contains("baseline manifest required"),
            "{}",
            out.stderr
        );
        assert_eq!(fx.host_read("src/lib.rs"), "pub fn a() {}\n");
        // The visible CLI flag plus the file's plan pin applies.
        let path = fx.tmp.path().join("approve.json");
        let ok = fx.apply(&["--approve-file", s(&path), "--allow-two-way-overwrite"]);
        assert_eq!(ok.code, 0, "{}", ok.stderr);
        assert_eq!(fx.host_read("src/lib.rs"), "pub fn b() {}\n");
    }

    #[test]
    fn usage_documents_exit_3_classes() {
        for args in [vec!["--help"], vec!["apply", "--help"]] {
            let out = run(&args);
            assert!(out.stdout.contains("EXIT CODES:"), "{args:?}");
            for needle in [
                "host unchanged",
                "phase-2",
                "rollback",
                "check stderr/JSON before retrying",
            ] {
                assert!(out.stdout.contains(needle), "{args:?}: {needle}");
            }
        }
    }
}
