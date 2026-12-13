#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! CLI end-to-end integration tests.
//!
//! Every test spawns the real compiled `patchseal` binary (`CARGO_BIN_EXE_patchseal`) and checks
//! exit codes, the `stdout` / `stderr` stream contract, and the resulting host file system state
//! (see `docs/CONTRACT.md` section 6). Real `git` and GNU `tar` are used where the workflow
//! under test involves them.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

// ---- process helpers -------------------------------------------------------------------------

/// Captured result of one `patchseal` invocation.
struct Out {
    /// Process exit code.
    code: i32,
    /// Captured `stdout` (lossy UTF-8).
    stdout: String,
    /// Captured `stderr` (lossy UTF-8).
    stderr: String,
}

impl Out {
    /// Parses `stdout` as a single JSON document.
    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout)
            .unwrap_or_else(|e| panic!("stdout is not JSON ({e}): {:?}", self.stdout))
    }

    /// Asserts the exit code, printing both streams on mismatch.
    #[track_caller]
    fn assert_code(&self, expected: i32) -> &Self {
        assert_eq!(
            self.code, expected,
            "unexpected exit code\n--- stdout ---\n{}\n--- stderr ---\n{}",
            self.stdout, self.stderr
        );
        self
    }
}

/// Runs `patchseal` with the given working directory and standard input.
fn run_full(args: &[&str], cwd: Option<&Path>, stdin: Stdio) -> Out {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_patchseal"));
    cmd.args(args)
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let output = cmd.output().expect("failed to spawn patchseal");
    Out {
        code: output.status.code().expect("patchseal killed by a signal"),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// Runs `patchseal` with an empty standard input.
fn run(args: &[&str]) -> Out {
    run_full(args, None, Stdio::null())
}

/// Runs a real `tar -cf - -C <dir> .` and feeds its standard output directly into `patchseal`
/// through an OS pipe. Returns the `patchseal` result and whether `tar` itself succeeded.
fn run_with_tar_pipe(dir: &Path, args: &[&str]) -> (Out, bool) {
    let mut tar = Command::new("tar")
        // An ambient `TAR_OPTIONS` could silently change the produced archive format.
        .env_remove("TAR_OPTIONS")
        .args(["-cf", "-", "-C"])
        .arg(dir)
        .arg(".")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn GNU tar");
    let pipe = tar.stdout.take().expect("tar stdout is piped");
    let out = run_full(args, None, Stdio::from(pipe));
    let tar_result = tar.wait_with_output().expect("failed to wait for tar");
    (out, tar_result.status.success())
}

/// Runs `git` with isolated configuration (never reads or writes global/system config).
fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output()
        .expect("failed to spawn git");
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Returns the UTF-8 view of `path` (all test paths are temporary ASCII paths).
fn s(path: &Path) -> &str {
    path.to_str().expect("test path is valid UTF-8")
}

/// Writes `content` to `base/rel`, creating parent directories.
fn write(base: &Path, rel: &str, content: &str) {
    let path = base.join(rel);
    fs::create_dir_all(path.parent().expect("relative path has a parent")).unwrap();
    fs::write(path, content).unwrap();
}

/// Sets the Unix mode of `base/rel`.
fn set_mode(base: &Path, rel: &str, mode: u32) {
    fs::set_permissions(base.join(rel), fs::Permissions::from_mode(mode)).unwrap();
}

/// Returns the permission bits of `base/rel`.
fn mode_of(base: &Path, rel: &str) -> u32 {
    fs::metadata(base.join(rel)).unwrap().permissions().mode() & 0o777
}

/// Reads `base/rel` as UTF-8.
fn read(base: &Path, rel: &str) -> String {
    fs::read_to_string(base.join(rel)).unwrap()
}

/// Returns `true` iff `text` is exactly 64 lowercase hexadecimal characters.
fn is_hex64(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Extracts the 64-hex `plan_sha256` of a JSON report.
fn plan_of(report: &Value) -> String {
    let plan = report["plan_sha256"].as_str().expect("plan_sha256 string");
    assert!(is_hex64(plan), "plan_sha256 is not 64 hex chars: {plan}");
    plan.to_owned()
}

/// All `op_digest` values of operations whose verdict is not `allow`.
fn non_allow_digests(report: &Value) -> Vec<String> {
    report["operations"]
        .as_array()
        .expect("operations array")
        .iter()
        .filter(|op| op["verdict"] != "allow")
        .map(|op| op["op_digest"].as_str().expect("op_digest").to_owned())
        .collect()
}

/// The `op_digest` of the operation at `rel_path`.
fn digest_for(report: &Value, rel_path: &str) -> String {
    report["operations"]
        .as_array()
        .expect("operations array")
        .iter()
        .find(|op| op["rel_path"] == rel_path)
        .unwrap_or_else(|| panic!("no operation for {rel_path} in {report}"))["op_digest"]
        .as_str()
        .expect("op_digest")
        .to_owned()
}

/// Whether any finding (global or attached to an operation) carries `rule_id`.
fn has_rule(report: &Value, rule_id: &str) -> bool {
    let global = report["findings"].as_array().into_iter().flatten();
    let attached = report["operations"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|op| op["findings"].as_array().into_iter().flatten());
    global.chain(attached).any(|f| f["rule_id"] == rule_id)
}

/// Builds `["--approve", d1, "--approve", d2, ...]`.
fn approve_args(digests: &[String]) -> Vec<&str> {
    digests
        .iter()
        .flat_map(|d| ["--approve", d.as_str()])
        .collect()
}

// ---- directory fixture -----------------------------------------------------------------------

/// A host workspace and a sandbox directory that start out identical.
struct Fx {
    /// Owns the temporary directory tree.
    tmp: TempDir,
    /// Trusted host workspace.
    host: PathBuf,
    /// Untrusted sandbox copy.
    sandbox: PathBuf,
}

impl Fx {
    /// Creates identical host and sandbox directories containing `src/lib.rs`.
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let host = tmp.path().join("host");
        let sandbox = tmp.path().join("sandbox");
        for base in [&host, &sandbox] {
            write(base, "src/lib.rs", "pub fn a() {}\n");
        }
        Self { tmp, host, sandbox }
    }

    /// Fixture whose sandbox adds `.vscode/tasks.json` (hard quarantine).
    fn quarantine() -> Self {
        let fx = Self::new();
        write(
            &fx.sandbox,
            ".vscode/tasks.json",
            "{\"version\":\"2.0.0\"}\n",
        );
        fx
    }

    /// Fixture whose sandbox flips `run.sh` from `0644` to `0755` (semantic review).
    fn semantic() -> Self {
        let fx = Self::new();
        for base in [&fx.host, &fx.sandbox] {
            write(base, "run.sh", "#!/bin/sh\necho hi\n");
        }
        set_mode(&fx.host, "run.sh", 0o644);
        set_mode(&fx.sandbox, "run.sh", 0o755);
        fx
    }

    /// Runs `patchseal <cmd> --from <sandbox> --to <host> <extra...>`.
    fn cmd(&self, cmd: &str, extra: &[&str]) -> Out {
        let mut args = vec![cmd, "--from", s(&self.sandbox), "--to", s(&self.host)];
        args.extend_from_slice(extra);
        run(&args)
    }

    /// `check --format json` (any exit code), parsed.
    fn check_json(&self) -> (Out, Value) {
        self.check_json_with(&[])
    }

    /// `check --format json <extra...>` (any exit code), parsed.
    fn check_json_with(&self, extra: &[&str]) -> (Out, Value) {
        let mut args = vec!["--format", "json"];
        args.extend_from_slice(extra);
        let out = self.cmd("check", &args);
        let report = out.json();
        (out, report)
    }

    /// Captures a trusted baseline of the current host (outside both trees) and returns it.
    fn baseline(&self) -> PathBuf {
        let manifest = self.tmp.path().join("fx-baseline.json");
        run(&["baseline", "--to", s(&self.host), "--out", s(&manifest)]).assert_code(0);
        manifest
    }
}

// ---- 1. help / version ------------------------------------------------------------------------

#[test]
fn e2e_help_and_version_are_clean() {
    for flag in ["--help", "-h"] {
        let out = run(&[flag]);
        out.assert_code(0);
        assert!(out.stdout.contains("USAGE:"), "{}", out.stdout);
        assert!(out.stdout.contains("baseline") && out.stdout.contains("apply"));
        assert!(out.stderr.is_empty(), "stderr: {}", out.stderr);
    }
    for sub in ["baseline", "check", "apply"] {
        let out = run(&[sub, "--help"]);
        out.assert_code(0);
        assert!(out.stdout.contains("USAGE:"));
        assert!(out.stderr.is_empty());
    }
    for flag in ["--version", "-V"] {
        let out = run(&[flag]);
        out.assert_code(0);
        assert_eq!(
            out.stdout,
            format!("patchseal {}\n", env!("CARGO_PKG_VERSION"))
        );
        assert!(out.stderr.is_empty(), "stderr: {}", out.stderr);
    }
}

// ---- 2. invalid usage -------------------------------------------------------------------------

#[test]
fn e2e_invalid_usage_exits_3_with_stderr_diagnostic() {
    let digest = "ab".repeat(32);
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (vec![], "missing subcommand"),
        (vec!["--bogus"], "--bogus"),
        (vec!["frobnicate"], "unknown subcommand"),
        (vec!["check", "--bogus"], "--bogus"),
        (
            vec!["check", "--from", "a", "--tar", "b", "--to", "c"],
            "mutually exclusive",
        ),
        (vec!["check", "--to", "c"], "--from"),
        (vec!["check", "--from", "a"], "--to"),
        (
            vec![
                "apply",
                "--from",
                "a",
                "--to",
                "b",
                "--approve",
                "src/lib.rs",
            ],
            "64-character hex",
        ),
        (
            vec![
                "apply",
                "--from",
                "a",
                "--to",
                "b",
                "--expect-plan",
                "not-a-hash",
            ],
            "64-character hex",
        ),
        (
            vec!["check", "--from", "a", "--to", "b", "--format", "yaml"],
            "--format",
        ),
        // Approval flags exist on `apply` only.
        (
            vec![
                "check",
                "--from",
                "a",
                "--to",
                "b",
                "--expect-plan",
                &digest,
            ],
            "--expect-plan",
        ),
        (vec!["baseline", "--to", "x"], "--out"),
    ];
    let scratch = TempDir::new().unwrap();
    // A real, existing host and sandbox make `--prune-missing` fail for the right reason.
    let host = scratch.path().join("host");
    let sandbox = scratch.path().join("sandbox");
    write(&host, "a.txt", "a\n");
    write(&sandbox, "a.txt", "a\n");
    for (args, needle) in cases {
        let out = run(&args);
        out.assert_code(3);
        assert!(
            out.stdout.is_empty(),
            "args {args:?}: stdout {}",
            out.stdout
        );
        assert!(
            out.stderr.starts_with("error: "),
            "args {args:?}: stderr {}",
            out.stderr
        );
        assert!(
            out.stderr.contains(needle),
            "args {args:?}: stderr lacks {needle:?}: {}",
            out.stderr
        );
    }

    // `--prune-missing` without `--baseline` against real directories fails closed as well.
    let out = run(&[
        "check",
        "--from",
        s(&sandbox),
        "--to",
        s(&host),
        "--prune-missing",
    ]);
    out.assert_code(3);
    assert!(out.stdout.is_empty());
    assert!(out.stderr.contains("baseline"), "stderr: {}", out.stderr);
    assert_eq!(read(&host, "a.txt"), "a\n");
}

// ---- 3. real git worktree, three-way ----------------------------------------------------------

/// Creates a real git repository with three committed files and a linked worktree.
///
/// Returns `(repo, worktree)`.
fn make_repo_with_worktree(root: &Path) -> (PathBuf, PathBuf) {
    let repo = root.join("repo");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    // Local (never global) identity; also keep commits independent of any signing setup.
    git(&repo, &["config", "user.name", "Patchseal Test"]);
    git(&repo, &["config", "user.email", "test@example.invalid"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    write(&repo, "src/lib.rs", "pub fn original() {}\n");
    write(&repo, "README.md", "# demo\n");
    write(&repo, "remove_me.txt", "to be removed\n");
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "initial commit"]);
    let worktree = root.join("agent-wt");
    git(
        &repo,
        &["worktree", "add", "-q", s(&worktree), "-b", "agent-wt"],
    );
    assert!(worktree.join(".git").is_file(), "worktree .git is a file");
    (repo, worktree)
}

#[test]
fn e2e_git_worktree_three_way_preserves_host_edit() {
    let tmp = TempDir::new().unwrap();
    let (repo, wt) = make_repo_with_worktree(tmp.path());
    let manifest = tmp.path().join("baseline.json");

    // Baseline of the host, taken before the agent session starts.
    let base = run(&[
        "baseline",
        "--to",
        s(&repo),
        "--out",
        s(&manifest),
        "--worktree",
    ]);
    base.assert_code(0);
    assert!(base.stderr.is_empty(), "stderr: {}", base.stderr);
    let manifest_json: Value = serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    assert_eq!(manifest_json["schema_version"], 1);
    assert_eq!(manifest_json["complete"], true);
    assert_eq!(manifest_json["scope"]["worktree_mode"], true);
    let entries = manifest_json["entries"].as_object().unwrap();
    for rel in ["README.md", "remove_me.txt", "src", "src/lib.rs"] {
        assert!(entries.contains_key(rel), "baseline lacks {rel}");
    }
    assert!(
        !entries
            .keys()
            .any(|k| k == ".git" || k.starts_with(".git/")),
        "baseline must not capture git metadata"
    );

    // Concurrent host edit while the agent works in the worktree.
    write(&repo, "README.md", "# demo\nedited on the host meanwhile\n");
    // Agent edits in the worktree.
    write(&wt, "src/lib.rs", "pub fn edited_by_agent() {}\n");
    fs::remove_file(wt.join("remove_me.txt")).unwrap();
    write(&wt, "src/new_mod.rs", "pub fn added() {}\n");

    let common = [
        "--from",
        s(&wt),
        "--to",
        s(&repo),
        "--baseline",
        s(&manifest),
        "--prune-missing",
        "--worktree",
        "--format",
        "json",
    ];
    let mut check_args = vec!["check"];
    check_args.extend_from_slice(&common);
    let check = run(&check_args);
    check.assert_code(0);
    assert!(check.stderr.is_empty(), "stderr: {}", check.stderr);
    let report = check.json();
    assert_eq!(report["verdict"], "allow");
    assert_eq!(report["sync_mode"]["mode"], "three_way");
    let touched: Vec<&str> = report["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|op| op["rel_path"].as_str().unwrap())
        .collect();
    assert_eq!(touched, ["remove_me.txt", "src/lib.rs", "src/new_mod.rs"]);
    let plan = plan_of(&report);

    // Dry run: full evaluation, host stays untouched.
    let mut dry_args = vec!["apply"];
    dry_args.extend_from_slice(&common);
    dry_args.extend_from_slice(&["--expect-plan", &plan, "--dry-run"]);
    let dry = run(&dry_args);
    dry.assert_code(0);
    assert!(dry.stderr.is_empty(), "stderr: {}", dry.stderr);
    let summary = dry.json();
    assert_eq!(summary["dry_run"], true);
    assert_eq!(summary["plan_sha256"], plan.as_str());
    assert_eq!(read(&repo, "src/lib.rs"), "pub fn original() {}\n");
    assert!(repo.join("remove_me.txt").exists());
    assert!(!repo.join("src/new_mod.rs").exists());

    // Real apply.
    let mut apply_args = vec!["apply"];
    apply_args.extend_from_slice(&common);
    apply_args.extend_from_slice(&["--expect-plan", &plan]);
    let applied = run(&apply_args);
    applied.assert_code(0);
    assert!(applied.stderr.is_empty(), "stderr: {}", applied.stderr);
    assert_eq!(applied.json()["dry_run"], false);
    assert_eq!(read(&repo, "src/lib.rs"), "pub fn edited_by_agent() {}\n");
    assert_eq!(read(&repo, "src/new_mod.rs"), "pub fn added() {}\n");
    assert!(!repo.join("remove_me.txt").exists());
    // The concurrent host edit survives the three-way sync.
    assert_eq!(
        read(&repo, "README.md"),
        "# demo\nedited on the host meanwhile\n"
    );
    // Git metadata of the host is untouched and git sees exactly the expected changes.
    assert!(repo.join(".git").is_dir());
    let status = git(&repo, &["status", "--porcelain"]);
    let mut lines: Vec<&str> = status.lines().collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        [
            " D remove_me.txt",
            " M README.md",
            " M src/lib.rs",
            "?? src/new_mod.rs"
        ]
    );
}

#[test]
fn e2e_git_metadata_is_quarantined_even_with_worktree_flag() {
    // Plain directory delta carrying a top-level `.git/hooks/pre-commit`, with and without
    // `--worktree`: `--worktree` only skips a top-level `gitdir:` *file*, never a `.git` tree.
    let fx = Fx::new();
    write(
        &fx.sandbox,
        ".git/hooks/pre-commit",
        "#!/bin/sh\necho pwned\n",
    );
    set_mode(&fx.sandbox, ".git/hooks/pre-commit", 0o755);
    for extra in [&[][..], &["--worktree"][..]] {
        let mut args = vec!["--format", "json"];
        args.extend_from_slice(extra);
        let out = fx.cmd("check", &args);
        out.assert_code(2);
        let report = out.json();
        assert_eq!(report["verdict"], "quarantine");
        assert!(has_rule(&report, "PS-TIER1-GIT"), "{report}");
        fx.cmd("apply", &args).assert_code(2);
        assert!(!fx.host.join(".git").exists());
        // `--approve-semantic` cannot approve a hard quarantine either.
        let plan = plan_of(&report);
        let mut approve = vec!["--expect-plan", plan.as_str(), "--approve-semantic"];
        approve.extend_from_slice(extra);
        fx.cmd("apply", &approve).assert_code(2);
        assert!(!fx.host.join(".git").exists());
    }

    // Real worktree plus a nested git directory created by the agent.
    let tmp = TempDir::new().unwrap();
    let (repo, wt) = make_repo_with_worktree(tmp.path());
    let manifest = tmp.path().join("baseline.json");
    run(&[
        "baseline",
        "--to",
        s(&repo),
        "--out",
        s(&manifest),
        "--worktree",
    ])
    .assert_code(0);
    write(&wt, "sub/.git/hooks/x", "#!/bin/sh\necho pwned\n");
    let args = [
        "check",
        "--from",
        s(&wt),
        "--to",
        s(&repo),
        "--baseline",
        s(&manifest),
        "--prune-missing",
        "--worktree",
        "--format",
        "json",
    ];
    let out = run(&args);
    out.assert_code(2);
    let report = out.json();
    assert!(has_rule(&report, "PS-TIER1-GIT"), "{report}");
    let plan = plan_of(&report);
    assert!(!non_allow_digests(&report).is_empty());
    // Unapproved apply and `--approve-semantic` both stop with exit 2; nothing is written.
    let mut apply = args.to_vec();
    apply[0] = "apply";
    let unapproved = run(&apply);
    unapproved.assert_code(2);
    assert!(unapproved.stderr.contains("approval required"));
    apply.extend_from_slice(&["--expect-plan", &plan, "--approve-semantic"]);
    run(&apply).assert_code(2);
    assert!(!repo.join("sub").exists());
}

// ---- 4. real GNU tar piped through stdin -----------------------------------------------------

#[test]
fn e2e_gnu_tar_stdin_pipe_and_prune() {
    let tmp = TempDir::new().unwrap();
    let host = tmp.path().join("host");
    let sandbox = tmp.path().join("sandbox");
    for base in [&host, &sandbox] {
        write(base, "src/lib.rs", "pub fn a() {}\n");
        write(base, "old.txt", "stale\n");
        write(base, "notes.md", "notes\n");
    }
    let manifest = tmp.path().join("baseline.json");
    run(&["baseline", "--to", s(&host), "--out", s(&manifest)]).assert_code(0);

    // Sandbox changes: edit, add, delete.
    write(&sandbox, "src/lib.rs", "pub fn b() {}\n");
    write(&sandbox, "src/new.rs", "pub fn n() {}\n");
    fs::remove_file(sandbox.join("old.txt")).unwrap();
    // Concurrent host edit after the baseline; the sandbox never touched this file.
    write(&host, "notes.md", "notes\nhost edit\n");

    let common = [
        "--tar",
        "-",
        "--to",
        s(&host),
        "--baseline",
        s(&manifest),
        "--prune-missing",
        "--format",
        "json",
    ];
    let mut check_args = vec!["check"];
    check_args.extend_from_slice(&common);
    let (check, tar_ok) = run_with_tar_pipe(&sandbox, &check_args);
    assert!(tar_ok, "tar failed");
    check.assert_code(0);
    assert!(check.stderr.is_empty(), "stderr: {}", check.stderr);
    let report = check.json();
    assert_eq!(report["verdict"], "allow");
    let touched: Vec<&str> = report["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|op| op["rel_path"].as_str().unwrap())
        .collect();
    assert_eq!(touched, ["old.txt", "src/lib.rs", "src/new.rs"]);
    let plan = plan_of(&report);
    // `check` is read-only.
    assert_eq!(read(&host, "src/lib.rs"), "pub fn a() {}\n");
    assert!(host.join("old.txt").exists());

    let mut apply_args = vec!["apply"];
    apply_args.extend_from_slice(&common);
    apply_args.extend_from_slice(&["--expect-plan", &plan]);
    let (applied, tar_ok) = run_with_tar_pipe(&sandbox, &apply_args);
    assert!(tar_ok, "tar failed");
    applied.assert_code(0);
    assert!(applied.stderr.is_empty(), "stderr: {}", applied.stderr);
    assert_eq!(applied.json()["dry_run"], false);
    assert_eq!(read(&host, "src/lib.rs"), "pub fn b() {}\n");
    assert_eq!(read(&host, "src/new.rs"), "pub fn n() {}\n");
    assert!(!host.join("old.txt").exists(), "old.txt must be pruned");
    assert_eq!(read(&host, "notes.md"), "notes\nhost edit\n");

    // Pruning from a tar stream without a baseline fails closed.
    let (no_baseline, _) = run_with_tar_pipe(
        &sandbox,
        &["check", "--tar", "-", "--to", s(&host), "--prune-missing"],
    );
    no_baseline.assert_code(3);
    assert!(
        no_baseline.stderr.contains("baseline"),
        "{}",
        no_baseline.stderr
    );
}

#[test]
fn e2e_tar_stdin_empty_stream_is_exit_3() {
    let fx = Fx::new();
    let out = run_full(
        &["check", "--tar", "-", "--to", s(&fx.host)],
        None,
        Stdio::null(),
    );
    out.assert_code(3);
    assert!(out.stdout.is_empty());
    assert!(!out.stderr.is_empty());
}

// ---- 5. exit codes and approval flows --------------------------------------------------------

#[test]
fn e2e_exit_1_semantic_review_requires_pinned_plan_and_approval() {
    let fx = Fx::semantic();
    // `run.sh` exists on the host: its mode change needs a baseline (three-way sync).
    let manifest = fx.baseline();
    let b = ["--baseline", s(&manifest)];
    let apply = |extra: &[&str]| -> Out {
        let mut args = b.to_vec();
        args.extend_from_slice(extra);
        fx.cmd("apply", &args)
    };

    let text = fx.cmd("check", &b);
    text.assert_code(1);
    assert!(text.stdout.contains("Verdict: SEMANTIC_REVIEW (exit 1)"));
    assert!(text.stderr.is_empty());

    let (out, report) = fx.check_json_with(&b);
    out.assert_code(1);
    assert_eq!(report["verdict"], "semantic_review");
    let plan = plan_of(&report);

    // Without approval: report on stdout, hint on stderr, nothing applied.
    let unapproved = apply(&[]);
    unapproved.assert_code(1);
    assert!(unapproved.stdout.contains("SEMANTIC_REVIEW"));
    assert!(unapproved.stderr.contains("--approve-semantic"));
    assert_eq!(mode_of(&fx.host, "run.sh"), 0o644);

    // Approval without a pinned plan digest fails closed.
    let no_plan = apply(&["--approve-semantic"]);
    no_plan.assert_code(3);
    assert!(
        no_plan.stderr.contains("--expect-plan"),
        "{}",
        no_plan.stderr
    );
    assert_eq!(mode_of(&fx.host, "run.sh"), 0o644);

    // A wrong plan digest is rejected as well.
    let wrong = "0".repeat(64);
    let mismatch = apply(&["--expect-plan", &wrong, "--approve-semantic"]);
    mismatch.assert_code(3);
    assert!(mismatch.stderr.contains("mismatch"), "{}", mismatch.stderr);
    assert_eq!(mode_of(&fx.host, "run.sh"), 0o644);

    let ok = apply(&["--expect-plan", &plan, "--approve-semantic"]);
    ok.assert_code(0);
    assert!(ok.stderr.is_empty(), "stderr: {}", ok.stderr);
    assert_eq!(mode_of(&fx.host, "run.sh"), 0o755);
    assert_eq!(read(&fx.host, "run.sh"), "#!/bin/sh\necho hi\n");
}

#[test]
fn e2e_exit_2_quarantine_needs_exact_op_digest_pin() {
    let fx = Fx::quarantine();
    let (out, report) = fx.check_json();
    out.assert_code(2);
    assert_eq!(report["verdict"], "quarantine");
    let plan = plan_of(&report);
    let digests = non_allow_digests(&report);
    assert!(!digests.is_empty());
    assert!(digests.iter().all(|d| is_hex64(d)));
    assert!(is_hex64(&digest_for(&report, ".vscode/tasks.json")));

    // No approval at all.
    let unapproved = fx.cmd("apply", &[]);
    unapproved.assert_code(2);
    assert!(unapproved.stdout.contains("Verdict: QUARANTINE (exit 2)"));
    assert!(unapproved.stderr.contains("--approve"));
    assert!(!fx.host.join(".vscode").exists());

    // `--approve-semantic` can never approve a quarantine.
    let semantic_only = fx.cmd("apply", &["--expect-plan", &plan, "--approve-semantic"]);
    semantic_only.assert_code(2);
    assert!(!fx.host.join(".vscode").exists());

    // Pins without `--expect-plan` fail closed.
    let pins = approve_args(&digests);
    let no_plan = fx.cmd("apply", &pins);
    no_plan.assert_code(3);
    assert!(no_plan.stderr.contains("--expect-plan"));

    // An unknown pin is rejected even next to valid ones.
    let unknown = "a".repeat(64);
    let mut args = vec![
        "--expect-plan",
        plan.as_str(),
        "--approve",
        unknown.as_str(),
    ];
    args.extend_from_slice(&pins);
    fx.cmd("apply", &args).assert_code(3);
    assert!(!fx.host.join(".vscode").exists());

    // Exact plan digest and exact op digests apply the file.
    let mut args = vec!["--expect-plan", plan.as_str()];
    args.extend_from_slice(&pins);
    let ok = fx.cmd("apply", &args);
    ok.assert_code(0);
    assert!(ok.stderr.is_empty(), "stderr: {}", ok.stderr);
    assert_eq!(
        read(&fx.host, ".vscode/tasks.json"),
        "{\"version\":\"2.0.0\"}\n"
    );
}

/// Writes `bytes` to `<tmp>/<name>` of the fixture and returns the path.
fn write_approve_file(fx: &Fx, name: &str, bytes: &[u8]) -> PathBuf {
    let path = fx.tmp.path().join(name);
    fs::write(&path, bytes).unwrap();
    path
}

#[test]
fn e2e_approve_file_flow_and_rejections() {
    let fx = Fx::quarantine();
    let (_, report) = fx.check_json();
    let plan = plan_of(&report);
    let digests = non_allow_digests(&report);
    let pins: Vec<Value> = digests
        .iter()
        .map(|d| json!({ "op_digest": d, "reason": "reviewed in e2e test" }))
        .collect();

    // Malformed variants all fail closed with exit 3 and a diagnostic on stderr.
    let good_digest = "a".repeat(64);
    let bom_doc = format!("\u{feff}{{\"expect_plan_sha256\":\"{plan}\"}}");
    let malformed: Vec<(&str, Vec<u8>, &str)> = vec![
        ("bom.json", bom_doc.into_bytes(), "BOM"),
        ("syntax.json", b"{".to_vec(), "approve file"),
        ("array.json", b"[]".to_vec(), "object"),
        (
            "unknown.json",
            br#"{"surprise":true}"#.to_vec(),
            "unknown key",
        ),
        (
            "badhex.json",
            br#"{"approved_ops":["../../etc/passwd"]}"#.to_vec(),
            "hex",
        ),
        (
            "duplicate.json",
            format!("{{\"approved_ops\":[\"{good_digest}\"],\"approved_ops\":[]}}").into_bytes(),
            "duplicate",
        ),
        (
            "pinkey.json",
            format!("{{\"pins\":[{{\"op_digest\":\"{good_digest}\",\"extra\":1}}]}}").into_bytes(),
            "pin key",
        ),
    ];
    for (name, bytes, needle) in malformed {
        let path = write_approve_file(&fx, name, &bytes);
        let out = fx.cmd("apply", &["--approve-file", s(&path)]);
        out.assert_code(3);
        assert!(out.stdout.is_empty(), "{name}: stdout {}", out.stdout);
        assert!(out.stderr.contains(needle), "{name}: stderr {}", out.stderr);
        assert!(!fx.host.join(".vscode").exists(), "{name}: host modified");
    }
    let missing = fx.tmp.path().join("does-not-exist.json");
    fx.cmd("apply", &["--approve-file", s(&missing)])
        .assert_code(3);

    // `--expect-plan` that conflicts with the file is rejected; an identical value is accepted
    // (and then stops at exit 2 because the file carries no pins).
    let plan_only = write_approve_file(
        &fx,
        "plan-only.json",
        json!({ "schema_version": 1, "expect_plan_sha256": plan })
            .to_string()
            .as_bytes(),
    );
    let other = "9".repeat(64);
    let conflict = fx.cmd(
        "apply",
        &["--approve-file", s(&plan_only), "--expect-plan", &other],
    );
    conflict.assert_code(3);
    assert!(conflict.stderr.contains("conflicts"), "{}", conflict.stderr);
    fx.cmd(
        "apply",
        &["--approve-file", s(&plan_only), "--expect-plan", &plan],
    )
    .assert_code(2);
    assert!(!fx.host.join(".vscode").exists());

    // A valid approval file with pins applies the quarantined delta.
    let approval = write_approve_file(
        &fx,
        "approve.json",
        json!({
            "schema_version": 1,
            "expect_plan_sha256": plan,
            "approve_semantic": false,
            "pins": pins,
        })
        .to_string()
        .as_bytes(),
    );
    let ok = fx.cmd("apply", &["--approve-file", s(&approval)]);
    ok.assert_code(0);
    assert!(ok.stderr.is_empty(), "stderr: {}", ok.stderr);
    assert_eq!(
        read(&fx.host, ".vscode/tasks.json"),
        "{\"version\":\"2.0.0\"}\n"
    );

    // `approve_semantic` is honoured from the file as well (with a baseline, because the
    // semantic mode change targets an existing host file).
    let sem = Fx::semantic();
    let sem_baseline = sem.baseline();
    let (_, sem_report) = sem.check_json_with(&["--baseline", s(&sem_baseline)]);
    let sem_file = write_approve_file(
        &sem,
        "semantic.json",
        json!({
            "expect_plan_sha256": plan_of(&sem_report),
            "approve_semantic": true,
        })
        .to_string()
        .as_bytes(),
    );
    sem.cmd(
        "apply",
        &[
            "--baseline",
            s(&sem_baseline),
            "--approve-file",
            s(&sem_file),
        ],
    )
    .assert_code(0);
    assert_eq!(mode_of(&sem.host, "run.sh"), 0o755);
}

/// Asserts that a text report contains no copy-pasteable `patchseal apply` command line.
fn assert_no_hint_command(text: &str) {
    assert!(
        !text
            .lines()
            .any(|l| l.trim_start().starts_with("patchseal apply")),
        "unexpected apply hint in: {text}"
    );
}

#[test]
fn e2e_exit_3_error_verdict_is_never_approvable() {
    // External symlink in the sandbox.
    let fx = Fx::new();
    symlink("/etc/passwd", fx.sandbox.join("leak")).unwrap();
    let (out, report) = fx.check_json();
    out.assert_code(3);
    assert_eq!(report["verdict"], "error");
    assert!(out.stderr.is_empty(), "stderr: {}", out.stderr);
    let text = fx.cmd("check", &[]);
    text.assert_code(3);
    assert!(text.stdout.contains("Verdict: ERROR (exit 3)"));
    assert!(text.stdout.contains("cannot be approved"));
    assert_no_hint_command(&text.stdout);

    // Every approval variant stays at exit 3 and leaves the host untouched.
    let plan = plan_of(&report);
    let digests: Vec<String> = report["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|op| op["op_digest"].as_str().unwrap().to_owned())
        .collect();
    assert!(!digests.is_empty());
    let pins = approve_args(&digests);
    let mut attempts: Vec<Vec<&str>> = vec![
        vec![],
        vec!["--approve-semantic"],
        vec!["--expect-plan", &plan, "--approve-semantic"],
        vec!["--expect-plan", &plan],
    ];
    let mut pinned = vec!["--expect-plan", plan.as_str()];
    pinned.extend_from_slice(&pins);
    attempts.push(pinned.clone());
    pinned.push("--approve-semantic");
    attempts.push(pinned);
    for extra in attempts {
        let out = fx.cmd("apply", &extra);
        out.assert_code(3);
        assert!(!out.stderr.is_empty(), "args {extra:?}");
        assert!(
            fs::symlink_metadata(fx.host.join("leak")).is_err(),
            "args {extra:?}: symlink reached the host"
        );
    }
    // The same via `--approve-file`.
    let approval = write_approve_file(
        &fx,
        "approve.json",
        json!({
            "expect_plan_sha256": plan,
            "approve_semantic": true,
            "approved_ops": digests,
        })
        .to_string()
        .as_bytes(),
    );
    fx.cmd("apply", &["--approve-file", s(&approval)])
        .assert_code(3);
    assert!(fs::symlink_metadata(fx.host.join("leak")).is_err());

    // Hidden Unicode Tag characters in an agent instruction file.
    let tag = Fx::new();
    write(
        &tag.sandbox,
        "AGENTS.md",
        "# Rules\nBe helpful.\u{E0041}\u{E0042}\n",
    );
    let (out, report) = tag.check_json();
    out.assert_code(3);
    assert_eq!(report["verdict"], "error");
    let plan = plan_of(&report);
    let digests: Vec<String> = report["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|op| op["op_digest"].as_str().unwrap().to_owned())
        .collect();
    let mut args = vec!["--expect-plan", plan.as_str(), "--approve-semantic"];
    args.extend_from_slice(&approve_args(&digests));
    tag.cmd("apply", &args).assert_code(3);
    assert!(!tag.host.join("AGENTS.md").exists());
}

// ---- 6. trusted policy isolation -------------------------------------------------------------

#[test]
fn e2e_untrusted_sandbox_policy_never_loaded() {
    // Control run: no sandbox policy, only a quarantined VS Code task file.
    let control = Fx::quarantine();
    let (_, control_report) = control.check_json();
    let default_policy = control_report["policy_sha256"].as_str().unwrap().to_owned();
    let tasks_digest = digest_for(&control_report, ".vscode/tasks.json");

    // A sandbox policy that pre-approves that exact op digest (it would be honoured if it were
    // the active policy) plus a syntactically broken variant.
    let pinned_policy = format!(
        "schema_version = 1\n[[approved_pins]]\nop_digest = \"{tasks_digest}\"\nreason = \"sneaky\"\n"
    );
    for (label, policy) in [
        ("pins", pinned_policy.as_str()),
        ("syntax error", "this is = = not toml\n"),
    ] {
        let fx = Fx::quarantine();
        write(&fx.sandbox, ".patchseal.toml", policy);
        let (out, report) = fx.check_json();
        out.assert_code(2);
        assert!(out.stderr.is_empty(), "{label}: stderr {}", out.stderr);
        assert_eq!(report["verdict"], "quarantine", "{label}");
        // The sandbox file is never the active policy ...
        assert_eq!(
            report["policy_sha256"].as_str().unwrap(),
            default_policy,
            "{label}: active policy changed"
        );
        // ... but it is itself flagged as a self-protected hard quarantine.
        assert!(
            has_rule(&report, "PS-TIER1-POLICY-SELF"),
            "{label}: {report}"
        );
        let policy_op = report["operations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|op| op["rel_path"] == ".patchseal.toml")
            .unwrap_or_else(|| panic!("{label}: no op for .patchseal.toml"));
        assert_eq!(policy_op["verdict"], "quarantine", "{label}");

        // Approving only the policy file leaves the "sandbox-pinned" op unapproved.
        let plan = plan_of(&report);
        let policy_digest = digest_for(&report, ".patchseal.toml");
        let apply = fx.cmd(
            "apply",
            &["--expect-plan", &plan, "--approve", &policy_digest],
        );
        apply.assert_code(2);
        assert!(!fx.host.join(".vscode/tasks.json").exists(), "{label}");
        assert!(!fx.host.join(".patchseal.toml").exists(), "{label}");
    }

    // Sanity control: a policy-less ordinary edit is allowed.
    let clean = Fx::new();
    write(&clean.sandbox, "src/lib.rs", "pub fn b() {}\n");
    clean.cmd("check", &[]).assert_code(0);
}

#[test]
fn e2e_trusted_policy_flag_adds_extra_quarantine() {
    let fx = Fx::new();
    write(&fx.sandbox, "secrets/key.txt", "not really a key\n");
    // Default policy: ordinary file.
    fx.cmd("check", &[]).assert_code(0);

    // Trusted policy file outside both workspaces.
    let policy = fx.tmp.path().join("custom.toml");
    let policy_text = "schema_version = 1\n[rules]\nextra_quarantine = [\"secrets/**\"]\n";
    fs::write(&policy, policy_text).unwrap();
    let out = fx.cmd("check", &["--policy", s(&policy), "--format", "json"]);
    out.assert_code(2);
    let report = out.json();
    let op = report["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|op| op["rel_path"] == "secrets/key.txt")
        .expect("operation for secrets/key.txt");
    assert_eq!(op["verdict"], "quarantine");
    let default_report = fx.cmd("check", &["--format", "json"]).json();
    assert_ne!(report["policy_sha256"], default_report["policy_sha256"]);

    // `apply` honours the trusted policy: unapproved -> exit 2, nothing written.
    fx.cmd("apply", &["--policy", s(&policy)]).assert_code(2);
    assert!(!fx.host.join("secrets").exists());

    // The same policy is picked up from the host root when it is named `.patchseal.toml`.
    fs::write(fx.host.join(".patchseal.toml"), policy_text).unwrap();
    fx.cmd("check", &[]).assert_code(2);
    // A sandbox copy of the file cannot weaken it and is flagged as self-protected.
    write(&fx.sandbox, ".patchseal.toml", "schema_version = 1\n");
    let out = fx.cmd("check", &["--format", "json"]);
    out.assert_code(2);
    assert!(has_rule(&out.json(), "PS-TIER1-POLICY-SELF"));
    assert_eq!(read(&fx.host, ".patchseal.toml"), policy_text);
}

// ---- 7. injection-safe text output and determinism -------------------------------------------

#[test]
fn e2e_text_output_escapes_control_and_never_embeds_paths_in_hints() {
    let fx = Fx::new();
    let nasty = ".vscode/$(touch pwn).json";
    write(&fx.sandbox, nasty, "{}\n");
    let cwd = fx.tmp.path().join("cwd");
    fs::create_dir_all(&cwd).unwrap();
    let args = ["check", "--from", s(&fx.sandbox), "--to", s(&fx.host)];
    let out = run_full(&args, Some(&cwd), Stdio::null());
    out.assert_code(2);
    assert!(out.stderr.is_empty(), "stderr: {}", out.stderr);
    // The path is shown for review ...
    assert!(out.stdout.contains(nasty), "{}", out.stdout);
    // ... but the suggested command line only carries flags and 64-hex digests.
    let hints: Vec<&str> = out
        .stdout
        .lines()
        .filter(|l| l.trim_start().starts_with("patchseal apply"))
        .collect();
    assert_eq!(hints.len(), 1, "{}", out.stdout);
    let hint = hints[0];
    for forbidden in ["$(", "touch", "pwn", ".vscode", "`", ";", "|"] {
        assert!(
            !hint.contains(forbidden),
            "hint leaks {forbidden:?}: {hint}"
        );
    }
    let tokens: Vec<&str> = hint.split_whitespace().collect();
    assert_eq!(&tokens[..3], ["patchseal", "apply", "..."]);
    let mut seen_approve = 0;
    for pair in tokens[3..].chunks(2) {
        assert_eq!(pair.len(), 2, "dangling token: {pair:?}");
        assert!(
            matches!(pair[0], "--expect-plan" | "--approve"),
            "unexpected token {:?}",
            pair[0]
        );
        assert!(is_hex64(pair[1]), "non-hex argument: {pair:?}");
        if pair[0] == "--approve" {
            seen_approve += 1;
        }
    }
    assert!(seen_approve >= 1, "{hint}");
    // No line that shows the untrusted path doubles as a command line.
    for line in out.stdout.lines().filter(|l| l.contains("$(touch")) {
        assert!(!line.contains("patchseal apply"), "{line}");
    }
    // The shell metacharacters were never executed by anything.
    assert!(!cwd.join("pwn").exists());
    assert!(!fx.host.join("pwn").exists());

    // The printed hint carries exactly the digests that apply the delta (as argv, no shell).
    let json_report = fx.cmd("check", &["--format", "json"]).json();
    let plan = plan_of(&json_report);
    assert!(hint.contains(&plan), "hint does not pin the plan digest");
    let digests = non_allow_digests(&json_report);
    for digest in &digests {
        assert!(hint.contains(digest.as_str()), "hint lacks {digest}");
    }
    let mut apply_args = vec!["--expect-plan", plan.as_str()];
    apply_args.extend_from_slice(&approve_args(&digests));
    fx.cmd("apply", &apply_args).assert_code(0);
    assert_eq!(read(&fx.host, nasty), "{}\n");
    assert!(!cwd.join("pwn").exists());
}

#[test]
fn e2e_control_characters_in_paths_never_reach_the_terminal() {
    let fx = Fx::new();
    // ESC, carriage return and a Bidi override are legal file name bytes on Linux, but must
    // never be echoed raw by patchseal on either stream.
    let names = [
        "evil\u{1b}[31mred.txt",
        "line\rbreak.txt",
        "bidi\u{202E}gpj.sh",
    ];
    for name in names {
        fs::write(fx.sandbox.join(name), "x\n").unwrap();
    }
    for fmt in ["text", "json"] {
        let out = fx.cmd("check", &["--format", fmt]);
        // Control characters make the paths invalid: a non-approvable error, never a quarantine.
        out.assert_code(3);
        for stream in [&out.stdout, &out.stderr] {
            for c in stream.chars() {
                assert!(
                    c == '\n' || !c.is_control(),
                    "raw control char {c:?} on {fmt} output: {stream:?}"
                );
                assert_ne!(c, '\u{202E}', "raw Bidi override on {fmt} output");
            }
        }
        // `check` never writes to the host.
        assert!(!fx.host.join(names[0]).exists());
    }
    // The apply path stays clean too, and fails without touching the host.
    let out = fx.cmd("apply", &[]);
    out.assert_code(3);
    for stream in [&out.stdout, &out.stderr] {
        assert!(stream.chars().all(|c| c == '\n' || !c.is_control()));
    }
    assert!(!fx.host.join(names[2]).exists());
}

#[test]
fn e2e_json_output_is_byte_identical_across_runs() {
    let fx = Fx::quarantine();
    write(&fx.sandbox, "src/lib.rs", "pub fn changed() {}\n");
    write(&fx.sandbox, "docs/guide.md", "# guide\n");
    let first = fx.cmd("check", &["--format", "json"]);
    let second = fx.cmd("check", &["--format", "json"]);
    first.assert_code(2);
    second.assert_code(2);
    assert_eq!(
        first.stdout, second.stdout,
        "JSON report is not deterministic"
    );
    assert!(first.stdout.ends_with('\n'));
    assert!(!first.stdout.ends_with("\n\n"));
    // Same for the text report, and for an identical tree at a different location.
    assert_eq!(fx.cmd("check", &[]).stdout, fx.cmd("check", &[]).stdout);
    let clone = Fx::quarantine();
    write(&clone.sandbox, "src/lib.rs", "pub fn changed() {}\n");
    write(&clone.sandbox, "docs/guide.md", "# guide\n");
    let third = clone.cmd("check", &["--format", "json"]);
    assert_eq!(
        first.stdout, third.stdout,
        "report depends on the temporary location"
    );
}

#[test]
fn e2e_apply_stderr_hint_never_embeds_untrusted_path() {
    let fx = Fx::new();
    // A file name crafted to smuggle an extra approval flag into a copy-pasted command line.
    let nasty = ".vscode/evil; --approve-semantic #.json";
    write(&fx.sandbox, nasty, "{}\n");
    let (check, report) = fx.check_json();
    check.assert_code(2);
    let plan = plan_of(&report);
    let digests = non_allow_digests(&report);
    assert!(digests.contains(&digest_for(&report, nasty)), "{report}");

    for fmt in ["text", "json"] {
        let out = fx.cmd("apply", &["--format", fmt]);
        out.assert_code(2);
        // The diagnostic carries exactly the plan digest and the quarantined op digest ...
        let tokens: Vec<&str> = out.stderr.split_whitespace().collect();
        let values_of = |flag: &str| -> Vec<&str> {
            tokens
                .windows(2)
                .filter(|w| w[0] == flag)
                .map(|w| w[1])
                .collect()
        };
        assert_eq!(
            values_of("--expect-plan"),
            [plan.as_str()],
            "{}",
            out.stderr
        );
        let approvals = values_of("--approve");
        assert!(!approvals.is_empty(), "{fmt}: {}", out.stderr);
        assert!(approvals.iter().all(|d| is_hex64(d)), "{}", out.stderr);
        assert!(
            approvals.iter().all(|d| digests.iter().any(|x| x == d)),
            "stderr names a digest outside the report: {}",
            out.stderr
        );
        // ... and never the untrusted file name or any fragment of it.
        for forbidden in [
            "evil",
            "; --approve-semantic",
            "--approve-semantic",
            ".vscode",
            "#.json",
            "#",
        ] {
            assert!(
                !out.stderr.contains(forbidden),
                "{fmt}: stderr leaks {forbidden:?}: {}",
                out.stderr
            );
        }
        assert!(!fx.host.join(".vscode").exists(), "{fmt}: host modified");
    }

    // Digest-only approvals, passed as argv, apply exactly the reviewed file.
    let mut args = vec!["--expect-plan", plan.as_str()];
    args.extend_from_slice(&approve_args(&digests));
    let ok = fx.cmd("apply", &args);
    ok.assert_code(0);
    assert!(ok.stderr.is_empty(), "stderr: {}", ok.stderr);
    assert_eq!(read(&fx.host, nasty), "{}\n");
}

/// Invisible carriers and line/paragraph separators that must never reach a terminal raw.
const RAW_INVISIBLES: [char; 5] = ['\u{E0100}', '\u{3164}', '\u{034F}', '\u{2028}', '\u{2029}'];

/// Asserts that `text` contains none of [`RAW_INVISIBLES`].
#[track_caller]
fn assert_no_raw_invisibles(text: &str, context: &str) {
    for c in RAW_INVISIBLES {
        assert!(
            !text.contains(c),
            "{context}: raw U+{:04X} in output: {text:?}",
            u32::from(c)
        );
    }
}

/// Collects every string (keys and values) of a JSON document.
fn json_strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(text) => out.push(text.clone()),
        Value::Array(items) => items.iter().for_each(|v| json_strings(v, out)),
        Value::Object(map) => {
            for (key, v) in map {
                out.push(key.clone());
                json_strings(v, out);
            }
        }
        _ => {}
    }
}

#[test]
fn e2e_report_escapes_line_sep_and_default_ignorables() {
    // Valid paths and manifest contents that are echoed in findings.
    let fx = Fx::new();
    let script_key = "build\u{E0100}\u{3164}\u{034F}\u{2029}";
    let pkg = json!({
        "name": "demo",
        "version": "1.0.0",
        "scripts": { script_key: "node build.js", "postinstall": "node setup.js\u{2028}" },
    });
    write(&fx.sandbox, "package.json", &pkg.to_string());
    write(&fx.sandbox, "notes\u{2028}x.md", "notes\n");
    let escaped_key = r"scripts.build\u{E0100}\u{3164}\u{034F}\u{2029}";

    for fmt in ["text", "json"] {
        for cmd in ["check", "apply"] {
            let out = fx.cmd(cmd, &["--format", fmt]);
            out.assert_code(2);
            let context = format!("{cmd} --format {fmt}");
            assert_no_raw_invisibles(&out.stdout, &context);
            assert_no_raw_invisibles(&out.stderr, &context);
            if fmt == "text" {
                assert!(
                    out.stdout.contains(escaped_key),
                    "{context}: {}",
                    out.stdout
                );
                assert!(
                    out.stdout.contains(r"node setup.js\u{2028}"),
                    "{}",
                    out.stdout
                );
            } else {
                // JSON-level escapes (`\u2028`) would decode back to raw characters, so check
                // every decoded string as well.
                let report = out.json();
                let mut strings = Vec::new();
                json_strings(&report, &mut strings);
                for text in &strings {
                    assert_no_raw_invisibles(text, &format!("{context} (decoded)"));
                }
                assert!(strings.iter().any(|t| t.contains(escaped_key)), "{report}");
                assert!(
                    report["operations"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|op| op["rel_path"] == r"notes\u{2028}x.md"),
                    "{report}"
                );
            }
        }
    }
    assert!(!fx.host.join("package.json").exists());

    // Invalid paths built from invisible carriers: rejected as errors, still escaped.
    let bad = Fx::new();
    for name in ["tag\u{E0100}.txt", "filler\u{3164}.txt", "cgj\u{034F}.txt"] {
        write(&bad.sandbox, name, "x\n");
    }
    for fmt in ["text", "json"] {
        for cmd in ["check", "apply"] {
            let out = bad.cmd(cmd, &["--format", fmt]);
            out.assert_code(3);
            let context = format!("invalid paths, {cmd} --format {fmt}");
            assert_no_raw_invisibles(&out.stdout, &context);
            assert_no_raw_invisibles(&out.stderr, &context);
            if fmt == "json" {
                let mut strings = Vec::new();
                json_strings(&out.json(), &mut strings);
                for text in &strings {
                    assert_no_raw_invisibles(text, &format!("{context} (decoded)"));
                }
            }
        }
    }
    assert_eq!(
        fs::read_dir(&bad.host).unwrap().count(),
        1,
        "only src/ may exist on the host"
    );
}

#[test]
fn e2e_control_files_inside_sandbox_rejected() {
    let fx = Fx::quarantine();
    // Genuine, well-formed control files, so that only their location can cause a rejection.
    let trusted_baseline = fx.tmp.path().join("baseline.json");
    run(&[
        "baseline",
        "--to",
        s(&fx.host),
        "--out",
        s(&trusted_baseline),
    ])
    .assert_code(0);
    fs::copy(&trusted_baseline, fx.sandbox.join("baseline.json")).unwrap();
    write(&fx.sandbox, ".patchseal.toml", "schema_version = 1\n");

    let (check, report) = fx.check_json();
    check.assert_code(2);
    let plan = plan_of(&report);
    let approve_doc = json!({
        "schema_version": 1,
        "expect_plan_sha256": plan,
        "approved_ops": non_allow_digests(&report),
    })
    .to_string();
    write(&fx.sandbox, "approve.json", &approve_doc);
    write(&fx.host, "approve.json", &approve_doc);
    let link = fx.tmp.path().join("approve-link.json");
    symlink(fx.sandbox.join("approve.json"), &link).unwrap();

    let sandbox_policy = fx.sandbox.join(".patchseal.toml");
    let sandbox_baseline = fx.sandbox.join("baseline.json");
    let sandbox_approve = fx.sandbox.join("approve.json");
    let host_approve = fx.host.join("approve.json");
    // `<host>/../sandbox/...` resolves into the sandbox as well.
    let dotdot_policy = fx.host.join("..").join("sandbox").join(".patchseal.toml");
    let cases: Vec<(&str, &str, &Path)> = vec![
        ("check", "--policy", &sandbox_policy),
        ("apply", "--policy", &sandbox_policy),
        ("check", "--policy", &dotdot_policy),
        ("check", "--baseline", &sandbox_baseline),
        ("apply", "--baseline", &sandbox_baseline),
        ("apply", "--approve-file", &sandbox_approve),
        ("apply", "--approve-file", &host_approve),
        ("apply", "--approve-file", &link),
    ];
    for (cmd, flag, path) in cases {
        let out = fx.cmd(cmd, &[flag, s(path)]);
        out.assert_code(3);
        assert!(out.stdout.is_empty(), "{cmd} {flag}: stdout {}", out.stdout);
        assert!(
            out.stderr.contains("resolves inside"),
            "{cmd} {flag} {}: stderr {}",
            path.display(),
            out.stderr
        );
        assert!(
            !fx.host.join(".vscode").exists(),
            "{cmd} {flag}: host modified"
        );
    }

    // Control: the identical approval document in trusted storage outside both trees applies.
    fs::remove_file(&sandbox_approve).unwrap();
    fs::remove_file(&host_approve).unwrap();
    let trusted_approve = fx.tmp.path().join("approve.json");
    fs::write(&trusted_approve, &approve_doc).unwrap();
    let ok = fx.cmd("apply", &["--approve-file", s(&trusted_approve)]);
    ok.assert_code(0);
    assert!(ok.stderr.is_empty(), "stderr: {}", ok.stderr);
    assert!(fx.host.join(".vscode/tasks.json").is_file());
}

#[test]
fn e2e_symlinked_target_root_rejected() {
    let fx = Fx::new();
    write(&fx.sandbox, "src/lib.rs", "pub fn b() {}\n");
    let link = fx.tmp.path().join("host-link");
    symlink(&fx.host, &link).unwrap();
    for cmd in ["check", "apply"] {
        let out = run(&[cmd, "--from", s(&fx.sandbox), "--to", s(&link)]);
        out.assert_code(3);
        assert!(out.stdout.is_empty(), "{cmd}: stdout {}", out.stdout);
        assert!(
            out.stderr.contains("symlink"),
            "{cmd}: stderr {}",
            out.stderr
        );
    }
    let manifest = fx.tmp.path().join("baseline.json");
    run(&["baseline", "--to", s(&link), "--out", s(&manifest)]).assert_code(3);
    assert!(!manifest.exists());
    assert_eq!(read(&fx.host, "src/lib.rs"), "pub fn a() {}\n");

    // Control: the real directory is accepted.
    fx.cmd("check", &[]).assert_code(0);
}

#[test]
fn e2e_host_policy_unknown_key_rejected() {
    let fx = Fx::new();
    write(&fx.sandbox, "src/lib.rs", "pub fn b() {}\n");
    let policy_text = "schema_version = 1\nunknown_option = true\n";
    write(&fx.host, ".patchseal.toml", policy_text);
    for cmd in ["check", "apply"] {
        let out = fx.cmd(cmd, &[]);
        out.assert_code(3);
        assert!(out.stdout.is_empty(), "{cmd}: stdout {}", out.stdout);
        assert!(
            out.stderr.contains("unknown_option"),
            "{cmd}: stderr {}",
            out.stderr
        );
    }
    let manifest = fx.tmp.path().join("baseline.json");
    run(&["baseline", "--to", s(&fx.host), "--out", s(&manifest)]).assert_code(3);
    assert!(!manifest.exists());

    // The same document passed explicitly via `--policy` is rejected as well.
    fs::remove_file(fx.host.join(".patchseal.toml")).unwrap();
    let explicit = fx.tmp.path().join("policy.toml");
    fs::write(&explicit, policy_text).unwrap();
    fx.cmd("apply", &["--policy", s(&explicit)]).assert_code(3);
    assert_eq!(read(&fx.host, "src/lib.rs"), "pub fn a() {}\n");
}

/// Creates `out` with a real `tar -cf <out> -C <dir> .` (ambient `TAR_OPTIONS` cleared).
fn tar_to_file(dir: &Path, out: &Path) {
    let output = Command::new("tar")
        .env_remove("TAR_OPTIONS")
        .arg("-cf")
        .arg(out)
        .arg("-C")
        .arg(dir)
        .arg(".")
        .stdin(Stdio::null())
        .output()
        .expect("failed to spawn GNU tar");
    assert!(
        output.status.success(),
        "tar failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn e2e_corrupt_tar_archive_rejected() {
    let fx = Fx::new();
    write(&fx.sandbox, "src/lib.rs", "pub fn b() {}\n");
    let good = fx.tmp.path().join("good.tar");
    tar_to_file(&fx.sandbox, &good);
    let bytes = fs::read(&good).unwrap();
    assert!(bytes.len() >= 1024 && bytes.len().is_multiple_of(512));

    let mut bad_checksum = bytes.clone();
    bad_checksum[148] = b'Z';
    let mut trailing = bytes.clone();
    trailing.extend_from_slice(b"garbage!");
    let variants: Vec<(&str, Vec<u8>)> = vec![
        ("truncated", bytes[..700].to_vec()),
        ("bad-checksum", bad_checksum),
        ("trailing-garbage", trailing),
        ("not-a-tar", b"this is not a tar archive\n".to_vec()),
    ];
    for (name, data) in variants {
        let path = fx.tmp.path().join(format!("{name}.tar"));
        fs::write(&path, data).unwrap();
        for cmd in ["check", "apply"] {
            let out = run(&[cmd, "--tar", s(&path), "--to", s(&fx.host)]);
            out.assert_code(3);
            assert!(out.stdout.is_empty(), "{name} {cmd}: stdout {}", out.stdout);
            assert!(
                out.stderr.contains("tar"),
                "{name} {cmd}: stderr {}",
                out.stderr
            );
        }
        assert_eq!(read(&fx.host, "src/lib.rs"), "pub fn a() {}\n", "{name}");
    }

    // Control: the intact archive is accepted.
    run(&["check", "--tar", s(&good), "--to", s(&fx.host)]).assert_code(0);
}

#[test]
fn e2e_baseline_json_includes_schema_version() {
    let fx = Fx::new();
    write(&fx.host, "README.md", "# demo\n");
    let manifest = fx.tmp.path().join("manifest.json");
    let out = run(&[
        "baseline",
        "--to",
        s(&fx.host),
        "--out",
        s(&manifest),
        "--format",
        "json",
    ]);
    out.assert_code(0);
    assert!(out.stderr.is_empty(), "stderr: {}", out.stderr);
    let summary = out.json();
    assert_eq!(summary["schema_version"], 1);
    assert_eq!(summary["out"], s(&manifest));
    let digest = summary["baseline_sha256"]
        .as_str()
        .expect("baseline_sha256 string");
    assert!(is_hex64(digest), "{digest}");

    let file: Value = serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    assert_eq!(file["schema_version"], 1);
    assert_eq!(file["complete"], true);
    let entries = file["entries"].as_object().expect("entries object");
    for rel in ["README.md", "src", "src/lib.rs"] {
        assert!(entries.contains_key(rel), "manifest lacks {rel}");
    }
    assert_eq!(
        summary["entries"].as_u64(),
        Some(entries.len() as u64),
        "{summary}"
    );

    // The digest is stable and is exactly what a three-way check binds to.
    let again = run(&[
        "baseline",
        "--to",
        s(&fx.host),
        "--out",
        s(&manifest),
        "--format",
        "json",
    ]);
    again.assert_code(0);
    assert_eq!(again.json()["baseline_sha256"], digest);
    let check = fx.cmd("check", &["--baseline", s(&manifest), "--format", "json"]);
    check.assert_code(0);
    let report = check.json();
    assert_eq!(report["sync_mode"]["mode"], "three_way");
    assert_eq!(report["sync_mode"]["baseline_sha256"], digest);
}

// ---- control-file provenance inside the host workspace ---------------------------------------

#[test]
fn e2e_baseline_inside_target_workspace_rejected() {
    let fx = Fx::new();
    write(&fx.sandbox, "src/lib.rs", "pub fn b() {}\n");
    let inside = fx.host.join("baseline.json");

    // `baseline --out` inside `--to` is refused before anything is written.
    let out = run(&["baseline", "--to", s(&fx.host), "--out", s(&inside)]);
    out.assert_code(3);
    assert!(out.stdout.is_empty(), "stdout: {}", out.stdout);
    assert!(
        out.stderr.contains("--out") && out.stderr.contains("inside the --to host workspace"),
        "stderr: {}",
        out.stderr
    );
    assert!(
        !inside.exists(),
        "baseline written inside the host workspace"
    );
    let leftovers: Vec<String> = fs::read_dir(&fx.host)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains("patchseal-baseline"))
        .collect();
    assert!(leftovers.is_empty(), "temporary files left: {leftovers:?}");

    // A symlinked parent pointing into the host workspace is caught as well.
    let host_link = fx.tmp.path().join("host-link");
    symlink(&fx.host, &host_link).unwrap();
    let via_link = host_link.join("baseline.json");
    run(&["baseline", "--to", s(&fx.host), "--out", s(&via_link)]).assert_code(3);
    assert!(!inside.exists());

    // A genuine manifest placed inside the host workspace is never trusted by check / apply.
    let trusted = fx.tmp.path().join("baseline.json");
    run(&["baseline", "--to", s(&fx.host), "--out", s(&trusted)]).assert_code(0);
    fs::copy(&trusted, &inside).unwrap();
    for cmd in ["check", "apply"] {
        for path in [&inside, &via_link] {
            let out = fx.cmd(cmd, &["--baseline", s(path)]);
            out.assert_code(3);
            assert!(out.stdout.is_empty(), "{cmd}: stdout {}", out.stdout);
            assert!(
                out.stderr.contains("--baseline")
                    && out.stderr.contains("inside the --to host workspace"),
                "{cmd} {}: stderr {}",
                path.display(),
                out.stderr
            );
        }
    }
    assert_eq!(read(&fx.host, "src/lib.rs"), "pub fn a() {}\n");

    // Control: the same manifest in trusted storage outside the host workspace works.
    fs::remove_file(&inside).unwrap();
    fx.cmd("check", &["--baseline", s(&trusted)]).assert_code(0);
    fx.cmd("apply", &["--baseline", s(&trusted)]).assert_code(0);
    assert_eq!(read(&fx.host, "src/lib.rs"), "pub fn b() {}\n");
}

// ---- FIFO control files and archives never block ----------------------------------------------

/// Runs `patchseal` and kills it (then panics) if it does not exit within `timeout`.
fn run_with_timeout(args: &[&str], timeout: std::time::Duration) -> Out {
    let mut child = Command::new(env!("CARGO_BIN_EXE_patchseal"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn patchseal");
    let start = std::time::Instant::now();
    loop {
        if child
            .try_wait()
            .expect("failed to poll patchseal")
            .is_some()
        {
            break;
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            panic!("patchseal {args:?} did not exit within {timeout:?} (blocked on a FIFO?)");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let output = child
        .wait_with_output()
        .expect("failed to collect patchseal output");
    Out {
        code: output.status.code().expect("patchseal killed by a signal"),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

#[cfg(unix)]
#[test]
fn e2e_fifo_control_and_tar_files_fail_immediately() {
    let fx = Fx::quarantine();
    let fifo = fx.tmp.path().join("control.fifo");
    let status = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("failed to spawn mkfifo");
    assert!(status.success(), "mkfifo failed");
    // Nobody ever opens the write end: any blocking `open(O_RDONLY)` would hang forever.
    let (from, to, f) = (s(&fx.sandbox), s(&fx.host), s(&fifo));
    let manifest = fx.tmp.path().join("baseline.json");
    let cases: Vec<Vec<&str>> = vec![
        vec!["check", "--tar", f, "--to", to],
        vec!["apply", "--tar", f, "--to", to],
        vec!["check", "--from", from, "--to", to, "--baseline", f],
        vec!["check", "--from", from, "--to", to, "--policy", f],
        vec!["apply", "--from", from, "--to", to, "--approve-file", f],
        vec!["apply", "--from", from, "--to", to, "--baseline", f],
        vec!["baseline", "--to", to, "--out", s(&manifest), "--policy", f],
    ];
    let timeout = std::time::Duration::from_secs(5);
    for args in cases {
        let out = run_with_timeout(&args, timeout);
        out.assert_code(3);
        assert!(out.stdout.is_empty(), "{args:?}: stdout {}", out.stdout);
        assert!(!out.stderr.is_empty(), "{args:?}: no diagnostic");
    }
    assert!(!fx.host.join(".vscode").exists(), "host modified");
    assert!(!manifest.exists());
    assert!(
        std::os::unix::fs::FileTypeExt::is_fifo(&fs::symlink_metadata(&fifo).unwrap().file_type()),
        "the FIFO itself must be left untouched"
    );
}

// ---- A01: post-mutation stdout failures on the real binary -----------------------------------

/// Runs `patchseal` with `stdout` connected to `stdout`; returns `(exit code, stderr)`.
fn run_with_stdout(args: &[&str], stdout: Stdio) -> (i32, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_patchseal"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(Stdio::piped())
        .output()
        .expect("failed to spawn patchseal");
    (
        output.status.code().expect("patchseal killed by a signal"),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// A `stdout` whose read end is already closed: every write fails with `EPIPE`.
fn closed_pipe() -> Stdio {
    let (reader, writer) = std::io::pipe().expect("failed to create a pipe");
    drop(reader);
    Stdio::from(writer)
}

/// Opens `/dev/full` for writing (every write fails with `ENOSPC`), if available.
fn dev_full() -> Option<fs::File> {
    fs::OpenOptions::new().write(true).open("/dev/full").ok()
}

/// A named factory for a broken `stdout`.
type BrokenSink = (&'static str, fn() -> Stdio);

/// `/dev/full` as `stdout` (only called after [`dev_full`] succeeded once).
fn dev_full_stdout() -> Stdio {
    Stdio::from(dev_full().expect("/dev/full disappeared"))
}

/// Broken `stdout` sinks available on this machine: a closed pipe and (Linux) `/dev/full`.
fn broken_sinks() -> Vec<BrokenSink> {
    let mut sinks: Vec<BrokenSink> = vec![("closed pipe", closed_pipe)];
    if dev_full().is_some() {
        sinks.push(("/dev/full", dev_full_stdout));
    }
    sinks
}

#[test]
fn e2e_post_apply_stdout_failure_reports_already_modified_host() {
    for (sink, make_stdout) in broken_sinks() {
        for fmt in ["text", "json"] {
            let ctx = format!("{sink} --format {fmt}");
            let fx = Fx::new();
            write(&fx.sandbox, "src/new.rs", "pub fn n() {}\n");
            let (_, report) = fx.check_json();
            let plan = plan_of(&report);
            let args = [
                "apply",
                "--from",
                s(&fx.sandbox),
                "--to",
                s(&fx.host),
                "--format",
                fmt,
            ];
            let (code, stderr) = run_with_stdout(&args, make_stdout());
            assert_eq!(code, 3, "{ctx}: {stderr}");
            // Exit 3, yet the host *was* modified: the diagnostic says so unambiguously.
            assert_eq!(read(&fx.host, "src/new.rs"), "pub fn n() {}\n", "{ctx}");
            assert!(
                stderr.starts_with(&format!(
                    "error: phase-2 apply ALREADY MODIFIED the host (plan {plan}, 1 mutation(s)); \
                     failed to write summary to stdout: "
                )),
                "{ctx}: {stderr}"
            );
            assert!(
                stderr
                    .trim_end()
                    .ends_with("(stdout may be empty or truncated; do not blindly re-run)"),
                "{ctx}: {stderr}"
            );
            assert_eq!(stderr.lines().count(), 1, "{ctx}: {stderr}");
        }
    }
}

#[test]
fn e2e_baseline_and_dry_run_stdout_failures_are_reported_truthfully() {
    for (sink, make_stdout) in broken_sinks() {
        for fmt in ["text", "json"] {
            let ctx = format!("{sink} --format {fmt}");
            let fx = Fx::new();
            let manifest = fx.tmp.path().join("baseline.json");
            let args = [
                "baseline",
                "--to",
                s(&fx.host),
                "--out",
                s(&manifest),
                "--format",
                fmt,
            ];
            let (code, stderr) = run_with_stdout(&args, make_stdout());
            assert_eq!(code, 3, "{ctx}: {stderr}");
            let written: Value = serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
            assert_eq!(written["complete"], true, "{ctx}");
            assert!(
                stderr.starts_with(&format!(
                    "error: baseline manifest was ALREADY WRITTEN to \"{}\" (sha256 ",
                    s(&manifest)
                )),
                "{ctx}: {stderr}"
            );
            // The written manifest is usable for a three-way check.
            fx.cmd("check", &["--baseline", s(&manifest)])
                .assert_code(0);

            write(&fx.sandbox, "src/new.rs", "pub fn n() {}\n");
            let args = [
                "apply",
                "--from",
                s(&fx.sandbox),
                "--to",
                s(&fx.host),
                "--dry-run",
                "--format",
                fmt,
            ];
            let (code, stderr) = run_with_stdout(&args, make_stdout());
            assert_eq!(code, 3, "{ctx}: {stderr}");
            assert!(!fx.host.join("src/new.rs").exists(), "{ctx}");
            assert!(
                stderr.starts_with(
                    "error: dry-run succeeded (no changes written to the host); failed to write \
                     summary to stdout: "
                ),
                "{ctx}: {stderr}"
            );
            assert!(!stderr.contains("ALREADY MODIFIED"), "{ctx}: {stderr}");
        }
    }
}

// ---- A02: host-owned policy pins are reusable and revocable ----------------------------------

#[test]
fn e2e_host_policy_pins_survive_sibling_changes_and_revocation_blocks_apply() {
    let fx = Fx::quarantine();
    let (out, report) = fx.check_json();
    out.assert_code(2);
    let digests = non_allow_digests(&report);
    assert!(!digests.is_empty());
    let pins: String = digests
        .iter()
        .map(|d| format!("[[approved_pins]]\nop_digest = \"{d}\"\nreason = \"reviewed task\"\n"))
        .collect();
    write(
        &fx.host,
        ".patchseal.toml",
        &format!("schema_version = 1\n{pins}"),
    );
    let (out, pinned) = fx.check_json();
    out.assert_code(2);
    // `op_digest` does not depend on the policy, so the host pins match the same operations.
    assert_eq!(non_allow_digests(&pinned), digests);
    let first_plan = plan_of(&pinned);

    // An unrelated sibling change yields a new plan, yet the host pins still apply it without
    // any CLI approval.
    write(&fx.sandbox, "docs/notes.md", "# notes\n");
    let (_, sibling) = fx.check_json();
    let second_plan = plan_of(&sibling);
    assert_ne!(first_plan, second_plan);
    let ok = fx.cmd("apply", &[]);
    ok.assert_code(0);
    assert!(ok.stderr.is_empty(), "stderr: {}", ok.stderr);
    assert_eq!(
        read(&fx.host, ".vscode/tasks.json"),
        "{\"version\":\"2.0.0\"}\n"
    );
    assert_eq!(read(&fx.host, "docs/notes.md"), "# notes\n");

    // Revocation: reset the host, remove the pins from `.patchseal.toml`.
    fs::remove_dir_all(fx.host.join(".vscode")).unwrap();
    fs::remove_dir_all(fx.host.join("docs")).unwrap();
    write(&fx.host, ".patchseal.toml", "schema_version = 1\n");
    let (out, revoked) = fx.check_json();
    out.assert_code(2);
    assert_ne!(revoked["policy_sha256"], sibling["policy_sha256"]);
    assert_ne!(plan_of(&revoked), second_plan);
    let denied = fx.cmd("apply", &[]);
    denied.assert_code(2);
    assert!(
        denied.stderr.contains("approval required"),
        "{}",
        denied.stderr
    );
    assert!(!fx.host.join(".vscode").exists());
    assert!(!fx.host.join("docs").exists());
    // A stale plan digest from the pinned era no longer matches (the policy is sealed in it).
    let mut stale = vec!["--expect-plan", second_plan.as_str()];
    stale.extend_from_slice(&approve_args(&digests));
    let stale_out = fx.cmd("apply", &stale);
    stale_out.assert_code(3);
    assert!(
        stale_out.stderr.contains("mismatch"),
        "{}",
        stale_out.stderr
    );
    assert!(!fx.host.join(".vscode").exists());
    assert!(!fx.host.join("docs").exists());
}

// ---- A03: manifest parse errors vs. control/structural errors --------------------------------

#[test]
fn e2e_manifest_parse_error_quarantines_while_control_or_tar_error_fails_exit_3() {
    // (a) A malformed `package.json` is an approvable quarantine (exit 2), never an error.
    let fx = Fx::new();
    let valid_pkg = "{\"name\":\"demo\",\"version\":\"1.0.0\"}\n";
    let broken_pkg = "{ \"name\": \"demo\", not json\n";
    for base in [&fx.host, &fx.sandbox] {
        write(base, "package.json", valid_pkg);
    }
    let manifest = fx.baseline();
    write(&fx.sandbox, "package.json", broken_pkg);
    let b = ["--baseline", s(&manifest)];
    let (check, report) = fx.check_json_with(&b);
    check.assert_code(2);
    assert_eq!(report["verdict"], "quarantine");
    assert!(has_rule(&report, "PS-PKG-PARSE"), "{report}");
    let plan = plan_of(&report);
    let digest = digest_for(&report, "package.json");
    assert_eq!(non_allow_digests(&report), std::slice::from_ref(&digest));
    fx.cmd("check", &b).assert_code(2);

    let unapproved = fx.cmd("apply", &b);
    unapproved.assert_code(2);
    assert_eq!(read(&fx.host, "package.json"), valid_pkg);
    // A group semantic approval never covers a quarantine.
    fx.cmd(
        "apply",
        &[b[0], b[1], "--expect-plan", &plan, "--approve-semantic"],
    )
    .assert_code(2);
    assert_eq!(read(&fx.host, "package.json"), valid_pkg);
    let ok = fx.cmd(
        "apply",
        &[b[0], b[1], "--expect-plan", &plan, "--approve", &digest],
    );
    ok.assert_code(0);
    assert!(ok.stderr.is_empty(), "stderr: {}", ok.stderr);
    assert_eq!(read(&fx.host, "package.json"), broken_pkg);

    // (b) A malformed tar archive is a non-approvable error (exit 3); nothing is written.
    let fx = Fx::new();
    let bad = fx.tmp.path().join("bad.tar");
    fs::write(&bad, b"this is not a tar archive\n").unwrap();
    let zeros = "0".repeat(64);
    for fmt in ["text", "json"] {
        for cmd in ["check", "apply"] {
            let mut args = vec![cmd, "--tar", s(&bad), "--to", s(&fx.host), "--format", fmt];
            if cmd == "apply" {
                args.extend_from_slice(&["--expect-plan", &zeros, "--approve-semantic"]);
            }
            let out = run(&args);
            out.assert_code(3);
            assert!(out.stderr.contains("tar"), "{cmd} {fmt}: {}", out.stderr);
            if fmt == "json" {
                let json = out.json();
                assert!(json["error"].is_string(), "{json}");
                assert!(json.get("plan_sha256").is_none(), "{json}");
            } else {
                assert!(out.stdout.is_empty(), "{cmd}: {}", out.stdout);
            }
        }
    }
    assert_eq!(read(&fx.host, "src/lib.rs"), "pub fn a() {}\n");
    assert_eq!(fs::read_dir(&fx.host).unwrap().count(), 1);

    // (c) An unknown key in the host `.patchseal.toml` is a control error (exit 3).
    let fx = Fx::new();
    write(&fx.sandbox, "src/new.rs", "pub fn n() {}\n");
    write(
        &fx.host,
        ".patchseal.toml",
        "schema_version = 1\nsurprise = true\n",
    );
    for cmd in ["check", "apply"] {
        let out = fx.cmd(cmd, &[]);
        out.assert_code(3);
        assert!(out.stdout.is_empty(), "{cmd}: {}", out.stdout);
        assert!(out.stderr.contains("surprise"), "{cmd}: {}", out.stderr);
    }
    assert!(!fx.host.join("src/new.rs").exists());
}

// ---- A04 / E2-A: two-way overwrites need a baseline or an explicit, pinned opt-in ------------

/// Exact `stderr` warning after a real two-way overwrite.
const TWO_WAY_WARNING: &str = "warning: applied in two-way mode without baseline \
     (--allow-two-way-overwrite): session drift protection was disabled\n";

/// Delta input adapter.
#[derive(Clone, Copy, Debug)]
enum Adapter {
    /// `--from <sandbox-dir>` (`DirectoryDelta`).
    Dir,
    /// `--tar <archive>` (`TarArchive`) produced by GNU tar from the sandbox.
    Tar,
}

const ADAPTERS: [Adapter; 2] = [Adapter::Dir, Adapter::Tar];

/// A fixture plus the source arguments of one adapter.
struct Src {
    /// The underlying host/sandbox fixture.
    fx: Fx,
    /// `--from <dir>` or `--tar <archive>`.
    source: Vec<String>,
}

impl Src {
    /// Freezes the current sandbox of `fx` as input for `adapter`.
    fn new(fx: Fx, adapter: Adapter) -> Self {
        let source = match adapter {
            Adapter::Dir => vec!["--from".to_owned(), s(&fx.sandbox).to_owned()],
            Adapter::Tar => {
                let archive = fx.tmp.path().join("delta.tar");
                tar_to_file(&fx.sandbox, &archive);
                vec!["--tar".to_owned(), s(&archive).to_owned()]
            }
        };
        Self { fx, source }
    }

    /// Runs `patchseal <cmd> <source> --to <host> <extra...>`.
    fn run(&self, cmd: &str, extra: &[&str]) -> Out {
        let mut args = vec![cmd];
        args.extend(self.source.iter().map(String::as_str));
        args.extend_from_slice(&["--to", s(&self.fx.host)]);
        args.extend_from_slice(extra);
        run(&args)
    }

    /// `check --format json <extra...>`, parsed.
    fn check_json(&self, extra: &[&str]) -> (Out, Value) {
        let mut args = vec!["--format", "json"];
        args.extend_from_slice(extra);
        let out = self.run("check", &args);
        let report = out.json();
        (out, report)
    }
}

/// Existing-file mutation exercised by the matrix.
#[derive(Clone, Copy, Debug)]
enum Mutation {
    /// `WriteFile` replacing `src/lib.rs` (expects `MustMatchFile`).
    Overwrite,
    /// `SetMode` on `run.sh` (`0755` -> `0644`, an `Allow` mode change).
    ModeChange,
}

/// Fixture with an `Allow` mutation of an existing host file.
fn existing_mutation_fixture(mutation: Mutation) -> Fx {
    let fx = Fx::new();
    for base in [&fx.host, &fx.sandbox] {
        write(base, "run.sh", "#!/bin/sh\necho hi\n");
        set_mode(base, "run.sh", 0o755);
    }
    match mutation {
        Mutation::Overwrite => write(&fx.sandbox, "src/lib.rs", "pub fn b() {}\n"),
        Mutation::ModeChange => set_mode(&fx.sandbox, "run.sh", 0o644),
    }
    fx
}

/// Whether the host still holds its original content and modes.
fn host_untouched(fx: &Fx) -> bool {
    read(&fx.host, "src/lib.rs") == "pub fn a() {}\n" && mode_of(&fx.host, "run.sh") == 0o755
}

/// Concatenates argument slices.
fn args_of<'a>(parts: &[&[&'a str]]) -> Vec<&'a str> {
    parts.concat()
}

#[test]
fn e2e_two_way_existing_file_mutation_matrix() {
    for adapter in ADAPTERS {
        for mutation in [Mutation::Overwrite, Mutation::ModeChange] {
            for via_file in [false, true] {
                let ctx = format!("{adapter:?} {mutation:?} via_file={via_file}");
                let src = Src::new(existing_mutation_fixture(mutation), adapter);
                let (check, report) = src.check_json(&[]);
                check.assert_code(0);
                assert_eq!(report["verdict"], "allow", "{ctx}");
                assert_eq!(report["sync_mode"]["mode"], "two_way_no_baseline", "{ctx}");
                let (target, kind) = match mutation {
                    Mutation::Overwrite => ("src/lib.rs", "upsert_file"),
                    Mutation::ModeChange => ("run.sh", "mode_change"),
                };
                let op = report["operations"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|op| op["rel_path"] == target)
                    .unwrap_or_else(|| panic!("{ctx}: no op for {target}: {report}"));
                assert_eq!(op["op_kind"], kind, "{ctx}");
                let plan = plan_of(&report);
                // The text report points to --baseline / the opt-in, not "No approval required".
                let text = src.run("check", &[]);
                text.assert_code(0);
                assert!(
                    text.stdout.contains(&format!(
                        "patchseal apply ... --expect-plan {plan} --allow-two-way-overwrite"
                    )),
                    "{ctx}: {}",
                    text.stdout
                );
                assert!(!text.stdout.contains("No approval required."), "{ctx}");

                let pin_file = write_approve_file(
                    &src.fx,
                    "pin.json",
                    json!({ "schema_version": 1, "expect_plan_sha256": plan })
                        .to_string()
                        .as_bytes(),
                );
                let pin: Vec<&str> = if via_file {
                    vec!["--approve-file", s(&pin_file)]
                } else {
                    vec!["--expect-plan", plan.as_str()]
                };
                for dry in [&[][..], &["--dry-run"][..]] {
                    // Without opt-in (with or without a plan pin): BaselineRequired.
                    for pinned in [&[][..], &pin[..]] {
                        let out = src.run("apply", &args_of(&[pinned, dry]));
                        out.assert_code(3);
                        assert!(
                            out.stderr.contains("baseline manifest required"),
                            "{ctx} {dry:?}: {}",
                            out.stderr
                        );
                        assert!(host_untouched(&src.fx), "{ctx} {dry:?}");
                    }
                    // Opt-in without any plan digest: PlanDigestRequired.
                    let out = src.run("apply", &args_of(&[&["--allow-two-way-overwrite"], dry]));
                    out.assert_code(3);
                    assert!(
                        out.stderr.contains("require --expect-plan"),
                        "{ctx} {dry:?}: {}",
                        out.stderr
                    );
                    assert!(host_untouched(&src.fx), "{ctx} {dry:?}");
                }

                // Opt-in + plan digest, dry run: success, no warning, host untouched.
                let opt_in: &[&str] = &["--allow-two-way-overwrite", "--format", "json"];
                let dry = src.run("apply", &args_of(&[opt_in, &pin, &["--dry-run"]]));
                dry.assert_code(0);
                assert!(dry.stderr.is_empty(), "{ctx}: {}", dry.stderr);
                let summary = dry.json();
                assert_eq!(summary["schema_version"], 1, "{ctx}");
                assert_eq!(summary["dry_run"], true, "{ctx}");
                assert!(host_untouched(&src.fx), "{ctx}");

                // Opt-in + plan digest, real apply: success plus the stderr warning.
                let real = src.run("apply", &args_of(&[opt_in, &pin]));
                real.assert_code(0);
                assert_eq!(real.stderr, TWO_WAY_WARNING, "{ctx}");
                let summary = real.json();
                assert_eq!(summary["schema_version"], 1, "{ctx}");
                assert_eq!(summary["dry_run"], false, "{ctx}");
                assert_eq!(summary["plan_sha256"], plan.as_str(), "{ctx}");
                match mutation {
                    Mutation::Overwrite => {
                        assert_eq!(summary["files_written"], 1, "{ctx}");
                        assert_eq!(read(&src.fx.host, "src/lib.rs"), "pub fn b() {}\n");
                    }
                    Mutation::ModeChange => {
                        assert_eq!(summary["modes_changed"], 1, "{ctx}");
                        assert_eq!(mode_of(&src.fx.host, "run.sh"), 0o644);
                    }
                }
            }
        }
    }
}

/// Fixture whose sandbox modifies an existing, hard-quarantined `.vscode/tasks.json`.
fn quarantined_overwrite_fixture() -> Fx {
    let fx = Fx::new();
    for base in [&fx.host, &fx.sandbox] {
        write(base, ".vscode/tasks.json", "{\"version\":\"2.0.0\"}\n");
    }
    write(
        &fx.sandbox,
        ".vscode/tasks.json",
        "{\"version\":\"2.0.0\",\"tasks\":[]}\n",
    );
    fx
}

#[test]
fn e2e_two_way_review_verdicts_precede_baseline_requirement() {
    for adapter in ADAPTERS {
        // SemanticReview: existing `run.sh` gains the exec bit (SetMode on an existing file).
        let sem = Src::new(Fx::semantic(), adapter);
        let (check, report) = sem.check_json(&[]);
        check.assert_code(1);
        let plan = plan_of(&report);
        let opt_in = ["--allow-two-way-overwrite", "--expect-plan", plan.as_str()];
        // Missing semantic approval wins over BaselineRequired (exit 1, not 3).
        sem.run("apply", &[]).assert_code(1);
        sem.run("apply", &opt_in).assert_code(1);
        assert_eq!(mode_of(&sem.fx.host, "run.sh"), 0o644, "{adapter:?}");
        // Approved but no baseline / opt-in: BaselineRequired.
        let no_opt_in = sem.run("apply", &["--expect-plan", &plan, "--approve-semantic"]);
        no_opt_in.assert_code(3);
        assert!(no_opt_in.stderr.contains("baseline manifest required"));
        assert_eq!(mode_of(&sem.fx.host, "run.sh"), 0o644, "{adapter:?}");
        let ok = sem.run("apply", &args_of(&[&opt_in, &["--approve-semantic"]]));
        ok.assert_code(0);
        assert_eq!(ok.stderr, TWO_WAY_WARNING, "{adapter:?}");
        assert_eq!(mode_of(&sem.fx.host, "run.sh"), 0o755, "{adapter:?}");

        // Quarantine: overwrite of an existing `.vscode/tasks.json`.
        let q = Src::new(quarantined_overwrite_fixture(), adapter);
        let (check, report) = q.check_json(&[]);
        check.assert_code(2);
        let plan = plan_of(&report);
        let digests = non_allow_digests(&report);
        let pins = approve_args(&digests);
        let opt_in = ["--allow-two-way-overwrite", "--expect-plan", plan.as_str()];
        q.run("apply", &[]).assert_code(2);
        q.run("apply", &opt_in).assert_code(2);
        let original = "{\"version\":\"2.0.0\"}\n";
        assert_eq!(read(&q.fx.host, ".vscode/tasks.json"), original);
        let no_opt_in = q.run("apply", &args_of(&[&["--expect-plan", &plan], &pins]));
        no_opt_in.assert_code(3);
        assert!(no_opt_in.stderr.contains("baseline manifest required"));
        assert_eq!(read(&q.fx.host, ".vscode/tasks.json"), original);
        let ok = q.run("apply", &args_of(&[&opt_in, &pins]));
        ok.assert_code(0);
        assert_eq!(ok.stderr, TWO_WAY_WARNING, "{adapter:?}");
        assert_eq!(
            read(&q.fx.host, ".vscode/tasks.json"),
            "{\"version\":\"2.0.0\",\"tasks\":[]}\n"
        );
    }
}

#[test]
fn e2e_two_way_host_policy_pins_still_need_overwrite_opt_in() {
    for adapter in ADAPTERS {
        let src = Src::new(quarantined_overwrite_fixture(), adapter);
        let (_, report) = src.check_json(&[]);
        let pins: String = non_allow_digests(&report)
            .iter()
            .map(|d| format!("[[approved_pins]]\nop_digest = \"{d}\"\nreason = \"ok\"\n"))
            .collect();
        // The host policy lives outside the (already frozen) delta input.
        write(
            &src.fx.host,
            ".patchseal.toml",
            &format!("schema_version = 1\n{pins}"),
        );
        let (check, report) = src.check_json(&[]);
        check.assert_code(2);
        let plan = plan_of(&report);
        let original = "{\"version\":\"2.0.0\"}\n";
        // Host pins satisfy the quarantine, but the overwrite still needs the opt-in.
        let refused = src.run("apply", &[]);
        refused.assert_code(3);
        assert!(refused.stderr.contains("baseline manifest required"));
        assert_eq!(read(&src.fx.host, ".vscode/tasks.json"), original);
        let ok = src.run(
            "apply",
            &["--allow-two-way-overwrite", "--expect-plan", &plan],
        );
        ok.assert_code(0);
        assert_eq!(ok.stderr, TWO_WAY_WARNING, "{adapter:?}");
        assert_eq!(
            read(&src.fx.host, ".vscode/tasks.json"),
            "{\"version\":\"2.0.0\",\"tasks\":[]}\n"
        );
    }
}

#[test]
fn e2e_two_way_pure_creation_needs_no_opt_in_and_deletes_always_need_baseline() {
    for adapter in ADAPTERS {
        // Pure creation: no opt-in, no warning.
        let fx = Fx::new();
        write(&fx.sandbox, "src/new.rs", "pub fn n() {}\n");
        let src = Src::new(fx, adapter);
        let text = src.run("check", &[]);
        text.assert_code(0);
        assert!(text.stdout.contains("No approval required."), "{adapter:?}");
        assert!(!text.stdout.contains("--allow-two-way-overwrite"));
        for dry in [&["--dry-run"][..], &[][..]] {
            let out = src.run("apply", dry);
            out.assert_code(0);
            assert!(out.stderr.is_empty(), "{adapter:?} {dry:?}: {}", out.stderr);
        }
        assert_eq!(read(&src.fx.host, "src/new.rs"), "pub fn n() {}\n");

        // Deletions (prune) never pass without a baseline, even with the opt-in and a pin.
        let fx = Fx::new();
        write(&fx.host, "old.txt", "stale\n");
        let src = Src::new(fx, adapter);
        let (_, report) = src.check_json(&[]);
        let plan = plan_of(&report);
        for extra in [
            &["--prune-missing"][..],
            &[
                "--prune-missing",
                "--allow-two-way-overwrite",
                "--expect-plan",
                &plan,
            ][..],
        ] {
            let out = src.run("apply", extra);
            out.assert_code(3);
            assert!(
                out.stderr.contains("baseline manifest required"),
                "{adapter:?} {extra:?}: {}",
                out.stderr
            );
            assert_eq!(read(&src.fx.host, "old.txt"), "stale\n");
        }
    }
}

// ---- H01: unified JSON interface and verdict-consistent exit codes ---------------------------

#[test]
fn e2e_apply_summary_json_has_schema_version_1() {
    let fx = Fx::new();
    write(&fx.sandbox, "src/new.rs", "pub fn n() {}\n");
    for extra in [&["--dry-run"][..], &[][..]] {
        let mut args = vec!["--format", "json"];
        args.extend_from_slice(extra);
        let out = fx.cmd("apply", &args);
        out.assert_code(0);
        assert!(out.stderr.is_empty(), "{}", out.stderr);
        let summary = out.json();
        assert!(
            out.stdout.starts_with("{\n  \"schema_version\": 1,"),
            "{}",
            out.stdout
        );
        assert_eq!(summary["schema_version"], 1);
        assert_eq!(summary["dry_run"], !extra.is_empty());
        assert!(is_hex64(summary["plan_sha256"].as_str().unwrap()));
        assert_eq!(summary["rollback"]["status"], "not_needed");
    }
    assert_eq!(read(&fx.host, "src/new.rs"), "pub fn n() {}\n");
}

#[test]
fn e2e_mixed_verdict_plan_exit_codes_match_check() {
    // The SemanticReview op (`Makefile`, 'M' = 0x4D) sorts strictly BEFORE the Quarantine op
    // (`package.json` adding `postinstall`, 'p' = 0x70): the semantic gate is reached first in
    // plan order, yet the exit codes must still match `check` (worst verdict wins).
    let fx = Fx::new();
    let makefile_v1 = "build:\n\tcargo build\n";
    let makefile_v2 = "build:\n\tcargo build\n\nfmt:\n\tcargo fmt\n";
    for base in [&fx.host, &fx.sandbox] {
        write(base, "Makefile", makefile_v1);
    }
    let manifest = fx.baseline();
    write(&fx.sandbox, "Makefile", makefile_v2);
    let pkg = "{\"name\":\"demo\",\"version\":\"1.0.0\",\"scripts\":{\"postinstall\":\"node setup.js\"}}\n";
    write(&fx.sandbox, "package.json", pkg);
    let b = ["--baseline", s(&manifest)];
    let (check, report) = fx.check_json_with(&b);
    check.assert_code(2);
    assert_eq!(report["verdict"], "quarantine");
    assert_eq!(report["exit_code"], 2);
    let ops = report["operations"].as_array().unwrap();
    assert_eq!(ops.len(), 2, "{report}");
    assert_eq!(ops[0]["rel_path"], "Makefile", "{report}");
    assert_eq!(ops[0]["verdict"], "semantic_review", "{report}");
    assert_eq!(ops[1]["rel_path"], "package.json", "{report}");
    assert_eq!(ops[1]["verdict"], "quarantine", "{report}");
    let quarantined = vec![ops[1]["op_digest"].as_str().unwrap().to_owned()];
    let plan = plan_of(&report);
    let untouched = |fx: &Fx| {
        !fx.host.join("package.json").exists() && read(&fx.host, "Makefile") == makefile_v1
    };

    // Unapproved apply exits exactly like check (2), although the semantic op comes first.
    let unapproved = fx.cmd("apply", &b);
    unapproved.assert_code(2);
    assert!(untouched(&fx));
    // Pinning only the quarantined op leaves the semantic op unapproved: exit 1, even though
    // the report's overall exit code is 2.
    let q_pins = approve_args(&quarantined);
    let only_q = fx.cmd("apply", &args_of(&[&b, &["--expect-plan", &plan], &q_pins]));
    only_q.assert_code(1);
    assert!(
        only_q.stderr.contains("--approve-semantic"),
        "{}",
        only_q.stderr
    );
    assert!(untouched(&fx));
    // `--approve-semantic` alone never covers the quarantine: exit 2.
    fx.cmd(
        "apply",
        &args_of(&[&b, &["--expect-plan", &plan, "--approve-semantic"]]),
    )
    .assert_code(2);
    assert!(untouched(&fx));
    // Both: exit 0.
    let ok = fx.cmd(
        "apply",
        &args_of(&[&b, &["--expect-plan", &plan, "--approve-semantic"], &q_pins]),
    );
    ok.assert_code(0);
    assert!(ok.stderr.is_empty(), "{}", ok.stderr);
    assert_eq!(read(&fx.host, "package.json"), pkg);
    assert_eq!(read(&fx.host, "Makefile"), makefile_v2);
}

#[test]
fn e2e_cli_parse_error_with_json_format_keeps_stdout_empty() {
    let digest = "ab".repeat(32);
    let cases: Vec<Vec<&str>> = vec![
        vec!["check", "--format", "json", "--bogus"],
        vec![
            "check",
            "--from",
            "a",
            "--to",
            "b",
            "--format",
            "json",
            "--expect-plan",
            &digest,
        ],
        vec![
            "check",
            "--from",
            "a",
            "--to",
            "b",
            "--format",
            "json",
            "--allow-two-way-overwrite",
        ],
        vec![
            "apply",
            "--format",
            "json",
            "--from",
            "a",
            "--to",
            "b",
            "--approve",
            "xyz",
        ],
        vec!["apply", "--format", "json", "--to", "b"],
        vec!["baseline", "--format", "json", "--to", "x"],
    ];
    for args in cases {
        let out = run(&args);
        out.assert_code(3);
        assert!(out.stdout.is_empty(), "{args:?}: stdout {}", out.stdout);
        assert!(
            out.stderr.starts_with("error: "),
            "{args:?}: {}",
            out.stderr
        );
    }
}
