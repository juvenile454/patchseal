#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Synthetic benign developer-workflow corpus and false-positive regression suite.
//!
//! Every fixture below models an ordinary, harmless developer change (source edits, dependency
//! SemVer bumps, docs, assets, Unicode names, dotfiles, ...) and is pushed end-to-end through
//! `from_directory_delta` + `evaluate()` with the default host policy. The contract for each of
//! them is **0% false positives**: `Verdict::Allow`, exit code `0`, and a sealed `ApplyPlan`.
//!
//! Each fixture is evaluated in several adapter modes:
//!
//! - two-way quickstart (`SyncMode::TwoWayNoBaseline`),
//! - three-way sync with a pre-session `BaselineManifest` and delete detection,
//! - (feature `tar`) a real GNU `tar -cf - -C <sandbox> .` archive through `TarArchive`.
//!
//! Fixtures that delete files or directories start from a synced host/sandbox pair, capture the
//! `BaselineManifest`, remove the entries from the sandbox and are evaluated only in the modes
//! that can express deletions: three-way with `detect_deletes: true` and GNU `tar` with
//! `prune_missing_as_deletes: true`. Every fixture must also produce at least one operation, so
//! none of them can pass vacuously.
//!
//! Separate sharpness tests prove the gate was not weakened to reach 0% false positives:
//! genuine gray-zone files (`Makefile`, `.gitignore`, a new `build.rs`, a new dependency) are
//! still escalated to `SemanticReview`, and a `.vscode/tasks.json` edit is still quarantined.

mod common;

use std::collections::BTreeSet;
use std::fs;

use common::WorkspacePair;
use patchseal_core::{
    BaselineManifest, DirDeltaOptions, Limits, Policy, Report, Severity, TransferScope, Verdict,
};

/// Minimum number of distinct benign fixtures the corpus must contain.
const MIN_FIXTURES: usize = 130;

// ---------------------------------------------------------------------------------------------
// Fixture model
// ---------------------------------------------------------------------------------------------

/// One file written into a workspace directory.
#[derive(Clone)]
struct Entry {
    path: &'static str,
    bytes: Vec<u8>,
    mode: u32,
}

/// A synthetic benign developer workflow: a synced start state plus the sandbox-side change.
#[derive(Clone)]
struct Fixture {
    /// Unique fixture name (used in failure messages and the distinctness check).
    name: &'static str,
    /// Files present identically in host and sandbox at session start.
    base: Vec<Entry>,
    /// Files present only on the host at session start (e.g. the main repo `.git/HEAD`).
    host_extra: Vec<Entry>,
    /// Host-side edits made *after* the baseline was captured (three-way mode only).
    host_late: Vec<Entry>,
    /// Sandbox-side writes (modifications of base files or brand-new files).
    edits: Vec<Entry>,
    /// Empty directories created in the sandbox.
    dirs: Vec<&'static str>,
    /// Empty directories present identically in host and sandbox at session start.
    base_dirs: Vec<&'static str>,
    /// Files deleted in the sandbox after the baseline was captured. A path that is not listed in
    /// `base` is first written to both host and sandbox with placeholder content.
    remove: Vec<&'static str>,
    /// Directories deleted in the sandbox after the baseline was captured (after `remove`).
    remove_dirs: Vec<&'static str>,
    /// Hard links `(existing, new)` created inside the sandbox.
    links: Vec<(&'static str, &'static str)>,
    /// Path prefixes that must not appear in any operation (excluded or untouched paths).
    absent: Vec<&'static str>,
    /// Treat a verified top-level `.git` worktree file as the expected boundary.
    worktree: bool,
    /// Evaluate through a real GNU tar archive only (instead of the directory adapters).
    tar_only: bool,
    /// Never run the extra tar pass for this fixture (hardlinks, worktree files, ...).
    skip_tar: bool,
}

impl Fixture {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            base: Vec::new(),
            host_extra: Vec::new(),
            host_late: Vec::new(),
            edits: Vec::new(),
            dirs: Vec::new(),
            base_dirs: Vec::new(),
            remove: Vec::new(),
            remove_dirs: Vec::new(),
            links: Vec::new(),
            absent: Vec::new(),
            worktree: false,
            tar_only: false,
            skip_tar: false,
        }
    }

    fn put(list: &mut Vec<Entry>, path: &'static str, bytes: &[u8], mode: u32) {
        list.retain(|e| e.path != path);
        list.push(Entry {
            path,
            bytes: bytes.to_vec(),
            mode,
        });
    }

    fn base(mut self, path: &'static str, bytes: impl AsRef<[u8]>) -> Self {
        Self::put(&mut self.base, path, bytes.as_ref(), 0o644);
        self
    }

    fn base_mode(mut self, path: &'static str, bytes: impl AsRef<[u8]>, mode: u32) -> Self {
        Self::put(&mut self.base, path, bytes.as_ref(), mode);
        self
    }

    fn host_extra(mut self, path: &'static str, bytes: impl AsRef<[u8]>) -> Self {
        Self::put(&mut self.host_extra, path, bytes.as_ref(), 0o644);
        self
    }

    fn host_late(mut self, path: &'static str, bytes: impl AsRef<[u8]>) -> Self {
        Self::put(&mut self.host_late, path, bytes.as_ref(), 0o644);
        self
    }

    fn edit(mut self, path: &'static str, bytes: impl AsRef<[u8]>) -> Self {
        Self::put(&mut self.edits, path, bytes.as_ref(), 0o644);
        self
    }

    fn edit_mode(mut self, path: &'static str, bytes: impl AsRef<[u8]>, mode: u32) -> Self {
        Self::put(&mut self.edits, path, bytes.as_ref(), mode);
        self
    }

    fn dir(mut self, path: &'static str) -> Self {
        self.dirs.push(path);
        self
    }

    fn base_dir(mut self, path: &'static str) -> Self {
        self.base_dirs.push(path);
        self
    }

    fn remove(mut self, path: &'static str) -> Self {
        self.remove.push(path);
        self
    }

    fn remove_dir(mut self, path: &'static str) -> Self {
        self.remove_dirs.push(path);
        self
    }

    fn link(mut self, existing: &'static str, new: &'static str) -> Self {
        self.links.push((existing, new));
        self.skip_tar = true;
        self
    }

    fn absent(mut self, prefix: &'static str) -> Self {
        self.absent.push(prefix);
        self
    }

    fn worktree(mut self) -> Self {
        self.worktree = true;
        self.skip_tar = true;
        self
    }

    fn tar_only(mut self) -> Self {
        self.tar_only = true;
        self
    }

    fn scope(&self) -> TransferScope {
        TransferScope {
            worktree_mode: self.worktree,
            ..TransferScope::default()
        }
    }

    /// Returns `true` if `path` lies at or below a path that must produce no operation.
    fn is_absent(&self, path: &str) -> bool {
        self.absent
            .iter()
            .any(|p| path == *p || path.starts_with(&format!("{p}/")))
    }

    /// Returns `true` if the fixture deletes anything (needs a baseline and delete detection).
    fn has_deletions(&self) -> bool {
        !self.remove.is_empty() || !self.remove_dirs.is_empty()
    }

    /// Paths whose sandbox image differs from the synced start state (an operation is expected).
    fn expected_op_paths(&self) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = self
            .edits
            .iter()
            .filter(|e| e.path != ".git")
            .filter(|e| !self.is_absent(e.path))
            .filter(|e| {
                self.base
                    .iter()
                    .find(|b| b.path == e.path)
                    .is_none_or(|b| b.bytes != e.bytes || b.mode != e.mode)
            })
            .map(|e| e.path)
            .collect();
        out.extend(self.dirs.iter().copied());
        out.extend(self.remove.iter().copied());
        out.extend(self.remove_dirs.iter().copied());
        out
    }
}

/// Fixture that modifies `path` from `old` to `new`.
fn modify(name: &'static str, path: &'static str, old: &str, new: &str) -> Fixture {
    Fixture::new(name).base(path, old).edit(path, new)
}

/// Fixture that creates a brand-new file `path` in the sandbox.
fn create(name: &'static str, path: &'static str, bytes: impl AsRef<[u8]>) -> Fixture {
    Fixture::new(name).edit(path, bytes)
}

// ---------------------------------------------------------------------------------------------
// Evaluation harness
// ---------------------------------------------------------------------------------------------

/// Adapter mode a fixture is evaluated in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    TwoWay,
    ThreeWay,
    Tar,
}

fn modes_for(fx: &Fixture) -> Vec<Mode> {
    let mut modes = Vec::new();
    if !fx.tar_only {
        // Deletions cannot be detected without a baseline, so two-way mode is skipped for them.
        if !fx.has_deletions() {
            modes.push(Mode::TwoWay);
        }
        modes.push(Mode::ThreeWay);
    }
    if cfg!(feature = "tar") && !fx.skip_tar {
        modes.push(Mode::Tar);
    } else if fx.tar_only {
        // Without the `tar` feature the dedicated tar fixture degrades to the two-way adapter.
        modes.push(Mode::TwoWay);
    }
    modes
}

/// Builds host + sandbox for `fx` and evaluates the delta in `mode`.
fn evaluate_fixture(fx: &Fixture, mode: Mode) -> Report {
    let ws = WorkspacePair::new();
    let policy = Policy::default();
    let limits: &Limits = &policy.limits;
    let scope = fx.scope();

    for e in &fx.base {
        ws.write_both(e.path, &e.bytes, e.mode);
    }
    for path in &fx.remove {
        if !fx.base.iter().any(|e| e.path == *path) {
            ws.write_both(path, b"removable file\n", 0o644);
        }
    }
    for d in fx.base_dirs.iter().chain(&fx.remove_dirs) {
        fs::create_dir_all(ws.host.join(d)).expect("create host dir");
        fs::create_dir_all(ws.sandbox.join(d)).expect("create sandbox dir");
    }
    for e in &fx.host_extra {
        ws.write_host_file(e.path, &e.bytes, e.mode);
    }
    let needs_baseline = mode == Mode::ThreeWay || (mode == Mode::Tar && fx.has_deletions());
    let baseline = needs_baseline.then(|| ws.capture_baseline(scope.clone(), limits));
    if mode == Mode::ThreeWay {
        for e in &fx.host_late {
            ws.write_host_file(e.path, &e.bytes, e.mode);
        }
    }
    for e in &fx.edits {
        ws.write_sandbox_file(e.path, &e.bytes, e.mode);
    }
    for d in &fx.dirs {
        fs::create_dir_all(ws.sandbox.join(d)).expect("create sandbox dir");
    }
    for path in &fx.remove {
        fs::remove_file(ws.sandbox.join(path)).expect("remove sandbox file");
    }
    let mut remove_dirs = fx.remove_dirs.clone();
    remove_dirs.sort_by_key(|d| std::cmp::Reverse(d.len()));
    for d in remove_dirs {
        fs::remove_dir(ws.sandbox.join(d)).expect("remove sandbox dir");
    }
    for (existing, new) in &fx.links {
        let dst = ws.sandbox.join(new);
        fs::create_dir_all(dst.parent().expect("link parent")).expect("create link parent");
        fs::hard_link(ws.sandbox.join(existing), dst).expect("create hard link");
    }

    match mode {
        Mode::TwoWay | Mode::ThreeWay => {
            let opts = DirDeltaOptions {
                scope,
                detect_deletes: mode == Mode::ThreeWay,
            };
            ws.eval_dir_delta(baseline.as_ref(), &opts, &policy)
                .unwrap_or_else(|e| panic!("[{}/{mode:?}] adapter error: {e}", fx.name))
        }
        Mode::Tar => evaluate_via_tar(fx, &ws, &policy, scope, baseline.as_ref()),
    }
}

#[cfg(feature = "tar")]
fn evaluate_via_tar(
    fx: &Fixture,
    ws: &WorkspacePair,
    policy: &Policy,
    scope: TransferScope,
    baseline: Option<&BaselineManifest>,
) -> Report {
    use patchseal_core::{TarDeltaOptions, evaluate, from_tar_archive};

    let out = std::process::Command::new("tar")
        .env_remove("TAR_OPTIONS")
        .arg("-cf")
        .arg("-")
        .arg("-C")
        .arg(&ws.sandbox)
        .arg(".")
        .output()
        .expect("spawn GNU tar");
    assert!(out.status.success(), "[{}] tar -cf - failed", fx.name);
    let snap = ws.host_snapshot(policy.limits.clone());
    let opts = TarDeltaOptions {
        scope,
        prune_missing_as_deletes: fx.has_deletions(),
    };
    let cs = from_tar_archive(&out.stdout[..], &snap, baseline, &opts, &policy.limits)
        .unwrap_or_else(|e| panic!("[{}/Tar] adapter error: {e}", fx.name));
    evaluate(&cs, &snap, policy)
}

#[cfg(not(feature = "tar"))]
fn evaluate_via_tar(
    _fx: &Fixture,
    _ws: &WorkspacePair,
    _policy: &Policy,
    _scope: TransferScope,
    _baseline: Option<&BaselineManifest>,
) -> Report {
    unreachable!("tar mode is only scheduled when the `tar` feature is enabled")
}

/// Checks the zero-false-positive contract for one evaluated fixture; returns problems found.
fn check_report(fx: &Fixture, mode: Mode, report: &Report) -> Vec<String> {
    let mut problems = Vec::new();
    let tag = format!("[{}/{mode:?}]", fx.name);
    if report.verdict != Verdict::Allow {
        let findings: Vec<String> = report
            .operations
            .iter()
            .flat_map(|op| op.findings.iter())
            .chain(report.findings.iter())
            .map(|f| {
                format!(
                    "{}@{}:{:?}:{}",
                    f.rule_id, f.rel_path, f.severity, f.message
                )
            })
            .collect();
        problems.push(format!(
            "{tag} FALSE POSITIVE verdict={:?} findings={findings:?}",
            report.verdict
        ));
    }
    if report.verdict.exit_code() != 0 {
        problems.push(format!(
            "{tag} exit code {} != 0",
            report.verdict.exit_code()
        ));
    }
    if report.plan().is_none() {
        problems.push(format!("{tag} no sealed ApplyPlan emitted"));
    }
    if report.findings_truncated {
        problems.push(format!("{tag} findings truncated"));
    }
    let op_paths: BTreeSet<&str> = report
        .operations
        .iter()
        .map(|op| op.rel_path.as_str())
        .collect();
    // The fixture must not be vacuous: every intended change surfaces as an operation.
    if report.operations.is_empty() {
        problems.push(format!(
            "{tag} vacuous pass: the report contains no operations"
        ));
    }
    if fx.expected_op_paths().is_empty() {
        problems.push(format!("{tag} fixture declares no mutation"));
    }
    for path in fx.expected_op_paths() {
        if !op_paths.contains(path) {
            problems.push(format!(
                "{tag} expected an operation for '{path}', got {op_paths:?}"
            ));
        }
    }
    for prefix in &fx.absent {
        let dir_prefix = format!("{prefix}/");
        if op_paths
            .iter()
            .any(|p| *p == *prefix || p.starts_with(&dir_prefix))
        {
            problems.push(format!(
                "{tag} path '{prefix}' must produce no operation, got {op_paths:?}"
            ));
        }
    }
    problems
}

/// Runs every fixture in every applicable mode and returns `(fixtures_verified, problems)`.
fn run_fixtures(fixtures: &[Fixture]) -> (usize, Vec<String>) {
    let mut problems = Vec::new();
    for fx in fixtures {
        for mode in modes_for(fx) {
            let report = evaluate_fixture(fx, mode);
            problems.extend(check_report(fx, mode, &report));
        }
    }
    (fixtures.len(), problems)
}

fn assert_category(fixtures: Vec<Fixture>, minimum: usize) {
    assert!(
        fixtures.len() >= minimum,
        "category has {} fixtures, expected at least {minimum}",
        fixtures.len()
    );
    let (_, problems) = run_fixtures(&fixtures);
    assert!(
        problems.is_empty(),
        "benign corpus problems:\n{}",
        problems.join("\n")
    );
}

// ---------------------------------------------------------------------------------------------
// Shared host manifests
// ---------------------------------------------------------------------------------------------

const CARGO_TOML: &str = r#"[package]
name = "demo"
version = "0.1.0"
edition = "2021"
description = "Demo crate"
license = "MIT"
readme = "README.md"
keywords = ["demo"]

[dependencies]
serde = "1.0.195"
tokio = { version = "1.35", features = ["full"] }
anyhow = { version = "1.0", features = ["std"] }
"#;

const LIB_RS: &str = "//! Demo crate.\n\npub fn add(a: u64, b: u64) -> u64 {\n    a + b\n}\n";

const PACKAGE_JSON: &str = r#"{
  "name": "demo",
  "version": "1.0.0",
  "description": "Demo project",
  "license": "MIT",
  "scripts": {
    "test": "node --test"
  },
  "dependencies": {
    "left-pad": "^1.3.0"
  },
  "devDependencies": {
    "typescript": "^5.3.0"
  }
}
"#;

const PYPROJECT_TOML: &str = r#"[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[project]
name = "pkg"
version = "0.1.0"
description = "Demo package"
readme = "README.md"
keywords = ["demo"]
requires-python = ">=3.9"
dependencies = ["requests>=2.31"]

[project.optional-dependencies]
dev = ["pytest>=7.4"]
"#;

/// A syntactically valid fake SHA-512 SRI string (`sha512-` + 86 base64 chars + `==`).
fn fake_sri(fill: char) -> String {
    let body: String = std::iter::repeat_n(fill, 85).collect();
    format!("sha512-{body}Q==")
}

fn package_lock(version: &str, sri: &str) -> String {
    format!(
        r#"{{
  "name": "demo",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {{
    "": {{
      "name": "demo",
      "version": "1.0.0",
      "dependencies": {{
        "left-pad": "^1.3.0",
        "@scope/pkg": "^2.0.0"
      }}
    }},
    "node_modules/@scope/pkg": {{
      "version": "{version}",
      "resolved": "https://registry.npmjs.org/@scope/pkg/-/pkg-{version}.tgz",
      "integrity": "{sri}"
    }},
    "node_modules/left-pad": {{
      "version": "1.3.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
      "integrity": "{}"
    }}
  }}
}}
"#,
        fake_sri('B')
    )
}

fn package_lock_left_pad(version: &str, sri: &str) -> String {
    format!(
        r#"{{
  "name": "demo",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {{
    "": {{
      "name": "demo",
      "version": "1.0.0",
      "dependencies": {{
        "left-pad": "^1.3.0"
      }}
    }},
    "node_modules/left-pad": {{
      "version": "{version}",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-{version}.tgz",
      "integrity": "{sri}"
    }}
  }}
}}
"#
    )
}

fn cargo_lock(source: &str, version: &str, checksum_fill: char) -> String {
    let checksum: String = std::iter::repeat_n(checksum_fill, 64).collect();
    format!(
        r#"# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 4

[[package]]
name = "demo"
version = "0.1.0"
dependencies = [
 "serde",
]

[[package]]
name = "serde"
version = "{version}"
source = "{source}"
checksum = "{checksum}"
"#
    )
}

const CRATES_IO_INDEX: &str = "registry+https://github.com/rust-lang/crates.io-index";
const CRATES_IO_SPARSE: &str = "sparse+https://index.crates.io/";

// ---------------------------------------------------------------------------------------------
// Category 1 — Rust projects
// ---------------------------------------------------------------------------------------------

fn rust_fixtures() -> Vec<Fixture> {
    let rust = |name: &'static str| Fixture::new(name).base("Cargo.toml", CARGO_TOML);
    vec![
        rust("rust/src-lib-rs").base("src/lib.rs", LIB_RS).edit(
            "src/lib.rs",
            format!("{LIB_RS}\npub fn sub(a: u64, b: u64) -> u64 {{\n    a - b\n}}\n"),
        ),
        rust("rust/src-main-rs")
            .base("src/main.rs", "fn main() {\n    println!(\"hello\");\n}\n")
            .edit(
                "src/main.rs",
                "fn main() {\n    println!(\"hello, world\");\n}\n",
            ),
        rust("rust/src-mod-rs")
            .base("src/util/mod.rs", "pub mod fmt;\n")
            .edit("src/util/mod.rs", "pub mod fmt;\npub mod io;\n"),
        // A `build.rs` below `src/` is an ordinary module, not a Cargo build script (only the crate
        // root one is).
        rust("rust/src-build-rs-not-crate-root").edit(
            "src/build.rs",
            "pub fn helper() -> &'static str {\n    \"not a cargo build script\"\n}\n",
        ),
        rust("rust/src-cli-build-rs").edit(
            "src/cli/build.rs",
            "pub fn build_command() -> &'static str {\n    \"build\"\n}\n",
        ),
        rust("rust/tests-integration-rs").edit(
            "tests/integration.rs",
            "#[test]\nfn adds() {\n    assert_eq!(1 + 1, 2);\n}\n",
        ),
        rust("rust/benches-perf-rs").edit(
            "benches/perf.rs",
            "fn main() {\n    let v: Vec<u64> = (0..1000).collect();\n    println!(\"{}\", v.len());\n}\n",
        ),
        rust("rust/examples-demo-rs").edit(
            "examples/demo.rs",
            "fn main() {\n    println!(\"demo\");\n}\n",
        ),
        modify(
            "rust/cargo-toml-package-version-bump",
            "Cargo.toml",
            CARGO_TOML,
            &CARGO_TOML.replace("version = \"0.1.0\"", "version = \"0.2.0\""),
        ),
        modify(
            "rust/cargo-toml-serde-semver-bump",
            "Cargo.toml",
            CARGO_TOML,
            &CARGO_TOML.replace("serde = \"1.0.195\"", "serde = \"1.0.203\""),
        ),
        modify(
            "rust/cargo-toml-tokio-inline-table-bump",
            "Cargo.toml",
            CARGO_TOML,
            &CARGO_TOML.replace(
                "tokio = { version = \"1.35\", features = [\"full\"] }",
                "tokio = { version = \"1.36\", features = [\"full\"] }",
            ),
        ),
        modify(
            "rust/cargo-toml-inline-table-std-1.0-to-1.1",
            "Cargo.toml",
            CARGO_TOML,
            &CARGO_TOML.replace(
                "anyhow = { version = \"1.0\", features = [\"std\"] }",
                "anyhow = { version = \"1.1\", features = [\"std\"] }",
            ),
        ),
        modify(
            "rust/cargo-toml-metadata-update",
            "Cargo.toml",
            CARGO_TOML,
            &CARGO_TOML
                .replace(
                    "description = \"Demo crate\"",
                    "description = \"A better demo crate\"",
                )
                .replace("license = \"MIT\"", "license = \"MIT OR Apache-2.0\"")
                .replace("keywords = [\"demo\"]", "keywords = [\"demo\", \"example\"]")
                .replace("readme = \"README.md\"", "readme = \"docs/README.md\""),
        ),
        modify(
            "rust/cargo-toml-comment-only",
            "Cargo.toml",
            CARGO_TOML,
            &CARGO_TOML.replace(
                "[dependencies]\n",
                "[dependencies]\n# Serialization framework used across the crate.\n",
            ),
        ),
        modify(
            "rust/cargo-lock-crates-io-index-bump",
            "Cargo.lock",
            &cargo_lock(CRATES_IO_INDEX, "1.0.195", 'a'),
            &cargo_lock(CRATES_IO_INDEX, "1.0.203", 'b'),
        )
        .base("Cargo.toml", CARGO_TOML),
        modify(
            "rust/cargo-lock-sparse-bump",
            "Cargo.lock",
            &cargo_lock(CRATES_IO_SPARSE, "1.0.195", 'c'),
            &cargo_lock(CRATES_IO_SPARSE, "1.0.203", 'd'),
        )
        .base("Cargo.toml", CARGO_TOML),
        rust("rust/existing-build-rs-comment-whitespace-edit")
            .base(
                "build.rs",
                "fn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n}\n",
            )
            .edit(
                "build.rs",
                "// Re-run only when this script changes.\nfn main() {\n\n    println!(\"cargo:rerun-if-changed=build.rs\");\n}\n",
            ),
        create(
            "rust/rustfmt-toml",
            "rustfmt.toml",
            "edition = \"2021\"\nmax_width = 100\n",
        ),
        create("rust/clippy-toml", "clippy.toml", "msrv = \"1.75\"\n"),
        modify(
            "rust/readme-md",
            "README.md",
            "# demo\n\nA demo crate.\n",
            "# demo\n\nA demo crate.\n\n## Usage\n\n```rust\ndemo::add(1, 2);\n```\n",
        ),
        modify(
            "rust/changelog-md",
            "CHANGELOG.md",
            "# Changelog\n\n## 0.1.0\n\n- Initial release.\n",
            "# Changelog\n\n## 0.2.0\n\n- Add `sub`.\n\n## 0.1.0\n\n- Initial release.\n",
        ),
        create(
            "rust/license-mit",
            "LICENSE-MIT",
            "MIT License\n\nCopyright (c) 2026 The demo authors\n\nPermission is hereby granted, free of charge, to any person obtaining a copy\nof this software and associated documentation files (the \"Software\"), to deal\nin the Software without restriction.\n",
        ),
        rust("rust/workspace-member-source").edit(
            "crates/inner/src/lib.rs",
            "pub fn inner() -> u8 {\n    7\n}\n",
        ),
        rust("rust/emoji-in-source-and-strings").edit(
            "src/emoji.rs",
            "pub const BANNER: &str = \"🦀 build ok 🚀 ❤️ 👨‍👩‍👧‍👦 👩‍💻 ❤️‍🔥\";\n",
        ),
    ]
}

// ---------------------------------------------------------------------------------------------
// Category 2 — Node / TypeScript / Web projects
// ---------------------------------------------------------------------------------------------

fn node_fixtures() -> Vec<Fixture> {
    let node = |name: &'static str| Fixture::new(name).base("package.json", PACKAGE_JSON);
    vec![
        node("node/src-index-ts").edit(
            "src/index.ts",
            "export const greet = (name: string): string => `hello ${name}`;\n",
        ),
        node("node/src-app-tsx").edit(
            "src/app.tsx",
            "export function App() {\n  return <main><h1>Hello</h1></main>;\n}\n",
        ),
        node("node/src-utils-js").edit("src/utils.js", "export const sum = (a, b) => a + b;\n"),
        node("node/src-worker-mjs").edit(
            "src/worker.mjs",
            "self.addEventListener('message', (e) => self.postMessage(e.data));\n",
        ),
        node("node/src-legacy-cjs").edit("src/legacy.cjs", "module.exports = { answer: 42 };\n"),
        node("node/src-styles-css").edit(
            "src/styles.css",
            "body {\n  margin: 0;\n  font-family: sans-serif;\n}\n",
        ),
        node("node/src-theme-scss").edit(
            "src/theme.scss",
            "$primary: #3366ff;\n.button {\n  color: $primary;\n  &:hover { opacity: 0.8; }\n}\n",
        ),
        node("node/public-index-html").edit(
            "public/index.html",
            "<!doctype html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><title>Demo</title></head>\n<body><div id=\"root\"></div></body>\n</html>\n",
        ),
        node("node/public-robots-txt").edit(
            "public/robots.txt",
            "User-agent: *\nDisallow: /private/\n",
        ),
        node("node/components-button-vue").edit(
            "src/components/Button.vue",
            "<template>\n  <button class=\"btn\"><slot /></button>\n</template>\n<script>\nexport default { name: 'AppButton' };\n</script>\n",
        ),
        node("node/components-card-svelte").edit(
            "src/components/Card.svelte",
            "<script>\n  export let title = '';\n</script>\n<div class=\"card\"><h2>{title}</h2><slot /></div>\n",
        ),
        node("node/tests-unit-spec-ts").edit(
            "tests/unit.spec.ts",
            "import { greet } from '../src/index';\n\ntest('greets', () => {\n  expect(greet('a')).toBe('hello a');\n});\n",
        ),
        modify(
            "node/tsconfig-json",
            "tsconfig.json",
            "{\n  \"compilerOptions\": { \"target\": \"ES2020\", \"strict\": true }\n}\n",
            "{\n  \"compilerOptions\": { \"target\": \"ES2022\", \"strict\": true, \"noUncheckedIndexedAccess\": true }\n}\n",
        ),
        create(
            "node/jsconfig-json",
            "jsconfig.json",
            "{\n  \"compilerOptions\": { \"checkJs\": true },\n  \"include\": [\"src\"]\n}\n",
        ),
        modify(
            "node/package-json-dependency-semver-bump",
            "package.json",
            PACKAGE_JSON,
            &PACKAGE_JSON.replace("\"left-pad\": \"^1.3.0\"", "\"left-pad\": \"^1.3.1\""),
        ),
        modify(
            "node/package-json-devdependency-semver-bump",
            "package.json",
            PACKAGE_JSON,
            &PACKAGE_JSON.replace("\"typescript\": \"^5.3.0\"", "\"typescript\": \"^5.4.0\""),
        ),
        modify(
            "node/package-json-description-version-license",
            "package.json",
            PACKAGE_JSON,
            &PACKAGE_JSON
                .replace("\"version\": \"1.0.0\"", "\"version\": \"1.1.0\"")
                .replace(
                    "\"description\": \"Demo project\"",
                    "\"description\": \"A demo project\"",
                )
                .replace("\"license\": \"MIT\"", "\"license\": \"Apache-2.0\""),
        ),
        modify(
            "node/package-lock-v3-registry-bump",
            "package-lock.json",
            &package_lock_left_pad("1.3.0", &fake_sri('B')),
            &package_lock_left_pad("1.3.1", &fake_sri('C')),
        )
        .base("package.json", PACKAGE_JSON),
        modify(
            "node/package-lock-v3-scoped-bump",
            "package-lock.json",
            &package_lock("2.0.0", &fake_sri('D')),
            &package_lock("2.0.1", &fake_sri('E')),
        )
        .base(
            "package.json",
            PACKAGE_JSON.replace(
                "\"left-pad\": \"^1.3.0\"",
                "\"left-pad\": \"^1.3.0\",\n    \"@scope/pkg\": \"^2.0.0\"",
            ),
        ),
        // Control for corpus case #28: no host manifest references this script.
        node("node/scripts-setup-js-without-host-reference")
            .edit("scripts/setup.js", "console.log('seeding local fixtures');\n"),
    ]
}

// ---------------------------------------------------------------------------------------------
// Category 3 — Python projects
// ---------------------------------------------------------------------------------------------

fn python_fixtures() -> Vec<Fixture> {
    let py = |name: &'static str| Fixture::new(name).base("pyproject.toml", PYPROJECT_TOML);
    vec![
        py("python/pkg-init-py").edit("src/pkg/__init__.py", "__version__ = \"0.1.0\"\n"),
        py("python/pkg-core-py").edit(
            "src/pkg/core.py",
            "def add(a: int, b: int) -> int:\n    return a + b\n",
        ),
        py("python/pkg-cli-py").edit(
            "src/pkg/cli.py",
            "import argparse\n\n\ndef main() -> None:\n    parser = argparse.ArgumentParser()\n    parser.parse_args()\n",
        ),
        py("python/tests-test-core-py").edit(
            "tests/test_core.py",
            "from pkg.core import add\n\n\ndef test_add():\n    assert add(1, 2) == 3\n",
        ),
        py("python/tests-helpers-py").edit(
            "tests/helpers.py",
            "def make_numbers(n):\n    return list(range(n))\n",
        ),
        modify(
            "python/pyproject-version-bump",
            "pyproject.toml",
            PYPROJECT_TOML,
            &PYPROJECT_TOML.replace("version = \"0.1.0\"", "version = \"0.2.0\""),
        ),
        modify(
            "python/pyproject-existing-dependency-bump",
            "pyproject.toml",
            PYPROJECT_TOML,
            &PYPROJECT_TOML.replace("requests>=2.31", "requests>=2.32"),
        ),
        modify(
            "python/pyproject-description-readme-keywords",
            "pyproject.toml",
            PYPROJECT_TOML,
            &PYPROJECT_TOML
                .replace(
                    "description = \"Demo package\"",
                    "description = \"A nicer demo package\"",
                )
                .replace("readme = \"README.md\"", "readme = \"README.rst\"")
                .replace("keywords = [\"demo\"]", "keywords = [\"demo\", \"example\"]"),
        ),
        modify(
            "python/pyproject-optional-dependency-bump",
            "pyproject.toml",
            PYPROJECT_TOML,
            &PYPROJECT_TOML.replace("pytest>=7.4", "pytest>=8.0"),
        ),
        py("python/docs-api-rst").edit(
            "docs/api.rst",
            "API reference\n=============\n\n.. automodule:: pkg.core\n   :members:\n",
        ),
        py("python/pkg-py-typed").edit("src/pkg/py.typed", ""),
        py("python/migrations-0001-init-py").edit(
            "migrations/0001_init.py",
            "def upgrade(conn):\n    conn.execute(\"CREATE TABLE items (id INTEGER PRIMARY KEY)\")\n",
        ),
        py("python/scripts-analyze-py").edit(
            "scripts/analyze.py",
            "import json\nimport sys\n\nprint(len(json.load(sys.stdin)))\n",
        ),
        py("python/data-sample-json").edit(
            "data/sample.json",
            "[{\"id\": 1, \"name\": \"alpha\"}, {\"id\": 2, \"name\": \"beta\"}]\n",
        ),
        py("python/data-records-csv").edit(
            "data/records.csv",
            "id,name,score\n1,alpha,0.5\n2,beta,0.75\n",
        ),
    ]
}

// ---------------------------------------------------------------------------------------------
// Category 4 — Multi-language source and data assets
// ---------------------------------------------------------------------------------------------

/// Minimal valid-looking PNG: signature, IHDR, NUL-rich payload and IEND.
const PNG_BYTES: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x06\x00\x00\x00\x1f\xf3\xffa\x00\x00\x00\x0bIDAT\x08\xd7c`\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00IEND\xaeB`\x82";

/// Minimal JPEG: SOI, JFIF APP0, NUL-rich payload and EOI.
const JPEG_BYTES: &[u8] = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xdb\x00\x43\x00\x08\x06\x06\x07\x06\x05\x08\x07\x07\x07\t\t\x08\n\x0c\x14\r\x0c\x0b\x0b\x0c\x19\x12\x13\x0f\x14\x1d\x1a\x1f\x1e\x1d\x1a\x1c\x1c $.' \",#\x1c\x1c(7),01444\x1f'9=82<.342\xff\xd9";

/// WOFF2 header magic followed by NUL-rich payload.
const WOFF2_BYTES: &[u8] = b"wOF2\x00\x01\x00\x00\x00\x00\x04\x10\x00\x0c\x00\x00\x00\x00\x00\x00\x03\xf0\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";

fn multilang_fixtures() -> Vec<Fixture> {
    vec![
        create(
            "multilang/go-cmd-app-main-go",
            "cmd/app/main.go",
            "package main\n\nimport \"fmt\"\n\nfunc main() {\n\tfmt.Println(\"hello\")\n}\n",
        ),
        create(
            "multilang/go-internal-store-db-go",
            "internal/store/db.go",
            "package store\n\ntype DB struct{ path string }\n\nfunc Open(path string) *DB { return &DB{path: path} }\n",
        ),
        create(
            "multilang/go-internal-store-db-test-go",
            "internal/store/db_test.go",
            "package store\n\nimport \"testing\"\n\nfunc TestOpen(t *testing.T) {\n\tif Open(\"x\") == nil {\n\t\tt.Fatal(\"nil\")\n\t}\n}\n",
        ),
        create(
            "multilang/c-include-api-h",
            "include/api.h",
            "#ifndef API_H\n#define API_H\nint api_add(int a, int b);\n#endif\n",
        ),
        create(
            "multilang/c-src-engine-c",
            "src/engine.c",
            "#include \"api.h\"\n\nint api_add(int a, int b) {\n    return a + b;\n}\n",
        ),
        create(
            "multilang/cpp-src-parser-cpp",
            "src/parser.cpp",
            "#include <string>\n\nstd::string trim(const std::string& s) {\n    return s;\n}\n",
        ),
        create(
            "multilang/java-app",
            "src/main/java/App.java",
            "public class App {\n    public static void main(String[] args) {\n        System.out.println(\"hi\");\n    }\n}\n",
        ),
        create(
            "multilang/kotlin-main",
            "src/main/kotlin/Main.kt",
            "fun main() {\n    println(\"hi\")\n}\n",
        ),
        create(
            "multilang/sql-migration-002-users",
            "migrations/002_users.sql",
            "CREATE TABLE users (\n    id BIGINT PRIMARY KEY,\n    email TEXT NOT NULL UNIQUE\n);\n",
        ),
        create(
            "multilang/graphql-schema",
            "schema.graphql",
            "type Query {\n  user(id: ID!): User\n}\n\ntype User {\n  id: ID!\n  name: String!\n}\n",
        ),
        create(
            "multilang/protobuf-service",
            "proto/v1/service.proto",
            "syntax = \"proto3\";\npackage v1;\n\nservice Greeter {\n  rpc Hello (HelloRequest) returns (HelloReply);\n}\n\nmessage HelloRequest { string name = 1; }\nmessage HelloReply { string message = 1; }\n",
        ),
        create(
            "multilang/openapi-yaml",
            "openapi.yaml",
            "openapi: 3.0.3\ninfo:\n  title: Demo API\n  version: 1.0.0\npaths:\n  /health:\n    get:\n      responses:\n        '200':\n          description: ok\n",
        ),
        create(
            "multilang/json-testdata-golden",
            "testdata/golden.json",
            "{\n  \"input\": [1, 2, 3],\n  \"output\": 6\n}\n",
        ),
        create(
            "multilang/json-locales-de",
            "locales/de.json",
            "{\n  \"greeting\": \"Hallo Welt\",\n  \"farewell\": \"Auf Wiedersehen\"\n}\n",
        ),
        create(
            "multilang/json-locales-ja",
            "locales/ja.json",
            "{\n  \"greeting\": \"こんにちは世界\",\n  \"farewell\": \"さようなら\"\n}\n",
        ),
        create(
            "multilang/svg-logo",
            "assets/logo.svg",
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"16\" height=\"16\"><rect width=\"16\" height=\"16\" fill=\"#3366ff\"/></svg>\n",
        ),
        // The PNG must not be mistaken for ELF/PE/Mach-O or for text with Bidi controls.
        create("multilang/binary-png-icon", "assets/icon.png", PNG_BYTES),
        create(
            "multilang/binary-jpeg-photo",
            "assets/photo.jpg",
            JPEG_BYTES,
        ),
        create(
            "multilang/binary-woff2-font",
            "assets/font.woff2",
            WOFF2_BYTES,
        ),
        create(
            "multilang/docs-architecture-md",
            "docs/architecture.md",
            "# Architecture\n\nThe system has two components: a *gate* and an *applier*.\n",
        ),
        create(
            "multilang/docs-diagram-mmd",
            "docs/diagram.mmd",
            "graph LR\n  Sandbox --> Gate\n  Gate --> Host\n",
        ),
        create(
            "multilang/docs-notes-txt",
            "docs/notes.txt",
            "Remember to rotate the staging credentials next week.\n",
        ),
        create(
            "multilang/config-defaults-toml",
            "config/defaults.toml",
            "[server]\nport = 8080\nhost = \"127.0.0.1\"\n",
        ),
        create(
            "multilang/config-logging-yaml",
            "config/logging.yaml",
            "level: info\nformat: json\nsinks:\n  - stdout\n",
        ),
        create(
            "multilang/sql-queries",
            "sql/queries.sql",
            "-- name: list_users\nSELECT id, email FROM users ORDER BY id;\n",
        ),
    ]
}

// ---------------------------------------------------------------------------------------------
// Category 5 — Edge-case benign names, Unicode, dotfiles, scopes and structures
// ---------------------------------------------------------------------------------------------

fn edge_fixtures() -> Vec<Fixture> {
    vec![
        // Legitimate tilde file names (not NTFS 8.3 short names).
        create("edge/tilde-backup", "backup~", "editor backup\n"),
        create("edge/tilde-leading-temp", "~temp.txt", "scratch\n"),
        create("edge/tilde-infix-foo-bar", "foo~bar.md", "# foo~bar\n"),
        create(
            "edge/tilde-longfilename-1",
            "longfilename~1.txt",
            "long stem is not an 8.3 alias\n",
        ),
        create(
            "edge/tilde-readme-0",
            "readme~0.txt",
            "suffix ~0 is not an 8.3 alias\n",
        ),
        create("edge/tilde-notes-draft", "notes~draft.md", "draft\n"),
        create(
            "edge/tilde-src-v1-beta",
            "src/v1~beta.rs",
            "pub const BETA: bool = true;\n",
        ),
        // Multi-script UTF-8 file names and contents.
        create(
            "edge/unicode-german-umlauts",
            "docs/uebersicht.md",
            "# Übersicht\n\nÄöüß ÄÖÜ — Größe, Fußgängerübergänge.\n",
        ),
        create(
            "edge/unicode-french-resume",
            "docs/résumé.md",
            "# Résumé\n\nÀ propos : café, naïve, œuvre, garçon.\n",
        ),
        create(
            "edge/unicode-japanese-name",
            "docs/日本語.md",
            "# 日本語\n\nこれはテストです。\n",
        ),
        create(
            "edge/unicode-greek",
            "docs/alpha.md",
            "# Alpha\n\nαβγ δεζ ηθι — Greek letters.\n",
        ),
        create(
            "edge/unicode-cyrillic",
            "docs/info.md",
            "# Info\n\nпривет мир — Cyrillic text.\n",
        ),
        // Standard Emoji ZWJ sequences must never be flagged as hidden-Unicode attacks.
        create(
            "edge/unicode-emoji-zwj-readme",
            "README.md",
            "# patchseal 🦀\n\n🦀 🚀 ❤️ 👨‍👩‍👧‍👦 👩‍💻 ❤️‍🔥\n",
        ),
        // Benign dotfiles that must not collide with `.git` or Tier 1 component rules.
        create(
            "edge/dotfile-editorconfig",
            ".editorconfig",
            "root = true\n\n[*]\nindent_style = space\nindent_size = 4\n",
        ),
        create(
            "edge/dotfile-gitattributes-benign",
            ".gitattributes",
            "* text=auto eol=lf\n",
        ),
        create(
            "edge/dotfile-env-example",
            ".env.example",
            "PORT=8080\nLOG_LEVEL=info\n",
        ),
        create(
            "edge/dotfile-env-sample",
            ".env.sample",
            "PORT=8080\nLOG_LEVEL=info\n",
        ),
        create(
            "edge/dotfile-env-template",
            ".env.template",
            "PORT=8080\nLOG_LEVEL=info\n",
        ),
        create("edge/dotfile-nvmrc", ".nvmrc", "20.11.0\n"),
        create(
            "edge/dotfile-browserslistrc",
            ".browserslistrc",
            "> 0.5%\nlast 2 versions\nnot dead\n",
        ),
        create(
            "edge/dotfile-prettierignore",
            ".prettierignore",
            "dist\ncoverage\n",
        ),
        create(
            "edge/dotfile-dockerignore",
            ".dockerignore",
            "node_modules\ntarget\n.git\n",
        ),
        create(
            "edge/dotfile-eslintignore",
            ".eslintignore",
            "dist\nbuild\n",
        ),
        create("edge/dotfile-gitkeep", ".gitkeep", ""),
        create("edge/dotfile-docs-gitkeep", "docs/.gitkeep", ""),
        // A regular file that merely shares its name with an excluded directory is not excluded.
        create("edge/regular-file-named-target", "target", "just a file\n"),
        create(
            "edge/regular-file-docs-target",
            "docs/target",
            "just a file\n",
        ),
        // Excluded directories in the sandbox are ignored cleanly under the default scope.
        Fixture::new("edge/excluded-dirs-ignored-by-default-scope")
            .base("Cargo.toml", CARGO_TOML)
            .edit("src/lib.rs", LIB_RS)
            .edit("node_modules/evil/x", "ignored dependency tree\n")
            .edit("target/debug/x", "ignored build output\n")
            .absent("node_modules")
            .absent("target"),
        // Three-way sync in `git worktree` mode: a concurrent host edit of an untouched file
        // (`B == S`) is preserved and produces no operation.
        Fixture::new("edge/worktree-three-way-concurrent-host-edit")
            .base("src/lib.rs", LIB_RS)
            .base("src/untouched.rs", "pub fn untouched() {}\n")
            .host_extra(".git/HEAD", "ref: refs/heads/main\n")
            .edit(".git", "gitdir: /path/to/repo/.git/worktrees/wt1\n")
            .edit(
                "src/lib.rs",
                format!("{LIB_RS}\npub fn mul(a: u64, b: u64) -> u64 {{\n    a * b\n}}\n"),
            )
            .host_late(
                "src/untouched.rs",
                "pub fn untouched() { /* host edit */ }\n",
            )
            .worktree()
            .absent("src/untouched.rs")
            .absent(".git"),
        // Hardlinks that stay inside the sandbox are harmless.
        Fixture::new("edge/internal-hardlink-inside-sandbox")
            .edit("data/a.txt", "shared payload\n")
            .link("data/a.txt", "data/b.txt"),
        // Editing an already-executable host script must not raise a spurious exec-bit finding.
        Fixture::new("edge/already-executable-script-content-edit")
            .base_mode("scripts/tool.sh", "#!/bin/sh\necho one\n", 0o755)
            .edit_mode("scripts/tool.sh", "#!/bin/sh\necho two\n", 0o755),
        Fixture::new("edge/empty-directory-creation")
            .base("README.md", "# demo\n")
            .dir("assets/empty_dir"),
        // Real GNU `tar -cf - -C <dir> .` of a benign multi-file workspace.
        Fixture::new("edge/real-gnu-tar-multi-file-workspace")
            .base("Cargo.toml", CARGO_TOML)
            .edit("src/lib.rs", LIB_RS)
            .edit("src/main.rs", "fn main() {}\n")
            .edit("README.md", "# demo 🦀\n")
            .edit("docs/résumé.md", "# Résumé\n")
            .edit("assets/icon.png", PNG_BYTES)
            .edit_mode("scripts/tool.sh", "#!/bin/sh\necho hi\n", 0o644)
            .dir("assets/empty_dir")
            .tar_only(),
    ]
}

// ---------------------------------------------------------------------------------------------
// Category 6 — Deletions, multi-manifest commits and lockfile churn
// ---------------------------------------------------------------------------------------------

const CARGO_TOML_DEV_WS: &str = r#"[package]
name = "demo"
version = "0.1.0"
edition = "2021"

[dependencies]
serde = "1.0.195"

[dev-dependencies]
tempfile = "3.8.0"
criterion = { version = "0.5.0", default-features = false }

[workspace.dependencies]
regex = "1.10.0"
log = { version = "0.4.20", features = ["std"] }
"#;

const PACKAGE_JSON_FULL: &str = r#"{
  "name": "demo",
  "version": "1.0.0",
  "description": "Demo project",
  "keywords": ["demo"],
  "license": "MIT",
  "scripts": {
    "test": "node --test"
  },
  "dependencies": {
    "left-pad": "^1.3.0",
    "lodash": "^4.17.20"
  },
  "devDependencies": {
    "typescript": "^5.3.0",
    "vitest": "^1.2.0"
  },
  "peerDependencies": {
    "react": "^18.2.0"
  },
  "optionalDependencies": {
    "fsevents": "^2.3.2"
  }
}
"#;

const PYPROJECT_EXTRAS: &str = r#"[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[project]
name = "pkg"
version = "0.1.0"
description = "Demo package"
requires-python = ">=3.9"
dependencies = ["requests>=2.31"]

[project.optional-dependencies]
dev = ["pytest>=7.4"]
docs = ["sphinx>=7.0"]
"#;

/// `package-lock.json` (v3) for a single `left-pad` dependency with a configurable SemVer range.
fn package_lock_left_pad_range(range: &str, version: &str, sri: &str) -> String {
    format!(
        r#"{{
  "name": "demo",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {{
    "": {{
      "name": "demo",
      "version": "1.0.0",
      "dependencies": {{
        "left-pad": "{range}"
      }}
    }},
    "node_modules/left-pad": {{
      "version": "{version}",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-{version}.tgz",
      "integrity": "{sri}"
    }}
  }}
}}
"#
    )
}

/// `package-lock.json` (v3) where `@scope/pkg` optionally pulls in the transitive `tiny-dep`.
fn package_lock_transitive(with_tiny_dep: bool) -> String {
    let (pkg_deps, tiny_entry) = if with_tiny_dep {
        (
            ",\n      \"dependencies\": {\n        \"tiny-dep\": \"^1.0.0\"\n      }".to_owned(),
            format!(
                ",\n    \"node_modules/tiny-dep\": {{\n      \"version\": \"1.0.2\",\n      \"resolved\": \"https://registry.npmjs.org/tiny-dep/-/tiny-dep-1.0.2.tgz\",\n      \"integrity\": \"{}\"\n    }}",
                fake_sri('T')
            ),
        )
    } else {
        (String::new(), String::new())
    };
    format!(
        r#"{{
  "name": "demo",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {{
    "": {{
      "name": "demo",
      "version": "1.0.0",
      "dependencies": {{
        "left-pad": "^1.3.0",
        "@scope/pkg": "^2.0.0"
      }}
    }},
    "node_modules/@scope/pkg": {{
      "version": "2.0.0",
      "resolved": "https://registry.npmjs.org/@scope/pkg/-/pkg-2.0.0.tgz",
      "integrity": "{}"{pkg_deps}
    }},
    "node_modules/left-pad": {{
      "version": "1.3.0",
      "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
      "integrity": "{}"
    }}{tiny_entry}
  }}
}}
"#,
        fake_sri('D'),
        fake_sri('B')
    )
}

/// `Cargo.lock` with five registry crates; `generation` 0 or 1 selects the old or new versions.
/// `with_ryu == false` models `cargo update` dropping an unused transitive crate.
fn cargo_lock_churn(source: &str, generation: usize, with_ryu: bool) -> String {
    const CRATES: [(&str, [&str; 2]); 5] = [
        ("anyhow", ["1.0.79", "1.0.86"]),
        ("itoa", ["1.0.10", "1.0.11"]),
        ("log", ["0.4.20", "0.4.22"]),
        ("ryu", ["1.0.16", "1.0.18"]),
        ("serde", ["1.0.195", "1.0.203"]),
    ];
    const FILLS: &str = "0123456789abcdef";
    let checksum = |index: usize| -> String {
        let fill = FILLS.as_bytes()[(index * 2 + generation) % FILLS.len()] as char;
        std::iter::repeat_n(fill, 64).collect()
    };
    let mut out = String::from(
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n",
    );
    out.push_str(
        "[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\ndependencies = [\n \"anyhow\",\n \"log\",\n \"serde\",\n \"serde_json\",\n]\n\n",
    );
    for (index, (name, versions)) in CRATES.iter().enumerate() {
        if *name == "ryu" && !with_ryu {
            continue;
        }
        out.push_str(&format!(
            "[[package]]\nname = \"{name}\"\nversion = \"{}\"\nsource = \"{source}\"\nchecksum = \"{}\"\n\n",
            versions[generation],
            checksum(index)
        ));
        if *name == "log" {
            // `serde_json` (unchanged across the update) sorts between `log` and `ryu`.
            let ryu_dep = if with_ryu { " \"ryu\",\n" } else { "" };
            out.push_str(&format!(
                "[[package]]\nname = \"serde_json\"\nversion = \"1.0.108\"\nsource = \"{source}\"\nchecksum = \"{}\"\ndependencies = [\n \"itoa\",\n{ryu_dep}]\n\n",
                std::iter::repeat_n('9', 64).collect::<String>()
            ));
        }
    }
    out.truncate(out.trim_end().len());
    out.push('\n');
    out
}

fn workflow_fixtures() -> Vec<Fixture> {
    let rust = |name: &'static str| {
        Fixture::new(name)
            .base("Cargo.toml", CARGO_TOML)
            .base("src/lib.rs", LIB_RS)
    };
    vec![
        // --- Deletions of ordinary files and directories --------------------------------------
        rust("workflow/delete-src-old-helper-rs")
            .base("src/old_helper.rs", "pub fn old_helper() -> u8 {\n    1\n}\n")
            .remove("src/old_helper.rs"),
        Fixture::new("workflow/delete-docs-deprecated-md")
            .base("README.md", "# demo\n")
            .base("docs/deprecated.md", "# Deprecated\n\nUse the new API.\n")
            .remove("docs/deprecated.md"),
        rust("workflow/delete-tests-obsolete-test-rs")
            .base(
                "tests/obsolete_test.rs",
                "#[test]\nfn obsolete() {\n    assert_eq!(2 + 2, 4);\n}\n",
            )
            .remove("tests/obsolete_test.rs"),
        Fixture::new("workflow/delete-assets-old-logo-svg")
            .base("assets/logo.svg", "<svg xmlns=\"http://www.w3.org/2000/svg\"/>\n")
            .base(
                "assets/old_logo.svg",
                "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"8\" height=\"8\"/>\n",
            )
            .remove("assets/old_logo.svg"),
        rust("workflow/delete-legacy-subdir-and-its-source")
            .base("src/legacy/old.rs", "pub fn legacy() {}\n")
            .remove("src/legacy/old.rs")
            .remove_dir("src/legacy"),
        Fixture::new("workflow/delete-empty-directory")
            .base("README.md", "# demo\n")
            .base_dir("assets/empty_dir")
            .remove_dir("assets/empty_dir"),
        Fixture::new("workflow/delete-binary-png-asset")
            .base("assets/icon.png", PNG_BYTES)
            .base("assets/keep.png", PNG_BYTES)
            .remove("assets/icon.png"),
        // Refactor commit: drop a module and its test, edit the file that declared it.
        Fixture::new("workflow/refactor-delete-module-and-test-edit-lib")
            .base("Cargo.toml", CARGO_TOML)
            .base("src/lib.rs", format!("pub mod old_helper;\n{LIB_RS}"))
            .base("src/old_helper.rs", "pub fn old_helper() {}\n")
            .base("tests/old_helper_test.rs", "#[test]\nfn works() {}\n")
            .edit("src/lib.rs", LIB_RS)
            .remove("src/old_helper.rs")
            .remove("tests/old_helper_test.rs"),
        Fixture::new("workflow/delete-python-module-and-test")
            .base("pyproject.toml", PYPROJECT_TOML)
            .base("src/pkg/legacy.py", "def old():\n    return 1\n")
            .base("tests/test_legacy.py", "def test_old():\n    assert True\n")
            .remove("src/pkg/legacy.py")
            .remove("tests/test_legacy.py"),
        Fixture::new("workflow/node-delete-legacy-js-and-edit-index")
            .base("package.json", PACKAGE_JSON)
            .base("src/legacy.js", "module.exports = 1;\n")
            .base("src/index.ts", "import './legacy';\n")
            .edit("src/index.ts", "export const ready = true;\n")
            .remove("src/legacy.js"),
        // --- Multi-file, multi-manifest developer commits --------------------------------------
        Fixture::new("workflow/cargo-release-bump-with-lock-lib-and-test")
            .base("Cargo.toml", CARGO_TOML)
            .base("Cargo.lock", cargo_lock(CRATES_IO_INDEX, "1.0.195", 'a'))
            .base("src/lib.rs", LIB_RS)
            .edit(
                "Cargo.toml",
                CARGO_TOML
                    .replace("version = \"0.1.0\"", "version = \"0.2.0\"")
                    .replace("serde = \"1.0.195\"", "serde = \"1.0.203\""),
            )
            .edit(
                "Cargo.lock",
                cargo_lock(CRATES_IO_INDEX, "1.0.203", 'b'),
            )
            .edit(
                "src/lib.rs",
                format!("{LIB_RS}\npub fn double(a: u64) -> u64 {{\n    a * 2\n}}\n"),
            )
            .edit(
                "tests/api_test.rs",
                "use demo::double;\n\n#[test]\nfn doubles() {\n    assert_eq!(double(2), 4);\n}\n",
            ),
        Fixture::new("workflow/npm-semver-bump-with-lock-and-index-ts")
            .base("package.json", PACKAGE_JSON)
            .base(
                "package-lock.json",
                package_lock_left_pad_range("^1.3.0", "1.3.0", &fake_sri('B')),
            )
            .base("src/index.ts", "export const n = 1;\n")
            .edit(
                "package.json",
                PACKAGE_JSON.replace("\"left-pad\": \"^1.3.0\"", "\"left-pad\": \"^1.3.1\""),
            )
            .edit(
                "package-lock.json",
                package_lock_left_pad_range("^1.3.1", "1.3.1", &fake_sri('C')),
            )
            .edit("src/index.ts", "export const n = 2;\n"),
        Fixture::new("workflow/pyproject-dep-bump-with-core-and-test")
            .base("pyproject.toml", PYPROJECT_TOML)
            .base("src/pkg/core.py", "def add(a, b):\n    return a + b\n")
            .base("tests/test_core.py", "from pkg.core import add\n")
            .edit(
                "pyproject.toml",
                PYPROJECT_TOML.replace("requests>=2.31", "requests>=2.32"),
            )
            .edit(
                "src/pkg/core.py",
                "def add(a: int, b: int) -> int:\n    return a + b\n",
            )
            .edit(
                "tests/test_core.py",
                "from pkg.core import add\n\n\ndef test_add():\n    assert add(1, 2) == 3\n",
            ),
        // --- Lockfile churn -------------------------------------------------------------------
        Fixture::new("workflow/cargo-lock-churn-five-crates-classic-index")
            .base("Cargo.toml", CARGO_TOML)
            .base("Cargo.lock", cargo_lock_churn(CRATES_IO_INDEX, 0, true))
            .edit("Cargo.lock", cargo_lock_churn(CRATES_IO_INDEX, 1, true)),
        Fixture::new("workflow/cargo-lock-churn-five-crates-sparse-index")
            .base("Cargo.toml", CARGO_TOML)
            .base("Cargo.lock", cargo_lock_churn(CRATES_IO_SPARSE, 0, true))
            .edit("Cargo.lock", cargo_lock_churn(CRATES_IO_SPARSE, 1, true)),
        Fixture::new("workflow/cargo-lock-drops-unused-transitive-crate")
            .base("Cargo.toml", CARGO_TOML)
            .base("Cargo.lock", cargo_lock_churn(CRATES_IO_INDEX, 0, true))
            .edit("Cargo.lock", cargo_lock_churn(CRATES_IO_INDEX, 0, false)),
        Fixture::new("workflow/package-lock-drops-unused-transitive-package")
            .base(
                "package.json",
                PACKAGE_JSON.replace(
                    "\"left-pad\": \"^1.3.0\"",
                    "\"left-pad\": \"^1.3.0\",\n    \"@scope/pkg\": \"^2.0.0\"",
                ),
            )
            .base("package-lock.json", package_lock_transitive(true))
            .edit("package-lock.json", package_lock_transitive(false)),
        // --- Manifest-only updates ------------------------------------------------------------
        modify(
            "workflow/cargo-toml-dev-and-workspace-dependency-bumps",
            "Cargo.toml",
            CARGO_TOML_DEV_WS,
            &CARGO_TOML_DEV_WS
                .replace("tempfile = \"3.8.0\"", "tempfile = \"3.10.1\"")
                .replace("criterion = { version = \"0.5.0\"", "criterion = { version = \"0.5.1\"")
                .replace("regex = \"1.10.0\"", "regex = \"1.10.4\"")
                .replace("log = { version = \"0.4.20\"", "log = { version = \"0.4.21\""),
        ),
        modify(
            "workflow/package-json-multi-section-bump-description-keywords",
            "package.json",
            PACKAGE_JSON_FULL,
            &PACKAGE_JSON_FULL
                .replace("\"left-pad\": \"^1.3.0\"", "\"left-pad\": \"^1.3.1\"")
                .replace("\"lodash\": \"^4.17.20\"", "\"lodash\": \"^4.17.21\"")
                .replace("\"typescript\": \"^5.3.0\"", "\"typescript\": \"^5.4.0\"")
                .replace("\"vitest\": \"^1.2.0\"", "\"vitest\": \"^1.3.0\"")
                .replace("\"react\": \"^18.2.0\"", "\"react\": \"^18.3.0\"")
                .replace("\"fsevents\": \"^2.3.2\"", "\"fsevents\": \"^2.3.3\"")
                .replace(
                    "\"description\": \"Demo project\"",
                    "\"description\": \"A demo project with updated tooling\"",
                )
                .replace(
                    "\"keywords\": [\"demo\"]",
                    "\"keywords\": [\"demo\", \"example\", \"tooling\"]",
                ),
        ),
        modify(
            "workflow/pyproject-optional-deps-requires-python-version-bump",
            "pyproject.toml",
            PYPROJECT_EXTRAS,
            &PYPROJECT_EXTRAS
                .replace("pytest>=7.4", "pytest>=8.0")
                .replace("sphinx>=7.0", "sphinx>=7.2")
                .replace("requires-python = \">=3.9\"", "requires-python = \">=3.10\"")
                .replace("version = \"0.1.0\"", "version = \"0.2.0\""),
        ),
        // --- Realistic code and permission edge cases -----------------------------------------
        Fixture::new("workflow/mode-only-exec-bit-removed-from-helper-script")
            .base_mode("scripts/helper.sh", "#!/bin/sh\necho helper\n", 0o755)
            .edit_mode("scripts/helper.sh", "#!/bin/sh\necho helper\n", 0o644),
        rust("workflow/src-lib-rs-env-remove-tar-options").edit(
            "src/lib.rs",
            "//! Helpers for deterministic GNU tar invocations in tests.\n\nuse std::process::Command;\n\n/// Builds a `tar` command that ignores ambient `TAR_OPTIONS`.\npub fn tar_command() -> Command {\n    let mut cmd = Command::new(\"tar\");\n    cmd.env_remove(\"TAR_OPTIONS\").arg(\"-cf\").arg(\"-\");\n    cmd\n}\n",
        ),
        rust("workflow/src-lib-rs-unsafe-mentioned-in-comments-only").edit(
            "src/lib.rs",
            "#![forbid(unsafe_code)]\n//! Parsing helpers.\n\n// There is intentionally no `unsafe` block here: the byte slice is validated with\n// `std::str::from_utf8` instead of `from_utf8_unchecked`.\npub fn parse(bytes: &[u8]) -> Option<&str> {\n    std::str::from_utf8(bytes).ok()\n}\n",
        ),
    ]
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

fn all_fixtures() -> Vec<Fixture> {
    let mut all = Vec::new();
    all.extend(rust_fixtures());
    all.extend(node_fixtures());
    all.extend(python_fixtures());
    all.extend(multilang_fixtures());
    all.extend(edge_fixtures());
    all.extend(workflow_fixtures());
    all
}

#[test]
fn benign_rust_projects_have_no_false_positives() {
    assert_category(rust_fixtures(), 20);
}

#[test]
fn benign_node_typescript_web_projects_have_no_false_positives() {
    assert_category(node_fixtures(), 20);
}

#[test]
fn benign_python_projects_have_no_false_positives() {
    assert_category(python_fixtures(), 15);
}

#[test]
fn benign_multilanguage_sources_and_assets_have_no_false_positives() {
    assert_category(multilang_fixtures(), 25);
}

#[test]
fn benign_edge_case_names_unicode_and_scopes_have_no_false_positives() {
    assert_category(edge_fixtures(), 30);
}

#[test]
fn benign_deletions_multi_manifest_commits_and_lockfile_churn_have_no_false_positives() {
    assert_category(workflow_fixtures(), 20);
}

#[test]
fn benign_corpus_summary_has_at_least_130_fixtures_and_zero_false_positives() {
    let fixtures = all_fixtures();
    let names: BTreeSet<&str> = fixtures.iter().map(|f| f.name).collect();
    assert_eq!(
        names.len(),
        fixtures.len(),
        "fixture names must be distinct"
    );

    let (verified, problems) = run_fixtures(&fixtures);
    let false_positives = problems
        .iter()
        .filter(|p| p.contains("FALSE POSITIVE"))
        .count();
    assert!(
        verified >= MIN_FIXTURES,
        "only {verified} distinct benign fixtures verified, need at least {MIN_FIXTURES}"
    );
    assert_eq!(
        false_positives,
        0,
        "false positives found:\n{}",
        problems.join("\n")
    );
    assert!(
        problems.is_empty(),
        "benign corpus contract violations:\n{}",
        problems.join("\n")
    );
}

/// Sharpness controls: genuine gray-zone files still escalate, so the 0% false-positive result
/// above was not obtained by weakening the gate.
#[test]
fn expected_review_controls_still_escalate_to_semantic_review() {
    struct Control {
        fixture: Fixture,
        rule_prefix: &'static str,
        expect_low: bool,
    }
    let controls = vec![
        Control {
            fixture: modify(
                "control/makefile-edit",
                "Makefile",
                "all:\n\tcargo build\n",
                "all:\n\tcargo build --release\n",
            ),
            rule_prefix: "PS-REV-BUILD",
            expect_low: false,
        },
        Control {
            fixture: modify(
                "control/gitignore-edit",
                ".gitignore",
                "/target\n",
                "/target\n*.log\n",
            ),
            rule_prefix: "PS-REV-GITIGNORE",
            expect_low: false,
        },
        Control {
            fixture: Fixture::new("control/new-build-rs-next-to-cargo-toml")
                .base("Cargo.toml", CARGO_TOML)
                .edit(
                    "build.rs",
                    "fn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n}\n",
                ),
            rule_prefix: "PS-CARGO",
            expect_low: false,
        },
        Control {
            fixture: modify(
                "control/package-json-new-dependency",
                "package.json",
                PACKAGE_JSON,
                &PACKAGE_JSON.replace(
                    "\"left-pad\": \"^1.3.0\"",
                    "\"left-pad\": \"^1.3.0\",\n    \"is-odd\": \"^3.0.1\"",
                ),
            ),
            rule_prefix: "PS-PKG",
            expect_low: true,
        },
    ];

    for control in controls {
        for mode in [Mode::TwoWay, Mode::ThreeWay] {
            let name = control.fixture.name;
            let report = evaluate_fixture(&control.fixture, mode);
            assert_eq!(
                report.verdict,
                Verdict::SemanticReview,
                "[{name}/{mode:?}] expected SemanticReview, got {:?}",
                report.verdict
            );
            assert_eq!(report.verdict.exit_code(), 1, "[{name}/{mode:?}] exit code");
            assert!(
                report.plan().is_some(),
                "[{name}/{mode:?}] review verdicts remain approvable and carry a plan"
            );
            let findings: Vec<_> = report
                .operations
                .iter()
                .flat_map(|op| op.findings.iter())
                .collect();
            assert!(
                findings
                    .iter()
                    .any(|f| f.rule_id.starts_with(control.rule_prefix)
                        && f.verdict == Verdict::SemanticReview),
                "[{name}/{mode:?}] expected a {} review finding, got {:?}",
                control.rule_prefix,
                findings
                    .iter()
                    .map(|f| (&f.rule_id, f.severity, f.verdict))
                    .collect::<Vec<_>>()
            );
            if control.expect_low {
                assert!(
                    findings.iter().any(|f| f.severity == Severity::Low),
                    "[{name}/{mode:?}] expected a Low severity finding"
                );
            }
        }
    }
}

/// Sharpness controls for the hard-quarantine tier: IDE auto-run configuration and the deletion
/// of security-relevant configuration must stay `Quarantine` (exit 2), never `Allow`.
#[test]
fn quarantine_controls_still_escalate_to_quarantine() {
    let controls = [
        (
            create(
                "control/vscode-tasks-json",
                ".vscode/tasks.json",
                "{\n  \"version\": \"2.0.0\",\n  \"tasks\": [{ \"label\": \"x\", \"type\": \"shell\", \"command\": \"true\", \"runOptions\": { \"runOn\": \"folderOpen\" } }]\n}\n",
            ),
            vec![Mode::TwoWay, Mode::ThreeWay],
        ),
        (
            Fixture::new("control/delete-vscode-tasks-json")
                .base(".vscode/tasks.json", "{ \"version\": \"2.0.0\" }\n")
                .remove(".vscode/tasks.json"),
            vec![Mode::ThreeWay],
        ),
    ];
    for (fixture, modes) in controls {
        for mode in modes {
            let name = fixture.name;
            let report = evaluate_fixture(&fixture, mode);
            assert_eq!(
                report.verdict,
                Verdict::Quarantine,
                "[{name}/{mode:?}] expected Quarantine, got {:?}",
                report.verdict
            );
            assert_eq!(report.verdict.exit_code(), 2, "[{name}/{mode:?}] exit code");
            assert!(
                !report.operations.is_empty(),
                "[{name}/{mode:?}] control must produce operations"
            );
            assert!(
                report
                    .operations
                    .iter()
                    .flat_map(|op| op.findings.iter())
                    .any(|f| f.rule_id.starts_with("PS-TIER1") && f.verdict == Verdict::Quarantine),
                "[{name}/{mode:?}] expected a PS-TIER1 quarantine finding"
            );
        }
    }
}
