# Contributing to patchseal

Thanks for helping. `patchseal` is a security gate, so the bar is: small, auditable, fail-closed, and
tested against a concrete bypass or false-positive case. Please read
[`docs/CONTRACT.md`](docs/CONTRACT.md) (the technical contract) and [`THREAT_MODEL.md`](THREAT_MODEL.md)
before changing behaviour.

Security problems go through [`SECURITY.md`](SECURITY.md), not public issues.

## Prerequisites

- Rust **1.88 or newer** (the MSRV; edition 2024) with `rustfmt` and `clippy`:
  `rustup toolchain install stable --component rustfmt clippy`.
- A Unix host (Linux or macOS). Apply-time confinement is Unix-only in v0.1.
- Python 3 (standard library only) for the Unicode table generator check.
- GNU `tar` and `git` on `PATH` (used by tests that build real archives and worktrees). On Linux this
  is the system `tar`. On macOS the system `tar` is `bsdtar`, whose archives do not match the GNU
  producer profile the tests exercise, so install GNU tar and put it first on `PATH`:

  ```bash
  brew install gnu-tar
  export PATH="$(brew --prefix gnu-tar)/libexec/gnubin:$PATH"
  tar --version    # must report "tar (GNU tar) ..."
  ```

  Run the full test suite from a shell with that `PATH`.
- Optional: `cargo-deny` for `cargo deny check`.

## Build and verify

Run all of these before opening a pull request.

```bash
# Formatting and lints (warnings are errors)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

# Full test suite
cargo test --workspace --all-features --locked

# Feature isolation: patchseal-core must build and pass with each configuration alone
cargo test -p patchseal-core --no-default-features --locked
cargo test -p patchseal-core --no-default-features --features dir-delta --locked
cargo test -p patchseal-core --no-default-features --features tar --locked
cargo test -p patchseal-core --no-default-features --features apply --locked

# Docs must build without warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked
RUSTDOCFLAGS="-D warnings" cargo doc -p patchseal-core --no-deps --no-default-features --locked

# Generated Unicode tables must match official UCD 18.0.0 byte-for-byte
python3 scripts/gen_unicode_tables.py --check                              # fetches the UCD files
python3 scripts/gen_unicode_tables.py --check --ucd-dir <local-ucd-dir>    # offline
```

Dependency hygiene (the active build graph must stay free of `serde_derive`, `syn`, and C toolchains):

```bash
cargo tree --workspace --all-features -e normal,build | grep -E 'serde_derive|syn ' || echo "clean"
cargo deny check
```

In the feature-isolated runs, integration suites only build when their `required-features` are
enabled: `corpus_adversarial` (`dir-delta` + `tar`), `corpus_benign` (`dir-delta`), and
`apply_toctou` (`dir-delta` + `tar` + `apply`).

## Reproducible local release builds

Release binaries embed absolute source paths (your home directory, `$CARGO_HOME`, the checkout, the
Rust sysroot) in panic messages and debug metadata. For a local release build that is comparable
across machines, remap those prefixes. `rustc` applies the **last matching** `--remap-path-prefix`,
so list them from the most general to the most specific: `$HOME` first, then `$CARGO_HOME`, then
`$PWD`, then the sysroot.

```bash
SYSROOT="$(rustc --print sysroot)"
CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
RUSTFLAGS="--remap-path-prefix=$HOME=/home/user \
  --remap-path-prefix=$CARGO_HOME_DIR=/cargo \
  --remap-path-prefix=$PWD=/src \
  --remap-path-prefix=$SYSROOT=/rustc" \
  cargo build --release --locked -p patchseal
```

Use the same toolchain (`rustc -V`), target, and `Cargo.lock` when you compare two builds. Do not
distribute binaries you built locally *without* remapping (for example the audit builds in
`target/`): they leak your local paths and are not reproducible. Official release artifacts come
from the release workflow, not from a contributor machine.

## Coding invariants

- `#![forbid(unsafe_code)]` in every crate and test target. No `unsafe`, ever. Platform primitives go
  through `rustix` / `cap-std`.
- No `unwrap`, `expect`, or `panic!` in library code (`clippy::unwrap_used`, `expect_used`, `panic` are
  enabled workspace-wide and become errors under `-D warnings`). Avoid panicking indexing and unchecked
  arithmetic on untrusted data. Test targets may `#![allow(...)]` these lints.
- No `serde_derive` or `syn` in the active build graph. Parse into `serde_json::Value` / `toml::Value`
  and validate by hand; reject unknown keys.
- No `git2`, `gix`, `tree-sitter`, `globset`, or anything with a C build step.
- **Pre-allocation limits:** every size read from untrusted input is checked against `Limits` *before*
  allocating or reading. New input surfaces need a new or existing limit and a `LimitExceeded` test.
- **Fail closed:** unparseable or unproven input is `Verdict::Error` or at least `Medium`, never
  `Allow`. `Allow` for an analyzed file type must be a *positive* proof of benignness.
- **Determinism:** no clocks, randomness, or hash-map iteration order in anything that feeds a digest.
  Digest inputs use the domain-separated, length-prefixed framing described in the contract.
- **Output safety:** untrusted paths are never printed unquoted and never embedded in copy-paste commands.
- Every public item has docs (`missing_docs` is enabled).

## Adding an adversarial corpus case

An adversarial case proves that a specific bypass is blocked.

1. Describe the vector in the issue or PR: what the sandbox sends, which host-side execution it aims
   for, and the expected exit code (`1`, `2`, or `3`).
2. Add a test to `crates/patchseal-core/tests/corpus_adversarial.rs`:
   - `case_NN_<short_name>` for a new live corpus case, or `bNN_<short_name>` for a vector of the
     B01–B33 matrix.
   - Drive the real adapters where the vector is representable (`WorkspacePair` for directory deltas,
     `TarBuilder` for hand-built archives, GNU `tar` when a real producer matters). Use a manual
     `ChangeSet` only for operations no adapter can produce.
   - Assert the exact verdict/exit code **and** the rule IDs of every individual finding
     (`assert_approvable`, `assert_rule_at`, `assert_has_rule`). For path-based rules, add a control
     that must stay `Allow`, so the rule cannot silently widen.
3. Update the traceability table at the top of `corpus_adversarial.rs`, the matrix in
   [`THREAT_MODEL.md`](THREAT_MODEL.md), and `docs/CONTRACT.md` §5 in the same PR.
4. A new rule uses the namespace from the contract (`PS-PATH-*`, `PS-TIER1-*`, ...).

## Adding a benign corpus fixture

Benign fixtures guard against false positives: ordinary developer work must stay `Allow` (exit `0`).

1. Add a `Fixture` to the matching `*_fixtures()` function in
   `crates/patchseal-core/tests/corpus_benign.rs` (Rust, Node, Python, multi-language, edge cases,
   workflows) using the builder helpers (`.base(...)`, `.edit(...)`, `.remove(...)`, ...).
2. Use a unique `name`. Every fixture must produce at least one operation so it cannot pass vacuously.
3. Keep fixtures **synthetic** (hand-written, license-clean). Do not paste proprietary or third-party
   source. To measure behaviour on real history, use `scripts/replay_oss_benign.sh`.
4. If a fixture reveals a false positive, fix the rule, keep the fixture, and make sure
   `expected_review_controls_still_escalate_to_semantic_review` still passes: loosening a rule must not
   turn a real gray-zone file into `Allow`.

Optional real-history check against any repository you have locally:

```bash
cargo build --release --locked -p patchseal
scripts/replay_oss_benign.sh --repo /path/to/local/git/repo --max-commits 25
```

Non-allow results from the replay are not automatically false positives; triage each finding.

## Pull request checklist

- [ ] `cargo fmt`, `cargo clippy -- -D warnings`, and the full test suite pass.
- [ ] The four feature-isolation runs pass; rustdoc builds with `-D warnings` for both `--workspace --all-features` and `-p patchseal-core --no-default-features`.
- [ ] `scripts/gen_unicode_tables.py --check` passes if you touched `path/` or the generator.
- [ ] New or changed behaviour has a test (adversarial case, benign fixture, or unit test) that fails without the change.
- [ ] No new `unsafe`, `unwrap`/`expect`/`panic` in library code, `serde_derive`, `syn`, or C dependencies.
- [ ] Sizes taken from untrusted input are bounded by `Limits` *before* allocation.
- [ ] `docs/CONTRACT.md`, `THREAT_MODEL.md`, and `CHANGELOG.md` are updated when behaviour, wire formats, rule IDs, or guarantees change.
- [ ] Claims in docs are backed by a test or a command a reader can run. No invented benchmarks.
- [ ] No secrets, personal paths, or hostnames in code, tests, or docs.

## Licensing of contributions

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this
project, as defined in the Apache-2.0 license, is dual licensed under `Apache-2.0 OR MIT`, without any
additional terms or conditions. The generated Unicode tables in `patchseal-core`
(`path/unicode_tables.rs`) additionally carry the Unicode-3.0 terms of the UCD data they are derived
from (`LICENSE-UNICODE`), so the `patchseal-core` package is `(Apache-2.0 OR MIT) AND Unicode-3.0`.
