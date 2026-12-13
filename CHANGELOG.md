# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - Unreleased

First version of `patchseal` (`patchseal-core` library and `patchseal` CLI). The release date is stamped
when the release is cut. Rust `1.88` MSRV, edition 2024, `#![forbid(unsafe_code)]`,
`Apache-2.0 OR MIT`.

Planned for post-0.1.0 (not implemented; see [`THREAT_MODEL.md`](THREAT_MODEL.md) for the reasoning):

- **0.1.1:** Linux `OverlayUpperDir` adapter behind an `overlay` feature (`B31`).
- **0.2:** `UnifiedDiff` adapter and `cargo-fuzz` targets (`B15`–`B17`, `B19`), SARIF 2.1.0 output,
  `pnpm` / `yarn` / `bun` lockfile analyzers, Windows CI.

### Added

- **Three-way model.** `BaselineManifest` (`B`), sandbox (`S`) and host (`H`) comparison: untouched host
  edits are preserved, `H == B` changes apply, divergent `H` is reported as drift/conflict. A host-defined
  `TransferScope` (default excluded directories `.direnv`, `.venv`, `__pycache__`, `node_modules`,
  `target`, `venv`; top-level `.git` never captured or pruned) is enforced identically by the baseline,
  both adapters, pruning, and apply. Two-way inspection without a baseline is allowed for read-only
  checks; destructive actions are refused fail-closed.
- **Input adapters.**
  - `DirectoryDelta` (`--from`, including `git worktree` via `--worktree`) with descriptor-relative,
    no-follow scanning, hardlink inventory, and source-stability detection.
  - `TarArchive` (`--tar`, `-` for stdin): fail-closed GNU + POSIX producer profile compatible with
    `smolvm` (`tar -cf - -C <dir> .`), PAX key allowlist with duplicate-key rejection, GNU long names,
    base-256 numeric fields, rejection of global PAX, hardlinks, specials, sparse members, duplicate
    paths and trailing garbage; `--prune-missing` only with a complete three-way baseline.
- **Path and Unicode engine.** One UCD `18.0.0` pipeline (`unicode-normalization 0.1.26`; generated tables
  with a `--check` mode) for NFD/full case folding and ignorable stripping; rejects traversal, absolute and
  drive/UNC paths, control bytes, NTFS aliases and 8.3 short names, Windows device names, over-long and
  over-deep paths. Content scanner for Bidi controls, Unicode tags, zero-width and default-ignorable code
  points, with a strict mode for agent-instruction files and an Emoji ZWJ exemption for ordinary text.
- **Virtual tree** simulation of the whole delta: symlink chains, implicit type changes, case and
  normalization collisions, hardlinks, rename and directory rules.
- **Four-tier policy** with exact component rules and cumulative findings: Tier 1 hard quarantine (`.git`,
  IDE, agent configuration, shell/env, hook managers, CI, native addons, binary planting, MCP,
  `.patchseal.toml`), Tier 1b agent instruction files, Tier 2 semantic review, Tier 0 allow. Rule IDs use the
  `PS-*` namespaces documented in `docs/CONTRACT.md`.
- **Positive `ALLOW` analyzers** for `package.json`, `package-lock.json`, `Cargo.toml`, `Cargo.lock`,
  `build.rs` (structural token comparison via `proc-macro2`), and `pyproject.toml`, plus host-manifest
  indirection checks. Anything unproven or unparseable escalates.
- **Sealed `ApplyPlan`** with domain-separated `plan_sha256` and per-operation `op_digest`; non-approvable
  operations or truncated findings force `Verdict::Error` and no plan. Approval matrix by verdict tier
  (`--expect-plan`, `--approve`, `--approve-semantic`, `--approve-file`, host `[[approved_pins]]`).
- **Two-phase `ApplyRoot`** with a cooperative root lock, live-context revalidation (root identity, sealed
  limits, policy provenance, host manifests, checked-absent and checked-dir manifests), same-filesystem `0700`
  backup directory, reverse-order rollback, Linux `openat2` + `renameat2(NOREPLACE)`, and macOS
  `renameatx_np(RENAME_EXCL)` (via `rustix::fs::renameat_with(NOREPLACE)`) + `cap-std >= 4.0.3`.
- **Host policy** `.patchseal.toml` (strict schema v1, unknown keys rejected, `limits`, `defaults`,
  `lockfiles`, `rules`, `approved_pins`), self-protected, loaded only from trusted host paths.
- **Resource budgets** (`Limits`) enforced before allocation across adapters, parsers, and the engine.
- **CLI** `patchseal baseline | check | apply` with exit codes `0`/`1`/`2`/`3`, text and JSON output,
  `--dry-run`, and a control-file trust boundary (policy, baseline, and approval files rejected inside the
  sandbox; baseline and approval files also rejected inside the host workspace).
- **Library features** `dir-delta`, `tar`, `apply` (all default).
- **Evaluation.** 741 tests: 540 core unit tests; 66 adversarial acceptance tests covering all 30 live
  corpus cases (`#01`–`#30`) and every `covered`/`partial` vector of the B01–B33 matrix; 9 benign tests
  driving 140 synthetic developer-workflow fixtures with 0 false positives plus sharpness controls; 22
  deterministic barrier/TOCTOU and live-context apply tests; 78 CLI unit tests, 24 CLI end-to-end tests,
  and 2 doctests (one runnable, one `no_run` compile-checked). Release binary: 2.15 MiB (2.25 MB) on
  `x86_64-unknown-linux-gnu`.
- Example `smolvm_tar_gate`: offline integration of the tar adapter, `evaluate`, and `apply` (clean,
  quarantined, and rejected exports, including the library approval API).
- `scripts/replay_oss_benign.sh` to replay real git history through `patchseal baseline` and `check`.
- Documentation: `README.md`, `THREAT_MODEL.md`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/CONTRACT.md`.

### Known limitations

- Replacing an existing file is not a kernel-atomic compare-and-swap, multi-file apply is not
  crash-atomic, and the root lock is advisory; an actively hostile same-privilege host process is out of scope.
- Symlinks and gitlinks are never materialized on the host (always `Verdict::Error`).
- FD-confined host operations are Unix-only; other platforms fail closed.
- `B31` (OverlayFS internals) and `B15`–`B17`, `B19` (unified-diff vectors) are deferred; `B12`, `B18`,
  `B20` are partially covered. See the matrix in [`THREAT_MODEL.md`](THREAT_MODEL.md).

[0.1.0]: https://github.com/juvenile454/patchseal/releases/tag/v0.1.0
