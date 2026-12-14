# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-14

First release of `patchseal` (`patchseal-core` library and `patchseal` CLI). Rust `1.88` MSRV,
edition 2024, `#![forbid(unsafe_code)]`. Workspace and CLI
are `Apache-2.0 OR MIT`; `patchseal-core` is `(Apache-2.0 OR MIT) AND Unicode-3.0` because it embeds
generated UCD `18.0.0` tables (`LICENSE-UNICODE` ships in the `patchseal-core` package; binary release
tarballs bundle `THIRD_PARTY_NOTICES.txt`).

Planned for post-0.1.0 (not implemented; see [`THREAT_MODEL.md`](THREAT_MODEL.md) for the reasoning):

- **0.1.1:** Linux `OverlayUpperDir` adapter behind an `overlay` feature (`B31`).
- **0.2:** `UnifiedDiff` adapter and `cargo-fuzz` targets (`B15`–`B17`, `B19`), SARIF 2.1.0 output,
  `pnpm` / `yarn` / `bun` lockfile analyzers, Windows CI.

### Added

- **Three-way model.** `BaselineManifest` (`B`), sandbox (`S`) and host (`H`) comparison: untouched host
  edits are preserved, `H == B` changes apply, divergent `H` is reported as drift/conflict. A host-defined
  `TransferScope` (default excluded directories `.direnv`, `.venv`, `__pycache__`, `node_modules`,
  `target`, `venv`; top-level `.git` never captured or pruned) is enforced identically by the baseline,
  both adapters, pruning, and apply. Without a baseline the sync is two-way
  (`SyncMode::TwoWayNoBaseline`): deletions and renames are always refused (`BaselineRequired`), and
  overwriting or changing the mode of an existing host file is refused by default unless
  `--allow-two-way-overwrite` (library: `ApprovalSet::allow_two_way_overwrite`) is passed together
  with a plan digest (`--expect-plan`, or `expect_plan_sha256` in `--approve-file`); a real apply
  prints a `stderr` warning. Pure new creations are allowed. `--prune-missing` only prunes entries
  present in the baseline within the same scope.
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
  indirection checks. Anything not positively proven benign escalates: a parseable but unproven edit is
  `SemanticReview` or `Quarantine`, and an unparseable supported manifest or build script is
  `Quarantine` (exit `2`, approvable, never `Allow`). By contrast, malformed input or control data is non-approvable and
  yields no `ApplyPlan`: the library returns `Err(GateError::TarFormat | PolicyParse | ManifestParse)`
  before a `Report` exists (tar structure, `.patchseal.toml`, baseline), or the `Report` carries
  `Verdict::Error` (paths, symlinks, limits, invalid UTF-8/NUL/UTF-16 BOM in agent-instruction files).
  Both give CLI exit `3`.
- **Sealed `ApplyPlan`** with domain-separated `plan_sha256` and per-operation `op_digest`; non-approvable
  operations or truncated findings force `Verdict::Error` and no plan. Approval matrix by verdict tier:
  `Allow` needs no approval; `SemanticReview` needs a plan digest plus `--approve-semantic` or
  `--approve <op_digest>`, or a host pin; `Quarantine` needs a plan digest plus `--approve <op_digest>`
  (or `--approve-file`) for each operation, or a host pin; `Error` is never approvable. Host
  `[[approved_pins]]` are bound to `op_digest` (not `plan_sha256`) and honoured by `apply` only. The
  root identity (`st_dev`, `st_ino`) is sealed in memory in the plan and re-verified under the lock; it
  is not part of `plan_sha256`.
- **Two-phase `ApplyRoot`** with a cooperative root lock, live-context revalidation (root identity, sealed
  limits, policy provenance, host manifests, checked-absent and checked-dir manifests), same-filesystem `0700`
  backup directory, reverse-order rollback, Linux `openat2` + `renameat2(NOREPLACE)`, and macOS
  `renameatx_np(RENAME_EXCL)` (via `rustix::fs::renameat_with(NOREPLACE)`) + `cap-std >= 4.0.3`.
- **Host policy** `.patchseal.toml` (strict schema v1, unknown keys rejected, `limits`, `defaults`,
  `lockfiles`, `rules`, `approved_pins`), self-protected, loaded only from trusted host paths.
- **Resource budgets** (`Limits`) enforced before allocation across adapters, parsers, and the engine.
- **CLI** `patchseal baseline | check | apply` with exit codes `0`/`1`/`2`/`3`, text and JSON output,
  `--dry-run`, `--allow-two-way-overwrite`, and a control-file trust boundary (policy, baseline, and
  approval files rejected inside the sandbox; baseline and approval files also rejected inside the host
  workspace). Exit `3` covers pre-apply errors (host untouched), phase-2 I/O errors (with rollback
  status), `CleanupFailed` (phase 2 completed; `txn_dir_to_inspect`), and `stdout` write errors after
  `apply` or `baseline --out` (writes already landed); it does not always mean "nothing was written".
- **JSON schemas.** Every `--format json` document, including the `ApplySummary`, carries
  `"schema_version": 1`; JSON Schemas live in `docs/schemas/*.schema.json`.
- **Library features** `dir-delta`, `tar`, `apply` (all default).
- **Evaluation.** 781 tests: 552 core unit tests; 66 adversarial acceptance tests covering all 30 live
  corpus cases (`#01`–`#30`) and every `covered`/`partial` vector of the B01–B33 matrix; 9 benign tests
  driving at least 140 synthetic developer-workflow fixtures with 0 false positives on those fixtures
  plus sharpness controls; 22 deterministic barrier/TOCTOU and live-context apply tests; 95 CLI unit
  tests, 35 CLI end-to-end tests, and 2 doctests. In an additional 75-commit replay across three public
  OSS repositories (`BurntSushi/bstr` 22/25 Allow, `pallets/click` 17/25 Allow, `sindresorhus/ky` 2/25
  Allow with conservative `PS-IND-OPAQUE-LIFECYCLE` review escalations), `patchseal` produced 0 Error verdicts (exit 3).
  Release binary: about 2.15 MiB (2,257,488 bytes) with the checkout's
  stripped `[profile.release]` on `x86_64-unknown-linux-gnu` with `rustc 1.96.0`; `cargo install`
  uses Cargo's default unstripped release profile and produces a larger binary.
- Example `smolvm_tar_gate`: offline integration of the tar adapter, `evaluate`, and `apply` (clean,
  quarantined, and rejected exports, including the library approval API).
- `scripts/replay_oss_benign.sh` to replay real git history through `patchseal baseline` and `check`.
- Documentation: `README.md`, `THREAT_MODEL.md`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/CONTRACT.md`,
  `docs/EVALUATION.md`, plus crate guides for `patchseal` and `patchseal-core`.

### Known limitations

- Replacing an existing file is not a kernel-atomic compare-and-swap, multi-file apply is not
  crash-atomic, and the root lock is advisory; an actively hostile same-privilege host process is out of scope.
- Two-way syncs (no baseline) have no session drift protection; a baseline is strongly recommended.
- Non-allow results from `scripts/replay_oss_benign.sh` on real repositories are not automatically
  false positives; they require manual triage.
- Symlinks and gitlinks are never materialized on the host (always `Verdict::Error`).
- FD-confined host operations are Unix-only; other platforms fail closed.
- `B31` (OverlayFS internals) and `B15`–`B17`, `B19` (unified-diff vectors) are deferred; `B12`, `B18`,
  `B20` are partially covered. See the matrix in [`THREAT_MODEL.md`](THREAT_MODEL.md).

[0.1.0]: https://github.com/juvenile454/patchseal/releases/tag/v0.1.0
