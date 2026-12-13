# patchseal

Deterministic host-boundary patch gate **CLI**: inspect and safely apply what an AI coding agent
changed in a sandbox (`git worktree`, container copy, `smolvm` tar export, microVM workspace)
before it reaches your host workspace.

MSRV `1.88` · `#![forbid(unsafe_code)]` · `Apache-2.0 OR MIT` · pure Rust, no C toolchain.

```bash
cargo install --locked patchseal      # from crates.io
cargo install --locked --path crates/patchseal-cli    # from a checkout of the repository
```

Binary size depends on the build profile. The repository's `[profile.release]` (`opt-level = "s"`,
thin LTO, `codegen-units = 1`, `strip = true`) produces a stripped binary of about 2.15 MiB
(2,257,488 bytes) on `x86_64-unknown-linux-gnu` (measured with `rustc 1.96.0`). The
published crate does not carry that workspace profile, so `cargo install patchseal` builds with
Cargo's default release profile, which is **not stripped** and gives a noticeably larger binary.
GitHub release archives, when published, are built from the repository profile.

## Commands

```text
patchseal baseline --to <host-dir> --out <manifest.json> [--worktree] [--include-gitignored] [--policy <file>] [--format text|json]
patchseal check    (--from <sandbox-dir> | --tar <archive.tar|->) --to <host-dir> [--baseline <manifest.json>] [--prune-missing] [--worktree] [--include-gitignored] [--policy <file>] [--format text|json]
patchseal apply    (same inputs as check) [--expect-plan <hex64>] [--approve <hex64>]... [--approve-file <json>] [--approve-semantic] [--allow-two-way-overwrite] [--dry-run]
```

| Exit | Meaning |
|---:|---|
| `0` | Allow / success |
| `1` | Semantic review required |
| `2` | Quarantine (explicit per-operation approval required) |
| `3` | Error (see below) |

Exit `3` does **not** always mean "nothing was written". It covers four classes:

1. **Pre-apply errors** (non-approvable verdict, bad input or control files, `--expect-plan`
   mismatch, unknown `--approve` pin, pre-apply base drift, I/O failure before the first mutation):
   the host is untouched.
2. **`Phase2Failed`**: an I/O error or live re-verification drift during phase 2. It may also fail
   before the first mutation (`restored_count: 0`). The error reports the rollback status,
   `succeeded` or `partial_failure`; on `partial_failure` the remaining transaction directory is
   named for manual inspection and its backup files may have been partially cleaned up.
3. **`CleanupFailed`**: phase 2 completed (the host may have been modified as planned) but removing
   the transaction directory failed (cleanup may have partially removed temporary or backup files);
   inspect the reported `txn_dir_to_inspect` manually before retrying.
4. **`stdout` write errors after the mutation**, from `apply` or `baseline --out`: the writes already
   landed, and `stdout` may be empty or truncated. Inspect `stderr` before retrying.

The host root identity `(st_dev, st_ino)` is sealed in memory inside the `ApplyPlan` and re-verified
under the root lock; it is not hashed into `plan_sha256`.

`stdout` carries only the structured report/summary; diagnostics go to `stderr`. JSON output
(`--format json`) carries `"schema_version": 1` on every document, including the `apply` summary;
the schemas are published as `docs/schemas/*.schema.json` in the repository.

## Quickstart

> **Warning: prefer a three-way `--baseline` for every real `apply`.** The baseline records the state
> the agent started from, so host-side changes made meanwhile are detected as conflicts instead of
> being overwritten. Without `--baseline` the sync is *two-way* with no session drift protection:
> deletions and renames are always refused (`BaselineRequired`); overwriting an existing file or
> changing its mode is refused by default and needs `--allow-two-way-overwrite --expect-plan
> <plan_sha256>` (or `expect_plan_sha256` in `--approve-file`), with a `stderr` warning on a real
> apply; purely new files can still be created.

```bash
CTRL="$(mktemp -d)"                                   # control files stay outside both trees
git worktree add ../myproject-agent -b agent/task     # review workflow only, NOT an isolation sandbox
patchseal baseline --to . --out "$CTRL/baseline.json" --worktree

# ... the agent works in ../myproject-agent (run it in a real container or microVM) ...

patchseal check --from ../myproject-agent --to . --baseline "$CTRL/baseline.json" --worktree
patchseal apply --from ../myproject-agent --to . --baseline "$CTRL/baseline.json" --worktree \
    --expect-plan <plan_sha256> [--approve <op_digest> ...]
```

`smolvm` / tar workflow (a separate flow with its own baseline, captured **without** `--worktree`;
reusing a `--worktree` baseline fails with `transfer scope mismatch`, exit `3`):

```bash
CTRL="$(mktemp -d)"
patchseal baseline --to ~/code/myproject --out "$CTRL/baseline.json"

# Save the export to a file outside --to and --from. Use GNU tar, or on macOS
# `COPYFILE_DISABLE=1 tar --format ustar ...` (bsdtar) so the archive matches the accepted profile.
tar --exclude=./.git -cf "$CTRL/sandbox.tar" -C <sandbox-workspace> .
patchseal check --tar "$CTRL/sandbox.tar" --to ~/code/myproject \
    --baseline "$CTRL/baseline.json" --prune-missing
patchseal apply --tar "$CTRL/sandbox.tar" --to ~/code/myproject \
    --baseline "$CTRL/baseline.json" --prune-missing --expect-plan <plan_sha256> [--approve <op_digest> ...]
```

> **Warning: `--prune-missing` deletes every in-scope host path that is recorded in the baseline but
> missing from the sandbox export.** `.gitignore` is never consulted: host-only ignored files outside
> the six default excluded directories (`.direnv`, `.venv`, `__pycache__`, `node_modules`, `target`,
> `venv`) are in scope and are deleted if they were in the baseline and are absent from the sandbox.
> Host files created *after* the baseline are not in it and are preserved. Seed the sandbox from a
> full in-scope copy of the host. `apply --tar -` reads stdin and needs the exact same bytes as
> `check`, so prefer a saved file.
>
> **Preview deletions with `patchseal check --format json`** and exactly the same input and scope
> flags: it lists every path, including `Allow` writes and deletes. `apply --dry-run` is not a
> per-path preview; it checks preconditions and reports counters only. A directory scan (`--from`) can
> also emit deletes without `--prune-missing` when a path changes type (for example file to directory).

Rules worth knowing:

- Pass `--worktree` and `--include-gitignored` consistently to `baseline`, `check`, and `apply`; the transfer scope is part of the baseline and mismatches are rejected. `--worktree` ignores (skips, never transfers) a verified top-level `.git` worktree pointer file (`gitdir: …`).
- `--policy`, `--baseline`, and `--approve-file` are rejected if they live inside `--from`; `--baseline`, `baseline --out`, and `--approve-file` are also rejected inside `--to`.
- Approvals follow one matrix. `Allow` (exit `0`): none needed (`--expect-plan` optional; under two-way mode, modifying existing files still needs `--baseline`, or `--allow-two-way-overwrite --expect-plan`). `SemanticReview` (exit `1`): `--approve-semantic` plus a plan digest (`--expect-plan` or `--approve-file`), or `--approve <op_digest>` plus a plan digest, or a host `[[approved_pins]]` entry. `Quarantine` (exit `2`): `--approve <op_digest>` (or `--approve-file`) plus a plan digest for each quarantined operation, or a host `[[approved_pins]]` entry. `Error` (exit `3`): never approvable, no plan.
- `--approve` and `--approve-semantic` always require a plan digest. `apply` re-reads and re-evaluates the inputs itself, so without `--expect-plan` the drift protection only covers that single `apply` run, not the time since a separate `check`. Pass `--expect-plan` to apply exactly what you reviewed.
- Host `[[approved_pins]]` are bound to an `op_digest`, not to `plan_sha256`: they stay valid across changing plans and unrelated sibling files, do not change `check`'s exit code (only `apply` accepts them), and are revoked by removing them from `.patchseal.toml`, which also invalidates earlier plans.
- Malformed *input or control data* (tar, paths, policy, baseline, `--approve-file`) is exit `3` and never approvable. An unparseable supported project manifest (`package.json`, `Cargo.toml`, ...) is exit `2` (`Quarantine`), approvable but never `Allow`.
- Without `--baseline`, `check` is a read-only two-way inspection: deletions and renames are refused (`BaselineRequired`).
- Text output prints a summary plus every flagged (non-`Allow`) operation with its `op_digest`; use `--format json` to inspect every operation, including `Allow` writes and deletions.

An optional host-owned `.patchseal.toml` in the `--to` directory (or `--policy <file>`) tunes limits,
lockfile sources, extra quarantine globs, and pinned approvals; it is self-protected against edits
from the sandbox.

## Links

- Workspace README (full guide, evaluation table, scope boundaries): <https://github.com/juvenile454/patchseal#readme>
- Threat model: <https://github.com/juvenile454/patchseal/blob/main/THREAT_MODEL.md>
- Technical contract: <https://github.com/juvenile454/patchseal/blob/main/docs/CONTRACT.md>
- Library: [`patchseal-core`](https://crates.io/crates/patchseal-core)

Licensed under either of Apache License 2.0 or MIT at your option. The `patchseal-core` library it
depends on is `(Apache-2.0 OR MIT) AND Unicode-3.0` (embedded Unicode Character Database 18.0.0
tables); binary release tarballs of this CLI bundle `THIRD_PARTY_NOTICES.txt`.
