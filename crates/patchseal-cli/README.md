# patchseal

Deterministic host-boundary patch gate **CLI**: inspect and safely apply what an AI coding agent
changed in a sandbox (`git worktree`, container copy, `smolvm` tar export, microVM workspace)
before it reaches your host workspace.

MSRV `1.88` · `#![forbid(unsafe_code)]` · `Apache-2.0 OR MIT` · pure Rust, 2.15 MiB (2.25 MB,
2,249,504 bytes) stripped release binary on `x86_64-unknown-linux-gnu`.

```bash
cargo install --locked patchseal      # from a checkout: cargo install --locked --path crates/patchseal-cli
```

## Commands

```text
patchseal baseline --to <host-dir> --out <manifest.json> [--worktree] [--include-gitignored] [--policy <file>] [--format text|json]
patchseal check    (--from <sandbox-dir> | --tar <archive.tar|->) --to <host-dir> [--baseline <manifest.json>] [--prune-missing] [--worktree] [--include-gitignored] [--policy <file>] [--format text|json]
patchseal apply    (same inputs as check) [--expect-plan <hex64>] [--approve <hex64>]... [--approve-file <json>] [--approve-semantic] [--dry-run]
```

| Exit | Meaning |
|---:|---|
| `0` | Allow / success |
| `1` | Semantic review required |
| `2` | Quarantine (explicit per-operation approval required) |
| `3` | Error: non-approvable verdict, bad input, drift, or I/O failure |

`stdout` carries only the structured report/summary; diagnostics go to `stderr`.

## Quickstart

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

# Save the export to a file outside --to and --from; GNU tar, or `--format ustar` with macOS bsdtar.
tar --exclude=./.git -cf "$CTRL/sandbox.tar" -C <sandbox-workspace> .
patchseal check --tar "$CTRL/sandbox.tar" --to ~/code/myproject \
    --baseline "$CTRL/baseline.json" --prune-missing
patchseal apply --tar "$CTRL/sandbox.tar" --to ~/code/myproject \
    --baseline "$CTRL/baseline.json" --prune-missing --expect-plan <plan_sha256> [--approve <op_digest> ...]
```

> **Warning: `--prune-missing` deletes every in-scope host path that is missing from the sandbox
> export.** `.gitignore` is never consulted: host-only ignored files outside the six default excluded
> directories (`.direnv`, `.venv`, `__pycache__`, `node_modules`, `target`, `venv`) are in scope and are
> deleted if absent from the sandbox. Seed the sandbox from a full in-scope copy of the host, and review
> the planned deletions with `--format json` or `apply --dry-run` first. `apply --tar -` reads stdin and
> needs the exact same bytes as `check`, so prefer a saved file.

Rules worth knowing:

- Pass `--worktree` and `--include-gitignored` consistently to `baseline`, `check`, and `apply`; the transfer scope is part of the baseline and mismatches are rejected. `--worktree` ignores (skips, never transfers) a verified top-level `.git` worktree pointer file (`gitdir: …`).
- `--policy`, `--baseline`, and `--approve-file` are rejected if they live inside `--from`; `--baseline`, `baseline --out`, and `--approve-file` are also rejected inside `--to`.
- `--approve` and `--approve-semantic` always require `--expect-plan`. Exit code `3` (`Error`) is never approvable.
- Without `--baseline`, `check` is a read-only two-way inspection and deletions are refused.
- Text output prints a summary plus every flagged (non-`Allow`) operation with its `op_digest`; use `--format json` to inspect every operation, including `Allow` writes and deletions.

An optional host-owned `.patchseal.toml` in the `--to` directory (or `--policy <file>`) tunes limits,
lockfile sources, extra quarantine globs, and pinned approvals; it is self-protected against edits
from the sandbox.

## Links

- Workspace README (full guide, evaluation table, scope boundaries): <https://github.com/juvenile454/patchseal#readme>
- Threat model: <https://github.com/juvenile454/patchseal/blob/main/THREAT_MODEL.md>
- Technical contract: <https://github.com/juvenile454/patchseal/blob/main/docs/CONTRACT.md>
- Library: [`patchseal-core`](https://crates.io/crates/patchseal-core)

Licensed under either of Apache License 2.0 or MIT at your option.
