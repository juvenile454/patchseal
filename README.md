# patchseal

**A deterministic, host-boundary patch gate for AI coding agents.**

`patchseal` sits between an *untrusted* agent sandbox (a `git worktree`, a container copy, a
`smolvm` tar export, a microVM workspace) and your *trusted* host workspace. It inspects what the
agent changed, classifies every operation, and writes to the host automatically only when no
operation touches a known silent-execution surface (and any change to a supported manifest or
lockfile is positively proven benign). Everything else needs your explicit approval, pinned to the
exact `plan_sha256`: per-operation `op_digest` pins, a plan-pinned `--approve-semantic` group approval
for `SemanticReview` operations, or a host-owned `[[approved_pins]]` entry in `.patchseal.toml`. Known execution surfaces are escalated to `SemanticReview` or
`Quarantine`. Malformed *input* (a broken tar, an invalid path, a bad policy, baseline or approval
file) is a non-approvable `Error`; a supported project manifest that cannot be parsed is a
`Quarantine`, never an `Allow`.

It is built to stop **silent** host-side code execution: the things that fire when you merely open
a folder in an editor, run `git`, start a shell or an agent, or run `npm install`.

- **Deterministic.** No model, no network, no heuristic scoring. Same input, same verdict, same digests.
- **Small and auditable.** Pure Rust, `#![forbid(unsafe_code)]`, no C toolchain, no `serde_derive`/`syn` in the active build graph. About 2.15 MiB for the checkout's stripped `[profile.release]` build ([measurement details](#reproducible-evaluation)); `cargo install` uses Cargo's default, unstripped release profile and produces a larger binary.
- **Fail-closed.** Known execution surfaces are escalated, supported manifests are allowed only when proven benign (an unparseable one is quarantined), and malformed input is a non-approvable error. Files outside its documented rule set are not inspected for execution semantics (see [limits](#what-patchseal-does-not-protect-against)).
- **Boring defaults.** Ordinary source, test, and docs edits pass with exit code `0` on the 140+
  synthetic fixtures and on typical Rust/Python history. Projects with opaque `package.json` lifecycle
  scripts (such as `"prepare": "npm run build"`) conservatively escalate to `SemanticReview` (see
  [Reproducible evaluation](#reproducible-evaluation)).

> [!NOTE]
> Status: `0.1.0`, not yet released or published to crates.io. MSRV `1.88`, Rust edition 2024.
> Licensing: the workspace and the `patchseal` CLI are `Apache-2.0 OR MIT`. The `patchseal-core`
> library is `(Apache-2.0 OR MIT) AND Unicode-3.0` because it embeds generated Unicode Character
> Database 18.0.0 tables (see [License](#license)).

## 30-second quickstart

> [!NOTE]
> Run the commands in this section from a checkout of this repository (`patchseal` is not on
> crates.io yet).

### 1. Zero setup: the library demo

```bash
cargo run -p patchseal-core --locked --example smolvm_tar_gate
```

Runs offline in seconds against a throwaway directory: a clean tar export is applied, a hostile one
(`.vscode` auto-run task, deleted agent settings) is quarantined and refused without approval, and a
symlink attack is rejected with no plan. Source:
[`crates/patchseal-core/examples/smolvm_tar_gate.rs`](crates/patchseal-core/examples/smolvm_tar_gate.rs).

### 2. Self-contained CLI demo (temporary directories, no placeholders)

```bash
cargo build --release --locked -p patchseal
export PATH="$PWD/target/release:$PATH"

DEMO="$(mktemp -d)"
mkdir "$DEMO/host" "$DEMO/sandbox" "$DEMO/ctrl"      # ctrl: control files live OUTSIDE both trees
echo 'fn main() {}' > "$DEMO/host/main.rs"
cp -a "$DEMO/host/." "$DEMO/sandbox/"                 # the "agent" starts from a copy of the host
patchseal baseline --to "$DEMO/host" --out "$DEMO/ctrl/baseline.json"

# The "agent" edits a source file and also drops an IDE task:
echo 'fn main() { println!("hi"); }' > "$DEMO/sandbox/main.rs"
mkdir "$DEMO/sandbox/.vscode"
echo '{"version":"2.0.0","tasks":[]}' > "$DEMO/sandbox/.vscode/tasks.json"

patchseal check --from "$DEMO/sandbox" --to "$DEMO/host" --baseline "$DEMO/ctrl/baseline.json"
echo "exit code: $?"                                  # 2 = Quarantine
```

The `main.rs` edit alone would be `Allow`; the `.vscode` files are a folder-open execution surface,
so the plan is quarantined and nothing is written to `$DEMO/host`. Output (abridged; real output
prints full 64-char hex digests and a copy-pasteable apply hint):

```text
Verdict: QUARANTINE (exit 2)
Sync mode: three_way (baseline f4a3dd98…)
Policy SHA-256: 5bbfca28…
Plan SHA-256:   ccb654a1…

Operations: 3 total, 2 with findings or review required
  [QUARANTINE_HARD / QUARANTINE] op_digest=02cef51e… create_dir ".vscode"
    - [high] PS-TIER1-IDE: VS Code workspace configuration (.vscode) can execute code on host
  [QUARANTINE_HARD / QUARANTINE] op_digest=6099a354… upsert_file ".vscode/tasks.json"
    - [high] PS-TIER1-IDE: VS Code workspace configuration (.vscode) can execute code on host

To apply after review, pin the plan digest and each quarantined op_digest:
  patchseal apply ... --expect-plan <plan_sha256> --approve <op_digest> --approve <op_digest>
```

### 3. Real-repo workflow template (`git worktree`)

> [!WARNING]
> **Use a three-way `--baseline` for every real `apply`.** The baseline records the state the agent
> started from, so changes you made on the host in the meantime are detected as conflicts instead of
> being overwritten, and deletions are checked against it. Without `--baseline` the sync is
> *two-way* and has no session drift protection:
>
> - deletions and renames are **always refused** (`BaselineRequired`);
> - overwriting an existing host file or changing its mode is **refused by default**, even when the
>   verdict is `Allow`. It needs the explicit opt-in `--allow-two-way-overwrite` together with
>   `--expect-plan <plan_sha256>` (or `expect_plan_sha256` in `--approve-file`), and a real apply
>   prints a warning on `stderr`;
> - purely new files and directories can still be created.

```bash
# 1. Install the CLI (or keep using target/release/patchseal from the step above).
cargo install --locked --path crates/patchseal-cli

# 2. Control files (baseline, approvals) live OUTSIDE both the sandbox and the host tree.
CTRL="$(mktemp -d)"

# 3. From a CLEAN checkout of your project: create the agent's worktree and capture a baseline.
cd ~/code/myproject
git worktree add ../myproject-agent -b agent/task
patchseal baseline --to . --out "$CTRL/baseline.json" --worktree

# 4. ... let the agent work in ../myproject-agent ...

# 5. Inspect the delta. Read-only; prints a verdict, a plan_sha256 and every operation.
#    `--format json` lists every path, including plain `Allow` writes, so this is "the plan you reviewed".
patchseal check --from ../myproject-agent --to . --baseline "$CTRL/baseline.json" --worktree --format json

# 6a. Verdict ALLOW (exit 0): apply, pinning the plan you just reviewed.
patchseal apply --from ../myproject-agent --to . --baseline "$CTRL/baseline.json" --worktree \
    --expect-plan <plan_sha256>

# 6b. Verdict QUARANTINE (exit 2) after you reviewed the findings: approve exact operations.
patchseal apply --from ../myproject-agent --to . --baseline "$CTRL/baseline.json" --worktree \
    --expect-plan <plan_sha256> --approve <op_digest> --approve <op_digest>
```

> [!WARNING]
> **`git worktree` is a convenient review workflow, not an isolation sandbox.** An agent running in a
> worktree still has your user's full filesystem and network access. Run the agent itself in a real
> container or microVM (for example `smolvm`) and use `patchseal` at the point where its output
> crosses back into your host workspace.

Notes:

- Pass `--worktree` to `baseline`, `check`, and `apply` consistently: it is part of the transfer scope and
  a mismatch is rejected. It makes `patchseal` ignore (skip, never transfer) a verified top-level `.git`
  *file* (`gitdir: …`) and nothing else under `.git`.
- Take the baseline from the same state the sandbox started from (a clean checkout). If the host has
  uncommitted edits the agent never saw, they differ from the sandbox and show up as conflicts or reverts.
- Without `--baseline`, `check` runs in a two-way inspection mode (see the warning above): deletions
  and renames are refused, and overwriting existing host files needs `--allow-two-way-overwrite`
  plus a plan digest. Use a baseline for anything destructive (`--prune-missing`, deletes).
- `check` and `apply` are separate runs: `apply` re-reads the inputs and re-evaluates them. Without
  `--expect-plan`, the sealed `BaseExpectation`s only protect against host drift *during that one
  `apply` run*, not between an earlier `check` and a later `apply`. Pass `--expect-plan` to apply
  exactly what you reviewed.
- Text output prints a summary plus every flagged (non-`Allow`) operation with its `op_digest` and
  findings. Use `--format json` to inspect every individual operation, including `Allow` writes and
  deletions (`plan_sha256`, `op_digest`, per-operation findings).

## `smolvm` / tar sandbox workflow

`patchseal check --tar` reads a tar stream (`-` is standard input) or file and applies a fail-closed
producer profile: POSIX `ustar` and GNU tar headers, regular files, directories, and symlinks (which are
then rejected by policy). Global PAX headers, hardlinks, device nodes, sparse files, duplicate paths, and
trailing garbage are refused, and size limits are checked before anything is allocated. This is the
`tar -cf - -C <dir> .` output that `smolvm` produces.

```bash
CTRL="$(mktemp -d)"
# Baseline WITHOUT --worktree (the tar flow has no worktree pointer file).
patchseal baseline --to ~/code/myproject --out "$CTRL/baseline.json"

# Export the sandbox workspace to a file OUTSIDE both --to and --from, then gate it:
tar --exclude=./.git -cf "$CTRL/sandbox.tar" -C <sandbox-workspace> .
patchseal check --tar "$CTRL/sandbox.tar" --to ~/code/myproject \
    --baseline "$CTRL/baseline.json" --prune-missing

# Apply exactly the bytes you checked:
patchseal apply --tar "$CTRL/sandbox.tar" --to ~/code/myproject \
    --baseline "$CTRL/baseline.json" --prune-missing --expect-plan <plan_sha256> [--approve <op_digest> ...]
```

- Pass `--exclude=./.git` when the sandbox ran git commands; otherwise its `.git` content is part of the
  export and is quarantined by policy.
- `apply --tar -` reads standard input and therefore needs the *exact same bytes* as `check`. Save the
  export to a file (outside `--to` and `--from`) and pass that file to both commands.
- Use GNU `tar`, or on macOS `COPYFILE_DISABLE=1 tar --format ustar ...` (bsdtar), so the archive
  matches the accepted profile. Without `COPYFILE_DISABLE=1`, bsdtar may add AppleDouble (`._*`)
  entries or extended-attribute headers that are not part of the sandbox's content.

> [!WARNING]
> **`--prune-missing` deletes every in-scope host path that is present in the baseline but missing
> from the sandbox export.** `.gitignore` is never consulted: host-only ignored files outside the six
> default excluded directories (`.direnv`, `.venv`, `__pycache__`, `node_modules`, `target`, `venv`)
> **are in scope**; if they were in the baseline and the sandbox does not contain them, they are
> deleted. Pruning only considers entries recorded in the baseline within the same `TransferScope`:
> host files created *after* the baseline was captured are not in it and are preserved. Seed the
> sandbox from a full in-scope copy of the host.
>
> **Preview the deletions with `patchseal check --format json`**, using exactly the same input and
> scope flags (`--tar`/`--from`, `--baseline`, `--prune-missing`, `--worktree`,
> `--include-gitignored`, `--policy`). It lists every path, including `Allow` writes and deletes.
> `apply --dry-run` is *not* a per-path preview: it runs the preconditions and reports only
> counters.

`--prune-missing` turns "present in the baseline, absent from the archive" into deletions. It is only
accepted together with a complete three-way baseline that was captured with the same transfer scope.
Note that a `DirectoryDelta` can also emit deletions *without* `--prune-missing` when a path changes
type (for example a file replaced by a directory): that is why the full `check --format json` review
matters even when you do not prune.
For a library-level version of this flow (clean, quarantined, and rejected exports against a throwaway
directory, including the programmatic approval API), see
[`crates/patchseal-core/examples/smolvm_tar_gate.rs`](crates/patchseal-core/examples/smolvm_tar_gate.rs).

## Verdicts and exit codes

| Exit | Verdict | Meaning | What `apply` needs |
|---:|---|---|---|
| `0` | `Allow` | Ordinary edits, or a semantic change that was *positively proven* benign | No policy approval. `--expect-plan` is optional (verified if you pass it). In two-way mode, modifying existing files additionally needs `--baseline`, or `--allow-two-way-overwrite --expect-plan <plan_sha256>` |
| `1` | `SemanticReview` | Gray zone: mode-only change, new dependency, review-only files such as `Makefile`, opaque `package.json` lifecycle scripts (`PS-IND-OPAQUE-LIFECYCLE`), parseable manifest edits that are not proven benign | Plan digest (`--expect-plan <plan_sha256>`, or `expect_plan_sha256` in `--approve-file`) **plus** `--approve-semantic` **or** `--approve <op_digest>` for each such operation; **or** a host `[[approved_pins]]` entry |
| `2` | `Quarantine` | Host-execution surface: `.git/**`, IDE tasks, CI workflows, shell/env files, agent instruction files, executable binaries, git/package-manager hooks; also an *unparseable* supported project manifest or build script | Plan digest **plus** `--approve <op_digest>` (or `approved_ops`/`pins` in `--approve-file`) for **each** quarantined operation; **or** a host `[[approved_pins]]` entry. `--approve-semantic` never approves `Quarantine` |
| `3` | `Error` | Input, structure, or control-file errors: traversal and other invalid paths, symlinks, special files, limit violations, malformed archives (`TarFormat`), invalid `.patchseal.toml` (`PolicyParse`), baseline (`ManifestParse`) or `--approve-file`, invalid UTF-8 / NUL / UTF-16 BOM in an agent-instruction file, and other non-approvable operations. Also apply-time failures, see below | **Never approvable**, and no `ApplyPlan` is produced |

**Parse errors are not all the same.** What fails to parse decides the verdict:

| What is malformed | Verdict | Approvable? |
|---|---|---|
| Delta structure or control input: tar stream, paths, symlinks, limits, `.patchseal.toml`, baseline manifest, `--approve-file`, agent-instruction encoding | `Error` (exit `3`) | No |
| A supported project manifest or build script that cannot be parsed: `package.json`, `package-lock.json`, `Cargo.toml`, `Cargo.lock`, `build.rs`, `pyproject.toml` | `Quarantine` (exit `2`) | Yes, per `op_digest` after review. Never `Allow` |
| A manifest edit that parses but is not *positively proven* benign | `SemanticReview` (exit `1`) or `Quarantine` (exit `2`) | Yes. Never `Allow` |

For example, a sandbox that leaves a malformed `package.json` produces exit `2` (`Quarantine`, rule
`PS-PKG-PARSE`, explicitly approvable after you looked at the file), whereas a malformed tar archive,
or an unknown key in `.patchseal.toml`, produces exit `3` (`Error`, not approvable).

**Exit `3` does not always mean "nothing was written".** It covers four classes; read `stderr`
(and the JSON error object with `--format json`) before you retry:

1. **Pre-apply errors** (`Verdict::Error`, bad arguments or control files, `--expect-plan` mismatch,
   unknown `--approve` pin, pre-apply base drift, failed precondition checks, I/O errors before the
   first mutation): the host is untouched.
2. **`Phase2Failed`** (I/O errors, or live re-verification drift, during the mutation phase): it may
   also fail before the first write (`restored_count: 0`). The failure message reports the rollback
   status, `succeeded` or `partial_failure`. After `partial_failure` the remaining transaction
   directory is named for manual inspection (backup files in it may have been partially cleaned up);
   inspect the host and that directory manually.
3. **`CleanupFailed`**: phase 2 completed (the host may have been modified as planned), but removing the
   transaction directory failed; cleanup may have partially removed temporary or backup files. The error
   reports `txn_dir_to_inspect`; inspect and remove it by hand. Do not blindly re-run `apply`.
4. **`stdout` write errors after the mutation** (a closed pipe or full disk while printing the
   `apply` summary, or after `baseline --out` has written its manifest): the writes already
   landed, and `stdout` may be empty or truncated. `stderr` states what had happened; inspect it
   before retrying.

How the verdict is made:

- **Positive `ALLOW` proofs.** `package.json` / `package-lock.json`, `Cargo.toml` / `Cargo.lock` / `build.rs`
  and `pyproject.toml` are downgraded to `Allow` only when the pre-to-post change is proven benign (for
  example a SemVer bump, a same-registry lockfile update, a structurally identical `build.rs`). Removed
  integrity hashes, new sources, new build scripts, or any parse failure escalate (a parse failure is a
  `Quarantine`). There is no catch-all "info" bucket.
- **Cumulative findings.** Path rules, Unicode/Bidi scanning, binary magic, host-manifest indirection
  (a new `scripts/setup.js` that your existing `package.json` points at) and semantic analyzers all run on
  every operation; the verdict is the worst result.
- **Three-way model.** With a baseline `B`, sandbox `S` and host `H`, a path is only changed when
  `H == B`. If `H` drifted away from `B` and `S` disagrees with both, the operation is a conflict
  and `apply` refuses it instead of overwriting your edits.
- **Sealed plans.** `check` emits a `plan_sha256` that binds the sync mode, transfer scope, policy
  digest, consulted host manifests, and every operation (`op_digest`: path, kind, expected
  pre-image, post-image hash/mode). `apply` re-derives everything and refuses on any mismatch; approvals are
  pins on those digests, so content swapped after review cannot ride on an earlier approval. The
  identity of the host root (`st_dev`, `st_ino`) is sealed in memory inside the `ApplyPlan` and
  re-verified under the root lock; it is *not* part of the hashed `plan_sha256`.
- **Host-owned `[[approved_pins]]`.** A pin in `.patchseal.toml` approves one exact `op_digest` (path,
  kind, pre-image, post-image). It is bound to the operation, **not** to `plan_sha256`, so it keeps
  working when the rest of the plan changes or unrelated sibling files differ. Pins only count for
  `apply`; `check` still reports the same verdict and exit code. To revoke a pin, delete it from
  `.patchseal.toml`: that changes `policy_sha256`, which invalidates every previously sealed plan.
- **Two-phase apply.** `apply` locks the workspace root, verifies every precondition, then mutates through
  directory file descriptors only (Linux `openat2` + `renameat2(NOREPLACE)`; macOS `renameatx_np(RENAME_EXCL)`
  via `rustix::fs::renameat_with(NOREPLACE)` + `cap-std`). Existing files are first backed up into a
  private `0700` directory on the same filesystem, and any mid-apply failure triggers a reverse-order
  rollback.

## Reproducible evaluation

Everything below is runnable offline. Numbers come from `cargo test` on `x86_64-unknown-linux-gnu`
with `rustc 1.96.0`; nothing is estimated.

| What | Result | Reproduce |
|---|---|---|
| Adversarial acceptance corpus: all 30 live cases (`#01`–`#30`) plus every `covered`/`partial` vector of the B01–B33 matrix | 66 tests pass | `cargo test -p patchseal-core --all-features --locked --test corpus_adversarial` |
| **Synthetic** benign developer fixtures (at least 140): source edits, SemVer bumps, docs, assets, Unicode names, dotfiles, deletions; two-way, three-way, and GNU `tar` three-way modes; plus sharpness controls proving the gate was not loosened | 0 false positives on these hand-written fixtures (driven by 9 test functions) | `cargo test -p patchseal-core --all-features --locked --test corpus_benign` |
| Deterministic barrier/TOCTOU and live-context regression tests for `apply` | 22 tests pass | `cargo test -p patchseal-core --all-features --locked --test apply_toctou` |
| CLI: argument parsing, exit codes, stream contract (95 unit + 35 subprocess end-to-end) | 130 tests pass | `cargo test -p patchseal --locked` |
| Whole workspace | 781 tests pass (552 core unit, 22 TOCTOU/apply, 66 adversarial, 9 benign test functions covering the 140+ fixtures, 2 doctests, 95 CLI unit, 35 CLI end-to-end) | `cargo test --workspace --all-features --locked` |
| Release binary size | About 2.15 MiB (2,257,488 bytes) with the checkout's `[profile.release]` (`opt-level = "s"`, thin LTO, `codegen-units = 1`, `strip = true`), `x86_64-unknown-linux-gnu`, `rustc 1.96.0`. `cargo install patchseal` builds the published crate, which does not carry the workspace's `[profile.release]`, with Cargo's default (unstripped) release profile, so the installed binary is larger | `cargo build --release --locked -p patchseal && ls -l target/release/patchseal` |

The benign corpus is **synthetic**: hand-written fixtures that model ordinary developer changes. It
shows the gate does not flag those patterns; "0 false positives" applies to those fixtures only.

In an additional 75-commit replay across three independent public OSS repositories using
`scripts/replay_oss_benign.sh --max-commits 25` (pinned commits: `BurntSushi/bstr` @ `cb7e1d40741ce6415233d1cd4e211c0cae179165`,
`pallets/click` @ `656c391b60c93f2cb052967f7e9c66a8d678900d`, `sindresorhus/ky` @
`1feef4d0774c3704a5bf1e36f3c9f4e10367b72a`), `patchseal` produced **0 Error verdicts (exit 3)**:

- `BurntSushi/bstr` (Rust): **22/25 `Allow`**, 2 `SemanticReview` (dependency/feature and workspace
  path-dependency edits), 1 `Quarantine` (`.github/workflows`).
- `pallets/click` (Python): **17/25 `Allow`**, 4 `SemanticReview` (`uv.lock`, no lockfile analyzer in
  v0.1; `pyproject.toml` edits were proven benign), 4 `Quarantine` (`.github/workflows`).
- `sindresorhus/ky` (Node/TS): **2/25 `Allow`** (pure `package.json` version bumps), 20 `SemanticReview`
  (conservative `PS-IND-OPAQUE-LIFECYCLE`, because `package.json` runs `"prepare": "npm run build"`
  which v0.1 does not resolve statically), 3 `Quarantine` (`.github/workflows` and an agent instruction file).

To measure real-world behaviour on your own repositories, replay real commit history through the gate:

```bash
cargo build --release --locked -p patchseal
scripts/replay_oss_benign.sh --repo ~/src/some-project --max-commits 25
scripts/replay_oss_benign.sh --repo https://example.org/org/project.git --commits v1.0.0..v1.1.0
```

The script exports each commit and its first parent with `git archive`, then runs `patchseal baseline` +
`patchseal check` and prints the verdict distribution. Non-allow results are not automatically false
positives (commits that legitimately edit CI workflows, IDE settings, or hooks are quarantined by design);
triage the printed findings.

Verify the dependency claims yourself: `cargo tree --workspace --all-features -e normal,build` contains
no `serde_derive` and no `syn`, and `cargo deny check` enforces the license and advisory policy.

## What `patchseal` does NOT protect against

> [!IMPORTANT]
> - **It is not a substitute for code review before you deliberately run untrusted code.** Source and test
>   edits get `Allow` by design. Reviewing a diff before `cargo test`, `npm test`, `pytest`, or running a
>   built binary is still your job. `patchseal` stops *silent* execution: opening the folder in an editor,
>   `git` commands and hooks, shell prompts, agent start-up rules, `npm install` lifecycle scripts, and hidden
>   `build.rs` / IDE / agent-instruction persistence.
> - **It only knows a documented set of silent-execution surfaces.** Policy rules target known surfaces
>   (git, IDE, agent, shell/env, CI, hook, package-manager, and build files). An editor, shell, or build
>   tool that auto-executes an unlisted file format is not caught unless you add it to
>   `rules.extra_quarantine` in `.patchseal.toml`. Please report such gaps (see
>   [`SECURITY.md`](SECURITY.md)).
> - **It does not defend against an actively hostile process on the host running with your write
>   permissions** in the target directory. Locking is cooperative and the apply step is not a
>   kernel-atomic compare-and-swap. See [`THREAT_MODEL.md`](THREAT_MODEL.md).
> - **`git worktree` alone is not an execution sandbox.** See the warning above.
> - **v0.1 scope boundaries.** Linux `OverlayFS` upper-dir input (`B31`) is planned for v0.1.1.
>   `UnifiedDiff` input (`B15`–`B17`, `B19`), SARIF 2.1.0 output, `pnpm`/`yarn`/`bun` lockfile
>   analysis, and Windows CI are planned for v0.2; until then, edits to `pnpm`/`yarn`/`bun` lockfiles
>   escalate to `SemanticReview` (`PS-REV-LOCKFILE`). v0.1 never materializes symlinks or gitlinks on
>   the host, and FD-confined host operations are Unix-only (other platforms fail closed).

## Host policy: `.patchseal.toml`

An optional, host-owned file at the root of the `--to` directory (or any path via `--policy`). It is
never read from the untrusted side, unknown keys are rejected, and the file is itself quarantined
if a delta tries to touch it.

```toml
schema_version = 1

[defaults]
include_gitignored = false      # default; never derived from an untrusted .gitignore

[limits]
max_file_bytes = 8388608        # 8 MiB instead of the 16 MiB default
max_delta_ops  = 2000

[lockfiles]
allowed_npm_hosts     = ["registry.npmjs.org"]
allowed_cargo_sources = ["registry+https://github.com/rust-lang/crates.io-index"]

[rules]
extra_quarantine = ["deploy/**", "infra/*.tf"]

# A host-owned approval bound to one exact operation (path, kind, pre- and post-image).
# It is keyed on `op_digest`, NOT on `plan_sha256`: it stays valid while the rest of the plan
# changes, approves that one operation in any later `apply`, and is revoked by deleting the entry
# (which changes the policy digest and invalidates previously sealed plans). `check` still reports
# the unapproved verdict and exit code.
# [[approved_pins]]
# op_digest = "<64 hex characters from a previous `patchseal check`>"
# reason    = "reviewed manually"
```

By default `node_modules`, `target`, `.venv`, `venv`, `__pycache__`, and `.direnv` are outside the transfer
scope; `--include-gitignored` (or `defaults.include_gitignored`) brings them in, and then executable
surfaces like `node_modules/.bin` are inspected. Resource budgets (`[limits]`) are enforced before
allocation.

## Library: `patchseal-core`

The CLI is a thin layer over [`patchseal-core`](crates/patchseal-core), which exposes the adapters
(`from_directory_delta`, `from_tar_archive`), `BaselineManifest`, `evaluate`, the sealed `ApplyPlan`, and
`ApplyRoot` / `apply`. Cargo features: `dir-delta`, `tar`, `apply` (all on by default).

```rust
use std::path::Path;

use patchseal_core::{
    ApplyRoot, ApprovalSet, BaselineManifest, DirDeltaOptions, HostFsSnapshot, Limits, Policy,
    RelPath, SafeDir, TransferScope, Verdict, apply, evaluate, from_directory_delta,
    load_from_host,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let host = Path::new("/path/to/host-workspace");
    let sandbox = Path::new("/path/to/sandbox-copy");
    // Captured with `patchseal baseline` (or `BaselineManifest::capture`) BEFORE the agent started,
    // and stored outside both the sandbox and the host workspace.
    let baseline_file = Path::new("/path/to/control/baseline.json");

    // Host-owned policy: fall back to the defaults ONLY when `.patchseal.toml` is absent. Never
    // swallow the load error with a default fallback: that would silently ignore a parse error, a
    // symlink, or an oversized policy file and run with weaker rules than the host configured.
    let limits = Limits::default();
    let host_dir = SafeDir::open_root(host)?;
    let policy_rel = RelPath::parse_str(".patchseal.toml", &limits)?;
    let policy = if host_dir.lstat_rel(&policy_rel)?.is_none() {
        Policy::default()
    } else {
        load_from_host(&host_dir, &policy_rel, &limits)?
    };

    // Three-way sync: the baseline makes drift, conflicts and deletions checkable.
    let baseline = BaselineManifest::from_json_bytes(&std::fs::read(baseline_file)?, &policy.limits)?;
    let snapshot = HostFsSnapshot::open(host, policy.limits.clone())?;
    let opts = DirDeltaOptions { scope: TransferScope::default(), detect_deletes: false };

    // Untrusted input -> canonical change set -> deterministic, sealed report.
    let changeset =
        from_directory_delta(sandbox, &snapshot, Some(&baseline), &opts, &policy.limits)?;
    let report = evaluate(&changeset, &snapshot, &policy);

    // `plan()` is `None` whenever any operation is non-approvable (`Verdict::Error`).
    if report.verdict == Verdict::Allow {
        if let Some(plan) = report.plan() {
            let root = ApplyRoot::open(host)?;
            let summary = apply(&root, plan, &ApprovalSet::default(), false)?;
            println!("{}", summary.host_mutation_count());
        }
    }
    Ok(())
}
```

Without a baseline (`from_directory_delta(.., None, ..)`) the sync is two-way
(`SyncMode::TwoWayNoBaseline`): `apply` refuses deletions and renames, and refuses to overwrite or
change the mode of existing host files unless `ApprovalSet::allow_two_way_overwrite` is set together
with a pinned `expect_plan_sha256`. Pure new creations are allowed. Prefer a baseline.

For `SemanticReview` and `Quarantine` verdicts, review the report and then pass an `ApprovalSet`
that carries the reviewed digest in `expect_plan_sha256` plus the matching `approve_semantic` or
`approved_ops` entries; `Verdict::Error` can never be approved. A host-owned `[[approved_pins]]`
entry in `.patchseal.toml` is the other approval route (it is bound to one `op_digest`, not to the
plan).
API docs: `cargo doc -p patchseal-core --all-features --open`.

## Documentation

| Document | Contents |
|---|---|
| [`THREAT_MODEL.md`](THREAT_MODEL.md) | Trust boundaries, concurrency/TOCTOU limits, the full B01–B33 matrix, roadmap |
| [`SECURITY.md`](SECURITY.md) | Supported versions, guarantees, how to report a vulnerability |
| [`docs/CONTRACT.md`](docs/CONTRACT.md) | The v0.1 technical contract: invariants, wire formats, rule IDs, limits, CLI |
| `docs/schemas/*.schema.json` | JSON Schemas for the `--format json` output. Every JSON document carries `"schema_version": 1`, including the `apply` summary |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Dev setup, verification commands, how to add corpus cases |
| [`CHANGELOG.md`](CHANGELOG.md) | Release notes |

## License

The workspace and the `patchseal` CLI are licensed under either of
[Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option
(`Apache-2.0 OR MIT`).

The `patchseal-core` library is licensed `(Apache-2.0 OR MIT) AND Unicode-3.0`: its generated
path/Unicode tables (`path/unicode_tables.rs`) are derived from Unicode Character Database 18.0.0 data,
whose terms are in [`crates/patchseal-core/LICENSE-UNICODE`](crates/patchseal-core/LICENSE-UNICODE), shipped inside the `patchseal-core` package. Binary release
tarballs of the `patchseal` CLI bundle `THIRD_PARTY_NOTICES.txt` with the notices of the statically
linked dependencies.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this
project by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any
additional terms or conditions.
