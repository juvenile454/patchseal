# patchseal

**A deterministic, host-boundary patch gate for AI coding agents.**

`patchseal` sits between an *untrusted* agent sandbox (a `git worktree`, a container copy, a
`smolvm` tar export, a microVM workspace) and your *trusted* host workspace. It inspects what the
agent changed, classifies every operation, and writes to the host automatically only when no
operation touches a known silent-execution surface (and any change to a supported manifest or
lockfile is positively proven benign). Everything else needs your explicit approval, pinned to the
exact `plan_sha256` and per-operation `op_digest`. Structural and parser errors always fail closed,
and known execution surfaces are escalated to `SemanticReview` or `Quarantine`.

It is built to stop **silent** host-side code execution: the things that fire when you merely open
a folder in an editor, run `git`, start a shell or an agent, or run `npm install`.

- **Deterministic.** No model, no network, no heuristic scoring. Same input, same verdict, same digests.
- **Small and auditable.** Pure Rust, `#![forbid(unsafe_code)]`, no C toolchain, no `serde_derive`/`syn` in the active build graph. Release binary: **2.15 MiB (2.25 MB)** (`x86_64-unknown-linux-gnu`, stripped).
- **Fail-closed.** Known execution surfaces are escalated, supported manifests are allowed only when proven benign, and anything it cannot parse is an error. Files outside its documented rule set are not inspected for execution semantics (see [limits](#what-patchseal-does-not-protect-against)).
- **Boring defaults.** Ordinary source, test, and docs edits pass with exit code `0`.

> [!NOTE]
> Status: `0.1.0`, not yet released or published to crates.io. MSRV `1.88`, Rust edition 2024.
> Licensed `Apache-2.0 OR MIT`.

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

# 5. Inspect the delta. Read-only; prints a verdict, a plan_sha256 and every flagged operation.
patchseal check --from ../myproject-agent --to . --baseline "$CTRL/baseline.json" --worktree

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
- Without `--baseline`, `check` runs in a two-way inspection mode, and every deletion is refused.
  Use a baseline for anything destructive (`--prune-missing`, deletes).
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
- Use GNU `tar`, or `--format ustar` with macOS `bsdtar`, so the archive matches the accepted profile.

> [!WARNING]
> **`--prune-missing` deletes every in-scope host path that is missing from the sandbox export.**
> `.gitignore` is never consulted: host-only ignored files outside the six default excluded
> directories (`.direnv`, `.venv`, `__pycache__`, `node_modules`, `target`, `venv`) **are in scope**
> and will be deleted if the sandbox does not contain them. Seed the sandbox from a full in-scope copy
> of the host, and review the planned deletions with `--format json` or `apply --dry-run` before
> applying.

`--prune-missing` turns "present in the baseline, absent from the archive" into deletions. It is only
accepted together with a complete three-way baseline that was captured with the same transfer scope.
For a library-level version of this flow (clean, quarantined, and rejected exports against a throwaway
directory, including the programmatic approval API), see
[`crates/patchseal-core/examples/smolvm_tar_gate.rs`](crates/patchseal-core/examples/smolvm_tar_gate.rs).

## Verdicts and exit codes

| Exit | Verdict | Meaning | What `apply` needs |
|---:|---|---|---|
| `0` | `Allow` | Ordinary edits, or a semantic change that was *positively proven* benign | Nothing (`--expect-plan` is verified if you pass it) |
| `1` | `SemanticReview` | Gray zone: mode-only change, new dependency, review-only files such as `Makefile` | `--expect-plan <plan_sha256>` plus `--approve-semantic` or `--approve <op_digest>` |
| `2` | `Quarantine` | Host-execution surface: `.git/**`, IDE tasks, CI workflows, shell/env files, agent instruction files, executable binaries, git/package-manager hooks | `--expect-plan <plan_sha256>` plus `--approve <op_digest>` for each operation |
| `3` | `Error` | **Verdict causes:** traversal, symlinks, special files, limit violations, malformed archives, other non-approvable operations. **Apply-time errors** (also exit `3`, nothing is written): unknown `--approve` pins, `--expect-plan` mismatch, base drift, I/O failure | **Never approvable** |

How the verdict is made:

- **Positive `ALLOW` proofs.** `package.json` / `package-lock.json`, `Cargo.toml` / `Cargo.lock` / `build.rs`
  and `pyproject.toml` are downgraded to `Allow` only when the pre-to-post change is proven benign (for
  example a SemVer bump, a same-registry lockfile update, a structurally identical `build.rs`). Removed
  integrity hashes, new sources, new build scripts, or any parse failure escalate. There is no catch-all
  "info" bucket.
- **Cumulative findings.** Path rules, Unicode/Bidi scanning, binary magic, host-manifest indirection
  (a new `scripts/setup.js` that your existing `package.json` points at) and semantic analyzers all run on
  every operation; the verdict is the worst result.
- **Three-way model.** With a baseline `B`, sandbox `S` and host `H`, a path is only changed when
  `H == B`. If `H` drifted away from `B` and `S` disagrees with both, the operation is a conflict
  and `apply` refuses it instead of overwriting your edits.
- **Sealed plans.** `check` emits a `plan_sha256` that binds the sync mode, transfer scope, policy
  digest, consulted host manifests, and every operation (`op_digest`: path, kind, expected
  pre-image, post-image hash/mode). `apply` re-derives everything and refuses on any mismatch; approvals are
  pins on those digests, so content swapped after review cannot ride on an earlier approval.
- **Two-phase apply.** `apply` locks the workspace root, verifies every precondition, then mutates through
  directory file descriptors only (Linux `openat2` + `renameat2(NOREPLACE)`; macOS `renameatx_np(RENAME_EXCL)`
  via `rustix::fs::renameat_with(NOREPLACE)` + `cap-std`). Existing files are first backed up into a
  private `0700` directory on the same filesystem, and any mid-apply failure triggers a reverse-order
  rollback.

## Reproducible evaluation

Everything below is runnable offline. Numbers come from `cargo test` on `x86_64-unknown-linux-gnu`;
nothing is estimated.

| What | Result | Reproduce |
|---|---|---|
| Adversarial acceptance corpus: all 30 live cases (`#01`–`#30`) plus every `covered`/`partial` vector of the B01–B33 matrix | 66 tests pass | `cargo test -p patchseal-core --all-features --locked --test corpus_adversarial` |
| **Synthetic** benign developer fixtures (140): source edits, SemVer bumps, docs, assets, Unicode names, dotfiles, deletions; two-way, three-way, and GNU `tar` three-way modes; plus 6 sharpness controls proving the gate was not loosened | 0 false positives on the fixtures (driven by 9 test functions) | `cargo test -p patchseal-core --all-features --locked --test corpus_benign` |
| Deterministic barrier/TOCTOU and live-context regression tests for `apply` | 22 tests pass | `cargo test -p patchseal-core --all-features --locked --test apply_toctou` |
| CLI: argument parsing, exit codes, stream contract (78 unit + 24 subprocess end-to-end) | 102 tests pass | `cargo test -p patchseal --locked` |
| Whole workspace | 741 tests pass (540 core unit, 66 adversarial, 9 benign test functions covering the 140 fixtures, 22 apply, 78 + 24 CLI, 2 doctests: one runnable, one `no_run` compile-checked) | `cargo test --workspace --all-features --locked` |
| Release binary size | 2.15 MiB / 2.25 MB, 2,249,504 bytes (`opt-level = "s"`, thin LTO, `strip = true`) | `cargo build --release --locked -p patchseal && ls -l target/release/patchseal` |

The benign corpus is **synthetic**: hand-written fixtures that model ordinary developer changes. It
shows the gate does not flag those patterns; it is *not* a measurement on real-world repositories. To
measure that yourself, replay real commit history of any public project through the gate:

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

# A host-owned approval bound to one exact operation (path, kind, pre- and post-image):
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
    ApplyRoot, ApprovalSet, DirDeltaOptions, HostFsSnapshot, Policy, TransferScope, Verdict,
    apply, evaluate, from_directory_delta,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let host = Path::new("/path/to/host-workspace");
    let sandbox = Path::new("/path/to/sandbox-copy");

    let policy = Policy::default();
    let snapshot = HostFsSnapshot::open(host, policy.limits.clone())?;
    let opts = DirDeltaOptions { scope: TransferScope::default(), detect_deletes: false };

    // Untrusted input -> canonical change set -> deterministic, sealed report.
    let changeset = from_directory_delta(sandbox, &snapshot, None, &opts, &policy.limits)?;
    let report = evaluate(&changeset, &snapshot, &policy);

    // `plan()` is `None` whenever any operation is non-approvable.
    if report.verdict == Verdict::Allow {
        if let Some(plan) = report.plan() {
            let root = ApplyRoot::open(host)?;
            let summary = apply(&root, plan, &ApprovalSet::default(), false)?;
            println!("{summary:?}");
        }
    }
    Ok(())
}
```

This sketch uses a two-way delta without a baseline; destructive syncs require a `BaselineManifest`.
API docs: `cargo doc -p patchseal-core --all-features --open`.

## Documentation

| Document | Contents |
|---|---|
| [`THREAT_MODEL.md`](THREAT_MODEL.md) | Trust boundaries, concurrency/TOCTOU limits, the full B01–B33 matrix, roadmap |
| [`SECURITY.md`](SECURITY.md) | Supported versions, guarantees, how to report a vulnerability |
| [`docs/CONTRACT.md`](docs/CONTRACT.md) | The v0.1 technical contract: invariants, wire formats, rule IDs, limits, CLI |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Dev setup, verification commands, how to add corpus cases |
| [`CHANGELOG.md`](CHANGELOG.md) | Release notes |

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT)
at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual licensed as above,
without any additional terms or conditions.
