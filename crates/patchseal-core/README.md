# patchseal-core

Deterministic host-boundary patch gate **library**: verify untrusted workspace deltas from an AI
coding agent sandbox against a trusted host workspace, and apply them through a sealed,
fd-confined, two-phase transaction.

MSRV `1.88` · `#![forbid(unsafe_code)]` · pure Rust, no `serde_derive` / `syn` in the active build
graph · `Apache-2.0 OR MIT`

If you just want the command-line tool, use the [`patchseal`](https://crates.io/crates/patchseal)
crate instead.

## What it provides

- **Adapters** that turn untrusted input into a canonical `ChangeSet`: `from_directory_delta`
  (sandbox directory, including `git worktree`) and `from_tar_archive` (fail-closed GNU/POSIX tar
  profile compatible with `smolvm`).
- **`BaselineManifest`** and `HostFsSnapshot`: the trusted pre-session state that makes destructive
  syncs (deletes, `--prune-missing`) three-way and conflict-aware.
- **`evaluate`**: path/Unicode engine (UCD 18.0.0), virtual-tree simulation, four-tier policy,
  positive `ALLOW` analyzers for `package.json`, `package-lock.json`, `Cargo.toml`, `Cargo.lock`,
  `build.rs` and `pyproject.toml`. Produces a deterministic `Report` with a `Verdict`
  (`Allow` / `SemanticReview` / `Quarantine` / `Error`).
- **Sealed `ApplyPlan`** (`plan_sha256`, per-operation `op_digest`); it can only be constructed by
  `evaluate`, and is absent whenever any operation is non-approvable.
- **`ApplyRoot` + `apply`**: cooperative root lock, live-context revalidation, same-filesystem `0700`
  backup directory, `openat2` / `renameat2(NOREPLACE)` on Linux, `renameatx_np(RENAME_EXCL)` (via
  `rustix::fs::renameat_with(NOREPLACE)`) and `cap-std` on macOS, reverse-order rollback on failure.

## Cargo features

| Feature | Default | Enables |
|---|:---:|---|
| `dir-delta` | yes | `DirectoryDelta` adapter (`from_directory_delta`, `DirDeltaOptions`) |
| `tar` | yes | `TarArchive` adapter (`from_tar_archive`, `TarDeltaOptions`) |
| `apply` | yes | `ApplyRoot`, `apply`, `ApprovalSet` (pulls in `cap-std`) |

Evaluation (`evaluate`, policy, analyzers, baselines) is always available. FD-confined host
operations are Unix-only; elsewhere they return `GateError::UnsupportedPlatformPrimitive`
(fail-closed).

## Usage

```toml
[dependencies]
patchseal-core = "0.1"
```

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

    let changeset = from_directory_delta(sandbox, &snapshot, None, &opts, &policy.limits)?;
    let report = evaluate(&changeset, &snapshot, &policy);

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

Approvals (`ApprovalSet::approve_semantic`, `approved_ops`) must be paired with
`expect_plan_sha256` and never apply to `Verdict::Error`. For destructive syncs, capture a
`BaselineManifest` and pass it to the adapter with `detect_deletes: true` (or
`prune_missing_as_deletes: true` for tar).

## Safety notes

- The gate prevents *silent* host-side code execution at the sandbox boundary. It does not replace
  code review before you deliberately run the code, and it does not defend against a hostile
  process with the same write permissions on the target directory.
- Control files (policy, baseline, approvals) must come from the trusted host side, never from the
  untrusted delta.

## Links

- Workspace README: <https://github.com/juvenile454/patchseal#readme>
- Threat model: <https://github.com/juvenile454/patchseal/blob/main/THREAT_MODEL.md>
- Technical contract (interfaces, invariants, limits): <https://github.com/juvenile454/patchseal/blob/main/docs/CONTRACT.md>

Licensed under either of Apache License 2.0 or MIT at your option.
