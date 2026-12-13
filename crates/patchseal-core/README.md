# patchseal-core

Deterministic host-boundary patch gate **library**: verify untrusted workspace deltas from an AI
coding agent sandbox against a trusted host workspace, and apply them through a sealed,
fd-confined, two-phase transaction.

MSRV `1.88` · `#![forbid(unsafe_code)]` · pure Rust, no `serde_derive` / `syn` in the active build
graph · `(Apache-2.0 OR MIT) AND Unicode-3.0`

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

The example below is a complete, host-safe flow. It uses a pre-session `BaselineManifest`
(three-way sync) and loads the host-owned `.patchseal.toml` only when it exists:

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
    // Captured with `BaselineManifest::capture` (or `patchseal baseline`) BEFORE the agent started,
    // and stored outside both the sandbox and the host workspace.
    let baseline_file = Path::new("/path/to/control/baseline.json");

    // Fall back to the defaults ONLY when `.patchseal.toml` is absent. Never swallow the load
    // error with a default fallback: that would silently ignore a parse error, a symlink, or an
    // oversized policy file and run with weaker rules than the host configured.
    let limits = Limits::default();
    let host_dir = SafeDir::open_root(host)?;
    let policy_rel = RelPath::parse_str(".patchseal.toml", &limits)?;
    let policy = if host_dir.lstat_rel(&policy_rel)?.is_none() {
        Policy::default()
    } else {
        load_from_host(&host_dir, &policy_rel, &limits)?
    };

    let baseline = BaselineManifest::from_json_bytes(&std::fs::read(baseline_file)?, &policy.limits)?;
    let snapshot = HostFsSnapshot::open(host, policy.limits.clone())?;
    let opts = DirDeltaOptions { scope: TransferScope::default(), detect_deletes: false };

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

### Approvals

`ApprovalSet` carries the approvals for operations that are not `Allow`. The same matrix applies in
the CLI and the library:

| Verdict | Needs |
|---|---|
| `Allow` | No policy approval (`expect_plan_sha256` optional). Under a two-way sync, modifying existing files still needs a baseline, or `allow_two_way_overwrite` plus `expect_plan_sha256` |
| `SemanticReview` | `expect_plan_sha256` plus `approve_semantic`, **or** `expect_plan_sha256` plus the operation's digest in `approved_ops`, **or** a host `[[approved_pins]]` entry |
| `Quarantine` | `expect_plan_sha256` plus the digest of **each** quarantined operation in `approved_ops`, **or** a host `[[approved_pins]]` entry. `approve_semantic` never approves it |
| `Error` | Never approvable; `report.plan()` is `None` |

Host `[[approved_pins]]` in `.patchseal.toml` are bound to one `op_digest`, not to `plan_sha256`, so they
stay valid while the rest of the plan changes. Removing a pin from `.patchseal.toml` revokes it (and
changes `policy_sha256`, which invalidates previously sealed plans). The root identity (`st_dev`,
`st_ino`) is sealed in memory inside the `ApplyPlan` and re-verified under the root lock; it is not
part of `plan_sha256`.

### Two-way mode and destructive syncs

Pass the baseline to the adapter (`Some(&baseline)`). Only a baseline makes deletions possible: use
`detect_deletes: true` for the directory adapter or `prune_missing_as_deletes: true` for the tar
adapter. Pruning considers only entries recorded in the baseline within the same `TransferScope`.
A `DirectoryDelta` can also emit deletions for a type change (for example file to directory) without
`detect_deletes`; inspect every operation in the report before applying.

Without a baseline (`None`, `SyncMode::TwoWayNoBaseline`) there is no session drift protection:

- deletions and renames are **always** refused (`BaselineRequired`);
- overwriting an existing file or changing its mode is refused by default, even for `Allow`
  operations. Set `ApprovalSet::allow_two_way_overwrite = true` together with `expect_plan_sha256`
  to opt in;
- purely new files and directories can still be created.

Errors are classified by what failed. Malformed input or control data is never approvable and never
yields an `ApplyPlan`, in one of two forms: the library returns
`Err(GateError::TarFormat | PolicyParse | ManifestParse)` before a `Report` exists (tar structure,
policy, baseline), or the `Report` carries `Verdict::Error` (path, symlink or limit violations,
invalid UTF-8/NUL/UTF-16 BOM in agent-instruction files). An unparseable supported project manifest or
build script (`package.json`, `package-lock.json`, `Cargo.toml`, `Cargo.lock`, `build.rs`,
`pyproject.toml`) is `Verdict::Quarantine`, which is approvable but never `Allow`.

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

Licensed under `(Apache-2.0 OR MIT) AND Unicode-3.0`: the code is available under either the Apache
License 2.0 or the MIT license at your option, and the generated Unicode tables in
`src/path/unicode_tables.rs` (derived from Unicode Character Database 18.0.0 data) are additionally
subject to the Unicode License v3, included as `LICENSE-UNICODE`.
