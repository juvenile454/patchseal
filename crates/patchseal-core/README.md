# patchseal-core

**Rust library** · [Overview](https://github.com/juvenile454/patchseal#readme) · [CLI](https://github.com/juvenile454/patchseal/tree/main/crates/patchseal-cli) · [Security](https://github.com/juvenile454/patchseal/blob/main/THREAT_MODEL.md)

Use `patchseal-core` to check a sandbox directory or tar export before applying changes to a
host workspace. The library produces a deterministic report and, when possible, a sealed plan.
You decide whether to apply it.

**Linux or macOS** · Rust 1.88 or later · `#![forbid(unsafe_code)]`

## From input to plan

1. **Capture a baseline.** Record the host state in a `BaselineManifest` before the agent starts.
2. **Read the changes.** Use the directory or tar adapter to turn the sandbox output into a `ChangeSet`.
3. **Evaluate the patch.** Call `evaluate` to get a `Report` with a verdict and findings for the
   proposed changes.
4. **Review the plan.** Inspect every operation, including allowed writes and deletions. If any
   operation is forbidden, the report has no sealed `ApplyPlan`.
5. **Apply the reviewed changes.** `apply` locks the workspace, rechecks the host state and
   verifies approvals before writing.

See the [technical contract](https://github.com/juvenile454/patchseal/blob/main/docs/CONTRACT.md)
for digest inputs, platform-specific filesystem guarantees and rollback behavior.

## Cargo features

All three features are enabled by default.

| Feature | Enables |
| --- | --- |
| `dir-delta` | Directory input via `from_directory_delta` and `DirDeltaOptions` |
| `tar` | Archive input via `from_tar_archive` and `TarDeltaOptions` |
| `apply` | `ApplyRoot`, `apply` and `ApprovalSet` (pulls in `cap-std`) |

Evaluation (`evaluate`, policy, analyzers, baselines) is always available. FD-confined host
operations are Unix-only; elsewhere they return `GateError::UnsupportedPlatformPrimitive`
(fail-closed).

## Usage

Once published, add the crate to your project:

```toml
[dependencies]
patchseal-core = "0.1"
```

To try it from a checkout now, run the [tar example](https://github.com/juvenile454/patchseal/blob/main/crates/patchseal-core/examples/smolvm_tar_gate.rs)
or build the API documentation from the repository root:

```bash
cargo run --locked \
  -p patchseal-core \
  --example smolvm_tar_gate
cargo doc -p patchseal-core --all-features --open
```

The directory example below uses a pre-session `BaselineManifest` for three-way sync. It loads
`.patchseal.toml` from the host and uses defaults only if the file is absent. A policy error
must never silently fall back to defaults.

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

For a one-time approval, set `ApprovalSet::expect_plan_sha256` to the reviewed plan digest.
Put individual operation digests in `approved_ops`. Standing host pins are an alternative for
those exact operations.

| Verdict | Required approval |
| --- | --- |
| `Allow` | None. The plan pin is optional. Two-way restrictions still apply. |
| `SemanticReview` | Approve each operation or set `approve_semantic` for the group. |
| `Quarantine` | Approve each operation. Group approval does not apply. |
| `Error` | Not approvable. There is no plan. |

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

- The gate checks known paths for *silent* host-side code execution at the sandbox boundary. It does not replace
  code review before you deliberately run the code, and it does not defend against a hostile
  process with the same write permissions on the target directory.
- Control files (policy, baseline, approvals) must come from the trusted host side, never from the
  untrusted delta.

## License

Licensed under `(Apache-2.0 OR MIT) AND Unicode-3.0`: the code is available under either the Apache
License 2.0 or the MIT license at your option, and the generated Unicode tables in
`src/path/unicode_tables.rs` (derived from Unicode Character Database 18.0.0 data) are additionally
subject to the Unicode License v3, included as `LICENSE-UNICODE`.
