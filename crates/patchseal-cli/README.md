# patchseal

**CLI guide** · [Overview](https://github.com/juvenile454/patchseal#readme) · [Rust](https://github.com/juvenile454/patchseal/tree/main/crates/patchseal-core) · [Security](https://github.com/juvenile454/patchseal/blob/main/THREAT_MODEL.md)

Inspect an AI agent's changes on the host before copying them out of a sandbox. The CLI works
with directories, Git worktrees and tar exports on Linux and macOS.

## Install

With Rust 1.88 or newer:

```bash
cargo install --locked patchseal
```

Or install from a source checkout (`cargo install --locked --path crates/patchseal-cli`), or download
a prebuilt archive from [GitHub Releases](https://github.com/juvenile454/patchseal/releases).
The [size comparison](https://github.com/juvenile454/patchseal/blob/main/docs/EVALUATION.md#binary-size-and-dependencies)
explains the difference between checkout and registry builds.

## Commands

| Command | Purpose |
| --- | --- |
| `baseline` | Capture the trusted starting state, before the agent makes edits. |
| `check` | Inspect a directory (`--from`) or archive (`--tar`) without changing the host. |
| `apply` | Re-evaluate the input and apply the plan if its preconditions and approvals hold. |

Use `--format json` with `check` to see **every** operation, including allowed writes and deletes.
Text output summarizes the plan and lists flagged operations. `apply --dry-run` verifies
preconditions but only reports counters, not paths.

**Keep control files on the host.** The policy, baseline and approval file must be outside
`--from`. Keep the baseline (including `baseline --out`) and `--approve-file` outside `--to` too.
Use the same policy and transfer scope for all three commands. A baseline scope mismatch is an error.

**Use a baseline for every real apply.** The sandbox should start from the exact host state it
records. If a file has changed on both sides and the edits disagree, the gate refuses to overwrite
it. Without a baseline there is no session drift protection:

- New files and directories can be created.
- Deletes and renames are always refused (`BaselineRequired`).
- Overwriting an existing file or changing its mode is refused by default, even for `Allow`.
  The explicit override requires `--allow-two-way-overwrite` **and** a plan digest. A real apply
  then warns on `stderr`. The override cannot be set in an approval file.

## Git worktree

**A worktree is a review aid, not an isolation boundary.** Run the agent in a container or
microVM. A local agent with your permissions can still access the host and network.

From a clean checkout of your project, with the CLI installed:

```bash
CTRL="$(mktemp -d)"
git worktree add ../myproject-agent -b agent/task
patchseal baseline --to . --out "$CTRL/base.json" --worktree
```

Let the agent work on `../myproject-agent`, then review the result from the original directory:

```bash
patchseal check --from ../myproject-agent --to . \
  --baseline "$CTRL/base.json" --worktree --format json
```

Set `PLAN` to the `plan_sha256` you reviewed. For an `Allow` verdict:

```bash
patchseal apply --from ../myproject-agent --to . \
  --baseline "$CTRL/base.json" --worktree --expect-plan "${PLAN:?}"
```

For flagged paths, add the required [approvals](#approvals). Pass `--worktree` consistently:
it skips only a verified top-level `.git` pointer file (`gitdir: …`), not arbitrary `.git` content.
Host-only edits not present in the starting worktree can appear as conflicts or reversions.

## Tar and smolvm

Start with a separate baseline **without** `--worktree`. Seed the sandbox from a complete
in-scope copy of the host. Set `HOST` to the project directory and `SANDBOX` to the sandbox
export directory. Store the archive outside both trees.

```bash
CTRL="$(mktemp -d)"
patchseal baseline --to "${HOST:?}" --out "$CTRL/base.json"

# After the agent finishes, use GNU tar to export the workspace.
tar --exclude=./.git -cf "$CTRL/sandbox.tar" -C "${SANDBOX:?}" .
```

On macOS with bsdtar, use `COPYFILE_DISABLE=1 tar --format ustar` in place of `tar` to avoid
AppleDouble entries and extended attributes. Exclude `.git` to avoid transferring repository
metadata. If you already have a compatible `smolvm` export, save it as `"$CTRL/sandbox.tar"` instead.

> **Warning:** `--prune-missing` requests deletion of **every in-scope baseline path missing from
> the export**. The gate never consults `.gitignore`. Even ignored files outside the [default
> exclusions](#host-policy) can be deleted if the sandbox lacks them. Host paths created after
> the baseline are not pruned. Omit the flag from both commands if the export is incomplete.

Preview deletions with `check --format json`. Use identical input and scope flags for `apply`.
A directory scan (`--from`) can also propose deletions **without** pruning when a path changes
type, for example when a directory replaces a file.

```bash
patchseal check --tar "$CTRL/sandbox.tar" --to "${HOST:?}" \
  --baseline "$CTRL/base.json" --prune-missing --format json
```

After review, set `PLAN` to this report's `plan_sha256`. For `Allow`:

```bash
patchseal apply --tar "$CTRL/sandbox.tar" --to "${HOST:?}" \
  --baseline "$CTRL/base.json" --prune-missing --expect-plan "${PLAN:?}"
```

`--tar -` reads standard input. Save the original export so `check` and `apply` receive the same
bytes. The parser accepts a restricted GNU/POSIX tar profile. It rejects global PAX headers,
hardlinks, devices, sparse files, duplicate paths and trailing garbage. A symlink fails policy
evaluation and never produces an applicable plan.

## Approvals

| `check` exit | What `apply` requires |
| --- | --- |
| `0` · Allow | No policy approval. Pinning the plan is optional but recommended. |
| `1` · SemanticReview | Pin the plan and use `--approve-semantic` or approve each operation. |
| `2` · Quarantine | Pin the plan and approve **each** quarantined operation. Group approval never covers these. |
| `3` · Error | Not approvable. Inspect the error before continuing. |

**Pin the plan.** `apply` reads the inputs again. Pass `--expect-plan` with the reviewed
`plan_sha256` to detect changes since `check`. Without that pin, drift checks cover only the
current `apply` run. The digest binds the sync mode, transfer scope, policy, consulted manifests
and operations. The host root identity (`st_dev`, `st_ino`) is checked under lock, not hashed into
the plan.

**Approve operations.** Repeat `--approve` with the reviewed `op_digest` of each operation.
A mixed plan needs approval for both categories. For example, with two quarantined operations,
add `--approve <first_op_digest> --approve <second_op_digest>` to the `apply` command that
already contains `--expect-plan`.

**Approval files.** `--approve-file` accepts `expect_plan_sha256`, `approve_semantic`,
`approved_ops` and `pins`. Both individual and group approvals require a plan digest. The
[technical contract](https://github.com/juvenile454/patchseal/blob/main/docs/CONTRACT.md)
documents the full flag list and file format. Standing host pins are a separate option below.

## Host policy

Place `.patchseal.toml` at the root of `--to`, or point `--policy` to a trusted file. Unknown
keys are rejected. The gate never loads policy from the sandbox and quarantines attempts to
change the active policy.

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
```

By default, `node_modules`, `target`, `.venv`, `venv`, `__pycache__` and `.direnv` are out of scope.
`--include-gitignored` or `defaults.include_gitignored` brings these directories into scope,
including executable paths such as `node_modules/.bin`. Keep the setting consistent across commands.

A standing host approval can replace a plan-specific approval for **one exact operation**:

```toml
[[approved_pins]]
op_digest = "<64 hex characters from a reviewed operation>"
reason = "reviewed manually"
```

This binds the operation's path, kind, pre-image and post-image, not the whole plan. The pin
continues to work if unrelated files change. Only `apply` uses it; `check` still reports the same
verdict. Remove it to revoke approval. Changing the policy also invalidates earlier plan digests.

## Handling errors

A supported manifest or build script that cannot be parsed yields `Quarantine` (exit `2`).
Bad input or control data, such as a malformed tar, path, baseline, policy or approval file,
yields `Error` (exit `3`). No approval can override that failure.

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

Reports and summaries go to `stdout`; diagnostics go to `stderr`. Every JSON document carries
`"schema_version": 1`. See the [JSON schemas](https://github.com/juvenile454/patchseal/tree/main/docs/schemas)
and [shell integration guide](https://github.com/juvenile454/patchseal/blob/main/docs/CONTRACT.md#63-safe-shell-integration).

## License

Licensed under either of Apache License 2.0 or MIT at your option. The `patchseal-core` library it
depends on is `(Apache-2.0 OR MIT) AND Unicode-3.0` (embedded Unicode Character Database 18.0.0
tables); binary release tarballs of this CLI bundle `THIRD_PARTY_NOTICES.txt`.
