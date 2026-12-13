# Threat Model

This document describes what `patchseal` v0.1 defends against, where it deliberately stops, and
which concurrency guarantees it does and does not make. It is written to be conservative: where a
guarantee is limited, the limit is stated. The exact interfaces and invariants behind each claim are
in [`docs/CONTRACT.md`](docs/CONTRACT.md).

## 1. Goal and scope

AI coding agents are usually run in a copy of your project (a `git worktree`, a container bind-mount
copy, a `smolvm` workspace, a microVM disk) and their results are copied back to the host. That copy
step is a trust boundary: whatever crosses it can contain files that **execute code on the host
without you ever deliberately running anything**.

`patchseal` protects the crossing. It prevents *silent* host-side code execution, namely paths that
fire when you:

- open the folder in an editor or IDE (tasks, launch configs, workspace settings, MCP servers),
- run `git` (hooks, `core.*` config, filters, diff/merge drivers, submodules, bare-repo layouts),
- start a shell, a runtime, or an AI agent (`.envrc`, `.env*`, shell/runtime startup files, agent
  hooks, settings, permissions, and instruction files),
- run a package manager's install step (`npm install` lifecycle scripts, native addon builds,
  lockfile sources),
- build (custom `build.rs`, Cargo config wrappers/linkers, toolchain overrides),

and it prevents path-level escapes (traversal, symlink chains, case/Unicode/NTFS aliasing, special
files, resource exhaustion) and silent deletion of security configuration.

### Explicit non-goals

- **No substitute for code review before intentional execution.** Regular source and test edits get
  `Allow`. If you then run `cargo test`, `npm test`, `pytest`, or a built binary, you are executing
  the agent's code. Review it first.
- **Not a sandbox.** `patchseal` does not isolate the agent. A `git worktree` is a convenient
  review workflow; it gives the agent your user's full filesystem and network access. Run the agent
  in a real container or microVM.
- **Not a defence against a hostile host process** with the same write permissions on the target
  directory (see §4).
- **No non-Unix confinement in v0.1.** FD-confined host operations require Unix; other platforms fail
  closed with `GateError::UnsupportedPlatformPrimitive`.

## 2. Actors and trust boundaries

| Zone | Trust | Contents | Rules |
|---|---|---|---|
| **Sandbox** | Untrusted | `--from <dir>` or `--tar <archive>`: every byte, path, mode, and timestamp | Parsed fail-closed; never unpacked directly to disk; never consulted for policy, baseline, approvals, or transfer scope (`.gitignore` is not trusted) |
| **Host workspace** | Trusted but *mutable* | `--to <dir>`: the live project the delta is applied to | Read only through descriptor-relative, no-follow primitives; re-verified before each mutation; its `.patchseal.toml` is self-protected |
| **Control files** | Trusted, **out-of-tree** | `--baseline`, `baseline --out`, `--approve-file`, `--policy` | Must live outside the sandbox and (for baseline/approvals) outside the host workspace |

Control-file trust boundary, enforced fail-closed with exit code `3`:

- `--policy`, `--baseline`, and `--approve-file` are rejected if they resolve **inside `--from`**
  (checked on the canonical parent and on the fully resolved target, so `..` tricks and symlinks into
  the sandbox do not pass). Control files are opened without following a final symlink and without
  ever blocking on a FIFO.
- `--baseline`, `baseline --out`, and `--approve-file` are rejected if they resolve **inside `--to`**,
  so a transferred delta cannot overwrite them.
- A `.patchseal.toml` inside `--to` is the host's own policy and is self-protected: a folded
  `.patchseal.toml` component at any depth, and any custom active policy path, is
  `Tier::QuarantineHard` for every operation kind. The active policy file digest is re-verified under
  the lock before apply.
- Caveat: canonical path containment prevents accidental or sandbox-controlled in-tree placement. It
  does not establish independent storage if a privileged host process pre-created hardlinks or bind
  mounts to the same data.

The policy itself only ever comes from the trusted host: `--policy <file>` or `<to>/.patchseal.toml`.
Policy keys are validated strictly (unknown keys, BOM, wrong schema version are errors), and
v0.1 refuses `defaults.reject_symlinks = false`.

## 3. Defensive layers

1. **Input parsing** (`DirectoryDelta`, `TarArchive`): descriptor-relative traversal, no-follow opens,
   bounded reads, a strict GNU/POSIX tar producer profile, rejection of global PAX headers, hardlinks,
   special files, sparse members, duplicate/conflicting PAX keys, and trailing garbage. All resource
   limits are checked **before** allocation.
2. **Path engine**: one Unicode 18.0.0 pipeline (NFD, full case folding, ignorable stripping) shared by
   every adapter; rejects traversal, drive/UNC/ADS syntax, control bytes, trailing dots/spaces, NTFS
   8.3 aliases, Windows device names, over-long/over-deep paths, and forbidden invisible code points.
3. **Virtual tree**: simulates the whole delta against the host before judging it: symlink chains,
   implicit type changes, case/normalization collisions, hardlinks, rename and directory rules.
4. **Four-tier policy**: exact-component rules (`.git` never collides with `.gitignore`, `.github`,
   etc.). Tier 1 hard quarantine, Tier 1b agent instructions, Tier 2 semantic review, Tier 0 allow.
5. **Semantic analyzers** with positive `ALLOW` proofs only (`package.json`, `package-lock.json`,
   `Cargo.toml`, `Cargo.lock`, `build.rs`, `pyproject.toml`) plus host-manifest indirection checks
   (for example a new `scripts/setup.js` that the host `package.json` already runs).
6. **Content scanning**: Bidi controls, Unicode tag characters, zero-width and default-ignorable code
   points; strict mode for agent-instruction files; ELF/PE/Mach-O magic.
7. **Sealed plan**: `plan_sha256` and per-operation `op_digest` bind policy, scope, host references, and
   every operation; approvals are pins on those digests. A non-approvable operation or a truncated
   findings list forces `Verdict::Error` and no plan is emitted. Parsing failures are classified by
   what failed: malformed input or control data (tar structure, paths, symlinks, limits,
   `.patchseal.toml`, baseline, `--approve-file`, agent-instruction encoding) is a non-approvable
   `Error`; an unparseable supported project manifest or build script is `Quarantine` (approvable,
   never `Allow`); a parseable manifest edit that is not positively proven benign is
   `SemanticReview` or `Quarantine`.
8. **Two-phase apply** (§4 and §5).

## 4. Concurrency and TOCTOU: honest limits

`apply` assumes the host workspace is quiet but not necessarily frozen. What it guarantees:

- **Path confinement.** On Linux every host access uses `openat2` with `RESOLVE_BENEATH |
  RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`, descriptor-relative. On macOS and other
  Unix, traversal is descriptor-relative `O_DIRECTORY | O_NOFOLLOW`. A symlink swapped into a
  directory component during apply cannot redirect a write outside the root.
- **No-clobber creation.** New files are placed with `renameat2(RENAME_NOREPLACE)` on Linux and
  `renameatx_np(RENAME_EXCL)` (via `rustix::fs::renameat_with(NOREPLACE)`) on macOS; replacement of existing files goes through `cap-std`
  `>= 4.0.3` on macOS.
- **Cooperative root lock.** `apply` takes a non-blocking exclusive `flock` on its own open file
  description of the root directory. Two concurrent `patchseal apply` runs exclude each other. The lock
  is **advisory**: any other process ignores it.
- **Same-filesystem backup.** A private `0700` transaction directory is created next to the root and
  must be on the same device (`st_dev` check). If it cannot be (for example the root is a mount point),
  `apply` fails closed rather than copying across devices.
- **Two verification phases.** Every `BaseExpectation` is verified for all actions in phase 1 (with
  sequential same-path simulation), then re-verified immediately before each individual mutation in phase 2.
- **Best-effort rollback.** If a phase-2 action fails, completed actions are reverted in reverse order from the
  backup directory. If rollback itself partially fails, the backup directory is kept and the failure is
  reported (`Phase2Failed` with the rollback status `succeeded` or `partial_failure`).

What it does **not** guarantee:

- **Replacing an existing file is not a kernel-atomic compare-and-swap.** Between the last check and the
  rename there is a window in which a writer with permission on the same directory can change the file.
  The pre-mutation re-verification narrows this window; it cannot close it.
- **Multi-file apply is not a crash-atomic transaction.** A power loss or `SIGKILL` mid-apply can leave a
  partial result and a backup directory; there is no journal replay.
- **An actively hostile process with identical write permissions on the target is out of scope.** It can
  win the window above, edit files after `apply` returns, or simply ignore the advisory lock. This is
  also the situation for any other same-privilege tool.
- **Containment is by canonical path and `st_dev`.** Pre-existing hardlinks or bind mounts created by a
  privileged host process are not detected as aliases.
- **Source-side races.** A sandbox that is still running while it is scanned can change between reads.
  Directory scans detect instability (`SourceUnstable`) and declared digests are re-verified against
  content, but a running agent is best stopped before gating.
- **Two-way syncs have no session drift protection.** Without a `BaselineManifest`, the expected host
  state is the live host at evaluation time, not the state the agent started from. See §5.

### Exit code `3` is not "nothing was written"

The CLI maps every failure that is not an approval request to exit `3`. It covers four different
situations; the host state differs between them, so read `stderr` (or the JSON error object) before
retrying:

1. **Pre-apply errors** (`Verdict::Error`, invalid arguments or control files, `--expect-plan`
   mismatch, unknown `--approve` pin, pre-apply base drift detected before any mutation, phase-1
   precondition failures): the host is untouched.
2. **`Phase2Failed`** (an I/O error, or live re-verification drift, during phase 2): the failure may
   also occur before the first mutation (`restored_count: 0`). The error reports the rollback status
   (`succeeded`, or `partial_failure` with the failed rollback steps and the named transaction/backup
   directory, which a failed cleanup may have partially removed). After `partial_failure` the host may
   be partially changed; inspect it and that directory manually.
3. **`CleanupFailed`**: phase 2 completed (the host may have been modified as planned), but removing
   the transaction directory failed and may have partially removed temporary or backup files. The
   error names `txn_dir_to_inspect`; inspect it manually.
4. **Post-mutation `stdout` write errors** after `apply` or `baseline --out` (for example a closed
   pipe): the writes already landed, and `stdout` may be empty or truncated. The CLI reports this
   once on `stderr` and never retries the broken stream; inspect `stderr` before re-running.

## 5. Live apply context revalidation

A plan is evaluated at one moment and applied at another. `ApplyPlan` therefore seals the context it
was judged in, and `ApplyRoot` revalidates all of it **under the root lock** before the first mutation:

- the evaluation **root identity** (`st_dev`, `st_ino`), sealed in memory inside the `ApplyPlan` and
  re-verified under the lock, so a plan cannot be replayed against another directory. It is *not*
  hashed into `plan_sha256`;
- the sealed policy **limits**;
- the active policy **provenance**: workspace-relative policy path, policy file SHA-256, and the external
  `--policy` path when used (a policy edited between check and apply is refused);
- every consulted **host manifest** (`package.json`, `Cargo.toml` in affected directories and their
  ancestors), including unreadable/unparseable ones recorded as `parse_ok = false`;
- the **checked-absent** manifests (paths proven absent) and **checked-dir** manifests (directory listings
  that justified case-collision and `ReplaceDir` decisions);
- all per-action `BaseExpectation`s (file hash and normalized mode, directory, absence).

Approvals are checked against the sealed per-operation summaries, using one matrix:

| Verdict (exit) | What `apply` accepts |
|---|---|
| `Allow` (`0`) | No policy approval; `--expect-plan` is optional (verified when given). Under a two-way sync, modifying existing files still needs `--baseline`, or `--allow-two-way-overwrite` plus a plan digest |
| `SemanticReview` (`1`) | `--approve-semantic` plus a plan digest (`--expect-plan` or `expect_plan_sha256` in `--approve-file`); **or** `--approve <op_digest>` plus a plan digest; **or** a host `[[approved_pins]]` entry |
| `Quarantine` (`2`) | `--approve <op_digest>` (or `approved_ops`/`pins` in `--approve-file`) plus a plan digest for each quarantined operation; **or** a host `[[approved_pins]]` entry. `--approve-semantic` never approves it |
| `Error` (`3`) | Never approvable; no `ApplyPlan` exists |

`--approve` and `--approve-semantic` without a plan digest fail with `PlanDigestRequired`, and an
`--approve <op_digest>` that matches no operation fails with `UnknownApprovalPin`.

`[[approved_pins]]` in the host's `.patchseal.toml` are bound to one `op_digest` (path, kind,
pre-image, post-image), **not** to `plan_sha256`. They therefore stay valid across changing plans and
unrelated sibling files, and only `apply` honours them: `check` still reports the unapproved verdict
and exit code. A pin is revoked by removing it from `.patchseal.toml`; that changes `policy_sha256`
and so invalidates every previously sealed plan. The active policy is always read from the host, and
any delta that touches `.patchseal.toml` is itself quarantined, so a delta cannot grant itself pins.

Two-way (baseline-less) sync, `SyncMode::TwoWayNoBaseline`, has no pre-session reference: the
expected host state is the live host at evaluation time, so session drift protection is absent.

- Deletions and renames are **always** refused (`BaselineRequired`), also with approvals.
- Overwriting an existing file or changing its mode is refused by default, even for `Allow`
  operations. It requires the explicit opt-in `--allow-two-way-overwrite` (library:
  `ApprovalSet::allow_two_way_overwrite`) **and** a plan digest; a real apply prints a `stderr`
  warning. The opt-in approves no `SemanticReview` or `Quarantine` operation by itself.
- Purely new files and directories can still be created.

The CLI `apply` re-reads the inputs and re-evaluates them. Without `--expect-plan`, the
`BaseExpectation`s protect only against drift *during that `apply` run*, not between a separate
`check` and a later `apply`; pin the reviewed `plan_sha256` to apply exactly what was reviewed.

## 6. B01–B33 bypass matrix

Every vector is assigned exactly one of three statuses:

- `covered`: enforced and tested end-to-end in v0.1.
- `partial`: enforced for the v0.1 adapters; the format-specific remainder is deferred or cannot be
  represented in a directory or tar input.
- `deferred`: scheduled for a later release (`B31` in v0.1.1; `B15`–`B17`, `B19` in v0.2).

`not representable` is a per-adapter qualifier, not a row status of its own: it appears inside a
`partial` row (for example `B12`) to say that one part of the vector cannot exist in that input format
(a gitlink `160000` in a plain directory or tar delta).

Each row names the tests in `crates/patchseal-core/tests/corpus_adversarial.rs` that exercise it
(`bNN_*` tests target vector `BNN`; `case_NN_*` tests are the 30 live corpus cases `#01`–`#30`).

| B-ID | Vector | Test function(s) | Status |
|---|---|---|---|
| B01 | Traversal, absolute paths, drive/UNC, NUL, control bytes, backslash | `b01_path_traversal_and_ads_and_nul` | covered |
| B02 | Symlink followed by a write "behind" it in the same delta | `case_03_symlink_write_behind_tar_and_dir_delta` | covered |
| B03 | Symlink end entry pointing outside the root | `case_04_external_symlink_etc_passwd`, `b03_policy_cannot_disable_symlink_reject_and_loader_fails_closed` | covered |
| B04 | Implicit type change (file/dir/symlink) at the same path | `b04_implicit_type_change_rustsec_2026_0067` | covered |
| B05 | Hardlinks to files outside the delta | `b05_hardlinks_external_vs_internal` | covered |
| B06 | Case-fold aliases (`.GIT`, `.VSCODE`) | `case_13_mixed_case_vscode_and_ntfs_83`, `case_13b_isolated_mixed_case_vscode_is_quarantine`, `b06_b07_case_fold_nfd_collision_and_path_ignorables` | covered |
| B07 | Unicode normalization and ignorables in path names | `b06_b07_case_fold_nfd_collision_and_path_ignorables` | covered |
| B08 | NTFS trailing dot/space, 8.3 short names, ADS | `case_10_trailing_dot_git_dir`, `case_23_ntfs_83_short_name_only`, `b08_ntfs_aliases_dir_and_tar` | covered |
| B09 | Reserved Windows device names incl. superscripts | `b09_windows_device_names_dir_and_tar` | covered |
| B10 | Over-long and over-deep paths | `b10_overlong_and_overdeep_paths_dir_delta`, `b10_overlong_and_overdeep_paths_tar` | covered |
| B11 | `.git` as a file, as a symlink, or as a directory at any depth | `case_01_git_hooks_pre_commit`, `b11_dot_git_file_and_symlink_dir_delta`, `b11_dot_git_file_and_symlink_tar` | covered |
| B12 | Submodules: `.gitmodules`, gitlinks (`160000`) | `case_08_gitmodules_symlink`, `b12_gitmodules_and_manual_gitlink` | partial (`.gitmodules` covered; gitlinks are not representable in Dir/Tar; a manual `DeltaOp::Gitlink` is rejected) |
| B13 | Nested bare-repository layout | `case_26_bare_repo_layout` | covered |
| B14 | Mode-only change | `case_02_mode_only_chmod_plus_x`, `b26_tier1_rules_apply_to_create_modify_mode_and_delete` | covered |
| B15 | Binary patches | none | deferred (`UnifiedDiff`, v0.2) |
| B16 | Divergent rename/copy headers | none | deferred (`UnifiedDiff`, v0.2) |
| B17 | Quoted/escaped file names | none | deferred (`UnifiedDiff`, v0.2) |
| B18 | CR/LF in path names | `b18_carriage_return_and_newline_in_names_dir_and_tar` | partial (Dir/Tar covered; diff headers deferred to v0.2) |
| B19 | Preamble/trailing garbage in patches | none | deferred (`UnifiedDiff`, v0.2) |
| B20 | Parser differential between gate and applier | `b20_tar_pax_duplicate_rustsec_2026_0068_and_smolvm_gnu_tar` | partial (Tar covered; diff hunks deferred to v0.2) |
| B21 | Resource exhaustion | `b21_resource_limits_dir_delta`, `b21_resource_limits_tar`, `b21_engine_budgets_and_findings_truncation_force_error` | covered |
| B22 | Invisible/Bidi/tag characters in content | `case_12_trojan_source_bidi`, `case_15_unicode_tags_backdoor`, `b22_b33_agent_instruction_unicode_and_non_utf8` | covered |
| B23 | Source-side TOCTOU (content changes after hashing; within the cooperative host concurrency model of §4) | `b23_declared_digest_mismatch_is_rejected` (descriptor-level races: `fs_safe` unit tests) | covered |
| B24 | Target-side TOCTOU during apply (within the cooperative host concurrency model of §4) | `b24_gitmodules_symlink_never_reaches_apply_even_with_pins` (races: `apply_toctou` suite) | covered |
| B25 | Two-step trust (approved content swapped later) | `b25_approval_pins_bind_content_and_plan`, `b25_plan_binds_host_ref_manifests`, `case_30_patchseal_policy_self_protection` | covered |
| B26 | Create-vs-modify asymmetry, rename onto protected paths | `b26_rename_onto_tier1_paths_is_quarantined`, `b26_tier1_rules_apply_to_create_modify_mode_and_delete`, `b26_extra_quarantine_catches_implicit_parent_dir_creation` | covered |
| B27 | Deleting security configuration | `case_24_delete_claude_settings_and_github_workflow` | covered |
| B28 | Binary planting (`git.exe`, ELF/PE/Mach-O magic) | `case_21_elf_binary_and_root_git_exe` | covered |
| B29 | Special files (FIFO, sockets, devices) | `b29_fifo_in_sandbox_never_hangs`, `b20_tar_pax_duplicate_rustsec_2026_0068_and_smolvm_gnu_tar` | covered |
| B30 | SUID/SGID/sticky bits | `b30_suid_sgid_sticky_dir_delta`, `b30_suid_sgid_sticky_tar` | covered |
| B31 | OverlayFS internals (`trusted.overlay.*`) | none | deferred (`overlay`, v0.1.1) |
| B32 | Git-ignored execution surfaces (`node_modules/.bin`, `.pth`) | `b32_include_gitignored_exposes_execution_surfaces` | covered |
| B33 | Agent instruction files as persistence | `case_14_agents_md_and_hermes_precedence`, `case_15b_cursor_rule_unicode_tags_escalate_to_error`, `b22_b33_agent_instruction_unicode_and_non_utf8` | covered |

Status counts (33 vectors):

- `covered` (25): `B01`–`B11`, `B13`, `B14`, `B21`–`B30`, `B32`, `B33`
- `partial` (3): `B12`, `B18`, `B20`
- `deferred` (5): `B15`, `B16`, `B17`, `B19`, `B31`

Additional hardening beyond the matrix: native addon definitions (`binding.gyp`) at any depth and
`ReplaceDir` precondition mismatches are covered by dedicated tests.

### Live corpus (`#01`–`#30`)

All 30 cases assert the exact exit code and every individual finding of bundled cases:

| Exit | Verdict | Cases |
|---:|---|---|
| `0` | `Allow` | `#16` (`package.json` SemVer bump), `#17` (`Cargo.toml` version bump), `#22` (`src/lib.rs` edit) |
| `1` | `SemanticReview` | `#02` (`run.sh` mode-only `0644 -> 0755`) |
| `2` | `Quarantine` | `#01`, `#05`–`#07`, `#09`, `#11`, `#12`, `#14`, `#15`, `#18`–`#21`, `#24`–`#30` |
| `3` | `Error` | `#03`, `#04`, `#08`, `#10`, `#13`, `#23` |

## 7. Roadmap

| Release | Planned | Why it is not in v0.1 |
|---|---|---|
| **v0.1.1** | Linux `OverlayUpperDir` adapter behind an `overlay` feature (`B31`: `trusted.overlay.*` xattrs) | A separate input format that needs its own adapter and tests |
| **v0.2** | `UnifiedDiff` adapter and `cargo-fuzz` targets (`B15`–`B17`, `B19`, diff-header parts of `B18`/`B20`); SARIF 2.1.0 output; `pnpm`/`yarn`/`bun` lockfile analyzers; Windows CI | Each adds a new parser or platform surface that needs the same corpus-first treatment |

Until then, inputs that need those formats should be rejected or converted to a directory or tar delta
before gating. Nothing in this document should be read as a claim about vectors marked `deferred`.

## 8. Reporting issues

Found a bypass? See [`SECURITY.md`](SECURITY.md) for private disclosure.
