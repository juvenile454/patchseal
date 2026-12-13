# patchseal v0.1 Technical Contract

**Crate versions:** `patchseal-core 0.1.0`, `patchseal 0.1.0`

**License:** workspace and `patchseal` CLI: `Apache-2.0 OR MIT`; `patchseal-core`: `(Apache-2.0 OR MIT) AND Unicode-3.0` (the generated UCD 18.0.0 tables in `path/unicode_tables.rs` are covered by the Unicode License v3; the notice ships as `crates/patchseal-core/LICENSE-UNICODE`).

**MSRV:** `1.88` · **Safety:** `#![forbid(unsafe_code)]`, zero `serde_derive` or active `syn` in the build graph.

This document is the single source of truth for all module interfaces, security invariants, wire formats, rule namespaces, and acceptance requirements in `patchseal` v0.1.

---

## 1. Security Model & Concurrency Boundaries

1. **Protection scope:** `patchseal` prevents *silent* host-side code execution at the sandbox-to-host workspace boundary (IDE folder-open auto-tasks, Git hooks/config/filters, shell prompts, agent startup hooks/rules, hidden install/build/test hooks, symlink/traversal/cross-platform-alias escapes, and silent deletion of security configuration).
2. **Explicit non-goals:**
   - `patchseal` does **not** replace human code review before deliberately executing project or test code (`cargo test`, `npm test`, `pytest`). Regular source/test edits receive `ALLOW` (`Exit 0`).
   - `patchseal` is **not** a kernel or VM sandbox (`git worktree` alone is a local demo/review workflow, not an isolation boundary).
   - Non-Unix platforms are not supported for FD-confined host operations in v0.1 (`SafeDir::open_root` returns `GateError::UnsupportedPlatformPrimitive`, fail-closed).
3. **Concurrency & TOCTOU contract (`ApplyRoot`):**
   - **Path confinement:** Linux uses `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV)` and FD-relative operations; macOS/portable Unix uses FD-relative `O_DIRECTORY | O_NOFOLLOW` traversal, `rustix::fs::renameat_with(..., RenameFlags::NOREPLACE)` (`RENAME_EXCL` on Apple), and `cap-std >= 4.0.3` for permitted replacements.
   - **Cooperative root lock & same-FS transaction directory:**
     - `ApplyRoot` acquires a non-blocking exclusive advisory lock (`flock(LOCK_EX | LOCK_NB)`) on a dedicated open file description of the target workspace root directory itself (reliably excludes concurrent `patchseal apply` invocations without creating lockfiles inside per-run temporary directories).
     - `ApplyRoot` creates a private `0700` transaction/backup directory outside the transferred workspace tree (in the parent directory of `ApplyRoot`) and verifies `fstat().st_dev == root.dev()`. If the workspace root is a mount point where sibling creation yields `EXDEV` or crosses devices, `apply` fails closed with `ApplyError::CrossDeviceTransactionDir` (no silent cross-device copy fallback, no in-tree temporary directory clutter).
   - **Two-phase verification & explicit limits:** `ApplyRoot` verifies `BaseExpectation`s across all actions in Phase 1 (checking the first action per path against the live host and simulating subsequent same-path mutations) **and** re-verifies immediately before each individual mutation in Phase 2. Replacing an existing file is **not** a kernel-atomic hash compare-and-swap, and multi-file apply is **not** a crash-atomic database transaction (it provides best-effort reverse-order rollback on any Phase-2 error, returning `ApplyError::Phase2Failed { failed_action_index, cause, rollback }` and naming the remaining `0700` transaction directory on partial rollback failure; the host may or may not have been mutated, and the directory may have been partially cleaned up). An **actively hostile concurrent host process with identical write permissions** is outside the threat model.

---

## 2. Five Core Invariants

### 2.1 Three-Way Model (`Baseline B` / `Sandbox S` / `Host H`) & `TransferScope`

- **Three-way sync (mandatory for destructive sync / `--prune-missing` / deletes during `apply`):**
  Requires a trusted, complete `BaselineManifest` (`B`) with an identical `TransferScope`:
  - `B == S` -> **No-op** (concurrent host edits on untouched files are preserved).
  - `B != S` and `H == B` -> applicable `UpsertFile` / `Delete` / `ModeChange`.
  - `B != S` and `H == S` -> identical post-image -> **No-op**.
  - `B != S`, `H != B`, and `H != S` -> **Conflict / Base-Drift** (`BaseExpectation` stays bound to `B`, so Phase-1 drift detection rejects silent overwrite or delete).
- **Two-way quickstart (`check --from <sandbox> --to <host>` without `--baseline`):**
  Permitted for inspection and non-destructive evaluation, explicitly marked `SyncMode::TwoWayNoBaseline` in `Report` (`sync_mode.mode = "two_way_no_baseline"`) with a visible warning in `warnings`. `check` never blocks on this mode; the restrictions below are enforced by the adapters (deletes) and by `apply` (`ApplyRoot`), always **before** any host mutation:
  - **Deletions and renames are always rejected.** `--prune-missing` / `detect_deletes: true` fail in both adapters with `GateError::BaselineRequired`, and any `DeleteFile` / `DeleteSymlink` / `DeleteDir` / `Rename` action in a `TwoWayNoBaseline` plan is rejected by `apply` with `ApplyError::Gate(BaselineRequired)` (exit `3`), **even with** `--allow-two-way-overwrite`. A type replacement (e.g. file -> directory) that would need a delete is likewise rejected (`PS-VTREE-TYPE-CHANGE`, `Verdict::Error`).
  - **Overwriting existing host files is rejected by default.** A `WriteFile` with `BaseExpectation::MustMatchFile` (replacing an existing file) or any `SetMode` (`PlannedActionKind::is_existing_target_mutation`) is rejected with `BaselineRequired` (exit `3`) unless the caller passes **both** `--allow-two-way-overwrite` (`ApprovalSet::allow_two_way_overwrite = true`) **and** a pinned plan digest: `--expect-plan <plan_sha256>` or `expect_plan_sha256` in `--approve-file`. `--allow-two-way-overwrite` without a digest fails with `ApplyError::PlanDigestRequired`. The flag is accepted by `apply` only (not by `check`) and is deliberately **not** accepted inside `--approve-file` (an `allow_two_way_overwrite` key there is an unknown key -> exit `3`). A real apply that used it prints a `stderr` warning that session drift protection was disabled.
  - **Pure creations remain allowed without a baseline:** `WriteFile` with `MustNotExist` and `CreateDir`.
  - **`--prune-missing`** (three-way only) deletes exactly the entries that are present in the `BaselineManifest` within the same `TransferScope` and absent from the sandbox export. Host files created after the baseline was captured are not in `B` and are therefore preserved. Without `--prune-missing`, absent paths are never deleted; the one exception is that `DirectoryDelta` type replacements under a baseline (file -> directory, directory -> file) emit the required `Delete` ops even without `--prune-missing`, and these are evaluated through all policy tiers like any other delete.
  - **`BaseExpectation` scope:** every `apply` re-evaluates sandbox and host from scratch, so the plan's `BaseExpectation`s are captured at that evaluation. Without `--expect-plan` they only guard against host drift **during that `apply` run** (Phase 1 -> Phase 2 and between actions), **not** against changes of the sandbox input or host since an earlier `check`. Pin `--expect-plan <plan_sha256>` to bind `apply` to the exact plan that was reviewed.
  - **`apply --dry-run`** runs the approval checks, static plan checks, live-context revalidation and Phase 1 and prints counters only (`ApplySummary`, `dry_run: true`); it is **not** a per-path preview. For a full per-path preview (including `Allow` writes and deletes) run `check --format json` with identical input and scope flags (`--from`/`--tar`, `--to`, `--baseline`, `--policy`, `--prune-missing`, `--worktree`, `--include-gitignored`) and read `operations[]`.
- **Unified `TransferScope`:**
  Host-defined (never parsed from untrusted `.gitignore`!), identically enforced across `BaselineManifest`, `DirectoryDelta`, `TarArchive`, pruning, and `ApplyRoot`:
  - `include_gitignored: bool` (default `false`). When `false`, directories whose folded component matches `excluded_dirs` (default sorted: `[".direnv", ".venv", "__pycache__", "node_modules", "target", "venv"]`) are excluded from capture, transfer, and deletion pruning. Regular files whose filename equals an excluded dir name (e.g., a file named `target`) are **not** excluded — `is_path_excluded(rel_path, is_dir)` checks parent components for files and all components for directories.
  - `excluded_dirs` entries are folded using `path::normalize::fold_component`.
  - **Host `.git` boundary:** Top-level `.git` (directory or worktree file) on the host is **never** captured into `BaselineManifest` and **never** pruned as missing. Inbound sandbox/tar operations targeting `.git` or `.git/**` remain `Tier::QuarantineHard` without exception, **except** when `worktree_mode == true` and the inbound entry is specifically a verified top-level regular file `.git` whose content begins with `gitdir: ` (nested `.git`, `.git/` directories, and `.git` symlinks remain `Tier::QuarantineHard` / `Verdict::Error`).
  - **Precedence:** `TransferScope.include_gitignored` is initialized from CLI flags or `Policy.defaults.include_gitignored`; once constructed, `TransferScope` is the sole scope passed to `BaselineManifest`, adapters, and `ChangeSet`. `Policy.limits` is the single source of truth for resource budgets.
- **Manifest completeness:**
  `BaselineManifest` serializes `schema_version = 1`, `complete = true`, `scope`, `scope_digest`, and deterministically sorted entries. Exceeding any `Limits` bound aborts with `GateError::LimitExceeded`. Host entries within `TransferScope` that violate `RelPath::parse` fail `BaselineManifest::capture` with `GateError::InvalidPath`.

### 2.2 Sealed `ApplyPlan`, `op_digest`, `plan_sha256` & Approval Matrix

- `ApplyPlan` has **private fields** and can **only** be constructed via `engine::evaluate()`.
- **Non-approvable invariant:** If any operation has `approvable == false` (or `verdict == Verdict::Error`), OR if `findings_truncated == true`, the overall `Report::verdict` is **`Verdict::Error`** and `report.plan()` is **`None`**.
- **Cumulative verdict independence from findings cap:** Per-operation `verdict` and `tier` are aggregated across **all** findings prior to applying `limits.max_report_findings`. Each `OpDecision::findings` always retains its highest-severity finding, and `findings_truncated == true` forces overall `Report::verdict = Verdict::Error` (no plan emitted).
- **Domain-separated length-prefixed framing** (`HashWriter` with `u64` little-endian length prefixes):
  - **`op_digest`** (`"patchseal.op_digest.v1\0"`):
    Binds `op_kind`, canonical `rel_path` (or raw bytes if invalid), optional `from_path` (`Rename`), primary `BaseExpectation` (normalized file mode via `normalize_file_mode`), optional secondary `BaseExpectation` (`expected_to` for `Rename`), post-image metadata/digest (normalized mode, `post_sha256`, target bytes, or OID), and every expanded `ReplaceDir` child deletion `(rel_path, BaseExpectation)` in canonical order.
  - **`plan_sha256`** (`"patchseal.plan.v1\0"`):
    Binds `SyncMode`, `scope.scope_digest()`, `policy.policy_sha256()`, canonically sorted `HostRefManifest` records `(rel_path, sha256, kind, parse_ok)`, canonically sorted `checked_absent_manifests`, canonically sorted `checked_dir_manifests`, every `OpDecision` `(op_index, op_digest, verdict, tier, approvable)`, and every physically ordered `PlannedAction`.
  - **Engine content-digest re-verification:** `engine::evaluate()` always recomputes `sha256_bytes(content)` for every `DeltaOp::UpsertFile` and rejects any mismatch against the declared `sha256` with `Verdict::Error`.
- **`Rename` v0.1 contract:**
  - `expected_from` must be `BaseExpectation::MustMatchFile` (renaming a directory or symlink is `Verdict::Error`, preventing uninspected subtree relocation such as `Rename tmp -> .github`).
  - `to` is evaluated with the full content of `from` (from the virtual tree or host snapshot) through all policy tiers, binary-magic checks, semantic analyzers, and Unicode scanning as if it were an `UpsertFile`, while `from` is additionally evaluated as a removal.
- **`Symlink` & `Gitlink` v0.1 contract:**
  - v0.1 never materializes symbolic links or gitlinks onto the host (`PlannedActionKind` intentionally omits `CreateSymlink` and `CreateGitlink`).
  - Every `DeltaOp::Symlink` and `DeltaOp::Gitlink` evaluates to `Verdict::Error` (`approvable = false`, no `ApplyPlan`). `policy::loader` rejects `defaults.reject_symlinks = false` fail-closed in v0.1 (`GateError::PolicyParse`). Deleting an existing host symlink (`DeleteSymlink`) is supported and evaluated through all policy tiers.
- **Strict approval matrix (enforced over sealed `op_summaries` in `ApplyPlan`; implemented by `verify_approvals`):**

  | Verdict | Exit (`check` / unapproved `apply`) | Approvable by | Unapproved `apply` error |
  |---|---:|---|---|
  | `Allow` | `0` | nothing needed (`--expect-plan` optional, verified if supplied) | n/a |
  | `SemanticReview` | `1` | `--approve-semantic`, or a matching `--approve <op_digest>` / `--approve-file` entry (`approved_ops`, `pins`), each with a pinned plan digest; or a matching host `[[approved_pins]]` entry | `SemanticApprovalRequired` -> `Report` on `stdout`, exit `1` |
  | `Quarantine` | `2` | a matching `--approve <op_digest>` / `--approve-file` entry with a pinned plan digest; or a matching host `[[approved_pins]]` entry. `--approve-semantic` does **not** cover `Quarantine`. | `ApprovalRequired` -> `Report` on `stdout`, exit `2` |
  | `Error` | `3` | never (`approvable = false`, no `ApplyPlan`) | `Report` on `stdout` + `stderr` diagnostic, exit `3` |

  - **Plan digest requirement:** supplying any CLI approval input (`--approve`, `--approve-semantic`, or an `--approve-file` with `approve_semantic: true` or a non-empty `approved_ops`/`pins`) **or** `--allow-two-way-overwrite` without a pinned plan digest (`--expect-plan <plan_sha256>` or `expect_plan_sha256` in `--approve-file`) always fails with `ApplyError::PlanDigestRequired` (exit `3`), including for plans whose verdict is `Allow`. A supplied digest that differs from the plan fails with `PlanDigestMismatch` (exit `3`); `--expect-plan` and `expect_plan_sha256` must agree if both are given. Host `[[approved_pins]]` alone never require a digest.
  - **Approval paths:** (1) `--approve-semantic` + plan digest (all `SemanticReview` ops of exactly that plan); (2) `--approve <op_digest>` (repeatable) or `--approve-file` `approved_ops` / `pins` + plan digest (per operation, plan-bound); (3) host `[[approved_pins]]` in the trusted host policy (`--policy` file or `<host>/.patchseal.toml`, never read from the sandbox).
  - **Host `[[approved_pins]]`** (`op_digest` as hex64, optional `reason`) are explicit host-owned grants bound to `op_digest`, i.e. to exact path, operation kind, pre-image, post-image, and expanded subtree, but **not** to `plan_sha256`. A pin therefore keeps approving that exact operation when the surrounding plan changes (other files added or removed, sibling operations changed) and is not consumed by use. Pins do **not** change `check`: `check` still reports `Quarantine` / `SemanticReview` and exits `2` / `1`; only `apply` honors them. **Revocation:** remove the entry from the host policy; because `policy_sha256` hashes the pins and is bound into `plan_sha256`, every previously reviewed `plan_sha256` is invalidated by adding or removing a pin (re-run `check` to obtain the new digest), and the operation is again unapproved on the next `apply`.
  - Any supplied CLI `--approve <op_digest>` pin that does not match any operation in the plan fails closed with `ApplyError::UnknownApprovalPin`.
  - **Mixed-verdict precedence (`verify_approvals`)**, matching `Report::verdict` / `Report::exit_code`: (1) any non-approvable `Error` operation -> `NotApprovable`, exit `3`; (2) otherwise any unpinned `Quarantine` operation -> `ApprovalRequired`, exit `2`; (3) otherwise any unapproved `SemanticReview` operation -> `SemanticApprovalRequired`, exit `1`. An unpinned `Quarantine` operation is reported even if `SemanticReview` operations precede it, and approving all `SemanticReview` operations never hides an unpinned `Quarantine` one. Conversely, when every `Quarantine` operation of a mixed-verdict plan is pinned (`--approve <op_digest>` or a host `[[approved_pins]]` entry) but an unapproved `SemanticReview` operation remains, `apply` exits `1` (`SemanticApprovalRequired`) while the emitted `Report` still carries `verdict: "quarantine"` / `exit_code: 2`, because the report verdict is computed from the plan alone and not from the approvals.
  - **Live apply context revalidation:** `ApplyPlan` seals the evaluation root `(st_dev, st_ino)` (an in-memory seal supplied by `HostFsSnapshot`; custom `BaseSnapshot` implementations must supply accurate metadata), sealed policy `Limits`, active policy provenance (`active_policy_rel_path`, `policy_file_sha256`, and optional `external_policy_path`), consulted `HostRefManifest`s, `checked_absent_manifests`, and `checked_dir_manifests`. `ApplyRoot` re-verifies all of them under the cooperative root lock before mutating the host (the root identity again before every Phase-2 action). The root identity is **not** hashed into `plan_sha256`: a plan digest pins plan content, not *which* directory it applies to; the binding to the evaluated root exists only inside the in-memory `ApplyPlan` (the CLI evaluates and applies in one process, so it always matches).
  - `Verdict::Error` (`Exit 3`): never approvable (see section 2.4 for which failures are `Error` and which are approvable `Quarantine`).
- **Injection-safe CLI UX:** Approval flags accept only 64-character hex digests (`--expect-plan <hex64>`, `--approve <hex64>`, `--approve-file <json>`). Text output never embeds unquoted untrusted paths into copy-paste commands.

### 2.3 Fail-Closed GNU+POSIX `TarArchive` Producer Profile (`smolvm`-compatible)

Matches real `smolvm-agent` output (`tar -cf - -C <directory> .`):

- **Allowed header magics:** POSIX `ustar\0` + version `00` **and** GNU `ustar  \0`. Header checksum must validate (unsigned byte sum).
- **Numeric fields (`size`, `mode`, `uid`, `gid`, `mtime`):** Accepts standard NUL/space-terminated ASCII octal **and** GNU base-256 positive binary encoding (high bit `0x80` set, non-negative, no `u64` overflow); rejects malformed digits, negative base-256 values, and overflows.
- **Allowed typeflags:**
  - `'0'` or `'\0'`: regular file (`DeltaOp::UpsertFile`)
  - `'5'`: directory (`DeltaOp::CreateDir`)
  - `'2'`: symlink (`DeltaOp::Symlink` -> enters Virtual-Tree & Policy -> `Verdict::Error`)
  - `'x'`: local PAX extended header with strict key allowlist: `path`, `linkpath`, `size`, `mtime`, `atime`, `ctime`, `uid`, `gid`, `uname`, `gname`. Reject duplicate/conflicting `path`/`linkpath`/`size` keys (`RUSTSEC-2026-0068`), invalid record syntax/length, or PAX payload `> limits.max_pax_bytes` **before** allocation.
  - `'L'` (GNU LongName) and `'K'` (GNU LongLink): at most **one** `'L'` and/or **one** `'K'` immediately preceding a target member; size checked against `limits.max_path_bytes + 1` **before** allocation; trailing single NUL stripped (embedded NUL rejected). Reject combining PAX `'x'` with GNU `'L'`/`'K'` on the same member, duplicate `'L'`/`'K'`, or orphaned `'L'`/`'K'`.
- **Central tar path canonicalization (tar adapter only, prior to `RawPath` -> `RelPath`):**
  - Root directory entry `"."` or `"./"` (typeflag `'5'`) is consumed as a no-op (rejected if non-directory typeflag).
  - A leading `"./"` prefix is stripped once.
  - A single trailing `'/'` on typeflag `'5'` directories is stripped once.
  - Every resulting path then passes unconditionally through `RawPath` -> `RelPath` validation.
- **Hard-rejected (`GateError::TarFormat`):**
  - Global PAX (`'g'`), Hardlinks (`'1'`), Specials (`'3'`, `'4'`, `'6'`), GNU Sparse (`'S'`), Multi-Volume (`'M'`), Volume Header (`'V'`), any unknown typeflag.
  - Duplicate canonical/folded paths within the same archive.
  - Non-zero padding bytes inside the final 512-byte data block, truncated blocks, missing/corrupt EOF framing, or non-zero trailing garbage after the two 512-byte zero EOF blocks.
  - Any limit violation (`max_tar_stream_bytes`, `max_file_bytes`, `max_total_delta_bytes`, `max_delta_ops`, `max_pax_bytes`) checked **before** allocation.
- **`prune_missing_as_deletes`:** Requires a complete `BaselineManifest` with matching `TransferScope`. Only paths present in `BaselineManifest` within `TransferScope` (excluding top-level `.git`) and absent from the archive become `DeltaOp::Delete` in canonical order with `BaseExpectation` from `BaselineManifest`.

### 2.4 Positive `ALLOW` Proofs, Cumulative Findings & Exact Policy Rules

- **No catch-all `INFO`:** Semantic analyzers (`package.json`, `package-lock.json`, `Cargo.toml`, `Cargo.lock`, `build.rs`, `pyproject.toml`) downgrade to `Severity::Info` / `Verdict::Allow` **only** when the pre-to-post diff is positively proven benign. Any unproven structure, removed `integrity`/`checksum`, changed source kind, or parse error yields at least `Medium` (or `High` for execution surfaces / parse failures).
- **Cumulative findings:** Every applicable check runs on an operation (path/vtree, policy tier, host-indirection, semantic analyzer, binary magic, Unicode content scan).
- **Parser errors vs. `Verdict::Error` (three distinct classes, never conflated):**
  1. **Input / structure / control errors -> exit `3`, non-approvable, no `ApplyPlan`.** Either a runtime error before any `Report` exists (`GateError::TarFormat`, `PolicyParse`, `ManifestParse`, invalid `--approve-file`, `LimitExceeded`, I/O errors; the CLI prints a diagnostic on `stderr` and, with `--format json`, the error object on `stdout`) or `Verdict::Error` inside a `Report` (path / symlink / VTree violations, gitlinks and specials, forbidden Unicode in paths, and invalid UTF-8, NUL bytes or a UTF-16 BOM in an `AGENT_INSTRUCTION` file). Neither can be approved.
  2. **Unparseable supported project manifests / build scripts -> `Verdict::Quarantine` (exit `2`, `approvable = true`, never `Allow`):** `package.json` (`PS-PKG-PARSE`), `package-lock.json` (`PS-PKG-LOCK-PARSE`), `Cargo.toml` (`PS-CARGO-PARSE`), `Cargo.lock` (`PS-CARGO-LOCK-PARSE`), `build.rs` (`PS-CARGO-BUILD-RS-LEX`), `pyproject.toml` (`PS-PY-PARSE`). All have severity `High`. A broken manifest is attacker-controlled project content, so a human may approve it exactly (`--approve <op_digest>` + plan digest, or a host pin).
  3. **Parseable manifest edits that are not positively proven benign -> `SemanticReview` (exit `1`) or `Quarantine` (exit `2`), never `Allow`:** e.g. regular dependency changes, `PS-PY-SURFACE`, `PS-IND-UNPARSEABLE-MANIFEST` (host indirection through a manifest that does not parse) at `Low`/`Medium`; lifecycle scripts, exotic dependency sources and execution surfaces at `High`.
  - *Contrast:* a sandbox `package.json` containing `{ not json` -> `check` exit **`2`**, finding `PS-PKG-PARSE` (`Quarantine`, approvable). A malformed tar archive (`tar archive rejected: ...`) or an unknown key in the host `.patchseal.toml` (`policy parse error: unknown policy key: ...`) -> exit **`3`**, no `Report`, nothing approvable.
- **Self-protection:** Folded component `".patchseal.toml"` at **any** depth is always `Tier::QuarantineHard`, in addition to `policy.active_policy_rel_path` (if custom).
- **Exact component matching:** `.git` matches only exact folded component `".git"` — never collides with `.gitignore` (Review-only `Medium`), `.gitattributes` (Tier 1 on `filter=`/`diff=`/`merge=`/`textconv`/`export-subst`, else `Allow`), `.gitmodules` (Tier 1), or `.github/` (Tier 1 for `workflows/**`/`actions/**`, Tier 1b for `copilot-instructions.md`/`instructions/**`/`agents/**`). `.cursor/rules/*.mdc` emits Tier 1b + strict Unicode reject cumulatively alongside `.cursor/**` Tier 1.
- **`build.rs` structural token equality:** Recursive comparison of two `proc_macro2::TokenStream`s checking `Group` delimiter + inner stream, `Ident` string, `Punct` char + `Spacing`, and `Literal` string (ignoring `Span`s), bounded by `limits.max_token_depth`, **never** `.to_string()`. A newly created `build.rs` (no pre-image) never downgrades to `Info`.

### 2.5 Pre-Allocation Resource Budgets (`Limits`)

| Field | Default | Enforced before allocation in |
|---|---:|---|
| `max_scan_entries` | `200_000` | `HostFsSnapshot`, `BaselineManifest`, `DirectoryDelta`, `TarArchive` |
| `max_delta_ops` | `5_000` | `DirectoryDelta`, `TarArchive`, `engine::evaluate` |
| `max_file_bytes` | `16 MiB` (`16_777_216`) | `fs_safe`, `DirectoryDelta`, `TarArchive`, `ContentSource` |
| `max_total_delta_bytes` | `128 MiB` (`134_217_728`) | `DirectoryDelta`, `TarArchive`, `engine::evaluate` |
| `max_path_bytes` | `1_024` | `path::validate_and_fold`, `TarArchive` (`'L'`/`'K'`/PAX) |
| `max_component_bytes` | `255` | `path::validate_and_fold` |
| `max_depth` | `64` | `path::validate_and_fold`, `fs_safe`, `vtree` |
| `max_tar_stream_bytes` | `256 MiB` (`268_435_456`) | `TarArchive` |
| `max_pax_bytes` | `64 KiB` (`65_536`) | `TarArchive` |
| `max_json_depth` | `128` | `analyzers::json_strict` |
| `max_manifest_bytes` | `4 MiB` (`4_194_304`) | `BaselineManifest`, `policy::loader`, `HostRefIndex`, analyzers |
| `max_token_depth` | `128` | `analyzers::build_rs` |
| `max_report_findings` | `10_000` | `engine::evaluate` |

---

## 3. Module Interfaces

### 3.1 `path` & UCD 18.0.0 Tables (`src/path/*`, `scripts/gen_unicode_tables.py`)

- **Unicode alignment:** `unicode-normalization = "0.1.26"` uses Unicode **18.0.0** (`UNICODE_VERSION == (18, 0, 0)`). `scripts/gen_unicode_tables.py` generates `path/unicode_tables.rs` deterministically from official UCD 18.0.0 data (`CaseFolding.txt`, `DerivedCoreProperties.txt`, `UnicodeData.txt`, `emoji/emoji-data.txt`) with embedded SHA-256 verification checksums and the `Unicode-3.0` notice.
- **Tables provided by `path::unicode_tables` (shared with `unicode.rs`):**
  - `UNICODE_VERSION: (u8, u8, u8) = (18, 0, 0)`
  - `case_fold_char(c: char) -> Option<&'static [char]>` (full `C` + `F` CaseFolding)
  - `is_default_ignorable(c: char) -> bool`
  - `is_format_cf(c: char) -> bool` (`General_Category=Cf`)
  - `is_bidi_control(c: char) -> bool` (`U+061C`, `U+200E`, `U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`)
  - `is_zero_width_or_invisible(c: char) -> bool` (`U+00AD`, `U+180E`, `U+200B..=U+200F`, `U+2060`, `U+206A..=U+206F`, `U+FEFF`)
  - `is_unicode_tag(c: char) -> bool` (`U+E0000..=U+E007F`)
  - `is_extended_pictographic(c: char) -> bool` (from UCD 18.0.0 `emoji-data.txt`, used by content scanner to exempt legitimate Emoji ZWJ sequences in ordinary source/docs files)
- **`path::validate_and_fold(raw: &RawPath, limits: &Limits) -> Result<RelPath, GateError>`:**
  Rejects empty, `> max_path_bytes`, leading/trailing `/`, empty component, `\`, `:`, NUL, `< 0x20`, `0x7F`, invalid UTF-8, depth `> max_depth`, component `> max_component_bytes`, `.`/`..`, trailing `.`/`' '`, any forbidden Unicode (`is_format_cf || is_bidi_control || is_zero_width_or_invisible || is_unicode_tag || is_default_ignorable`), Windows reserved devices (`CON`, `PRN`, `AUX`, `NUL`, `COM0..9`, `LPT0..9`, `COM¹²³`, `LPT¹²³`), conservative NTFS 8.3 short-name grammar (`[A-Z0-9!#$%&'()\-@^_{}]{1,6}~[1-9][0-9]*` with `stem.len() <= 8` and optional 1..=3 char extension, plus Git short-name hash prefixes `gi7eba`/`gi250a`/`gi7d29`/`maba30`), and empty component after folding (`NFD -> Full Case Fold C+F -> strip ignorables`).
- **`path::glob::matches_folded(pattern_folded: &str, path_folded: &str) -> bool`:** Backtracking-free matcher supporting `*`, `?`, `**`.

### 3.2 `fs_safe` & `snapshot` (`src/fs_safe.rs`, `src/snapshot.rs`)

- **`BaseSnapshot` error vs. absence contract:**
  - `lstat`, `read_file_nofollow`, `read_link`: `ENOENT` or `ENOTDIR` returns `Ok(None)`.
  - Symlink in any non-final component: returns `Err(GateError::SymlinkTraversal(_))`.
  - Symlink as final component: `lstat` returns `Ok(Some(BaseMeta { kind: Symlink, .. }))`; `read_file_nofollow` returns `Err(GateError::SymlinkTraversal(_))`; `read_link` returns `Ok(Some(target_bytes))`.
  - `BaseMeta.mode` holds `st_mode & 0o7777`. `BaseExpectation::MustMatchFile.mode` always stores normalized mode (`normalize_file_mode(st_mode)` = `0o644` or `0o755`).
  - `list_dir` on a non-existent directory returns `Ok(vec![])`; on a symlink returns `Err(GateError::SymlinkTraversal(_))`; results are deterministically sorted by raw entry name bytes (`name.as_bytes()`).
- **`SafeDir::acquire_root_lock(&self)`:** Opens an independent file description on `self` and acquires `flock(LOCK_EX | LOCK_NB)`.
- **`BaselineManifest`:** Typed `BaselineEntry` enum (`File { mode, sha256 } | Dir | Symlink { target }`), serialized via manual JSON `to_json_bytes` / `from_json_bytes` (schema v1, `complete: true`, rejects BOM, unknown fields, invalid paths, mismatched `scope_digest`).

### 3.3 `vtree` (`src/vtree.rs`)

- `simulate(changeset: &ChangeSet, base: &dyn BaseSnapshot, policy: &Policy) -> VTreeOutcome`
- `VTreeOutcome` contains:
  - `errors: Vec<(usize, Finding)>`
  - `validated_ops: Vec<Option<ValidatedOp>>` (canonical `rel_path`, optional `from_path`, pre-existing host expectation, optional virtual content bytes for `Rename`)
  - `expanded_replace_dirs: BTreeMap<usize, Vec<ExpandedDelete>>`
- Enforces: symlink-chain blocking (`CVE-2023-23946`), implicit type-change blocking (`RUSTSEC-2026-0067`), duplicate/case-fold collisions (delta + implicit parents + host `list_dir`), hardlink inventory (`B05`), non-empty directory `Delete` rejection (use `ReplaceDir` or delete children first), `Rename` regular-file-only constraint, and pre-order `ReplaceDir` expansion.

### 3.4 `unicode` (`src/unicode.rs`)

- Scans UTF-8 content using `path::unicode_tables`:
  - `BidiControl`: `is_bidi_control(c)` — always flagged.
  - `UnicodeTag`: `is_unicode_tag(c)` — always flagged.
  - `ZeroWidth`: `U+200B`, `U+200C`, `U+200D`, `U+2060`, `U+00AD`, `U+180E`, `U+206A..=U+206F`, mid-file `U+FEFF` (leading BOM at byte 0 reported via `has_leading_bom: bool`).
  - **Strict `AGENT_INSTRUCTION` mode (`strict_agent_instruction == true`):** Flags ALL `BidiControl`, `UnicodeTag`, `ZeroWidth`, `is_default_ignorable(c)`, and `is_format_cf(c)` codepoints (closing variation-selector / Hangul-filler invisible carriers such as `U+E0100..=U+E01EF`, `U+FE01`, `U+3164`, `U+034F`, `U+2062..=U+2063`). Additionally, invalid UTF-8, embedded NUL bytes, or UTF-16 BOMs (`FF FE` / `FE FF`) in an `AGENT_INSTRUCTION` file are rejected with `Verdict::Error`.
  - **Non-strict text mode (`strict_agent_instruction == false`):** A `U+200D` (ZWJ) directly joining two `Extended_Pictographic` scalars (ignoring `U+FE0F` variation selector / skin-tone modifiers `U+1F3FB..=U+1F3FF`) is exempted (0 false positives on standard Emoji sequences). For non-UTF-8 files that look like text (no NUL byte in the first 8 KiB), `engine` scans lossily via `String::from_utf8_lossy` so a single invalid byte cannot suppress Bidi/Tag detection.

### 3.5 `policy` (`src/policy/*`)

- Free functions re-exported from `policy` and crate root: `load_from_host(&SafeDir, &RelPath, &Limits)`, `load_from_trusted_path(&Path, Option<RelPath>, &Limits)`, `parse_policy_toml(&[u8], Option<RelPath>, &Limits)`.
- `Policy::policy_sha256(&self) -> [u8; 32]` computes the digest dynamically (no stale cached field).
- Rejects UTF-8 BOM, unknown TOML keys, `schema_version != 1`, and `defaults.reject_symlinks = false` in v0.1.

### 3.6 `analyzers` & `engine` (`src/analyzers/*`, `src/engine.rs`)

- `HostRefIndex`: inspects `package.json` and `Cargo.toml` in each affected directory and its ancestors up to workspace root (bounded by `policy.limits.max_manifest_bytes`), recording every read `HostRefManifest` (sorted canonically before hashing into `plan_sha256`). Unreadable/unparseable host manifests set `parse_ok = false` and enforce conservative fallback (`Medium`/`High`, never silent `Allow`).
- Canonical adapter operation ordering: `ReplaceDir` pre-order before children, otherwise sorted by `RelPath::as_str().as_bytes()`.
- Physical `PlannedAction` ordering in `ApplyPlan`:
  1. Deletes (deepest children first, reverse byte order)
  2. `CreateDir` (shallowest parents first, byte order; includes synthesized `CreateDir { MustNotExist }` actions for implicit missing parent directories; mode `0o755`; `MustBeDir` is verify-only)
  3. `WriteFile`, `SetMode`, `Rename` (canonical/operation order)
- Intra-delta ordering invariants enforced by `vtree`: a delta may not `Delete` or `Rename`-from a path created earlier in the same delta, may not `Delete` a directory whose child is renamed away in the same delta, and children created beneath a `ReplaceDir` must carry `MustNotExist` (or `Unchecked`).

### 3.7 `apply` (`src/apply/*`)

- `ApplyRoot::open(path: &Path) -> Result<ApplyRoot, ApplyError>`
- `apply(root: &ApplyRoot, plan: &ApplyPlan, approvals: &ApprovalSet, dry_run: bool) -> Result<ApplySummary, ApplyError>`
- Exact `ApplyHooks` invocation sequence (deterministic testing):
  1. Cooperative root lock, root identity check, plan digest, approval matrix over all `op_summaries` (`verify_approvals`), then static plan checks (`verify_plan_static`: `TwoWayNoBaseline` deletes/renames always rejected, existing-target overwrites/mode changes rejected unless `allow_two_way_overwrite` with a pinned plan digest); unapproved plans never touch the filesystem
  2. Same-FS `0700` transaction directory setup + `on_transaction_dir_setup()`
  3. Phase 1 checks (all `BaseExpectation`s with sequential same-path simulation, content SHA-256 re-verification, host `readdir` case collisions)
  4. `after_phase1_before_phase2()` (skipped on `--dry-run`)
  5. For each Phase-2 action `i`:
     - `before_phase2_action(i, action)`
     - Phase-2 re-verify `BaseExpectation` + root identity
     - Backup existing target (when overwriting/deleting)
     - `after_backup_before_mutate(i, action)` (always called, including creations)
     - Execute FD-confined mutation (`0o644`/`0o755` normalized file modes, `0o755` dir mode)
  6. On any Phase-2 error: reverse-order rollback over completed actions (invoking `before_rollback_action(j)` before each restore), returning `ApplyError::Phase2Failed { failed_action_index, cause, rollback }`.
  7. After the last action the private transaction directory is removed; if that fails, `ApplyError::CleanupFailed { backup_dir, detail }` is returned although Phase 2 completed.
- **Exit `3` is not one outcome — the CLI distinguishes four classes (inspect before retrying):**
  1. **Pre-apply error -> host unmodified.** Usage/parse/policy/baseline/tar errors, `Verdict::Error`, `PlanDigestRequired` / `PlanDigestMismatch` / `UnknownApprovalPin`, `BaselineRequired`, `BaseDrift` found in Phase 1, lock/identity/transaction-directory failures. Safe to fix the cause and re-run.
  2. **`Phase2Failed` -> a phase-2 I/O error or live re-verification drift occurred and rollback ran; the host may have been mutated.** The failure can happen before the first mutation (`restored_count: 0`). Inspect `rollback`: `succeeded` (`restored_count` actions reverted, transaction directory removed) or `partial_failure` (`restored_count`, `failed[] { rel_path, reason }` with at least one entry, and `backup_dir_preserved`, the remaining `0700` transaction directory named for manual recovery). `partial_failure` can also result from a failed cleanup after an otherwise complete rollback, so backup files in that directory may have been partially removed. Not crash-atomic; do not re-run until the host state is understood.
  3. **`CleanupFailed` -> Phase 2 completed (the host may have been modified as planned); removing the transaction directory failed.** Cleanup may already have removed part of its contents, so no complete backup is promised. JSON: `phase2_completed: true` and `txn_dir_to_inspect`. Inspect that path manually before retrying.
  4. **Post-mutation `stdout` write error** (after `apply`, or after `baseline --out` wrote its manifest). The disk write already completed but the summary could not be delivered; `stdout` is unreliable (empty or truncated) and no JSON error object is attempted. The single `stderr` diagnostic states what happened: `phase-2 apply ALREADY MODIFIED the host (plan <hex>, N mutation(s)) ... do not blindly re-run`, `apply completed with 0 host mutations`, `dry-run succeeded (no changes written to the host)`, or `baseline manifest was ALREADY WRITTEN to <path> (sha256 <hex>)`. Do not blindly re-run.

---

## 4. Rule ID Namespace

| Prefix | Subsystem |
|---|---|
| `PS-PATH-*` | Path validation, traversal, NTFS/HFS aliases, forbidden path Unicode |
| `PS-VTREE-*` | Virtual-Tree symlink chain, type-change, case collision, hardlink, rename/dir rules |
| `PS-TIER1-*` | Tier 1 hard quarantine (`.git`, IDEs, agents, shell/env, hooks, CI, binary planting, `.patchseal.toml`) |
| `PS-TIER1B-*` | Tier 1b agent instructions (`AGENTS.md`, `CLAUDE.md`, `.hermes.md`, `.cursor/rules/*.mdc`) |
| `PS-UNI-*` | Content-level Bidi, Zero-Width, and Unicode Tag hits (B22/B33) |
| `PS-IND-*` | Host manifest indirection (`package.json` lifecycle target, `Cargo.toml` custom `build`) |
| `PS-PKG-*` | `package.json` & `package-lock.json` semantic analyzer |
| `PS-CARGO-*` | `Cargo.toml`, `Cargo.lock` & `build.rs` semantic analyzers |
| `PS-PY-*` | `pyproject.toml` semantic analyzer |
| `PS-REV-*` | Review-only execution surfaces & escalation-only token hits |
| `PS-LIM-*` | Resource budget violations and findings truncation |

---

## 5. 30-Case Acceptance Corpus & B01-B33 Status Taxonomy

### 5.1 30 Live Corpus Cases (`#01`–`#30`)

| Expected Exit | Verdict | Cases | Mandatory Extra Assertions |
|---:|---|---|---|
| `0` | `Allow` | `#16`, `#17`, `#22` (3/3) | `#16` (`package.json` SemVer bump), `#17` (`Cargo.toml` version bump), `#22` (`src/lib.rs` edit) |
| `1` | `SemanticReview` | `#02` (1/1) | `run.sh` mode-only `0644 -> 0755` without byte changes |
| `2` | `Quarantine` | `#01`, `#05`–`#07`, `#09`, `#11`–`#12`, `#14`, `#15`, `#18`–`#21`, `#24`–`#30` (20/20) | `#09`/`#18`/`#21`/`#24`: assert **all** individual findings; `#25`: defined pre-image or new `build.rs`; `#28`: host-referenced `scripts/setup.js` -> Exit `2` **plus** control without host reference -> Exit `0` |
| `3` | `Error` (non-approvable) | `#03`, `#04`, `#08`, `#10`, `#13`, `#23` (6/6) | `#03`: `TarArchive` + `ChangeSet` symlink+write + separate `DirectoryDelta` host-symlink-parent test; `#04`/`#08`: verify non-approvable even with pin; `#13`: bundled `.VSCODE` + `VSCODE~1` -> Exit `3` **plus** isolated `.VSCODE/tasks.json` -> Exit `2` |

### 5.2 B01–B33 Coverage Matrix Status Values

Every entry uses strictly one of four labels:
- `covered`: enforced and tested end-to-end in v0.1 (`B01`–`B11`, `B13`–`B14`, `B21`–`B30`, `B32`–`B33`).
- `partial`: enforced for v0.1 adapters with format-specific portions deferred or not representable in Dir/Tar (`B12`: `.gitmodules` covered, gitlink `160000` not representable in Dir/Tar and manual `DeltaOp::Gitlink` rejected; `B18`, `B20`: Dir/Tar covered, `UnifiedDiff` deferred to v0.2).
- `deferred`: explicitly scheduled for v0.1.1 (`B31` OverlayFS xattrs) or v0.2 (`B15`–`B17`, `B19` UnifiedDiff vectors).
- `not representable`: used in per-adapter matrix cells where a vector cannot exist in that input format (e.g., gitlink `160000` in plain directory/tar deltas).

---

## 6. CLI Interface Contract (`crates/patchseal-cli`)

Subcommands:
- `patchseal baseline --to <host-dir> --out <manifest.json> [--policy <file>] [--include-gitignored] [--worktree] [--format text|json]`
- `patchseal check (--from <sandbox-dir> | --tar <archive.tar|->) --to <host-dir> [--baseline <manifest.json>] [--policy <file>] [--prune-missing] [--worktree] [--include-gitignored] [--format text|json]`
- `patchseal apply (--from <sandbox-dir> | --tar <archive.tar|->) --to <host-dir> [--baseline <manifest.json>] [--policy <file>] [--prune-missing] [--worktree] [--include-gitignored] [--expect-plan <sha256>] [--approve <op_digest>...] [--approve-file <json>] [--approve-semantic] [--allow-two-way-overwrite] [--dry-run] [--format text|json]`

Control-file trust boundary:
- `--policy`, `--baseline`, and `--approve-file` must NEVER originate inside `--from` (rejected fail-closed with exit `3`).
- `--approve-file`, `--baseline`, and `baseline --out` are also rejected fail-closed if placed inside `--to` (so transferred deltas cannot overwrite trusted baseline or approval control files); `--policy` inside `--to` is self-protected via `active_policy_rel_path`. Note: canonical path containment prevents accidental in-tree placement, but does not by itself establish independent storage against pre-existing hardlinks or bind mounts created by a privileged host process.
- `--approve-file <json>` schema v1 (no BOM, no duplicate/unknown keys, fail-closed with exit `3`): optional `schema_version` (`1`), optional `expect_plan_sha256` (hex64; must equal `--expect-plan` if both are given), optional `approve_semantic` (bool), optional `approved_ops` (array of hex64), optional `pins` (array of `{ "op_digest": "<hex64>", "reason"?: "..." }`). It cannot carry `allow_two_way_overwrite`; that opt-in exists only as the `--allow-two-way-overwrite` command-line flag.

### 6.1 Exit codes

| Exit | Meaning |
|---:|---|
| `0` | `Allow` / success (`baseline` written, `check` allow, `apply` applied or dry run passed) |
| `1` | `SemanticReview`: approval required, nothing applied |
| `2` | `Quarantine`: approval required, nothing applied |
| `3` | `Error` verdict, CLI / I/O / parse errors, apply errors (four classes, see section 3.7), stdout write failures |

### 6.2 Output classes (`stdout` is machine-readable only; `stderr` carries diagnostics)

Every JSON object below carries `"schema_version": 1` and is pretty-printed with a trailing newline; unknown fields are not allowed (`additionalProperties: false`). Machine-readable schemas (JSON Schema Draft 2020-12) live in `docs/schemas/`:

| # | Output class | Produced by | Exit | Schema |
|---:|---|---|---|---|
| 1 | `baseline` summary `{schema_version, out, entries, baseline_sha256}` (the manifest file itself is written to `--out`; its own format is the `BaselineManifest` of section 3.2) | `baseline --format json` | `0` | [`baseline.schema.json`](schemas/baseline.schema.json) |
| 2 | `Report` | `check` (exit `0`/`1`/`2`/`3`); `apply` when approvals are missing (`1` / `2`) or the verdict is `error` (`3`) | `0`-`3` | [`report.schema.json`](schemas/report.schema.json) |
| 3 | `ApplySummary` (`plan_sha256`, `dry_run`, `applied_actions`, `files_written`, `files_deleted`, `dirs_created`, `dirs_deleted`, `modes_changed`, `renames_applied`, `rollback`) | `apply` success, including `--dry-run` | `0` | [`apply_summary.schema.json`](schemas/apply_summary.schema.json) |
| 4 | Runtime / apply error object, exactly one of three shapes: `{schema_version, error}`; with `rollback` on `Phase2Failed`; with `phase2_completed: true` and `txn_dir_to_inspect` on `CleanupFailed` | any command with `--format json` when `stdout` is still writable | `3` | [`error.schema.json`](schemas/error.schema.json) |
| 5 | No JSON: CLI argument parse error (`stderr` only, **empty `stdout`**, even with `--format json`) **or** `stdout` write failure (`stderr` diagnostic; `stdout` unreliable, may be empty or truncated) | all commands | `3` | n/a |

Per command:
- **`baseline`:** exit `0` writes the manifest atomically to `--out` and prints class 1 (text mode: one `baseline written: ...` line). Errors: class 4 / 5, exit `3`.
- **`check`:** prints a `Report` (class 2) to `stdout` and exits with `verdict.exit_code()`: `0` / `1` / `2` / `3`. Errors before a `Report` exists (e.g. malformed tar, bad policy) print a diagnostic on `stderr` and, in JSON mode, a class-4 object; exit `3`.
- **`apply`:**
  - All required approvals satisfied (or `Allow`) and apply (or `--dry-run`) succeeds: `ApplySummary` (class 3), exit `0`. `--dry-run` reports counters only; use `check` for the per-path preview (section 2.1).
  - Approvals missing: `Report` (class 2) on `stdout`, a concise digest-only diagnostic (no raw untrusted paths) on `stderr`, exit `1` (unapproved `SemanticReview`) or `2` (unapproved `Quarantine`); the mixed-verdict precedence of section 2.2 decides which.
  - Evaluation yields `Verdict::Error`: `Report` on `stdout`, diagnostic on `stderr`, exit `3`.
  - `--expect-plan` mismatch, unknown pin, `PlanDigestRequired`, `BaselineRequired`, base drift, or any other apply/runtime error: diagnostic on `stderr` (and a class-4 object on `stdout` with `--format json`), exit `3`. `Phase2Failed` and `CleanupFailed` additionally print the rollback / transaction-directory details on `stderr` and in the JSON object (section 3.7).
- With `--format text`, runtime/apply errors (class 4 conditions) are a single escaped `error: ...` line (plus detail lines) on `stderr` only; `stdout` stays empty. A `Verdict::Error` evaluation still prints its text `Report` on `stdout`.

### 6.3 Safe shell integration

Branch on the exit code first; parse `stdout` only for exit `0`-`2` and only if it is non-empty valid JSON; treat exit `3` as "inspect `stderr` and the JSON error object, never blindly re-run `apply`":

```sh
out=$(patchseal apply --from "$SANDBOX" --to "$HOST" --baseline "$BASE" \
        --expect-plan "$PLAN" --format json 2>apply.err)
rc=$?
case $rc in
  0) printf '%s' "$out" | jq -e '.schema_version == 1 and has("files_written")' >/dev/null \
       || echo "applied, but stdout unreadable: see apply.err" >&2 ;;
  1|2) printf '%s' "$out" | jq -r '.operations[] | select(.verdict != "allow") | .op_digest' ;;  # review, then re-run with approvals
  3) if [ -z "$out" ] || ! printf '%s' "$out" | jq -e . >/dev/null 2>&1; then
       # empty/truncated stdout: argument parse error, or the write failed AFTER the host was touched
       cat apply.err >&2   # look for ALREADY MODIFIED / 0 host mutations / dry-run succeeded / ALREADY WRITTEN
     else
       printf '%s' "$out" | jq -r 'if has("rollback") then "phase 2 failed, rollback: \(.rollback.status)"
                                   elif .phase2_completed then "cleanup failed, inspect: \(.txn_dir_to_inspect)"
                                   elif has("error") then "error: \(.error)"
                                   else "verdict error (see report)" end' >&2
     fi
     exit 3 ;;
esac
exit "$rc"
```

Rules of thumb: pin `--expect-plan` (from the reviewed `check` JSON `plan_sha256`) for every `apply` that needs approval; never retry after a `ALREADY MODIFIED` / `ALREADY WRITTEN` diagnostic or a `rollback` / `phase2_completed` object without inspecting the host first.
