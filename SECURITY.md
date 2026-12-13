# Security Policy

`patchseal` is a security tool. Bypasses of its guarantees are treated as vulnerabilities.

## Supported versions

| Version | Supported |
|---|:---:|
| `0.1.x` | yes |
| older | n/a (no earlier releases) |

Until `1.0`, fixes land on the latest `0.x` release line only.

## What `patchseal` guarantees (v0.1)

For deltas that come from a directory or a tar archive, `patchseal` aims to guarantee that a change
which could cause **silent host-side code execution**, or that escapes the intended workspace, is
never applied without an explicit approval. Malformed input or control data is rejected as a
non-approvable error; an unparseable or unproven project manifest escalates to `Quarantine` or
`SemanticReview`, never `Allow`:

- no path traversal, symlink, hardlink, special-file, or case/Unicode/NTFS-alias escape;
- no silent creation, modification, or deletion of git, IDE, agent, shell/env, CI, hook, or
  binary-planting surfaces, or of `.patchseal.toml`;
- approvals follow one exact matrix, and `Verdict::Error` is never approvable and never produces a
  plan:
  - `Allow` (exit `0`): no policy approval needed. Under a two-way sync (no `--baseline`), modifying
    existing files still requires a baseline, or `--allow-two-way-overwrite` with a plan digest;
    deletions and renames always require a baseline.
  - `SemanticReview` (exit `1`): `--approve-semantic` plus the plan digest (`--expect-plan` or
    `--approve-file`), **or** individual `--approve <op_digest>` plus the plan digest, **or** a host
    `[[approved_pins]]` entry in `.patchseal.toml`.
  - `Quarantine` (exit `2`): individual `--approve <op_digest>` (or `--approve-file`) plus the plan
    digest for each quarantined operation, **or** a host `[[approved_pins]]` entry.
  - `Error` (exit `3`): never approvable, no plan.
- host `[[approved_pins]]` are bound to an exact `op_digest`, not to `plan_sha256`, so they stay valid
  across changing plans and unrelated sibling files; they are the host owner's standing decision, and
  removing one from `.patchseal.toml` revokes it (the policy digest changes, so earlier plans are
  invalidated). They do not change `check`'s verdict or exit code;
- a plan seals the sync mode, scope, policy digest, consulted host manifests and every operation; the
  host root identity (`st_dev`, `st_ino`) is sealed in memory inside the `ApplyPlan` and re-verified
  under the root lock (it is not part of the hashed `plan_sha256`);
- failures are classified by what failed. Malformed *input or control data* is a non-approvable error
  that never yields an `ApplyPlan`, in one of two forms: the library returns
  `Err(GateError::TarFormat | PolicyParse | ManifestParse)` before any `Report` exists (tar structure,
  `.patchseal.toml`, baseline), or the `Report` carries `Verdict::Error` (paths, symlinks, limits,
  invalid UTF-8/NUL/UTF-16 BOM in agent-instruction files). Both produce CLI exit `3` and are never
  approvable. An *unparseable supported project manifest or build
  script* (`package.json`, `package-lock.json`, `Cargo.toml`, `Cargo.lock`, `build.rs`,
  `pyproject.toml`) is `Quarantine` (approvable, never `Allow`); a parseable manifest edit that is not
  positively proven benign is `SemanticReview` or `Quarantine`, never `Allow`;
- resource limits are enforced before allocation;
- the library and CLI contain no `unsafe` code.

Exit code `3` is not a blanket "nothing was written" signal. It covers pre-apply errors (host
untouched), phase-2 I/O errors (with a reported rollback status), `CleanupFailed` (phase 2 completed;
inspect the reported transaction directory), and `stdout` write errors after `apply` or
`baseline --out` (the writes already landed). Read `stderr` before retrying.

A violation of any of these (a delta that reaches the host, or is classified more leniently than the
documented contract, when it should not be) is in scope for a security report.

These guarantees apply to the documented set of known silent-execution surfaces. The policy rules do not
enumerate every tool in the world: an editor, shell, or build tool that auto-executes a file format
that is not listed in [`docs/CONTRACT.md`](docs/CONTRACT.md) is not caught unless the host adds it via
`rules.extra_quarantine` in `.patchseal.toml`. Such a gap in the *documented* rule set is still worth
reporting (a missing well-known surface is treated as a bug); a hypothetical surface in a tool the
documentation does not claim to cover is a feature request.

## Non-goals (not vulnerabilities)

- Malicious code in *ordinary* source or test files that you later run on purpose (`cargo test`,
  `npm test`, `pytest`, a built binary). Review before running.
- Attacks by a hostile process that already has the same write permissions on the target directory
  (see the concurrency section of [`THREAT_MODEL.md`](THREAT_MODEL.md)). Replacement of an existing file is
  not a kernel-atomic compare-and-swap, and the root lock is advisory.
- `git worktree` as an isolation mechanism. It is not one; run agents in a container or microVM.
- Input formats and platforms scheduled for later releases (Linux overlay upper dirs, unified diffs,
  Windows hosts): see the roadmap in [`THREAT_MODEL.md`](THREAT_MODEL.md).
- Denial of service by inputs that hit a documented limit and are rejected (that is the intended behaviour).
  Unbounded memory or CPU use *before* a limit is enforced is in scope.

## Reporting a vulnerability

Please report privately. **Do not open a public issue or pull request for a suspected vulnerability.**

Use GitHub Private Vulnerability Reporting:
<https://github.com/juvenile454/patchseal/security/advisories/new>

Include, as far as you can:

1. The affected version or commit and your platform (`rustc -V`, OS, filesystem).
2. The delta input that triggers the problem: a minimal directory tree or tar archive (or a script that
   generates it), the exact `patchseal` command line, and the `--policy` / `--baseline` used.
3. Observed versus expected behaviour: verdict and exit code, and what ended up on the host.
4. Which guarantee or `B01`–`B33` vector from [`THREAT_MODEL.md`](THREAT_MODEL.md) it breaks, if known.
5. Impact: what host-side execution or file write the attacker achieves, and any preconditions.
6. A suggested fix or regression test, if you have one (a failing test for `corpus_adversarial.rs` is ideal).

Please keep proof-of-concept payloads harmless (for example write a marker file) and test only on
systems you own.

## What to expect

`patchseal` is maintained by volunteers. The following are **best-effort goals, not a service-level
agreement** or contractual commitment:

- Acknowledgement within about **5 working days**.
- An initial assessment (accepted, needs more information, or out of scope) within about **14 days**.
- A fix, or an agreed mitigation and timeline, normally within about **90 days** of the report.
- Coordinated disclosure: we aim to publish a GitHub security advisory and a patched release together,
  and credit you unless you prefer to stay anonymous. Please do not disclose publicly before then.

Reports are handled only through the private GitHub channel above; there is no private email address
for vulnerability reports.
