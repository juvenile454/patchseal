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
never applied without an explicit, digest-pinned approval, and that unprovable input is rejected
outright:

- no path traversal, symlink, hardlink, special-file, or case/Unicode/NTFS-alias escape;
- no silent creation, modification, or deletion of git, IDE, agent, shell/env, CI, hook, or
  binary-planting surfaces, or of `.patchseal.toml`;
- approvals are bound to the exact plan and operation digests, and `Verdict::Error` is never approvable;
- resource limits are enforced before allocation;
- the library and CLI contain no `unsafe` code.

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

- Acknowledgement within **5 working days**.
- An initial assessment (accepted, needs more information, or out of scope) within **14 days**.
- A fix, or an agreed mitigation and timeline, normally within **90 days** of the report.
- Coordinated disclosure: we publish a GitHub security advisory and a patched release together, and credit
  you unless you prefer to stay anonymous. Please do not disclose publicly before then.

These are best-effort targets for a volunteer-maintained project, not contractual commitments.
