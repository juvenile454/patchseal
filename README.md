# ![patchseal](docs/assets/patchseal.svg)

**Check AI agent patches before they reach your workspace.**

[Quickstart](#quickstart) · [CLI](crates/patchseal-cli/README.md) · [Rust](crates/patchseal-core/README.md) · [Security](THREAT_MODEL.md) · [Results](docs/EVALUATION.md)

An agent fixes a bug in `main.rs`. It also adds `.vscode/tasks.json`. The Rust edit passes, but
VS Code tasks can run commands when you open a folder. **patchseal holds the whole patch for review.**

```text
Verdict: QUARANTINE (exit 2)
```

The `patchseal` CLI and Rust library check a directory or tar export against your workspace.
No model or network service is involved. The same inputs produce the same verdict and plan digest.

<details>
<summary>Reproduce this check locally</summary>

Run from the repository root with Rust 1.88+ on Linux or macOS. The example creates two copies
of a file, records the starting state, then edits only the sandbox. The output above is an excerpt.

```bash
cargo build --release --locked -p patchseal
PS_BIN="$PWD/target/release/patchseal"
DEMO="$(mktemp -d)"
mkdir "$DEMO/host" "$DEMO/sandbox"
echo 'fn main() {}' > "$DEMO/host/main.rs"
cp -a "$DEMO/host/." "$DEMO/sandbox/"
"$PS_BIN" baseline --to "$DEMO/host" --out "$DEMO/base.json"

echo 'fn main() { println!("hi"); }' > "$DEMO/sandbox/main.rs"
mkdir "$DEMO/sandbox/.vscode"
echo '{"version":"2.0.0","tasks":[]}' > "$DEMO/sandbox/.vscode/tasks.json"

"$PS_BIN" check --from "$DEMO/sandbox" --to "$DEMO/host" \
  --baseline "$DEMO/base.json"
```

Exit `2` is expected. Both the new `.vscode` directory and its task file match `PS-TIER1-IDE`,
even with an empty task list. `check` never writes to the host. Add `--format json` to see all
three operations, including the allowed edit.

</details>

## Quickstart

**Linux or macOS** · Rust 1.88 or later

Install the CLI from [crates.io](https://crates.io/crates/patchseal) (or download a prebuilt
archive from [GitHub Releases](https://github.com/juvenile454/patchseal/releases)):

```bash
cargo install --locked patchseal
```

Or try the offline [tar demo](crates/patchseal-core/examples/smolvm_tar_gate.rs) from a source checkout:

```bash
cargo run --locked \
  -p patchseal-core \
  --example smolvm_tar_gate
```

The demo uses a temporary workspace. It applies a clean export, refuses an unapproved editor task
and rejects a symlink without producing a plan. No VM or agent is needed.

## From sandbox to host

1. **`baseline`** — Record the host state before the agent starts. Keep the baseline and approvals
   outside both trees so the patch cannot replace them.
2. **`check`** — Compare the sandbox, baseline and live host. Inspect `--format json` for every
   proposed write and deletion, not just flagged paths.
3. **`apply`** — Pass `--expect-plan` with the reviewed `plan_sha256`. The gate checks the inputs
   again and refuses a different plan. Flagged operations also need approval.

**Use a baseline for every real apply.** Without it, there is no protection against edits made during
an agent session. Deletions and renames are refused, and overwrites are blocked by default.

**Guides:** [Worktree](crates/patchseal-cli/README.md#git-worktree) · [Tar](crates/patchseal-cli/README.md#tar-and-smolvm) · [Policy](crates/patchseal-cli/README.md#host-policy) · [Rust API](crates/patchseal-core/README.md#usage)

## Verdicts and exit codes

`check` reports the most restrictive verdict across the patch. `Allow` means a change may cross
the boundary, **not** that the resulting code is safe to run.

| Exit and verdict | What it means |
| --- | --- |
| `0`&nbsp;**Allow** | Ordinary edits need no policy approval. |
| `1`&nbsp;**SemanticReview** | Changes such as new dependencies need individual or group approval. |
| `2`&nbsp;**Quarantine** | Each flagged hook or IDE setting needs its own approval. |
| `3`&nbsp;**Error** | Invalid input, forbidden operation or runtime failure. No override. |

For supported manifests, the gate compares the old and new contents. A version bump in
`package.json` can pass; an unparseable `package.json` is quarantined. A malformed tar archive or
host policy is an error. See [approval rules](crates/patchseal-cli/README.md#approvals).

> [!WARNING]
> **An `apply` exit of `3` does not mean the host is unchanged.** Check `stderr`, the workspace
> and any [rollback or cleanup details](crates/patchseal-cli/README.md#handling-errors) before retrying.

## Security boundaries

The gate checks known ways code can run implicitly, including Git hooks, IDE settings, agent
instructions, shell startup files and package scripts. It does not recognize every tool's config.

- **Isolate the agent separately.** A Git worktree is not a sandbox. Use a container or microVM.
- **Review code before executing it.** Source and test edits can pass even when running them is unsafe.
- **The host must be trusted.** Locking is cooperative. A hostile process with the same write access
  is out of scope.

Read the [threat model](THREAT_MODEL.md) for coverage and limits. [Report vulnerabilities privately](SECURITY.md#reporting-a-vulnerability).

## Reference

- **Integrate:** [Technical contract](docs/CONTRACT.md) · [JSON schemas](docs/schemas) · [Rust example](crates/patchseal-core/examples/smolvm_tar_gate.rs)
- **Verify:** [Test results, repository replays and binary size](docs/EVALUATION.md) · [Build instructions](CONTRIBUTING.md#build-and-verify)
- **Contribute:** [Contributor guide](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

## License

- **Workspace and CLI:** [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
- **Library:** `(Apache-2.0 OR MIT) AND Unicode-3.0`. The [Unicode license](crates/patchseal-core/LICENSE-UNICODE)
  covers the embedded Unicode 18.0.0 tables.
- **Release archives:** `THIRD_PARTY_NOTICES.txt` includes notices for statically linked dependencies.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this
project by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any
additional terms or conditions.
