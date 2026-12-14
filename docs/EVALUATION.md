# Reproducible evaluation

[patchseal](../README.md) · [Threat model](../THREAT_MODEL.md) · [Contributor guide](../CONTRIBUTING.md)

These results are a snapshot of a v0.1 development build, not a live CI counter.
Run the commands from the repository root.

**Compiler:** Rust 1.96.0 · **Target:** `x86_64-unknown-linux-gnu`

## Test suites

| Suite | Recorded result |
| --- | ---: |
| Core unit tests | 552 passed |
| Adversarial corpus | 66 passed |
| Benign corpus | 9 passed |
| Apply and concurrency | 22 passed |
| CLI unit tests | 95 passed |
| CLI end-to-end tests | 35 passed |
| Doctests | 2 passed |
| **Workspace** | **781 passed** |

The [adversarial corpus](../crates/patchseal-core/tests/corpus_adversarial.rs) exercises all 30 live
cases and the covered and partially covered vectors in the [B01–B33 matrix](../THREAT_MODEL.md).
The [apply suite](../crates/patchseal-core/tests/apply_toctou.rs) uses barriers to reproduce races.

All 140+ hand-written [benign fixtures](../crates/patchseal-core/tests/corpus_benign.rs) received
`Allow` in the applicable two-way, three-way and GNU tar modes. These fixtures cover source edits,
version bumps, docs, assets, Unicode paths, dotfiles and deletions. The result does not predict
false-positive rates in real repositories. Separate controls verify that riskier changes still
trigger review or quarantine.

```bash
cargo test --workspace --all-features --locked

# Or run individual suites:
cargo test -p patchseal-core --all-features --locked --test corpus_adversarial
cargo test -p patchseal-core --all-features --locked --test corpus_benign
cargo test -p patchseal-core --all-features --locked --test apply_toctou
cargo test -p patchseal --locked
```

## Repository history

The [replay script](../scripts/replay_oss_benign.sh) compares each commit with its first parent.
It exports both trees with `git archive`, runs `patchseal baseline` and `patchseal check`, then
reports how the gate classified each change. These 75 commits produced **no `Error` verdicts**.
A request for review is not necessarily a false positive.

Counts by `check` exit code: **0** Allow, **1** SemanticReview, **2** Quarantine.
Project links point to the exact revisions used.

| Project | Exit 0 | Exit 1 | Exit 2 |
| --- | ---: | ---: | ---: |
| [bstr](https://github.com/BurntSushi/bstr/commit/cb7e1d40741ce6415233d1cd4e211c0cae179165) | 22 | 2 | 1 |
| [click](https://github.com/pallets/click/commit/656c391b60c93f2cb052967f7e9c66a8d678900d) | 17 | 4 | 4 |
| [ky](https://github.com/sindresorhus/ky/commit/1feef4d0774c3704a5bf1e36f3c9f4e10367b72a) | 2 | 20 | 3 |

- **bstr:** dependency, feature and workspace path changes required review.
- **click:** `uv.lock` has no analyzer in v0.1. The `pyproject.toml` edits passed.
- **ky:** `"prepare": "npm run build"` triggered `PS-IND-OPAQUE-LIFECYCLE`. The gate could not
  resolve the script statically. Only two `package.json` version bumps passed without review.

CI workflow changes accounted for quarantines in all three projects. The `ky` sample also
included an agent instruction file.

To try your own local checkout, run:

```bash
cargo build --release --locked -p patchseal
scripts/replay_oss_benign.sh --repo ~/src/some-project --max-commits 25
```

For the sample above, use a checkout at the linked revision of each project. The script also
accepts HTTPS repositories and commit ranges; remote clones require network access.

## Binary size and dependencies

The stripped checkout build measured **2,257,488 bytes** (about **2.15 MiB**). The workspace
[release profile](../Cargo.toml) sets `opt-level = "s"`, thin LTO, one codegen unit and
`strip = true`. Installing from the registry uses Cargo's default release profile instead;
its unstripped binary is larger.

```bash
cargo build --release --locked -p patchseal
wc -c < target/release/patchseal
cargo tree --workspace --all-features -e normal,build
cargo deny check
```

The active build graph contains neither `serde_derive` nor `syn`. The last command requires
`cargo-deny` and checks licenses and advisories. See the [build instructions](../CONTRIBUTING.md)
for prerequisites and path remapping.
