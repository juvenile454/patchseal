#!/usr/bin/env bash
# replay_oss_benign.sh - replay real git history through `patchseal baseline` + `patchseal check`.
#
# For every selected commit C (with first parent P) the script
#   1. exports the tree of P into a scratch "host" directory    (git archive),
#   2. captures a trusted baseline of that host directory       (patchseal baseline),
#   3. exports the tree of C into a scratch "sandbox" directory (git archive),
#   4. runs `patchseal check --from <sandbox> --to <host> --baseline <manifest> --prune-missing`
#      with an explicit benchmark policy that lives outside both trees.
#
# This measures how the gate classifies *real, human-written* changes, including deletions.
#
# Interpreting results: exit 0 (allow) is the expected outcome for ordinary source edits.
# Non-zero results are NOT automatically false positives: commits that legitimately touch
# CI workflows, IDE settings, git hooks, build scripts, lockfile sources or agent instruction
# files are quarantined or sent to review by design, and symlinks are always rejected in v0.1.
# Read the printed findings and judge each one.
#
# Safety model (the repository under test is treated as untrusted data):
#   - git never reads the source repository's config, hooks, attributes files or filters.
#     Local repositories are accessed through a fresh, empty bare repository that borrows
#     only the source object store (GIT_OBJECT_DIRECTORY) plus copies of HEAD, refs,
#     packed-refs and shallow. Alternates, promisor/partial clones, linked worktrees
#     (`.git` files) and the reftable ref backend are rejected, so nothing is ever fetched.
#   - System and global git configuration are ignored; terminal prompts are disabled.
#   - Remote repositories must be https:// URLs. They are cloned with `--bare` (no checkout,
#     so no smudge filter can run), with every other git transport and all hooks disabled.
#   - cargo is never run in the caller's working directory. Without --patchseal, the binary
#     is taken from (or built once in) the patchseal checkout that contains this script.
#   - Commit subjects and report lines are stripped of non-printable bytes before printing.
#
# Known limitations: `git archive` honours `export-ignore` / `export-subst` attributes from
# the archived tree's own `.gitattributes`, and it exports gitlinks (submodules) as empty
# directories. This script therefore benchmarks ordinary file and directory commits; gitlink
# handling is covered by the adversarial test corpus instead.

set -euo pipefail
CDPATH=""

# Never let the caller's environment redirect git to another repository or configuration.
unset GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_INDEX_FILE GIT_NAMESPACE \
  GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_REPLACE_REF_BASE \
  GIT_CONFIG GIT_CONFIG_SYSTEM GIT_CONFIG_PARAMETERS GIT_CONFIG_COUNT \
  GIT_EXTERNAL_DIFF GIT_SSH GIT_SSH_COMMAND GIT_PROXY_COMMAND GIT_ASKPASS SSH_ASKPASS \
  GIT_ALLOW_PROTOCOL GIT_PROTOCOL_FROM_USER GIT_TEMPLATE_DIR
export GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_TERMINAL_PROMPT=0
export GIT_NO_REPLACE_OBJECTS=1
export GIT_OPTIONAL_LOCKS=0

PATCHSEAL_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
  cat << 'EOF'
Usage: scripts/replay_oss_benign.sh --repo <path-or-url> [OPTIONS]

Replays first-parent history of a git repository through `patchseal baseline` and
`patchseal check --prune-missing`, and reports the verdict distribution.

Options:
  --repo <path-or-url>     Local git repository directory (read-only, offline) or an
                           https:// clone URL (required).
  --commits <rev-range>    Revisions to replay, e.g. v1.2.0..v1.3.0 or main (default: HEAD).
  --max-commits <N>        Replay at most the newest N commits of the range (default: 10).
  --patchseal <bin>        patchseal binary to use. Default: target/release/patchseal of the
                           patchseal checkout containing this script, built there once with
                           `cargo build --release --locked -p patchseal` if it is missing.
  --keep                   Keep the scratch directory and print its location.
  --strict                 Exit with status 1 if any commit is not classified as allow or
                           if no commit was replayed.
  -h, --help               Print this help and exit.

Examples:
  cargo build --release --locked -p patchseal
  scripts/replay_oss_benign.sh --repo ~/src/some-project --max-commits 25
  scripts/replay_oss_benign.sh --repo https://example.org/org/project.git \
      --commits v1.0.0..v1.1.0 --max-commits 50

Exit status: 0 when the replay completed (even if some commits were not allowed),
1 with --strict and at least one non-allow result or zero replayed commits,
2 on usage or environment errors.
EOF
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 2
}

# Print a value with every non-printable byte replaced by '?'.
sanitize() {
  printf '%s' "$1" | LC_ALL=C tr -c '[:print:]' '?'
}

# Print the first <n> lines of <file>, without control bytes, indented. Never fails.
show_lines() { # <file> <n>
  { LC_ALL=C tr -cd '[:print:]\n' < "$1" | head -n "$2" | sed 's/^/    /'; } || true
}

repo=""
range="HEAD"
range_given=0
max_commits=10
patchseal_arg=""
keep=0
strict=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h | --help)
      usage
      exit 0
      ;;
    --repo)
      [[ $# -ge 2 ]] || die "--repo needs a value"
      repo="$2"
      shift 2
      ;;
    --commits)
      [[ $# -ge 2 ]] || die "--commits needs a value"
      range="$2"
      range_given=1
      shift 2
      ;;
    --max-commits)
      [[ $# -ge 2 ]] || die "--max-commits needs a value"
      max_commits="$2"
      shift 2
      ;;
    --patchseal)
      [[ $# -ge 2 ]] || die "--patchseal needs a value"
      patchseal_arg="$2"
      shift 2
      ;;
    --keep)
      keep=1
      shift
      ;;
    --strict)
      strict=1
      shift
      ;;
    *)
      usage >&2
      die "unknown argument: $(sanitize "$1")"
      ;;
  esac
done

[[ -n "${repo}" ]] || {
  usage >&2
  die "--repo is required"
}
[[ "${max_commits}" =~ ^[1-9][0-9]{0,5}$ ]] || die "--max-commits must be a positive integer (at most 999999)"
[[ -n "${range}" && "${range}" != -* ]] || die "--commits must be non-empty and must not start with '-'"
command -v git > /dev/null 2>&1 || die "git is required"
command -v tar > /dev/null 2>&1 || die "tar is required"

# Classify --repo before doing any work: an existing local directory or an https:// URL.
# Every other transport (file://, ssh://, git://, ext::, fd::, scp-like host:path, ...) is
# rejected, so a crafted URL cannot make git run a command or read unexpected local paths.
repo_kind=""
if [[ -d "${repo}" ]]; then
  repo_kind="local"
elif [[ "${repo}" == https://?* && "${repo}" != *[[:space:][:cntrl:]]* ]]; then
  repo_kind="https"
else
  die "--repo must be an existing local directory or an https:// URL (got '$(sanitize "${repo}")')"
fi

# Resolve the patchseal binary. cargo only ever runs inside the patchseal checkout.
if [[ -n "${patchseal_arg}" ]]; then
  PS_BIN="${patchseal_arg}"
else
  PS_BIN="${PATCHSEAL_ROOT}/target/release/patchseal"
  if [[ ! -x "${PS_BIN}" ]]; then
    command -v cargo > /dev/null 2>&1 || die "no patchseal binary found and cargo is not installed (use --patchseal)"
    [[ -f "${PATCHSEAL_ROOT}/Cargo.toml" ]] ||
      die "patchseal checkout not found at $(sanitize "${PATCHSEAL_ROOT}") (use --patchseal)"
    printf 'building patchseal in %s ...\n' "$(sanitize "${PATCHSEAL_ROOT}")" >&2
    (
      unset CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR CARGO_BUILD_TARGET
      cd -- "${PATCHSEAL_ROOT}" && cargo build --release --locked -p patchseal
    ) || die "cargo build failed"
    [[ -x "${PS_BIN}" ]] || die "build finished but $(sanitize "${PS_BIN}") is missing"
  fi
fi

SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/patchseal-replay.XXXXXX")"
cleanup() {
  if [[ "${keep}" -eq 1 ]]; then
    printf 'scratch directory kept: %s\n' "${SCRATCH}" >&2
  else
    rm -rf -- "${SCRATCH}"
  fi
}
trap cleanup EXIT

# Hardening flags for every git invocation (all transports off unless re-enabled per call).
GIT_SAFE=(-c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.autocrlf=false
  -c core.attributesFile=/dev/null -c diff.external= -c filter.lfs.smudge=
  -c filter.lfs.process= -c filter.lfs.required=false -c protocol.allow=never)

if [[ "${repo_kind}" == "https" ]]; then
  # Remote repository: bare clone over https only, into the scratch directory.
  clone_args=(--quiet --bare --template=)
  if [[ "${range_given}" -eq 0 ]]; then
    # The default range is HEAD: tags are not needed and N+1 commits of history suffice.
    clone_args+=(--no-tags --depth "$((max_commits + 1))")
  fi
  printf 'cloning %s ...\n' "$(sanitize "${repo}")" >&2
  (
    cd -- "${SCRATCH}" &&
      git "${GIT_SAFE[@]}" -c protocol.https.allow=always \
        clone "${clone_args[@]}" -- "${repo}" "${SCRATCH}/mirror.git"
  ) || die "git clone failed"
  src_git_dir="${SCRATCH}/mirror.git"
else
  src_root="$(cd -- "${repo}" && pwd)" || die "cannot enter $(sanitize "${repo}")"
  # Locate the git directory WITHOUT running git against the untrusted repository.
  if [[ -e "${src_root}/.git" || -L "${src_root}/.git" ]]; then
    [[ -d "${src_root}/.git" && ! -L "${src_root}/.git" ]] ||
      die "'.git' is a file or symlink (linked worktree or submodule); point --repo at the main repository"
    src_git_dir="${src_root}/.git"
  else
    src_git_dir="${src_root}"
  fi
  [[ -f "${src_git_dir}/HEAD" && -d "${src_git_dir}/objects" && -d "${src_git_dir}/refs" ]] ||
    die "not a git repository: $(sanitize "${repo}")"
fi

# Refuse object stores that could make git look elsewhere or fetch missing objects.
[[ ! -e "${src_git_dir}/commondir" ]] || die "linked worktree git directories are not supported"
[[ ! -e "${src_git_dir}/reftable" ]] || die "the reftable ref backend is not supported"
[[ ! -e "${src_git_dir}/objects/info/alternates" ]] ||
  die "repositories with objects/info/alternates are not supported"
[[ ! -e "${src_git_dir}/objects/info/http-alternates" ]] ||
  die "repositories with objects/info/http-alternates are not supported"
for promisor in "${src_git_dir}"/objects/pack/*.promisor; do
  [[ ! -e "${promisor}" ]] || die "partial clones (promisor packs) are not supported"
done
object_format="sha1"
if [[ -f "${src_git_dir}/config" ]]; then
  # The untrusted config is only scanned as plain text here; it is never given to git.
  if LC_ALL=C grep -Eiq 'partialclone|promisor' "${src_git_dir}/config"; then
    die "partial clones (promisor remotes) are not supported"
  fi
  if LC_ALL=C grep -Eiq '^[[:space:]]*objectformat[[:space:]]*=[[:space:]]*sha256[[:space:]]*$' \
    "${src_git_dir}/config"; then
    object_format="sha256"
  fi
fi

# Isolated bare repository with our own empty config: no hooks, filters, remotes, promisors.
ISO="${SCRATCH}/isolated.git"
(cd -- "${SCRATCH}" && git init --bare --quiet --template= --object-format="${object_format}" -- "${ISO}") ||
  die "git init failed"
cp -- "${src_git_dir}/HEAD" "${ISO}/HEAD"
cp -RP -- "${src_git_dir}/refs/." "${ISO}/refs/"
for f in packed-refs shallow; do
  if [[ -f "${src_git_dir}/${f}" ]]; then
    cp -- "${src_git_dir}/${f}" "${ISO}/${f}"
  fi
done
SRC_OBJECTS="${src_git_dir}/objects"

g() {
  GIT_OBJECT_DIRECTORY="${SRC_OBJECTS}" git --git-dir="${ISO}" "${GIT_SAFE[@]}" "$@"
}

if ! rev_output="$(g rev-list --first-parent --reverse -n "${max_commits}" --end-of-options "${range}" --)"; then
  die "git rev-list failed for '$(sanitize "${range}")'"
fi
commits=()
while IFS= read -r line; do
  if [[ -n "${line}" ]]; then
    commits+=("${line}")
  fi
done <<< "${rev_output}"
if [[ ${#commits[@]} -eq 0 ]]; then
  printf 'error: no commits selected by %s\n' "$(sanitize "${range}")" >&2
  if [[ "${strict}" -eq 1 ]]; then
    exit 1
  fi
  exit 2
fi

CTRL="${SCRATCH}/control" # policy and baseline manifests live outside both trees
mkdir -p -- "${CTRL}"
POLICY="${CTRL}/policy.toml"
# Explicit default policy, so repository-local .patchseal.toml files cannot alter the benchmark.
printf 'schema_version = 1\n' > "${POLICY}"

printf 'patchseal: %s\n' "$(sanitize "$("${PS_BIN}" --version 2> /dev/null || echo unknown)")"
printf 'source:    %s\n' "$(sanitize "${repo}")"
printf 'range:     %s (newest %s commits, first-parent)\n\n' "$(sanitize "${range}")" "${max_commits}"
printf '%-9s %-5s %-16s %s\n' "COMMIT" "EXIT" "VERDICT" "SUBJECT"

declare -i n_allow=0 n_review=0 n_quarantine=0 n_error=0 n_skipped=0

export_tree() { # <rev> <dest>
  mkdir -p -- "$2"
  g archive --format=tar "$1" | tar -xf - -C "$2" --no-same-owner --no-same-permissions
}

for c in "${commits[@]}"; do
  short="$(g rev-parse --short=9 "${c}")"
  subject="$(sanitize "$(g log -1 --no-show-signature --format=%s "${c}")" | cut -c1-60)"
  if ! parent="$(g rev-parse --verify -q "${c}^1")"; then
    printf '%-9s %-5s %-16s %s\n' "${short}" "-" "skipped" "(root commit) ${subject}"
    n_skipped+=1
    continue
  fi

  work="${SCRATCH}/work"
  rm -rf -- "${work}"
  host="${work}/host"
  sandbox="${work}/sandbox"
  if ! export_tree "${parent}" "${host}" || ! export_tree "${c}" "${sandbox}"; then
    printf '%-9s %-5s %-16s %s\n' "${short}" "-" "export-error" "${subject}"
    n_error+=1
    continue
  fi

  manifest="${CTRL}/baseline.json"
  if ! "${PS_BIN}" baseline --to "${host}" --out "${manifest}" --policy "${POLICY}" \
    > /dev/null 2> "${CTRL}/stderr.txt"; then
    printf '%-9s %-5s %-16s %s\n' "${short}" "3" "baseline-error" "${subject}"
    show_lines "${CTRL}/stderr.txt" 2
    n_error+=1
    continue
  fi

  set +e
  "${PS_BIN}" check --from "${sandbox}" --to "${host}" --baseline "${manifest}" \
    --policy "${POLICY}" --prune-missing > "${CTRL}/report.txt" 2> "${CTRL}/stderr.txt"
  rc=$?
  set -e

  case "${rc}" in
    0)
      label="allow"
      n_allow+=1
      ;;
    1)
      label="semantic-review"
      n_review+=1
      ;;
    2)
      label="quarantine"
      n_quarantine+=1
      ;;
    *)
      label="error"
      n_error+=1
      ;;
  esac
  printf '%-9s %-5s %-16s %s\n' "${short}" "${rc}" "${label}" "${subject}"

  if [[ "${rc}" -ne 0 ]]; then
    # Show rule IDs and messages only; report content derives from untrusted repository data.
    if [[ "${rc}" -ge 3 && ! -s "${CTRL}/report.txt" ]]; then
      show_lines "${CTRL}/stderr.txt" 2
    else
      { grep -E '^[[:space:]]+- \[' "${CTRL}/report.txt" | LC_ALL=C tr -cd '[:print:]\n' |
        head -n 6 | sed 's/^/  /'; } || true
    fi
  fi
done

total=$((n_allow + n_review + n_quarantine + n_error))
printf '\nSummary: %d replayed, %d allow, %d semantic-review, %d quarantine, %d error, %d skipped\n' \
  "${total}" "${n_allow}" "${n_review}" "${n_quarantine}" "${n_error}" "${n_skipped}"
if [[ "${total}" -gt 0 ]]; then
  printf 'Allow rate: %d/%d. Non-allow results need manual triage; they are not automatically false positives.\n' \
    "${n_allow}" "${total}"
fi

if [[ "${strict}" -eq 1 ]]; then
  if [[ "${total}" -eq 0 ]]; then
    printf 'error: --strict: no commit was replayed\n' >&2
    exit 1
  fi
  if [[ $((n_review + n_quarantine + n_error)) -gt 0 ]]; then
    exit 1
  fi
fi
exit 0
