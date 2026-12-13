#!/usr/bin/env python3
"""Generate and verify `THIRD_PARTY_NOTICES.txt` for `patchseal` release archives.

The generator is deterministic and strictly fail-closed: for one Rust toolchain,
one `Cargo.lock` and one target triple it always produces byte-identical output,
and it exits non-zero on any missing, unknown or inconsistent license input.

Usage:
    # Generate the notices for one release target.
    python3 scripts/gen_third_party_notices.py --target <triple> --out <file> \\
        [--rustc-sysroot <dir>] [--musl-notice-file <file>] [--repo-root <dir>]

    # Verify a finished release archive against freshly regenerated notices.
    python3 scripts/gen_third_party_notices.py --verify-archive <tar.gz> --target <triple> \\
        [--rustc-sysroot <dir>] [--musl-notice-file <file>] [--repo-root <dir>]

Inventory:
    * Linked Cargo dependencies of the `patchseal` binary for `<triple>` come from
      `cargo tree -p patchseal --locked --offline --target <triple> -e normal` and are
      resolved uniquely by `(name, version)` against
      `cargo metadata --locked --offline --format-version 1 --filter-platform <triple>`.
    * Every active external crate needs a SPDX expression from the explicit election
      policy table below and at least one `LICENSE*`/`COPYING*`/`COPYRIGHT*`/`NOTICE*`/
      `UNLICENSE*` file in its package root; otherwise generation fails.
    * Embedded data and toolchain runtime components are listed separately: the
      first-party licenses, the embedded Unicode Character Database 18.0.0 tables, the
      Rust standard library and, for `*-linux-musl` targets, the statically linked musl
      libc bundled with the Rust `rust-std` component.

The output never contains builder-local filesystem paths (home directory, Cargo home,
repository root); this is asserted before writing and again in verify mode.

Only the Python 3 standard library is used, and Cargo always runs with
`--locked --offline`. This is technical release tooling, not legal advice.
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

NOTICES_NAME = "THIRD_PARTY_NOTICES.txt"
BINARY_PACKAGE = "patchseal"
WORKSPACE_PACKAGES = ("patchseal", "patchseal-core")
UNICODE_TABLES_REL = "crates/patchseal-core/src/path/unicode_tables.rs"
UNICODE_LICENSE_FILE_REL = "crates/patchseal-core/LICENSE-UNICODE"
DEFAULT_MUSL_NOTICE_REL = "docs/licenses/MUSL-COPYRIGHT"
FIRST_PARTY_LICENSE_FILES = ("LICENSE-APACHE", "LICENSE-MIT")
LICENSE_FILE_PREFIXES = ("license", "copying", "copyright", "notice", "unlicense")
MAX_ARCHIVE_MEMBER_BYTES = 256 * 1024 * 1024
MAX_ARCHIVE_TOTAL_BYTES = 1024 * 1024 * 1024

# Expected SPDX expressions of the first-party workspace crates (decision E3-A).
EXPECTED_WORKSPACE_SPDX = {
    "patchseal": "Apache-2.0 OR MIT",
    "patchseal-core": "(Apache-2.0 OR MIT) AND Unicode-3.0",
}

# Explicit SPDX election policy. Keys are exact SPDX expressions (whitespace-collapsed)
# as declared in crate manifests; values document the license terms under which
# patchseal redistributes the crate. Every component license is on the `deny.toml`
# allowlist. Any expression not listed here fails generation (fail-closed).
SPDX_ELECTION: dict[str, str] = {
    "MIT": "MIT",
    "Apache-2.0": "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception": "Apache-2.0 WITH LLVM-exception",
    "Zlib": "Zlib",
    "Apache-2.0 OR MIT": "Apache-2.0 OR MIT (Apache-2.0 elected where applicable)",
    "MIT OR Apache-2.0": "Apache-2.0 OR MIT (Apache-2.0 elected where applicable)",
    "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT": "Apache-2.0 OR MIT (Apache-2.0 elected)",
    "Unlicense OR MIT": "MIT",
    "MIT OR Unlicense": "MIT",
    "Zlib OR Apache-2.0 OR MIT": "Apache-2.0 OR MIT",
    "(MIT OR Apache-2.0) AND Unicode-3.0": "(Apache-2.0 OR MIT) AND Unicode-3.0",
    "(Apache-2.0 OR MIT) AND Unicode-3.0": "(Apache-2.0 OR MIT) AND Unicode-3.0",
}

# Fixed markers that must never appear in generated notices (CI runner and Cargo paths).
STATIC_FORBIDDEN_MARKERS = (
    ".cargo/registry/src/",
    ".cargo/git/checkouts/",
    "/home/runner/",
    "/Users/runner/",
    "/private/var/folders/",
)

SEPARATOR = "=" * 79
TREE_LINE_RE = re.compile(r"^(?P<name>[A-Za-z0-9_][A-Za-z0-9_-]*) v(?P<version>[0-9][0-9A-Za-z.+-]*)$")
TREE_SUFFIX_RE = re.compile(r" \((?:\*|proc-macro|[^()]*)\)$")


class NoticeError(Exception):
    """A fail-closed error: generation or verification must not succeed."""


@dataclass(frozen=True)
class Crate:
    """One active external crate with its collected license files."""

    name: str
    version: str
    source: str
    spdx: str
    elected: str
    repository: str | None
    homepage: str | None
    files: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class Context:
    """Resolved inputs shared by generate and verify mode."""

    repo_root: Path
    target: str
    rustc: str
    rustc_version: str
    sysroot: Path
    musl_notice_file: Path


# --------------------------------------------------------------------------- helpers


def run(cmd: list[str], cwd: Path) -> str:
    """Run a command and return its stdout; any failure is a NoticeError."""
    env = dict(os.environ)
    env["CARGO_TERM_COLOR"] = "never"
    try:
        proc = subprocess.run(
            cmd, cwd=cwd, env=env, check=False, capture_output=True, text=True, encoding="utf-8"
        )
    except OSError as exc:
        raise NoticeError(f"cannot run {cmd[0]!r}: {exc}") from exc
    if proc.returncode != 0:
        raise NoticeError(
            f"command failed (exit {proc.returncode}): {' '.join(cmd)}\n{proc.stderr.strip()}"
        )
    return proc.stdout


def read_text(path: Path, what: str) -> str:
    """Read a UTF-8 text file with LF line endings; fail closed if missing or empty."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise NoticeError(f"cannot read {what} ({path.name}): {exc.strerror}") from exc
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise NoticeError(f"{what} ({path.name}) is not valid UTF-8") from exc
    text = text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    text = text.rstrip("\n")
    if not text.strip():
        raise NoticeError(f"{what} ({path.name}) is empty")
    return text + "\n"


def collapse_spdx(expr: str) -> str:
    """Collapse internal whitespace of an SPDX expression for table lookup."""
    return " ".join(expr.split())


def section(title: str) -> str:
    """Render a top-level section heading."""
    return f"{SEPARATOR}\n{title}\n{SEPARATOR}\n"


# --------------------------------------------------------------------------- context


def resolve_context(args: argparse.Namespace) -> Context:
    """Resolve repository root, toolchain and musl notice inputs (fail-closed)."""
    repo_root = Path(args.repo_root or Path(__file__).resolve().parent.parent).resolve()
    if not (repo_root / "Cargo.toml").is_file() or not (repo_root / "Cargo.lock").is_file():
        raise NoticeError("repo root does not contain Cargo.toml and Cargo.lock")
    target = args.target
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", target):
        raise NoticeError(f"invalid target triple: {target!r}")

    if args.rustc_sysroot:
        sysroot = Path(args.rustc_sysroot).resolve()
        if not sysroot.is_dir():
            raise NoticeError("--rustc-sysroot is not a directory")
        rustc_path = sysroot / "bin" / ("rustc.exe" if os.name == "nt" else "rustc")
        if not rustc_path.is_file():
            raise NoticeError("--rustc-sysroot does not contain bin/rustc")
        rustc = str(rustc_path)
    else:
        found = shutil.which("rustc")
        if found is None:
            raise NoticeError("rustc not found on PATH")
        rustc = found
    reported = Path(run([rustc, "--print", "sysroot"], repo_root).strip()).resolve()
    if args.rustc_sysroot and reported != sysroot:
        raise NoticeError("rustc in --rustc-sysroot reports a different sysroot")
    sysroot = reported
    rustc_version = run([rustc, "-V"], repo_root).strip()
    if not re.fullmatch(r"rustc [0-9]+\.[0-9]+\.[0-9]+\S* \([^()]*\)", rustc_version):
        raise NoticeError(f"unexpected `rustc -V` output: {rustc_version!r}")

    if args.musl_notice_file:
        musl_notice_file = Path(args.musl_notice_file).resolve()
    else:
        musl_notice_file = repo_root / DEFAULT_MUSL_NOTICE_REL
    return Context(repo_root, target, rustc, rustc_version, sysroot, musl_notice_file)


# --------------------------------------------------------------------------- inventory


def parse_tree_line(line: str) -> tuple[str, str]:
    """Parse one `cargo tree --format '{p}'` line into `(name, version)`.

    Strips the trailing ` (*)` duplicate marker, ` (proc-macro)` and a source/path
    suffix such as ` (/path/to/workspace/crate)`; SemVer build metadata like
    `1.2.3+spec-1.1.0` is preserved verbatim.
    """
    rest = line
    for _ in range(3):
        stripped = TREE_SUFFIX_RE.sub("", rest)
        if stripped == rest:
            break
        rest = stripped
    match = TREE_LINE_RE.fullmatch(rest)
    if match is None:
        raise NoticeError(f"unparseable `cargo tree` line: {line!r}")
    return match.group("name"), match.group("version")


def active_packages(ctx: Context) -> set[tuple[str, str]]:
    """Return the `(name, version)` set of normal dependencies linked into the binary."""
    out = run(
        [
            "cargo", "tree", "-p", BINARY_PACKAGE, "--locked", "--offline",
            "--target", ctx.target, "-e", "normal", "--prefix", "none", "--format", "{p}",
        ],
        ctx.repo_root,
    )
    packages: set[tuple[str, str]] = set()
    for raw in out.splitlines():
        line = raw.strip()
        if line:
            packages.add(parse_tree_line(line))
    names = {name for name, _ in packages}
    if BINARY_PACKAGE not in names or "patchseal-core" not in names:
        raise NoticeError("`cargo tree` output does not contain the workspace crates")
    return packages


def load_metadata(ctx: Context) -> dict:
    """Run `cargo metadata` filtered to the target platform."""
    out = run(
        [
            "cargo", "metadata", "--locked", "--offline", "--format-version", "1",
            "--filter-platform", ctx.target,
        ],
        ctx.repo_root,
    )
    try:
        return json.loads(out)
    except json.JSONDecodeError as exc:
        raise NoticeError("`cargo metadata` returned invalid JSON") from exc


def elect(name: str, version: str, spdx: object) -> tuple[str, str]:
    """Look up the SPDX election for a crate; unknown or missing expressions fail."""
    if not isinstance(spdx, str) or not spdx.strip():
        raise NoticeError(f"{name} {version}: no SPDX `license` expression in its manifest")
    expr = collapse_spdx(spdx)
    elected = SPDX_ELECTION.get(expr)
    if elected is None:
        raise NoticeError(f"{name} {version}: unmapped SPDX expression {expr!r}")
    return expr, elected


def collect_license_files(name: str, version: str, crate_dir: Path) -> tuple[tuple[str, str], ...]:
    """Collect license/notice/copyright files from the package root (non-recursive)."""
    files: list[tuple[str, str]] = []
    try:
        entries = sorted(os.scandir(crate_dir), key=lambda e: e.name)
    except OSError as exc:
        raise NoticeError(f"{name} {version}: cannot list package directory") from exc
    for entry in entries:
        if not entry.name.lower().startswith(LICENSE_FILE_PREFIXES):
            continue
        if entry.is_symlink():
            raise NoticeError(f"{name} {version}: license file {entry.name} is a symlink")
        if entry.is_dir(follow_symlinks=False):
            continue
        if not entry.is_file(follow_symlinks=False):
            raise NoticeError(f"{name} {version}: license file {entry.name} is not a regular file")
        files.append((entry.name, read_text(Path(entry.path), f"{name} {version} license file")))
    if not files:
        raise NoticeError(f"{name} {version}: no LICENSE*/COPYING*/COPYRIGHT*/NOTICE*/UNLICENSE* file")
    return tuple(files)


def resolve_crates(ctx: Context) -> tuple[list[Crate], dict[str, dict]]:
    """Resolve active external crates and workspace packages from cargo metadata."""
    active = active_packages(ctx)
    metadata = load_metadata(ctx)
    index: dict[tuple[str, str], list[dict]] = {}
    for pkg in metadata.get("packages", []):
        index.setdefault((pkg["name"], pkg["version"]), []).append(pkg)

    workspace: dict[str, dict] = {}
    crates: list[Crate] = []
    for name, version in sorted(active):
        candidates = index.get((name, version), [])
        if not candidates:
            raise NoticeError(f"{name} {version}: not found in `cargo metadata`")
        if len(candidates) > 1:
            raise NoticeError(f"{name} {version}: ambiguous in `cargo metadata` (multiple sources)")
        pkg = candidates[0]
        if pkg.get("source") is None:
            if name not in WORKSPACE_PACKAGES:
                raise NoticeError(f"{name} {version}: unexpected path dependency")
            workspace[name] = pkg
            continue
        spdx, elected = elect(name, version, pkg.get("license"))
        crate_dir = Path(pkg["manifest_path"]).parent
        crates.append(
            Crate(
                name=name,
                version=version,
                source=pkg["source"],
                spdx=spdx,
                elected=elected,
                repository=pkg.get("repository"),
                homepage=pkg.get("homepage"),
                files=collect_license_files(name, version, crate_dir),
            )
        )
    for name in WORKSPACE_PACKAGES:
        if name not in workspace:
            raise NoticeError(f"workspace crate {name} is not active for {ctx.target}")
        spdx, _ = elect(name, workspace[name]["version"], workspace[name].get("license"))
        if spdx != EXPECTED_WORKSPACE_SPDX[name]:
            raise NoticeError(f"workspace crate {name} has unexpected SPDX expression {spdx!r}")
    crates.sort(key=lambda c: (c.name, c.version, c.source))
    return crates, workspace


# --------------------------------------------------------------------------- embedded


def extract_unicode_license(repo_root: Path) -> str:
    """Extract the `UNICODE LICENSE V3` comment block from the generated UCD tables."""
    source = read_text(repo_root / UNICODE_TABLES_REL, "Unicode tables source")
    lines = source.split("\n")
    try:
        start = lines.index("// UNICODE LICENSE V3")
    except ValueError as exc:
        raise NoticeError("UNICODE LICENSE V3 block not found in unicode_tables.rs") from exc
    block: list[str] = []
    for line in lines[start:]:
        if line == "//":
            block.append("")
        elif line.startswith("// "):
            block.append(line[3:])
        else:
            break
    text = "\n".join(block).rstrip("\n") + "\n"
    required = (
        "UNICODE LICENSE V3",
        "COPYRIGHT AND PERMISSION NOTICE",
        "Unicode, Inc.",
        "Permission is hereby granted, free of charge",
        "THE DATA FILES AND SOFTWARE ARE PROVIDED \"AS IS\"",
        "authorization of the copyright holder.",
    )
    if not 30 <= len(block) <= 60 or any(marker not in text for marker in required):
        raise NoticeError("UNICODE LICENSE V3 block in unicode_tables.rs is malformed")
    if not re.search(r"^Copyright © 1991-[0-9]{4} Unicode, Inc\.$", text, re.MULTILINE):
        raise NoticeError("UNICODE LICENSE V3 block has an unexpected copyright line")
    shipped = read_text(repo_root / UNICODE_LICENSE_FILE_REL, "patchseal-core LICENSE-UNICODE")
    if shipped != text:
        raise NoticeError("crates/patchseal-core/LICENSE-UNICODE differs from unicode_tables.rs")
    return text


def first_party_licenses(ctx: Context, workspace: dict[str, dict]) -> list[tuple[str, str]]:
    """Read the root license files and check every workspace crate ships identical copies."""
    texts = [(n, read_text(ctx.repo_root / n, f"first-party {n}")) for n in FIRST_PARTY_LICENSE_FILES]
    for name in WORKSPACE_PACKAGES:
        crate_dir = Path(workspace[name]["manifest_path"]).parent
        for file_name, text in texts:
            if read_text(crate_dir / file_name, f"{name} {file_name}") != text:
                raise NoticeError(f"{name}/{file_name} differs from the workspace root copy")
    return texts


# --------------------------------------------------------------------------- render


def render(ctx: Context) -> bytes:
    """Build the complete notices document for `ctx.target` as UTF-8 bytes."""
    crates, workspace = resolve_crates(ctx)
    unicode_license = extract_unicode_license(ctx.repo_root)
    first_party = first_party_licenses(ctx, workspace)
    is_musl = ctx.target.endswith("-linux-musl")
    musl_notice = read_text(ctx.musl_notice_file, "musl notice file") if is_musl else None
    version = workspace[BINARY_PACKAGE]["version"]

    out: list[str] = []
    out.append(section(f"THIRD-PARTY NOTICES for patchseal {version}"))
    out.append(
        f"Target:                 {ctx.target}\n"
        f"Rust toolchain:         {ctx.rustc_version}\n"
        f"Active external crates: {len(crates)}\n"
        "\n"
        "The crate inventory below covers the Cargo dependencies linked into the\n"
        "`patchseal` binary for this target (`cargo tree -p patchseal -e normal\n"
        "--target <target>`, resolved against `Cargo.lock`). Embedded data and\n"
        "toolchain runtime components that are not Cargo dependencies are listed\n"
        "separately in sections 1-4.\n"
        "\n"
        "Sections:\n"
        "  1. First-party licenses (patchseal, patchseal-core)\n"
        "  2. Embedded Unicode Character Database 18.0.0 tables\n"
        "  3. Rust standard library (core, alloc, std)\n"
        + ("  4. Bundled C runtime: musl libc\n" if is_musl else "  4. Bundled C runtime: none (not a *-linux-musl target)\n")
        + "  5. Third-party Cargo crates\n\n"
    )

    out.append(section("1. First-party licenses: patchseal, patchseal-core"))
    out.append(
        "patchseal (binary crate)     SPDX: "
        f"{workspace['patchseal']['license']}\n"
        "patchseal-core (library)     SPDX: "
        f"{workspace['patchseal-core']['license']}\n"
        "\n"
        "Copyright (c) patchseal contributors. Licensed under the Apache License,\n"
        "Version 2.0 or the MIT license, at your option. patchseal-core additionally\n"
        "embeds Unicode data licensed under Unicode-3.0 (section 2).\n\n"
    )
    for file_name, text in first_party:
        out.append(f"--- File: {file_name} ---\n{text}\n")

    out.append(section("2. Embedded data: Unicode Character Database 18.0.0"))
    out.append(
        "patchseal-core embeds tables generated from the Unicode Character Database\n"
        "18.0.0 (https://www.unicode.org/Public/18.0.0/ucd/). SPDX: Unicode-3.0\n\n"
        "--- License: UNICODE LICENSE V3 ---\n"
        f"{unicode_license}\n"
    )

    out.append(section("3. Rust standard library (core, alloc, std)"))
    out.append(
        f"Built with:  {ctx.rustc_version}\n"
        "SPDX:        Apache-2.0 OR MIT\n"
        "Copyright:   The Rust Project Developers (see https://thanks.rust-lang.org)\n"
        "\n"
        "The Rust standard library bundled with the Rust toolchain above is compiled\n"
        "into the binary. It is licensed under the Apache License, Version 2.0 or the\n"
        "MIT license, at your option; both license texts are reproduced in section 1.\n"
        "Copyright notices for the standard library and its out-of-tree dependencies\n"
        "are distributed with the toolchain (share/doc/rust/COPYRIGHT-library.html)\n"
        "and at https://github.com/rust-lang/rust/blob/master/COPYRIGHT.\n\n"
    )

    if is_musl:
        assert musl_notice is not None
        out.append(section("4. Bundled C runtime: musl libc"))
        out.append(
            f"Target:      {ctx.target}\n"
            f"Built with:  {ctx.rustc_version}\n"
            "SPDX:        MIT\n"
            "\n"
            "This binary statically links the musl libc that is bundled with the Rust\n"
            f"`rust-std` component for {ctx.target}\n"
            "(not a host distribution package).\n\n"
            f"{musl_notice}\n"
        )
    else:
        out.append(section("4. Bundled C runtime: none"))
        out.append(
            f"{ctx.target} is not a *-linux-musl target; no C library is statically\n"
            "linked from the Rust toolchain.\n\n"
        )

    out.append(section(f"5. Third-party Cargo crates ({len(crates)})"))
    for crate in crates:
        out.append(f"=== {crate.name} {crate.version} ===\n")
        out.append(f"SPDX expression:  {crate.spdx}\n")
        out.append(f"Elected license:  {crate.elected}\n")
        if crate.repository:
            out.append(f"Repository:       {crate.repository}\n")
        if crate.homepage and crate.homepage != crate.repository:
            out.append(f"Homepage:         {crate.homepage}\n")
        out.append("\n")
        for file_name, text in crate.files:
            out.append(f"--- File: {file_name} ---\n{text}\n")
    out.append(section("END OF THIRD-PARTY NOTICES"))

    data = "".join(out).encode("utf-8")
    sanity_check(data, ctx)
    return data


# --------------------------------------------------------------------------- checks


def forbidden_markers(ctx: Context) -> list[str]:
    """Builder-local path markers that must not appear in generated notices."""
    markers: set[str] = set(STATIC_FORBIDDEN_MARKERS)
    home = os.environ.get("HOME") or str(Path.home())
    cargo_home = os.environ.get("CARGO_HOME") or str(Path(home) / ".cargo")
    for value in (home, cargo_home, str(ctx.repo_root), str(ctx.sysroot)):
        for candidate in (value, os.path.realpath(value)):
            candidate = candidate.rstrip("/")
            if len(candidate) > 1:
                markers.add(candidate)
    return sorted(markers)


def crate_section(text: str, name: str) -> str:
    """Return the text of the first per-crate section for `name` (empty if absent)."""
    match = re.search(rf"^=== {re.escape(name)} \S+ ===\n(.*?)(?=^=== |^{SEPARATOR}$)", text, re.S | re.M)
    return match.group(1) if match else ""


def sanity_check(data: bytes, ctx: Context) -> None:
    """Structural assertions on a notices document; raises NoticeError on failure."""
    if not data.strip():
        raise NoticeError("notices are empty")
    text = data.decode("utf-8")
    problems: list[str] = []
    if "UNICODE LICENSE V3" not in text:
        problems.append("missing UNICODE LICENSE V3")
    if not crate_section(text, "lexopt"):
        problems.append("missing lexopt section")
    for name in ("cap-std", "rustix"):
        if "--- File: COPYRIGHT ---" not in crate_section(text, name):
            problems.append(f"missing {name} COPYRIGHT notice")
    has_musl = section("4. Bundled C runtime: musl libc") in text and "Rich Felker" in text
    if has_musl != ctx.target.endswith("-linux-musl"):
        problems.append("musl libc section present/absent does not match the target")
    if f"Target:                 {ctx.target}\n" not in text:
        problems.append("header target does not match --target")
    for marker in forbidden_markers(ctx):
        if marker in text:
            problems.append(f"contains a builder-local path marker ({text.count(marker)}x)")
    if problems:
        raise NoticeError("notice sanity check failed: " + "; ".join(problems))


# --------------------------------------------------------------------------- archive


def safe_member_parts(name: str) -> tuple[str, ...]:
    """Validate a tar member name and return its normalized path components."""
    if not name or name.startswith("/") or "\\" in name or "\x00" in name:
        raise NoticeError(f"unsafe archive member name: {name!r}")
    parts = tuple(p for p in PurePosixPath(name).parts if p != ".")
    if any(p == ".." for p in parts):
        raise NoticeError(f"archive member escapes the archive root: {name!r}")
    return parts


def extract_notices(archive: Path, workdir: Path) -> bytes:
    """Safely extract `archive` into `workdir` and return `<top>/THIRD_PARTY_NOTICES.txt`."""
    try:
        tar = tarfile.open(archive, mode="r:gz")
    except (OSError, tarfile.TarError) as exc:
        raise NoticeError(f"cannot open archive as tar.gz: {exc}") from exc
    seen: set[tuple[str, ...]] = set()
    tops: set[str] = set()
    total = 0
    with tar:
        for member in tar.getmembers():
            parts = safe_member_parts(member.name)
            if not parts:
                if not member.isdir():
                    raise NoticeError(f"invalid archive root member: {member.name!r}")
                continue
            if parts in seen:
                raise NoticeError(f"duplicate archive member: {member.name!r}")
            seen.add(parts)
            tops.add(parts[0])
            dest = workdir.joinpath(*parts)
            if member.isdir():
                dest.mkdir(parents=True, exist_ok=True)
            elif member.isreg():
                if member.size > MAX_ARCHIVE_MEMBER_BYTES:
                    raise NoticeError(f"archive member too large: {member.name!r}")
                total += member.size
                if total > MAX_ARCHIVE_TOTAL_BYTES:
                    raise NoticeError("archive content too large")
                src = tar.extractfile(member)
                if src is None:
                    raise NoticeError(f"cannot read archive member: {member.name!r}")
                dest.parent.mkdir(parents=True, exist_ok=True)
                with src, open(dest, "xb") as fh:
                    shutil.copyfileobj(src, fh)
            else:
                raise NoticeError(f"archive member is not a regular file or directory: {member.name!r}")
    if len(tops) != 1:
        raise NoticeError(f"archive must contain exactly one top-level directory (found {len(tops)})")
    top = next(iter(tops))
    if (top,) in seen and not (workdir / top).is_dir():
        raise NoticeError("archive top-level entry is not a directory")
    notices = workdir / top / NOTICES_NAME
    if (top, NOTICES_NAME) not in seen or not notices.is_file() or notices.is_symlink():
        raise NoticeError(f"archive does not contain {top}/{NOTICES_NAME}")
    return notices.read_bytes()


def diff_summary(actual: bytes, expected: bytes) -> str:
    """Describe where two notice documents differ."""
    offset = next(
        (i for i, (a, b) in enumerate(zip(actual, expected)) if a != b), min(len(actual), len(expected))
    )
    line = expected[:offset].count(b"\n") + 1
    head = (
        f"archive {len(actual)} bytes, expected {len(expected)} bytes; "
        f"first difference at byte {offset} (line {line})"
    )
    diff = list(
        difflib.unified_diff(
            expected.decode("utf-8", "replace").splitlines(),
            actual.decode("utf-8", "replace").splitlines(),
            fromfile="expected",
            tofile="archive",
            lineterm="",
            n=1,
        )
    )
    shown = "\n".join(diff[:40]) + ("\n[... diff truncated ...]" if len(diff) > 40 else "")
    return f"{head}\n{shown}"


def verify_archive(ctx: Context, archive: Path) -> None:
    """Verify the archive's notices byte-for-byte against regenerated notices."""
    with tempfile.TemporaryDirectory(prefix="patchseal-notices-") as tmp:
        actual = extract_notices(archive, Path(tmp))
    try:
        sanity_check(actual, ctx)
    except UnicodeDecodeError as exc:
        raise NoticeError(f"archive {NOTICES_NAME} is not valid UTF-8") from exc
    expected = render(ctx)
    if actual != expected:
        raise NoticeError(f"archive {NOTICES_NAME} does not match regenerated notices:\n"
                          + diff_summary(actual, expected))


# --------------------------------------------------------------------------- main


def warn_missing_toolchain_files(ctx: Context) -> None:
    """Report (stderr only) toolchain files that are expected but not installed locally."""
    docs = ctx.sysroot / "share" / "doc" / "rust" / "licenses"
    for name in ("Apache-2.0.txt", "MIT.txt"):
        if not (docs / name).is_file():
            print(f"note: toolchain license file share/doc/rust/licenses/{name} not installed",
                  file=sys.stderr)
    if ctx.target.endswith("-linux-musl"):
        crt = ctx.sysroot / "lib" / "rustlib" / ctx.target / "lib" / "self-contained" / "libc.a"
        if not crt.is_file():
            print(f"note: rust-std for {ctx.target} (self-contained musl) not installed in sysroot",
                  file=sys.stderr)


def write_atomic(path: Path, data: bytes) -> None:
    """Write `data` to `path` atomically."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def parse_args(argv: list[str]) -> argparse.Namespace:
    """Parse the frozen command-line interface."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", help="generate mode: write notices to this file")
    mode.add_argument("--verify-archive", help="verify mode: release .tar.gz to check")
    parser.add_argument("--target", required=True, help="Rust target triple")
    parser.add_argument("--rustc-sysroot", help="Rust sysroot (default: `rustc --print sysroot`)")
    parser.add_argument("--musl-notice-file", help=f"musl notice (default: <repo-root>/{DEFAULT_MUSL_NOTICE_REL})")
    parser.add_argument("--repo-root", help="workspace root (default: parent of scripts/)")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    """Entry point; returns the process exit code."""
    args = parse_args(argv)
    try:
        ctx = resolve_context(args)
        warn_missing_toolchain_files(ctx)
        if args.out:
            data = render(ctx)
            write_atomic(Path(args.out), data)
            print(f"wrote {NOTICES_NAME} for {ctx.target} ({len(data)} bytes)")
        else:
            verify_archive(ctx, Path(args.verify_archive))
            print(f"OK: {NOTICES_NAME} in archive matches regenerated notices for {ctx.target}")
    except NoticeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
