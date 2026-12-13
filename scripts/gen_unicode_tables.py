#!/usr/bin/env python3
"""Generate `crates/patchseal-core/src/path/unicode_tables.rs` from official UCD 18.0.0 data.

The generator is deterministic: identical UCD input files always produce a byte-identical
Rust source file. Every source file is verified against a pinned SHA-256 digest before use,
and the digests are embedded in the generated header.

Usage:
    # Fetch UCD 18.0.0 into a temporary directory under $TMPDIR and regenerate the tables.
    python3 scripts/gen_unicode_tables.py

    # Offline: read previously downloaded UCD files from a local directory.
    python3 scripts/gen_unicode_tables.py --ucd-dir /path/to/ucd

    # Verify that the committed tables match the generator output byte-for-byte.
    python3 scripts/gen_unicode_tables.py --check [--ucd-dir /path/to/ucd]

The `--ucd-dir` directory must contain `CaseFolding.txt`, `DerivedCoreProperties.txt`,
`UnicodeData.txt`, and `emoji/emoji-data.txt` (mirroring the UCD layout).

Only the Python 3 standard library is used.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import os
import sys
import tempfile
import urllib.request
from pathlib import Path

UNICODE_VERSION = (18, 0, 0)
UCD_BASE_URL = "https://www.unicode.org/Public/18.0.0/ucd/"

# Relative UCD path -> pinned SHA-256 of the official Unicode 18.0.0 release file.
EXPECTED_SHA256 = {
    "CaseFolding.txt": "a004797658a457bec4dc11683e39f69249ea3b595b752dbea6721c4c9f587b0d",
    "DerivedCoreProperties.txt": "09c928886a178fcafd93c29e4bd59073a058e5a100b716d425cb563ab50f68c9",
    "UnicodeData.txt": "0736451de439ae7baf1425136617da495e09ee5afbe6e394374db7009ea08950",
    "emoji/emoji-data.txt": "80d00f8e616a0ef27fd6b8de3b758c06383b5d917e2977709578e68baf733bf1",
}

# Expected version markers inside file headers (UnicodeData.txt has no header; its pinned
# digest is the version guarantee).
VERSION_MARKERS = {
    "CaseFolding.txt": "# CaseFolding-18.0.0.txt",
    "DerivedCoreProperties.txt": "# DerivedCoreProperties-18.0.0.txt",
    "emoji/emoji-data.txt": "# Version: 18.0.0",
}

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = REPO_ROOT / "crates" / "patchseal-core" / "src" / "path" / "unicode_tables.rs"

MAX_SCALAR = 0x10FFFF

UNICODE_LICENSE_V3 = """\
UNICODE LICENSE V3

COPYRIGHT AND PERMISSION NOTICE

Copyright © 1991-2026 Unicode, Inc.

NOTICE TO USER: Carefully read the following legal agreement. BY
DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

Permission is hereby granted, free of charge, to any person obtaining a
copy of data files and any associated documentation (the "Data Files") or
software and any associated documentation (the "Software") to deal in the
Data Files or Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, and/or sell
copies of the Data Files or Software, and to permit persons to whom the
Data Files or Software are furnished to do so, provided that either (a)
this copyright and permission notice appear with all copies of the Data
Files or Software, or (b) this copyright and permission notice appear in
associated Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
THIRD PARTY RIGHTS.

IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall
not be used in advertising or otherwise to promote the sale, use or other
dealings in these Data Files or Software without prior written
authorization of the copyright holder.
"""


class GenError(Exception):
    """Fatal generator error with a human-readable message."""


# --------------------------------------------------------------------------------------------
# Source acquisition & verification
# --------------------------------------------------------------------------------------------


def fetch_ucd(dest: Path) -> None:
    """Download all required UCD files into `dest`."""
    for rel in EXPECTED_SHA256:
        url = UCD_BASE_URL + rel
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            with urllib.request.urlopen(url, timeout=120) as resp:  # noqa: S310 (fixed https URL)
                if resp.status != 200:
                    raise GenError(f"fetching {url} failed with HTTP status {resp.status}")
                target.write_bytes(resp.read())
        except OSError as exc:
            raise GenError(f"fetching {url} failed: {exc}") from exc


def load_sources(ucd_dir: Path) -> dict[str, tuple[str, str]]:
    """Read and verify every UCD file. Returns rel path -> (text, sha256 hex)."""
    sources: dict[str, tuple[str, str]] = {}
    for rel, expected in EXPECTED_SHA256.items():
        path = ucd_dir / rel
        if not path.is_file():
            raise GenError(f"missing UCD file: {path}")
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest != expected:
            raise GenError(
                f"SHA-256 mismatch for {rel}: expected {expected}, got {digest} "
                "(not the official Unicode 18.0.0 file)"
            )
        text = data.decode("utf-8")
        marker = VERSION_MARKERS.get(rel)
        if marker is not None and marker not in text.splitlines()[:16]:
            raise GenError(f"{rel} does not carry the expected version marker {marker!r}")
        sources[rel] = (text, digest)
    return sources


# --------------------------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------------------------


def data_lines(text: str):
    """Yields `(line_no, fields)` for non-comment, non-empty UCD lines."""
    for no, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        yield no, [f.strip() for f in line.split(";")]


def parse_cp(token: str) -> int:
    value = int(token, 16)
    if value > MAX_SCALAR:
        raise GenError(f"code point out of range: {token}")
    return value


def parse_range(token: str) -> tuple[int, int]:
    if ".." in token:
        lo_s, hi_s = token.split("..", 1)
        lo, hi = parse_cp(lo_s), parse_cp(hi_s)
    else:
        lo = hi = parse_cp(token)
    if lo > hi:
        raise GenError(f"inverted range: {token}")
    return lo, hi


def is_scalar(cp: int) -> bool:
    return cp <= MAX_SCALAR and not 0xD800 <= cp <= 0xDFFF


def merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Sorts and merges overlapping or adjacent ranges; drops surrogate-only coverage."""
    out: list[tuple[int, int]] = []
    for lo, hi in sorted(ranges):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def property_ranges(text: str, prop: str) -> list[tuple[int, int]]:
    ranges = []
    for no, fields in data_lines(text):
        if len(fields) < 2:
            raise GenError(f"malformed property line {no}")
        if fields[1] == prop:
            ranges.append(parse_range(fields[0]))
    if not ranges:
        raise GenError(f"property {prop} not found")
    return merge_ranges(ranges)


def general_category_ranges(text: str, category: str) -> list[tuple[int, int]]:
    ranges = []
    pending_first: int | None = None
    for no, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip():
            continue
        fields = raw.split(";")
        if len(fields) != 15:
            raise GenError(f"UnicodeData.txt line {no}: expected 15 fields, got {len(fields)}")
        cp = parse_cp(fields[0])
        name, gc = fields[1], fields[2]
        if name.endswith(", First>"):
            if pending_first is not None:
                raise GenError(f"UnicodeData.txt line {no}: nested range start")
            pending_first = cp
            if gc == category:
                ranges.append((cp, cp))
            continue
        if name.endswith(", Last>"):
            if pending_first is None:
                raise GenError(f"UnicodeData.txt line {no}: range end without start")
            if gc == category:
                ranges.append((pending_first, cp))
            pending_first = None
            continue
        if pending_first is not None:
            raise GenError(f"UnicodeData.txt line {no}: unterminated range")
        if gc == category:
            ranges.append((cp, cp))
    if not ranges:
        raise GenError(f"general category {category} not found")
    return merge_ranges(ranges)


def case_folding(text: str) -> list[tuple[int, list[int]]]:
    """Full case folding: status `C` (common) and `F` (full)."""
    mapping: dict[int, list[int]] = {}
    for no, fields in data_lines(text):
        if len(fields) < 3:
            raise GenError(f"CaseFolding.txt line {no}: malformed")
        status = fields[1]
        if status not in ("C", "F", "S", "T"):
            raise GenError(f"CaseFolding.txt line {no}: unknown status {status!r}")
        if status not in ("C", "F"):
            continue
        cp = parse_cp(fields[0])
        target = [parse_cp(t) for t in fields[2].split()]
        if not target or not all(is_scalar(t) for t in target):
            raise GenError(f"CaseFolding.txt line {no}: invalid mapping")
        if cp in mapping:
            raise GenError(f"CaseFolding.txt line {no}: duplicate C/F mapping for {cp:04X}")
        mapping[cp] = target
    if not mapping:
        raise GenError("no C/F case folding entries found")
    return sorted(mapping.items())


# --------------------------------------------------------------------------------------------
# Rust emission
# --------------------------------------------------------------------------------------------


def hex_cp(cp: int) -> str:
    return f"0x{cp:04X}"


def emit_ranges(name: str, doc: str, ranges: list[tuple[int, int]]) -> str:
    out = [f"/// {doc}", "#[rustfmt::skip]", f"static {name}: &[(u32, u32)] = &["]
    per_line = 6
    for i in range(0, len(ranges), per_line):
        chunk = ranges[i : i + per_line]
        out.append("    " + " ".join(f"({hex_cp(lo)}, {hex_cp(hi)})," for lo, hi in chunk))
    out.append("];")
    return "\n".join(out) + "\n"


def emit_case_fold(entries: list[tuple[int, list[int]]]) -> str:
    out = [
        "/// Full case folding (`C` + `F` status entries), sorted by source code point.",
        "#[rustfmt::skip]",
        "static CASE_FOLD: &[(u32, &[char])] = &[",
    ]
    per_line = 4
    for i in range(0, len(entries), per_line):
        chunk = entries[i : i + per_line]
        items = []
        for cp, target in chunk:
            chars = ", ".join(f"'\\u{{{t:04X}}}'" for t in target)
            items.append(f"({hex_cp(cp)}, &[{chars}]),")
        out.append("    " + " ".join(items))
    out.append("];")
    return "\n".join(out) + "\n"


RUST_FUNCTIONS = r"""
/// Unicode version of the embedded tables; must equal `unicode_normalization::UNICODE_VERSION`.
pub const UNICODE_VERSION: (u8, u8, u8) = (18, 0, 0);

/// Binary search over a sorted, non-overlapping inclusive range table.
fn in_ranges(table: &[(u32, u32)], c: char) -> bool {
    let cp = u32::from(c);
    table
        .binary_search_by(|&(lo, hi)| {
            if hi < cp {
                Ordering::Less
            } else if lo > cp {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        })
        .is_ok()
}

/// Returns the full case-folding expansion (`C` + `F` status) for `c`, if any.
///
/// Returns `None` when `c` folds to itself.
#[must_use]
pub fn case_fold_char(c: char) -> Option<&'static [char]> {
    let cp = u32::from(c);
    CASE_FOLD
        .binary_search_by_key(&cp, |&(src, _)| src)
        .ok()
        .and_then(|idx| CASE_FOLD.get(idx))
        .map(|&(_, target)| target)
}

/// Returns `true` if `c` has the Unicode `Default_Ignorable_Code_Point` property.
#[must_use]
pub fn is_default_ignorable(c: char) -> bool {
    in_ranges(DEFAULT_IGNORABLE, c)
}

/// Returns `true` if `c` has `General_Category=Cf` (format character).
#[must_use]
pub fn is_format_cf(c: char) -> bool {
    in_ranges(FORMAT_CF, c)
}

/// Returns `true` if `c` has `Extended_Pictographic=Yes` (used to exempt standard Emoji ZWJ
/// sequences in non-instruction source and documentation content).
#[must_use]
pub fn is_extended_pictographic(c: char) -> bool {
    in_ranges(EXTENDED_PICTOGRAPHIC, c)
}

/// Returns `true` if `c` is a Bidi control code point (`U+061C`, `U+200E`, `U+200F`,
/// `U+202A..=U+202E`, `U+2066..=U+2069`).
#[must_use]
pub fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Returns `true` if `c` is a zero-width or HFS+-ignorable invisible code point (`U+00AD`,
/// `U+180E`, `U+200B..=U+200F`, `U+2060`, `U+206A..=U+206F`, `U+FEFF`).
#[must_use]
pub fn is_zero_width_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2060}'
            | '\u{206A}'..='\u{206F}'
            | '\u{FEFF}'
    )
}

/// Returns `true` if `c` is a Unicode Tag character (`U+E0000..=U+E007F`).
#[must_use]
pub fn is_unicode_tag(c: char) -> bool {
    matches!(c, '\u{E0000}'..='\u{E007F}')
}
"""

RUST_TESTS = r"""
#[cfg(test)]
mod tests {
    use super::*;

    fn assert_sorted_disjoint(table: &[(u32, u32)]) {
        for w in table.windows(2) {
            assert!(w[0].0 <= w[0].1);
            assert!(w[0].1 + 1 < w[1].0, "ranges must be disjoint and merged");
        }
    }

    #[test]
    fn range_tables_are_sorted_and_disjoint() {
        assert_sorted_disjoint(DEFAULT_IGNORABLE);
        assert_sorted_disjoint(FORMAT_CF);
        assert_sorted_disjoint(EXTENDED_PICTOGRAPHIC);
    }

    #[test]
    fn case_fold_table_is_strictly_sorted() {
        for w in CASE_FOLD.windows(2) {
            assert!(w[0].0 < w[1].0);
        }
    }

    #[test]
    fn known_values() {
        assert_eq!(case_fold_char('A'), Some(&['a'][..]));
        assert_eq!(case_fold_char('\u{00DF}'), Some(&['s', 's'][..]));
        assert_eq!(case_fold_char('\u{0130}'), Some(&['i', '\u{0307}'][..]));
        assert_eq!(case_fold_char('\u{03A3}'), Some(&['\u{03C3}'][..]));
        assert_eq!(case_fold_char('\u{03C2}'), Some(&['\u{03C3}'][..]));
        assert_eq!(case_fold_char('a'), None);
        assert!(is_default_ignorable('\u{00AD}'));
        assert!(is_default_ignorable('\u{200B}'));
        assert!(is_default_ignorable('\u{FE0F}'));
        assert!(is_default_ignorable('\u{E0001}'));
        assert!(!is_default_ignorable('a'));
        assert!(is_format_cf('\u{200D}'));
        assert!(is_format_cf('\u{202E}'));
        assert!(is_format_cf('\u{FEFF}'));
        assert!(is_format_cf('\u{E0001}'));
        assert!(!is_format_cf('a'));
        assert!(is_extended_pictographic('\u{1F600}'));
        assert!(is_extended_pictographic('\u{00A9}'));
        assert!(!is_extended_pictographic('a'));
        assert!(is_bidi_control('\u{202E}'));
        assert!(is_zero_width_or_invisible('\u{200B}'));
        assert!(is_unicode_tag('\u{E007F}'));
    }
}
"""


def generate(sources: dict[str, tuple[str, str]]) -> str:
    fold = case_folding(sources["CaseFolding.txt"][0])
    ignorable = property_ranges(
        sources["DerivedCoreProperties.txt"][0], "Default_Ignorable_Code_Point"
    )
    cf = general_category_ranges(sources["UnicodeData.txt"][0], "Cf")
    pict = property_ranges(sources["emoji/emoji-data.txt"][0], "Extended_Pictographic")

    version = ".".join(str(v) for v in UNICODE_VERSION)
    header = [
        f"//! Generated Unicode {version} tables (full case folding `C` + `F`,",
        "//! `Default_Ignorable_Code_Point`, `General_Category=Cf`, Bidi controls, zero-width",
        "//! characters, Unicode tags, and `Extended_Pictographic`).",
        "//!",
        "//! DO NOT EDIT: generated deterministically by `scripts/gen_unicode_tables.py` from the",
        f"//! official Unicode Character Database {version}",
        f"//! (<{UCD_BASE_URL}>).",
        "//!",
        "//! Source files and SHA-256 digests:",
        "//!",
    ]
    for rel, (_, digest) in sources.items():
        header.append(f"//! - `{rel}`: `{digest}`")
    header.append("")
    for line in UNICODE_LICENSE_V3.splitlines():
        header.append(f"// {line}".rstrip())
    header.append("")
    header.append("use core::cmp::Ordering;")

    parts = [
        "\n".join(header) + "\n",
        RUST_FUNCTIONS,
        "\n",
        emit_case_fold(fold),
        "\n",
        emit_ranges(
            "DEFAULT_IGNORABLE",
            "`Default_Ignorable_Code_Point` ranges (inclusive, merged).",
            ignorable,
        ),
        "\n",
        emit_ranges("FORMAT_CF", "`General_Category=Cf` ranges (inclusive, merged).", cf),
        "\n",
        emit_ranges(
            "EXTENDED_PICTOGRAPHIC",
            "`Extended_Pictographic` ranges (inclusive, merged).",
            pict,
        ),
        RUST_TESTS,
    ]
    return "".join(parts)


# --------------------------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------------------------


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--ucd-dir",
        type=Path,
        help="read UCD files from this local directory instead of fetching (offline mode)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"output Rust file (default: {DEFAULT_OUTPUT.relative_to(REPO_ROOT)})",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="do not write; verify the output file matches the generated tables byte-for-byte",
    )
    args = parser.parse_args(argv)

    try:
        if args.ucd_dir is not None:
            sources = load_sources(args.ucd_dir)
        else:
            tmp_root = os.environ.get("TMPDIR") or None
            with tempfile.TemporaryDirectory(prefix="patchseal-ucd-", dir=tmp_root) as tmp:
                fetch_ucd(Path(tmp))
                sources = load_sources(Path(tmp))
        generated = generate(sources)
    except GenError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    out: Path = args.output
    if args.check:
        try:
            current = out.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot read {out}: {exc}", file=sys.stderr)
            return 2
        if current == generated:
            print(f"ok: {out} matches the UCD {'.'.join(map(str, UNICODE_VERSION))} tables")
            return 0
        diff = difflib.unified_diff(
            current.splitlines(keepends=True),
            generated.splitlines(keepends=True),
            fromfile=str(out),
            tofile="generated",
            n=1,
        )
        sys.stderr.writelines(list(diff)[:80])
        print(f"error: {out} is out of date; rerun scripts/gen_unicode_tables.py", file=sys.stderr)
        return 1

    out.write_text(generated, encoding="utf-8", newline="\n")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
