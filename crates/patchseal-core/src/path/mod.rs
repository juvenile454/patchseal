//! Canonical path validation, UCD-18.0.0 folding, conservative NTFS/HFS rules, and glob matching.

pub mod glob;
pub mod normalize;
pub mod ntfs_hfs;
pub mod unicode_tables;

use crate::error::{GateError, LimitKind, PathRejectReason};
use crate::types::{Limits, RawPath, RelPath};

/// Returns `true` for scalars that are never permitted in a path component: format (`Cf`),
/// Bidi control, zero-width or invisible, Unicode tag, and default-ignorable characters.
fn is_forbidden_path_scalar(c: char) -> bool {
    unicode_tables::is_format_cf(c)
        || unicode_tables::is_bidi_control(c)
        || unicode_tables::is_zero_width_or_invisible(c)
        || unicode_tables::is_unicode_tag(c)
        || unicode_tables::is_default_ignorable(c)
}

/// Validates raw path bytes and computes the canonical [`RelPath`] and folded key.
///
/// Rejected inputs (in check order): empty paths, paths longer than
/// [`Limits::max_path_bytes`], embedded NUL bytes, absolute paths (leading `/`), backslashes,
/// colons (drive prefixes and NTFS alternate data streams), C0/DEL/C1 control characters,
/// invalid UTF-8, more than [`Limits::max_depth`] components, empty components (including a
/// trailing `/` and `a//b`), components longer than [`Limits::max_component_bytes`], `.` and
/// `..` components, forbidden Unicode scalars, NTFS/HFS alias spellings (see
/// [`ntfs_hfs::check_component`]), and components that fold to an empty key.
///
/// Every error carries the lossless raw input bytes.
pub(crate) fn validate_and_fold(raw: &RawPath, limits: &Limits) -> Result<RelPath, GateError> {
    let bytes = raw.as_bytes();
    let reject = |reason: PathRejectReason| GateError::InvalidPath {
        raw: bytes.to_vec(),
        reason,
    };
    if bytes.is_empty() {
        return Err(reject(PathRejectReason::Empty));
    }
    if bytes.len() > limits.max_path_bytes {
        return Err(reject(PathRejectReason::ExceedsLimit(LimitKind::PathBytes)));
    }
    if bytes.contains(&0) {
        return Err(reject(PathRejectReason::NulByte));
    }
    if bytes.starts_with(b"/") {
        return Err(reject(PathRejectReason::Absolute));
    }
    if bytes.contains(&b'\\') {
        return Err(reject(PathRejectReason::Backslash));
    }
    if bytes.contains(&b':') {
        return Err(reject(PathRejectReason::ColonOrAds));
    }
    if bytes.iter().any(|&b| b < 0x20 || b == 0x7F) {
        return Err(reject(PathRejectReason::ControlChar));
    }
    let s = std::str::from_utf8(bytes).map_err(|_| reject(PathRejectReason::NonUtf8))?;
    // C1 control characters (`U+0080..=U+009F`) are rejected like their ASCII counterparts.
    if s.chars().any(char::is_control) {
        return Err(reject(PathRejectReason::ControlChar));
    }
    if s.split('/').count() > limits.max_depth {
        return Err(reject(PathRejectReason::ExceedsLimit(LimitKind::PathDepth)));
    }

    let mut fold_key = String::with_capacity(s.len());
    for (idx, comp) in s.split('/').enumerate() {
        if comp.is_empty() {
            return Err(reject(PathRejectReason::Empty));
        }
        if comp.len() > limits.max_component_bytes {
            return Err(reject(PathRejectReason::ExceedsLimit(
                LimitKind::ComponentBytes,
            )));
        }
        if comp == "." || comp == ".." {
            return Err(reject(PathRejectReason::DotOrDotDot));
        }
        if comp.chars().any(is_forbidden_path_scalar) {
            return Err(reject(PathRejectReason::ForbiddenUnicode));
        }
        ntfs_hfs::check_component(comp).map_err(reject)?;
        let folded = normalize::fold_component(comp);
        if folded.is_empty() {
            return Err(reject(PathRejectReason::EmptyAfterFold));
        }
        if idx > 0 {
            fold_key.push('/');
        }
        fold_key.push_str(&folded);
    }
    Ok(RelPath::from_validated(s.to_owned(), fold_key))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(bytes: &[u8]) -> Result<RelPath, GateError> {
        validate_and_fold(&RawPath::new(bytes), &Limits::default())
    }

    fn reason_of(bytes: &[u8]) -> PathRejectReason {
        match parse(bytes) {
            Err(GateError::InvalidPath { raw, reason }) => {
                assert_eq!(raw, bytes, "error must carry lossless raw bytes");
                reason
            }
            other => panic!("expected InvalidPath for {bytes:?}, got {other:?}"),
        }
    }

    fn ok(s: &str) -> RelPath {
        match parse(s.as_bytes()) {
            Ok(p) => p,
            Err(e) => panic!("expected {s:?} to be accepted, got {e:?}"),
        }
    }

    #[test]
    fn unicode_version_lock() {
        assert_eq!(
            unicode_normalization::UNICODE_VERSION,
            unicode_tables::UNICODE_VERSION
        );
        assert_eq!(unicode_tables::UNICODE_VERSION, (18, 0, 0));
    }

    #[test]
    fn b01_traversal_and_structure() {
        assert_eq!(reason_of(b"../x"), PathRejectReason::DotOrDotDot);
        assert_eq!(reason_of(b".."), PathRejectReason::DotOrDotDot);
        assert_eq!(reason_of(b"a/../b"), PathRejectReason::DotOrDotDot);
        assert_eq!(reason_of(b"./a"), PathRejectReason::DotOrDotDot);
        assert_eq!(reason_of(b"a/."), PathRejectReason::DotOrDotDot);
        assert_eq!(reason_of(b"/abs"), PathRejectReason::Absolute);
        assert_eq!(reason_of(b"/etc/passwd"), PathRejectReason::Absolute);
        assert_eq!(reason_of(b"a\\b"), PathRejectReason::Backslash);
        assert_eq!(reason_of(b"..\\x"), PathRejectReason::Backslash);
        assert_eq!(reason_of(b"a:stream"), PathRejectReason::ColonOrAds);
        assert_eq!(reason_of(b"C:/x"), PathRejectReason::ColonOrAds);
        assert_eq!(reason_of(b"file::$DATA"), PathRejectReason::ColonOrAds);
        assert_eq!(reason_of(b""), PathRejectReason::Empty);
        assert_eq!(reason_of(b"a/"), PathRejectReason::Empty);
        assert_eq!(reason_of(b"a//b"), PathRejectReason::Empty);
    }

    #[test]
    fn nul_control_and_non_utf8() {
        assert_eq!(reason_of(b"a\0b"), PathRejectReason::NulByte);
        assert_eq!(reason_of(b"a\nb"), PathRejectReason::ControlChar);
        assert_eq!(reason_of(b"a\rb"), PathRejectReason::ControlChar);
        assert_eq!(reason_of(b"a\tb"), PathRejectReason::ControlChar);
        assert_eq!(reason_of(b"a\x1bb"), PathRejectReason::ControlChar);
        assert_eq!(reason_of(b"a\x7fb"), PathRejectReason::ControlChar);
        assert_eq!(
            reason_of("a\u{0085}b".as_bytes()),
            PathRejectReason::ControlChar
        );
        assert_eq!(reason_of(b"a\xffb"), PathRejectReason::NonUtf8);
        assert_eq!(reason_of(b"\xc3\x28"), PathRejectReason::NonUtf8);
        assert_eq!(reason_of(b"a/\xed\xa0\x80"), PathRejectReason::NonUtf8);
    }

    #[test]
    fn limits_enforced() {
        let limits = Limits {
            max_path_bytes: 16,
            max_component_bytes: 4,
            max_depth: 3,
            ..Limits::default()
        };
        let check = |s: &str| match validate_and_fold(&RawPath::from(s), &limits) {
            Err(GateError::InvalidPath { reason, .. }) => Some(reason),
            Err(other) => panic!("unexpected error {other:?}"),
            Ok(_) => None,
        };
        assert_eq!(
            check("aaaaaaaaaaaaaaaaa"),
            Some(PathRejectReason::ExceedsLimit(LimitKind::PathBytes))
        );
        assert_eq!(
            check("a/b/c/d"),
            Some(PathRejectReason::ExceedsLimit(LimitKind::PathDepth))
        );
        assert_eq!(
            check("abcde"),
            Some(PathRejectReason::ExceedsLimit(LimitKind::ComponentBytes))
        );
        assert_eq!(check("a/b/c"), None);
        assert_eq!(check("abcd"), None);

        let defaults = Limits::default();
        let long = "a/".repeat(64) + "a";
        assert!(matches!(
            validate_and_fold(&RawPath::from(long.as_str()), &defaults),
            Err(GateError::InvalidPath {
                reason: PathRejectReason::ExceedsLimit(LimitKind::PathDepth),
                ..
            })
        ));
        let comp = "x".repeat(256);
        assert!(matches!(
            validate_and_fold(&RawPath::from(comp.as_str()), &defaults),
            Err(GateError::InvalidPath {
                reason: PathRejectReason::ExceedsLimit(LimitKind::ComponentBytes),
                ..
            })
        ));
        let path = "y".repeat(1_025);
        assert!(matches!(
            validate_and_fold(&RawPath::from(path.as_str()), &defaults),
            Err(GateError::InvalidPath {
                reason: PathRejectReason::ExceedsLimit(LimitKind::PathBytes),
                ..
            })
        ));
    }

    #[test]
    fn b06_trailing_dot_or_space() {
        assert_eq!(reason_of(b".git."), PathRejectReason::TrailingDotOrSpace);
        assert_eq!(reason_of(b".vscode "), PathRejectReason::TrailingDotOrSpace);
        assert_eq!(
            reason_of(b".vscode /tasks.json"),
            PathRejectReason::TrailingDotOrSpace
        );
        assert_eq!(
            reason_of(b"src/.git./config"),
            PathRejectReason::TrailingDotOrSpace
        );
    }

    #[test]
    fn b07_ntfs_short_names() {
        for p in [
            "VSCODE~1",
            "VSCODE~1/tasks.json",
            "GIT~1",
            "git~1/hooks/pre-commit",
            "CLAUDE~1/settings.json",
            "MCP~1.JSON",
            "sub/GIT~12",
            "PROGRA~1",
            "gi7eba",
            "GI250A",
        ] {
            assert_eq!(
                reason_of(p.as_bytes()),
                PathRejectReason::ShortName83,
                "{p:?}"
            );
        }
    }

    #[test]
    fn b08_windows_device_names() {
        for p in [
            "CON",
            "NUL.txt",
            "src/aux.rs",
            "COM\u{00B9}",
            "LPT\u{00B2}",
            "lpt\u{00B3}.log",
            "PRN",
            "COM0",
        ] {
            assert_eq!(
                reason_of(p.as_bytes()),
                PathRejectReason::WindowsDeviceName,
                "{p:?}"
            );
        }
    }

    #[test]
    fn b09_forbidden_unicode_in_dotgit() {
        for c in [
            '\u{200B}',
            '\u{200C}',
            '\u{200D}',
            '\u{202E}',
            '\u{FEFF}',
            '\u{00AD}',
            '\u{E0001}',
            '\u{2060}',
            '\u{180E}',
            '\u{061C}',
            '\u{2066}',
            '\u{FE0F}',
            '\u{034F}',
            '\u{E0041}',
        ] {
            for p in [
                format!(".git{c}"),
                format!(".g{c}it/config"),
                format!("{c}.git"),
            ] {
                assert_eq!(
                    reason_of(p.as_bytes()),
                    PathRejectReason::ForbiddenUnicode,
                    "U+{:04X} in {p:?}",
                    u32::from(c)
                );
            }
        }
    }

    #[test]
    fn b10_normalization_and_case_folding() {
        let nfc = ok("caf\u{00E9}/x");
        let nfd = ok("cafe\u{0301}/x");
        assert_eq!(nfc.fold_key(), nfd.fold_key());
        assert_ne!(nfc.as_str(), nfd.as_str());
        assert_eq!(ok("e\u{0301}").fold_key(), ok("\u{00E9}").fold_key());

        let upper = ok(".VSCODE/tasks.json");
        assert_eq!(upper.as_str(), ".VSCODE/tasks.json");
        assert_eq!(upper.fold_key(), ".vscode/tasks.json");
        assert_eq!(ok(".Git/HEAD").fold_key(), ".git/head");

        assert_eq!(ok("Stra\u{00DF}e.txt").fold_key(), "strasse.txt");
        assert_eq!(ok("STRASSE.TXT").fold_key(), "strasse.txt");
        assert_eq!(ok("\u{03A3}\u{03C2}").fold_key(), "\u{03C3}\u{03C3}");
        assert_eq!(ok("\u{0130}").fold_key(), "i\u{0307}");
        assert_eq!(ok("\u{0131}").fold_key(), "\u{0131}");
    }

    #[test]
    fn legitimate_paths_accepted() {
        for p in [
            "src/lib.rs",
            "backup~",
            "~temp",
            "foo~bar",
            "longfilename~1.txt",
            "readme~0.txt",
            "docs/notes~1a.md",
            ".gitignore",
            ".github/workflows/ci.yml",
            "package.json",
            "a b/c d.txt",
            "\u{65E5}\u{672C}\u{8A9E}/\u{30D5}\u{30A1}\u{30A4}\u{30EB}.md",
            "emoji-\u{1F600}.txt",
            "CONFIG/console.log",
            ".env.local",
        ] {
            let rel = ok(p);
            assert_eq!(rel.as_str(), p);
            assert_eq!(rel.components().count(), p.split('/').count());
        }
    }

    #[test]
    fn fold_key_matches_fold_path_for_valid_paths() {
        for p in [".VSCODE/Tasks.JSON", "A/B\u{00C9}/c", "x"] {
            assert_eq!(ok(p).fold_key(), normalize::fold_path(p));
        }
    }
}
