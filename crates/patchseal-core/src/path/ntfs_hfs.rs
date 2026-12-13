//! Conservative cross-platform NTFS and HFS+/APFS path component safety rules.
//!
//! These rules reject component spellings that a Windows host (or a tool emulating Win32 path
//! semantics) may resolve to a *different* file than the literal name suggests: trailing dots
//! and spaces (`.git.` -> `.git`), reserved device names (`NUL.txt`), and 8.3 short-name
//! aliases (`GIT~1` -> `.git`). HFS+/APFS-ignorable code points are rejected separately by the
//! forbidden-Unicode check in [`crate::path`], and case/normalization aliases are handled by
//! folding.

use crate::error::PathRejectReason;

/// Git's hard-coded NTFS short-name hash prefixes for `.gitmodules`, `.gitignore`,
/// `.gitattributes`, and `.mailmap`.
const GIT_NTFS_HASH_ALIASES: [&str; 4] = ["gi7eba", "gi250a", "gi7d29", "maba30"];

/// Reserved Windows device names without a numeric suffix.
const PLAIN_DEVICE_NAMES: [&str; 6] = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];

/// Checks a single validated UTF-8 path component against NTFS/HFS alias traps.
///
/// # Errors
///
/// - [`PathRejectReason::TrailingDotOrSpace`] if the component ends with `.` or `' '`.
/// - [`PathRejectReason::WindowsDeviceName`] if the stem (before the first `.`, ignoring
///   trailing spaces) is a reserved device name (`CON`, `PRN`, `AUX`, `NUL`, `CONIN$`,
///   `CONOUT$`, `COM0`..`COM9`, `LPT0`..`LPT9`, and the superscript variants `COM¹²³` and
///   `LPT¹²³`), compared ASCII-case-insensitively.
/// - [`PathRejectReason::ShortName83`] if the stem matches the conservative NTFS 8.3
///   short-name grammar `[A-Z0-9!#$%&'()\-@^_{}]{1,6}~[1-9][0-9]*` (at most 8 bytes) or one
///   of Git's NTFS hash-prefix aliases (`gi7eba`, `gi250a`, `gi7d29`, `maba30`).
///
/// The extension after the first `.` is deliberately not length-checked for short-name
/// detection, so that look-alike spellings such as `MCP~1.JSON` are rejected as well.
pub fn check_component(component: &str) -> Result<(), PathRejectReason> {
    if component.ends_with('.') || component.ends_with(' ') {
        return Err(PathRejectReason::TrailingDotOrSpace);
    }
    let stem = stem_of(component);
    if is_device_name(stem) {
        return Err(PathRejectReason::WindowsDeviceName);
    }
    if is_short_name_stem(stem) || is_git_hash_alias(stem) {
        return Err(PathRejectReason::ShortName83);
    }
    Ok(())
}

/// Returns the part of `component` before the first `.`, with trailing spaces removed
/// (Win32 path normalization strips them before device and short-name lookup).
fn stem_of(component: &str) -> &str {
    let stem = component.split_once('.').map_or(component, |(s, _)| s);
    stem.trim_end_matches(' ')
}

fn is_device_name(stem: &str) -> bool {
    if PLAIN_DEVICE_NAMES
        .iter()
        .any(|name| stem.eq_ignore_ascii_case(name))
    {
        return true;
    }
    let mut chars = stem.chars();
    let prefix: String = chars.by_ref().take(3).collect();
    if !(prefix.eq_ignore_ascii_case("COM") || prefix.eq_ignore_ascii_case("LPT")) {
        return false;
    }
    matches!(
        (chars.next(), chars.next()),
        (Some('0'..='9' | '\u{00B9}' | '\u{00B2}' | '\u{00B3}'), None)
    )
}

/// Returns `true` for bytes permitted in the conservative short-name prefix
/// (`[A-Z0-9!#$%&'()\-@^_{}]`, case-insensitive).
fn is_short_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'-'
                | b'@'
                | b'^'
                | b'_'
                | b'{'
                | b'}'
        )
}

fn is_short_name_stem(stem: &str) -> bool {
    if stem.len() > 8 {
        return false;
    }
    let Some((prefix, digits)) = stem.split_once('~') else {
        return false;
    };
    let prefix_ok = (1..=6).contains(&prefix.len()) && prefix.bytes().all(is_short_name_byte);
    let digits_ok = matches!(digits.as_bytes().first(), Some(b'1'..=b'9'))
        && digits.bytes().all(|b| b.is_ascii_digit());
    prefix_ok && digits_ok
}

fn is_git_hash_alias(stem: &str) -> bool {
    GIT_NTFS_HASH_ALIASES
        .iter()
        .any(|alias| stem.eq_ignore_ascii_case(alias))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reason(c: &str) -> Option<PathRejectReason> {
        check_component(c).err()
    }

    #[test]
    fn trailing_dot_or_space() {
        for c in [".git.", ".vscode ", "a.", "a ", ".git. . ", "tasks.json."] {
            assert_eq!(
                reason(c),
                Some(PathRejectReason::TrailingDotOrSpace),
                "{c:?}"
            );
        }
    }

    #[test]
    fn device_names() {
        for c in [
            "CON",
            "con",
            "PRN",
            "AUX",
            "NUL",
            "NUL.txt",
            "nul.tar.gz",
            "COM0",
            "COM1",
            "com9",
            "LPT0",
            "LPT9",
            "lpt5.log",
            "COM\u{00B9}",
            "COM\u{00B2}",
            "COM\u{00B3}",
            "LPT\u{00B9}",
            "LPT\u{00B2}",
            "lpt\u{00B3}.txt",
            "CON .txt",
            "CONIN$",
            "conout$",
        ] {
            assert_eq!(
                reason(c),
                Some(PathRejectReason::WindowsDeviceName),
                "{c:?}"
            );
        }
    }

    #[test]
    fn device_name_lookalikes_allowed() {
        for c in [
            "CONFIG",
            "console.log",
            "nullable",
            "COM10",
            "LPT",
            "COM",
            "auxiliary.rs",
            "prn_utils",
            "COM\u{2074}",
            "xCON",
            "con_",
        ] {
            assert_eq!(check_component(c), Ok(()), "{c:?}");
        }
    }

    #[test]
    fn short_names_rejected() {
        for c in [
            "GIT~1",
            "git~1",
            "GIT~2",
            "GIT~12",
            "VSCODE~1",
            "CLAUDE~1",
            "MCP~1.JSON",
            "PROGRA~1",
            "A~1",
            "GITHUB~1",
            "CURSOR~1",
            "MCP~1.JSO",
            "AB~123",
            "$-@^_~9.x",
            "gi7eba~1",
            "GI7EBA~2",
        ] {
            assert_eq!(reason(c), Some(PathRejectReason::ShortName83), "{c:?}");
        }
    }

    #[test]
    fn git_hash_aliases_rejected() {
        for c in [
            "gi7eba",
            "GI250A",
            "gi7d29",
            "maba30",
            "gi7eba.txt",
            "MABA30.x",
        ] {
            assert_eq!(reason(c), Some(PathRejectReason::ShortName83), "{c:?}");
        }
    }

    #[test]
    fn legitimate_tilde_names_allowed() {
        for c in [
            "backup~",
            "~temp",
            "foo~bar",
            "longfilename~1.txt",
            "readme~0.txt",
            "file.txt~",
            "~",
            "~1",
            "notes~1a",
            "ABCDEFG~1",
            "AB~1234567",
            "a.b~1",
            "caf\u{00E9}~1",
            ".gitignore",
            ".git",
            ".vscode",
            "gi7ebab",
        ] {
            assert_eq!(check_component(c), Ok(()), "{c:?}");
        }
    }
}
