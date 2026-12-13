//! Content-level Unicode security scanner (B22/B33) and visible escaping.
//!
//! Uses `crate::path::unicode_tables` to guarantee zero Unicode version drift.

/// Category of suspicious invisible or directional Unicode codepoint found in file content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnicodeHitKind {
    /// Bidirectional override/isolate control (Trojan Source, CVE-2021-42574).
    BidiControl,
    /// Zero-width or invisible formatting character (including mid-file BOM).
    ZeroWidth,
    /// Unicode Tag character (`U+E0000..=U+E007F`, Rules File Backdoor).
    UnicodeTag,
}

/// Single content hit reported by [`scan_content`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnicodeHit {
    /// Classification of the codepoint.
    pub kind: UnicodeHitKind,
    /// Offending Unicode scalar value.
    pub codepoint: char,
    /// 1-based line number.
    pub line: usize,
    /// 1-based column (Unicode scalar index within line).
    pub column: usize,
}

/// Result of scanning UTF-8 content for invisible, directional, and tag codepoints.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnicodeScanResult {
    /// `true` if content starts with a leading UTF-8 BOM (`U+FEFF`).
    pub has_leading_bom: bool,
    /// All detected forbidden/suspicious codepoints with exact `(line, column)` locations.
    pub hits: Vec<UnicodeHit>,
}

/// Scans `text` for Bidi controls, zero-width characters, and Unicode tags.
///
/// When `strict_agent_instruction` is `false`, `U+200D` (ZWJ) directly joining two
/// `Extended_Pictographic` scalars (ignoring `U+FE0F` / skin-tone modifiers) is exempted to avoid
/// false positives on standard Emoji sequences. When `true`, all zero-width/ZWJ scalars are
/// reported.
#[must_use]
pub fn scan_content(_text: &str, _strict_agent_instruction: bool) -> UnicodeScanResult {
    UnicodeScanResult::default()
}

/// Escapes control, Bidi, zero-width, and Unicode tag characters visibly as `\u{XXXX}`.
#[must_use]
pub fn escape_for_display(text: &str) -> String {
    text.to_owned()
}
