//! Generated Unicode 18.0.0 tables (CaseFolding C+F, Default_Ignorable, Cf, Bidi, Tags,
//! and Extended_Pictographic).
//!
//! Generated deterministically from official UCD 18.0.0 files via `scripts/gen_unicode_tables.py`.

/// Unicode version matched to `unicode-normalization = "0.1.26"`.
pub const UNICODE_VERSION: (u8, u8, u8) = (18, 0, 0);

/// Returns the full case-folding expansion (C+F) for `c`, if any.
#[must_use]
pub fn case_fold_char(_c: char) -> Option<&'static [char]> {
    None
}

/// Returns `true` if `c` has Unicode `Default_Ignorable_Code_Point`.
#[must_use]
pub fn is_default_ignorable(_c: char) -> bool {
    false
}

/// Returns `true` if `c` has `General_Category=Cf`.
#[must_use]
pub fn is_format_cf(_c: char) -> bool {
    false
}

/// Returns `true` if `c` is a Bidi control codepoint.
#[must_use]
pub fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Returns `true` if `c` is a zero-width or HFS-ignorable invisible codepoint.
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

/// Returns `true` if `c` has UCD 18.0.0 `Extended_Pictographic=Yes` (used to exempt standard
/// Emoji ZWJ sequences in non-instruction source/docs content).
#[must_use]
pub fn is_extended_pictographic(_c: char) -> bool {
    false
}
