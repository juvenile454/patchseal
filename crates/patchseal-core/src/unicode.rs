//! Content-level Unicode security scanner (B22/B33) and visible escaping.
//!
//! Uses `crate::path::unicode_tables` to guarantee zero Unicode version drift.

use crate::path::unicode_tables;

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
/// false positives on standard Emoji sequences. When `true` (agent instruction files such as
/// `AGENTS.md`, `CLAUDE.md`, `.cursor/rules/*.mdc`), all zero-width/ZWJ scalars are reported, and
/// additionally every `Default_Ignorable_Code_Point` or `General_Category=Cf` scalar (variation
/// selectors including `U+FE0F` and `U+E0100..=U+E01EF`, invisible operators, `U+034F`,
/// `U+3164`, ...) is reported as [`UnicodeHitKind::ZeroWidth`].
///
/// Lines and columns are 1-based; columns count Unicode scalar values within the line. A leading
/// `U+FEFF` at byte offset 0 is reported via [`UnicodeScanResult::has_leading_bom`] and not as a
/// hit.
#[must_use]
pub fn scan_content(text: &str, strict_agent_instruction: bool) -> UnicodeScanResult {
    scan_content_with(
        text,
        strict_agent_instruction,
        unicode_tables::is_extended_pictographic,
    )
}

/// Returns `true` for scalars that may sit between a pictograph and a following ZWJ without
/// breaking the sequence (variation selector, skin-tone modifiers, keycap combining mark).
fn is_zwj_sequence_modifier(c: char) -> bool {
    matches!(c, '\u{FE0F}' | '\u{1F3FB}'..='\u{1F3FF}' | '\u{20E3}')
}

/// Returns `true` if the `U+200D` at `index` directly joins two Emoji pictographs.
fn is_emoji_zwj_join(chars: &[char], index: usize, is_pictographic: fn(char) -> bool) -> bool {
    let prev_ok = chars[..index]
        .iter()
        .rev()
        .find(|&&c| !is_zwj_sequence_modifier(c))
        .is_some_and(|&c| is_pictographic(c));
    let next_ok = chars.get(index + 1).is_some_and(|&c| {
        is_pictographic(c)
            || matches!(
                c,
                '\u{2640}' | '\u{2642}' | '\u{2695}' | '\u{2696}' | '\u{2708}'
            )
    });
    prev_ok && next_ok
}

/// Implementation of [`scan_content`] with an injectable `Extended_Pictographic` predicate.
fn scan_content_with(
    text: &str,
    strict_agent_instruction: bool,
    is_pictographic: fn(char) -> bool,
) -> UnicodeScanResult {
    let chars: Vec<char> = text.chars().collect();
    let mut result = UnicodeScanResult::default();
    let mut line = 1usize;
    let mut column = 1usize;

    for (index, &c) in chars.iter().enumerate() {
        if index == 0 && c == '\u{FEFF}' {
            result.has_leading_bom = true;
            column += 1;
            continue;
        }
        let kind = if unicode_tables::is_bidi_control(c) {
            Some(UnicodeHitKind::BidiControl)
        } else if unicode_tables::is_unicode_tag(c) {
            Some(UnicodeHitKind::UnicodeTag)
        } else if unicode_tables::is_zero_width_or_invisible(c) {
            if !strict_agent_instruction
                && c == '\u{200D}'
                && is_emoji_zwj_join(&chars, index, is_pictographic)
            {
                None
            } else {
                Some(UnicodeHitKind::ZeroWidth)
            }
        } else if strict_agent_instruction
            && (unicode_tables::is_default_ignorable(c) || unicode_tables::is_format_cf(c))
        {
            // Agent instruction files: every invisible carrier (variation selectors, invisible
            // operators, CGJ, Hangul fillers, other `Cf`) can smuggle hidden instructions.
            Some(UnicodeHitKind::ZeroWidth)
        } else {
            None
        };
        if let Some(kind) = kind {
            result.hits.push(UnicodeHit {
                kind,
                codepoint: c,
                line,
                column,
            });
        }
        if c == '\n' {
            line += 1;
            column = 1;
        } else {
            column += 1;
        }
    }
    result
}

/// Escapes control, line/paragraph separator, Bidi, zero-width, default-ignorable, format (`Cf`),
/// and Unicode tag characters visibly as `\u{XXXX}`.
///
/// Backslashes are doubled, so the output is unambiguous and always single-line. Printable ASCII,
/// letters of any script, and ordinary emoji (without variation selectors) are left untouched.
#[must_use]
pub fn escape_for_display(text: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c == '\\' {
            out.push_str("\\\\");
        } else if c.is_control()
            || matches!(c, '\u{2028}' | '\u{2029}')
            || unicode_tables::is_bidi_control(c)
            || unicode_tables::is_zero_width_or_invisible(c)
            || unicode_tables::is_unicode_tag(c)
            || unicode_tables::is_format_cf(c)
            || unicode_tables::is_default_ignorable(c)
        {
            // Writing to a `String` cannot fail.
            let _ = write!(out, "\\u{{{:04X}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test-local stand-in for `Extended_Pictographic` covering the emoji used below.
    fn test_pictographic(c: char) -> bool {
        matches!(
            c,
            '\u{1F300}'
                ..='\u{1FAFF}'
                    | '\u{2764}'
                    | '\u{2640}'
                    | '\u{2642}'
                    | '\u{2695}'
                    | '\u{2696}'
                    | '\u{2708}'
        )
    }

    fn hit(kind: UnicodeHitKind, codepoint: char, line: usize, column: usize) -> UnicodeHit {
        UnicodeHit {
            kind,
            codepoint,
            line,
            column,
        }
    }

    #[test]
    fn bidi_controls_report_exact_positions_across_lines() {
        let text = "ab\u{202E}c\n\u{2066}x\u{2069}\r\n  \u{200E}\u{061C}";
        let r = scan_content(text, false);
        assert!(!r.has_leading_bom);
        assert_eq!(
            r.hits,
            vec![
                hit(UnicodeHitKind::BidiControl, '\u{202E}', 1, 3),
                hit(UnicodeHitKind::BidiControl, '\u{2066}', 2, 1),
                hit(UnicodeHitKind::BidiControl, '\u{2069}', 2, 3),
                hit(UnicodeHitKind::BidiControl, '\u{200E}', 3, 3),
                hit(UnicodeHitKind::BidiControl, '\u{061C}', 3, 4),
            ]
        );
    }

    #[test]
    fn bidi_is_flagged_in_strict_mode_too() {
        let r = scan_content("\u{202E}", true);
        assert_eq!(r.hits.len(), 1);
        assert_eq!(r.hits[0].kind, UnicodeHitKind::BidiControl);
    }

    #[test]
    fn unicode_tags_are_flagged() {
        let text = "x\u{E0001}\u{E0020}\ny\u{E007F}";
        for strict in [false, true] {
            let r = scan_content(text, strict);
            assert_eq!(
                r.hits,
                vec![
                    hit(UnicodeHitKind::UnicodeTag, '\u{E0001}', 1, 2),
                    hit(UnicodeHitKind::UnicodeTag, '\u{E0020}', 1, 3),
                    hit(UnicodeHitKind::UnicodeTag, '\u{E007F}', 2, 2),
                ]
            );
        }
    }

    #[test]
    fn zero_width_characters_are_flagged() {
        let text = "a\u{200B}b\u{200C}c\u{200D}d\n\u{2060}e\u{FEFF}f";
        let r = scan_content(text, false);
        assert!(!r.has_leading_bom);
        assert_eq!(
            r.hits,
            vec![
                hit(UnicodeHitKind::ZeroWidth, '\u{200B}', 1, 2),
                hit(UnicodeHitKind::ZeroWidth, '\u{200C}', 1, 4),
                hit(UnicodeHitKind::ZeroWidth, '\u{200D}', 1, 6),
                hit(UnicodeHitKind::ZeroWidth, '\u{2060}', 2, 1),
                hit(UnicodeHitKind::ZeroWidth, '\u{FEFF}', 2, 3),
            ]
        );
    }

    #[test]
    fn other_invisible_characters_are_flagged() {
        let r = scan_content("\u{00AD}\u{180E}\u{206A}\u{206F}", false);
        assert_eq!(r.hits.len(), 4);
        assert!(r.hits.iter().all(|h| h.kind == UnicodeHitKind::ZeroWidth));
    }

    #[test]
    fn leading_bom_is_not_a_hit_but_mid_file_bom_is() {
        let r = scan_content("\u{FEFF}fn main() {}", false);
        assert!(r.has_leading_bom);
        assert!(r.hits.is_empty());

        let r = scan_content("\u{FEFF}a\u{FEFF}", true);
        assert!(r.has_leading_bom);
        assert_eq!(
            r.hits,
            vec![hit(UnicodeHitKind::ZeroWidth, '\u{FEFF}', 1, 3)]
        );

        let r = scan_content("a\u{FEFF}", false);
        assert!(!r.has_leading_bom);
        assert_eq!(r.hits.len(), 1);

        // Two leading BOMs: only the first is the BOM.
        let r = scan_content("\u{FEFF}\u{FEFF}", false);
        assert!(r.has_leading_bom);
        assert_eq!(r.hits.len(), 1);
        assert_eq!(r.hits[0].column, 2);
    }

    #[test]
    fn emoji_zwj_sequences_are_exempt_when_not_strict() {
        let samples = [
            "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}",
            "\u{1F469}\u{200D}\u{1F4BB}",
            "\u{2764}\u{FE0F}\u{200D}\u{1F525}",
            "\u{1F469}\u{1F3FD}\u{200D}\u{1F4BB}",
            "\u{1F468}\u{200D}\u{2695}\u{FE0F}",
        ];
        for s in samples {
            let r = scan_content_with(s, false, test_pictographic);
            assert!(r.hits.is_empty(), "unexpected hits for {s:?}: {:?}", r.hits);
            let r = scan_content_with(s, true, test_pictographic);
            assert!(!r.hits.is_empty(), "strict mode must flag ZWJ in {s:?}");
            // Strict mode also flags `U+FE0F` (a default-ignorable variation selector).
            assert!(
                r.hits
                    .iter()
                    .all(|h| matches!(h.codepoint, '\u{200D}' | '\u{FE0F}'))
            );
        }
        let r = scan_content_with(samples[0], true, test_pictographic);
        assert_eq!(r.hits.len(), 2);
    }

    #[test]
    fn zwj_not_between_pictographs_is_flagged() {
        for s in [
            "a\u{200D}b",
            "\u{1F469}\u{200D}",
            "\u{200D}\u{1F469}",
            "\u{1F469}\u{200D}a",
            "a\u{200D}\u{1F469}",
            "\u{1F469}\u{FE0F}\u{200D}\u{200D}\u{1F469}",
        ] {
            let r = scan_content_with(s, false, test_pictographic);
            assert!(
                r.hits.iter().any(|h| h.kind == UnicodeHitKind::ZeroWidth),
                "expected hit in {s:?}"
            );
        }
    }

    #[test]
    fn zwj_exemption_does_not_hide_other_hits_in_sequence() {
        let s = "\u{1F469}\u{200D}\u{200B}\u{1F4BB}";
        let r = scan_content_with(s, false, test_pictographic);
        assert_eq!(r.hits.len(), 2);
    }

    #[test]
    fn scan_content_uses_table_predicate_for_emoji_zwj() {
        let s = "\u{1F469}\u{200D}\u{1F4BB}";
        let strict = scan_content(s, true);
        assert_eq!(strict.hits.len(), 1);
        // Holds once the generated tables define `Extended_Pictographic`.
        if unicode_tables::is_extended_pictographic('\u{1F469}')
            && unicode_tables::is_extended_pictographic('\u{1F4BB}')
        {
            assert!(scan_content(s, false).hits.is_empty());
        }
    }

    #[test]
    fn strict_mode_flags_all_default_ignorable_and_format_carriers() {
        for c in [
            '\u{E0100}',
            '\u{E01EF}',
            '\u{FE01}',
            '\u{FE0F}',
            '\u{2062}',
            '\u{2063}',
            '\u{034F}',
            '\u{3164}',
        ] {
            assert!(
                unicode_tables::is_default_ignorable(c) || unicode_tables::is_format_cf(c),
                "U+{:04X} must be default-ignorable or Cf",
                u32::from(c)
            );
            let text = format!("Follow the rules.\nok{c}x\n");
            let r = scan_content(&text, true);
            assert_eq!(
                r.hits,
                vec![hit(UnicodeHitKind::ZeroWidth, c, 2, 3)],
                "strict U+{:04X}",
                u32::from(c)
            );
            let r = scan_content(&text, false);
            assert!(
                r.hits.is_empty(),
                "non-strict U+{:04X}: {:?}",
                u32::from(c),
                r.hits
            );
        }
    }

    #[test]
    fn strict_mode_flags_variation_selector_smuggling_payload() {
        // "Emoji smuggling": a run of supplementary variation selectors after a visible char.
        let text = "# AGENTS\n\u{1F600}\u{E0100}\u{E0101}\u{E0142}\u{FE01}\n";
        let r = scan_content(text, true);
        assert_eq!(r.hits.len(), 4);
        assert!(r.hits.iter().all(|h| h.kind == UnicodeHitKind::ZeroWidth));
        assert_eq!(r.hits[0].line, 2);
        assert_eq!(r.hits[0].column, 2);
    }

    #[test]
    fn non_strict_standard_emoji_presentation_has_no_hits() {
        // `README.md` with "❤️" (`U+2764 U+FE0F`) and a family ZWJ sequence stays clean.
        let text = "# Readme\nMade with \u{2764}\u{FE0F} by \u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}\n\
                    Keycap 1\u{FE0F}\u{20E3} and \u{263A}\u{FE0F}.\n";
        let r = scan_content(text, false);
        assert!(r.hits.is_empty(), "{:?}", r.hits);
        assert!(
            scan_content("I \u{2764}\u{FE0F} Rust", false)
                .hits
                .is_empty()
        );
        let strict = scan_content("I \u{2764}\u{FE0F} Rust", true);
        assert_eq!(
            strict.hits,
            vec![hit(UnicodeHitKind::ZeroWidth, '\u{FE0F}', 1, 4)]
        );
    }

    #[test]
    fn multi_script_text_has_no_hits_and_round_trips() {
        let text = "äöüß 日本語 αβγ привет 🦀🚀 fn main() { println!(\"hi\"); }";
        for strict in [false, true] {
            let r = scan_content(text, strict);
            assert!(!r.has_leading_bom);
            assert!(r.hits.is_empty());
        }
        assert_eq!(escape_for_display(text), text);
    }

    #[test]
    fn escape_for_display_escapes_invisible_and_control_characters() {
        assert_eq!(escape_for_display("a\u{202E}b"), "a\\u{202E}b");
        assert_eq!(escape_for_display("\u{E0041}"), "\\u{E0041}");
        assert_eq!(escape_for_display("x\u{200B}y"), "x\\u{200B}y");
        assert_eq!(escape_for_display("\u{FEFF}"), "\\u{FEFF}");
        assert_eq!(escape_for_display("a\0b"), "a\\u{0000}b");
        assert_eq!(escape_for_display("a\nb\tc"), "a\\u{000A}b\\u{0009}c");
        assert_eq!(escape_for_display("\u{1B}[31m"), "\\u{001B}[31m");
        assert_eq!(escape_for_display("\u{7F}"), "\\u{007F}");
        assert_eq!(escape_for_display("a\\b"), "a\\\\b");
        assert_eq!(escape_for_display("\\u{202E}"), "\\\\u{202E}");
    }

    #[test]
    fn escaped_output_is_single_line_and_free_of_flagged_scalars() {
        let nasty =
            "a\u{202E}\u{200B}\u{E0001}\u{E0100}\u{3164}\u{034F}\u{2028}\u{2029}\r\n\u{1B}\\z";
        let out = escape_for_display(nasty);
        assert!(
            !out.contains('\n')
                && !out.contains('\r')
                && !out.contains('\u{2028}')
                && !out.contains('\u{2029}')
        );
        assert!(out.contains("\\u{E0100}"));
        assert!(out.contains("\\u{3164}"));
        assert!(out.contains("\\u{034F}"));
        assert!(out.contains("\\u{2028}"));
        assert!(out.contains("\\u{2029}"));
        assert!(scan_content(&out, true).hits.is_empty());
    }
}
