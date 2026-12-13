//! UCD-18.0.0 path folding pipeline (NFD -> full case fold `C` + `F` -> strip ignorables).
//!
//! The folded form is used exclusively as a comparison key (policy matching and case/alias
//! collision detection); the original component spelling is preserved in [`crate::RelPath`].

use unicode_normalization::UnicodeNormalization;

use super::unicode_tables::{
    case_fold_char, is_default_ignorable, is_format_cf, is_zero_width_or_invisible,
};

/// Returns `true` for scalars removed from folded keys (default-ignorable, zero-width or
/// invisible, and `General_Category=Cf` characters).
fn is_stripped(c: char) -> bool {
    is_default_ignorable(c) || is_zero_width_or_invisible(c) || is_format_cf(c)
}

/// Folds a single path component for platform-independent policy matching.
///
/// Pipeline: canonical decomposition (NFD), full Unicode case folding (`C` + `F` status
/// entries of UCD 18.0.0 `CaseFolding.txt`), removal of default-ignorable, zero-width,
/// invisible and format (`Cf`) characters, and a final NFD pass so that the key is stable
/// under canonical equivalence (Unicode canonical caseless matching, definition D145).
///
/// Examples: `".VSCODE"` -> `".vscode"`, `"Straße"` -> `"strasse"`, and both `"e\u{301}"`
/// and `"\u{e9}"` fold to `"e\u{301}"`.
#[must_use]
pub fn fold_component(component: &str) -> String {
    let mut folded = String::with_capacity(component.len());
    for c in component.nfd() {
        match case_fold_char(c) {
            Some(expansion) => {
                folded.extend(expansion.iter().copied().filter(|&f| !is_stripped(f)));
            }
            None if !is_stripped(c) => folded.push(c),
            None => {}
        }
    }
    if folded.is_ascii() {
        return folded;
    }
    folded.nfd().filter(|&c| !is_stripped(c)).collect()
}

/// Folds every `'/'`-separated component of `path` with [`fold_component`] and rejoins them
/// with `'/'`.
#[must_use]
pub fn fold_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for (idx, component) in path.split('/').enumerate() {
        if idx > 0 {
            out.push('/');
        }
        out.push_str(&fold_component(component));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path::unicode_tables;

    #[test]
    fn unicode_version_lock() {
        assert_eq!(unicode_normalization::UNICODE_VERSION, (18, 0, 0));
        assert_eq!(unicode_tables::UNICODE_VERSION, (18, 0, 0));
        assert_eq!(
            unicode_normalization::UNICODE_VERSION,
            unicode_tables::UNICODE_VERSION
        );
    }

    #[test]
    fn ascii_case_folding() {
        assert_eq!(fold_component(".VSCODE"), ".vscode");
        assert_eq!(fold_path(".VSCODE/tasks.json"), ".vscode/tasks.json");
        assert_eq!(fold_path(".Git/HOOKS/Pre-Commit"), ".git/hooks/pre-commit");
        assert_eq!(fold_component("already-lower_123"), "already-lower_123");
    }

    #[test]
    fn nfc_and_nfd_fold_identically() {
        let nfc = "caf\u{00E9}";
        let nfd = "cafe\u{0301}";
        assert_eq!(fold_component(nfc), fold_component(nfd));
        assert_eq!(fold_component("CAF\u{00C9}"), fold_component(nfd));
        assert_eq!(fold_component("e\u{0301}"), fold_component("\u{00E9}"));
        // Angstrom sign, Latin capital A with ring, and the decomposed form all collide.
        let a = fold_component("\u{212B}");
        assert_eq!(a, fold_component("\u{00C5}"));
        assert_eq!(a, fold_component("a\u{030A}"));
    }

    #[test]
    fn full_case_folding_expansions() {
        assert_eq!(fold_component("Stra\u{00DF}e"), "strasse");
        assert_eq!(fold_component("STRASSE"), "strasse");
        assert_eq!(fold_component("\u{1E9E}"), "ss");
        assert_eq!(fold_component("\u{FB01}le"), "file");
    }

    #[test]
    fn greek_folding() {
        // Final sigma, small sigma, and capital sigma fold to the same key.
        assert_eq!(fold_component("\u{03A3}"), "\u{03C3}");
        assert_eq!(fold_component("\u{03C2}"), "\u{03C3}");
        assert_eq!(
            fold_component("\u{039F}\u{0394}\u{03A5}\u{03A3}\u{03A3}\u{0395}\u{03A5}\u{03A3}"),
            fold_component("\u{03BF}\u{03B4}\u{03C5}\u{03C3}\u{03C3}\u{03B5}\u{03C5}\u{03C2}")
        );
        // Ypogegrammeni folds to iota; precomposed and decomposed forms agree.
        assert_eq!(
            fold_component("\u{1F88}"),
            fold_component("\u{1F00}\u{0345}")
        );
        assert_eq!(fold_component("\u{1F88}"), fold_component("\u{1F80}"));
    }

    #[test]
    fn turkish_dotted_i_uses_default_full_folding() {
        // U+0130 uses the default (non-Turkic) full folding: `i` + U+0307.
        assert_eq!(fold_component("\u{0130}"), "i\u{0307}");
        assert_eq!(fold_component("I"), "i");
        // Dotless small i has no folding and stays distinct from `i`.
        assert_eq!(fold_component("\u{0131}"), "\u{0131}");
        assert_ne!(fold_component("\u{0131}"), fold_component("I"));
    }

    #[test]
    fn ignorables_are_stripped() {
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
            '\u{FE0F}',
        ] {
            let s = format!(".g{c}it");
            assert_eq!(fold_component(&s), ".git", "U+{:04X}", u32::from(c));
        }
        assert_eq!(fold_component("\u{200B}"), "");
    }

    #[test]
    fn fold_path_preserves_separators() {
        assert_eq!(fold_path("A/B/C"), "a/b/c");
        assert_eq!(fold_path("single"), "single");
    }
}
