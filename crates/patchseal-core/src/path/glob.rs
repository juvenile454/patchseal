//! Deterministic, backtracking-free glob matcher operating on pre-folded path keys.
//!
//! Supported syntax:
//!
//! - `**` as an entire `'/'`-separated pattern component matches zero or more path components.
//! - `*` matches zero or more scalars within a single component (never `'/'`). Consecutive
//!   stars inside a component (`a**b`) behave like a single `*`.
//! - `?` matches exactly one scalar within a single component (never `'/'`).
//! - Every other scalar matches itself literally (no character classes or escapes).
//!
//! Wildcards also match leading dots, so `*` matches `.env` (policy patterns err on the side of
//! matching more paths). Matching uses dynamic programming over boolean state vectors, so the
//! running time is `O(pattern_len * path_len)` in the worst case, independent of how many
//! wildcards a hostile pattern or path contains.

/// A single `'/'`-separated pattern component.
enum Segment {
    /// `**`: zero or more path components.
    Globstar,
    /// Component-local pattern tokens.
    Component(Vec<Token>),
}

/// A component-local pattern token.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Token {
    /// A literal scalar.
    Literal(char),
    /// `?`: exactly one scalar.
    Any,
    /// `*`: zero or more scalars.
    Star,
}

fn compile_component(component: &str) -> Segment {
    if component == "**" {
        return Segment::Globstar;
    }
    let mut tokens: Vec<Token> = Vec::with_capacity(component.len());
    for c in component.chars() {
        let token = match c {
            '*' => Token::Star,
            '?' => Token::Any,
            other => Token::Literal(other),
        };
        if token == Token::Star && tokens.last() == Some(&Token::Star) {
            continue;
        }
        tokens.push(token);
    }
    Segment::Component(tokens)
}

/// Matches component-local `tokens` against a single path component in
/// `O(tokens.len() * text.len())` time without backtracking.
fn component_matches(tokens: &[Token], text: &[char]) -> bool {
    // `state[j]` is true if the tokens processed so far match `text[..j]`.
    let mut state = vec![false; text.len() + 1];
    let mut next = vec![false; text.len() + 1];
    if let Some(first) = state.first_mut() {
        *first = true;
    }
    for &token in tokens {
        match token {
            Token::Star => {
                let mut reachable = false;
                for (n, &s) in next.iter_mut().zip(state.iter()) {
                    reachable |= s;
                    *n = reachable;
                }
            }
            Token::Any | Token::Literal(_) => {
                if let Some(first) = next.first_mut() {
                    *first = false;
                }
                for ((n, &s), &c) in next.iter_mut().skip(1).zip(state.iter()).zip(text.iter()) {
                    *n = s
                        && match token {
                            Token::Literal(l) => l == c,
                            _ => true,
                        };
                }
            }
        }
        std::mem::swap(&mut state, &mut next);
        if !state.iter().any(|&s| s) {
            return false;
        }
    }
    state.last().copied().unwrap_or(false)
}

/// Matches a pre-folded glob pattern (`*`, `?`, `**`) against a pre-folded relative path.
///
/// Both inputs are expected to be folded with [`crate::path::normalize::fold_path`] (or be
/// [`crate::RelPath::fold_key`] values). The matcher runs in polynomial time
/// (`O(pattern_len * path_len)`) for every input, including adversarial patterns such as
/// `a*a*a*...*b` or `**/**/**/...`.
#[must_use]
pub fn matches_folded(pattern: &str, path: &str) -> bool {
    let segments: Vec<Segment> = pattern.split('/').map(compile_component).collect();
    let components: Vec<Vec<char>> = path.split('/').map(|c| c.chars().collect()).collect();

    // `state[j]` is true if the segments processed so far match `components[..j]`.
    let mut state = vec![false; components.len() + 1];
    let mut next = vec![false; components.len() + 1];
    if let Some(first) = state.first_mut() {
        *first = true;
    }
    for segment in &segments {
        match segment {
            Segment::Globstar => {
                let mut reachable = false;
                for (n, &s) in next.iter_mut().zip(state.iter()) {
                    reachable |= s;
                    *n = reachable;
                }
            }
            Segment::Component(tokens) => {
                if let Some(first) = next.first_mut() {
                    *first = false;
                }
                for ((n, &s), text) in next
                    .iter_mut()
                    .skip(1)
                    .zip(state.iter())
                    .zip(components.iter())
                {
                    *n = s && component_matches(tokens, text);
                }
            }
        }
        std::mem::swap(&mut state, &mut next);
        if !state.iter().any(|&s| s) {
            return false;
        }
    }
    state.last().copied().unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn literal_matching() {
        assert!(matches_folded(".vscode/tasks.json", ".vscode/tasks.json"));
        assert!(!matches_folded(
            ".vscode/tasks.json",
            ".vscode/settings.json"
        ));
        assert!(!matches_folded(".git", ".gitignore"));
        assert!(!matches_folded(".git", "a/.git"));
        assert!(!matches_folded("a/b", "a"));
        assert!(!matches_folded("a", "a/b"));
    }

    #[test]
    fn star_within_component() {
        assert!(matches_folded("*.json", "package.json"));
        assert!(matches_folded("*", ".env"));
        assert!(matches_folded("*", ""));
        assert!(matches_folded(".cursor/rules/*.mdc", ".cursor/rules/a.mdc"));
        assert!(matches_folded(".cursor/rules/*.mdc", ".cursor/rules/.mdc"));
        assert!(!matches_folded(
            ".cursor/rules/*.mdc",
            ".cursor/rules/sub/a.mdc"
        ));
        assert!(!matches_folded("*.json", "dir/package.json"));
        assert!(matches_folded("a*b*c", "abc"));
        assert!(matches_folded("a*b*c", "axxbyyc"));
        assert!(!matches_folded("a*b*c", "axxbyy"));
        assert!(matches_folded("a**b", "axyb"));
        assert!(!matches_folded("a**b", "ax/yb"));
    }

    #[test]
    fn question_mark_single_scalar() {
        assert!(matches_folded("?.rs", "a.rs"));
        assert!(matches_folded("?.rs", "\u{00E9}.rs"));
        assert!(!matches_folded("?.rs", "ab.rs"));
        assert!(!matches_folded("?.rs", ".rs"));
        assert!(!matches_folded("a?b", "a/b"));
    }

    #[test]
    fn globstar_zero_or_more_components() {
        assert!(matches_folded("**", "a"));
        assert!(matches_folded("**", "a/b/c"));
        assert!(matches_folded("**/x", "x"));
        assert!(matches_folded("**/x", "a/b/x"));
        assert!(!matches_folded("**/x", "a/b/xy"));
        assert!(matches_folded(".github/workflows/**", ".github/workflows"));
        assert!(matches_folded(
            ".github/workflows/**",
            ".github/workflows/ci.yml"
        ));
        assert!(matches_folded(
            ".github/workflows/**",
            ".github/workflows/a/b.yml"
        ));
        assert!(!matches_folded(".github/workflows/**", ".github/actions/x"));
        assert!(matches_folded("a/**/b", "a/b"));
        assert!(matches_folded("a/**/b", "a/x/y/b"));
        assert!(!matches_folded("a/**/b", "a/x/y/c"));
        assert!(matches_folded("**/.git/**", "sub/.git/hooks/pre-commit"));
        assert!(matches_folded("**/.git/**", ".git"));
        assert!(matches_folded("**/*.mdc", "x/y/z.mdc"));
        assert!(matches_folded("**/**/a", "a"));
    }

    #[test]
    fn empty_pattern_matches_only_empty_path() {
        assert!(matches_folded("", ""));
        assert!(!matches_folded("", "a"));
    }

    #[test]
    fn adversarial_patterns_complete_quickly() {
        let start = Instant::now();

        // Classic exponential-backtracking trigger within a single component.
        let pattern = format!("{}b", "a*".repeat(200));
        let text = "a".repeat(5_000);
        assert!(!matches_folded(&pattern, &text));

        // `a**a**a**...` inside one component.
        let pattern = "a**".repeat(300);
        assert!(matches_folded(&pattern, &text));
        let pattern = format!("{}b", "a**".repeat(300));
        assert!(!matches_folded(&pattern, &text));

        // Many globstar segments across many components.
        let pattern = format!("{}b", "**/a/".repeat(60));
        let path = vec!["a"; 64].join("/");
        assert!(!matches_folded(&pattern, &path));
        let pattern = format!("{}z", "**/".repeat(500));
        assert!(!matches_folded(&pattern, &path));

        // Mixed `?`/`*` pressure.
        let pattern = format!("{}x", "?*".repeat(250));
        assert!(!matches_folded(&pattern, &text));

        assert!(
            start.elapsed() < Duration::from_secs(10),
            "glob matching must not blow up: {:?}",
            start.elapsed()
        );
    }
}
