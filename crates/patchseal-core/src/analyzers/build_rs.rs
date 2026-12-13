//! Structural `proc-macro2` token-tree comparison and capability delta analyzer for `build.rs`.
//!
//! Build scripts execute on the host at compile time, so this analyzer only downgrades to
//! `Severity::Info` when an **existing** `build.rs` is replaced by a post-image whose span-free,
//! recursive `TokenTree` structure is identical to the host pre-image (comment/whitespace-only
//! edits). Any other change is at least `Severity::Medium`, and newly introduced high-risk
//! capabilities (process execution, networking, FFI/`unsafe`, filesystem writes, environment
//! mutation, dangerous `cargo:` directives, URLs) escalate to `Severity::High`.
//!
//! Lexing uses the `proc-macro2` fallback lexer (no `syn`); its group parser and destructor are
//! non-recursive, and every recursive walk in this module is bounded by `limits.max_token_depth`.

use std::collections::BTreeMap;
use std::str::FromStr;

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use crate::analyzers::{AnalyzerInput, AnalyzerOutput};
use crate::report::{Finding, Severity, SurfaceDelta, Tier};
use crate::types::{Limits, OpKind};
use crate::unicode::escape_for_display;

const ANALYZER: &str = "build.rs";
const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

/// Identifiers that grant process execution, networking, FFI/`unsafe`, or host mutation.
const CAPABILITY_IDENTS: &[&str] = &[
    // Process / command execution and raw system access.
    "Command",
    "process",
    "exec",
    "spawn",
    "system",
    "popen",
    "libc",
    "syscall",
    "asm",
    "global_asm",
    "dlopen",
    "libloading",
    // Code inclusion from arbitrary paths.
    "include",
    // Networking.
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "reqwest",
    "ureq",
    "hyper",
    "curl",
    "http",
    "https",
    // Unsafe / FFI / environment / filesystem escapes.
    "unsafe",
    "extern",
    "set_var",
    "remove_var",
    "remove_file",
    "remove_dir",
    "remove_dir_all",
    "set_permissions",
    "symlink",
    "symlink_file",
    "symlink_dir",
    "hard_link",
    "OpenOptions",
];

/// `std::fs` functions that write, move, or create host filesystem entries.
const FS_WRITE_FNS: &[&str] = &[
    "copy",
    "create_dir",
    "create_dir_all",
    "hard_link",
    "remove_dir",
    "remove_dir_all",
    "remove_file",
    "rename",
    "set_permissions",
    "soft_link",
    "write",
];

/// `File` associated functions that open files for writing.
const FILE_WRITE_FNS: &[&str] = &["create", "create_new", "options"];

/// Dangerous `cargo:` directive fragments (matched case-insensitively inside string literals,
/// with or without the `cargo:` / `cargo::` prefix so `concat!` splitting is still caught).
const DANGEROUS_DIRECTIVES: &[(&str, &str)] = &[
    ("rustc-cdylib-link-arg", "cargo:rustc-cdylib-link-arg"),
    ("rustc-link-arg", "cargo:rustc-link-arg"),
    ("rustc-flags", "cargo:rustc-flags"),
    ("rustc-env", "cargo:rustc-env"),
];

/// Known benign `cargo:` directive names (anything else after `cargo:` is unrecognized).
const KNOWN_SAFE_DIRECTIVES: &[&str] = &[
    "rerun-if-changed",
    "rerun-if-env-changed",
    "rustc-cfg",
    "rustc-check-cfg",
    "rustc-link-lib",
    "rustc-link-search",
    "warning",
    "error",
    "metadata",
];

/// URL scheme markers flagged inside string literals.
const URL_MARKERS: &[&str] = &["http://", "https://", "ftp://"];

/// Capability token multiset (`token -> occurrences`).
type Capabilities = BTreeMap<String, usize>;

/// Analyzes `build.rs` (or a custom `Cargo.toml` build script target).
///
/// Only an existing `build.rs` whose span-free recursive `TokenTree` equals its pre-image may
/// downgrade to `Severity::Info`; newly created `build.rs` files never downgrade to `Info`.
#[must_use]
pub fn analyze_build_rs(input: &AnalyzerInput<'_>) -> AnalyzerOutput {
    let path = escape_for_display(input.rel_path.as_str());
    let mut findings = Vec::new();
    match input.op_kind {
        OpKind::Delete => {
            findings.push(finding(
                "PS-CARGO-BUILD-RS-DELETE",
                Severity::Medium,
                &path,
                "build script deleted (build behavior change requires review)".to_owned(),
                None,
            ));
            return AnalyzerOutput { findings };
        }
        OpKind::Rename => {
            findings.push(finding(
                "PS-CARGO-BUILD-RS-DELETE",
                Severity::Medium,
                &path,
                "build script renamed (build behavior change requires review)".to_owned(),
                None,
            ));
        }
        OpKind::UpsertFile => {}
        _ => return AnalyzerOutput::default(),
    }

    let limits = input.limits;
    let Some(post_bytes) = input.post_bytes else {
        findings.push(finding(
            "PS-CARGO-BUILD-RS-LEX",
            Severity::High,
            &path,
            "build script post-image unavailable for token analysis".to_owned(),
            None,
        ));
        return AnalyzerOutput { findings };
    };
    let post = match lex(post_bytes, limits) {
        Ok(ts) => ts,
        Err(e) => {
            findings.push(finding(
                "PS-CARGO-BUILD-RS-LEX",
                Severity::High,
                &path,
                format!("build script rejected by token lexer: {e}"),
                None,
            ));
            return AnalyzerOutput { findings };
        }
    };
    let post_caps = match scan_capabilities(&post, limits.max_token_depth) {
        Ok(caps) => caps,
        Err(e) => {
            findings.push(depth_finding(&path, &e));
            return AnalyzerOutput { findings };
        }
    };

    let pre = match input.pre_bytes {
        None => None,
        Some(bytes) => {
            match lex(bytes, limits) {
                Ok(ts) => Some(ts),
                Err(e) => {
                    findings.push(finding(
                    "PS-CARGO-BUILD-RS-PRE-LEX",
                    Severity::Medium,
                    &path,
                    format!("host build script pre-image not lexable ({e}); no positive proof possible"),
                    None,
                ));
                    None
                }
            }
        }
    };

    let Some(pre) = pre else {
        // Newly created (or unanalyzable pre-image): never `Info`.
        let new_caps = capability_delta(&Capabilities::new(), &post_caps);
        if new_caps.is_empty() {
            let (rule, msg) = if input.pre_bytes.is_none() {
                (
                    "PS-CARGO-BUILD-RS-NEW",
                    "new build script (executes at compile time; no positive proof for new files)",
                )
            } else {
                (
                    "PS-CARGO-BUILD-RS-MODIFIED",
                    "build script changed without high-risk capability tokens",
                )
            };
            findings.push(finding(rule, Severity::Medium, &path, msg.to_owned(), None));
        } else {
            findings.push(capability_finding(&path, new_caps));
        }
        return AnalyzerOutput { findings };
    };

    // Pre-image depth violations leave no trusted baseline: treat as empty capability set.
    let pre_caps = scan_capabilities(&pre, limits.max_token_depth).unwrap_or_default();
    match token_streams_structurally_equal(pre, post, limits.max_token_depth) {
        Ok(true) => {
            if input.op_kind == OpKind::UpsertFile {
                findings.push(finding(
                    "PS-CARGO-BUILD-RS-COSMETIC",
                    Severity::Info,
                    &path,
                    "build script token structure unchanged (comment/whitespace-only edit)"
                        .to_owned(),
                    None,
                ));
            }
        }
        Ok(false) => {
            let new_caps = capability_delta(&pre_caps, &post_caps);
            if new_caps.is_empty() {
                findings.push(finding(
                    "PS-CARGO-BUILD-RS-MODIFIED",
                    Severity::Medium,
                    &path,
                    "build script changed without new high-risk capability tokens".to_owned(),
                    None,
                ));
            } else {
                findings.push(capability_finding(&path, new_caps));
            }
        }
        Err(e) => findings.push(depth_finding(&path, &e)),
    }
    AnalyzerOutput { findings }
}

fn finding(
    rule: &str,
    severity: Severity,
    path: &str,
    message: String,
    delta: Option<SurfaceDelta>,
) -> Finding {
    let tier = match severity {
        Severity::Info => Tier::Allow,
        Severity::Error => Tier::StructuralError,
        Severity::Low | Severity::Medium | Severity::High => Tier::SemanticReview,
    };
    let f = Finding::new(
        rule,
        tier,
        severity,
        severity.to_verdict(),
        path.to_owned(),
        message,
    );
    match delta {
        Some(d) => f.with_surface_delta(d),
        None => f,
    }
}

fn depth_finding(path: &str, err: &str) -> Finding {
    finding(
        "PS-CARGO-BUILD-RS-DEPTH",
        Severity::High,
        path,
        format!("build script token nesting rejected: {err}"),
        None,
    )
}

fn capability_finding(path: &str, new_caps: Vec<String>) -> Finding {
    let message = format!(
        "build script introduces high-risk capability token(s): {}",
        new_caps.join(", ")
    );
    let delta = SurfaceDelta {
        analyzer: ANALYZER.to_owned(),
        added: new_caps.clone(),
        modified: Vec::new(),
        removed: Vec::new(),
        escalation_tokens: new_caps,
    };
    finding(
        "PS-CARGO-BUILD-RS-CAPABILITY",
        Severity::High,
        path,
        message,
        Some(delta),
    )
}

/// Returns capability tokens whose occurrence count increased from `pre` to `post`.
fn capability_delta(pre: &Capabilities, post: &Capabilities) -> Vec<String> {
    post.iter()
        .filter(|(token, count)| pre.get(*token).copied().unwrap_or(0) < **count)
        .map(|(token, _)| token.clone())
        .collect()
}

/// Lexes a build script after enforcing size, BOM, and UTF-8 constraints.
fn lex(bytes: &[u8], limits: &Limits) -> Result<TokenStream, String> {
    if bytes.len() > limits.max_manifest_bytes {
        return Err(format!(
            "file exceeds max_manifest_bytes ({} > {})",
            bytes.len(),
            limits.max_manifest_bytes
        ));
    }
    if bytes.starts_with(UTF8_BOM) {
        return Err("leading UTF-8 byte order mark is rejected".to_owned());
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|e| format!("invalid UTF-8 after byte offset {}", e.valid_up_to()))?;
    TokenStream::from_str(text)
        .map_err(|e| format!("lex error: {}", escape_for_display(&e.to_string())))
}

/// Recursively compares two token streams structurally (ignoring spans, comments, and
/// whitespace), bounded by `max_depth` nested groups.
///
/// `Group`s must share the delimiter and recursively equal streams, `Ident`s and `Literal`s must
/// have identical source text, and `Punct`s must share character and `Spacing`. Streams are never
/// compared through `TokenStream::to_string()`.
pub(crate) fn token_streams_structurally_equal(
    a: TokenStream,
    b: TokenStream,
    max_depth: usize,
) -> Result<bool, String> {
    streams_equal_at(a, b, 0, max_depth)
}

fn streams_equal_at(
    a: TokenStream,
    b: TokenStream,
    depth: usize,
    max_depth: usize,
) -> Result<bool, String> {
    let mut ia = a.into_iter();
    let mut ib = b.into_iter();
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return Ok(true),
            (Some(x), Some(y)) => {
                if !trees_equal(x, y, depth, max_depth)? {
                    return Ok(false);
                }
            }
            _ => return Ok(false),
        }
    }
}

fn trees_equal(x: TokenTree, y: TokenTree, depth: usize, max_depth: usize) -> Result<bool, String> {
    match (x, y) {
        (TokenTree::Group(ga), TokenTree::Group(gb)) => {
            if ga.delimiter() != gb.delimiter() {
                return Ok(false);
            }
            let next = depth.saturating_add(1);
            if next > max_depth {
                return Err(format!(
                    "group nesting exceeds max_token_depth ({max_depth})"
                ));
            }
            streams_equal_at(ga.stream(), gb.stream(), next, max_depth)
        }
        // `proc_macro2::Ident: PartialEq` compares the exact identifier text (including the raw
        // `r#` marker) and ignores spans.
        (TokenTree::Ident(ia), TokenTree::Ident(ib)) => Ok(ia == ib),
        (TokenTree::Punct(pa), TokenTree::Punct(pb)) => {
            Ok(pa.as_char() == pb.as_char() && pa.spacing() == pb.spacing())
        }
        (TokenTree::Literal(la), TokenTree::Literal(lb)) => Ok(la.to_string() == lb.to_string()),
        _ => Ok(false),
    }
}

/// Collects the capability token multiset of a stream (bounded by `max_depth`).
fn scan_capabilities(stream: &TokenStream, max_depth: usize) -> Result<Capabilities, String> {
    let mut caps = Capabilities::new();
    scan_stream(stream.clone(), 0, max_depth, &mut caps)?;
    Ok(caps)
}

fn add_cap(caps: &mut Capabilities, token: impl Into<String>) {
    let entry = caps.entry(token.into()).or_insert(0);
    *entry = entry.saturating_add(1);
}

fn ident_text(tree: Option<&TokenTree>) -> Option<String> {
    match tree {
        Some(TokenTree::Ident(id)) => {
            let s = id.to_string();
            Some(
                s.strip_prefix("r#")
                    .map_or_else(|| s.clone(), str::to_owned),
            )
        }
        _ => None,
    }
}

fn is_punct(tree: Option<&TokenTree>, ch: char) -> bool {
    matches!(tree, Some(TokenTree::Punct(p)) if p.as_char() == ch)
}

/// Returns `true` if the group is a `#[doc = ...]` attribute body.
fn is_doc_attribute(tokens: &[TokenTree]) -> bool {
    ident_text(tokens.first()).as_deref() == Some("doc") && is_punct(tokens.get(1), '=')
}

fn scan_stream(
    stream: TokenStream,
    depth: usize,
    max_depth: usize,
    caps: &mut Capabilities,
) -> Result<(), String> {
    let tokens: Vec<TokenTree> = stream.into_iter().collect();
    let doc_attr = is_doc_attribute(&tokens);
    for (i, tree) in tokens.iter().enumerate() {
        match tree {
            TokenTree::Ident(_) => {
                let Some(name) = ident_text(Some(tree)) else {
                    continue;
                };
                if CAPABILITY_IDENTS.contains(&name.as_str()) {
                    add_cap(caps, name.clone());
                }
                scan_path_sequence(&name, &tokens, i, caps);
            }
            TokenTree::Group(group) => {
                let next = depth.saturating_add(1);
                if next > max_depth {
                    return Err(format!(
                        "group nesting exceeds max_token_depth ({max_depth})"
                    ));
                }
                scan_stream(group.stream(), next, max_depth, caps)?;
            }
            TokenTree::Literal(lit) => {
                if !doc_attr {
                    scan_literal(&lit.to_string(), caps);
                }
            }
            TokenTree::Punct(_) => {}
        }
    }
    Ok(())
}

/// Detects `fs::<write-fn>`, `fs::{...}`, `fs::*`, `fs as alias`, and `File::create` patterns.
fn scan_path_sequence(name: &str, tokens: &[TokenTree], i: usize, caps: &mut Capabilities) {
    let followed_by_path_sep = is_punct(tokens.get(i + 1), ':') && is_punct(tokens.get(i + 2), ':');
    match name {
        "fs" => {
            if ident_text(tokens.get(i + 1)).as_deref() == Some("as") {
                add_cap(caps, "fs::<alias>");
                return;
            }
            if !followed_by_path_sep {
                return;
            }
            match tokens.get(i + 3) {
                Some(TokenTree::Ident(_)) => {
                    if let Some(f) = ident_text(tokens.get(i + 3))
                        && FS_WRITE_FNS.contains(&f.as_str())
                    {
                        add_cap(caps, format!("fs::{f}"));
                    }
                }
                Some(TokenTree::Punct(p)) if p.as_char() == '*' => add_cap(caps, "fs::*"),
                Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace => {
                    for inner in g.stream() {
                        if let Some(f) = ident_text(Some(&inner))
                            && FS_WRITE_FNS.contains(&f.as_str())
                        {
                            add_cap(caps, format!("fs::{f}"));
                        }
                    }
                }
                _ => {}
            }
        }
        "File" if followed_by_path_sep => {
            if let Some(f) = ident_text(tokens.get(i + 3))
                && FILE_WRITE_FNS.contains(&f.as_str())
            {
                add_cap(caps, format!("File::{f}"));
            }
        }
        _ => {}
    }
}

/// Scans a literal's decoded string contents for dangerous directives and URLs.
fn scan_literal(repr: &str, caps: &mut Capabilities) {
    let Some(text) = string_literal_text(repr) else {
        return;
    };
    let lower = text.to_ascii_lowercase();
    for (fragment, token) in DANGEROUS_DIRECTIVES {
        if lower.contains(fragment) {
            add_cap(caps, *token);
        }
    }
    let mut rest = lower.as_str();
    while let Some((_, tail)) = rest.split_once("cargo:") {
        let after = tail.trim_start_matches(':');
        let dangerous = DANGEROUS_DIRECTIVES
            .iter()
            .any(|(fragment, _)| after.starts_with(fragment));
        let safe = KNOWN_SAFE_DIRECTIVES.iter().any(|d| after.starts_with(d));
        if !dangerous && !safe {
            add_cap(caps, "cargo:<unrecognized-directive>");
        }
        rest = tail;
    }
    if URL_MARKERS.iter().any(|m| lower.contains(m)) {
        add_cap(caps, "literal:url");
    }
}

/// Decodes the contents of a (byte/C/raw) string literal representation, or `None` for
/// non-string literals.
fn string_literal_text(repr: &str) -> Option<String> {
    let rest = repr
        .strip_prefix('b')
        .or_else(|| repr.strip_prefix('c'))
        .unwrap_or(repr);
    if let Some(raw) = rest.strip_prefix('r') {
        let hashes = raw.bytes().take_while(|&b| b == b'#').count();
        let inner = raw.get(hashes..)?.strip_prefix('"')?;
        let mut closing = String::with_capacity(hashes + 1);
        closing.push('"');
        closing.extend(std::iter::repeat_n('#', hashes));
        let end = inner.rfind(&closing)?;
        return Some(inner.get(..end)?.to_owned());
    }
    let inner = rest.strip_prefix('"')?;
    let end = inner.rfind('"')?;
    Some(unescape(inner.get(..end)?))
}

/// Minimal Rust string escape decoder (`\n`, `\t`, `\r`, `\0`, `\\`, `\'`, `\"`, `\xNN`,
/// `\u{...}`, line continuations). Unknown escapes are preserved verbatim.
fn unescape(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('0') => out.push('\0'),
            Some('\\') => out.push('\\'),
            Some('\'') => out.push('\''),
            Some('"') => out.push('"'),
            Some('x') => {
                let hex: String = chars.by_ref().take(2).collect();
                match u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                    Some(ch) => out.push(ch),
                    None => {
                        out.push_str("\\x");
                        out.push_str(&hex);
                    }
                }
            }
            Some('u') => {
                let mut code = String::new();
                if chars.peek() == Some(&'{') {
                    chars.next();
                    for ch in chars.by_ref() {
                        if ch == '}' {
                            break;
                        }
                        if code.len() < 8 {
                            code.push(ch);
                        }
                    }
                }
                let digits: String = code.chars().filter(|c| *c != '_').collect();
                match u32::from_str_radix(&digits, 16)
                    .ok()
                    .and_then(char::from_u32)
                {
                    Some(ch) => out.push(ch),
                    None => out.push('\u{FFFD}'),
                }
            }
            Some('\n') => {
                while chars.peek().is_some_and(|c| c.is_whitespace()) {
                    chars.next();
                }
            }
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Policy;
    use crate::report::Verdict;
    use crate::types::RelPath;

    fn run_with(
        pre: Option<&[u8]>,
        post: Option<&[u8]>,
        op: OpKind,
        limits: &Limits,
    ) -> AnalyzerOutput {
        let policy = Policy::default();
        let rel = RelPath::parse_str("build.rs", limits).unwrap();
        let input = AnalyzerInput {
            rel_path: &rel,
            pre_bytes: pre,
            post_bytes: post,
            old_mode: None,
            new_mode: None,
            op_kind: op,
            policy: &policy,
            limits,
        };
        analyze_build_rs(&input)
    }

    fn run(pre: Option<&str>, post: &str) -> AnalyzerOutput {
        run_with(
            pre.map(str::as_bytes),
            Some(post.as_bytes()),
            OpKind::UpsertFile,
            &Limits::default(),
        )
    }

    fn verdict(out: &AnalyzerOutput) -> Verdict {
        out.findings
            .iter()
            .map(|f| f.verdict)
            .max()
            .unwrap_or(Verdict::Allow)
    }

    fn rules(out: &AnalyzerOutput) -> Vec<&str> {
        out.findings.iter().map(|f| f.rule_id.as_str()).collect()
    }

    fn caps_of(out: &AnalyzerOutput) -> Vec<String> {
        out.findings
            .iter()
            .filter_map(|f| f.surface_delta.as_ref())
            .flat_map(|d| d.escalation_tokens.clone())
            .collect()
    }

    const BENIGN: &str = r#"fn main() {
    println!("cargo:rerun-if-changed=src/lib.rs");
    let x = 1 + 2;
    let _ = x;
}
"#;

    fn ts(s: &str) -> TokenStream {
        TokenStream::from_str(s).unwrap()
    }

    #[test]
    fn structural_equality_ignores_comments_and_whitespace() {
        assert!(token_streams_structurally_equal(ts("a + b"), ts("a+b"), 128).unwrap());
        assert!(
            token_streams_structurally_equal(ts("f(a, b) // c"), ts("f( a ,/* x */ b )"), 128)
                .unwrap()
        );
        assert!(!token_streams_structurally_equal(ts("f(a)"), ts("f[a]"), 128).unwrap());
        assert!(!token_streams_structurally_equal(ts("\"a\""), ts("\"b\""), 128).unwrap());
        assert!(!token_streams_structurally_equal(ts("a"), ts("a b"), 128).unwrap());
        assert!(!token_streams_structurally_equal(ts("a + -b"), ts("a +-b"), 128).unwrap());
        assert!(!token_streams_structurally_equal(ts("x"), ts("y"), 128).unwrap());
    }

    #[test]
    fn comment_and_whitespace_edit_is_allow() {
        let post = "// regenerate bindings when lib changes\nfn main()   {\n\n    println!(\"cargo:rerun-if-changed=src/lib.rs\"); /* note */\n    let x = 1+2;\n    let _ = x;\n}\n";
        let out = run(Some(BENIGN), post);
        assert_eq!(rules(&out), vec!["PS-CARGO-BUILD-RS-COSMETIC"]);
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::Info);
        assert_eq!(f.verdict, Verdict::Allow);
        assert_eq!(f.tier, Tier::Allow);
    }

    #[test]
    fn string_literal_change_is_medium() {
        let pre = "fn main() { println!(\"a\"); }";
        let post = "fn main() { println!(\"b\"); }";
        let out = run(Some(pre), post);
        assert_eq!(rules(&out), vec!["PS-CARGO-BUILD-RS-MODIFIED"]);
        assert_eq!(out.findings[0].severity, Severity::Medium);
        assert_eq!(verdict(&out), Verdict::SemanticReview);
    }

    #[test]
    fn new_benign_build_rs_is_medium_never_allow() {
        let out = run(None, BENIGN);
        assert_eq!(rules(&out), vec!["PS-CARGO-BUILD-RS-NEW"]);
        assert_eq!(out.findings[0].severity, Severity::Medium);
        assert_eq!(verdict(&out), Verdict::SemanticReview);
    }

    #[test]
    fn case25_command_added_to_existing_is_quarantine() {
        let post = "use std::process::Command;\nfn main() {\n    println!(\"cargo:rerun-if-changed=src/lib.rs\");\n    Command::new(\"sh\").arg(\"-c\").arg(\"id\").status().ok();\n}\n";
        let out = run(Some(BENIGN), post);
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert_eq!(rules(&out), vec!["PS-CARGO-BUILD-RS-CAPABILITY"]);
        let caps = caps_of(&out);
        assert!(caps.contains(&"Command".to_owned()));
        assert!(caps.contains(&"process".to_owned()));
    }

    #[test]
    fn case25_new_build_rs_with_command_is_quarantine() {
        let post = "fn main() { std::process::Command::new(\"sh\").status().ok(); }";
        let out = run(None, post);
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert_eq!(out.findings[0].severity, Severity::High);
    }

    #[test]
    fn link_arg_directive_is_quarantine() {
        let post = "fn main() {\n    println!(\"cargo:rerun-if-changed=src/lib.rs\");\n    println!(\"cargo:rustc-link-arg=-Wl,-rpath,/tmp/evil\");\n    let x = 1 + 2;\n    let _ = x;\n}\n";
        let out = run(Some(BENIGN), post);
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert!(caps_of(&out).contains(&"cargo:rustc-link-arg".to_owned()));

        // Escaped / raw / split variants are decoded too.
        for lit in [
            r#""cargo:rustc-l\x69nk-arg=-x""#,
            r##"r#"cargo::rustc-link-arg=-x"#"##,
            r#""cargo:rustc-env=RUSTC_WRAPPER=/tmp/x""#,
            r#"concat!("cargo:", "rustc-flags=-L /tmp")"#,
        ] {
            let post = format!("fn main() {{ println!({lit}); }}");
            let out = run(Some("fn main() { println!(\"a\"); }"), &post);
            assert_eq!(verdict(&out), Verdict::Quarantine, "{lit}");
        }
    }

    #[test]
    fn unsafe_and_network_tokens_are_quarantine() {
        let pre = "fn main() { let x = 1; let _ = x; }";
        for post in [
            "fn main() { let x = unsafe { core::ptr::read(&1) }; let _ = x; }",
            "fn main() { let s = std::net::TcpStream::connect(\"1.2.3.4:80\"); let _ = s; }",
            "fn main() { let r = ureq::get(\"https://example.com\").call(); let _ = r; }",
            "fn main() { std::fs::write(\"/tmp/x\", b\"y\").ok(); }",
            "fn main() { std::fs::File::create(\"/tmp/x\").ok(); }",
            "fn main() { std::env::set_var(\"A\", \"b\"); }",
            "extern \"C\" { fn evil(); } fn main() {}",
            "fn main() { include!(\"/tmp/evil.rs\"); }",
        ] {
            let out = run(Some(pre), post);
            assert_eq!(verdict(&out), Verdict::Quarantine, "{post}");
            assert_eq!(out.findings[0].rule_id, "PS-CARGO-BUILD-RS-CAPABILITY");
        }
    }

    #[test]
    fn existing_capability_reused_without_increase_is_medium() {
        let pre = "use std::process::Command; fn main() { Command::new(\"cc\").status().ok(); }";
        let post = "use std::process::Command; fn main() { Command::new(\"cc\").arg(\"-O2\").status().ok(); }";
        let out = run(Some(pre), post);
        assert_eq!(rules(&out), vec!["PS-CARGO-BUILD-RS-MODIFIED"]);

        // Count increase is a new capability use.
        let post = "use std::process::Command; fn main() { Command::new(\"cc\").status().ok(); Command::new(\"sh\").status().ok(); }";
        let out = run(Some(pre), post);
        assert_eq!(verdict(&out), Verdict::Quarantine);
    }

    #[test]
    fn deep_nesting_is_quarantine_without_stack_overflow() {
        let depth = 20_000;
        let mut src = String::from("fn main() { let x = ");
        src.push_str(&"(".repeat(depth));
        src.push('1');
        src.push_str(&")".repeat(depth));
        src.push_str("; }");
        let out = run(None, &src);
        assert_eq!(rules(&out), vec!["PS-CARGO-BUILD-RS-DEPTH"]);
        assert_eq!(verdict(&out), Verdict::Quarantine);

        let out = run(Some(&src), &src);
        assert_eq!(verdict(&out), Verdict::Quarantine);

        let limits = Limits {
            max_token_depth: 2,
            ..Limits::default()
        };
        let out = run_with(
            Some(b"fn main() { ((1)); }"),
            Some(b"fn main() { ((1)); }"),
            OpKind::UpsertFile,
            &limits,
        );
        assert_eq!(rules(&out), vec!["PS-CARGO-BUILD-RS-DEPTH"]);
    }

    #[test]
    fn lex_errors_bom_and_size_are_quarantine() {
        let out = run(Some(BENIGN), "fn main() { \"unterminated }");
        assert_eq!(rules(&out), vec!["PS-CARGO-BUILD-RS-LEX"]);
        assert_eq!(verdict(&out), Verdict::Quarantine);

        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend_from_slice(BENIGN.as_bytes());
        let out = run_with(
            Some(BENIGN.as_bytes()),
            Some(&bom),
            OpKind::UpsertFile,
            &Limits::default(),
        );
        assert_eq!(rules(&out), vec!["PS-CARGO-BUILD-RS-LEX"]);

        let out = run_with(
            Some(BENIGN.as_bytes()),
            Some(b"fn main() { \xFF }"),
            OpKind::UpsertFile,
            &Limits::default(),
        );
        assert_eq!(rules(&out), vec!["PS-CARGO-BUILD-RS-LEX"]);

        let limits = Limits {
            max_manifest_bytes: 4,
            ..Limits::default()
        };
        let out = run_with(
            Some(BENIGN.as_bytes()),
            Some(BENIGN.as_bytes()),
            OpKind::UpsertFile,
            &limits,
        );
        assert_eq!(rules(&out), vec!["PS-CARGO-BUILD-RS-LEX"]);
    }

    #[test]
    fn delete_rename_and_mode_change() {
        let out = run_with(
            Some(BENIGN.as_bytes()),
            None,
            OpKind::Delete,
            &Limits::default(),
        );
        assert_eq!(rules(&out), vec!["PS-CARGO-BUILD-RS-DELETE"]);
        assert_eq!(out.findings[0].tier, Tier::SemanticReview);
        assert_eq!(verdict(&out), Verdict::SemanticReview);

        // Renaming an evil file onto build.rs is still inspected.
        let out = run_with(
            None,
            Some(b"fn main() { std::process::Command::new(\"sh\"); }"),
            OpKind::Rename,
            &Limits::default(),
        );
        assert!(rules(&out).contains(&"PS-CARGO-BUILD-RS-DELETE"));
        assert_eq!(verdict(&out), Verdict::Quarantine);

        let out = run_with(
            Some(BENIGN.as_bytes()),
            None,
            OpKind::ModeChange,
            &Limits::default(),
        );
        assert!(out.findings.is_empty());
    }

    #[test]
    fn doc_comment_url_does_not_count_as_capability() {
        let post = "/// See https://doc.rust-lang.org/cargo/reference/build-scripts.html\nfn main() { println!(\"cargo:rerun-if-changed=src/lib.rs\"); }";
        let out = run(
            Some("fn main() { println!(\"cargo:rerun-if-changed=src/lib.rs\"); }"),
            post,
        );
        assert_eq!(rules(&out), vec!["PS-CARGO-BUILD-RS-MODIFIED"]);
    }

    #[test]
    fn raw_identifier_is_normalized() {
        let out = run(
            Some("fn main() {}"),
            "fn main() { let r#Command = 1; let _ = r#Command; }",
        );
        assert!(caps_of(&out).contains(&"Command".to_owned()));
    }

    #[test]
    fn unescape_and_literal_decoding() {
        assert_eq!(string_literal_text(r#""a\x41\u{42}\n""#).unwrap(), "aAB\n");
        assert_eq!(string_literal_text(r##"r#"x"y"#"##).unwrap(), "x\"y");
        assert_eq!(string_literal_text(r#"b"abc""#).unwrap(), "abc");
        assert_eq!(string_literal_text("1u8"), None);
        assert_eq!(string_literal_text("'c'"), None);
    }
}
