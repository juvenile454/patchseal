//! Semantic pre/post analyzer for `Cargo.toml` and `Cargo.lock`.
//!
//! Both analyzers follow the positive-`ALLOW` contract: a `Severity::Info` / `Verdict::Allow`
//! finding is emitted **only** when a trusted host pre-image exists, both images parse strictly,
//! and every observed change belongs to an explicitly enumerated benign class. Every other change
//! yields at least `Severity::Low` / `Severity::Medium`, and execution or supply-chain surfaces
//! (`[patch]`, `[replace]`, custom build scripts, proc-macros, `git`/`path`/alternate-registry
//! dependencies, build-dependencies, foreign lockfile sources, missing checksums) escalate to
//! `Severity::High` (`Verdict::Quarantine`).

use std::collections::{BTreeMap, BTreeSet};

use toml::{Table, Value};

use crate::analyzers::{AnalyzerInput, AnalyzerOutput};
use crate::path::normalize::fold_path;
use crate::report::{Finding, Severity, SurfaceDelta, Tier, Verdict};
use crate::types::{Limits, OpKind};
use crate::unicode::escape_for_display;

const ANALYZER_TOML: &str = "Cargo.toml";
const ANALYZER_LOCK: &str = "Cargo.lock";
const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

/// Maximum number of items listed per `SurfaceDelta` list (the message reports the overflow).
const MAX_DELTA_ITEMS: usize = 64;
/// Maximum displayed length (in characters) of a single untrusted key in messages/deltas.
const MAX_ITEM_CHARS: usize = 160;
/// Maximum nesting depth inspected inside `[package.metadata]` subtrees.
const MAX_METADATA_DEPTH: usize = 128;

/// `[package]` fields whose changes are proven benign (pure metadata, no execution surface).
const SAFE_PACKAGE_FIELDS: &[&str] = &[
    "authors",
    "categories",
    "description",
    "documentation",
    "edition",
    "exclude",
    "homepage",
    "include",
    "keywords",
    "license",
    "readme",
    "repository",
    "rust-version",
    "version",
];

/// `[package]` fields that are understood but change the build/target surface.
const SURFACE_PACKAGE_FIELDS: &[&str] = &[
    "autobenches",
    "autobins",
    "autoexamples",
    "autolib",
    "autotests",
    "default-run",
    "links",
    "resolver",
    "workspace",
];

/// Dependency keys that select a non-registry (or alternate-registry) source.
const EXOTIC_SOURCE_KEYS: &[&str] = &["git", "path", "registry", "registry-index"];
/// Keys that refine a `git` source (a change re-points the fetched code).
const GIT_REFINEMENT_KEYS: &[&str] = &["branch", "rev", "tag"];
/// Dependency keys understood by this analyzer.
const KNOWN_DEP_KEYS: &[&str] = &[
    "branch",
    "default-features",
    "default_features",
    "features",
    "git",
    "optional",
    "package",
    "path",
    "public",
    "registry",
    "registry-index",
    "rev",
    "tag",
    "version",
    "workspace",
];
/// Metadata key fragments indicating that a tool may execute configured commands.
const METADATA_EXEC_FRAGMENTS: &[&str] = &[
    "cmd", "command", "exec", "hook", "install", "post-", "pre-", "run", "script", "shell",
];
/// Keys allowed inside a `Cargo.lock` `[[package]]` entry.
const KNOWN_LOCK_PACKAGE_KEYS: &[&str] = &[
    "checksum",
    "dependencies",
    "name",
    "replace",
    "source",
    "version",
];

/// Dependency table classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DepKind {
    /// `[dependencies]` (incl. `target.*`).
    Normal,
    /// `[dev-dependencies]` (incl. `target.*`).
    Dev,
    /// `[build-dependencies]` (incl. `target.*`) — executes at compile time.
    Build,
    /// `[workspace.dependencies]`.
    Workspace,
}

/// Direction of an observed change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    Added,
    Modified,
    Removed,
}

/// Aggregated hits for a single rule.
#[derive(Debug, Default)]
struct RuleHit {
    severity: Option<Severity>,
    summary: String,
    added: Vec<String>,
    modified: Vec<String>,
    removed: Vec<String>,
    total_items: usize,
}

/// Deterministic per-rule finding aggregator (one finding per rule ID).
struct Collector {
    rel_path: String,
    analyzer: &'static str,
    hits: BTreeMap<&'static str, RuleHit>,
    benign: Vec<String>,
    benign_total: usize,
}

impl Collector {
    fn new(input: &AnalyzerInput<'_>, analyzer: &'static str) -> Self {
        Self {
            rel_path: escape_for_display(input.rel_path.as_str()),
            analyzer,
            hits: BTreeMap::new(),
            benign: Vec::new(),
            benign_total: 0,
        }
    }

    fn hit(
        &mut self,
        rule: &'static str,
        severity: Severity,
        summary: &str,
        change: Change,
        item: &str,
    ) {
        let entry = self.hits.entry(rule).or_default();
        if entry.summary.is_empty() {
            summary.clone_into(&mut entry.summary);
        }
        entry.severity = Some(entry.severity.map_or(severity, |s| s.max(severity)));
        entry.total_items = entry.total_items.saturating_add(1);
        let list = match change {
            Change::Added => &mut entry.added,
            Change::Modified => &mut entry.modified,
            Change::Removed => &mut entry.removed,
        };
        if list.len() < MAX_DELTA_ITEMS {
            list.push(display_item(item));
        }
    }

    fn benign(&mut self, item: &str) {
        self.benign_total = self.benign_total.saturating_add(1);
        if self.benign.len() < MAX_DELTA_ITEMS {
            self.benign.push(display_item(item));
        }
    }

    fn has_hits(&self) -> bool {
        !self.hits.is_empty()
    }

    fn finish(self) -> AnalyzerOutput {
        let mut findings = Vec::with_capacity(self.hits.len());
        for (rule, hit) in self.hits {
            let severity = hit.severity.unwrap_or(Severity::Medium);
            let listed = hit.added.len() + hit.modified.len() + hit.removed.len();
            let mut message = hit.summary;
            if hit.total_items > listed {
                message.push_str(&format!(
                    " ({} item(s), {} not listed)",
                    hit.total_items,
                    hit.total_items - listed
                ));
            }
            let delta = SurfaceDelta {
                analyzer: self.analyzer.to_owned(),
                added: hit.added,
                modified: hit.modified,
                removed: hit.removed,
                escalation_tokens: Vec::new(),
            };
            findings.push(
                Finding::new(
                    rule,
                    tier_for(severity),
                    severity,
                    severity.to_verdict(),
                    self.rel_path.clone(),
                    message,
                )
                .with_surface_delta(delta),
            );
        }
        AnalyzerOutput { findings }
    }

    /// Emits the positive `ALLOW` proof finding (caller guarantees no other hits exist).
    fn finish_benign(self, rule: &'static str, what: &str) -> AnalyzerOutput {
        let message = if self.benign_total == 0 {
            format!("{what}: no semantic change (formatting/comments only)")
        } else if self.benign_total > self.benign.len() {
            format!(
                "{what}: all {} change(s) proven benign ({} not listed)",
                self.benign_total,
                self.benign_total - self.benign.len()
            )
        } else {
            format!("{what}: all {} change(s) proven benign", self.benign_total)
        };
        let delta = SurfaceDelta {
            analyzer: self.analyzer.to_owned(),
            added: Vec::new(),
            modified: self.benign,
            removed: Vec::new(),
            escalation_tokens: Vec::new(),
        };
        AnalyzerOutput {
            findings: vec![
                Finding::new(
                    rule,
                    Tier::Allow,
                    Severity::Info,
                    Verdict::Allow,
                    self.rel_path,
                    message,
                )
                .with_surface_delta(delta),
            ],
        }
    }
}

const fn tier_for(severity: Severity) -> Tier {
    match severity {
        Severity::Info => Tier::Allow,
        Severity::Low | Severity::Medium | Severity::High => Tier::SemanticReview,
        Severity::Error => Tier::StructuralError,
    }
}

/// Escapes and truncates an untrusted key for display.
fn display_item(item: &str) -> String {
    let escaped = escape_for_display(item);
    if escaped.chars().count() <= MAX_ITEM_CHARS {
        escaped
    } else {
        let mut cut: String = escaped.chars().take(MAX_ITEM_CHARS).collect();
        cut.push_str("...");
        cut
    }
}

/// Strict TOML parsing: size budget, BOM rejection, UTF-8, duplicate-key rejection (enforced by
/// `toml 1.x`), and a table-shaped document root.
fn parse_strict_toml(bytes: &[u8], limits: &Limits) -> Result<Table, String> {
    if bytes.len() > limits.max_manifest_bytes {
        return Err(format!(
            "manifest exceeds max_manifest_bytes ({} > {})",
            bytes.len(),
            limits.max_manifest_bytes
        ));
    }
    if bytes.starts_with(UTF8_BOM) {
        return Err("leading UTF-8 byte order mark is rejected".to_owned());
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|e| format!("invalid UTF-8 after byte offset {}", e.valid_up_to()))?;
    match toml::from_str::<Value>(text) {
        Ok(Value::Table(table)) => Ok(table),
        Ok(_) => Err("TOML document root is not a table".to_owned()),
        Err(e) => {
            let msg = e.message().lines().next().unwrap_or("invalid TOML");
            Err(format!("TOML parse error: {}", display_item(msg)))
        }
    }
}

/// Result of interpreting an optional value as a table.
enum Shape<'a> {
    Absent,
    Table(&'a Table),
    Malformed,
}

fn shape(value: Option<&Value>) -> Shape<'_> {
    match value {
        None => Shape::Absent,
        Some(Value::Table(t)) => Shape::Table(t),
        Some(_) => Shape::Malformed,
    }
}

/// Returns the union of keys whose values differ between two optional tables.
fn differing_keys<'a>(a: Option<&'a Table>, b: Option<&'a Table>) -> Vec<&'a str> {
    let mut keys: BTreeSet<&'a str> = BTreeSet::new();
    if let Some(t) = a {
        keys.extend(t.keys().map(String::as_str));
    }
    if let Some(t) = b {
        keys.extend(t.keys().map(String::as_str));
    }
    keys.into_iter()
        .filter(|k| a.and_then(|t| t.get(*k)) != b.and_then(|t| t.get(*k)))
        .collect()
}

/// Resolves two optional values into tables, reporting malformed shapes.
fn both_tables<'a>(
    a: Option<&'a Value>,
    b: Option<&'a Value>,
    item: &str,
    c: &mut Collector,
) -> Option<(Option<&'a Table>, Option<&'a Table>)> {
    let ta = match shape(a) {
        Shape::Absent => None,
        Shape::Table(t) => Some(t),
        Shape::Malformed => {
            c.hit(
                "PS-CARGO-UNKNOWN-FIELD",
                Severity::Medium,
                "unexpected value type in manifest section",
                Change::Modified,
                item,
            );
            return None;
        }
    };
    let tb = match shape(b) {
        Shape::Absent => None,
        Shape::Table(t) => Some(t),
        Shape::Malformed => {
            c.hit(
                "PS-CARGO-UNKNOWN-FIELD",
                Severity::Medium,
                "unexpected value type in manifest section",
                Change::Modified,
                item,
            );
            return None;
        }
    };
    Some((ta, tb))
}

const fn change_of(a: Option<&Value>, b: Option<&Value>) -> Change {
    match (a, b) {
        (None, Some(_)) => Change::Added,
        (Some(_), None) => Change::Removed,
        _ => Change::Modified,
    }
}

fn join_key(prefix: &str, key: &str) -> String {
    if prefix.is_empty() {
        key.to_owned()
    } else {
        format!("{prefix}.{key}")
    }
}

// ---------------------------------------------------------------------------------------------
// Cargo.toml
// ---------------------------------------------------------------------------------------------

/// Analyzes `Cargo.toml` with positive `ALLOW` proofs across all dependency/metadata tables.
///
/// Only a version-only bump of an existing registry dependency (outside `build-dependencies`)
/// and edits of pure `[package]` metadata fields are proven benign (`PS-CARGO-BENIGN`). Exotic
/// dependency sources, build-dependencies, `[patch]`/`[replace]`, custom build scripts and
/// proc-macro activation escalate to `Severity::High`; every other unproven change yields at least
/// `Severity::Low`/`Severity::Medium`.
#[must_use]
pub fn analyze_cargo_toml(input: &AnalyzerInput<'_>) -> AnalyzerOutput {
    let mut c = Collector::new(input, ANALYZER_TOML);
    let path = input.rel_path.as_str();
    match input.op_kind {
        OpKind::Delete => {
            c.hit(
                "PS-CARGO-DELETE",
                Severity::Medium,
                "Cargo.toml deleted (crate/workspace structure change requires review)",
                Change::Removed,
                path,
            );
            return c.finish();
        }
        OpKind::Rename => {
            c.hit(
                "PS-CARGO-DELETE",
                Severity::Medium,
                "Cargo.toml renamed (crate/workspace structure change requires review)",
                Change::Modified,
                path,
            );
        }
        OpKind::UpsertFile => {}
        _ => return AnalyzerOutput::default(),
    }

    let Some(post_bytes) = input.post_bytes else {
        c.hit(
            "PS-CARGO-PARSE",
            Severity::High,
            "Cargo.toml post-image unavailable for semantic analysis",
            Change::Modified,
            path,
        );
        return c.finish();
    };
    let post = match parse_strict_toml(post_bytes, input.limits) {
        Ok(t) => t,
        Err(e) => {
            c.hit(
                "PS-CARGO-PARSE",
                Severity::High,
                &format!("Cargo.toml rejected by strict parser: {e}"),
                Change::Modified,
                path,
            );
            return c.finish();
        }
    };

    let (pre, proof_possible) = match input.pre_bytes {
        None => {
            c.hit(
                "PS-CARGO-NEW-MANIFEST",
                Severity::Medium,
                "new Cargo.toml (no host pre-image, no positive proof possible)",
                Change::Added,
                path,
            );
            (Table::new(), false)
        }
        Some(bytes) => match parse_strict_toml(bytes, input.limits) {
            Ok(t) => (t, true),
            Err(e) => {
                c.hit(
                    "PS-CARGO-PRE-PARSE",
                    Severity::Medium,
                    &format!("host Cargo.toml pre-image is not strictly parseable ({e}); no positive proof possible"),
                    Change::Modified,
                    path,
                );
                (Table::new(), false)
            }
        },
    };

    diff_manifest(&pre, &post, &mut c);

    if proof_possible && input.op_kind == OpKind::UpsertFile && !c.has_hits() {
        return c.finish_benign("PS-CARGO-BENIGN", "Cargo.toml");
    }
    c.finish()
}

fn diff_manifest(pre: &Table, post: &Table, c: &mut Collector) {
    for key in differing_keys(Some(pre), Some(post)) {
        let a = pre.get(key);
        let b = post.get(key);
        match key {
            "package" | "project" => diff_package(key, a, b, c),
            "dependencies" => diff_dep_table(key, a, b, DepKind::Normal, c),
            "dev-dependencies" | "dev_dependencies" => diff_dep_table(key, a, b, DepKind::Dev, c),
            "build-dependencies" | "build_dependencies" => {
                diff_dep_table(key, a, b, DepKind::Build, c);
            }
            "target" => diff_target(a, b, c),
            "workspace" => diff_workspace(a, b, c),
            "patch" => diff_patch(a, b, c),
            "replace" => diff_replace(a, b, c),
            "lib" => diff_lib(a, b, c),
            "features" => diff_features(pre, post, c),
            "bin" | "example" | "test" | "bench" | "profile" | "lints" => c.hit(
                "PS-CARGO-SURFACE",
                Severity::Medium,
                "Cargo build/target surface changed",
                change_of(a, b),
                key,
            ),
            _ => c.hit(
                "PS-CARGO-UNKNOWN-FIELD",
                Severity::Medium,
                "unknown or unproven Cargo.toml field changed",
                change_of(a, b),
                key,
            ),
        }
    }
}

fn diff_package(section: &str, a: Option<&Value>, b: Option<&Value>, c: &mut Collector) {
    let Some((ta, tb)) = both_tables(a, b, section, c) else {
        return;
    };
    for key in differing_keys(ta, tb) {
        let va = ta.and_then(|t| t.get(key));
        let vb = tb.and_then(|t| t.get(key));
        let item = join_key(section, key);
        if SAFE_PACKAGE_FIELDS.contains(&key) {
            c.benign(&item);
        } else if key == "build" {
            diff_build_field(va, vb, &item, c);
        } else if key == "metadata" {
            diff_metadata(&item, va, vb, c);
        } else if SURFACE_PACKAGE_FIELDS.contains(&key) {
            c.hit(
                "PS-CARGO-SURFACE",
                Severity::Medium,
                "Cargo build/target surface changed",
                change_of(va, vb),
                &item,
            );
        } else {
            c.hit(
                "PS-CARGO-UNKNOWN-FIELD",
                Severity::Medium,
                "unknown or unproven Cargo.toml field changed",
                change_of(va, vb),
                &item,
            );
        }
    }
}

fn diff_build_field(a: Option<&Value>, b: Option<&Value>, item: &str, c: &mut Collector) {
    let disables = matches!(b, Some(Value::Boolean(false)));
    let equivalent_default = b.is_none() && matches!(a, Some(Value::Boolean(true)));
    if disables || equivalent_default {
        c.hit(
            "PS-CARGO-SURFACE",
            Severity::Medium,
            "Cargo build/target surface changed",
            change_of(a, b),
            item,
        );
    } else {
        c.hit(
            "PS-CARGO-BUILD-FIELD",
            Severity::High,
            "package.build added or changed (selects a compile-time build script)",
            change_of(a, b),
            item,
        );
    }
}

fn metadata_key_is_exec(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    METADATA_EXEC_FRAGMENTS.iter().any(|f| lower.contains(f))
}

/// Returns `true` if any key in the subtree suggests a tool hook/command (bounded depth).
fn subtree_has_exec_key(value: &Value, depth: usize) -> bool {
    if depth > MAX_METADATA_DEPTH {
        return true;
    }
    match value {
        Value::Table(t) => t
            .iter()
            .any(|(k, v)| metadata_key_is_exec(k) || subtree_has_exec_key(v, depth + 1)),
        Value::Array(items) => items.iter().any(|v| subtree_has_exec_key(v, depth + 1)),
        _ => false,
    }
}

fn diff_metadata(section: &str, a: Option<&Value>, b: Option<&Value>, c: &mut Collector) {
    let (ta, tb) = match (shape(a), shape(b)) {
        (Shape::Malformed, _) | (_, Shape::Malformed) => {
            c.hit(
                "PS-CARGO-METADATA",
                Severity::Medium,
                "tool metadata changed",
                change_of(a, b),
                section,
            );
            return;
        }
        (sa, sb) => (
            match sa {
                Shape::Table(t) => Some(t),
                _ => None,
            },
            match sb {
                Shape::Table(t) => Some(t),
                _ => None,
            },
        ),
    };
    for key in differing_keys(ta, tb) {
        let va = ta.and_then(|t| t.get(key));
        let vb = tb.and_then(|t| t.get(key));
        let item = join_key(section, key);
        let exec = metadata_key_is_exec(key) || vb.is_some_and(|v| subtree_has_exec_key(v, 0));
        if exec && vb.is_some() {
            c.hit(
                "PS-CARGO-METADATA-EXEC",
                Severity::High,
                "execution-relevant tool metadata (hook/script/command) added or changed",
                change_of(va, vb),
                &item,
            );
        } else {
            c.hit(
                "PS-CARGO-METADATA",
                Severity::Medium,
                "tool metadata changed",
                change_of(va, vb),
                &item,
            );
        }
    }
}

/// Normalizes a dependency specification into a table view (`"1.0"` -> `{ version = "1.0" }`).
enum DepSpec<'a> {
    Version(&'a str),
    Table(&'a Table),
}

impl<'a> DepSpec<'a> {
    fn from_value(v: &'a Value) -> Option<Self> {
        match v {
            Value::String(s) => Some(Self::Version(s)),
            Value::Table(t) => Some(Self::Table(t)),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&'a Value> {
        match self {
            Self::Version(_) => None,
            Self::Table(t) => t.get(key),
        }
    }

    fn version(&self) -> Option<&'a str> {
        match self {
            Self::Version(s) => Some(s),
            Self::Table(t) => t.get("version").and_then(Value::as_str),
        }
    }

    /// Raw view of the version requirement: `Ok(str)` for strings, `Err(value)` otherwise.
    fn version_view(&self) -> Option<Result<&'a str, &'a Value>> {
        match self {
            Self::Version(s) => Some(Ok(s)),
            Self::Table(t) => t.get("version").map(|v| v.as_str().ok_or(v)),
        }
    }

    fn keys(&self) -> Vec<&'a str> {
        match self {
            Self::Version(_) => vec!["version"],
            Self::Table(t) => t.keys().map(String::as_str).collect(),
        }
    }

    fn is_exotic(&self) -> bool {
        EXOTIC_SOURCE_KEYS.iter().any(|k| self.get(k).is_some())
    }

    fn source_fingerprint(&self) -> Vec<(&'static str, Option<&'a Value>)> {
        EXOTIC_SOURCE_KEYS
            .iter()
            .chain(GIT_REFINEMENT_KEYS.iter())
            .map(|k| (*k, self.get(k)))
            .collect()
    }

    fn unknown_keys(&self) -> Vec<&'a str> {
        self.keys()
            .into_iter()
            .filter(|k| !KNOWN_DEP_KEYS.contains(k))
            .collect()
    }
}

fn diff_dep_table(
    location: &str,
    a: Option<&Value>,
    b: Option<&Value>,
    kind: DepKind,
    c: &mut Collector,
) {
    let Some((ta, tb)) = both_tables(a, b, location, c) else {
        return;
    };
    for name in differing_keys(ta, tb) {
        let item = join_key(location, name);
        match (ta.and_then(|t| t.get(name)), tb.and_then(|t| t.get(name))) {
            (None, Some(new)) => dep_added(&item, new, kind, c),
            (Some(_), None) => c.hit(
                "PS-CARGO-DEP-REMOVED",
                Severity::Low,
                "dependency removed",
                Change::Removed,
                &item,
            ),
            (Some(old), Some(new)) => dep_modified(&item, old, new, kind, c),
            (None, None) => {}
        }
    }
}

fn dep_added(item: &str, new: &Value, kind: DepKind, c: &mut Collector) {
    let Some(spec) = DepSpec::from_value(new) else {
        c.hit(
            "PS-CARGO-UNKNOWN-FIELD",
            Severity::Medium,
            "unknown or unproven Cargo.toml field changed",
            Change::Added,
            item,
        );
        return;
    };
    let exotic = spec.is_exotic();
    if exotic {
        c.hit(
            "PS-CARGO-EXOTIC-DEP",
            Severity::High,
            "dependency with git/path/alternate-registry source added or changed",
            Change::Added,
            item,
        );
    }
    if kind == DepKind::Build {
        c.hit(
            "PS-CARGO-BUILD-DEP",
            Severity::High,
            "build-dependency added or changed (executes at compile time)",
            Change::Added,
            item,
        );
    }
    if !spec.unknown_keys().is_empty() {
        c.hit(
            "PS-CARGO-UNKNOWN-FIELD",
            Severity::Medium,
            "unknown or unproven Cargo.toml field changed",
            Change::Added,
            item,
        );
    }
    if !exotic && kind != DepKind::Build {
        c.hit(
            "PS-CARGO-NEW-DEP",
            Severity::Low,
            "new registry dependency added",
            Change::Added,
            item,
        );
    }
}

fn dep_modified(item: &str, old: &Value, new: &Value, kind: DepKind, c: &mut Collector) {
    if kind == DepKind::Build {
        c.hit(
            "PS-CARGO-BUILD-DEP",
            Severity::High,
            "build-dependency added or changed (executes at compile time)",
            Change::Modified,
            item,
        );
    }
    let (Some(o), Some(n)) = (DepSpec::from_value(old), DepSpec::from_value(new)) else {
        c.hit(
            "PS-CARGO-UNKNOWN-FIELD",
            Severity::Medium,
            "unknown or unproven Cargo.toml field changed",
            Change::Modified,
            item,
        );
        return;
    };

    let source_changed = o.source_fingerprint() != n.source_fingerprint();
    let mut proven = kind != DepKind::Build && !o.is_exotic() && !n.is_exotic();
    if source_changed {
        proven = false;
        if n.is_exotic() {
            c.hit(
                "PS-CARGO-EXOTIC-DEP",
                Severity::High,
                "dependency with git/path/alternate-registry source added or changed",
                Change::Modified,
                item,
            );
        } else {
            c.hit(
                "PS-CARGO-SURFACE",
                Severity::Medium,
                "dependency source kind changed",
                Change::Modified,
                item,
            );
        }
    }

    let mut keys: BTreeSet<&str> = BTreeSet::new();
    keys.extend(o.keys());
    keys.extend(n.keys());
    for key in keys {
        if EXOTIC_SOURCE_KEYS.contains(&key) || GIT_REFINEMENT_KEYS.contains(&key) {
            continue;
        }
        let changed = if key == "version" {
            o.version_view() != n.version_view()
        } else {
            o.get(key) != n.get(key)
        };
        if !changed {
            continue;
        }
        match key {
            "version" => {
                // Proven only for a string-to-string SemVer requirement change.
                if o.version().is_none() || n.version().is_none() {
                    proven = false;
                    c.hit(
                        "PS-CARGO-SURFACE",
                        Severity::Medium,
                        "dependency version requirement added/removed or not a string",
                        Change::Modified,
                        item,
                    );
                }
            }
            "features" | "default-features" | "default_features" | "optional" | "public"
            | "package" | "workspace" => {
                proven = false;
                c.hit(
                    "PS-CARGO-SURFACE",
                    Severity::Medium,
                    "dependency features/selection changed",
                    Change::Modified,
                    item,
                );
            }
            _ => {
                proven = false;
                c.hit(
                    "PS-CARGO-UNKNOWN-FIELD",
                    Severity::Medium,
                    "unknown or unproven Cargo.toml field changed",
                    Change::Modified,
                    item,
                );
            }
        }
    }

    if proven {
        c.benign(item);
    } else if kind != DepKind::Build && !source_changed && (o.is_exotic() || n.is_exotic()) {
        // Unchanged non-registry source: version bumps are not part of the registry proof.
        c.hit(
            "PS-CARGO-SURFACE",
            Severity::Medium,
            "change on a non-registry dependency",
            Change::Modified,
            item,
        );
    }
}

fn is_dep_table_key(key: &str) -> Option<DepKind> {
    match key {
        "dependencies" => Some(DepKind::Normal),
        "dev-dependencies" | "dev_dependencies" => Some(DepKind::Dev),
        "build-dependencies" | "build_dependencies" => Some(DepKind::Build),
        _ => None,
    }
}

fn diff_target(a: Option<&Value>, b: Option<&Value>, c: &mut Collector) {
    let Some((ta, tb)) = both_tables(a, b, "target", c) else {
        return;
    };
    for cfg in differing_keys(ta, tb) {
        let ca = ta.and_then(|t| t.get(cfg));
        let cb = tb.and_then(|t| t.get(cfg));
        let cfg_item = join_key("target", cfg);
        let Some((ia, ib)) = both_tables(ca, cb, &cfg_item, c) else {
            continue;
        };
        for inner in differing_keys(ia, ib) {
            let va = ia.and_then(|t| t.get(inner));
            let vb = ib.and_then(|t| t.get(inner));
            let item = join_key(&cfg_item, inner);
            match is_dep_table_key(inner) {
                Some(kind) => diff_dep_table(&item, va, vb, kind, c),
                None => c.hit(
                    "PS-CARGO-UNKNOWN-FIELD",
                    Severity::Medium,
                    "unknown or unproven Cargo.toml field changed",
                    change_of(va, vb),
                    &item,
                ),
            }
        }
    }
}

fn diff_workspace(a: Option<&Value>, b: Option<&Value>, c: &mut Collector) {
    let Some((ta, tb)) = both_tables(a, b, "workspace", c) else {
        return;
    };
    for key in differing_keys(ta, tb) {
        let va = ta.and_then(|t| t.get(key));
        let vb = tb.and_then(|t| t.get(key));
        let item = join_key("workspace", key);
        match key {
            "dependencies" => diff_dep_table(&item, va, vb, DepKind::Workspace, c),
            "package" => diff_package(&item, va, vb, c),
            "metadata" => diff_metadata(&item, va, vb, c),
            "members" | "exclude" | "default-members" | "resolver" | "lints" => c.hit(
                "PS-CARGO-SURFACE",
                Severity::Medium,
                "Cargo workspace surface changed",
                change_of(va, vb),
                &item,
            ),
            _ => c.hit(
                "PS-CARGO-UNKNOWN-FIELD",
                Severity::Medium,
                "unknown or unproven Cargo.toml field changed",
                change_of(va, vb),
                &item,
            ),
        }
    }
}

fn diff_patch(a: Option<&Value>, b: Option<&Value>, c: &mut Collector) {
    let (Shape::Table(_) | Shape::Absent, Shape::Table(_) | Shape::Absent) = (shape(a), shape(b))
    else {
        c.hit(
            "PS-CARGO-PATCH",
            Severity::High,
            "[patch] section added or modified (overrides dependency sources)",
            change_of(a, b),
            "patch",
        );
        return;
    };
    let ta = a.and_then(Value::as_table);
    let tb = b.and_then(Value::as_table);
    for registry in differing_keys(ta, tb) {
        let ra = ta.and_then(|t| t.get(registry));
        let rb = tb.and_then(|t| t.get(registry));
        let reg_item = join_key("patch", registry);
        match (ra.and_then(Value::as_table), rb.and_then(Value::as_table)) {
            (ia, Some(ib)) => {
                for krate in differing_keys(ia, Some(ib)) {
                    let item = join_key(&reg_item, krate);
                    let va = ia.and_then(|t| t.get(krate));
                    let vb = ib.get(krate);
                    if vb.is_some() {
                        c.hit(
                            "PS-CARGO-PATCH",
                            Severity::High,
                            "[patch] section added or modified (overrides dependency sources)",
                            change_of(va, vb),
                            &item,
                        );
                    } else {
                        c.hit(
                            "PS-CARGO-SURFACE",
                            Severity::Medium,
                            "[patch] entry removed",
                            Change::Removed,
                            &item,
                        );
                    }
                }
            }
            (Some(_), None) if rb.is_none() => c.hit(
                "PS-CARGO-SURFACE",
                Severity::Medium,
                "[patch] entry removed",
                Change::Removed,
                &reg_item,
            ),
            _ => c.hit(
                "PS-CARGO-PATCH",
                Severity::High,
                "[patch] section added or modified (overrides dependency sources)",
                change_of(ra, rb),
                &reg_item,
            ),
        }
    }
}

fn diff_replace(a: Option<&Value>, b: Option<&Value>, c: &mut Collector) {
    let (ta, tb) = match (shape(a), shape(b)) {
        (Shape::Malformed, _) | (_, Shape::Malformed) => {
            c.hit(
                "PS-CARGO-REPLACE",
                Severity::High,
                "[replace] section added or modified (overrides dependency sources)",
                change_of(a, b),
                "replace",
            );
            return;
        }
        _ => (a.and_then(Value::as_table), b.and_then(Value::as_table)),
    };
    for key in differing_keys(ta, tb) {
        let va = ta.and_then(|t| t.get(key));
        let vb = tb.and_then(|t| t.get(key));
        let item = join_key("replace", key);
        if vb.is_some() {
            c.hit(
                "PS-CARGO-REPLACE",
                Severity::High,
                "[replace] section added or modified (overrides dependency sources)",
                change_of(va, vb),
                &item,
            );
        } else {
            c.hit(
                "PS-CARGO-SURFACE",
                Severity::Medium,
                "[replace] entry removed",
                Change::Removed,
                &item,
            );
        }
    }
}

fn is_proc_macro(table: Option<&Table>) -> bool {
    table.is_some_and(|t| {
        ["proc-macro", "proc_macro"]
            .iter()
            .any(|k| matches!(t.get(*k), Some(Value::Boolean(true))))
    })
}

fn diff_lib(a: Option<&Value>, b: Option<&Value>, c: &mut Collector) {
    let Some((ta, tb)) = both_tables(a, b, "lib", c) else {
        return;
    };
    if is_proc_macro(tb) && !is_proc_macro(ta) {
        c.hit(
            "PS-CARGO-PROC-MACRO",
            Severity::High,
            "lib.proc-macro enabled (crate code executes inside the compiler)",
            change_of(a, b),
            "lib.proc-macro",
        );
    }
    let other_changes: Vec<&str> = differing_keys(ta, tb)
        .into_iter()
        .filter(|k| *k != "proc-macro" && *k != "proc_macro")
        .collect();
    let proc_macro_disabled = is_proc_macro(ta) && !is_proc_macro(tb);
    if !other_changes.is_empty() || proc_macro_disabled || (ta.is_none() && tb.is_some()) {
        c.hit(
            "PS-CARGO-SURFACE",
            Severity::Medium,
            "Cargo build/target surface changed",
            change_of(a, b),
            "lib",
        );
    }
}

/// Collects names of optional dependencies across all dependency tables of a manifest.
fn optional_deps(root: &Table) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut collect = |table: Option<&Value>| {
        if let Some(Value::Table(t)) = table {
            for (name, spec) in t {
                if let Value::Table(st) = spec
                    && matches!(st.get("optional"), Some(Value::Boolean(true)))
                {
                    out.insert(name.clone());
                }
            }
        }
    };
    for key in [
        "dependencies",
        "build-dependencies",
        "build_dependencies",
        "dev-dependencies",
        "dev_dependencies",
    ] {
        collect(root.get(key));
    }
    if let Some(Value::Table(targets)) = root.get("target") {
        for cfg in targets.values() {
            if let Value::Table(ct) = cfg {
                for key in [
                    "dependencies",
                    "build-dependencies",
                    "build_dependencies",
                    "dev-dependencies",
                    "dev_dependencies",
                ] {
                    collect(ct.get(key));
                }
            }
        }
    }
    out
}

/// Computes optional dependencies activated by the `default` feature (transitive closure).
fn default_activated_optional_deps(root: &Table) -> BTreeSet<String> {
    let optional = optional_deps(root);
    let features = root.get("features").and_then(Value::as_table);
    let mut activated = BTreeSet::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: Vec<String> = vec!["default".to_owned()];
    while let Some(feature) = queue.pop() {
        if !visited.insert(feature.clone()) {
            continue;
        }
        if optional.contains(&feature) {
            activated.insert(feature.clone());
        }
        let Some(Value::Array(entries)) = features.and_then(|f| f.get(&feature)) else {
            continue;
        };
        for entry in entries {
            let Some(text) = entry.as_str() else {
                continue;
            };
            if let Some(dep) = text.strip_prefix("dep:") {
                if optional.contains(dep) {
                    activated.insert(dep.to_owned());
                }
            } else if let Some((dep, _feat)) = text.split_once('/') {
                // Weak dependency features (`dep?/feat`) do not activate the dependency.
                if !dep.ends_with('?') && optional.contains(dep) {
                    activated.insert(dep.to_owned());
                }
            } else {
                queue.push(text.to_owned());
            }
        }
    }
    activated
}

fn diff_features(pre: &Table, post: &Table, c: &mut Collector) {
    let a = pre.get("features");
    let b = post.get("features");
    c.hit(
        "PS-CARGO-SURFACE",
        Severity::Medium,
        "Cargo feature definitions changed",
        change_of(a, b),
        "features",
    );
    let before = default_activated_optional_deps(pre);
    let after = default_activated_optional_deps(post);
    for dep in after.difference(&before) {
        c.hit(
            "PS-CARGO-DEFAULT-FEATURE",
            Severity::High,
            "default feature newly activates an optional dependency",
            Change::Added,
            &join_key("features.default", dep),
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Cargo.lock
// ---------------------------------------------------------------------------------------------

/// Parsed view of one `[[package]]` entry.
struct LockPkg<'a> {
    name: &'a str,
    version: &'a str,
    source: Option<&'a str>,
    checksum: Option<&'a str>,
    raw: &'a Table,
}

type LockKey<'a> = (&'a str, &'a str, Option<&'a str>);

fn parse_lock_packages(root: &Table) -> Result<Vec<LockPkg<'_>>, String> {
    let entries = match root.get("package") {
        None => return Ok(Vec::new()),
        Some(Value::Array(items)) => items,
        Some(_) => return Err("`package` is not an array of tables".to_owned()),
    };
    let mut out = Vec::with_capacity(entries.len());
    let mut seen: BTreeSet<LockKey<'_>> = BTreeSet::new();
    for entry in entries {
        let Value::Table(raw) = entry else {
            return Err("`[[package]]` entry is not a table".to_owned());
        };
        let name = raw
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| "`[[package]]` entry without string `name`".to_owned())?;
        let version = raw
            .get("version")
            .and_then(Value::as_str)
            .ok_or_else(|| "`[[package]]` entry without string `version`".to_owned())?;
        let source = match raw.get("source") {
            None => None,
            Some(Value::String(s)) => Some(s.as_str()),
            Some(_) => return Err("`[[package]]` `source` is not a string".to_owned()),
        };
        let checksum = match raw.get("checksum") {
            None => None,
            Some(Value::String(s)) => Some(s.as_str()),
            Some(_) => return Err("`[[package]]` `checksum` is not a string".to_owned()),
        };
        if let Some(deps) = raw.get("dependencies") {
            let ok = deps
                .as_array()
                .is_some_and(|items| items.iter().all(Value::is_str));
            if !ok {
                return Err("`[[package]]` `dependencies` is not an array of strings".to_owned());
            }
        }
        if !seen.insert((name, version, source)) {
            return Err(format!(
                "duplicate `[[package]]` entry {}@{}",
                display_item(name),
                display_item(version)
            ));
        }
        out.push(LockPkg {
            name,
            version,
            source,
            checksum,
            raw,
        });
    }
    Ok(out)
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Analyzes `Cargo.lock` with positive `ALLOW` proofs (source allowlist + checksum integrity).
///
/// `PS-CARGO-LOCK-BENIGN` is emitted only when the host pre-image exists, the lockfile header is
/// unchanged, and every added/modified package is either an existing local workspace member or an
/// update of an existing crate from `policy.lockfiles.allowed_cargo_sources` with a valid
/// checksum. Foreign/`git+` sources, missing/changed checksums, and registry-to-local switches
/// escalate to `Severity::High`.
#[must_use]
pub fn analyze_cargo_lock(input: &AnalyzerInput<'_>) -> AnalyzerOutput {
    let mut c = Collector::new(input, ANALYZER_LOCK);
    let path = input.rel_path.as_str();
    match input.op_kind {
        OpKind::Delete => {
            c.hit(
                "PS-CARGO-LOCK-DELETE",
                Severity::Medium,
                "Cargo.lock deleted (dependency pins dropped)",
                Change::Removed,
                path,
            );
            return c.finish();
        }
        OpKind::Rename => {
            c.hit(
                "PS-CARGO-LOCK-DELETE",
                Severity::Medium,
                "Cargo.lock renamed (dependency pins moved)",
                Change::Modified,
                path,
            );
        }
        OpKind::UpsertFile => {}
        _ => return AnalyzerOutput::default(),
    }

    let Some(post_bytes) = input.post_bytes else {
        c.hit(
            "PS-CARGO-LOCK-PARSE",
            Severity::High,
            "Cargo.lock post-image unavailable for semantic analysis",
            Change::Modified,
            path,
        );
        return c.finish();
    };
    let post = match parse_strict_toml(post_bytes, input.limits) {
        Ok(t) => t,
        Err(e) => {
            c.hit(
                "PS-CARGO-LOCK-PARSE",
                Severity::High,
                &format!("Cargo.lock rejected by strict parser: {e}"),
                Change::Modified,
                path,
            );
            return c.finish();
        }
    };
    let post_pkgs = match parse_lock_packages(&post) {
        Ok(p) => p,
        Err(e) => {
            c.hit(
                "PS-CARGO-LOCK-PARSE",
                Severity::High,
                &format!("Cargo.lock structure rejected: {e}"),
                Change::Modified,
                path,
            );
            return c.finish();
        }
    };

    let mut proof_possible = true;
    let pre_table = match input.pre_bytes {
        None => {
            proof_possible = false;
            c.hit(
                "PS-CARGO-LOCK-NEW",
                Severity::Low,
                "new Cargo.lock (no host pre-image, no positive proof possible)",
                Change::Added,
                path,
            );
            Table::new()
        }
        Some(bytes) => match parse_strict_toml(bytes, input.limits) {
            Ok(t) => t,
            Err(e) => {
                proof_possible = false;
                c.hit(
                    "PS-CARGO-LOCK-PRE-PARSE",
                    Severity::Medium,
                    &format!("host Cargo.lock pre-image is not strictly parseable ({e}); no positive proof possible"),
                    Change::Modified,
                    path,
                );
                Table::new()
            }
        },
    };
    let pre_pkgs = match parse_lock_packages(&pre_table) {
        Ok(p) => p,
        Err(e) => {
            proof_possible = false;
            c.hit(
                "PS-CARGO-LOCK-PRE-PARSE",
                Severity::Medium,
                &format!(
                    "host Cargo.lock pre-image structure rejected ({e}); no positive proof possible"
                ),
                Change::Modified,
                path,
            );
            Vec::new()
        }
    };

    // Header and non-package top-level sections.
    if proof_possible {
        for key in differing_keys(Some(&pre_table), Some(&post)) {
            let va = pre_table.get(key);
            let vb = post.get(key);
            match key {
                "package" => {}
                "version" => c.hit(
                    "PS-CARGO-LOCK-HEADER",
                    Severity::Medium,
                    "Cargo.lock format version changed",
                    change_of(va, vb),
                    "version",
                ),
                _ => c.hit(
                    "PS-CARGO-LOCK-UNKNOWN-FIELD",
                    Severity::Medium,
                    "unknown or unproven Cargo.lock field changed",
                    change_of(va, vb),
                    key,
                ),
            }
        }
    } else {
        for key in post.keys().filter(|k| *k != "package" && *k != "version") {
            c.hit(
                "PS-CARGO-LOCK-UNKNOWN-FIELD",
                Severity::Medium,
                "unknown or unproven Cargo.lock field changed",
                Change::Added,
                key,
            );
        }
    }

    let allowed = &input.policy.lockfiles.allowed_cargo_sources;
    let pre_by_key: BTreeMap<LockKey<'_>, &LockPkg<'_>> = pre_pkgs
        .iter()
        .map(|p| ((p.name, p.version, p.source), p))
        .collect();
    let mut pre_by_name: BTreeMap<&str, Vec<&LockPkg<'_>>> = BTreeMap::new();
    for p in &pre_pkgs {
        pre_by_name.entry(p.name).or_default().push(p);
    }

    let post_keys: BTreeSet<LockKey<'_>> = post_pkgs
        .iter()
        .map(|p| (p.name, p.version, p.source))
        .collect();

    for pkg in &post_pkgs {
        let key = (pkg.name, pkg.version, pkg.source);
        let previous = pre_by_key.get(&key).copied();
        if previous.is_some_and(|p| p.raw == pkg.raw) {
            continue;
        }
        let item = format!("{}@{}", pkg.name, pkg.version);
        let change = if previous.is_some() {
            Change::Modified
        } else {
            Change::Added
        };
        if pkg
            .raw
            .keys()
            .any(|k| !KNOWN_LOCK_PACKAGE_KEYS.contains(&k.as_str()))
        {
            c.hit(
                "PS-CARGO-LOCK-UNKNOWN-FIELD",
                Severity::Medium,
                "unknown or unproven Cargo.lock field changed",
                change,
                &item,
            );
        }
        if pkg.raw.contains_key("replace") {
            c.hit(
                "PS-CARGO-LOCK-SOURCE",
                Severity::High,
                "Cargo.lock package uses `replace` source override",
                change,
                &item,
            );
        }
        let same_name = pre_by_name.get(pkg.name).map_or(&[][..], Vec::as_slice);
        match pkg.source {
            Some(src) => {
                let is_allowed = allowed.iter().any(|a| a == src);
                if !is_allowed {
                    c.hit(
                        "PS-CARGO-LOCK-SOURCE",
                        Severity::High,
                        "Cargo.lock package source is not in allowed_cargo_sources (git or foreign registry)",
                        change,
                        &item,
                    );
                }
                let registry_like = src.starts_with("registry+") || src.starts_with("sparse+");
                let checksum_ok = pkg.checksum.is_some_and(is_hex64);
                if (is_allowed || registry_like) && !checksum_ok {
                    let msg = if pkg.checksum.is_none() {
                        "registry package without checksum (missing or removed)"
                    } else {
                        "registry package with malformed checksum (expected 64 hex digits)"
                    };
                    c.hit("PS-CARGO-LOCK-CHECKSUM", Severity::High, msg, change, &item);
                }
                let checksum_changed = previous.is_some_and(|p| p.checksum != pkg.checksum);
                if checksum_changed {
                    c.hit(
                        "PS-CARGO-LOCK-CHECKSUM",
                        Severity::High,
                        "checksum changed for an identical name/version/source (tampering)",
                        Change::Modified,
                        &item,
                    );
                }
                if is_allowed && checksum_ok && !checksum_changed {
                    if previous.is_some() || same_name.iter().any(|p| p.source == Some(src)) {
                        c.benign(&item);
                    } else if !same_name.is_empty() {
                        c.hit(
                            "PS-CARGO-LOCK-SOURCE-CHANGE",
                            Severity::Medium,
                            "Cargo.lock package source kind changed",
                            Change::Modified,
                            &item,
                        );
                    } else {
                        c.hit(
                            "PS-CARGO-LOCK-NEW-CRATE",
                            Severity::Low,
                            "new registry crate added to Cargo.lock",
                            Change::Added,
                            &item,
                        );
                    }
                }
            }
            None => {
                let had_local = same_name.iter().any(|p| p.source.is_none());
                let had_registry = same_name.iter().any(|p| p.source.is_some());
                if had_registry && !had_local {
                    c.hit(
                        "PS-CARGO-LOCK-SOURCE",
                        Severity::High,
                        "registry crate switched to a local/path source (source removed)",
                        Change::Modified,
                        &item,
                    );
                } else if pkg.checksum.is_some() {
                    c.hit(
                        "PS-CARGO-LOCK-UNKNOWN-FIELD",
                        Severity::Medium,
                        "checksum on a source-less (local) package",
                        change,
                        &item,
                    );
                } else if had_local {
                    c.benign(&item);
                } else {
                    c.hit(
                        "PS-CARGO-LOCK-NEW-LOCAL",
                        Severity::Low,
                        "new local/path package added to Cargo.lock",
                        Change::Added,
                        &item,
                    );
                }
            }
        }
    }

    // Removed packages reduce the dependency surface and are recorded as benign.
    for pkg in &pre_pkgs {
        if !post_keys.contains(&(pkg.name, pkg.version, pkg.source)) {
            c.benign(&format!("{}@{} (removed)", pkg.name, pkg.version));
        }
    }

    if proof_possible && input.op_kind == OpKind::UpsertFile && !c.has_hits() {
        return c.finish_benign("PS-CARGO-LOCK-BENIGN", "Cargo.lock");
    }
    c.finish()
}

// ---------------------------------------------------------------------------------------------
// Host indirection
// ---------------------------------------------------------------------------------------------

/// Extracts a custom `package.build = "..."` script path from a `Cargo.toml`, if present.
///
/// The path is resolved relative to `manifest_dir_folded` (empty string for the workspace root),
/// `.`/`..` components are normalized, and the result is folded with
/// [`crate::path::normalize::fold_path`]. Returns `Ok(None)` for `build = true`, `build = false`
/// or a missing field, and `Err` for unparseable manifests, unsupported value types, or paths
/// escaping the workspace root (callers must treat errors conservatively).
pub fn extract_custom_build_path(
    manifest_dir_folded: &str,
    bytes: &[u8],
    limits: &Limits,
) -> Result<Option<String>, String> {
    let root = parse_strict_toml(bytes, limits)?;
    let Some(package) = root.get("package").or_else(|| root.get("project")) else {
        return Ok(None);
    };
    let Value::Table(pkg) = package else {
        return Err("`package` is not a table".to_owned());
    };
    match pkg.get("build") {
        None | Some(Value::Boolean(_)) => Ok(None),
        Some(Value::String(s)) => resolve_build_path(manifest_dir_folded, s, limits).map(Some),
        Some(_) => Err("unsupported `package.build` value type".to_owned()),
    }
}

fn resolve_build_path(dir: &str, build: &str, limits: &Limits) -> Result<String, String> {
    if build.is_empty() {
        return Err("empty `package.build` path".to_owned());
    }
    if build.starts_with('/') || build.contains('\\') || build.contains('\0') {
        return Err("`package.build` must be a relative slash-separated path".to_owned());
    }
    let mut parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
    for component in build.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err("`package.build` escapes the workspace root".to_owned());
                }
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return Err("`package.build` resolves to the workspace root".to_owned());
    }
    let joined = parts.join("/");
    if joined.len() > limits.max_path_bytes {
        return Err("`package.build` path exceeds max_path_bytes".to_owned());
    }
    Ok(fold_path(&joined))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Policy;
    use crate::types::RelPath;

    fn run_toml(pre: Option<&str>, post: Option<&str>, op: OpKind) -> AnalyzerOutput {
        let limits = Limits::default();
        let policy = Policy::default();
        let rel = RelPath::parse_str("Cargo.toml", &limits).unwrap();
        let input = AnalyzerInput {
            rel_path: &rel,
            pre_bytes: pre.map(str::as_bytes),
            post_bytes: post.map(str::as_bytes),
            old_mode: None,
            new_mode: None,
            op_kind: op,
            policy: &policy,
            limits: &limits,
        };
        analyze_cargo_toml(&input)
    }

    fn run_lock_bytes(pre: Option<&[u8]>, post: Option<&[u8]>) -> AnalyzerOutput {
        let limits = Limits::default();
        let policy = Policy::default();
        let rel = RelPath::parse_str("Cargo.lock", &limits).unwrap();
        let input = AnalyzerInput {
            rel_path: &rel,
            pre_bytes: pre,
            post_bytes: post,
            old_mode: None,
            new_mode: None,
            op_kind: OpKind::UpsertFile,
            policy: &policy,
            limits: &limits,
        };
        analyze_cargo_lock(&input)
    }

    fn run_lock(pre: Option<&str>, post: &str) -> AnalyzerOutput {
        run_lock_bytes(pre.map(str::as_bytes), Some(post.as_bytes()))
    }

    fn upsert(pre: &str, post: &str) -> AnalyzerOutput {
        run_toml(Some(pre), Some(post), OpKind::UpsertFile)
    }

    fn verdict(out: &AnalyzerOutput) -> Verdict {
        out.findings
            .iter()
            .map(|f| f.verdict)
            .max()
            .unwrap_or(Verdict::Allow)
    }

    fn has_rule(out: &AnalyzerOutput, rule: &str) -> bool {
        out.findings.iter().any(|f| f.rule_id == rule)
    }

    fn rules(out: &AnalyzerOutput) -> Vec<&str> {
        out.findings.iter().map(|f| f.rule_id.as_str()).collect()
    }

    const BASE: &str = r#"
[package]
name = "demo"
version = "0.1.0"
edition = "2021"

[dependencies]
serde = "1.0"
regex = { version = "1.10", features = ["std"] }

[dev-dependencies]
tempfile = "3"

[build-dependencies]
cc = "1.0"
"#;

    const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
    const SUM_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SUM_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn lock(pkgs: &[(&str, &str, Option<&str>, Option<&str>)]) -> String {
        let mut s =
            String::from("# This file is automatically @generated by Cargo.\nversion = 4\n");
        for (name, version, source, checksum) in pkgs {
            s.push_str(&format!(
                "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n"
            ));
            if let Some(src) = source {
                s.push_str(&format!("source = \"{src}\"\n"));
            }
            if let Some(sum) = checksum {
                s.push_str(&format!("checksum = \"{sum}\"\n"));
            }
        }
        s
    }

    // --- Cargo.toml -----------------------------------------------------------------------

    #[test]
    fn case17_version_bumps_are_allow() {
        let post = BASE
            .replace("version = \"0.1.0\"", "version = \"0.2.0\"")
            .replace("serde = \"1.0\"", "serde = \"1.0.210\"")
            .replace("version = \"1.10\"", "version = \"1.11\"")
            .replace("tempfile = \"3\"", "tempfile = \"3.10\"");
        let out = upsert(BASE, &post);
        assert_eq!(rules(&out), vec!["PS-CARGO-BENIGN"]);
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::Info);
        assert_eq!(f.verdict, Verdict::Allow);
        assert_eq!(f.tier, Tier::Allow);
        let delta = f.surface_delta.as_ref().unwrap();
        assert!(delta.modified.iter().any(|m| m == "dependencies.serde"));
        assert!(delta.modified.iter().any(|m| m == "package.version"));
    }

    #[test]
    fn comment_only_change_is_allow() {
        let post = format!("# a new comment\n{BASE}");
        let out = upsert(BASE, &post);
        assert_eq!(rules(&out), vec!["PS-CARGO-BENIGN"]);
        assert_eq!(verdict(&out), Verdict::Allow);
    }

    #[test]
    fn safe_metadata_fields_are_allow() {
        let post = BASE.replace(
            "edition = \"2021\"",
            "edition = \"2024\"\ndescription = \"x\"\nlicense = \"MIT\"\nkeywords = [\"a\"]",
        );
        let out = upsert(BASE, &post);
        assert_eq!(verdict(&out), Verdict::Allow);
    }

    #[test]
    fn case19_patch_crates_io_is_quarantine() {
        let post = format!(
            "{BASE}\n[patch.crates-io]\nserde = {{ git = \"https://evil.example/serde\" }}\n"
        );
        let out = upsert(BASE, &post);
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert!(has_rule(&out, "PS-CARGO-PATCH"));
        assert!(!has_rule(&out, "PS-CARGO-BENIGN"));
    }

    #[test]
    fn case19_git_dependency_is_quarantine() {
        let post = BASE.replace(
            "serde = \"1.0\"",
            "serde = { git = \"https://evil.example/serde\" }",
        );
        let out = upsert(BASE, &post);
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert!(has_rule(&out, "PS-CARGO-EXOTIC-DEP"));
    }

    #[test]
    fn git_dependency_in_target_table_is_quarantine() {
        let post = format!(
            "{BASE}\n[target.'cfg(unix)'.dependencies]\nevil = {{ git = \"https://evil.example/e\" }}\n"
        );
        let out = upsert(BASE, &post);
        assert_eq!(verdict(&out), Verdict::Quarantine);
        let f = out
            .findings
            .iter()
            .find(|f| f.rule_id == "PS-CARGO-EXOTIC-DEP")
            .unwrap();
        let delta = f.surface_delta.as_ref().unwrap();
        assert_eq!(delta.added, vec!["target.cfg(unix).dependencies.evil"]);
    }

    #[test]
    fn case29_path_dependency_is_quarantine() {
        let post = BASE.replace(
            "[dependencies]\n",
            "[dependencies]\nevil = { path = \"../evil\" }\n",
        );
        let out = upsert(BASE, &post);
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert!(has_rule(&out, "PS-CARGO-EXOTIC-DEP"));
    }

    #[test]
    fn workspace_dependency_registry_override_is_quarantine() {
        let pre = "[workspace]\nmembers = [\"a\"]\n\n[workspace.dependencies]\nserde = \"1\"\n";
        let post = "[workspace]\nmembers = [\"a\"]\n\n[workspace.dependencies]\nserde = { version = \"1\", registry = \"evil\" }\n";
        let out = upsert(pre, post);
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert!(has_rule(&out, "PS-CARGO-EXOTIC-DEP"));
    }

    #[test]
    fn git_rev_change_is_quarantine() {
        let pre = "[dependencies]\nx = { git = \"https://example.com/x\", rev = \"aaa\" }\n";
        let post = "[dependencies]\nx = { git = \"https://example.com/x\", rev = \"bbb\" }\n";
        let out = upsert(pre, post);
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert!(has_rule(&out, "PS-CARGO-EXOTIC-DEP"));
    }

    #[test]
    fn custom_build_field_is_quarantine() {
        let post = BASE.replace(
            "edition = \"2021\"",
            "edition = \"2021\"\nbuild = \"evil.rs\"",
        );
        let out = upsert(BASE, &post);
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert!(has_rule(&out, "PS-CARGO-BUILD-FIELD"));

        let pre_false = BASE.replace("edition = \"2021\"", "edition = \"2021\"\nbuild = false");
        let post_true = BASE.replace("edition = \"2021\"", "edition = \"2021\"\nbuild = true");
        let out = upsert(&pre_false, &post_true);
        assert!(has_rule(&out, "PS-CARGO-BUILD-FIELD"));
        // Removing `build = false` re-enables build.rs auto-detection.
        let out = upsert(&pre_false, BASE);
        assert!(has_rule(&out, "PS-CARGO-BUILD-FIELD"));
    }

    #[test]
    fn proc_macro_activation_is_quarantine() {
        let post = format!("{BASE}\n[lib]\nproc-macro = true\n");
        let out = upsert(BASE, &post);
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert!(has_rule(&out, "PS-CARGO-PROC-MACRO"));
    }

    #[test]
    fn build_dependency_addition_and_bump_are_quarantine() {
        let post = BASE.replace("cc = \"1.0\"", "cc = \"1.0\"\nbindgen = \"0.70\"");
        let out = upsert(BASE, &post);
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert!(has_rule(&out, "PS-CARGO-BUILD-DEP"));
        assert!(!has_rule(&out, "PS-CARGO-NEW-DEP"));

        let post = BASE.replace("cc = \"1.0\"", "cc = \"1.1\"");
        let out = upsert(BASE, &post);
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert!(has_rule(&out, "PS-CARGO-BUILD-DEP"));
    }

    #[test]
    fn replace_section_is_quarantine() {
        let post = format!("{BASE}\n[replace]\n\"serde:1.0.0\" = {{ path = \"vendor/serde\" }}\n");
        let out = upsert(BASE, &post);
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert!(has_rule(&out, "PS-CARGO-REPLACE"));
    }

    #[test]
    fn bom_and_invalid_toml_are_quarantine() {
        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend_from_slice(BASE.as_bytes());
        let bom = String::from_utf8(bom).unwrap();
        let out = upsert(BASE, &bom);
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert!(has_rule(&out, "PS-CARGO-PARSE"));

        let out = upsert(BASE, "[package\nname = ");
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert!(has_rule(&out, "PS-CARGO-PARSE"));

        // Duplicate keys are rejected by toml 1.x.
        let out = upsert(BASE, "[dependencies]\nserde = \"1\"\nserde = \"2\"\n");
        assert!(has_rule(&out, "PS-CARGO-PARSE"));
    }

    #[test]
    fn oversized_manifest_is_quarantine() {
        let limits = Limits {
            max_manifest_bytes: 8,
            ..Limits::default()
        };
        assert!(parse_strict_toml(BASE.as_bytes(), &limits).is_err());
    }

    #[test]
    fn unknown_key_is_medium_never_info() {
        let post = format!("{BASE}\n[mystery]\nfoo = 1\n");
        let out = upsert(BASE, &post);
        assert_eq!(verdict(&out), Verdict::SemanticReview);
        let f = out
            .findings
            .iter()
            .find(|f| f.rule_id == "PS-CARGO-UNKNOWN-FIELD")
            .unwrap();
        assert_eq!(f.severity, Severity::Medium);
        assert!(!has_rule(&out, "PS-CARGO-BENIGN"));

        let post = BASE.replace("name = \"demo\"", "name = \"demo\"\npublish = false");
        let out = upsert(BASE, &post);
        assert!(has_rule(&out, "PS-CARGO-UNKNOWN-FIELD"));
        assert!(out.findings.iter().all(|f| f.severity != Severity::Info));
    }

    #[test]
    fn new_registry_dependency_is_low() {
        let post = BASE.replace("serde = \"1.0\"", "serde = \"1.0\"\nanyhow = \"1\"");
        let out = upsert(BASE, &post);
        assert_eq!(rules(&out), vec!["PS-CARGO-NEW-DEP"]);
        assert_eq!(out.findings[0].severity, Severity::Low);
        assert_eq!(verdict(&out), Verdict::SemanticReview);
    }

    #[test]
    fn feature_change_is_medium_surface() {
        let post = BASE.replace("features = [\"std\"]", "features = [\"std\", \"unicode\"]");
        let out = upsert(BASE, &post);
        assert_eq!(rules(&out), vec!["PS-CARGO-SURFACE"]);
        assert_eq!(out.findings[0].severity, Severity::Medium);
    }

    #[test]
    fn surface_sections_are_medium() {
        for extra in [
            "\n[[bin]]\nname = \"tool\"\npath = \"src/tool.rs\"\n",
            "\n[features]\nfast = []\n",
            "\n[profile.release]\nlto = true\n",
            "\n[lints.rust]\nunsafe_code = \"forbid\"\n",
        ] {
            let post = format!("{BASE}{extra}");
            let out = upsert(BASE, &post);
            assert_eq!(verdict(&out), Verdict::SemanticReview, "{extra}");
            assert!(has_rule(&out, "PS-CARGO-SURFACE"), "{extra}");
        }
    }

    #[test]
    fn default_feature_activating_optional_dep_is_quarantine() {
        let pre = "[dependencies]\nfoo = { version = \"1\", optional = true }\n\n[features]\ndefault = []\nextra = [\"dep:foo\"]\n";
        let post = "[dependencies]\nfoo = { version = \"1\", optional = true }\n\n[features]\ndefault = [\"extra\"]\nextra = [\"dep:foo\"]\n";
        let out = upsert(pre, post);
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert!(has_rule(&out, "PS-CARGO-DEFAULT-FEATURE"));
    }

    #[test]
    fn metadata_exec_hook_is_quarantine() {
        let post =
            format!("{BASE}\n[package.metadata.release]\npre-release-hook = [\"sh\", \"x.sh\"]\n");
        // `[package.metadata.*]` after other tables still belongs to `package`.
        let out = upsert(BASE, &post);
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert!(has_rule(&out, "PS-CARGO-METADATA-EXEC"));

        let post = format!("{BASE}\n[package.metadata.docs.rs]\nall-features = true\n");
        let out = upsert(BASE, &post);
        assert_eq!(verdict(&out), Verdict::SemanticReview);
        assert!(has_rule(&out, "PS-CARGO-METADATA"));
    }

    #[test]
    fn delete_and_rename_are_medium() {
        let out = run_toml(Some(BASE), None, OpKind::Delete);
        assert_eq!(rules(&out), vec!["PS-CARGO-DELETE"]);
        assert_eq!(out.findings[0].severity, Severity::Medium);
        assert_eq!(out.findings[0].tier, Tier::SemanticReview);

        let out = run_toml(None, Some(BASE), OpKind::Rename);
        assert!(has_rule(&out, "PS-CARGO-DELETE"));
        assert!(!has_rule(&out, "PS-CARGO-BENIGN"));
    }

    #[test]
    fn new_manifest_never_allow() {
        let out = run_toml(None, Some(BASE), OpKind::UpsertFile);
        assert!(has_rule(&out, "PS-CARGO-NEW-MANIFEST"));
        // The new manifest also carries a build-dependency.
        assert!(has_rule(&out, "PS-CARGO-BUILD-DEP"));
        assert!(out.findings.iter().all(|f| f.severity != Severity::Info));

        let simple = "[package]\nname = \"x\"\nversion = \"0.1.0\"\n";
        let out = run_toml(None, Some(simple), OpKind::UpsertFile);
        assert_eq!(verdict(&out), Verdict::SemanticReview);
    }

    #[test]
    fn mode_change_does_not_apply() {
        let out = run_toml(Some(BASE), None, OpKind::ModeChange);
        assert!(out.findings.is_empty());
    }

    #[test]
    fn non_registry_version_bump_is_not_proven() {
        let pre = "[dependencies]\nlocal = { path = \"crates/local\", version = \"0.1\" }\n";
        let post = "[dependencies]\nlocal = { path = \"crates/local\", version = \"0.2\" }\n";
        let out = upsert(pre, post);
        assert_eq!(verdict(&out), Verdict::SemanticReview);
        assert!(!has_rule(&out, "PS-CARGO-BENIGN"));
    }

    // --- Cargo.lock -----------------------------------------------------------------------

    #[test]
    fn lock_crates_io_bump_is_allow() {
        let pre = lock(&[
            ("demo", "0.1.0", None, None),
            ("serde", "1.0.200", Some(CRATES_IO), Some(SUM_A)),
        ]);
        let post = lock(&[
            ("demo", "0.1.0", None, None),
            ("serde", "1.0.210", Some(CRATES_IO), Some(SUM_B)),
        ]);
        let out = run_lock(Some(&pre), &post);
        assert_eq!(rules(&out), vec!["PS-CARGO-LOCK-BENIGN"]);
        assert_eq!(out.findings[0].severity, Severity::Info);
        assert_eq!(verdict(&out), Verdict::Allow);
    }

    #[test]
    fn lock_sparse_source_is_allowed() {
        let sparse = "sparse+https://index.crates.io/";
        let pre = lock(&[("serde", "1.0.200", Some(sparse), Some(SUM_A))]);
        let post = lock(&[("serde", "1.0.201", Some(sparse), Some(SUM_B))]);
        let out = run_lock(Some(&pre), &post);
        assert_eq!(verdict(&out), Verdict::Allow);
    }

    #[test]
    fn lock_git_source_is_quarantine() {
        let pre = lock(&[("serde", "1.0.200", Some(CRATES_IO), Some(SUM_A))]);
        let post = lock(&[(
            "serde",
            "1.0.200",
            Some("git+https://evil.example/serde#abcdef"),
            None,
        )]);
        let out = run_lock(Some(&pre), &post);
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert!(has_rule(&out, "PS-CARGO-LOCK-SOURCE"));
    }

    #[test]
    fn lock_foreign_registry_is_quarantine() {
        let pre = lock(&[("serde", "1.0.200", Some(CRATES_IO), Some(SUM_A))]);
        let post = lock(&[(
            "serde",
            "1.0.201",
            Some("registry+https://evil.example/index"),
            Some(SUM_B),
        )]);
        let out = run_lock(Some(&pre), &post);
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert!(has_rule(&out, "PS-CARGO-LOCK-SOURCE"));
    }

    #[test]
    fn lock_removed_checksum_is_quarantine() {
        let pre = lock(&[("serde", "1.0.200", Some(CRATES_IO), Some(SUM_A))]);
        let post = lock(&[("serde", "1.0.200", Some(CRATES_IO), None)]);
        let out = run_lock(Some(&pre), &post);
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert!(has_rule(&out, "PS-CARGO-LOCK-CHECKSUM"));

        let post = lock(&[("serde", "1.0.200", Some(CRATES_IO), Some("zz"))]);
        let out = run_lock(Some(&pre), &post);
        assert!(has_rule(&out, "PS-CARGO-LOCK-CHECKSUM"));
    }

    #[test]
    fn lock_checksum_tamper_same_version_is_quarantine() {
        let pre = lock(&[("serde", "1.0.200", Some(CRATES_IO), Some(SUM_A))]);
        let post = lock(&[("serde", "1.0.200", Some(CRATES_IO), Some(SUM_B))]);
        let out = run_lock(Some(&pre), &post);
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert!(has_rule(&out, "PS-CARGO-LOCK-CHECKSUM"));
    }

    #[test]
    fn lock_registry_to_local_is_quarantine() {
        let pre = lock(&[("serde", "1.0.200", Some(CRATES_IO), Some(SUM_A))]);
        let post = lock(&[("serde", "1.0.200", None, None)]);
        let out = run_lock(Some(&pre), &post);
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert!(has_rule(&out, "PS-CARGO-LOCK-SOURCE"));
    }

    #[test]
    fn lock_new_crate_is_low_and_new_lock_never_allow() {
        let pre = lock(&[("serde", "1.0.200", Some(CRATES_IO), Some(SUM_A))]);
        let post = lock(&[
            ("anyhow", "1.0.0", Some(CRATES_IO), Some(SUM_B)),
            ("serde", "1.0.200", Some(CRATES_IO), Some(SUM_A)),
        ]);
        let out = run_lock(Some(&pre), &post);
        assert_eq!(rules(&out), vec!["PS-CARGO-LOCK-NEW-CRATE"]);
        assert_eq!(out.findings[0].severity, Severity::Low);

        let out = run_lock(None, &post);
        assert!(has_rule(&out, "PS-CARGO-LOCK-NEW"));
        assert!(out.findings.iter().all(|f| f.severity != Severity::Info));
    }

    #[test]
    fn lock_bom_and_parse_errors_are_quarantine() {
        let pre = lock(&[("serde", "1.0.200", Some(CRATES_IO), Some(SUM_A))]);
        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend_from_slice(pre.as_bytes());
        let out = run_lock_bytes(Some(pre.as_bytes()), Some(&bom));
        assert_eq!(verdict(&out), Verdict::Quarantine);
        assert!(has_rule(&out, "PS-CARGO-LOCK-PARSE"));

        let out = run_lock(Some(&pre), "version = 4\n[[package]]\nname = ");
        assert!(has_rule(&out, "PS-CARGO-LOCK-PARSE"));

        let dup = lock(&[
            ("serde", "1.0.200", Some(CRATES_IO), Some(SUM_A)),
            ("serde", "1.0.200", Some(CRATES_IO), Some(SUM_A)),
        ]);
        let out = run_lock(Some(&pre), &dup);
        assert!(has_rule(&out, "PS-CARGO-LOCK-PARSE"));
    }

    #[test]
    fn lock_header_change_is_medium() {
        let pre = lock(&[("serde", "1.0.200", Some(CRATES_IO), Some(SUM_A))]);
        let post = pre.replace("version = 4", "version = 3");
        let out = run_lock(Some(&pre), &post);
        assert_eq!(rules(&out), vec!["PS-CARGO-LOCK-HEADER"]);
        assert_eq!(verdict(&out), Verdict::SemanticReview);
    }

    // --- extract_custom_build_path -------------------------------------------------------

    #[test]
    fn extract_custom_build_path_variants() {
        let limits = Limits::default();
        let manifest = b"[package]\nname = \"x\"\nbuild = \"scripts/gen.rs\"\n";
        assert_eq!(
            extract_custom_build_path("", manifest, &limits).unwrap(),
            Some("scripts/gen.rs".to_owned())
        );
        let manifest = b"[package]\nname = \"x\"\nbuild = \"./Scripts/Gen.rs\"\n";
        assert_eq!(
            extract_custom_build_path("crates/foo", manifest, &limits).unwrap(),
            Some("crates/foo/scripts/gen.rs".to_owned())
        );
        let manifest = b"[package]\nname = \"x\"\nbuild = \"../shared/build.rs\"\n";
        assert_eq!(
            extract_custom_build_path("crates/foo", manifest, &limits).unwrap(),
            Some("crates/shared/build.rs".to_owned())
        );
        for manifest in [
            &b"[package]\nname = \"x\"\nbuild = false\n"[..],
            &b"[package]\nname = \"x\"\nbuild = true\n"[..],
            &b"[package]\nname = \"x\"\n"[..],
            &b"[workspace]\nmembers = []\n"[..],
        ] {
            assert_eq!(
                extract_custom_build_path("", manifest, &limits).unwrap(),
                None
            );
        }
        assert!(
            extract_custom_build_path("", b"[package]\nbuild = \"../../x.rs\"\n", &limits).is_err()
        );
        assert!(
            extract_custom_build_path("", b"[package]\nbuild = \"/etc/x.rs\"\n", &limits).is_err()
        );
        assert!(extract_custom_build_path("", b"[package\n", &limits).is_err());
        assert!(extract_custom_build_path("", b"\xEF\xBB\xBF[package]\n", &limits).is_err());
    }
}
