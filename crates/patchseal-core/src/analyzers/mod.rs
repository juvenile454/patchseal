//! Semantic gray-zone pre/post analyzers and `HostRefIndex` indirection tracking.

pub mod build_rs;
pub mod cargo_manifest;
pub mod json_strict;
pub mod package_json;
pub mod pyproject;
pub mod review_only;

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use crate::error::escape_raw_bytes;
use crate::path::normalize::fold_path;
use crate::policy::Policy;
use crate::report::{Finding, Severity, Tier, Verdict};
use crate::types::{
    BaseEntryKind, BaseSnapshot, DirTarget, HostManifestKind, HostRefManifest, Limits, OpKind,
    RawPath, RelPath,
};

/// Rule id: a host (or in-delta) `package.json` lifecycle script executes this path.
pub const RULE_IND_NPM_LIFECYCLE: &str = "PS-IND-NPM-LIFECYCLE";
/// Rule id: a host (or in-delta) `Cargo.toml` declares this path as its custom build script.
pub const RULE_IND_CARGO_BUILD: &str = "PS-IND-CARGO-BUILD";
/// Rule id: an operation sits beneath an unreadable/unparseable package manifest.
pub const RULE_IND_UNPARSEABLE: &str = "PS-IND-UNPARSEABLE-MANIFEST";
/// Rule id: a script/build surface sits beneath a `package.json` whose lifecycle scripts could
/// not be resolved statically (shell expansion, unknown runners, `make -C ...`).
pub const RULE_IND_OPAQUE: &str = "PS-IND-OPAQUE-LIFECYCLE";

/// Folded file name of the npm package manifest.
const PACKAGE_JSON: &str = "package.json";
/// Folded file name of the Cargo package manifest.
const CARGO_TOML: &str = "cargo.toml";
/// Original-case file name of the Cargo package manifest (used to build host paths).
const CARGO_TOML_CANONICAL: &str = "Cargo.toml";
/// Folded file name of Cargo's default build script.
const BUILD_RS: &str = "build.rs";

/// Script-like extensions treated as executable surfaces beneath an opaque lifecycle manifest.
const SCRIPT_EXTENSIONS: &[&str] = &[
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".sh", ".bash", ".zsh", ".py",
    ".rb", ".pl", ".rs",
];

/// Folded directory names whose extensionless files are treated as executable surfaces.
const SCRIPT_DIRS: &[&str] = &["scripts", "bin", "tools", "native"];

/// Unified input passed to every semantic analyzer.
#[derive(Debug, Clone, Copy)]
pub struct AnalyzerInput<'a> {
    /// Validated canonical relative path of the file being analyzed.
    pub rel_path: &'a RelPath,
    /// Host pre-image bytes (`None` if newly created or unreadable).
    pub pre_bytes: Option<&'a [u8]>,
    /// Incoming post-image bytes (`None` if deleted or mode-only).
    pub post_bytes: Option<&'a [u8]>,
    /// Previous normalized POSIX mode, if applicable.
    pub old_mode: Option<u32>,
    /// New normalized POSIX mode, if applicable.
    pub new_mode: Option<u32>,
    /// Logical operation kind.
    pub op_kind: OpKind,
    /// Active host policy.
    pub policy: &'a Policy,
    /// Active resource budgets.
    pub limits: &'a Limits,
}

/// Cumulative findings returned by a semantic analyzer.
#[derive(Debug, Clone, Default)]
pub struct AnalyzerOutput {
    /// Findings emitted by the analyzer (may be empty if analyzer does not apply).
    pub findings: Vec<Finding>,
}

/// Build-script state of a Cargo package directory, derived from its host or in-delta
/// `Cargo.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CargoBuildState {
    /// `package.build` is absent or `true` (or there is no `[package]` table): Cargo would run
    /// the `build.rs` next to the manifest.
    DefaultBuildRs,
    /// `package.build = false`: no build script runs for this package.
    Disabled,
    /// `package.build = "<path>"`: the folded custom script path runs instead of `build.rs`.
    Custom(String),
    /// The manifest is unreadable or unparseable: conservatively assume `build.rs` runs.
    Unparseable,
}

impl CargoBuildState {
    /// Returns `true` if a `build.rs` next to the manifest must be treated as a build script.
    #[must_use]
    pub const fn runs_default_build_rs(&self) -> bool {
        matches!(self, Self::DefaultBuildRs | Self::Unparseable)
    }
}

/// Index of unchanged host manifests consulted to detect indirect script/build execution targets.
#[derive(Debug, Clone, Default)]
pub struct HostRefIndex {
    /// All host manifests read while constructing this index (bound into `plan_sha256`).
    pub manifests: Vec<HostRefManifest>,
    /// Folded relative paths referenced by host `package.json` lifecycle scripts.
    ///
    /// Targets may be exact files, extensionless stems (`scripts/setup` also matches
    /// `scripts/setup.js`), or directories (`scripts` also matches `scripts/index.js`).
    pub lifecycle_script_targets: BTreeMap<String, Vec<String>>,
    /// Folded relative paths referenced by host `Cargo.toml` `build = "..."` fields.
    pub custom_build_targets: BTreeMap<String, Vec<String>>,
    /// Package root directories whose host manifest could not be parsed (conservative fallback).
    pub unparseable_roots: BTreeSet<String>,
    /// Package root directories whose `package.json` lifecycle scripts could not be resolved
    /// completely by static extraction (conservative fallback for script/build surfaces).
    pub opaque_roots: BTreeSet<String>,
    /// Folded package directories with a host or in-delta `Cargo.toml`, mapped to their
    /// (most conservative) build-script state.
    pub cargo_package_roots: BTreeMap<String, CargoBuildState>,
    /// Candidate host manifest paths (`package.json` / `Cargo.toml` in every inspected
    /// directory) observed absent on the host while building this index, sorted canonically
    /// and deduplicated.
    ///
    /// Absence is as decision-relevant as content (a later host `package.json` could turn an
    /// unreferenced file into a lifecycle target), so these paths are bound into `plan_sha256`
    /// and sealed into the `ApplyPlan`, letting `ApplyRoot` verify under its root lock that
    /// none of them appeared before apply.
    pub checked_absent_manifests: Vec<RelPath>,
    /// Candidate host manifest paths observed as **directories** on the host while building
    /// this index, sorted canonically and deduplicated.
    ///
    /// A directory named `package.json` / `Cargo.toml` is legitimately not a manifest, but it
    /// could be swapped for a real manifest after evaluation, so these paths are bound into
    /// `plan_sha256` and sealed into the `ApplyPlan`, letting `ApplyRoot` verify under its root
    /// lock that each of them is still a directory before apply.
    pub(crate) checked_dir_manifests: Vec<RelPath>,
    /// `true` if the number of manifest candidates exceeded the inspection budget derived from
    /// `max_delta_ops` / `max_scan_entries`; the index is then incomplete and evaluation must
    /// fail closed.
    pub(crate) manifest_scan_capped: bool,
    /// `true` if any candidate manifest path (`package.json` / `Cargo.toml`) could not be
    /// represented under the active path limits (`max_component_bytes` / `max_path_bytes` /
    /// `max_depth`); the index is then incomplete and evaluation must fail closed.
    pub(crate) manifest_path_unrepresentable: bool,
}

/// Number of manifest candidates (`package.json`, `Cargo.toml`) inspected per directory.
const MANIFEST_NAMES_PER_DIR: usize = 2;

/// Lower bound of the manifest candidate budget, so tiny custom limits still index a
/// reasonable number of ancestor directories.
const MIN_MANIFEST_CANDIDATES: usize = 64;

/// Returns the maximum number of host manifest candidates [`HostRefIndex::build`] may inspect
/// and retain: `2 * max_delta_ops`, capped by `max_scan_entries`, but at least 64.
#[must_use]
pub fn manifest_candidate_cap(limits: &Limits) -> usize {
    limits
        .max_delta_ops
        .saturating_mul(MANIFEST_NAMES_PER_DIR)
        .min(limits.max_scan_entries)
        .max(MIN_MANIFEST_CANDIDATES)
}

/// Returns the folded directory key of `dir` (`""` for the workspace root).
fn dir_fold(dir: &DirTarget) -> &str {
    match dir {
        DirTarget::Root => "",
        DirTarget::Subdir(p) => p.fold_key(),
    }
}

/// Builds the validated manifest path `dir/name`, or `None` if it is not representable.
fn manifest_path(dir: &DirTarget, name: &str, limits: &Limits) -> Option<RelPath> {
    match dir {
        DirTarget::Root => RelPath::parse_str(name, limits).ok(),
        DirTarget::Subdir(p) => p.join_component(&RawPath::from(name), limits).ok(),
    }
}

/// Inserts `manifest` as a referencing manifest of `target` (deduplicated, sorted).
fn insert_ref(map: &mut BTreeMap<String, Vec<String>>, target: String, manifest: &str) {
    let refs = map.entry(target).or_default();
    if let Err(pos) = refs.binary_search_by(|r| r.as_str().cmp(manifest)) {
        refs.insert(pos, manifest.to_owned());
    }
}

/// Returns `true` if `rel_path` is an executable script or build surface that an opaque
/// lifecycle command could reach (script/Rust extensions, and extensionless files beneath
/// `scripts/`, `bin/`, `tools/`, or `native/`).
fn is_script_surface(rel_path: &RelPath) -> bool {
    let name = rel_path.folded_file_name();
    if SCRIPT_EXTENSIONS
        .iter()
        .any(|ext| name.len() > ext.len() && name.ends_with(ext))
    {
        return true;
    }
    !name.contains('.')
        && rel_path
            .folded_components()
            .rev()
            .skip(1)
            .any(|c| SCRIPT_DIRS.contains(&c))
}

/// Formats referencing manifest paths as a quoted, comma-separated list.
fn refs_text<'a>(refs: impl Iterator<Item = &'a str>) -> String {
    refs.map(|r| format!("'{}'", escape_raw_bytes(r.as_bytes())))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Returns `true` if the folded `fold_key` lies beneath the folded directory `root`.
fn is_under(fold_key: &str, root: &str) -> bool {
    root.is_empty()
        || fold_key
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Returns `true` if `fold_key` is a package manifest located directly in `root` (it is analyzed
/// by its own semantic analyzer and is exempt from the unparseable-manifest fallback).
fn is_root_manifest(fold_key: &str, root: &str) -> bool {
    let name = if root.is_empty() {
        Some(fold_key)
    } else {
        fold_key
            .strip_prefix(root)
            .and_then(|rest| rest.strip_prefix('/'))
    };
    matches!(name, Some(PACKAGE_JSON | CARGO_TOML))
}

/// Returns `true` if a strictly parsed `Cargo.toml` declares `package.build = false`.
fn cargo_build_disabled(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let Ok(toml::Value::Table(root)) = toml::from_str::<toml::Value>(text) else {
        return false;
    };
    let package = root.get("package").or_else(|| root.get("project"));
    matches!(
        package.and_then(|p| p.get("build")),
        Some(toml::Value::Boolean(false))
    )
}

impl HostRefIndex {
    /// Builds the index by inspecting `package.json` and `Cargo.toml` in the parent directory of
    /// every validated path and in all of its ancestors up to the workspace root.
    ///
    /// - Host manifests are read with `limits.max_manifest_bytes` and recorded in
    ///   [`Self::manifests`] (bound into `plan_sha256`). Present-but-unreadable manifests are
    ///   recorded with an all-zero digest and `parse_ok = false`; unreadable or unparseable
    ///   manifests mark their directory in [`Self::unparseable_roots`].
    /// - Manifest candidates absent on the host are recorded in
    ///   [`Self::checked_absent_manifests`], candidates that are host directories in
    ///   [`Self::checked_dir_manifests`] (both bound into `plan_sha256`).
    /// - At most [`manifest_candidate_cap`] candidates are inspected; if the ancestor
    ///   directories of `validated_paths` exceed that budget, construction stops early and
    ///   [`Self::manifest_scan_capped`] reports `true` so evaluation fails closed.
    /// - Host `package.json` files are parsed strictly (`parse_ok`) **and** tolerantly (UTF-8
    ///   BOM stripped, duplicate keys unioned), so targets are indexed even when the strict parse
    ///   fails; lifecycle scripts that cannot be resolved statically mark their directory in
    ///   [`Self::opaque_roots`].
    /// - `in_delta_manifests` maps canonical relative paths of `package.json` / `Cargo.toml`
    ///   files created or modified by the delta to their post-image bytes. Their targets are
    ///   indexed as well (so a single delta creating both a manifest and its referenced script is
    ///   caught), but they are never recorded in [`Self::manifests`].
    #[must_use]
    pub fn build(
        validated_paths: &[&RelPath],
        in_delta_manifests: &BTreeMap<String, Vec<u8>>,
        base: &dyn BaseSnapshot,
        limits: &Limits,
    ) -> Self {
        let mut index = Self::default();
        // Every inspected directory yields two manifest candidates; the candidate budget bounds
        // the retained absent/directory/present records independently of untrusted path depth.
        let dir_cap = manifest_candidate_cap(limits) / MANIFEST_NAMES_PER_DIR;

        // Collect the parent directory and every ancestor of each validated path.
        let mut dirs: BTreeMap<String, DirTarget> = BTreeMap::new();
        dirs.insert(String::new(), DirTarget::Root);
        for path in validated_paths {
            let mut cur = path.parent();
            while let Some(p) = cur {
                if dirs.contains_key(p.fold_key()) {
                    break;
                }
                if dirs.len() >= dir_cap {
                    index.manifest_scan_capped = true;
                    return index;
                }
                cur = p.parent();
                dirs.insert(p.fold_key().to_owned(), DirTarget::Subdir(p));
            }
        }

        for dir in dirs.values() {
            for (name, kind) in [
                (PACKAGE_JSON, HostManifestKind::PackageJson),
                (CARGO_TOML_CANONICAL, HostManifestKind::CargoToml),
            ] {
                if let Some(rel) = manifest_path(dir, name, limits) {
                    index.inspect_host_manifest(dir, rel, kind, base, limits);
                } else {
                    // A required host manifest candidate cannot be represented under active path
                    // limits, so its presence, absence, or directory state cannot be verified or
                    // sealed; fail closed instead of silently skipping it.
                    index.manifest_path_unrepresentable = true;
                }
            }
        }

        for (path, bytes) in in_delta_manifests {
            index.inspect_delta_manifest(path, bytes, limits);
        }

        index.manifests.sort();
        index.manifests.dedup();
        index.checked_absent_manifests.sort();
        index.checked_absent_manifests.dedup();
        index.checked_dir_manifests.sort();
        index.checked_dir_manifests.dedup();
        index
    }

    /// Returns `true` if the manifest candidate budget was exhausted while building the index
    /// (the index is incomplete and evaluation must fail closed).
    #[must_use]
    pub const fn manifest_scan_capped(&self) -> bool {
        self.manifest_scan_capped
    }

    /// Returns `true` if any required host manifest candidate path could not be represented under
    /// the active path limits (the index is incomplete and evaluation must fail closed).
    #[must_use]
    pub const fn manifest_path_unrepresentable(&self) -> bool {
        self.manifest_path_unrepresentable
    }

    /// Returns the candidate manifest paths observed as directories on the host.
    #[must_use]
    pub fn checked_dir_manifests(&self) -> &[RelPath] {
        &self.checked_dir_manifests
    }

    /// Reads and indexes a single host manifest candidate.
    fn inspect_host_manifest(
        &mut self,
        dir: &DirTarget,
        rel: RelPath,
        kind: HostManifestKind,
        base: &dyn BaseSnapshot,
        limits: &Limits,
    ) {
        let folded_dir = dir_fold(dir).to_owned();
        let manifest_limit = limits.max_file_bytes.min(limits.max_manifest_bytes as u64);
        match base.read_file_nofollow(&rel, manifest_limit) {
            Ok(Some(file)) => {
                let parse_ok =
                    self.index_targets(&folded_dir, rel.as_str(), kind, &file.bytes, limits);
                if !parse_ok {
                    self.unparseable_roots.insert(folded_dir);
                }
                self.manifests.push(HostRefManifest {
                    rel_path: rel,
                    sha256: file.sha256,
                    kind,
                    parse_ok,
                });
            }
            // Not a readable regular file: classify the entry by `lstat`.
            Ok(None) | Err(_) => match base.lstat(&rel) {
                // A directory carrying a manifest name is not a manifest today, but it must stay
                // a directory until apply: record it so the apply root can revalidate it.
                Ok(Some(meta)) if meta.kind == BaseEntryKind::Dir => {
                    self.checked_dir_manifests.push(rel);
                }
                Ok(None) => self.checked_absent_manifests.push(rel),
                // Present but unreadable (size limit, symlink, special node, I/O) or not
                // inspectable: conservative fallback, sealed as present-but-unreadable.
                Ok(Some(_)) | Err(_) => {
                    self.mark_unparseable(folded_dir, kind);
                    self.manifests.push(HostRefManifest {
                        rel_path: rel,
                        sha256: [0u8; 32],
                        kind,
                        parse_ok: false,
                    });
                }
            },
        }
    }

    /// Indexes a manifest created or modified by the delta itself.
    fn inspect_delta_manifest(&mut self, path: &str, bytes: &[u8], limits: &Limits) {
        let (fold_key, canonical) = match RelPath::parse_str(path, limits) {
            Ok(rel) => (rel.fold_key().to_owned(), rel.as_str().to_owned()),
            Err(_) => (fold_path(path), path.to_owned()),
        };
        let (folded_dir, name) = fold_key.rsplit_once('/').unwrap_or(("", fold_key.as_str()));
        let kind = match name {
            PACKAGE_JSON => HostManifestKind::PackageJson,
            CARGO_TOML => HostManifestKind::CargoToml,
            _ => return,
        };
        let folded_dir = folded_dir.to_owned();
        if bytes.len() > limits.max_manifest_bytes {
            self.mark_unparseable(folded_dir, kind);
            return;
        }
        if !self.index_targets(&folded_dir, &canonical, kind, bytes, limits) {
            self.unparseable_roots.insert(folded_dir);
        }
    }

    /// Records `folded_dir` as carrying an unreadable/unparseable manifest of `kind`.
    fn mark_unparseable(&mut self, folded_dir: String, kind: HostManifestKind) {
        if kind == HostManifestKind::CargoToml {
            self.record_cargo_state(folded_dir.clone(), CargoBuildState::Unparseable);
        }
        self.unparseable_roots.insert(folded_dir);
    }

    /// Records the build-script state of a Cargo package directory, keeping the most
    /// conservative state when both a host and an in-delta manifest exist.
    fn record_cargo_state(&mut self, folded_dir: String, state: CargoBuildState) {
        match self.cargo_package_roots.entry(folded_dir) {
            Entry::Vacant(slot) => {
                slot.insert(state);
            }
            Entry::Occupied(mut slot) => {
                if !slot.get().runs_default_build_rs() && state.runs_default_build_rs() {
                    slot.insert(state);
                }
            }
        }
    }

    /// Extracts and indexes execution targets of a manifest; returns `false` if unparseable.
    fn index_targets(
        &mut self,
        folded_dir: &str,
        manifest: &str,
        kind: HostManifestKind,
        bytes: &[u8],
        limits: &Limits,
    ) -> bool {
        match kind {
            HostManifestKind::PackageJson => {
                // Strict parse decides `parse_ok`; the tolerant parse still indexes every target
                // npm would accept (BOM, duplicate keys) so a strict failure never hides one.
                let strict =
                    package_json::extract_lifecycle_script_targets(folded_dir, bytes, limits);
                let tolerant =
                    package_json::extract_lifecycle_targets_tolerant(folded_dir, bytes, limits);
                let parse_ok = strict.is_ok() && tolerant.is_ok();
                if let Ok(targets) = strict {
                    for target in targets {
                        insert_ref(&mut self.lifecycle_script_targets, target, manifest);
                    }
                }
                if let Ok(extraction) = tolerant {
                    for target in extraction.targets {
                        insert_ref(&mut self.lifecycle_script_targets, target, manifest);
                    }
                    if extraction.opaque_root {
                        self.opaque_roots.insert(folded_dir.to_owned());
                    }
                }
                parse_ok
            }
            HostManifestKind::CargoToml => {
                let state =
                    match cargo_manifest::extract_custom_build_path(folded_dir, bytes, limits) {
                        Ok(Some(target)) => {
                            insert_ref(&mut self.custom_build_targets, target.clone(), manifest);
                            CargoBuildState::Custom(target)
                        }
                        Ok(None) if cargo_build_disabled(bytes) => CargoBuildState::Disabled,
                        Ok(None) => CargoBuildState::DefaultBuildRs,
                        Err(_) => CargoBuildState::Unparseable,
                    };
                let parse_ok = state != CargoBuildState::Unparseable;
                self.record_cargo_state(folded_dir.to_owned(), state);
                parse_ok
            }
        }
    }

    /// Returns every manifest whose lifecycle scripts reference `fold_key` exactly, as an
    /// extensionless stem (`<target>.<ext>`), or as a directory (`<target>/...`).
    fn lifecycle_refs(&self, fold_key: &str) -> BTreeSet<&str> {
        let mut refs: BTreeSet<&str> = BTreeSet::new();
        let mut add = |target: &str| {
            if let Some(manifests) = self.lifecycle_script_targets.get(target) {
                refs.extend(manifests.iter().map(String::as_str));
            }
        };
        add(fold_key);
        for (i, b) in fold_key.bytes().enumerate() {
            if i > 0 && (b == b'.' || b == b'/') {
                add(&fold_key[..i]);
            }
        }
        refs
    }

    /// Returns `true` if the `build.rs` analyzer must run on `rel_path`: it is a custom Cargo
    /// build target, or it is named `build.rs` and sits next to a (host or in-delta)
    /// `Cargo.toml` that neither disables nor redirects the build script (unparseable sibling
    /// manifests count conservatively as running it).
    #[must_use]
    pub fn build_rs_applies(&self, rel_path: &RelPath) -> bool {
        let key = rel_path.fold_key();
        if self.custom_build_targets.contains_key(key) {
            return true;
        }
        if rel_path.folded_file_name() != BUILD_RS {
            return false;
        }
        let dir = key.rsplit_once('/').map_or("", |(parent, _)| parent);
        self.cargo_package_roots
            .get(dir)
            .is_some_and(CargoBuildState::runs_default_build_rs)
    }

    /// Returns host-indirection findings for an operation on `rel_path`, plus whether the path is
    /// a custom Cargo build script target.
    ///
    /// - Lifecycle/custom-build/opaque findings are emitted for content-affecting operations
    ///   (`UpsertFile`, `Rename` destination, `ModeChange`, and link/special entries).
    /// - Beneath an unreadable/unparseable manifest, **every** content operation and `Delete`
    ///   (except on the broken manifest itself) receives `PS-IND-UNPARSEABLE-MANIFEST`.
    /// - Directory operations never yield findings and only report the custom-build flag.
    #[must_use]
    pub fn indirection_findings(
        &self,
        rel_path: &RelPath,
        op_kind: OpKind,
    ) -> (Vec<Finding>, bool) {
        let key = rel_path.fold_key();
        let display = escape_raw_bytes(rel_path.as_str().as_bytes());
        let is_custom_build_target = self.custom_build_targets.contains_key(key);
        let content_op = matches!(
            op_kind,
            OpKind::UpsertFile
                | OpKind::Rename
                | OpKind::ModeChange
                | OpKind::Symlink
                | OpKind::Gitlink
                | OpKind::Special
        );
        let mut findings = Vec::new();
        if content_op {
            let lifecycle = self.lifecycle_refs(key);
            if !lifecycle.is_empty() {
                findings.push(Finding::new(
                    RULE_IND_NPM_LIFECYCLE,
                    Tier::QuarantineHard,
                    Severity::High,
                    Verdict::Quarantine,
                    display.clone(),
                    format!(
                        "file is executed by an npm lifecycle script declared in {} (runs on npm install)",
                        refs_text(lifecycle.iter().copied())
                    ),
                ));
            }
            if let Some(refs) = self.custom_build_targets.get(key) {
                findings.push(Finding::new(
                    RULE_IND_CARGO_BUILD,
                    Tier::QuarantineHard,
                    Severity::High,
                    Verdict::Quarantine,
                    display.clone(),
                    format!(
                        "file is the custom Cargo build script declared in {} (runs on cargo build)",
                        refs_text(refs.iter().map(String::as_str))
                    ),
                ));
            }
            if is_script_surface(rel_path)
                && self.opaque_roots.iter().any(|root| is_under(key, root))
            {
                findings.push(Finding::new(
                    RULE_IND_OPAQUE,
                    Tier::SemanticReview,
                    Severity::Medium,
                    Verdict::SemanticReview,
                    display.clone(),
                    "script/build file sits beneath a package.json whose lifecycle scripts cannot \
                     be resolved statically; indirect execution on npm install cannot be ruled out",
                ));
            }
        }
        if (content_op || op_kind == OpKind::Delete)
            && self
                .unparseable_roots
                .iter()
                .any(|root| is_under(key, root) && !is_root_manifest(key, root))
        {
            findings.push(Finding::new(
                RULE_IND_UNPARSEABLE,
                Tier::SemanticReview,
                Severity::Medium,
                Verdict::SemanticReview,
                display,
                "file sits beneath a package manifest that could not be read or parsed; \
                 indirect execution cannot be ruled out",
            ));
        }
        (findings, is_custom_build_target)
    }
}

/// Dispatches `input` to the matching semantic analyzer by folded file name and always runs the
/// review-only analyzer (execution surfaces and executable-bit gains on any path).
///
/// `run_build_rs` enables the `build.rs` token analyzer; callers derive it from
/// [`HostRefIndex::build_rs_applies`] so only real Cargo build scripts (custom targets, or a
/// `build.rs` next to an enabling `Cargo.toml`) are analyzed.
#[must_use]
pub fn analyze_operation(input: &AnalyzerInput<'_>, run_build_rs: bool) -> AnalyzerOutput {
    let name = input.rel_path.folded_file_name();
    let mut out = match name {
        PACKAGE_JSON => package_json::analyze_package_json(input),
        "package-lock.json" | "npm-shrinkwrap.json" => package_json::analyze_package_lock(input),
        CARGO_TOML => cargo_manifest::analyze_cargo_toml(input),
        "cargo.lock" => cargo_manifest::analyze_cargo_lock(input),
        "pyproject.toml" => pyproject::analyze_pyproject_toml(input),
        _ => AnalyzerOutput::default(),
    };
    if run_build_rs {
        out.findings
            .extend(build_rs::analyze_build_rs(input).findings);
    }
    out.findings
        .extend(review_only::analyze_review_only(input).findings);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::error::GateError;
    use crate::types::{BaseFile, BaseMeta, DirEntryMeta, sha256_bytes};

    #[derive(Default)]
    struct Host {
        files: BTreeMap<String, Vec<u8>>,
        oversize: BTreeSet<String>,
        dirs: BTreeSet<String>,
    }

    impl BaseSnapshot for Host {
        fn lstat(&self, rel_path: &RelPath) -> Result<Option<BaseMeta>, GateError> {
            let p = rel_path.as_str();
            let kind = if self.dirs.contains(p) {
                BaseEntryKind::Dir
            } else {
                BaseEntryKind::File
            };
            Ok(
                (self.files.contains_key(p) || self.oversize.contains(p) || self.dirs.contains(p))
                    .then_some(BaseMeta {
                        kind,
                        mode: 0o644,
                        len: 0,
                        dev: 1,
                        ino: 1,
                        nlink: 1,
                    }),
            )
        }
        fn read_file_nofollow(
            &self,
            rel_path: &RelPath,
            max: u64,
        ) -> Result<Option<BaseFile>, GateError> {
            let p = rel_path.as_str();
            if self.oversize.contains(p) {
                return Err(GateError::LimitExceeded {
                    kind: crate::error::LimitKind::FileBytes,
                    limit: max,
                    observed: max + 1,
                });
            }
            Ok(self.files.get(p).map(|b| BaseFile {
                meta: BaseMeta {
                    kind: BaseEntryKind::File,
                    mode: 0o644,
                    len: b.len() as u64,
                    dev: 1,
                    ino: 1,
                    nlink: 1,
                },
                bytes: b.clone(),
                sha256: sha256_bytes(b),
            }))
        }
        fn read_link(&self, _: &RelPath) -> Result<Option<Vec<u8>>, GateError> {
            Ok(None)
        }
        fn list_dir(&self, _: &DirTarget) -> Result<Vec<DirEntryMeta>, GateError> {
            Ok(Vec::new())
        }
    }

    fn rel(s: &str) -> RelPath {
        RelPath::parse_str(s, &Limits::default()).unwrap()
    }

    fn ids(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.rule_id.as_str()).collect()
    }

    #[test]
    fn host_lifecycle_target_is_flagged_and_unreferenced_is_not() {
        let mut host = Host::default();
        host.files.insert(
            "package.json".into(),
            br#"{"scripts":{"postinstall":"node scripts/setup.js"}}"#.to_vec(),
        );
        let target = rel("scripts/setup.js");
        let other = rel("scripts/other.js");
        let idx = HostRefIndex::build(
            &[&target, &other],
            &BTreeMap::new(),
            &host,
            &Limits::default(),
        );
        assert_eq!(idx.manifests.len(), 1);
        assert!(idx.manifests[0].parse_ok);
        let (f, custom) = idx.indirection_findings(&target, OpKind::UpsertFile);
        assert_eq!(ids(&f), vec![RULE_IND_NPM_LIFECYCLE]);
        assert!(!custom);
        assert!(
            idx.indirection_findings(&other, OpKind::UpsertFile)
                .0
                .is_empty()
        );
        assert!(
            idx.indirection_findings(&target, OpKind::Delete)
                .0
                .is_empty()
        );
    }

    #[test]
    fn host_cargo_build_target_sets_flag() {
        let mut host = Host::default();
        host.files.insert(
            "crate/Cargo.toml".into(),
            b"[package]\nname = \"x\"\nversion = \"0.1.0\"\nbuild = \"scripts/gen.rs\"\n".to_vec(),
        );
        let target = rel("crate/scripts/gen.rs");
        let idx = HostRefIndex::build(&[&target], &BTreeMap::new(), &host, &Limits::default());
        let (f, custom) = idx.indirection_findings(&target, OpKind::UpsertFile);
        assert_eq!(ids(&f), vec![RULE_IND_CARGO_BUILD]);
        assert!(custom);
    }

    #[test]
    fn in_delta_manifest_targets_are_indexed_but_not_recorded() {
        let target = rel("scripts/setup.js");
        let manifest = rel("package.json");
        let mut delta = BTreeMap::new();
        delta.insert(
            "package.json".to_owned(),
            br#"{"scripts":{"preinstall":"sh ./scripts/setup.js"}}"#.to_vec(),
        );
        let idx = HostRefIndex::build(
            &[&target, &manifest],
            &delta,
            &Host::default(),
            &Limits::default(),
        );
        assert!(idx.manifests.is_empty());
        let (f, _) = idx.indirection_findings(&target, OpKind::UpsertFile);
        assert_eq!(ids(&f), vec![RULE_IND_NPM_LIFECYCLE]);
    }

    #[test]
    fn unparseable_and_unreadable_manifests_fall_back_conservatively() {
        let mut host = Host::default();
        host.files
            .insert("package.json".into(), b"{ broken".to_vec());
        host.oversize.insert("sub/Cargo.toml".into());
        let script = rel("scripts/setup.js");
        let sub = rel("sub/scripts/gen.rs");
        let doc = rel("README.md");
        let idx = HostRefIndex::build(
            &[&script, &sub, &doc],
            &BTreeMap::new(),
            &host,
            &Limits::default(),
        );
        assert_eq!(idx.manifests.len(), 2);
        assert!(idx.manifests.iter().all(|m| !m.parse_ok));
        let oversize = idx
            .manifests
            .iter()
            .find(|m| m.rel_path.as_str() == "sub/Cargo.toml")
            .unwrap();
        assert_eq!(oversize.sha256, [0u8; 32]);
        assert!(idx.unparseable_roots.contains(""));
        assert!(idx.unparseable_roots.contains("sub"));
        let (f, _) = idx.indirection_findings(&script, OpKind::UpsertFile);
        assert_eq!(ids(&f), vec![RULE_IND_UNPARSEABLE]);
        assert_eq!(f[0].verdict, Verdict::SemanticReview);
        assert!(
            !idx.indirection_findings(&sub, OpKind::UpsertFile)
                .0
                .is_empty()
        );
        // Every content op (not only script surfaces) falls back conservatively.
        assert_eq!(
            ids(&idx.indirection_findings(&doc, OpKind::UpsertFile).0),
            vec![RULE_IND_UNPARSEABLE]
        );
        assert_eq!(
            idx.cargo_package_roots.get("sub"),
            Some(&CargoBuildState::Unparseable)
        );
    }

    #[test]
    fn unparseable_root_flags_every_content_op_and_delete_but_not_manifest_itself() {
        let mut host = Host::default();
        host.files
            .insert("pkg/package.json".into(), b"{ broken".to_vec());
        let paths = [
            rel("pkg/README.md"),
            rel("pkg/src/data.json"),
            rel("pkg/package.json"),
            rel("other/a.js"),
        ];
        let refs: Vec<&RelPath> = paths.iter().collect();
        let idx = HostRefIndex::build(&refs, &BTreeMap::new(), &host, &Limits::default());
        assert!(idx.unparseable_roots.contains("pkg"));
        for kind in [
            OpKind::UpsertFile,
            OpKind::Rename,
            OpKind::ModeChange,
            OpKind::Delete,
        ] {
            for p in &paths[..2] {
                let (f, _) = idx.indirection_findings(p, kind);
                assert_eq!(ids(&f), vec![RULE_IND_UNPARSEABLE], "{p:?} {kind:?}");
                assert_eq!(f[0].verdict, Verdict::SemanticReview);
            }
            assert!(idx.indirection_findings(&paths[2], kind).0.is_empty());
            assert!(idx.indirection_findings(&paths[3], kind).0.is_empty());
        }
        assert!(
            idx.indirection_findings(&paths[0], OpKind::CreateDir)
                .0
                .is_empty()
        );
    }

    #[test]
    fn lifecycle_targets_match_extension_and_directory_resolution() {
        let mut host = Host::default();
        host.files.insert(
            "package.json".into(),
            br#"{"scripts":{"postinstall":"node scripts/setup","prepare":"node tools"}}"#.to_vec(),
        );
        let hits = [
            "scripts/setup.js",
            "scripts/setup.mjs",
            "scripts/setup.cjs",
            "scripts/setup.ts",
            "scripts/setup/index.js",
            "tools/index.js",
            "tools/deep/foo.js",
        ];
        let misses = ["scripts/setupx.js", "scripts/other.js", "toolsx/index.js"];
        let paths: Vec<RelPath> = hits.iter().chain(misses.iter()).map(|p| rel(p)).collect();
        let refs: Vec<&RelPath> = paths.iter().collect();
        let idx = HostRefIndex::build(&refs, &BTreeMap::new(), &host, &Limits::default());
        assert!(idx.manifests[0].parse_ok);
        for p in &paths[..hits.len()] {
            let (f, _) = idx.indirection_findings(p, OpKind::UpsertFile);
            assert_eq!(ids(&f), vec![RULE_IND_NPM_LIFECYCLE], "{p:?}");
        }
        for p in &paths[hits.len()..] {
            assert!(
                idx.indirection_findings(p, OpKind::UpsertFile).0.is_empty(),
                "{p:?}"
            );
        }
    }

    #[test]
    fn bom_or_duplicate_key_host_manifest_indexes_targets_and_falls_back() {
        let mut host = Host::default();
        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend_from_slice(br#"{"scripts":{"postinstall":"node scripts/setup.js"}}"#);
        host.files.insert("a/package.json".into(), bom);
        host.files.insert(
            "b/package.json".into(),
            br#"{"scripts":{"postinstall":"node scripts/x.js"},"scripts":{"test":"jest"}}"#
                .to_vec(),
        );
        let a = rel("a/scripts/setup.js");
        let a_doc = rel("a/README.md");
        let b = rel("b/scripts/x.js");
        let idx = HostRefIndex::build(
            &[&a, &a_doc, &b],
            &BTreeMap::new(),
            &host,
            &Limits::default(),
        );
        assert_eq!(idx.manifests.len(), 2);
        assert!(idx.manifests.iter().all(|m| !m.parse_ok));
        assert!(idx.unparseable_roots.contains("a"));
        assert!(idx.unparseable_roots.contains("b"));
        let (f, _) = idx.indirection_findings(&a, OpKind::UpsertFile);
        assert_eq!(ids(&f), vec![RULE_IND_NPM_LIFECYCLE, RULE_IND_UNPARSEABLE]);
        let (f, _) = idx.indirection_findings(&b, OpKind::UpsertFile);
        assert_eq!(ids(&f), vec![RULE_IND_NPM_LIFECYCLE, RULE_IND_UNPARSEABLE]);
        let (f, _) = idx.indirection_findings(&a_doc, OpKind::UpsertFile);
        assert_eq!(ids(&f), vec![RULE_IND_UNPARSEABLE]);
    }

    #[test]
    fn opaque_lifecycle_root_flags_script_surfaces_only() {
        let mut host = Host::default();
        host.files.insert(
            "package.json".into(),
            br#"{"scripts":{"postinstall":"node $INIT_CWD/scripts/setup.js"}}"#.to_vec(),
        );
        host.files.insert(
            "n/package.json".into(),
            br#"{"scripts":{"install":"make -C native"}}"#.to_vec(),
        );
        let script = rel("scripts/setup.js");
        let doc = rel("docs/guide.md");
        let native = rel("n/native/configure");
        let n_src = rel("n/native/addon.rs");
        let n_doc = rel("n/README.md");
        let idx = HostRefIndex::build(
            &[&script, &doc, &native, &n_src, &n_doc],
            &BTreeMap::new(),
            &host,
            &Limits::default(),
        );
        assert!(idx.manifests.iter().all(|m| m.parse_ok));
        assert!(idx.opaque_roots.contains(""), "{:?}", idx.opaque_roots);
        assert!(idx.opaque_roots.contains("n"), "{:?}", idx.opaque_roots);
        for p in [&script, &native, &n_src] {
            let (f, _) = idx.indirection_findings(p, OpKind::UpsertFile);
            assert!(ids(&f).contains(&RULE_IND_OPAQUE), "{p:?}: {:?}", ids(&f));
            assert!(
                f.iter()
                    .filter(|f| f.rule_id == RULE_IND_OPAQUE)
                    .all(|f| f.verdict == Verdict::SemanticReview)
            );
            assert!(idx.indirection_findings(p, OpKind::Delete).0.is_empty());
        }
        for p in [&doc, &n_doc] {
            assert!(idx.indirection_findings(p, OpKind::UpsertFile).0.is_empty());
        }
    }

    #[test]
    fn build_rs_routing_requires_enabling_sibling_cargo_toml() {
        let mut host = Host::default();
        host.files.insert(
            "Cargo.toml".into(),
            b"[package]\nname = \"x\"\nversion = \"0.1.0\"\n".to_vec(),
        );
        host.files.insert(
            "crates/off/Cargo.toml".into(),
            b"[package]\nname = \"off\"\nversion = \"0.1.0\"\nbuild = false\n".to_vec(),
        );
        host.files.insert(
            "crates/redir/Cargo.toml".into(),
            b"[package]\nname = \"r\"\nversion = \"0.1.0\"\nbuild = \"gen/main.rs\"\n".to_vec(),
        );
        host.files
            .insert("crates/broken/Cargo.toml".into(), b"[package\n".to_vec());
        let root = rel("build.rs");
        let src = rel("src/build.rs");
        let cli = rel("src/cli/build.rs");
        let off = rel("crates/off/build.rs");
        let redir = rel("crates/redir/build.rs");
        let redir_target = rel("crates/redir/gen/main.rs");
        let broken = rel("crates/broken/build.rs");
        let delta_crate = rel("crates/new/build.rs");
        let mut delta = BTreeMap::new();
        delta.insert(
            "crates/new/Cargo.toml".to_owned(),
            b"[package]\nname = \"n\"\nversion = \"0.1.0\"\n".to_vec(),
        );
        let idx = HostRefIndex::build(
            &[
                &root,
                &src,
                &cli,
                &off,
                &redir,
                &redir_target,
                &broken,
                &delta_crate,
            ],
            &delta,
            &host,
            &Limits::default(),
        );
        assert!(idx.build_rs_applies(&root));
        assert!(!idx.build_rs_applies(&src));
        assert!(!idx.build_rs_applies(&cli));
        assert!(!idx.build_rs_applies(&off));
        assert!(!idx.build_rs_applies(&redir));
        assert!(idx.build_rs_applies(&redir_target));
        assert!(idx.build_rs_applies(&broken));
        assert!(idx.build_rs_applies(&delta_crate));
        assert_eq!(
            idx.cargo_package_roots.get("crates/off"),
            Some(&CargoBuildState::Disabled)
        );
        assert_eq!(
            idx.cargo_package_roots.get("crates/redir"),
            Some(&CargoBuildState::Custom(
                "crates/redir/gen/main.rs".to_owned()
            ))
        );
    }

    #[test]
    fn absent_manifest_candidates_are_recorded_sorted_and_deduplicated() {
        let mut host = Host::default();
        host.files.insert(
            "Cargo.toml".into(),
            b"[package]\nname = \"x\"\nversion = \"0.1.0\"\n".to_vec(),
        );
        let a = rel("src/helper.js");
        let b = rel("src/util/x.js");
        let c = rel("src/helper2.js");
        let idx = HostRefIndex::build(&[&b, &a, &c], &BTreeMap::new(), &host, &Limits::default());
        let absent: Vec<&str> = idx
            .checked_absent_manifests
            .iter()
            .map(RelPath::as_str)
            .collect();
        assert_eq!(
            absent,
            vec![
                "package.json",
                "src/Cargo.toml",
                "src/package.json",
                "src/util/Cargo.toml",
                "src/util/package.json",
            ]
        );
        // Present manifests are recorded as manifests, never as absent candidates.
        assert_eq!(idx.manifests.len(), 1);
        assert_eq!(idx.manifests[0].rel_path.as_str(), "Cargo.toml");

        // Present-but-unreadable manifests are not absent either.
        let mut host = Host::default();
        host.oversize.insert("package.json".into());
        let idx = HostRefIndex::build(&[&a], &BTreeMap::new(), &host, &Limits::default());
        assert!(
            !idx.checked_absent_manifests
                .iter()
                .any(|p| p.as_str() == "package.json")
        );
        assert!(
            idx.checked_absent_manifests
                .iter()
                .any(|p| p.as_str() == "Cargo.toml")
        );
    }

    #[test]
    fn directory_shaped_manifest_candidates_are_recorded_for_revalidation() {
        let mut host = Host::default();
        host.dirs.insert("package.json".into());
        host.dirs.insert("sub/Cargo.toml".into());
        host.dirs.insert("sub/Cargo.toml".into());
        let a = rel("scripts/setup.js");
        let b = rel("sub/src/lib.rs");
        let idx = HostRefIndex::build(&[&a, &b], &BTreeMap::new(), &host, &Limits::default());
        let dirs: Vec<&str> = idx
            .checked_dir_manifests()
            .iter()
            .map(RelPath::as_str)
            .collect();
        assert_eq!(dirs, vec!["package.json", "sub/Cargo.toml"]);
        assert!(idx.manifests.is_empty());
        assert!(
            !idx.checked_absent_manifests
                .iter()
                .any(|p| p.as_str() == "package.json" || p.as_str() == "sub/Cargo.toml")
        );
        assert!(idx.unparseable_roots.is_empty());
        assert!(!idx.manifest_scan_capped());
        assert!(
            idx.indirection_findings(&a, OpKind::UpsertFile)
                .0
                .is_empty()
        );
    }

    #[test]
    fn manifest_candidate_cap_stops_indexing_and_flags_capped() {
        let limits = Limits {
            max_delta_ops: 2,
            max_scan_entries: 64,
            ..Limits::default()
        };
        assert_eq!(manifest_candidate_cap(&limits), 64);
        assert_eq!(manifest_candidate_cap(&Limits::default()), 10_000);
        let deep_a = rel(&(0..40)
            .map(|i| format!("a{i}"))
            .collect::<Vec<_>>()
            .join("/"));
        let deep_b = rel(&(0..40)
            .map(|i| format!("b{i}"))
            .collect::<Vec<_>>()
            .join("/"));
        let idx = HostRefIndex::build(
            &[&deep_a, &deep_b],
            &BTreeMap::new(),
            &Host::default(),
            &limits,
        );
        assert!(idx.manifest_scan_capped());
        assert!(
            idx.checked_absent_manifests.len() + idx.checked_dir_manifests.len()
                <= manifest_candidate_cap(&limits)
        );
        // Within budget: never capped.
        let shallow = rel("a/b/c.txt");
        let idx = HostRefIndex::build(&[&shallow], &BTreeMap::new(), &Host::default(), &limits);
        assert!(!idx.manifest_scan_capped());
        assert_eq!(idx.checked_absent_manifests.len(), 6);
    }

    #[test]
    fn script_surface_classification() {
        assert!(is_script_surface(&rel("a/b.mjs")));
        assert!(is_script_surface(&rel("scripts/gen.rs")));
        assert!(is_script_surface(&rel("tools/mybuild.rs")));
        assert!(is_script_surface(&rel("src/lib.rs")));
        assert!(is_script_surface(&rel("bin/run")));
        assert!(is_script_surface(&rel("tools/run")));
        assert!(is_script_surface(&rel("native/configure")));
        assert!(!is_script_surface(&rel("src/run")));
        assert!(!is_script_surface(&rel("README.md")));
        assert!(!is_script_surface(&rel("scripts/data.json")));
    }

    #[test]
    fn dispatcher_routes_and_always_runs_review_only() {
        let policy = Policy::default();
        let limits = Limits::default();
        let path = rel("build.rs");
        let post = b"fn main() { std::process::Command::new(\"sh\").status().ok(); }";
        let input = AnalyzerInput {
            rel_path: &path,
            pre_bytes: None,
            post_bytes: Some(post),
            old_mode: None,
            new_mode: Some(0o644),
            op_kind: OpKind::UpsertFile,
            policy: &policy,
            limits: &limits,
        };
        let out = analyze_operation(&input, true);
        assert!(
            out.findings
                .iter()
                .any(|f| f.rule_id.starts_with("PS-CARGO-"))
        );
        // Without an enabling sibling Cargo.toml the build.rs analyzer is not routed.
        let out = analyze_operation(&input, false);
        assert!(
            !out.findings
                .iter()
                .any(|f| f.rule_id.starts_with("PS-CARGO-"))
        );

        let mk = rel("Makefile");
        let input = AnalyzerInput {
            rel_path: &mk,
            post_bytes: Some(b"all:\n\techo hi\n"),
            ..input
        };
        let out = analyze_operation(&input, false);
        assert!(out.findings.iter().any(|f| f.rule_id == "PS-REV-BUILD"));

        let pkg = rel("package.json");
        let input = AnalyzerInput {
            rel_path: &pkg,
            pre_bytes: None,
            post_bytes: None,
            old_mode: Some(0o644),
            new_mode: Some(0o755),
            op_kind: OpKind::ModeChange,
            policy: &policy,
            limits: &limits,
        };
        let out = analyze_operation(&input, false);
        assert!(out.findings.iter().any(|f| f.rule_id == "PS-REV-EXEC-BIT"));
    }
}
