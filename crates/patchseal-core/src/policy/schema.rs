//! `.patchseal.toml` schema v1 definitions (manual serde, no `serde_derive`).

use crate::types::{HashWriter, Limits, RelPath};

/// Default allowed npm registry hosts for `package-lock.json` verification.
pub const DEFAULT_ALLOWED_NPM_HOSTS: &[&str] = &["registry.npmjs.org", "registry.yarnpkg.com"];

/// Default allowed Cargo registry sources for `Cargo.lock` verification.
pub const DEFAULT_ALLOWED_CARGO_SOURCES: &[&str] = &[
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
];

/// Security defaults configurable in `[defaults]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDefaults {
    /// Reject all symbolic links (`Verdict::Error`, must remain `true` in v0.1).
    pub reject_symlinks: bool,
    /// Quarantine new native binary files (ELF/PE/Mach-O magic, default: `true`).
    pub reject_binary_files: bool,
    /// Include excluded/gitignored build dirs (`node_modules`, `.venv`, `target`, default: `false`).
    pub include_gitignored: bool,
}

impl Default for PolicyDefaults {
    fn default() -> Self {
        Self {
            reject_symlinks: true,
            reject_binary_files: true,
            include_gitignored: false,
        }
    }
}

/// Lockfile registry allowlists configurable in `[lockfiles]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockfilePolicy {
    /// Allowed hostnames for `package-lock.json` `resolved` URLs.
    pub allowed_npm_hosts: Vec<String>,
    /// Allowed `source` strings in `Cargo.lock`.
    pub allowed_cargo_sources: Vec<String>,
}

impl Default for LockfilePolicy {
    fn default() -> Self {
        Self {
            allowed_npm_hosts: DEFAULT_ALLOWED_NPM_HOSTS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            allowed_cargo_sources: DEFAULT_ALLOWED_CARGO_SOURCES
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }
}

/// Additional glob-based rules configurable in `[rules]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleOverrides {
    /// Extra folded glob patterns always classified as `Tier::QuarantineHard`.
    pub extra_quarantine: Vec<String>,
    /// Folded glob patterns allowed to carry executable bits without triggering binary/exec warnings.
    pub allow_exec_paths: Vec<String>,
}

/// Pre-approved pin entry sourced exclusively from the trusted host `.patchseal.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyPin {
    /// Exact 32-byte `op_digest` approved by this host policy entry.
    pub op_digest: [u8; 32],
    /// Optional human audit note.
    pub reason: Option<String>,
}

/// Complete host policy governing [`crate::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Schema format version (must be `1`).
    pub schema_version: u32,
    /// Pre-allocation resource budgets (single source of truth).
    pub limits: Limits,
    /// Core security defaults.
    pub defaults: PolicyDefaults,
    /// Lockfile allowlists.
    pub lockfiles: LockfilePolicy,
    /// Additional glob-based rule overrides.
    pub rules: RuleOverrides,
    /// Host-trusted `op_digest` pins.
    pub approved_pins: Vec<PolicyPin>,
    /// Workspace-relative path of the active policy file (self-protected as `Tier::QuarantineHard`,
    /// in addition to unconditional protection of `.patchseal.toml` at any depth).
    pub active_policy_rel_path: Option<RelPath>,
    /// Raw SHA-256 digest of the loaded policy file bytes (`None` when using in-memory defaults
    /// with no on-disk policy file). Sealed into [`crate::ApplyPlan`] for live revalidation.
    pub policy_file_sha256: Option<[u8; 32]>,
    /// Canonical host path of an external `--policy` file outside the target workspace root
    /// (`None` when using an in-workspace policy or in-memory defaults). Sealed into
    /// [`crate::ApplyPlan`] for live revalidation under the apply lock.
    pub external_policy_path: Option<std::path::PathBuf>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            schema_version: 1,
            limits: Limits::default(),
            defaults: PolicyDefaults::default(),
            lockfiles: LockfilePolicy::default(),
            rules: RuleOverrides::default(),
            approved_pins: Vec::new(),
            active_policy_rel_path: RelPath::parse_str(".patchseal.toml", &Limits::default()).ok(),
            policy_file_sha256: None,
            external_policy_path: None,
        }
    }
}

impl Policy {
    /// Computes the canonical domain-separated SHA-256 digest of this policy dynamically so edits
    /// to policy fields can never leave a stale cached hash.
    #[must_use]
    pub fn policy_sha256(&self) -> [u8; 32] {
        let mut h = HashWriter::new(b"patchseal.policy.v1\0");
        h.write_u32(self.schema_version);
        h.write_u64(self.limits.max_scan_entries as u64);
        h.write_u64(self.limits.max_delta_ops as u64);
        h.write_u64(self.limits.max_file_bytes);
        h.write_u64(self.limits.max_total_delta_bytes);
        h.write_u64(self.limits.max_path_bytes as u64);
        h.write_u64(self.limits.max_component_bytes as u64);
        h.write_u64(self.limits.max_depth as u64);
        h.write_u64(self.limits.max_tar_stream_bytes);
        h.write_u64(self.limits.max_pax_bytes as u64);
        h.write_u64(self.limits.max_json_depth as u64);
        h.write_u64(self.limits.max_manifest_bytes as u64);
        h.write_u64(self.limits.max_token_depth as u64);
        h.write_u64(self.limits.max_report_findings as u64);
        h.write_bool(self.defaults.reject_symlinks);
        h.write_bool(self.defaults.reject_binary_files);
        h.write_bool(self.defaults.include_gitignored);
        h.write_u64(self.lockfiles.allowed_npm_hosts.len() as u64);
        for host in &self.lockfiles.allowed_npm_hosts {
            h.write_bytes(host.as_bytes());
        }
        h.write_u64(self.lockfiles.allowed_cargo_sources.len() as u64);
        for src in &self.lockfiles.allowed_cargo_sources {
            h.write_bytes(src.as_bytes());
        }
        h.write_u64(self.rules.extra_quarantine.len() as u64);
        for g in &self.rules.extra_quarantine {
            h.write_bytes(g.as_bytes());
        }
        h.write_u64(self.rules.allow_exec_paths.len() as u64);
        for g in &self.rules.allow_exec_paths {
            h.write_bytes(g.as_bytes());
        }
        h.write_u64(self.approved_pins.len() as u64);
        for pin in &self.approved_pins {
            h.write_fixed(&pin.op_digest);
        }
        h.write_opt_str(self.active_policy_rel_path.as_ref().map(RelPath::as_str));
        h.finish()
    }
}
