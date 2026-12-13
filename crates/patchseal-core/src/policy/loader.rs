//! Host-only `.patchseal.toml` loader and parser (`deny_unknown_fields`, BOM reject).
//!
//! The policy is parsed into a generic [`toml::Value`] tree (no `serde_derive`) and then
//! validated by hand: every table rejects unknown keys, every value is type-checked, and
//! security-relevant settings that v0.1 cannot honour (`defaults.reject_symlinks = false`)
//! are rejected fail-closed with [`GateError::PolicyParse`].

use std::path::Path;

use crate::error::{GateError, LimitKind, escape_raw_bytes};
use crate::fs_safe::SafeDir;
use crate::path::normalize::fold_path;
use crate::policy::schema::{LockfilePolicy, Policy, PolicyDefaults, PolicyPin, RuleOverrides};
use crate::types::{Limits, RelPath, decode_hex_32};

/// UTF-8 byte order mark, rejected at the start of a policy file.
const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// Only supported policy schema version.
const SUPPORTED_SCHEMA_VERSION: i64 = 1;

/// Allowed top-level keys.
const TOP_LEVEL_KEYS: &[&str] = &[
    "schema_version",
    "limits",
    "defaults",
    "lockfiles",
    "rules",
    "approved_pins",
];

/// Allowed `[defaults]` keys.
const DEFAULTS_KEYS: &[&str] = &[
    "reject_symlinks",
    "reject_binary_files",
    "include_gitignored",
];

/// Allowed `[limits]` keys (one per [`Limits`] field).
const LIMITS_KEYS: &[&str] = &[
    "max_scan_entries",
    "max_delta_ops",
    "max_file_bytes",
    "max_total_delta_bytes",
    "max_path_bytes",
    "max_component_bytes",
    "max_depth",
    "max_tar_stream_bytes",
    "max_pax_bytes",
    "max_json_depth",
    "max_manifest_bytes",
    "max_token_depth",
    "max_report_findings",
];

/// Allowed `[lockfiles]` keys.
const LOCKFILES_KEYS: &[&str] = &["allowed_npm_hosts", "allowed_cargo_sources"];

/// Allowed `[rules]` keys.
const RULES_KEYS: &[&str] = &["extra_quarantine", "allow_exec_paths"];

/// Allowed keys in each `[[approved_pins]]` entry.
const PIN_KEYS: &[&str] = &["op_digest", "reason"];

/// Loads a policy file safely from a trusted host workspace directory via [`SafeDir`].
///
/// The file is read with `O_NOFOLLOW` FD-relative traversal bounded by
/// `limits.max_manifest_bytes`. A missing file yields [`GateError::PolicyParse`]; symlinks and
/// special nodes are rejected by [`SafeDir::read_file_verified`]. The workspace-relative path
/// is recorded as [`Policy::active_policy_rel_path`] so the active policy is self-protected.
pub fn load_from_host(
    root: &SafeDir,
    rel_path: &RelPath,
    limits: &Limits,
) -> Result<Policy, GateError> {
    let max = limits.max_manifest_bytes as u64;
    let file = match root.read_file_verified(rel_path, max) {
        Ok(Some(file)) => file,
        Ok(None) => {
            return Err(GateError::PolicyParse(format!(
                "policy file '{}' not found",
                escape_raw_bytes(rel_path.as_str().as_bytes())
            )));
        }
        Err(GateError::LimitExceeded {
            kind: LimitKind::FileBytes,
            limit,
            observed,
        }) => {
            return Err(GateError::LimitExceeded {
                kind: LimitKind::ManifestBytes,
                limit,
                observed,
            });
        }
        Err(err) => return Err(err),
    };
    parse_policy_toml(&file.bytes, Some(rel_path.clone()), limits)
}

/// Loads a policy file from a trusted host filesystem path (e.g. CLI `--policy`).
///
/// On Unix the final path component is opened with
/// `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` (symlinks are rejected with
/// [`GateError::SymlinkTraversal`], FIFOs never block), the descriptor is verified to be a
/// regular file via `fstat`, its size is checked against `limits.max_manifest_bytes` before
/// allocation, and the read itself is bounded. Non-Unix platforms fail closed with
/// [`GateError::UnsupportedPlatformPrimitive`].
pub fn load_from_trusted_path(
    path: &Path,
    active_policy_rel_path: Option<RelPath>,
    limits: &Limits,
) -> Result<Policy, GateError> {
    let bytes = read_trusted_file(path, limits)?;
    let mut policy = parse_policy_toml(&bytes, active_policy_rel_path.clone(), limits)?;
    if active_policy_rel_path.is_none() {
        policy.external_policy_path =
            Some(std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()));
    }
    Ok(policy)
}

#[cfg(unix)]
fn read_trusted_file(path: &Path, limits: &Limits) -> Result<Vec<u8>, GateError> {
    use std::io::Read as _;

    let max = limits.max_manifest_bytes as u64;
    let shown = path.display();
    let fd = rustix::fs::openat(
        rustix::fs::CWD,
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::NOCTTY
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|err| {
        // Linux/macOS report `ELOOP` for `O_NOFOLLOW` on a symlink; FreeBSD reports `EMLINK`.
        if err == rustix::io::Errno::LOOP || err == rustix::io::Errno::MLINK {
            GateError::SymlinkTraversal(format!("policy file '{shown}' is a symlink"))
        } else if err == rustix::io::Errno::NOENT {
            GateError::PolicyParse(format!("policy file '{shown}' not found"))
        } else {
            GateError::io(
                format!("opening policy file '{shown}'"),
                std::io::Error::from(err),
            )
        }
    })?;

    let file = std::fs::File::from(fd);
    let meta = file
        .metadata()
        .map_err(|e| GateError::io(format!("fstat policy file '{shown}'"), e))?;
    if !meta.file_type().is_file() {
        return Err(GateError::PolicyParse(format!(
            "policy path '{shown}' is not a regular file"
        )));
    }
    let len = meta.len();
    Limits::check(LimitKind::ManifestBytes, len, max)?;
    let cap = usize::try_from(len).map_err(|_| GateError::LimitExceeded {
        kind: LimitKind::ManifestBytes,
        limit: max,
        observed: len,
    })?;
    let mut bytes = Vec::with_capacity(cap);
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| GateError::io(format!("reading policy file '{shown}'"), e))?;
    Limits::check(LimitKind::ManifestBytes, bytes.len() as u64, max)?;
    Ok(bytes)
}

#[cfg(not(unix))]
fn read_trusted_file(path: &Path, limits: &Limits) -> Result<Vec<u8>, GateError> {
    let _ = (path, limits);
    Err(GateError::UnsupportedPlatformPrimitive(
        "Unix O_NOFOLLOW policy reads are required in v0.1".to_owned(),
    ))
}

/// Parses raw TOML bytes into a validated [`Policy`] (rejecting UTF-8 BOM and unknown keys).
///
/// Validation rules:
/// - `bytes.len() <= limits.max_manifest_bytes` is enforced before parsing.
/// - A leading UTF-8 BOM and invalid UTF-8 are rejected.
/// - `schema_version = 1` is required.
/// - Unknown keys at any table level (including inside `[[approved_pins]]`) are rejected.
/// - `defaults.reject_symlinks = false` is rejected in v0.1.
/// - `[limits]` values must be positive integers representable in the target field type.
/// - `[lockfiles].allowed_npm_hosts` entries must be lowercase DNS hostnames.
/// - `[rules]` glob patterns must be relative and are stored folded via [`fold_path`].
/// - `[[approved_pins]].op_digest` must be a 64-character hex digest (duplicates rejected).
pub fn parse_policy_toml(
    bytes: &[u8],
    active_policy_rel_path: Option<RelPath>,
    limits: &Limits,
) -> Result<Policy, GateError> {
    Limits::check(
        LimitKind::ManifestBytes,
        bytes.len() as u64,
        limits.max_manifest_bytes as u64,
    )?;
    if bytes.starts_with(&UTF8_BOM) {
        return Err(perr("UTF-8 BOM is not allowed in policy file"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| perr("policy file is not valid UTF-8"))?;
    let value: toml::Value =
        toml::from_str(text).map_err(|e| GateError::PolicyParse(format!("invalid TOML: {e}")))?;
    let toml::Value::Table(root) = value else {
        return Err(perr("policy document must be a TOML table"));
    };
    check_keys(&root, TOP_LEVEL_KEYS, "")?;

    let schema_version = match root.get("schema_version") {
        None => return Err(perr("missing required key: schema_version")),
        Some(toml::Value::Integer(v)) if *v == SUPPORTED_SCHEMA_VERSION => 1u32,
        Some(toml::Value::Integer(v)) => {
            return Err(GateError::PolicyParse(format!(
                "unsupported schema_version {v} (expected {SUPPORTED_SCHEMA_VERSION})"
            )));
        }
        Some(_) => return Err(perr("schema_version must be an integer")),
    };

    let mut policy = Policy {
        schema_version,
        limits: Limits::default(),
        defaults: PolicyDefaults::default(),
        lockfiles: LockfilePolicy::default(),
        rules: RuleOverrides::default(),
        approved_pins: Vec::new(),
        active_policy_rel_path,
        policy_file_sha256: None,
        external_policy_path: None,
    };

    if let Some(v) = root.get("limits") {
        parse_limits(as_table(v, "limits")?, &mut policy.limits)?;
    }
    if let Some(v) = root.get("defaults") {
        parse_defaults(as_table(v, "defaults")?, &mut policy.defaults)?;
    }
    if let Some(v) = root.get("lockfiles") {
        parse_lockfiles(as_table(v, "lockfiles")?, &mut policy.lockfiles)?;
    }
    if let Some(v) = root.get("rules") {
        parse_rules(as_table(v, "rules")?, &mut policy.rules)?;
    }
    if let Some(v) = root.get("approved_pins") {
        policy.approved_pins = parse_pins(v)?;
    }
    policy.policy_file_sha256 = Some(crate::types::sha256_bytes(bytes));
    Ok(policy)
}

fn perr(msg: &str) -> GateError {
    GateError::PolicyParse(msg.to_owned())
}

/// Joins a table prefix and key for diagnostics, escaping untrusted key text.
fn key_path(prefix: &str, key: &str) -> String {
    let key = escape_raw_bytes(key.as_bytes());
    if prefix.is_empty() {
        key
    } else {
        format!("{prefix}.{key}")
    }
}

fn check_keys(table: &toml::Table, allowed: &[&str], prefix: &str) -> Result<(), GateError> {
    for key in table.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(GateError::PolicyParse(format!(
                "unknown policy key: {}",
                key_path(prefix, key)
            )));
        }
    }
    Ok(())
}

fn as_table<'a>(value: &'a toml::Value, name: &str) -> Result<&'a toml::Table, GateError> {
    match value {
        toml::Value::Table(t) => Ok(t),
        _ => Err(GateError::PolicyParse(format!("'{name}' must be a table"))),
    }
}

fn as_bool(value: &toml::Value, name: &str) -> Result<bool, GateError> {
    match value {
        toml::Value::Boolean(b) => Ok(*b),
        _ => Err(GateError::PolicyParse(format!(
            "'{name}' must be a boolean"
        ))),
    }
}

fn positive_u64(value: &toml::Value, name: &str) -> Result<u64, GateError> {
    match value {
        toml::Value::Integer(v) if *v > 0 => u64::try_from(*v)
            .map_err(|_| GateError::PolicyParse(format!("'{name}' is out of range"))),
        toml::Value::Integer(_) => Err(GateError::PolicyParse(format!(
            "'{name}' must be a positive integer (> 0)"
        ))),
        _ => Err(GateError::PolicyParse(format!(
            "'{name}' must be a positive integer"
        ))),
    }
}

fn positive_usize(value: &toml::Value, name: &str) -> Result<usize, GateError> {
    let v = positive_u64(value, name)?;
    usize::try_from(v).map_err(|_| GateError::PolicyParse(format!("'{name}' is out of range")))
}

fn string_array<'a>(value: &'a toml::Value, name: &str) -> Result<Vec<&'a str>, GateError> {
    let toml::Value::Array(items) = value else {
        return Err(GateError::PolicyParse(format!(
            "'{name}' must be an array of strings"
        )));
    };
    items
        .iter()
        .map(|item| match item {
            toml::Value::String(s) if !s.is_empty() => Ok(s.as_str()),
            toml::Value::String(_) => Err(GateError::PolicyParse(format!(
                "'{name}' must not contain empty strings"
            ))),
            _ => Err(GateError::PolicyParse(format!(
                "'{name}' must be an array of strings"
            ))),
        })
        .collect()
}

/// Upper safety cap for recursion-depth limits (`max_json_depth`, `max_token_depth`).
///
/// The JSON and token-tree walkers recurse once per nesting level; an unbounded host value could
/// overflow the stack, so larger values are rejected fail-closed.
const MAX_RECURSION_DEPTH_CAP: usize = 1024;

/// Parses a positive recursion-depth limit and enforces [`MAX_RECURSION_DEPTH_CAP`].
fn depth_limit(value: &toml::Value, name: &str) -> Result<usize, GateError> {
    let v = positive_usize(value, name)?;
    if v > MAX_RECURSION_DEPTH_CAP {
        return Err(GateError::PolicyParse(format!(
            "'{name}' must be <= {MAX_RECURSION_DEPTH_CAP} (got {v})"
        )));
    }
    Ok(v)
}

fn parse_limits(table: &toml::Table, limits: &mut Limits) -> Result<(), GateError> {
    check_keys(table, LIMITS_KEYS, "limits")?;
    for (key, value) in table {
        let name = key_path("limits", key);
        match key.as_str() {
            "max_scan_entries" => limits.max_scan_entries = positive_usize(value, &name)?,
            "max_delta_ops" => limits.max_delta_ops = positive_usize(value, &name)?,
            "max_file_bytes" => limits.max_file_bytes = positive_u64(value, &name)?,
            "max_total_delta_bytes" => limits.max_total_delta_bytes = positive_u64(value, &name)?,
            "max_path_bytes" => limits.max_path_bytes = positive_usize(value, &name)?,
            "max_component_bytes" => limits.max_component_bytes = positive_usize(value, &name)?,
            "max_depth" => limits.max_depth = positive_usize(value, &name)?,
            "max_tar_stream_bytes" => limits.max_tar_stream_bytes = positive_u64(value, &name)?,
            "max_pax_bytes" => limits.max_pax_bytes = positive_usize(value, &name)?,
            "max_json_depth" => limits.max_json_depth = depth_limit(value, &name)?,
            "max_manifest_bytes" => limits.max_manifest_bytes = positive_usize(value, &name)?,
            "max_token_depth" => limits.max_token_depth = depth_limit(value, &name)?,
            "max_report_findings" => limits.max_report_findings = positive_usize(value, &name)?,
            _ => {
                return Err(GateError::PolicyParse(format!(
                    "unknown policy key: {name}"
                )));
            }
        }
    }
    Ok(())
}

fn parse_defaults(table: &toml::Table, defaults: &mut PolicyDefaults) -> Result<(), GateError> {
    check_keys(table, DEFAULTS_KEYS, "defaults")?;
    if let Some(v) = table.get("reject_symlinks") {
        if !as_bool(v, "defaults.reject_symlinks")? {
            return Err(perr(
                "defaults.reject_symlinks = false is not supported in v0.1",
            ));
        }
        defaults.reject_symlinks = true;
    }
    if let Some(v) = table.get("reject_binary_files") {
        defaults.reject_binary_files = as_bool(v, "defaults.reject_binary_files")?;
    }
    if let Some(v) = table.get("include_gitignored") {
        defaults.include_gitignored = as_bool(v, "defaults.include_gitignored")?;
    }
    Ok(())
}

/// Returns `true` if `host` is a lowercase ASCII DNS hostname (labels `[a-z0-9-]{1,63}`,
/// no leading/trailing hyphen, total length `<= 253`).
fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn has_control_or_space(s: &str) -> bool {
    s.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn parse_lockfiles(table: &toml::Table, lockfiles: &mut LockfilePolicy) -> Result<(), GateError> {
    check_keys(table, LOCKFILES_KEYS, "lockfiles")?;
    if let Some(v) = table.get("allowed_npm_hosts") {
        let hosts = string_array(v, "lockfiles.allowed_npm_hosts")?;
        let mut out = Vec::with_capacity(hosts.len());
        for host in hosts {
            if !is_valid_hostname(host) {
                return Err(GateError::PolicyParse(format!(
                    "lockfiles.allowed_npm_hosts: invalid lowercase hostname '{}'",
                    escape_raw_bytes(host.as_bytes())
                )));
            }
            out.push(host.to_owned());
        }
        lockfiles.allowed_npm_hosts = out;
    }
    if let Some(v) = table.get("allowed_cargo_sources") {
        let sources = string_array(v, "lockfiles.allowed_cargo_sources")?;
        let mut out = Vec::with_capacity(sources.len());
        for src in sources {
            if has_control_or_space(src) {
                return Err(GateError::PolicyParse(format!(
                    "lockfiles.allowed_cargo_sources: invalid source '{}'",
                    escape_raw_bytes(src.as_bytes())
                )));
            }
            out.push(src.to_owned());
        }
        lockfiles.allowed_cargo_sources = out;
    }
    Ok(())
}

/// Validates a relative glob pattern and returns its folded form.
fn fold_glob(pattern: &str, name: &str) -> Result<String, GateError> {
    let invalid = |why: &str| {
        GateError::PolicyParse(format!(
            "{name}: invalid glob pattern '{}' ({why})",
            escape_raw_bytes(pattern.as_bytes())
        ))
    };
    if pattern.starts_with('/') {
        return Err(invalid("must be relative"));
    }
    if pattern.contains('\\') {
        return Err(invalid("backslash not allowed"));
    }
    if pattern.chars().any(char::is_control) {
        return Err(invalid("control character not allowed"));
    }
    if pattern
        .split('/')
        .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return Err(invalid("empty, '.' or '..' component"));
    }
    let folded = fold_path(pattern);
    if folded.split('/').any(str::is_empty) {
        return Err(invalid("component folds to empty"));
    }
    Ok(folded)
}

fn parse_rules(table: &toml::Table, rules: &mut RuleOverrides) -> Result<(), GateError> {
    check_keys(table, RULES_KEYS, "rules")?;
    if let Some(v) = table.get("extra_quarantine") {
        rules.extra_quarantine = string_array(v, "rules.extra_quarantine")?
            .into_iter()
            .map(|p| fold_glob(p, "rules.extra_quarantine"))
            .collect::<Result<_, _>>()?;
    }
    if let Some(v) = table.get("allow_exec_paths") {
        rules.allow_exec_paths = string_array(v, "rules.allow_exec_paths")?
            .into_iter()
            .map(|p| fold_glob(p, "rules.allow_exec_paths"))
            .collect::<Result<_, _>>()?;
    }
    Ok(())
}

fn parse_pins(value: &toml::Value) -> Result<Vec<PolicyPin>, GateError> {
    let toml::Value::Array(items) = value else {
        return Err(perr(
            "'approved_pins' must be an array of tables ([[approved_pins]])",
        ));
    };
    let mut pins: Vec<PolicyPin> = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let prefix = format!("approved_pins[{idx}]");
        let toml::Value::Table(table) = item else {
            return Err(GateError::PolicyParse(format!(
                "'{prefix}' must be a table"
            )));
        };
        check_keys(table, PIN_KEYS, &prefix)?;
        let op_digest = match table.get("op_digest") {
            None => {
                return Err(GateError::PolicyParse(format!(
                    "missing required key: {prefix}.op_digest"
                )));
            }
            Some(toml::Value::String(s)) => decode_hex_32(s).ok_or_else(|| {
                GateError::PolicyParse(format!(
                    "{prefix}.op_digest must be a 64-character hex digest"
                ))
            })?,
            Some(_) => {
                return Err(GateError::PolicyParse(format!(
                    "{prefix}.op_digest must be a string"
                )));
            }
        };
        let reason = match table.get("reason") {
            None => None,
            Some(toml::Value::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(GateError::PolicyParse(format!(
                    "{prefix}.reason must be a string"
                )));
            }
        };
        if pins.iter().any(|p| p.op_digest == op_digest) {
            return Err(GateError::PolicyParse(format!(
                "{prefix}.op_digest duplicates an earlier approved pin"
            )));
        }
        pins.push(PolicyPin { op_digest, reason });
    }
    Ok(pins)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn lim() -> Limits {
        Limits::default()
    }

    fn rel(s: &str) -> RelPath {
        RelPath::parse_str(s, &lim()).unwrap()
    }

    fn parse(s: &str) -> Result<Policy, GateError> {
        parse_policy_toml(s.as_bytes(), Some(rel(".patchseal.toml")), &lim())
    }

    fn parse_err(s: &str) -> String {
        match parse(s) {
            Err(GateError::PolicyParse(msg)) => msg,
            other => panic!("expected PolicyParse, got {other:?}"),
        }
    }

    const HEX_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HEX_B: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

    #[test]
    fn minimal_schema_v1_uses_defaults() {
        let src = "schema_version = 1\n";
        let p = parse(src).unwrap();
        let expected = Policy {
            active_policy_rel_path: Some(rel(".patchseal.toml")),
            policy_file_sha256: Some(crate::types::sha256_bytes(src.as_bytes())),
            ..Policy::default()
        };
        assert_eq!(p, expected);
    }

    #[test]
    fn full_valid_policy() {
        let src = format!(
            r#"
schema_version = 1

[limits]
max_file_bytes = 1048576
max_depth = 32
max_report_findings = 50

[defaults]
reject_symlinks = true
reject_binary_files = false
include_gitignored = true

[lockfiles]
allowed_npm_hosts = ["registry.npmjs.org", "npm.internal-1.example"]
allowed_cargo_sources = ["sparse+https://index.crates.io/"]

[rules]
extra_quarantine = ["Deploy/PROD/**"]
allow_exec_paths = ["scripts/*.sh"]

[[approved_pins]]
op_digest = "{HEX_A}"
reason = "reviewed"

[[approved_pins]]
op_digest = "{HEX_B}"
"#
        );
        let p = parse(&src).unwrap();
        assert_eq!(p.schema_version, 1);
        assert_eq!(p.limits.max_file_bytes, 1_048_576);
        assert_eq!(p.limits.max_depth, 32);
        assert_eq!(p.limits.max_report_findings, 50);
        assert_eq!(p.limits.max_delta_ops, Limits::default().max_delta_ops);
        assert!(p.defaults.reject_symlinks);
        assert!(!p.defaults.reject_binary_files);
        assert!(p.defaults.include_gitignored);
        assert_eq!(
            p.lockfiles.allowed_npm_hosts,
            vec!["registry.npmjs.org", "npm.internal-1.example"]
        );
        assert_eq!(
            p.lockfiles.allowed_cargo_sources,
            vec!["sparse+https://index.crates.io/"]
        );
        assert_eq!(p.rules.extra_quarantine, vec!["deploy/prod/**"]);
        assert_eq!(p.rules.allow_exec_paths, vec!["scripts/*.sh"]);
        assert_eq!(p.approved_pins.len(), 2);
        assert_eq!(p.approved_pins[0].op_digest, [0xaa; 32]);
        assert_eq!(p.approved_pins[0].reason.as_deref(), Some("reviewed"));
        assert_eq!(p.approved_pins[1].op_digest, [0xbb; 32]);
        assert_eq!(p.approved_pins[1].reason, None);
        assert_eq!(p.active_policy_rel_path, Some(rel(".patchseal.toml")));
    }

    #[test]
    fn active_policy_rel_path_is_preserved() {
        let p =
            parse_policy_toml(b"schema_version = 1", Some(rel("cfg/gate.toml")), &lim()).unwrap();
        assert_eq!(p.active_policy_rel_path, Some(rel("cfg/gate.toml")));
        let p = parse_policy_toml(b"schema_version = 1", None, &lim()).unwrap();
        assert_eq!(p.active_policy_rel_path, None);
    }

    #[test]
    fn all_limit_keys_are_accepted() {
        let mut src = String::from("schema_version = 1\n[limits]\n");
        for (i, key) in LIMITS_KEYS.iter().enumerate() {
            src.push_str(&format!("{key} = {}\n", i + 1));
        }
        let p = parse(&src).unwrap();
        assert_eq!(p.limits.max_scan_entries, 1);
        assert_eq!(p.limits.max_report_findings, 13);
    }

    #[test]
    fn rejects_recursion_depth_limits_above_safety_cap() {
        for key in ["max_token_depth", "max_json_depth"] {
            let msg = parse_err(&format!("schema_version = 1\n[limits]\n{key} = 100000\n"));
            assert!(msg.contains(&format!("limits.{key}")), "{msg}");
            assert!(msg.contains("<= 1024"), "{msg}");
            let msg = parse_err(&format!("schema_version = 1\n[limits]\n{key} = 1025\n"));
            assert!(msg.contains("<= 1024"), "{msg}");
            let p = parse(&format!("schema_version = 1\n[limits]\n{key} = 1024\n")).unwrap();
            let got = if key == "max_token_depth" {
                p.limits.max_token_depth
            } else {
                p.limits.max_json_depth
            };
            assert_eq!(got, 1024);
        }
    }

    #[test]
    fn rejects_bom() {
        let mut bytes = UTF8_BOM.to_vec();
        bytes.extend_from_slice(b"schema_version = 1\n");
        match parse_policy_toml(&bytes, None, &lim()) {
            Err(GateError::PolicyParse(msg)) => {
                assert_eq!(msg, "UTF-8 BOM is not allowed in policy file");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn rejects_invalid_utf8_and_invalid_toml() {
        assert!(matches!(
            parse_policy_toml(b"schema_version = 1\n# \xff\n", None, &lim()),
            Err(GateError::PolicyParse(_))
        ));
        assert!(parse_err("schema_version = = 1").contains("invalid TOML"));
        assert!(parse_err("schema_version = 1\nschema_version = 1").contains("invalid TOML"));
    }

    #[test]
    fn rejects_unknown_top_level_key() {
        let msg = parse_err("schema_version = 1\nextra = true\n");
        assert_eq!(msg, "unknown policy key: extra");
    }

    #[test]
    fn rejects_unknown_nested_keys() {
        assert_eq!(
            parse_err("schema_version = 1\n[defaults]\nreject_binary_patches = true\n"),
            "unknown policy key: defaults.reject_binary_patches"
        );
        assert_eq!(
            parse_err("schema_version = 1\n[limits]\nmax_patch_bytes = 5\n"),
            "unknown policy key: limits.max_patch_bytes"
        );
        assert_eq!(
            parse_err("schema_version = 1\n[lockfiles]\nallowed_hosts = []\n"),
            "unknown policy key: lockfiles.allowed_hosts"
        );
        assert_eq!(
            parse_err("schema_version = 1\n[rules]\nallow = []\n"),
            "unknown policy key: rules.allow"
        );
        assert!(
            parse_err("schema_version = 1\n[defaults.sub]\nx = 1\n")
                .starts_with("unknown policy key: defaults.sub")
        );
    }

    #[test]
    fn rejects_unknown_pin_key() {
        let src = format!(
            "schema_version = 1\n[[approved_pins]]\nop_digest = \"{HEX_A}\"\npath = \"x\"\n"
        );
        assert_eq!(parse_err(&src), "unknown policy key: approved_pins[0].path");
    }

    #[test]
    fn requires_schema_version_one() {
        assert!(parse_err("").contains("schema_version"));
        assert!(parse_err("[defaults]\nreject_symlinks = true\n").contains("schema_version"));
        assert!(parse_err("schema_version = 2\n").contains("unsupported schema_version 2"));
        assert!(parse_err("schema_version = 0\n").contains("unsupported"));
        assert!(parse_err("schema_version = \"1\"\n").contains("integer"));
    }

    #[test]
    fn rejects_reject_symlinks_false() {
        assert_eq!(
            parse_err("schema_version = 1\n[defaults]\nreject_symlinks = false\n"),
            "defaults.reject_symlinks = false is not supported in v0.1"
        );
    }

    #[test]
    fn rejects_wrong_types() {
        assert!(parse_err("schema_version = 1\ndefaults = 3\n").contains("table"));
        assert!(
            parse_err("schema_version = 1\n[defaults]\nreject_binary_files = \"yes\"\n")
                .contains("boolean")
        );
        assert!(parse_err("schema_version = 1\n[limits]\nmax_depth = 0\n").contains("positive"));
        assert!(parse_err("schema_version = 1\n[limits]\nmax_depth = -4\n").contains("positive"));
        assert!(parse_err("schema_version = 1\n[limits]\nmax_depth = 1.5\n").contains("positive"));
        assert!(
            parse_err("schema_version = 1\n[rules]\nextra_quarantine = \"a/**\"\n")
                .contains("array")
        );
        assert!(
            parse_err("schema_version = 1\n[rules]\nextra_quarantine = [1]\n").contains("array")
        );
        assert!(
            parse_err("schema_version = 1\n[approved_pins]\nop_digest = \"x\"\n")
                .contains("array of tables")
        );
    }

    #[test]
    fn rejects_invalid_hosts_sources_and_globs() {
        for bad in [
            "Registry.npmjs.org",
            "",
            "-a.org",
            "a..b",
            "a b",
            "host:8080",
        ] {
            let src = format!("schema_version = 1\n[lockfiles]\nallowed_npm_hosts = [\"{bad}\"]\n");
            assert!(parse(&src).is_err(), "{bad}");
        }
        assert!(
            parse("schema_version = 1\n[lockfiles]\nallowed_cargo_sources = [\"a b\"]\n").is_err()
        );
        for bad in ["/abs/**", "a/../b", "a//b", "a\\\\b", "./a", ""] {
            let src = format!("schema_version = 1\n[rules]\nextra_quarantine = [\"{bad}\"]\n");
            assert!(parse(&src).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_invalid_hex_pins() {
        for bad in ["abc", &HEX_A[..63], &format!("{}g", &HEX_A[..63])] {
            let src = format!("schema_version = 1\n[[approved_pins]]\nop_digest = \"{bad}\"\n");
            assert!(parse_err(&src).contains("64-character hex"), "{bad}");
        }
        assert!(
            parse_err("schema_version = 1\n[[approved_pins]]\nreason = \"x\"\n")
                .contains("missing required key: approved_pins[0].op_digest")
        );
        let dup = format!(
            "schema_version = 1\n[[approved_pins]]\nop_digest = \"{HEX_A}\"\n[[approved_pins]]\nop_digest = \"{}\"\n",
            HEX_A.to_uppercase()
        );
        assert!(parse_err(&dup).contains("duplicates"));
    }

    #[test]
    fn rejects_oversized_manifest_before_parsing() {
        let limits = Limits {
            max_manifest_bytes: 8,
            ..Limits::default()
        };
        // Invalid TOML that would fail parsing: the limit must fire first.
        match parse_policy_toml(b"this is way too long ===", None, &limits) {
            Err(GateError::LimitExceeded {
                kind: LimitKind::ManifestBytes,
                limit: 8,
                observed: 24,
            }) => {}
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[cfg(unix)]
    mod fs {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        use super::*;

        #[test]
        fn load_from_host_reads_and_records_path() {
            let td = tempfile::TempDir::new().unwrap();
            std::fs::create_dir(td.path().join("cfg")).unwrap();
            std::fs::write(
                td.path().join("cfg/gate.toml"),
                b"schema_version = 1\n[defaults]\ninclude_gitignored = true\n",
            )
            .unwrap();
            let root = SafeDir::open_root(td.path()).unwrap();
            let p = load_from_host(&root, &rel("cfg/gate.toml"), &lim()).unwrap();
            assert!(p.defaults.include_gitignored);
            assert_eq!(p.active_policy_rel_path, Some(rel("cfg/gate.toml")));
        }

        #[test]
        fn load_from_host_missing_symlink_and_oversized() {
            let td = tempfile::TempDir::new().unwrap();
            std::fs::write(td.path().join("real.toml"), b"schema_version = 1\n").unwrap();
            symlink("real.toml", td.path().join(".patchseal.toml")).unwrap();
            let root = SafeDir::open_root(td.path()).unwrap();

            match load_from_host(&root, &rel("missing.toml"), &lim()) {
                Err(GateError::PolicyParse(msg)) => assert!(msg.contains("not found"), "{msg}"),
                other => panic!("unexpected: {other:?}"),
            }
            assert!(matches!(
                load_from_host(&root, &rel(".patchseal.toml"), &lim()),
                Err(GateError::SymlinkTraversal(_))
            ));
            let small = Limits {
                max_manifest_bytes: 4,
                ..Limits::default()
            };
            assert!(matches!(
                load_from_host(&root, &rel("real.toml"), &small),
                Err(GateError::LimitExceeded {
                    kind: LimitKind::ManifestBytes,
                    ..
                })
            ));
        }

        #[test]
        fn load_from_host_rejects_fifo() {
            let td = tempfile::TempDir::new().unwrap();
            let fifo = td.path().join("fifo.toml");
            let status = Command::new("mkfifo").arg(&fifo).status().unwrap();
            assert!(status.success());
            let root = SafeDir::open_root(td.path()).unwrap();
            assert!(load_from_host(&root, &rel("fifo.toml"), &lim()).is_err());
        }

        #[test]
        fn load_from_trusted_path_ok_and_rejections() {
            let td = tempfile::TempDir::new().unwrap();
            let real = td.path().join("policy.toml");
            std::fs::write(
                &real,
                format!("schema_version = 1\n[[approved_pins]]\nop_digest = \"{HEX_A}\"\n"),
            )
            .unwrap();
            let p = load_from_trusted_path(&real, Some(rel(".patchseal.toml")), &lim()).unwrap();
            assert_eq!(p.approved_pins.len(), 1);
            assert_eq!(p.active_policy_rel_path, Some(rel(".patchseal.toml")));

            // Symlink as final component.
            let link = td.path().join("link.toml");
            symlink(&real, &link).unwrap();
            assert!(matches!(
                load_from_trusted_path(&link, None, &lim()),
                Err(GateError::SymlinkTraversal(_))
            ));

            // FIFO must not block and must be rejected as a non-regular file.
            let fifo = td.path().join("fifo.toml");
            assert!(
                Command::new("mkfifo")
                    .arg(&fifo)
                    .status()
                    .unwrap()
                    .success()
            );
            match load_from_trusted_path(&fifo, None, &lim()) {
                Err(GateError::PolicyParse(msg)) => {
                    assert!(msg.contains("not a regular file"), "{msg}");
                }
                other => panic!("unexpected: {other:?}"),
            }

            // Directory.
            assert!(load_from_trusted_path(td.path(), None, &lim()).is_err());

            // Missing.
            assert!(matches!(
                load_from_trusted_path(&td.path().join("nope.toml"), None, &lim()),
                Err(GateError::PolicyParse(_))
            ));

            // Oversized.
            let small = Limits {
                max_manifest_bytes: 10,
                ..Limits::default()
            };
            assert!(matches!(
                load_from_trusted_path(&real, None, &small),
                Err(GateError::LimitExceeded {
                    kind: LimitKind::ManifestBytes,
                    ..
                })
            ));

            // BOM via file path.
            let bom = td.path().join("bom.toml");
            std::fs::write(&bom, b"\xEF\xBB\xBFschema_version = 1\n").unwrap();
            assert!(matches!(
                load_from_trusted_path(&bom, None, &lim()),
                Err(GateError::PolicyParse(_))
            ));
        }
    }
}
