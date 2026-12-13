//! Host-only `.patchseal.toml` policy schema, loader, and 4-tier classification rules.

pub mod loader;
pub mod schema;
pub mod tiers;

pub use loader::{load_from_host, load_from_trusted_path, parse_policy_toml};
pub use schema::{LockfilePolicy, Policy, PolicyDefaults, PolicyPin, RuleOverrides};
