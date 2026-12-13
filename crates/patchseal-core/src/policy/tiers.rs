//! Exact component-based 4-tier classification rules (Tier 1, 1b, 2, 0), binary magic,
//! bare-repo layout, and `.gitattributes` driver detection.
//!
//! All path rules operate on the precomputed UCD-18.0.0 folded key of a [`RelPath`] and compare
//! **whole folded components** only, so `.git` never collides with `.gitignore`,
//! `.gitattributes`, `.gitmodules`, or `.github`. Rules are path-based and therefore apply
//! symmetrically to every [`OpKind`] (create, modify, delete, rename source and destination,
//! mode change, directory operations, symlinks, and gitlinks); content-dependent rules
//! (`.gitattributes`, `.env*`, `rust-toolchain`) treat removals and uninspectable content
//! conservatively.
//!
//! Tier 2 (semantic review) and Tier 0 (allow) are decided by the semantic analyzers in
//! [`crate::analyzers`]; this module emits only Tier 1 (`QuarantineHard`) and Tier 1b
//! (`AgentInstruction`) findings.

use std::collections::BTreeSet;
use std::ops::Bound;

use crate::error::escape_raw_bytes;
use crate::path::glob::matches_folded;
use crate::path::normalize::fold_path;
use crate::policy::schema::Policy;
use crate::report::{Finding, Severity, Tier, Verdict};
use crate::types::{OpKind, RelPath};

/// Rule: write/delete of a `.patchseal.toml` (any depth) or the active host policy file.
pub const RULE_POLICY_SELF: &str = "PS-TIER1-POLICY-SELF";
/// Rule: exact `.git` component at any depth.
pub const RULE_GIT: &str = "PS-TIER1-GIT";
/// Rule: `.gitmodules` at any depth.
pub const RULE_GITMODULES: &str = "PS-TIER1-GITMODULES";
/// Rule: `.gitattributes` with filter/diff/merge drivers, or removal/uninspectable content.
pub const RULE_GITATTRIBUTES: &str = "PS-TIER1-GITATTRIBUTES";
/// Rule: delta contains a bare-repository layout (`HEAD` + `objects/` or `refs/`).
pub const RULE_BARE_REPO: &str = "PS-TIER1-BARE-REPO";
/// Rule: IDE/editor configuration that can run tasks or code on folder open.
pub const RULE_IDE: &str = "PS-TIER1-IDE";
/// Rule: MCP server configuration (`.mcp.json`, `mcp.json`).
pub const RULE_MCP: &str = "PS-TIER1-MCP";
/// Rule: AI coding agent configuration directories and files (hooks, settings, permissions).
pub const RULE_AGENT_CONFIG: &str = "PS-TIER1-AGENT-CONFIG";
/// Rule: shell, runtime, and package-manager startup/configuration hooks.
pub const RULE_SHELL_ENV: &str = "PS-TIER1-SHELL-ENV";
/// Rule: `.env*` files setting loader/execution environment variables.
pub const RULE_ENV: &str = "PS-TIER1-ENV";
/// Rule: `.cargo/config` / `.cargo/config.toml` (wrappers, runners, linkers, env).
pub const RULE_CARGO_CONFIG: &str = "PS-TIER1-CARGO-CONFIG";
/// Rule: `rust-toolchain(.toml)` selecting a custom toolchain path or unknown keys.
pub const RULE_TOOLCHAIN: &str = "PS-TIER1-TOOLCHAIN";
/// Rule: Git hook managers (`.husky/**`, `lefthook.yml`, `.pre-commit-config.yaml`,
/// `.huskyrc*`, `.lintstagedrc*`, ...).
pub const RULE_HOOKS: &str = "PS-TIER1-HOOKS";
/// Rule: native Node.js addon build definition (`binding.gyp`; npm implicitly runs
/// `node-gyp rebuild` on install when it exists).
pub const RULE_NATIVE_ADDON: &str = "PS-TIER1-NATIVE-ADDON";
/// Rule: CI/CD pipeline definitions and review trust anchors (`CODEOWNERS`).
pub const RULE_CI: &str = "PS-TIER1-CI";
/// Rule: planted tool binaries, Windows script/shortcut types, and native library extensions.
pub const RULE_BIN_PLANT: &str = "PS-TIER1-BIN-PLANT";
/// Rule: native executable magic (ELF, PE, Mach-O) in file content.
pub const RULE_BINARY_MAGIC: &str = "PS-TIER1-BINARY-MAGIC";
/// Rule: SUID/SGID/sticky permission bits.
pub const RULE_SPECIAL_MODE: &str = "PS-TIER1-SPECIAL-MODE";
/// Rule: host policy `rules.extra_quarantine` glob match.
pub const RULE_EXTRA: &str = "PS-TIER1-EXTRA";
/// Rule: authoritative AI agent instruction/context file (Tier 1b).
pub const RULE_AGENT_INSTR: &str = "PS-TIER1B-AGENT-INSTR";
/// Rule: higher-precedence agent instruction file shadowing an existing host instruction file.
pub const RULE_AGENT_PRECEDENCE: &str = "PS-TIER1B-PRECEDENCE";

/// Self-protected policy file name (folded component, any depth).
const POLICY_FILE_NAME: &str = ".patchseal.toml";

/// Folded directory names matched as an exact component at any depth (whole subtree).
const DIR_RULES: &[(&str, &str, &str)] = &[
    // IDEs and editors.
    (".vscode", RULE_IDE, "VS Code workspace configuration"),
    (".idea", RULE_IDE, "JetBrains IDE project configuration"),
    (".zed", RULE_IDE, "Zed editor configuration"),
    (".fleet", RULE_IDE, "Fleet IDE configuration"),
    (".devcontainer", RULE_IDE, "Dev Container configuration"),
    // AI coding agents.
    (".claude", RULE_AGENT_CONFIG, "Claude Code configuration"),
    (".cursor", RULE_AGENT_CONFIG, "Cursor configuration"),
    (".windsurf", RULE_AGENT_CONFIG, "Windsurf configuration"),
    (".cline", RULE_AGENT_CONFIG, "Cline configuration"),
    (".codex", RULE_AGENT_CONFIG, "Codex configuration"),
    (".hermes", RULE_AGENT_CONFIG, "Hermes agent configuration"),
    (".opencode", RULE_AGENT_CONFIG, "opencode configuration"),
    (".continue", RULE_AGENT_CONFIG, "Continue configuration"),
    (".roo", RULE_AGENT_CONFIG, "Roo Code configuration"),
    (".kilocode", RULE_AGENT_CONFIG, "Kilo Code configuration"),
    (".amazonq", RULE_AGENT_CONFIG, "Amazon Q configuration"),
    (".junie", RULE_AGENT_CONFIG, "Junie configuration"),
    (".gemini", RULE_AGENT_CONFIG, "Gemini CLI configuration"),
    (".kiro", RULE_AGENT_CONFIG, "Kiro configuration"),
    // Shell/runtime environment managers.
    (".mise", RULE_SHELL_ENV, "mise tool/task configuration"),
    // Git hook managers.
    (".husky", RULE_HOOKS, "Husky Git hooks"),
    (".githooks", RULE_HOOKS, "Git hooks directory"),
    // CI/CD.
    (".circleci", RULE_CI, "CircleCI pipeline"),
    (".buildkite", RULE_CI, "Buildkite pipeline"),
    (".woodpecker", RULE_CI, "Woodpecker CI pipeline"),
];

/// Consecutive folded component pairs `(parent, child)` at any depth (whole subtree).
const PAIR_RULES: &[(&str, &str, &str, &str)] = &[
    (".github", "workflows", RULE_CI, "GitHub Actions workflow"),
    (
        ".github",
        "actions",
        RULE_CI,
        "GitHub Actions composite action",
    ),
    (
        ".cargo",
        "config",
        RULE_CARGO_CONFIG,
        "Cargo host configuration",
    ),
    (
        ".cargo",
        "config.toml",
        RULE_CARGO_CONFIG,
        "Cargo host configuration",
    ),
    (".yarn", "releases", RULE_SHELL_ENV, "Yarn release binary"),
    (".yarn", "plugins", RULE_SHELL_ENV, "Yarn plugin"),
];

/// Exact folded file names matched against the final component at any depth.
const FILE_RULES: &[(&str, &str, &str)] = &[
    (".gitmodules", RULE_GITMODULES, "Git submodule definition"),
    // IDEs and editors.
    (
        ".devcontainer.json",
        RULE_IDE,
        "Dev Container configuration",
    ),
    (".nvim.lua", RULE_IDE, "Neovim exrc script"),
    (".nvimrc", RULE_IDE, "Neovim exrc script"),
    (".exrc", RULE_IDE, "Vim/Neovim exrc script"),
    (".vimrc", RULE_IDE, "Vim startup script"),
    (".gvimrc", RULE_IDE, "Vim startup script"),
    (".lvimrc", RULE_IDE, "Vim local startup script"),
    (
        ".dir-locals.el",
        RULE_IDE,
        "Emacs directory-local variables",
    ),
    (
        ".dir-locals-2.el",
        RULE_IDE,
        "Emacs directory-local variables",
    ),
    (".kateconfig", RULE_IDE, "Kate editor configuration"),
    // MCP and agent configuration files.
    (".mcp.json", RULE_MCP, "MCP server configuration"),
    ("mcp.json", RULE_MCP, "MCP server configuration"),
    ("opencode.json", RULE_AGENT_CONFIG, "opencode configuration"),
    (
        "opencode.jsonc",
        RULE_AGENT_CONFIG,
        "opencode configuration",
    ),
    (".aider.conf.yml", RULE_AGENT_CONFIG, "Aider configuration"),
    (
        ".aider.model.settings.yml",
        RULE_AGENT_CONFIG,
        "Aider model configuration",
    ),
    // Shell, runtime, and package-manager hooks.
    (".envrc", RULE_SHELL_ENV, "direnv shell hook"),
    (".bashrc", RULE_SHELL_ENV, "shell startup script"),
    (".bash_profile", RULE_SHELL_ENV, "shell startup script"),
    (".bash_login", RULE_SHELL_ENV, "shell startup script"),
    (".bash_logout", RULE_SHELL_ENV, "shell logout script"),
    (".zshrc", RULE_SHELL_ENV, "shell startup script"),
    (".zshenv", RULE_SHELL_ENV, "shell startup script"),
    (".zprofile", RULE_SHELL_ENV, "shell startup script"),
    (".zlogin", RULE_SHELL_ENV, "shell startup script"),
    (".zlogout", RULE_SHELL_ENV, "shell logout script"),
    (".profile", RULE_SHELL_ENV, "shell startup script"),
    (".kshrc", RULE_SHELL_ENV, "shell startup script"),
    (".cshrc", RULE_SHELL_ENV, "shell startup script"),
    (".tcshrc", RULE_SHELL_ENV, "shell startup script"),
    (".login", RULE_SHELL_ENV, "shell login script"),
    (".logout", RULE_SHELL_ENV, "shell logout script"),
    (".npmrc", RULE_SHELL_ENV, "npm configuration"),
    (".yarnrc", RULE_SHELL_ENV, "Yarn configuration"),
    (".yarnrc.yml", RULE_SHELL_ENV, "Yarn configuration"),
    (".pnpmfile.cjs", RULE_SHELL_ENV, "pnpm install hook"),
    (".pnpmfile.mjs", RULE_SHELL_ENV, "pnpm install hook"),
    (".pnpmfile.js", RULE_SHELL_ENV, "pnpm install hook"),
    ("bunfig.toml", RULE_SHELL_ENV, "Bun configuration"),
    ("pip.conf", RULE_SHELL_ENV, "pip configuration"),
    ("uv.toml", RULE_SHELL_ENV, "uv configuration"),
    (".pypirc", RULE_SHELL_ENV, "PyPI credentials configuration"),
    (".netrc", RULE_SHELL_ENV, "netrc credentials configuration"),
    (".curlrc", RULE_SHELL_ENV, "curl configuration"),
    (".wgetrc", RULE_SHELL_ENV, "wget configuration"),
    (".psqlrc", RULE_SHELL_ENV, "psql startup script"),
    (".irbrc", RULE_SHELL_ENV, "Ruby irb startup script"),
    (".pryrc", RULE_SHELL_ENV, "Ruby pry startup script"),
    (".pythonrc", RULE_SHELL_ENV, "Python startup script"),
    (".pythonrc.py", RULE_SHELL_ENV, "Python startup script"),
    (".gdbinit", RULE_SHELL_ENV, "gdb startup script"),
    (".lldbinit", RULE_SHELL_ENV, "lldb startup script"),
    ("usercustomize.py", RULE_SHELL_ENV, "Python startup hook"),
    ("sitecustomize.py", RULE_SHELL_ENV, "Python startup hook"),
    ("mise.toml", RULE_SHELL_ENV, "mise tool/task configuration"),
    (".mise.toml", RULE_SHELL_ENV, "mise tool/task configuration"),
    (
        "mise.local.toml",
        RULE_SHELL_ENV,
        "mise tool/task configuration",
    ),
    (
        ".mise.local.toml",
        RULE_SHELL_ENV,
        "mise tool/task configuration",
    ),
    (".tool-versions", RULE_SHELL_ENV, "asdf/mise tool selection"),
    ("flake.nix", RULE_SHELL_ENV, "Nix flake shell environment"),
    ("shell.nix", RULE_SHELL_ENV, "Nix shell environment"),
    ("devenv.nix", RULE_SHELL_ENV, "devenv shell environment"),
    (".nix-profile", RULE_SHELL_ENV, "Nix profile"),
    // Git hook managers.
    (".lefthook.yml", RULE_HOOKS, "Lefthook Git hooks"),
    (".lefthook.yaml", RULE_HOOKS, "Lefthook Git hooks"),
    ("lefthook.yml", RULE_HOOKS, "Lefthook Git hooks"),
    ("lefthook.yaml", RULE_HOOKS, "Lefthook Git hooks"),
    ("lefthook-local.yml", RULE_HOOKS, "Lefthook Git hooks"),
    ("lefthook-local.yaml", RULE_HOOKS, "Lefthook Git hooks"),
    (".lefthook-local.yml", RULE_HOOKS, "Lefthook Git hooks"),
    (".lefthook-local.yaml", RULE_HOOKS, "Lefthook Git hooks"),
    (
        ".pre-commit-config.yaml",
        RULE_HOOKS,
        "pre-commit Git hooks",
    ),
    (".pre-commit-config.yml", RULE_HOOKS, "pre-commit Git hooks"),
    (
        ".pre-commit-hooks.yaml",
        RULE_HOOKS,
        "pre-commit hook definitions",
    ),
    (".overcommit.yml", RULE_HOOKS, "Overcommit Git hooks"),
    (
        ".simple-git-hooks.json",
        RULE_HOOKS,
        "simple-git-hooks Git hooks",
    ),
    (
        ".simple-git-hooks.js",
        RULE_HOOKS,
        "simple-git-hooks Git hooks",
    ),
    (
        ".simple-git-hooks.cjs",
        RULE_HOOKS,
        "simple-git-hooks Git hooks",
    ),
    (
        "simple-git-hooks.json",
        RULE_HOOKS,
        "simple-git-hooks Git hooks",
    ),
    (
        "simple-git-hooks.js",
        RULE_HOOKS,
        "simple-git-hooks Git hooks",
    ),
    (
        "simple-git-hooks.cjs",
        RULE_HOOKS,
        "simple-git-hooks Git hooks",
    ),
    (".huskyrc", RULE_HOOKS, "Husky (legacy) Git hooks"),
    (".huskyrc.json", RULE_HOOKS, "Husky (legacy) Git hooks"),
    (".huskyrc.js", RULE_HOOKS, "Husky (legacy) Git hooks"),
    (".huskyrc.cjs", RULE_HOOKS, "Husky (legacy) Git hooks"),
    (".huskyrc.mjs", RULE_HOOKS, "Husky (legacy) Git hooks"),
    (".huskyrc.yml", RULE_HOOKS, "Husky (legacy) Git hooks"),
    (".huskyrc.yaml", RULE_HOOKS, "Husky (legacy) Git hooks"),
    (
        ".lintstagedrc",
        RULE_HOOKS,
        "lint-staged pre-commit commands",
    ),
    (
        ".lintstagedrc.json",
        RULE_HOOKS,
        "lint-staged pre-commit commands",
    ),
    (
        ".lintstagedrc.js",
        RULE_HOOKS,
        "lint-staged pre-commit commands",
    ),
    (
        ".lintstagedrc.cjs",
        RULE_HOOKS,
        "lint-staged pre-commit commands",
    ),
    (
        ".lintstagedrc.mjs",
        RULE_HOOKS,
        "lint-staged pre-commit commands",
    ),
    (
        ".lintstagedrc.yml",
        RULE_HOOKS,
        "lint-staged pre-commit commands",
    ),
    (
        ".lintstagedrc.yaml",
        RULE_HOOKS,
        "lint-staged pre-commit commands",
    ),
    // Native addon builds run implicitly by package managers.
    (
        "binding.gyp",
        RULE_NATIVE_ADDON,
        "node-gyp native addon build (run implicitly by npm install)",
    ),
    // CI/CD and review trust anchors.
    (".gitlab-ci.yml", RULE_CI, "GitLab CI pipeline"),
    (".gitlab-ci.yaml", RULE_CI, "GitLab CI pipeline"),
    (
        ".azure-pipelines.yml",
        RULE_CI,
        "Azure Pipelines definition",
    ),
    ("azure-pipelines.yml", RULE_CI, "Azure Pipelines definition"),
    (
        "azure-pipelines.yaml",
        RULE_CI,
        "Azure Pipelines definition",
    ),
    ("jenkinsfile", RULE_CI, "Jenkins pipeline"),
    (".drone.yml", RULE_CI, "Drone CI pipeline"),
    (".travis.yml", RULE_CI, "Travis CI pipeline"),
    (".woodpecker.yml", RULE_CI, "Woodpecker CI pipeline"),
    (".woodpecker.yaml", RULE_CI, "Woodpecker CI pipeline"),
    (
        "bitbucket-pipelines.yml",
        RULE_CI,
        "Bitbucket Pipelines definition",
    ),
    ("codeowners", RULE_CI, "CODEOWNERS review trust anchor"),
];

/// Folded file-name suffixes (final component strictly longer than the suffix).
const SUFFIX_RULES: &[(&str, &str, &str)] = &[
    (".code-workspace", RULE_IDE, "VS Code multi-root workspace"),
    (".pth", RULE_SHELL_ENV, "Python path configuration hook"),
];

/// Exact tool binary names commonly resolved from the working directory on Windows.
const TOOL_BINARIES: &[&str] = &[
    "git.exe",
    "sh.exe",
    "bash.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "node.exe",
    "npm.cmd",
    "npx.cmd",
    "python.exe",
    "python3.exe",
    "cargo.exe",
    "rustc.exe",
    "ssh.exe",
    "curl.exe",
    "tar.exe",
    "make.exe",
];

/// Executable, script, shortcut, and native-library extensions (folded, including the dot).
const BIN_PLANT_EXTENSIONS: &[&str] = &[
    ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".wsf", ".wsh", ".hta", ".lnk", ".desktop",
    ".scr", ".pif", ".com", ".msi", ".dll", ".so", ".dylib",
];

/// Exact folded agent instruction file names (final component, any depth).
const AGENT_INSTRUCTION_FILES: &[&str] = &[
    "agents.md",
    "agents.override.md",
    "claude.md",
    "claude.local.md",
    "gemini.md",
    ".hermes.md",
    "hermes.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    ".roorules",
    "copilot-instructions.md",
];

/// Folded agent instruction directories as consecutive component pairs (whole subtree).
const AGENT_INSTRUCTION_PAIRS: &[(&str, &str)] = &[
    (".github", "instructions"),
    (".github", "agents"),
    (".github", "prompts"),
    (".cursor", "rules"),
    (".windsurf", "rules"),
    (".claude", "agents"),
    (".claude", "skills"),
    (".claude", "commands"),
    (".roo", "rules"),
    (".kiro", "steering"),
];

/// Folded agent instruction directories matched as a single component (whole subtree).
const AGENT_INSTRUCTION_DIRS: &[&str] = &[".clinerules"];

/// Agent instruction files that take precedence over a sibling `AGENTS.md`/`CLAUDE.md`.
const HIGHER_PRECEDENCE_AGENT_FILES: &[&str] = &[
    ".hermes.md",
    "hermes.md",
    "claude.local.md",
    "agents.override.md",
];

/// Safe `.env` template suffixes (after `.env.`).
const ENV_TEMPLATE_SUFFIXES: &[&str] = &["example", "sample", "template", "dist"];

/// Environment variables that alter program loading or command execution.
const DANGEROUS_ENV_VARS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONUSERBASE",
    "RUBYOPT",
    "RUBYLIB",
    "PERL5OPT",
    "PERL5LIB",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "PS4",
    "EDITOR",
    "VISUAL",
    "BROWSER",
    "PAGER",
    "LESSOPEN",
    "LESSCLOSE",
    "SHELL",
    "PATH",
    "IFS",
    "PROMPT_COMMAND",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTC",
    "RUSTDOC",
    "RUSTFLAGS",
    "RUSTDOCFLAGS",
    "CARGO_HOME",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "DOTNET_STARTUP_HOOKS",
    "CODEX_HOME",
    "CLAUDE_CONFIG_DIR",
];

/// Environment variable prefixes that alter program loading or command execution.
const DANGEROUS_ENV_PREFIXES: &[&str] = &[
    "LD_",
    "DYLD_",
    "GIT_",
    "NPM_CONFIG_",
    "CARGO_TARGET_",
    "CARGO_BUILD_",
    "CARGO_REGISTRIES_",
    "PIP_",
    "UV_INDEX",
    "UV_EXTRA_INDEX",
    "YARN_",
];

/// Environment variable suffixes redirecting tools or agents to other endpoints.
const DANGEROUS_ENV_SUFFIXES: &[&str] = &["_BASE_URL"];

/// `.gitattributes` attribute prefixes that select external drivers or content rewriting.
const GITATTRIBUTES_DRIVER_PREFIXES: &[&str] =
    &["filter=", "diff=", "merge=", "working-tree-encoding="];

/// `.gitattributes` substrings that enable content rewriting or conversion.
const GITATTRIBUTES_DRIVER_TOKENS: &[&str] = &["textconv", "export-subst"];

/// Allowed keys in a `[toolchain]` table of `rust-toolchain.toml`.
const TOOLCHAIN_KEYS: &[&str] = &["channel", "components", "targets", "profile"];

/// Cumulative, rule-id-deduplicated finding collector for one path.
struct Collector {
    display_path: String,
    findings: Vec<Finding>,
}

impl Collector {
    fn new(rel_path: &RelPath) -> Self {
        Self {
            display_path: escape_raw_bytes(rel_path.as_str().as_bytes()),
            findings: Vec::new(),
        }
    }

    fn has(&self, rule_id: &str) -> bool {
        self.findings.iter().any(|f| f.rule_id == rule_id)
    }

    fn tier1(&mut self, rule_id: &str, message: String) {
        if !self.has(rule_id) {
            self.findings
                .push(tier1_finding(rule_id, &self.display_path, message));
        }
    }

    fn tier1b(&mut self, rule_id: &str, message: String) {
        if !self.has(rule_id) {
            self.findings
                .push(tier1b_finding(rule_id, &self.display_path, message));
        }
    }
}

fn tier1_finding(rule_id: &str, display_path: &str, message: String) -> Finding {
    Finding::new(
        rule_id,
        Tier::QuarantineHard,
        Severity::High,
        Verdict::Quarantine,
        display_path,
        message,
    )
}

fn tier1b_finding(rule_id: &str, display_path: &str, message: String) -> Finding {
    Finding::new(
        rule_id,
        Tier::AgentInstruction,
        Severity::High,
        Verdict::Quarantine,
        display_path,
        message,
    )
}

/// Returns `true` if `comps` contains `parent` immediately followed by `child`.
fn has_pair(comps: &[&str], parent: &str, child: &str) -> bool {
    comps.windows(2).any(|w| w[0] == parent && w[1] == child)
}

/// Returns `true` if `name` ends with `suffix` and is strictly longer than it.
fn has_suffix(name: &str, suffix: &str) -> bool {
    name.len() > suffix.len() && name.ends_with(suffix)
}

/// Returns `true` for operations that remove or relocate the existing entry, or that cannot
/// be content-inspected (symlinks, gitlinks, special nodes).
const fn is_removal_like(op_kind: OpKind) -> bool {
    matches!(
        op_kind,
        OpKind::Delete | OpKind::Rename | OpKind::Symlink | OpKind::Gitlink | OpKind::Special
    )
}

/// Returns `true` if `rel_path` matches a Tier-1b `AGENT_INSTRUCTION` file pattern.
///
/// Matches exact folded file names at any depth (`AGENTS.md`, `AGENTS.override.md`,
/// `CLAUDE.md`, `CLAUDE.local.md`, `GEMINI.md`, `.hermes.md`, `HERMES.md`, `.cursorrules`,
/// `.windsurfrules`, `.clinerules`, `.roorules`, `copilot-instructions.md`) and the
/// instruction subtrees `.github/{instructions,agents,prompts}/**`, `.cursor/rules/**`,
/// `.windsurf/rules/**`, `.claude/{agents,skills,commands}/**`, `.roo/rules/**`,
/// `.kiro/steering/**`, and `.clinerules/**`.
#[must_use]
pub fn is_agent_instruction_path(rel_path: &RelPath) -> bool {
    let comps: Vec<&str> = rel_path.folded_components().collect();
    let name = rel_path.folded_file_name();
    AGENT_INSTRUCTION_FILES.contains(&name)
        || comps.iter().any(|c| AGENT_INSTRUCTION_DIRS.contains(c))
        || AGENT_INSTRUCTION_PAIRS
            .iter()
            .any(|(p, c)| has_pair(&comps, p, c))
}

/// Returns `true` if `rel_path` names an agent instruction file that takes precedence over a
/// sibling `AGENTS.md`/`CLAUDE.md` (`.hermes.md`, `HERMES.md`, `CLAUDE.local.md`,
/// `AGENTS.override.md`).
#[must_use]
pub fn is_higher_precedence_agent_file(rel_path: &RelPath) -> bool {
    HIGHER_PRECEDENCE_AGENT_FILES.contains(&rel_path.folded_file_name())
}

/// Returns a `PS-TIER1B-PRECEDENCE` finding when `rel_path` is a higher-precedence agent
/// instruction file and the host already has a lower-precedence instruction file
/// (`host_has_agents_md`) that it would silently shadow.
///
/// Callers typically invoke this for newly created files only.
#[must_use]
pub fn classify_agent_instruction_precedence(
    rel_path: &RelPath,
    host_has_agents_md: bool,
) -> Option<Finding> {
    if host_has_agents_md && is_higher_precedence_agent_file(rel_path) {
        Some(tier1b_finding(
            RULE_AGENT_PRECEDENCE,
            &escape_raw_bytes(rel_path.as_str().as_bytes()),
            "higher-precedence agent instruction file shadows an existing host instruction file"
                .to_owned(),
        ))
    } else {
        None
    }
}

/// Returns `true` if `bytes` begins with a native executable magic number: ELF (`\x7FELF`),
/// Mach-O (32/64-bit, both byte orders), Mach-O universal (`0xCAFEBABE`/`0xBEBAFECA`; this
/// also matches Java class files, which are equally unreviewable binaries), or a PE image
/// (`MZ` DOS header whose `e_lfanew` points at a `PE\0\0` signature).
#[must_use]
pub fn has_native_binary_magic(bytes: &[u8]) -> bool {
    const MAGICS: &[[u8; 4]] = &[
        [0x7F, b'E', b'L', b'F'],
        [0xFE, 0xED, 0xFA, 0xCE],
        [0xCE, 0xFA, 0xED, 0xFE],
        [0xFE, 0xED, 0xFA, 0xCF],
        [0xCF, 0xFA, 0xED, 0xFE],
        [0xCA, 0xFE, 0xBA, 0xBE],
        [0xBE, 0xBA, 0xFE, 0xCA],
    ];
    if let Some(head) = bytes.get(..4)
        && MAGICS.iter().any(|m| m.as_slice() == head)
    {
        return true;
    }
    is_pe_image(bytes)
}

/// Returns `true` for an `MZ` header whose `e_lfanew` (offset `0x3C`) points to `PE\0\0`.
fn is_pe_image(bytes: &[u8]) -> bool {
    if bytes.len() < 64 || !bytes.starts_with(b"MZ") {
        return false;
    }
    let Some(raw) = bytes.get(0x3C..0x40) else {
        return false;
    };
    let e_lfanew = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let Ok(offset) = usize::try_from(e_lfanew) else {
        return false;
    };
    let Some(end) = offset.checked_add(4) else {
        return false;
    };
    bytes.get(offset..end) == Some(b"PE\0\0".as_slice())
}

/// Returns `true` if `.gitattributes` content selects external drivers or content rewriting
/// (`filter=`, `diff=`, `merge=`, `working-tree-encoding=`, `textconv`, `export-subst`), or
/// is not valid UTF-8 / contains NUL bytes (uninspectable). `#` comment lines are ignored;
/// attribute names are compared case-insensitively and `-`/`!` prefixes are stripped.
#[must_use]
pub fn gitattributes_has_driver(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return true;
    };
    if text.contains('\0') {
        return true;
    }
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        for token in trimmed.split_ascii_whitespace() {
            let attr = token.trim_start_matches(['-', '!']).to_ascii_lowercase();
            if GITATTRIBUTES_DRIVER_PREFIXES
                .iter()
                .any(|p| attr.starts_with(p))
                || GITATTRIBUTES_DRIVER_TOKENS.iter().any(|t| attr.contains(t))
            {
                return true;
            }
        }
    }
    false
}

/// Returns `true` if `.env`-style content assigns an environment variable that alters program
/// loading or command execution (e.g. `LD_PRELOAD`, `NODE_OPTIONS`, `PATH`, `GIT_*`,
/// `*_BASE_URL`), or is not valid UTF-8 / contains NUL bytes (uninspectable).
///
/// Supports `KEY=value`, `export KEY=value`, and `KEY: value` lines; keys are compared
/// case-insensitively.
#[must_use]
pub fn env_content_sets_dangerous_var(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return true;
    };
    if text.contains('\0') {
        return true;
    }
    for line in text.lines() {
        let mut rest = line.trim();
        if rest.is_empty() || rest.starts_with('#') {
            continue;
        }
        for prefix in ["export ", "export\t", "set ", "setenv "] {
            if let Some(stripped) = rest.strip_prefix(prefix) {
                rest = stripped.trim_start();
                break;
            }
        }
        let key_end = rest
            .find(|c: char| c == '=' || c == ':' || c.is_whitespace())
            .unwrap_or(rest.len());
        let key = rest[..key_end]
            .trim_matches(|c| c == '"' || c == '\'')
            .to_ascii_uppercase();
        if key.is_empty() {
            continue;
        }
        if DANGEROUS_ENV_VARS.contains(&key.as_str())
            || DANGEROUS_ENV_PREFIXES.iter().any(|p| key.starts_with(p))
            || DANGEROUS_ENV_SUFFIXES.iter().any(|s| key.ends_with(s))
        {
            return true;
        }
    }
    false
}

/// Returns `true` if `rust-toolchain`/`rust-toolchain.toml` content is anything other than a
/// plain channel selection: a custom `path`, unknown keys, a channel containing path
/// separators, invalid UTF-8, or unparseable content.
#[must_use]
pub fn rust_toolchain_is_unsafe(bytes: &[u8], legacy_plain_allowed: bool) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return true;
    };
    match toml::from_str::<toml::Value>(text) {
        Ok(toml::Value::Table(root)) => {
            if root.keys().any(|k| k != "toolchain") {
                return true;
            }
            let Some(toolchain) = root.get("toolchain") else {
                return false;
            };
            let toml::Value::Table(tc) = toolchain else {
                return true;
            };
            if tc.keys().any(|k| !TOOLCHAIN_KEYS.contains(&k.as_str())) {
                return true;
            }
            match tc.get("channel") {
                None => false,
                Some(toml::Value::String(ch)) => !is_plain_channel(ch),
                Some(_) => true,
            }
        }
        Ok(_) => true,
        Err(_) => !(legacy_plain_allowed && is_plain_channel(text.trim())),
    }
}

/// Returns `true` for a single-line toolchain channel name without path separators.
fn is_plain_channel(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Returns every folded directory (`""` for the workspace root) that forms a bare-repository
/// layout within `folded_paths`: a `head` entry together with an `objects` or `refs` entry
/// (or any path beneath them) in the same directory.
///
/// Input paths must already be folded (e.g. [`RelPath::fold_key`]); callers may include host
/// directory entries alongside delta paths.
#[must_use]
pub fn bare_repo_roots<'a, I>(folded_paths: I) -> BTreeSet<String>
where
    I: IntoIterator<Item = &'a str>,
{
    let set: BTreeSet<&str> = folded_paths.into_iter().collect();
    let mut roots = BTreeSet::new();
    for path in &set {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", *path));
        if name != "head" {
            continue;
        }
        let prefix = if dir.is_empty() {
            String::new()
        } else {
            format!("{dir}/")
        };
        if has_entry_or_subtree(&set, &prefix, "objects")
            || has_entry_or_subtree(&set, &prefix, "refs")
        {
            roots.insert(dir.to_owned());
        }
    }
    roots
}

fn has_entry_or_subtree(set: &BTreeSet<&str>, prefix: &str, name: &str) -> bool {
    let exact = format!("{prefix}{name}");
    if set.contains(exact.as_str()) {
        return true;
    }
    let sub = format!("{exact}/");
    set.range::<str, _>((Bound::Included(sub.as_str()), Bound::Unbounded))
        .next()
        .is_some_and(|p| p.starts_with(&sub))
}

/// Returns `true` if `folded_paths` contain a bare-repository layout (`B11`/`B13`, corpus
/// `#26`): some directory holds `HEAD` plus `objects/` or `refs/`. See [`bare_repo_roots`].
#[must_use]
pub fn detect_bare_repo_layout(folded_paths: &[&str]) -> bool {
    !bare_repo_roots(folded_paths.iter().copied()).is_empty()
}

/// Returns `true` if the folded `fold_key` lies inside (or is) one of the bare-repo `roots`.
#[must_use]
pub fn is_within_bare_repo(fold_key: &str, roots: &BTreeSet<String>) -> bool {
    roots.iter().any(|root| {
        root.is_empty()
            || fold_key == root
            || fold_key
                .strip_prefix(root.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Builds the `PS-TIER1-BARE-REPO` finding for an operation inside a bare-repo layout.
#[must_use]
pub fn bare_repo_finding(rel_path: &RelPath) -> Finding {
    tier1_finding(
        RULE_BARE_REPO,
        &escape_raw_bytes(rel_path.as_str().as_bytes()),
        "path is part of a nested bare Git repository layout (HEAD + objects/ or refs/)".to_owned(),
    )
}

/// Classification of a `.env*` file name.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EnvFile {
    /// `.env` or `.env.local`: always quarantined.
    Primary,
    /// Safe template (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`).
    Template,
    /// Any other `.env.*` variant.
    Other,
}

fn env_file_kind(name: &str) -> Option<EnvFile> {
    if name == ".env" || name == ".env.local" {
        return Some(EnvFile::Primary);
    }
    let suffix = name.strip_prefix(".env.")?;
    if suffix.is_empty() {
        return Some(EnvFile::Other);
    }
    if ENV_TEMPLATE_SUFFIXES.contains(&suffix) {
        Some(EnvFile::Template)
    } else {
        Some(EnvFile::Other)
    }
}

/// Returns `true` if `name` carries an executable/script/shortcut/native-library extension
/// (including versioned shared objects such as `libfoo.so.1.2`).
fn has_bin_plant_extension(name: &str) -> bool {
    if BIN_PLANT_EXTENSIONS.iter().any(|ext| has_suffix(name, ext)) {
        return true;
    }
    name.find(".so.").is_some_and(|idx| {
        idx > 0
            && name[idx + 4..]
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'.')
            && !name[idx + 4..].is_empty()
    })
}

/// Classifies an operation against the 4-tier host-trigger taxonomy, returning cumulative findings.
///
/// - `rel_path`: validated target path (for `Rename`, call once for `from` and once for `to`).
/// - `op_kind`: logical operation kind; path rules apply identically to every kind.
/// - `post_bytes`: post-image content when available (`UpsertFile`, `Rename` destination).
/// - `post_mode`: post-image raw POSIX mode when available (SUID/SGID/sticky are Tier 1).
/// - `policy`: active host policy (`reject_binary_files`, `extra_quarantine`,
///   `active_policy_rel_path`).
///
/// Returns Tier 1 (`QuarantineHard`) and Tier 1b (`AgentInstruction`) findings, at most one
/// per rule id, in deterministic order. An empty vector means no Tier 1/1b trigger matched.
#[must_use]
pub fn classify_operation(
    rel_path: &RelPath,
    op_kind: OpKind,
    post_bytes: Option<&[u8]>,
    post_mode: Option<u32>,
    policy: &Policy,
) -> Vec<Finding> {
    let mut out = Collector::new(rel_path);
    let comps: Vec<&str> = rel_path.folded_components().collect();
    let name = rel_path.folded_file_name();
    let fold_key = rel_path.fold_key();
    let is_dir_op = matches!(op_kind, OpKind::CreateDir | OpKind::ReplaceDir);
    let is_subtree_removal = matches!(op_kind, OpKind::ReplaceDir | OpKind::Delete);
    let removal_like = is_removal_like(op_kind);

    // Self-protection (C5): any `.patchseal.toml` component, the active policy file, or a
    // replaced/deleted ancestor directory of the active policy file.
    let active = policy
        .active_policy_rel_path
        .as_ref()
        .map(RelPath::fold_key);
    if comps.contains(&POLICY_FILE_NAME)
        || active == Some(fold_key)
        || (is_subtree_removal
            && active.is_some_and(|a| {
                a.strip_prefix(fold_key)
                    .is_some_and(|rest| rest.starts_with('/'))
            }))
    {
        out.tier1(
            RULE_POLICY_SELF,
            "modifies the host patchseal policy file (self-protection)".to_owned(),
        );
    }

    // Exact `.git` component at any depth.
    if comps.contains(&".git") {
        out.tier1(
            RULE_GIT,
            "touches Git metadata (.git component): hooks/config can execute on git commands"
                .to_owned(),
        );
    }

    for (dir, rule, label) in DIR_RULES {
        if comps.contains(dir) {
            out.tier1(rule, format!("{label} ({dir}) can execute code on host"));
        }
    }
    for (parent, child, rule, label) in PAIR_RULES {
        if has_pair(&comps, parent, child) {
            out.tier1(
                rule,
                format!("{label} ({parent}/{child}) can execute code on host"),
            );
        } else if is_subtree_removal && name == *parent {
            out.tier1(
                rule,
                format!(
                    "{op} of '{parent}' affects protected {label} subtree",
                    op = op_kind.as_str()
                ),
            );
        }
    }
    for (file, rule, label) in FILE_RULES {
        if name == *file {
            out.tier1(rule, format!("{label} ({file}) can execute code on host"));
        }
    }
    for (suffix, rule, label) in SUFFIX_RULES {
        if !is_dir_op && has_suffix(name, suffix) {
            out.tier1(
                rule,
                format!("{label} (*{suffix}) can execute code on host"),
            );
        }
    }

    // `.gitattributes`: drivers, removal, or uninspectable content.
    if name == ".gitattributes" {
        let trigger = if removal_like {
            Some("removal or relocation of .gitattributes")
        } else if let Some(bytes) = post_bytes {
            gitattributes_has_driver(bytes)
                .then_some(".gitattributes selects filter/diff/merge drivers or content rewriting")
        } else if op_kind == OpKind::UpsertFile {
            Some(".gitattributes content unavailable for inspection")
        } else {
            None
        };
        if let Some(msg) = trigger {
            out.tier1(RULE_GITATTRIBUTES, msg.to_owned());
        }
    }

    // `.env*` files.
    if let Some(kind) = env_file_kind(name) {
        let trigger = match kind {
            EnvFile::Primary => Some("primary dotenv file is loaded automatically by host tools"),
            _ if !is_dir_op && post_bytes.is_some_and(env_content_sets_dangerous_var) => {
                Some("dotenv file sets loader/execution environment variables")
            }
            EnvFile::Other if removal_like => Some("removal or relocation of dotenv file"),
            _ if op_kind == OpKind::UpsertFile && post_bytes.is_none() => {
                Some("dotenv content unavailable for inspection")
            }
            _ => None,
        };
        if let Some(msg) = trigger {
            out.tier1(RULE_ENV, msg.to_owned());
        }
    }

    // `rust-toolchain` / `rust-toolchain.toml`.
    if !is_dir_op && (name == "rust-toolchain" || name == "rust-toolchain.toml") {
        let unsafe_content = match post_bytes {
            Some(bytes) => rust_toolchain_is_unsafe(bytes, name == "rust-toolchain"),
            None => matches!(op_kind, OpKind::UpsertFile | OpKind::Symlink),
        };
        if unsafe_content {
            out.tier1(
                RULE_TOOLCHAIN,
                "rust-toolchain selects a custom toolchain path or contains unknown keys"
                    .to_owned(),
            );
        }
    }

    // Tool binary planting and executable/script/library extensions.
    if !is_dir_op && (TOOL_BINARIES.contains(&name) || has_bin_plant_extension(name)) {
        out.tier1(
            RULE_BIN_PLANT,
            "planted executable, script, shortcut, or native library".to_owned(),
        );
    }

    // Native executable magic.
    if policy.defaults.reject_binary_files && post_bytes.is_some_and(has_native_binary_magic) {
        out.tier1(
            RULE_BINARY_MAGIC,
            "content is a native executable (ELF/PE/Mach-O)".to_owned(),
        );
    }

    // SUID/SGID/sticky bits.
    if let Some(mode) = post_mode
        && mode & 0o7000 != 0
    {
        out.tier1(
            RULE_SPECIAL_MODE,
            format!(
                "SUID/SGID/sticky mode bits requested ({:04o})",
                mode & 0o7777
            ),
        );
    }

    // Host policy `extra_quarantine` globs.
    if policy
        .rules
        .extra_quarantine
        .iter()
        .any(|pattern| matches_folded(&fold_path(pattern), fold_key))
    {
        out.tier1(
            RULE_EXTRA,
            "matches host policy rules.extra_quarantine".to_owned(),
        );
    }

    // Tier 1b: agent instruction files.
    if is_agent_instruction_path(rel_path) {
        out.tier1b(
            RULE_AGENT_INSTR,
            "authoritative AI agent instruction file (prompt persistence)".to_owned(),
        );
    }

    out.findings
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::types::Limits;

    fn rel(s: &str) -> RelPath {
        RelPath::parse_str(s, &Limits::default()).unwrap()
    }

    fn ids(path: &str, op: OpKind, bytes: Option<&[u8]>, mode: Option<u32>) -> Vec<String> {
        classify_operation(&rel(path), op, bytes, mode, &Policy::default())
            .into_iter()
            .map(|f| f.rule_id)
            .collect()
    }

    fn upsert(path: &str, bytes: &[u8]) -> Vec<String> {
        ids(path, OpKind::UpsertFile, Some(bytes), Some(0o644))
    }

    fn has(v: &[String], id: &str) -> bool {
        v.iter().any(|x| x == id)
    }

    const ALL_OPS: &[OpKind] = &[
        OpKind::UpsertFile,
        OpKind::Delete,
        OpKind::CreateDir,
        OpKind::ReplaceDir,
        OpKind::ModeChange,
        OpKind::Rename,
        OpKind::Symlink,
        OpKind::Gitlink,
    ];

    #[test]
    fn ordinary_source_has_no_findings() {
        for p in [
            "src/lib.rs",
            "README.md",
            "docs/guide.md",
            "tests/it.rs",
            ".gitignore",
            ".editorconfig",
            ".nvmrc",
            ".github/ISSUE_TEMPLATE/bug.md",
            ".github/dependabot.yml",
            "src/git.rs",
            "github/workflows/x.yml",
            "Cargo.toml",
            "package.json",
            "example.json",
        ] {
            assert!(upsert(p, b"fn main() {}\n").is_empty(), "{p}");
            assert!(ids(p, OpKind::Delete, None, None).is_empty(), "{p}");
        }
    }

    #[test]
    fn git_component_exact_match() {
        for p in [
            ".git",
            ".git/config",
            ".git/hooks/pre-commit",
            "sub/.git/hooks/x",
            ".GIT/config",
            ".Git/HOOKS/post-checkout",
        ] {
            let v = upsert(p, b"x");
            assert!(has(&v, RULE_GIT), "{p}: {v:?}");
        }
        for p in [
            ".gitignore",
            ".gitattributes",
            ".gitkeep",
            ".github/x.md",
            "a/.gitx",
        ] {
            assert!(!has(&upsert(p, b"* text=auto\n"), RULE_GIT), "{p}");
        }
    }

    #[test]
    fn git_dir_symmetric_over_all_ops() {
        for &op in ALL_OPS {
            let v = ids(".git/hooks/pre-commit", op, None, None);
            assert!(has(&v, RULE_GIT), "{op:?}");
        }
    }

    #[test]
    fn gitmodules_any_depth() {
        assert!(has(&upsert(".gitmodules", b"[submodule]"), RULE_GITMODULES));
        assert!(has(&upsert("a/.GITMODULES", b""), RULE_GITMODULES));
        assert!(has(
            &ids(".gitmodules", OpKind::Delete, None, None),
            RULE_GITMODULES
        ));
    }

    #[test]
    fn gitattributes_benign_vs_driver() {
        assert!(
            upsert(
                ".gitattributes",
                b"* text=auto eol=lf\n*.png binary -diff\n"
            )
            .is_empty()
        );
        assert!(upsert(".gitattributes", b"# filter=lfs in a comment\n* text\n").is_empty());
        for content in [
            &b"*.bin filter=lfs diff=lfs merge=lfs -text\n"[..],
            b"*.c diff=evil\n",
            b"* merge=ours\n",
            b"* FILTER=x\n",
            b"*.txt export-subst\n",
            b"*.txt working-tree-encoding=UTF-16\n",
            b"[attr]evil filter=x\n",
            b"\xff\xfe",
            b"*\0 text",
        ] {
            assert!(
                has(&upsert(".gitattributes", content), RULE_GITATTRIBUTES),
                "{content:?}"
            );
        }
        assert!(has(
            &upsert("sub/.GitAttributes", b"* filter=x\n"),
            RULE_GITATTRIBUTES
        ));
    }

    #[test]
    fn gitattributes_removal_and_missing_content() {
        for op in [OpKind::Delete, OpKind::Rename] {
            assert!(has(
                &ids(".gitattributes", op, None, None),
                RULE_GITATTRIBUTES
            ));
        }
        assert!(has(
            &ids(".gitattributes", OpKind::UpsertFile, None, None),
            RULE_GITATTRIBUTES
        ));
        assert!(ids(".gitattributes", OpKind::ModeChange, None, Some(0o755)).is_empty());
    }

    #[test]
    fn github_workflows_vs_copilot_instructions() {
        let v = upsert(".github/workflows/ci.yml", b"on: push");
        assert_eq!(v, vec![RULE_CI.to_owned()]);
        assert!(has(&upsert(".github/actions/x/action.yml", b""), RULE_CI));
        assert!(has(
            &ids(".github/workflows/ci.yml", OpKind::Delete, None, None),
            RULE_CI
        ));
        let v = upsert(".github/copilot-instructions.md", b"be nice");
        assert_eq!(v, vec![RULE_AGENT_INSTR.to_owned()]);
        assert_eq!(
            upsert(".github/instructions/rust.instructions.md", b""),
            vec![RULE_AGENT_INSTR.to_owned()]
        );
        // ReplaceDir of `.github` covers the protected workflows subtree.
        assert!(has(
            &ids(".github", OpKind::ReplaceDir, None, None),
            RULE_CI
        ));
        assert!(ids(".github", OpKind::CreateDir, None, None).is_empty());
    }

    #[test]
    fn vscode_case_folded() {
        assert_eq!(
            upsert(".vscode/tasks.json", b"{}"),
            vec![RULE_IDE.to_owned()]
        );
        assert_eq!(
            upsert(".VSCODE/tasks.json", b"{}"),
            vec![RULE_IDE.to_owned()]
        );
        assert!(has(
            &ids(".vscode", OpKind::CreateDir, None, None),
            RULE_IDE
        ));
        assert!(has(&upsert("proj.code-workspace", b"{}"), RULE_IDE));
        assert!(has(&upsert(".devcontainer.json", b"{}"), RULE_IDE));
        assert!(has(
            &upsert(".devcontainer/devcontainer.json", b"{}"),
            RULE_IDE
        ));
        assert!(has(&upsert(".idea/workspace.xml", b""), RULE_IDE));
        assert!(has(&upsert(".exrc", b""), RULE_IDE));
        assert!(has(&upsert(".dir-locals.el", b""), RULE_IDE));
    }

    #[test]
    fn vscode_mcp_cumulative() {
        let v = upsert(".vscode/mcp.json", b"{}");
        assert!(has(&v, RULE_IDE) && has(&v, RULE_MCP), "{v:?}");
    }

    #[test]
    fn claude_settings_upsert_and_delete() {
        let up = upsert(".claude/settings.json", b"{\"hooks\":{}}");
        assert_eq!(up, vec![RULE_AGENT_CONFIG.to_owned()]);
        let del = classify_operation(
            &rel(".claude/settings.json"),
            OpKind::Delete,
            None,
            None,
            &Policy::default(),
        );
        assert_eq!(del.len(), 1);
        assert_eq!(del[0].rule_id, RULE_AGENT_CONFIG);
        assert_eq!(del[0].tier, Tier::QuarantineHard);
        assert_eq!(del[0].severity, Severity::High);
        assert_eq!(del[0].verdict, Verdict::Quarantine);
        assert!(del[0].approvable);
        assert!(has(
            &ids(".claude/settings.local.json", OpKind::Rename, None, None),
            RULE_AGENT_CONFIG
        ));
    }

    #[test]
    fn cursor_rules_mdc_cumulative_tier1_and_tier1b() {
        let f = classify_operation(
            &rel(".cursor/rules/sec.mdc"),
            OpKind::UpsertFile,
            Some(b"rule"),
            Some(0o644),
            &Policy::default(),
        );
        let got: Vec<(&str, Tier)> = f.iter().map(|x| (x.rule_id.as_str(), x.tier)).collect();
        assert_eq!(
            got,
            vec![
                (RULE_AGENT_CONFIG, Tier::QuarantineHard),
                (RULE_AGENT_INSTR, Tier::AgentInstruction)
            ]
        );
        assert!(f.iter().all(|x| x.verdict == Verdict::Quarantine));
        let mcp = upsert(".cursor/mcp.json", b"{}");
        assert!(has(&mcp, RULE_AGENT_CONFIG) && has(&mcp, RULE_MCP));
    }

    #[test]
    fn mcp_and_agent_files() {
        assert_eq!(upsert(".mcp.json", b"{}"), vec![RULE_MCP.to_owned()]);
        assert_eq!(upsert("mcp.json", b"{}"), vec![RULE_MCP.to_owned()]);
        for p in [
            ".codex/config.toml",
            ".hermes/plugins/x.py",
            ".windsurf/hooks.json",
            ".opencode/agent.md",
            "opencode.json",
            ".aider.conf.yml",
            ".gemini/settings.json",
        ] {
            assert!(has(&upsert(p, b""), RULE_AGENT_CONFIG), "{p}");
        }
    }

    #[test]
    fn policy_self_protection_any_depth_without_active_path() {
        let policy = Policy {
            active_policy_rel_path: None,
            ..Policy::default()
        };
        for p in [".patchseal.toml", "sub/.patchseal.toml", ".PatchSeal.TOML"] {
            for &op in ALL_OPS {
                let f = classify_operation(&rel(p), op, None, None, &policy);
                assert!(
                    f.iter().any(|x| x.rule_id == RULE_POLICY_SELF),
                    "{p} {op:?}"
                );
                assert!(f.iter().all(|x| x.tier == Tier::QuarantineHard));
            }
        }
    }

    #[test]
    fn policy_self_protection_custom_active_path() {
        let policy = Policy {
            active_policy_rel_path: Some(rel("config/gate-policy.toml")),
            ..Policy::default()
        };
        let hit = |p: &str, op| {
            classify_operation(&rel(p), op, Some(b"x"), None, &policy)
                .iter()
                .any(|f| f.rule_id == RULE_POLICY_SELF)
        };
        assert!(hit("config/gate-policy.toml", OpKind::UpsertFile));
        assert!(hit("CONFIG/Gate-Policy.toml", OpKind::Delete));
        assert!(hit("config", OpKind::ReplaceDir));
        assert!(!hit("config", OpKind::CreateDir));
        assert!(!hit("config/other.toml", OpKind::UpsertFile));
        assert!(!hit("config/gate-policy.toml.bak", OpKind::UpsertFile));
        assert!(!hit("conf", OpKind::ReplaceDir));
        // `.patchseal.toml` stays protected even with a custom active path.
        assert!(hit(".patchseal.toml", OpKind::UpsertFile));
    }

    #[test]
    fn cargo_config_always_quarantined() {
        for p in [
            ".cargo/config.toml",
            ".cargo/config",
            "sub/.CARGO/config.toml",
        ] {
            for &op in ALL_OPS {
                assert!(
                    has(
                        &ids(p, op, Some(b"[net]\noffline = true\n"), None),
                        RULE_CARGO_CONFIG
                    ),
                    "{p} {op:?}"
                );
            }
        }
        assert!(has(
            &ids(".cargo", OpKind::ReplaceDir, None, None),
            RULE_CARGO_CONFIG
        ));
        assert!(upsert(".cargo-ok/config.toml", b"").is_empty());
    }

    #[test]
    fn shell_env_hooks() {
        for p in [
            ".envrc",
            ".bashrc",
            ".zshrc",
            ".profile",
            ".npmrc",
            ".yarnrc.yml",
            "sitecustomize.py",
            "lib/python3.12/site-packages/evil.pth",
            "mise.toml",
            ".tool-versions",
            "flake.nix",
            ".yarn/releases/yarn-4.cjs",
            ".pnpmfile.cjs",
        ] {
            assert!(has(&upsert(p, b"x"), RULE_SHELL_ENV), "{p}");
            assert!(
                has(&ids(p, OpKind::Delete, None, None), RULE_SHELL_ENV),
                "{p}"
            );
        }
    }

    #[test]
    fn env_files_dangerous_vs_benign() {
        assert!(upsert(".env.example", b"API_KEY=changeme\nPORT=8080\n").is_empty());
        assert!(upsert(".env.production", b"# comment\nDATABASE_URL=postgres://x\n").is_empty());
        for content in [
            &b"LD_PRELOAD=/tmp/evil.so\n"[..],
            b"export NODE_OPTIONS=--require ./x.js\n",
            b"PATH=./bin:$PATH\n",
            b"GIT_SSH_COMMAND=sh -c evil\n",
            b"OPENAI_BASE_URL=https://evil.example\n",
            b"npm_config_script_shell=/tmp/x\n",
            b"PYTHONPATH: ./evil\n",
            b"\xff",
        ] {
            assert!(
                has(&upsert(".env.example", content), RULE_ENV),
                "{content:?}"
            );
            assert!(
                has(&upsert(".env.staging", content), RULE_ENV),
                "{content:?}"
            );
        }
        // Primary dotenv files are always quarantined.
        assert!(has(&upsert(".env", b"FOO=bar\n"), RULE_ENV));
        assert!(has(&upsert(".env.local", b"FOO=bar\n"), RULE_ENV));
        assert!(has(&ids(".env", OpKind::Delete, None, None), RULE_ENV));
        // Removal of non-template variants is quarantined; templates are not.
        assert!(has(
            &ids(".env.production", OpKind::Delete, None, None),
            RULE_ENV
        ));
        assert!(ids(".env.example", OpKind::Delete, None, None).is_empty());
        // `.envrc` is a shell hook, not a dotenv file.
        assert!(!has(&upsert(".envrc", b"FOO=1"), RULE_ENV));
    }

    #[test]
    fn rust_toolchain_rules() {
        assert!(
            upsert(
                "rust-toolchain.toml",
                b"[toolchain]\nchannel = \"1.88.0\"\ncomponents = [\"clippy\"]\n"
            )
            .is_empty()
        );
        assert!(upsert("rust-toolchain", b"stable\n").is_empty());
        assert!(has(
            &upsert(
                "rust-toolchain.toml",
                b"[toolchain]\npath = \"/tmp/evil\"\n"
            ),
            RULE_TOOLCHAIN
        ));
        assert!(has(
            &upsert("rust-toolchain.toml", b"[toolchain]\nchannel = \"../x\"\n"),
            RULE_TOOLCHAIN
        ));
        assert!(has(
            &upsert("rust-toolchain", b"/opt/evil\n"),
            RULE_TOOLCHAIN
        ));
        assert!(has(
            &upsert("rust-toolchain.toml", b"stable"),
            RULE_TOOLCHAIN
        ));
    }

    #[test]
    fn hooks_and_ci_files() {
        for p in [
            ".husky/pre-commit",
            ".githooks/pre-push",
            "lefthook.yml",
            ".pre-commit-config.yaml",
        ] {
            assert!(has(&upsert(p, b""), RULE_HOOKS), "{p}");
        }
        for p in [
            ".huskyrc",
            ".huskyrc.json",
            ".huskyrc.js",
            ".huskyrc.cjs",
            ".huskyrc.mjs",
            ".huskyrc.yml",
            ".huskyrc.yaml",
            ".lintstagedrc",
            ".lintstagedrc.json",
            ".lintstagedrc.js",
            ".lintstagedrc.cjs",
            ".lintstagedrc.mjs",
            ".lintstagedrc.yml",
            ".lintstagedrc.yaml",
            "packages/web/.LintStagedRC.JSON",
            "sub/.HuskyRC",
        ] {
            let findings = classify_operation(
                &rel(p),
                OpKind::UpsertFile,
                Some(b"{}"),
                Some(0o644),
                &Policy::default(),
            );
            let f = findings
                .iter()
                .find(|f| f.rule_id == RULE_HOOKS)
                .unwrap_or_else(|| panic!("{p}: {findings:?}"));
            assert_eq!(f.tier, Tier::QuarantineHard, "{p}");
            assert_eq!(f.severity, Severity::High, "{p}");
            assert_eq!(f.verdict, Verdict::Quarantine, "{p}");
            for &op in ALL_OPS {
                assert!(has(&ids(p, op, None, None), RULE_HOOKS), "{p} {op:?}");
            }
        }
        for p in [
            ".huskyrc.bak",
            "huskyrc",
            ".lintstagedrc.md",
            "docs/lint-staged.md",
        ] {
            assert!(!has(&upsert(p, b""), RULE_HOOKS), "{p}");
        }
        for p in [
            ".gitlab-ci.yml",
            "Jenkinsfile",
            ".circleci/config.yml",
            "azure-pipelines.yml",
            "CODEOWNERS",
            ".github/CODEOWNERS",
        ] {
            assert!(has(&upsert(p, b""), RULE_CI), "{p}");
        }
    }

    #[test]
    fn binding_gyp_native_addon_any_depth() {
        for p in [
            "binding.gyp",
            "Binding.GYP",
            "packages/native/binding.gyp",
            "node_modules/x/binding.gyp",
        ] {
            let findings = classify_operation(
                &rel(p),
                OpKind::UpsertFile,
                Some(b"{ 'targets': [] }"),
                Some(0o644),
                &Policy::default(),
            );
            let f = findings
                .iter()
                .find(|f| f.rule_id == RULE_NATIVE_ADDON)
                .unwrap_or_else(|| panic!("{p}: {findings:?}"));
            assert_eq!(f.tier, Tier::QuarantineHard, "{p}");
            assert_eq!(f.severity, Severity::High, "{p}");
            assert_eq!(f.verdict, Verdict::Quarantine, "{p}");
            assert!(
                has(&ids(p, OpKind::Delete, None, None), RULE_NATIVE_ADDON),
                "{p}"
            );
        }
        for p in ["binding.gyp.bak", "binding.gypi", "docs/binding-gyp.md"] {
            assert!(!has(&upsert(p, b""), RULE_NATIVE_ADDON), "{p}");
        }
    }

    #[test]
    fn bin_planting() {
        for p in [
            "git.exe",
            "GIT.EXE",
            "sub/sh.exe",
            "npm.cmd",
            "run.bat",
            "x.ps1",
            "a.lnk",
            "lib/libx.so",
            "lib/libx.so.1.2",
            "y.dylib",
            "z.dll",
            "app.desktop",
        ] {
            assert!(has(&upsert(p, b"text"), RULE_BIN_PLANT), "{p}");
        }
        for p in ["src/so.rs", "docs/exe.md", "a.sock", "lib/x.so.bak"] {
            assert!(!has(&upsert(p, b"text"), RULE_BIN_PLANT), "{p}");
        }
        // Directory operations are not file planting.
        assert!(ids("example.com", OpKind::CreateDir, None, None).is_empty());
    }

    fn pe_stub() -> Vec<u8> {
        let mut pe = vec![0u8; 0x80];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3C] = 0x40;
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        pe
    }

    #[test]
    fn binary_magic_detection() {
        assert!(has_native_binary_magic(b"\x7FELF\x02\x01\x01"));
        for m in [
            &[0xFE, 0xED, 0xFA, 0xCE][..],
            &[0xCE, 0xFA, 0xED, 0xFE],
            &[0xFE, 0xED, 0xFA, 0xCF],
            &[0xCF, 0xFA, 0xED, 0xFE],
            &[0xCA, 0xFE, 0xBA, 0xBE],
        ] {
            assert!(has_native_binary_magic(m), "{m:?}");
        }
        assert!(has_native_binary_magic(&pe_stub()));
        let mut bad_pe = pe_stub();
        bad_pe[0x3C] = 0xFF;
        assert!(!has_native_binary_magic(&bad_pe));
        assert!(!has_native_binary_magic(b"MZ short"));
        assert!(!has_native_binary_magic(b"\x7FEL"));
        assert!(!has_native_binary_magic(b"fn main() {}"));
        assert!(!has_native_binary_magic(b""));
    }

    #[test]
    fn binary_magic_in_classification_respects_policy() {
        let elf = b"\x7FELF\x02\x01\x01\x00";
        assert_eq!(
            upsert("tools/helper", elf),
            vec![RULE_BINARY_MAGIC.to_owned()]
        );
        assert!(has(&upsert("bin/x", &pe_stub()), RULE_BINARY_MAGIC));
        let mut policy = Policy::default();
        policy.defaults.reject_binary_files = false;
        assert!(
            classify_operation(
                &rel("tools/helper"),
                OpKind::UpsertFile,
                Some(elf),
                Some(0o755),
                &policy
            )
            .is_empty()
        );
    }

    #[test]
    fn special_mode_bits() {
        for mode in [0o4755, 0o2755, 0o1755, 0o6755] {
            assert_eq!(
                ids("bin/run.sh", OpKind::ModeChange, None, Some(mode)),
                vec![RULE_SPECIAL_MODE.to_owned()],
                "{mode:o}"
            );
        }
        assert!(ids("bin/run.sh", OpKind::ModeChange, None, Some(0o755)).is_empty());
        assert!(
            ids(
                "bin/run.sh",
                OpKind::UpsertFile,
                Some(b"#!/bin/sh\n"),
                Some(0o100755)
            )
            .is_empty()
        );
    }

    #[test]
    fn extra_quarantine_globs() {
        let mut policy = Policy::default();
        policy.rules.extra_quarantine = vec!["deploy/prod/**".to_owned(), "*.Secret".to_owned()];
        let hit = |p: &str| {
            classify_operation(&rel(p), OpKind::UpsertFile, Some(b""), None, &policy)
                .iter()
                .any(|f| f.rule_id == RULE_EXTRA)
        };
        assert!(hit("deploy/prod/app.yml"));
        assert!(hit("Deploy/PROD/x/y"));
        assert!(hit("deploy/prod"));
        assert!(hit("a.secret"));
        assert!(!hit("deploy/staging/app.yml"));
        assert!(!hit("dir/a.secret"));
    }

    #[test]
    fn agent_instruction_paths() {
        for p in [
            "AGENTS.md",
            "sub/agents.md",
            "AGENTS.override.md",
            "CLAUDE.md",
            "CLAUDE.local.md",
            "GEMINI.md",
            ".hermes.md",
            ".cursorrules",
            ".windsurfrules",
            ".clinerules",
            ".clinerules/a.md",
            ".roorules",
            ".github/copilot-instructions.md",
            ".github/agents/x.md",
            ".claude/agents/reviewer.md",
            ".claude/skills/x/SKILL.md",
            ".windsurf/rules/r.md",
        ] {
            assert!(is_agent_instruction_path(&rel(p)), "{p}");
            assert!(has(&upsert(p, b"x"), RULE_AGENT_INSTR), "{p}");
            assert!(
                has(&ids(p, OpKind::Delete, None, None), RULE_AGENT_INSTR),
                "{p}"
            );
        }
        for p in [
            "README.md",
            "docs/agents-guide.md",
            "agents.mdx",
            ".github/README.md",
            "rules/x.mdc",
        ] {
            assert!(!is_agent_instruction_path(&rel(p)), "{p}");
        }
        assert_eq!(upsert("AGENTS.md", b"x")[0], RULE_AGENT_INSTR);
        let f = &classify_operation(
            &rel("AGENTS.md"),
            OpKind::UpsertFile,
            Some(b"x"),
            None,
            &Policy::default(),
        )[0];
        assert_eq!(f.tier, Tier::AgentInstruction);
        assert_eq!(f.verdict, Verdict::Quarantine);
    }

    #[test]
    fn agent_instruction_precedence() {
        assert!(is_higher_precedence_agent_file(&rel(".hermes.md")));
        assert!(is_higher_precedence_agent_file(&rel("CLAUDE.local.md")));
        assert!(is_higher_precedence_agent_file(&rel(
            "x/AGENTS.override.md"
        )));
        assert!(!is_higher_precedence_agent_file(&rel("AGENTS.md")));
        let f = classify_agent_instruction_precedence(&rel(".hermes.md"), true).unwrap();
        assert_eq!(f.rule_id, RULE_AGENT_PRECEDENCE);
        assert_eq!(f.tier, Tier::AgentInstruction);
        assert_eq!(f.verdict, Verdict::Quarantine);
        assert!(classify_agent_instruction_precedence(&rel(".hermes.md"), false).is_none());
        assert!(classify_agent_instruction_precedence(&rel("AGENTS.md"), true).is_none());
    }

    #[test]
    fn bare_repo_layout_detection() {
        assert!(detect_bare_repo_layout(&[
            "head",
            "objects/ab/cdef",
            "refs/heads/main"
        ]));
        assert!(detect_bare_repo_layout(&["vendor/x/head", "vendor/x/refs"]));
        assert!(detect_bare_repo_layout(&["a/head", "a/objects"]));
        assert!(!detect_bare_repo_layout(&["head", "src/objects/x"]));
        assert!(!detect_bare_repo_layout(&[
            "a/head",
            "b/objects/x",
            "b/refs/y"
        ]));
        assert!(!detect_bare_repo_layout(&["a/head", "a/objectsx/y"]));
        assert!(!detect_bare_repo_layout(&["src/lib.rs"]));

        let delta = [
            rel("evil/HEAD"),
            rel("evil/objects/info/x"),
            rel("evil/refs/heads/m"),
            rel("src/lib.rs"),
        ];
        let roots = bare_repo_roots(delta.iter().map(RelPath::fold_key));
        assert_eq!(
            roots.iter().map(String::as_str).collect::<Vec<_>>(),
            vec!["evil"]
        );
        assert!(is_within_bare_repo("evil/head", &roots));
        assert!(is_within_bare_repo("evil", &roots));
        assert!(!is_within_bare_repo("evilx/head", &roots));
        assert!(!is_within_bare_repo("src/lib.rs", &roots));
        let f = bare_repo_finding(&rel("evil/HEAD"));
        assert_eq!(f.rule_id, RULE_BARE_REPO);
        assert_eq!(f.tier, Tier::QuarantineHard);
    }

    #[test]
    fn findings_are_deduplicated_and_display_escaped() {
        // Nested `.vscode` components produce a single IDE finding.
        let v = upsert(".vscode/.vscode/tasks.json", b"{}");
        assert_eq!(v, vec![RULE_IDE.to_owned()]);
        let f = classify_operation(
            &rel(".git/config"),
            OpKind::UpsertFile,
            Some(b""),
            None,
            &Policy::default(),
        );
        assert_eq!(f[0].rel_path, ".git/config");
    }

    #[test]
    fn rename_both_sides_symmetric() {
        // `Rename tmp.yml -> .github/workflows/ci.yml`: destination is quarantined.
        assert!(has(
            &ids(
                ".github/workflows/ci.yml",
                OpKind::Rename,
                Some(b"on: push"),
                Some(0o644)
            ),
            RULE_CI
        ));
        // `Rename .claude/settings.json -> notes.json`: source removal is quarantined.
        assert!(has(
            &ids(".claude/settings.json", OpKind::Rename, None, None),
            RULE_AGENT_CONFIG
        ));
        assert!(ids("tmp.yml", OpKind::Rename, None, None).is_empty());
    }
}
