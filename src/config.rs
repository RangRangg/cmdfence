use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::model::{Decision, Severity};

pub const DEFAULT_ENTROPY_THRESHOLD: f64 = 4.2;

pub const STARTER_CONFIG: &str = r#"# cmdfence policy configuration
# Place this file in a repository root as .cmdfence.toml,
# or pass it explicitly with --config.

# Action when no rule matches: "allow", "ask", or "deny"
default_action = "allow"

# Enable the built-in destructive command and secret-path rules
use_builtins = true

# Optional list of built-in rule IDs to skip (for example ["env-dump"])
disable_builtins = []

# Glob patterns matched against the full normalized command
allow_commands = []
ask_commands = []
deny_commands = []

# Extra sensitive file globs to block in command arguments and hook file paths
protected_paths = []

# Safe filename globs exempted from built-in protected path checks
allowed_paths = [".env.example", ".env.sample", ".env.template"]

# Strip credential-like env vars from spawned commands by default
scrub_env = false
keep_env = []

# Redact secrets from stdout and stderr streams
redact_output = true
entropy_check = true
entropy_threshold = 4.2

# Optional custom audit log path (defaults to local user data dir)
# audit_log = ".cmdfence/audit.jsonl"

# Example custom rule:
# [[rules]]
# id = "no-prod-deploy"
# action = "deny"
# severity = "high"
# pattern = "(?i)\\bdeploy\\b.*\\bprod\\b"
# reason = "Production deploys must run from CI."

# Example custom redaction regex:
# [[redact_patterns]]
# name = "internal-token"
# pattern = "inttok_[A-Za-z0-9]{24,}"
"#;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomRule {
    pub id: String,
    pub action: Decision,
    #[serde(default = "default_severity")]
    pub severity: Severity,
    pub pattern: String,
    pub reason: String,
}

fn default_severity() -> Severity {
    Severity::Medium
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomRedactPattern {
    pub name: String,
    pub pattern: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub default_action: Decision,
    pub use_builtins: bool,
    pub disable_builtins: Vec<String>,
    pub allow_commands: Vec<String>,
    pub ask_commands: Vec<String>,
    pub deny_commands: Vec<String>,
    pub protected_paths: Vec<String>,
    pub allowed_paths: Vec<String>,
    pub scrub_env: bool,
    pub keep_env: Vec<String>,
    pub redact_output: bool,
    pub entropy_check: bool,
    pub entropy_threshold: f64,
    pub audit_log: Option<PathBuf>,
    pub rules: Vec<CustomRule>,
    pub redact_patterns: Vec<CustomRedactPattern>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            default_action: Decision::Allow,
            use_builtins: true,
            disable_builtins: Vec::new(),
            allow_commands: Vec::new(),
            ask_commands: Vec::new(),
            deny_commands: Vec::new(),
            protected_paths: Vec::new(),
            allowed_paths: vec![
                ".env.example".to_string(),
                ".env.sample".to_string(),
                ".env.template".to_string(),
            ],
            scrub_env: false,
            keep_env: Vec::new(),
            redact_output: true,
            entropy_check: true,
            entropy_threshold: DEFAULT_ENTROPY_THRESHOLD,
            audit_log: None,
            rules: Vec::new(),
            redact_patterns: Vec::new(),
        }
    }
}

impl Config {
    pub fn load(explicit: Option<&Path>, cwd: &Path) -> Result<Self> {
        if let Some(path) = explicit {
            return read_file(path);
        }

        // Walk upward to pick up a repo-root .cmdfence.toml when running from a subdirectory.
        let mut cursor = Some(cwd);
        while let Some(dir) = cursor {
            let candidate = dir.join(".cmdfence.toml");
            if candidate.is_file() {
                return read_file(&candidate);
            }
            if dir.join(".git").exists() {
                break;
            }
            cursor = dir.parent();
        }

        if let Some(cfg_dir) = dirs::config_dir() {
            let global = cfg_dir.join("cmdfence").join("config.toml");
            if global.is_file() {
                return read_file(&global);
            }
        }

        Ok(Self::default())
    }
}

fn read_file(path: &Path) -> Result<Config> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read config {}", path.display()))?;
    toml::from_str(&raw).with_context(|| format!("failed to parse config {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starter_config_parses_cleanly() {
        let cfg: Config = toml::from_str(STARTER_CONFIG).unwrap();
        assert_eq!(cfg.default_action, Decision::Allow);
        assert!(cfg.use_builtins);
        assert!(cfg.redact_output);
    }

    #[test]
    fn rejects_unknown_keys() {
        let err = toml::from_str::<Config>("bogus = true").unwrap_err();
        assert!(err.to_string().contains("unknown field"));
    }
}
