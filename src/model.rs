use std::collections::BTreeMap;
use std::fmt;

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Allow,
    Ask,
    Deny,
}

impl fmt::Display for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::Allow => "allow",
            Self::Ask => "ask",
            Self::Deny => "deny",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::Info => "info",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMatch {
    pub id: String,
    pub action: Decision,
    pub severity: Severity,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evaluation {
    pub decision: Decision,
    pub matches: Vec<RuleMatch>,
    pub used_default: bool,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct RedactionStats {
    pub total: usize,
    pub by_kind: BTreeMap<String, usize>,
}

impl RedactionStats {
    pub fn record(&mut self, kind: &str) {
        self.total += 1;
        *self.by_kind.entry(kind.to_string()).or_insert(0) += 1;
    }

    pub fn merge(&mut self, other: &Self) {
        self.total += other.total;
        for (k, v) in &other.by_kind {
            *self.by_kind.entry(k.clone()).or_insert(0) += v;
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts: String,
    pub mode: String,
    pub cwd: String,
    pub command: String,
    pub decision: Decision,
    pub executed: bool,
    pub matched_rules: Vec<String>,
    pub exit_code: Option<i32>,
    pub duration_ms: u128,
    pub redactions: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub redaction_kinds: BTreeMap<String, usize>,
}
