//! Append-only authorization audit log (`logs/authz.jsonl`) writer and query filter.

use std::fs;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::acl::{Decision, DecisionReason};
use crate::error::Result;
use crate::store::{append_jsonl, lock_file};

/// Single authorization audit event persisted in `logs/authz.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Event timestamp.
    pub timestamp: DateTime<Utc>,
    /// Principal label (`user:alice`, `deploy:<uuid>`, `anonymous`).
    pub principal: String,
    /// Action requested.
    pub action: String,
    /// Effective repository path.
    pub path: String,
    /// Optional Git ref name.
    #[serde(default)]
    pub ref_name: Option<String>,
    /// Final authorization decision.
    pub allowed: bool,
    /// Decision reason code.
    pub reason: DecisionReason,
}

/// Filter parameters for querying `logs/authz.jsonl`.
#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    /// Match entries whose principal contains this substring.
    pub principal: Option<String>,
    /// Match entries whose path contains this substring.
    pub path: Option<String>,
    /// Match entries whose action equals this string.
    pub action: Option<String>,
    /// Return only denied decisions.
    pub denied_only: bool,
    /// Maximum number of most-recent entries to return.
    pub limit: usize,
}

/// Handle to `state_dir/logs/authz.jsonl`.
#[derive(Debug, Clone)]
pub struct AuditLog {
    state_dir: PathBuf,
}

impl AuditLog {
    /// Opens an audit log rooted at `state_dir`.
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
        }
    }

    fn log_path(&self) -> PathBuf {
        self.state_dir.join("logs").join("authz.jsonl")
    }

    /// Appends a decision entry to `logs/authz.jsonl`.
    pub fn record(
        &self,
        principal: &str,
        action: &str,
        ref_name: Option<&str>,
        decision: &Decision,
    ) -> Result<()> {
        let entry = AuditEntry {
            timestamp: Utc::now(),
            principal: principal.to_string(),
            action: action.to_string(),
            path: decision.effective_path.clone(),
            ref_name: ref_name.map(ToString::to_string),
            allowed: decision.allowed,
            reason: decision.reason,
        };
        append_jsonl(
            &self.log_path(),
            &lock_file(&self.state_dir, "authz_log"),
            &entry,
        )
    }

    /// Queries audit entries in reverse chronological order.
    pub fn query(&self, filter: &AuditFilter) -> Result<Vec<AuditEntry>> {
        let path = self.log_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let text = fs::read_to_string(&path)?;
        let mut results = Vec::new();
        for line in text.lines().rev() {
            if line.trim().is_empty() {
                continue;
            }
            let Ok(entry) = serde_json::from_str::<AuditEntry>(line) else {
                continue;
            };
            if filter.denied_only && entry.allowed {
                continue;
            }
            if let Some(ref p) = filter.principal
                && !entry
                    .principal
                    .to_ascii_lowercase()
                    .contains(&p.to_ascii_lowercase())
            {
                continue;
            }
            if let Some(ref path_f) = filter.path
                && !entry
                    .path
                    .to_ascii_lowercase()
                    .contains(&path_f.to_ascii_lowercase())
            {
                continue;
            }
            if let Some(ref act) = filter.action
                && entry.action != *act
            {
                continue;
            }
            results.push(entry);
            if filter.limit > 0 && results.len() >= filter.limit {
                break;
            }
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::BranchRequirements;
    use tempfile::tempdir;

    #[test]
    fn audit_log_records_and_filters_entries() {
        let tmp = tempdir().unwrap();
        let log = AuditLog::new(tmp.path());

        let allow = Decision {
            allowed: true,
            reason: DecisionReason::RuleAllow,
            requirements: BranchRequirements::default(),
            trace: Vec::new(),
            effective_path: "bresilla/veco".to_string(),
        };
        let deny = Decision {
            allowed: false,
            reason: DecisionReason::RuleDeny,
            requirements: BranchRequirements::default(),
            trace: Vec::new(),
            effective_path: "bresilla/veco".to_string(),
        };
        log.record("user:alice", "repo:read", None, &allow).unwrap();
        log.record("user:bob", "ref:force-push", Some("refs/heads/main"), &deny)
            .unwrap();

        let denied = log
            .query(&AuditFilter {
                denied_only: true,
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0].principal, "user:bob");
    }
}
