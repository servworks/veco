//! Gitolite-grade hierarchical ACL policy model, evaluator, and audit log.

pub mod audit;
pub mod eval;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use globset::{Glob, GlobMatcher};
use serde::{Deserialize, Serialize};

use crate::error::{Result, VecoError};
use crate::path::RepoPath;
use crate::store::{FileLock, lock_file, write_atomic};

pub use audit::{AuditEntry, AuditFilter, AuditLog};
pub use eval::{AclEngine, AuthzRequest, BranchRequirements, Decision, DecisionReason, TraceStep};

/// Policy rule effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// Permit the matched action.
    Allow,
    /// Explicitly deny the matched action (takes precedence over Allow unless bypassed).
    Deny,
}

/// Top-level defaults inside `policy.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyDefaults {
    /// Default repository visibility when neither CLI nor folder default overrides it.
    pub private_by_default: bool,
    /// Default branch name for new repositories.
    pub default_branch: String,
}

impl Default for PolicyDefaults {
    fn default() -> Self {
        Self {
            private_by_default: false,
            default_branch: "main".to_string(),
        }
    }
}

/// Subtree default overrides matching nested folder paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderDefault {
    /// Glob pattern matching repository paths (e.g. `bresilla/private/**`).
    pub pattern: String,
    /// Optional visibility override for repositories under this subtree.
    #[serde(default)]
    pub private: Option<bool>,
    /// Optional default branch override for repositories under this subtree.
    #[serde(default)]
    pub default_branch: Option<String>,
}

/// Single authorization or branch-protection rule in `policy.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    /// Unique human-readable rule identifier.
    pub id: String,
    /// Matched principals (`*`, `$OWNER`, `user:<u`, `team:<org>/<t>`, `org:<o>`, `@<group>`, `service:<s>`).
    pub principals: Vec<String>,
    /// Glob patterns matching canonical repository paths (`**`, `acme/robotics/**`).
    pub paths: Vec<String>,
    /// Optional ref glob patterns (`refs/heads/main`, `refs/tags/*`). Empty matches any ref.
    #[serde(default)]
    pub refs: Vec<String>,
    /// Action patterns (`*`, `repo:*`, `ref:force-push`, `patch:merge`).
    pub actions: Vec<String>,
    /// Allow or Deny (defaults to Allow when used purely for requirements).
    #[serde(default = "default_allow")]
    pub effect: Effect,
    /// Principals allowed to bypass this Deny or requirement rule.
    #[serde(default)]
    pub bypass: Vec<String>,
    /// Minimum patch approvals required for matching ref/action.
    #[serde(default)]
    pub require_approvals: Option<u32>,
    /// Whether green CI checks are required for matching ref/action.
    #[serde(default)]
    pub require_ci: Option<bool>,
    /// Whether GPG/SSH signed commits are required for matching ref/action.
    #[serde(default)]
    pub require_signed_commits: Option<bool>,
    /// Whether approval from matched CODEOWNERS is required for matching ref/action.
    #[serde(default)]
    pub require_codeowners: Option<bool>,
    /// Optional commit-message regex lint enforced on pushes matching this rule.
    #[serde(default)]
    pub commit_message_regex: Option<String>,
}

fn default_allow() -> Effect {
    Effect::Allow
}

/// Complete `policy.toml` document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Policy {
    /// Global policy defaults.
    pub defaults: PolicyDefaults,
    /// Subtree defaults for nested folders.
    #[serde(default)]
    pub folder_defaults: Vec<FolderDefault>,
    /// Named local ACL groups (`group_name -> [principal_specs]`).
    #[serde(default)]
    pub groups: BTreeMap<String, Vec<String>>,
    /// Ordered list of authorization and branch-protection rules.
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
}

impl Policy {
    /// Builds a clean starter policy matching veco's standard conventions.
    pub fn starter() -> Self {
        Self {
            defaults: PolicyDefaults::default(),
            folder_defaults: Vec::new(),
            groups: BTreeMap::new(),
            rules: vec![
                PolicyRule {
                    id: "admins-all".to_string(),
                    principals: vec!["@admins".to_string()],
                    paths: vec!["**".to_string()],
                    refs: Vec::new(),
                    actions: vec!["*".to_string()],
                    effect: Effect::Allow,
                    bypass: Vec::new(),
                    require_approvals: None,
                    require_ci: None,
                    require_signed_commits: None,
                    require_codeowners: None,
                    commit_message_regex: None,
                },
                PolicyRule {
                    id: "owner-own-namespace".to_string(),
                    principals: vec!["$OWNER".to_string()],
                    paths: vec!["**".to_string()],
                    refs: Vec::new(),
                    actions: vec![
                        "repo:*".to_string(),
                        "folder:*".to_string(),
                        "desk:*".to_string(),
                        "ref:*".to_string(),
                        "tag:*".to_string(),
                        "issue:*".to_string(),
                        "patch:*".to_string(),
                        "release:*".to_string(),
                        "webhook:*".to_string(),
                        "mirror:admin".to_string(),
                        "radicle:admin".to_string(),
                    ],
                    effect: Effect::Allow,
                    bypass: Vec::new(),
                    require_approvals: None,
                    require_ci: None,
                    require_signed_commits: None,
                    require_codeowners: None,
                    commit_message_regex: None,
                },
                PolicyRule {
                    id: "protect-main".to_string(),
                    principals: vec!["*".to_string()],
                    paths: vec!["**".to_string()],
                    refs: vec!["refs/heads/main".to_string()],
                    actions: vec!["ref:force-push".to_string(), "ref:delete".to_string()],
                    effect: Effect::Deny,
                    bypass: vec!["@admins".to_string()],
                    require_approvals: None,
                    require_ci: None,
                    require_signed_commits: None,
                    require_codeowners: None,
                    commit_message_regex: None,
                },
            ],
        }
    }

    /// Loads `policy.toml` from `path`, returning `Policy::starter()` when absent.
    pub fn load_or_default(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::starter());
        }
        let text = fs::read_to_string(path)?;
        let policy: Self = toml::from_str(&text)?;
        policy.validate()?;
        Ok(policy)
    }

    /// Parses and validates a `policy.toml` string.
    pub fn from_toml(text: &str) -> Result<Self> {
        let policy: Self = toml::from_str(text)?;
        policy.validate()?;
        Ok(policy)
    }

    /// Serializes this policy to TOML text.
    pub fn to_toml(&self) -> Result<String> {
        Ok(toml::to_string_pretty(self)?)
    }

    /// Validates and atomically writes `policy.toml` to `path`.
    pub fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let text = self.to_toml()?;
        write_atomic(path, text.as_bytes(), false)
    }

    /// Acquires the shared policy lock, validates, and atomically writes `policy.toml`.
    pub fn save_locked(&self, state_dir: &Path, policy_path: &Path) -> Result<()> {
        let _lock = FileLock::exclusive(&lock_file(state_dir, "policy"))?;
        self.save(policy_path)
    }

    /// Runs a read-modify-write mutation on `policy.toml` under an exclusive advisory lock.
    pub fn mutate_locked<T, F>(state_dir: &Path, policy_path: &Path, f: F) -> Result<T>
    where
        F: FnOnce(&mut Policy) -> Result<T>,
    {
        let _lock = FileLock::exclusive(&lock_file(state_dir, "policy"))?;
        let mut policy = Self::load_or_default(policy_path)?;
        let out = f(&mut policy)?;
        policy.save(policy_path)?;
        Ok(out)
    }

    /// Rewrites repo-scoped collaborator and branch-protection rules when a repository moves.
    pub fn migrate_repo_rules(
        &mut self,
        old_canonical: &str,
        new_canonical: &str,
        owner_changed: bool,
    ) -> bool {
        let old_collab = format!("collab:{old_canonical}:");
        let old_deny = format!("protect-deny:{old_canonical}:");
        let old_req = format!("protect-req:{old_canonical}:");
        let mut changed = false;

        let mut next = Vec::with_capacity(self.rules.len());
        for mut rule in self.rules.drain(..) {
            if let Some(suffix) = rule.id.strip_prefix(&old_collab) {
                changed = true;
                if owner_changed {
                    continue;
                }
                rule.id = format!("collab:{new_canonical}:{suffix}");
                for p in &mut rule.paths {
                    if p == old_canonical {
                        *p = new_canonical.to_string();
                    }
                }
            } else if let Some(suffix) = rule.id.strip_prefix(&old_deny) {
                changed = true;
                rule.id = format!("protect-deny:{new_canonical}:{suffix}");
                for p in &mut rule.paths {
                    if p == old_canonical {
                        *p = new_canonical.to_string();
                    }
                }
            } else if let Some(suffix) = rule.id.strip_prefix(&old_req) {
                changed = true;
                rule.id = format!("protect-req:{new_canonical}:{suffix}");
                for p in &mut rule.paths {
                    if p == old_canonical {
                        *p = new_canonical.to_string();
                    }
                }
            }
            next.push(rule);
        }
        self.rules = next;
        changed
    }

    /// Removes repo-scoped collaborator and branch-protection rules when a repository is trashed.
    pub fn remove_repo_rules(&mut self, canonical: &str) -> bool {
        let collab = format!("collab:{canonical}:");
        let deny = format!("protect-deny:{canonical}:");
        let req = format!("protect-req:{canonical}:");
        let before = self.rules.len();
        self.rules.retain(|r| {
            !r.id.starts_with(&collab) && !r.id.starts_with(&deny) && !r.id.starts_with(&req)
        });
        self.rules.len() != before
    }

    /// Validates all rule IDs, globs, and group references.
    pub fn validate(&self) -> Result<()> {
        let mut seen_ids = BTreeSet::new();

        for fd in &self.folder_defaults {
            compile_glob(&fd.pattern)?;
        }

        // Detect cycles in `@group` definitions.
        for group_name in self.groups.keys() {
            let mut visiting = BTreeSet::new();
            self.check_group_cycles(group_name, &mut visiting)?;
        }

        for rule in &self.rules {
            if rule.id.trim().is_empty() {
                return Err(VecoError::InvalidInput("policy rule missing id".into()));
            }
            if !seen_ids.insert(rule.id.clone()) {
                return Err(VecoError::Conflict(format!(
                    "duplicate policy rule id: {}",
                    rule.id
                )));
            }
            if rule.principals.is_empty() {
                return Err(VecoError::InvalidInput(format!(
                    "rule '{}' must specify at least one principal",
                    rule.id
                )));
            }
            if rule.paths.is_empty() {
                return Err(VecoError::InvalidInput(format!(
                    "rule '{}' must specify at least one path pattern",
                    rule.id
                )));
            }
            if rule.actions.is_empty() {
                return Err(VecoError::InvalidInput(format!(
                    "rule '{}' must specify at least one action",
                    rule.id
                )));
            }
            for pat in &rule.paths {
                compile_glob(pat)?;
            }
            for pat in &rule.refs {
                compile_glob(pat)?;
            }
            if let Some(ref re_pat) = rule.commit_message_regex
                && !re_pat.trim().is_empty()
            {
                regex::Regex::new(re_pat.trim()).map_err(|e| {
                    VecoError::InvalidInput(format!(
                        "rule '{}' has invalid commit_message_regex '{}': {e}",
                        rule.id, re_pat
                    ))
                })?;
            }
            for pat in &rule.actions {
                compile_glob(pat)?;
            }
        }
        Ok(())
    }

    fn check_group_cycles(&self, name: &str, visiting: &mut BTreeSet<String>) -> Result<()> {
        if !visiting.insert(name.to_string()) {
            return Err(VecoError::InvalidInput(format!(
                "cyclic group reference involving '@{name}'"
            )));
        }
        if let Some(members) = self.groups.get(name) {
            for m in members {
                if let Some(nested) = m.strip_prefix('@') {
                    self.check_group_cycles(nested, visiting)?;
                }
            }
        }
        visiting.remove(name);
        Ok(())
    }

    /// Resolves effective `(private, default_branch)` for a repository path using `folder_defaults`.
    pub fn resolve_folder_defaults(&self, repo_path: &RepoPath) -> (bool, String) {
        let canonical = repo_path.parent_repo().canonical();
        let mut private = self.defaults.private_by_default;
        let mut branch = self.defaults.default_branch.clone();
        for fd in &self.folder_defaults {
            if let Ok(matcher) = compile_glob(&fd.pattern)
                && matcher.is_match(&canonical)
            {
                if let Some(p) = fd.private {
                    private = p;
                }
                if let Some(ref b) = fd.default_branch {
                    branch = b.clone();
                }
            }
        }
        (private, branch)
    }

    /// Inserts or replaces a rule by ID.
    pub fn upsert_rule(&mut self, rule: PolicyRule) -> Result<()> {
        if let Some(existing) = self.rules.iter_mut().find(|r| r.id == rule.id) {
            *existing = rule;
        } else {
            self.rules.push(rule);
        }
        self.validate()
    }

    /// Removes a rule by ID.
    pub fn remove_rule(&mut self, id: &str) -> Result<PolicyRule> {
        let pos = self
            .rules
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| VecoError::NotFound(format!("policy rule not found: {id}")))?;
        Ok(self.rules.remove(pos))
    }
}

/// Compiles a glob expression using `globset`.
pub(crate) fn compile_glob(pattern: &str) -> Result<GlobMatcher> {
    let glob = Glob::new(pattern)
        .map_err(|e| VecoError::InvalidInput(format!("invalid glob '{pattern}': {e}")))?;
    Ok(glob.compile_matcher())
}
