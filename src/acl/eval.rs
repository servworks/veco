//! Deterministic ACL evaluator, explanation trace, and hard security invariants.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::acl::{Effect, Policy, PolicyRule, compile_glob};
use crate::auth::{Principal, VecoRepoPermExt};
use crate::error::Result;
use crate::path::{RepoPath, is_internal_ref};
use crate::store::{OrgRole, RepoRecord, StateStore, TeamPermission};

/// Standard action catalog evaluated by `veco acl effective`.
pub const STANDARD_ACTIONS: &[&str] = &[
    "repo:read",
    "repo:write",
    "repo:create",
    "repo:mv",
    "repo:trash",
    "repo:restore",
    "repo:purge",
    "repo:archive",
    "desk:write",
    "ref:push",
    "ref:force-push",
    "ref:delete",
    "tag:create",
    "tag:delete",
    "issue:read",
    "issue:write",
    "patch:read",
    "patch:write",
    "patch:review",
    "patch:merge",
    "release:read",
    "release:write",
    "webhook:admin",
    "mirror:admin",
    "radicle:admin",
];

/// Input authorization query evaluated against `Policy` and `StateStore`.
#[derive(Debug, Clone)]
pub struct AuthzRequest {
    /// Authenticated or anonymous caller.
    pub principal: Principal,
    /// Requested action (e.g. `repo:read`, `ref:push`, `ref:force-push`, `patch:merge`).
    pub action: String,
    /// Target repository path (wiki paths inherit parent repository ACL).
    pub path: RepoPath,
    /// Optional Git reference name (`refs/heads/main`, `refs/tags/v1.0.0`).
    pub ref_name: Option<String>,
    /// Optional preloaded repository metadata (loaded from store if omitted).
    pub repo: Option<RepoRecord>,
}

/// Branch and merge requirements aggregated from matching policy rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchRequirements {
    /// Minimum number of approving reviews required.
    pub require_approvals: u32,
    /// Whether green CI check statuses are required.
    pub require_ci: bool,
    /// Whether signed commits are required.
    pub require_signed_commits: bool,
    /// Whether approval from matched CODEOWNERS is required.
    #[serde(default)]
    pub require_codeowners: bool,
    /// Optional commit-message regex lint enforced on matching pushes (last matched rule for compatibility).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_message_regex: Option<String>,
    /// All commit-message regex patterns aggregated monotonically across matching rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commit_message_regexes: Vec<String>,
}

impl BranchRequirements {
    /// Returns all effective commit-message regex patterns (rule patterns + optional global limit).
    pub fn all_commit_message_regexes<'a>(&'a self, global: Option<&'a str>) -> Vec<&'a str> {
        let mut out: Vec<&'a str> = Vec::new();
        for pat in &self.commit_message_regexes {
            let trimmed = pat.trim();
            if !trimmed.is_empty() && !out.contains(&trimmed) {
                out.push(trimmed);
            }
        }
        if let Some(pat) = self.commit_message_regex.as_deref().map(str::trim)
            && !pat.is_empty()
            && !out.contains(&pat)
        {
            out.push(pat);
        }
        if let Some(pat) = global.map(str::trim)
            && !pat.is_empty()
            && !out.contains(&pat)
        {
            out.push(pat);
        }
        out
    }
}

/// Primary reason classifying the final authorization decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionReason {
    /// Allowed by an explicit policy rule.
    RuleAllow,
    /// Allowed by implicit organization team membership permission.
    TeamAllow,
    /// Allowed as read access on a public repository.
    PublicReadAllow,
    /// Denied by an explicit policy rule.
    RuleDeny,
    /// Blocked because the target ref is an internal veco/forge/cob ref.
    InternalRefBlocked,
    /// Blocked because the repository is archived.
    ArchivedLock,
    /// Blocked because the PAT's scopes do not cover the requested action.
    TokenScopeDenied,
    /// Blocked because a deploy key is bound to another repository or is read-only.
    DeployKeyDenied,
    /// Denied because no rule granted permission (fail-closed default).
    DefaultDeny,
}

/// Single step recorded in an authorization explanation trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceStep {
    /// Source identifier (`invariant:*`, `rule:<id>`, `team:<org>/<team>`, `public-read`, `default`).
    pub source: String,
    /// Outcome (`allow`, `deny`, `bypass`, `require`, `info`).
    pub outcome: String,
    /// Human-readable explanation detail.
    pub detail: String,
}

/// Final authorization decision with deterministic explanation trace and requirements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    /// Whether the request is permitted.
    pub allowed: bool,
    /// High-level reason for the outcome.
    pub reason: DecisionReason,
    /// Aggregated branch/merge requirements.
    pub requirements: BranchRequirements,
    /// Ordered explanation trace.
    pub trace: Vec<TraceStep>,
    /// Effective normalized repository path (parent repo for wikis).
    pub effective_path: String,
}

/// Deterministic ACL evaluation engine.
#[derive(Debug, Clone)]
pub struct AclEngine {
    policy: Policy,
    store: StateStore,
}

impl AclEngine {
    /// Creates an ACL engine from a policy and state store.
    pub fn new(policy: Policy, store: StateStore) -> Self {
        Self { policy, store }
    }

    /// Returns a reference to the loaded policy.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Evaluates an authorization request with full fail-closed invariants and trace.
    pub fn evaluate(&self, req: &AuthzRequest) -> Result<Decision> {
        let parent_path = req.path.parent_repo();
        let canonical_path = parent_path.canonical();
        let mut trace = Vec::new();
        let mut requirements = BranchRequirements::default();

        if req.path.is_wiki() {
            trace.push(TraceStep {
                source: "invariant:wiki-inherit".to_string(),
                outcome: "info".to_string(),
                detail: format!("wiki inherits ACL from parent repository {canonical_path}"),
            });
        }

        // Load repository record if not preloaded.
        let repo = match &req.repo {
            Some(r) => Some(r.clone()),
            None => self.store.get_repo_by_path(&parent_path)?,
        };

        // Invariant 1: Block client writes/deletes to internal ref namespaces.
        if let Some(ref ref_name) = req.ref_name
            && is_internal_ref(ref_name)
            && is_mutating_action(&req.action)
        {
            trace.push(TraceStep {
                source: "invariant:ref-hygiene".to_string(),
                outcome: "deny".to_string(),
                detail: format!("ref '{ref_name}' is an internal protected namespace"),
            });
            return Ok(Decision {
                allowed: false,
                reason: DecisionReason::InternalRefBlocked,
                requirements,
                trace,
                effective_path: canonical_path,
            });
        }

        // Invariant 2: Archived repositories block all code, ref, COB, release, and wiki writes.
        if let Some(ref r) = repo
            && r.archived
            && is_archived_blocked_action(&req.action)
        {
            trace.push(TraceStep {
                source: "invariant:archived-lock".to_string(),
                outcome: "deny".to_string(),
                detail: format!("repository '{canonical_path}' is archived and read-only"),
            });
            return Ok(Decision {
                allowed: false,
                reason: DecisionReason::ArchivedLock,
                requirements,
                trace,
                effective_path: canonical_path,
            });
        }

        // Invariant 3: Wiki requests must fail closed when parent repository does not exist.
        if req.path.is_wiki() && repo.is_none() {
            trace.push(TraceStep {
                source: "invariant:wiki-inherit".to_string(),
                outcome: "deny".to_string(),
                detail: format!("parent repository '{canonical_path}' does not exist"),
            });
            return Ok(Decision {
                allowed: false,
                reason: DecisionReason::DefaultDeny,
                requirements,
                trace,
                effective_path: canonical_path,
            });
        }

        // Invariant 4: PAT scope intersection (effective = user_permissions ∩ token.scopes).
        if let Principal::User {
            token_scopes: Some(scopes),
            ..
        } = &req.principal
            && !scopes.iter().any(|s| s.allows_action(&req.action))
        {
            trace.push(TraceStep {
                source: "invariant:pat-scope".to_string(),
                outcome: "deny".to_string(),
                detail: format!(
                    "token scopes {:?} do not permit action '{}'",
                    scopes, req.action
                ),
            });
            return Ok(Decision {
                allowed: false,
                reason: DecisionReason::TokenScopeDenied,
                requirements,
                trace,
                effective_path: canonical_path,
            });
        }

        // Invariant 4b: JWT `veco.repos` glob grant restriction (OR-merged across matching globs).
        if !req.principal.is_admin()
            && let Principal::User {
                repo_grants: Some(grants),
                ..
            } = &req.principal
            && !grants.is_empty()
        {
            let perm = crate::auth::jwt::eval_repo_grants(grants, &canonical_path);
            if !perm.allows_action(&req.action) {
                trace.push(TraceStep {
                    source: "invariant:jwt-repos".to_string(),
                    outcome: "deny".to_string(),
                    detail: format!(
                        "JWT repo grants do not permit '{}' on '{}'",
                        req.action, canonical_path
                    ),
                });
                return Ok(Decision {
                    allowed: false,
                    reason: DecisionReason::TokenScopeDenied,
                    requirements,
                    trace,
                    effective_path: canonical_path,
                });
            }
        }

        // Invariant 5: Deploy keys are strictly bound to one repo_uuid and ro/rw capability.
        if let Principal::DeployKey {
            repo_uuid,
            writable,
            ..
        } = &req.principal
        {
            let Some(ref r) = repo else {
                trace.push(TraceStep {
                    source: "invariant:deploy-key".to_string(),
                    outcome: "deny".to_string(),
                    detail: "deploy key cannot access nonexistent repository".to_string(),
                });
                return Ok(Decision {
                    allowed: false,
                    reason: DecisionReason::DeployKeyDenied,
                    requirements,
                    trace,
                    effective_path: canonical_path,
                });
            };
            if r.uuid != *repo_uuid {
                trace.push(TraceStep {
                    source: "invariant:deploy-key".to_string(),
                    outcome: "deny".to_string(),
                    detail: format!(
                        "deploy key bound to {} cannot access {} ({})",
                        repo_uuid, canonical_path, r.uuid
                    ),
                });
                return Ok(Decision {
                    allowed: false,
                    reason: DecisionReason::DeployKeyDenied,
                    requirements,
                    trace,
                    effective_path: canonical_path,
                });
            }
            let permitted_by_key = match req.action.as_str() {
                "repo:read" => true,
                "repo:write" | "desk:write" | "ref:push" | "ref:force-push" | "ref:delete"
                | "tag:create" | "tag:delete" => *writable,
                _ => false,
            };
            if !permitted_by_key {
                trace.push(TraceStep {
                    source: "invariant:deploy-key".to_string(),
                    outcome: "deny".to_string(),
                    detail: format!(
                        "deploy key (writable={writable}) does not permit '{}'",
                        req.action
                    ),
                });
                return Ok(Decision {
                    allowed: false,
                    reason: DecisionReason::DeployKeyDenied,
                    requirements,
                    trace,
                    effective_path: canonical_path,
                });
            }
        }

        // Build principal identity set (user, orgs, teams, groups, $OWNER).
        let identities = self.expand_identities(&req.principal, &parent_path)?;

        let mut explicit_allow = false;
        let mut explicit_deny = false;

        // Evaluate all matching policy rules deterministically.
        for rule in &self.policy.rules {
            if !rule_matches(
                rule,
                &identities,
                &canonical_path,
                req.ref_name.as_deref(),
                &req.action,
            )? {
                continue;
            }

            let bypassed = !rule.bypass.is_empty()
                && rule
                    .bypass
                    .iter()
                    .any(|b| principal_spec_matches(b, &identities));

            // Collect branch/merge requirements unless bypassed.
            if !bypassed {
                if let Some(n) = rule.require_approvals {
                    requirements.require_approvals = requirements.require_approvals.max(n);
                    trace.push(TraceStep {
                        source: format!("rule:{}", rule.id),
                        outcome: "require".to_string(),
                        detail: format!("requires at least {n} approval(s)"),
                    });
                }
                if rule.require_ci == Some(true) {
                    requirements.require_ci = true;
                    trace.push(TraceStep {
                        source: format!("rule:{}", rule.id),
                        outcome: "require".to_string(),
                        detail: "requires passing CI checks".to_string(),
                    });
                }
                if rule.require_signed_commits == Some(true) {
                    requirements.require_signed_commits = true;
                    trace.push(TraceStep {
                        source: format!("rule:{}", rule.id),
                        outcome: "require".to_string(),
                        detail: "requires signed commits".to_string(),
                    });
                }
                if rule.require_codeowners == Some(true) {
                    requirements.require_codeowners = true;
                    trace.push(TraceStep {
                        source: format!("rule:{}", rule.id),
                        outcome: "require".to_string(),
                        detail: "requires CODEOWNERS approval".to_string(),
                    });
                }
                if let Some(ref pat) = rule.commit_message_regex
                    && !pat.trim().is_empty()
                {
                    let trimmed = pat.trim().to_string();
                    requirements.commit_message_regex = Some(trimmed.clone());
                    if !requirements.commit_message_regexes.contains(&trimmed) {
                        requirements.commit_message_regexes.push(trimmed);
                    }
                    trace.push(TraceStep {
                        source: format!("rule:{}", rule.id),
                        outcome: "require".to_string(),
                        detail: format!("requires commit message matching '{pat}'"),
                    });
                }
            }

            match rule.effect {
                Effect::Deny => {
                    if bypassed {
                        trace.push(TraceStep {
                            source: format!("rule:{}", rule.id),
                            outcome: "bypass".to_string(),
                            detail: format!("deny rule '{}' bypassed by principal", rule.id),
                        });
                    } else {
                        explicit_deny = true;
                        trace.push(TraceStep {
                            source: format!("rule:{}", rule.id),
                            outcome: "deny".to_string(),
                            detail: format!("explicitly denied by rule '{}'", rule.id),
                        });
                    }
                }
                Effect::Allow => {
                    // Apply Allow only for rules without requirement-only fields.
                    let req_only = rule.require_approvals.is_some()
                        || rule.require_ci.is_some()
                        || rule.require_signed_commits.is_some()
                        || rule.require_codeowners.is_some()
                        || rule.commit_message_regex.is_some();
                    if !req_only {
                        explicit_allow = true;
                        trace.push(TraceStep {
                            source: format!("rule:{}", rule.id),
                            outcome: "allow".to_string(),
                            detail: format!("allowed by rule '{}'", rule.id),
                        });
                    }
                }
            }
        }

        // Explicit deny always overrides any allow.
        if explicit_deny {
            return Ok(Decision {
                allowed: false,
                reason: DecisionReason::RuleDeny,
                requirements,
                trace,
                effective_path: canonical_path,
            });
        }

        // Deploy key passed invariant checks and survived explicit deny rules.
        if matches!(req.principal, Principal::DeployKey { .. }) {
            trace.push(TraceStep {
                source: "invariant:deploy-key".to_string(),
                outcome: "allow".to_string(),
                detail: "allowed by repository-scoped deploy key".to_string(),
            });
            return Ok(Decision {
                allowed: true,
                reason: DecisionReason::RuleAllow,
                requirements,
                trace,
                effective_path: canonical_path,
            });
        }

        if explicit_allow {
            return Ok(Decision {
                allowed: true,
                reason: DecisionReason::RuleAllow,
                requirements,
                trace,
                effective_path: canonical_path,
            });
        }

        // Explicit JWT `veco.repos` grant (after passing all explicit deny rules and invariants).
        if let Principal::User {
            repo_grants: Some(grants),
            ..
        } = &req.principal
            && !grants.is_empty()
        {
            let perm = crate::auth::jwt::eval_repo_grants(grants, &canonical_path);
            if perm.allows_action(&req.action) {
                trace.push(TraceStep {
                    source: "jwt:repos".to_string(),
                    outcome: "allow".to_string(),
                    detail: format!(
                        "allowed by OR-merged JWT repo grants on '{}'",
                        canonical_path
                    ),
                });
                return Ok(Decision {
                    allowed: true,
                    reason: DecisionReason::RuleAllow,
                    requirements,
                    trace,
                    effective_path: canonical_path,
                });
            }
        }

        // Organization team fallback permissions for repositories under that org.
        if let Principal::User { username, .. } = &req.principal
            && let Some(org) = self.store.get_org(&parent_path.owner().to_lower())?
        {
            for team in &org.teams {
                if team
                    .members
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(username))
                    && team_permission_allows(team.permission, &req.action)
                {
                    trace.push(TraceStep {
                        source: format!("team:{}/{}", org.name, team.name),
                        outcome: "allow".to_string(),
                        detail: format!(
                            "allowed by org team '{}/{}' ({:?})",
                            org.name, team.name, team.permission
                        ),
                    });
                    return Ok(Decision {
                        allowed: true,
                        reason: DecisionReason::TeamAllow,
                        requirements,
                        trace,
                        effective_path: canonical_path,
                    });
                }
            }
        }

        // Public repository read access (unless denied above).
        if let Some(ref r) = repo
            && !r.private
            && is_public_read_action(&req.action)
        {
            trace.push(TraceStep {
                source: "public-read".to_string(),
                outcome: "allow".to_string(),
                detail: format!("public repository '{}' permits '{}'", r.path, req.action),
            });
            return Ok(Decision {
                allowed: true,
                reason: DecisionReason::PublicReadAllow,
                requirements,
                trace,
                effective_path: canonical_path,
            });
        }

        trace.push(TraceStep {
            source: "default".to_string(),
            outcome: "deny".to_string(),
            detail: "no matching allow rule (fail-closed default deny)".to_string(),
        });
        Ok(Decision {
            allowed: false,
            reason: DecisionReason::DefaultDeny,
            requirements,
            trace,
            effective_path: canonical_path,
        })
    }

    /// Evaluates every standard action for a principal on a target repository/ref.
    pub fn effective_permissions(
        &self,
        principal: &Principal,
        path: &RepoPath,
        ref_name: Option<String>,
    ) -> Result<BTreeMap<String, bool>> {
        let mut map = BTreeMap::new();
        for action in STANDARD_ACTIONS {
            let decision = self.evaluate(&AuthzRequest {
                principal: principal.clone(),
                action: (*action).to_string(),
                path: path.clone(),
                ref_name: ref_name.clone(),
                repo: None,
            })?;
            map.insert((*action).to_string(), decision.allowed);
        }
        Ok(map)
    }

    /// Expands a principal into all matched identity tokens (`user:*`, `team:*`, `org:*`, `@group`, `$OWNER`, `*`).
    fn expand_identities(
        &self,
        principal: &Principal,
        path: &RepoPath,
    ) -> Result<BTreeSet<String>> {
        let mut ids = BTreeSet::new();
        ids.insert("*".to_string());

        let repo_owner = path.owner().to_lower();
        match principal {
            Principal::Anonymous => {
                ids.insert("anonymous".to_string());
            }
            Principal::User { username, .. } => {
                let u = username.to_ascii_lowercase();
                ids.insert(format!("user:{u}"));
                if principal.is_admin() {
                    ids.insert("@admins".to_string());
                }
                if u == repo_owner {
                    ids.insert("$OWNER".to_string());
                }
                for org in self.store.list_orgs()? {
                    if let Some(member) = org
                        .members
                        .iter()
                        .find(|m| m.username.eq_ignore_ascii_case(&u))
                    {
                        ids.insert(format!("org:{}", org.name));
                        if org.name == repo_owner && member.role == OrgRole::Owner {
                            ids.insert("$OWNER".to_string());
                        }
                    }
                    for team in &org.teams {
                        if team.members.iter().any(|m| m.eq_ignore_ascii_case(&u)) {
                            ids.insert(format!("team:{}/{}", org.name, team.name));
                        }
                    }
                }
            }
            Principal::DeployKey { key_id, .. } => {
                ids.insert(format!("deploy:{key_id}"));
            }
            Principal::Service { name } => {
                ids.insert(format!("service:{}", name.to_ascii_lowercase()));
            }
        }

        // Fixed-point expansion of local policy `@groups`.
        let mut changed = true;
        while changed {
            changed = false;
            for (group, members) in &self.policy.groups {
                let group_token = format!("@{group}");
                if ids.contains(&group_token) {
                    continue;
                }
                if members.iter().any(|m| principal_spec_matches(m, &ids)) {
                    ids.insert(group_token);
                    changed = true;
                }
            }
        }
        Ok(ids)
    }
}

fn rule_matches(
    rule: &PolicyRule,
    identities: &BTreeSet<String>,
    canonical_path: &str,
    ref_name: Option<&str>,
    action: &str,
) -> Result<bool> {
    if !rule
        .principals
        .iter()
        .any(|p| principal_spec_matches(p, identities))
    {
        return Ok(false);
    }

    let mut path_ok = false;
    for pat in &rule.paths {
        if compile_glob(pat)?.is_match(canonical_path) {
            path_ok = true;
            break;
        }
    }
    if !path_ok {
        return Ok(false);
    }

    if !rule.refs.is_empty() {
        let Some(rname) = ref_name else {
            return Ok(false);
        };
        let mut ref_ok = false;
        for pat in &rule.refs {
            if compile_glob(pat)?.is_match(rname) {
                ref_ok = true;
                break;
            }
        }
        if !ref_ok {
            return Ok(false);
        }
    }

    let mut action_ok = false;
    for pat in &rule.actions {
        let matcher = compile_glob(pat)?;
        if matcher.is_match(action)
            || (action == "desk:write"
                && rule.effect == Effect::Allow
                && rule.refs.is_empty()
                && (matcher.is_match("ref:push") || matcher.is_match("repo:write")))
        {
            action_ok = true;
            break;
        }
    }
    Ok(action_ok)
}

fn principal_spec_matches(spec: &str, identities: &BTreeSet<String>) -> bool {
    if spec == "*" {
        return true;
    }
    if spec == "$OWNER" {
        return identities.contains("$OWNER");
    }
    identities.contains(&spec.to_ascii_lowercase()) || identities.contains(spec)
}

fn is_mutating_action(action: &str) -> bool {
    !is_public_read_action(action) && action != "acl:check" && action != "acl:explain"
}

fn is_public_read_action(action: &str) -> bool {
    matches!(
        action,
        "repo:read" | "folder:read" | "issue:read" | "patch:read" | "release:read"
    )
}

fn is_archived_blocked_action(action: &str) -> bool {
    matches!(
        action,
        "repo:write"
            | "desk:write"
            | "ref:push"
            | "ref:force-push"
            | "ref:delete"
            | "tag:create"
            | "tag:delete"
            | "issue:write"
            | "patch:write"
            | "patch:review"
            | "patch:merge"
            | "release:write"
            | "wiki:write"
    )
}

fn team_permission_allows(perm: TeamPermission, action: &str) -> bool {
    match perm {
        TeamPermission::Read => is_public_read_action(action),
        TeamPermission::Write => {
            is_public_read_action(action)
                || matches!(
                    action,
                    "repo:write"
                        | "desk:write"
                        | "ref:push"
                        | "tag:create"
                        | "issue:write"
                        | "patch:write"
                        | "patch:review"
                        | "patch:merge"
                        | "release:write"
                        | "wiki:write"
                )
        }
        TeamPermission::Admin => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthService;
    use crate::config::VecoConfig;
    use crate::events::EventBus;
    use crate::git::RepoManager;
    use crate::store::{OrgVisibility, TokenScope};
    use ssh_key::PublicKey;
    use tempfile::tempdir;

    fn setup_fixture() -> (tempfile::TempDir, VecoConfig, StateStore, RepoManager) {
        let tmp = tempdir().unwrap();
        let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
        let store = StateStore::open(&cfg.state_dir).unwrap();
        store
            .create_user("bresilla", None, None, true, false)
            .unwrap();
        store
            .create_user("alice", None, None, false, false)
            .unwrap();
        store.create_user("bob", None, None, false, false).unwrap();
        store
            .create_org("acme", None, None, OrgVisibility::Public, Some("bresilla"))
            .unwrap();
        store
            .create_org_team("acme", "robotics", None, TeamPermission::Write)
            .unwrap();
        store.add_team_member("acme", "robotics", "alice").unwrap();
        let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());
        (tmp, cfg, store, mgr)
    }

    #[test]
    fn matrix_policy_evaluation_invariants_and_bypass() {
        let (_tmp, _cfg, store, mgr) = setup_fixture();

        let pub_rp = RepoPath::parse("acme/robotics/arm").unwrap();
        let priv_rp = RepoPath::parse("bresilla/private/secret").unwrap();
        let pub_repo = mgr.create_repo(&pub_rp, Some(false), None, None).unwrap();
        let _priv_repo = mgr.create_repo(&priv_rp, Some(true), None, None).unwrap();

        let policy_toml = r#"
[defaults]
private_by_default = false
default_branch = "main"

[[folder_defaults]]
pattern = "bresilla/private/**"
private = true

[groups]
admins = ["user:bresilla"]
ci = ["service:cast"]

[[rules]]
id = "admins-all"
principals = ["@admins"]
paths = ["**"]
actions = ["*"]
effect = "allow"

[[rules]]
id = "owner-own-namespace"
principals = ["$OWNER"]
paths = ["**"]
actions = ["repo:*", "ref:*", "tag:*", "issue:*", "patch:*"]
effect = "allow"

[[rules]]
id = "robotics-subtree"
principals = ["team:acme/robotics"]
paths = ["acme/robotics/**"]
actions = ["repo:read", "repo:write", "ref:push", "issue:*", "patch:*"]
effect = "allow"

[[rules]]
id = "protect-main"
principals = ["*"]
paths = ["**"]
refs = ["refs/heads/main"]
actions = ["ref:force-push", "ref:delete"]
effect = "deny"
bypass = ["@admins"]

[[rules]]
id = "require-ci-prod"
principals = ["*"]
paths = ["acme/robotics/**"]
refs = ["refs/heads/main"]
actions = ["patch:merge", "ref:push"]
require_approvals = 1
require_ci = true
"#;
        let policy = Policy::from_toml(policy_toml).unwrap();
        let (is_priv, _) = policy.resolve_folder_defaults(&priv_rp);
        assert!(is_priv);

        let engine = AclEngine::new(policy, store.clone());

        // Anonymous can read public repo, denied on private repo.
        assert!(
            engine
                .evaluate(&AuthzRequest {
                    principal: Principal::Anonymous,
                    action: "repo:read".into(),
                    path: pub_rp.clone(),
                    ref_name: None,
                    repo: None,
                })
                .unwrap()
                .allowed
        );
        assert!(
            !engine
                .evaluate(&AuthzRequest {
                    principal: Principal::Anonymous,
                    action: "repo:read".into(),
                    path: priv_rp.clone(),
                    ref_name: None,
                    repo: None,
                })
                .unwrap()
                .allowed
        );

        // Alice (in team:acme/robotics) can push to main (with requirements), denied force-push.
        let alice = Principal::User {
            username: "alice".into(),
            is_admin: false,
            token_scopes: None,
            repo_grants: None,
        };
        let push_dec = engine
            .evaluate(&AuthzRequest {
                principal: alice.clone(),
                action: "ref:push".into(),
                path: pub_rp.clone(),
                ref_name: Some("refs/heads/main".into()),
                repo: None,
            })
            .unwrap();
        assert!(push_dec.allowed);
        assert_eq!(push_dec.requirements.require_approvals, 1);
        assert!(push_dec.requirements.require_ci);

        let force_dec = engine
            .evaluate(&AuthzRequest {
                principal: alice.clone(),
                action: "ref:force-push".into(),
                path: pub_rp.clone(),
                ref_name: Some("refs/heads/main".into()),
                repo: None,
            })
            .unwrap();
        assert!(!force_dec.allowed);
        assert_eq!(force_dec.reason, DecisionReason::RuleDeny);

        // Admin bypasses protect-main deny.
        let admin = Principal::User {
            username: "bresilla".into(),
            is_admin: true,
            token_scopes: None,
            repo_grants: None,
        };
        assert!(
            engine
                .evaluate(&AuthzRequest {
                    principal: admin.clone(),
                    action: "ref:force-push".into(),
                    path: pub_rp.clone(),
                    ref_name: Some("refs/heads/main".into()),
                    repo: None,
                })
                .unwrap()
                .allowed
        );

        // Internal refs are always blocked even for admin.
        let internal_dec = engine
            .evaluate(&AuthzRequest {
                principal: admin.clone(),
                action: "ref:push".into(),
                path: pub_rp.clone(),
                ref_name: Some("refs/veco/meta".into()),
                repo: None,
            })
            .unwrap();
        assert!(!internal_dec.allowed);
        assert_eq!(internal_dec.reason, DecisionReason::InternalRefBlocked);

        // PAT scope intersection restricts even an admin user.
        let scoped_admin = Principal::User {
            username: "bresilla".into(),
            is_admin: true,
            token_scopes: Some(vec![TokenScope::RepoRead]),
            repo_grants: None,
        };
        let scoped_dec = engine
            .evaluate(&AuthzRequest {
                principal: scoped_admin,
                action: "ref:push".into(),
                path: pub_rp.clone(),
                ref_name: Some("refs/heads/main".into()),
                repo: None,
            })
            .unwrap();
        assert!(!scoped_dec.allowed);
        assert_eq!(scoped_dec.reason, DecisionReason::TokenScopeDenied);

        // Deploy key isolation: bound to pub_repo, denied on priv_rp and denied push when ro.
        let kp = ssh_key::private::Ed25519Keypair::from_seed(&[11u8; 32]);
        let pk = PublicKey::from(kp.public).to_openssh().unwrap();
        let dk = AuthService::new(store.clone())
            .add_deploy_key(pub_repo.uuid, "ro-key", &pk, false)
            .unwrap();
        let dk_principal = Principal::DeployKey {
            key_id: dk.id,
            repo_uuid: pub_repo.uuid,
            writable: false,
        };
        assert!(
            engine
                .evaluate(&AuthzRequest {
                    principal: dk_principal.clone(),
                    action: "repo:read".into(),
                    path: pub_rp.clone(),
                    ref_name: None,
                    repo: None,
                })
                .unwrap()
                .allowed
        );
        assert!(
            !engine
                .evaluate(&AuthzRequest {
                    principal: dk_principal.clone(),
                    action: "ref:push".into(),
                    path: pub_rp.clone(),
                    ref_name: Some("refs/heads/main".into()),
                    repo: None,
                })
                .unwrap()
                .allowed
        );
        assert!(
            !engine
                .evaluate(&AuthzRequest {
                    principal: dk_principal,
                    action: "repo:read".into(),
                    path: priv_rp.clone(),
                    ref_name: None,
                    repo: None,
                })
                .unwrap()
                .allowed
        );

        // Wiki inherits parent ACL (private parent denies anonymous).
        assert!(
            !engine
                .evaluate(&AuthzRequest {
                    principal: Principal::Anonymous,
                    action: "repo:read".into(),
                    path: priv_rp.wiki_repo(),
                    ref_name: None,
                    repo: None,
                })
                .unwrap()
                .allowed
        );

        // Archived repo locks all writes even for admins.
        mgr.set_archived(&pub_rp, true).unwrap();
        let arch_dec = engine
            .evaluate(&AuthzRequest {
                principal: admin,
                action: "ref:push".into(),
                path: pub_rp,
                ref_name: Some("refs/heads/dev".into()),
                repo: None,
            })
            .unwrap();
        assert!(!arch_dec.allowed);
        assert_eq!(arch_dec.reason, DecisionReason::ArchivedLock);
    }

    #[test]
    fn desk_write_scope_and_legacy_policy_compat() {
        let (_tmp, _cfg, store, mgr) = setup_fixture();
        store
            .create_org_team("acme", "observers", None, TeamPermission::Read)
            .unwrap();
        store.add_team_member("acme", "observers", "bob").unwrap();

        let team_rp = RepoPath::parse("acme/robotics/arm").unwrap();
        let priv_rp = RepoPath::parse("bresilla/private/secret").unwrap();
        mgr.create_repo(&team_rp, Some(false), None, None).unwrap();
        mgr.create_repo(&priv_rp, Some(true), None, None).unwrap();

        // Legacy policy without `desk:*` in owner-own-namespace.
        let legacy_policy: Policy = toml::from_str(
            r#"
[[rules]]
id = "owner-legacy"
principals = ["$OWNER"]
paths = ["**"]
actions = ["repo:*", "ref:*", "issue:*", "patch:*"]
effect = "allow"

[[rules]]
id = "bot-desk-only"
principals = ["user:bob"]
paths = ["bresilla/**"]
actions = ["desk:write", "repo:read"]
effect = "allow"

[[rules]]
id = "bot-no-code-push"
principals = ["user:bob"]
paths = ["bresilla/**"]
actions = ["ref:push"]
effect = "deny"
"#,
        )
        .unwrap();
        let engine = AclEngine::new(legacy_policy, store);

        let mut grants = BTreeMap::new();
        grants.insert(
            "bresilla/private/*".to_string(),
            crate::auth::VecoRepoPerm {
                read: true,
                write: true,
                admin: false,
            },
        );
        let owner_desk = Principal::User {
            username: "bresilla".into(),
            is_admin: false,
            token_scopes: Some(vec![TokenScope::DeskWrite]),
            repo_grants: Some(grants),
        };

        assert!(
            engine
                .evaluate(&AuthzRequest {
                    principal: owner_desk.clone(),
                    action: "desk:write".into(),
                    path: priv_rp.clone(),
                    ref_name: Some("refs/desk/state".into()),
                    repo: None,
                })
                .unwrap()
                .allowed
        );
        assert!(
            engine
                .evaluate(&AuthzRequest {
                    principal: owner_desk.clone(),
                    action: "issue:write".into(),
                    path: priv_rp.clone(),
                    ref_name: None,
                    repo: None,
                })
                .unwrap()
                .allowed
        );
        for blocked in [
            "repo:write",
            "repo:create",
            "ref:push",
            "ref:force-push",
            "ref:delete",
            "tag:create",
            "patch:write",
        ] {
            let dec = engine
                .evaluate(&AuthzRequest {
                    principal: owner_desk.clone(),
                    action: blocked.into(),
                    path: priv_rp.clone(),
                    ref_name: Some("refs/heads/main".into()),
                    repo: None,
                })
                .unwrap();
            assert!(!dec.allowed, "desk:write token must deny {blocked}");
            assert_eq!(dec.reason, DecisionReason::TokenScopeDenied);
        }

        // Scoped repo_grants blocks repos outside the granted folder.
        let other_dec = engine
            .evaluate(&AuthzRequest {
                principal: owner_desk.clone(),
                action: "desk:write".into(),
                path: team_rp.clone(),
                ref_name: Some("refs/desk/state".into()),
                repo: None,
            })
            .unwrap();
        assert!(!other_dec.allowed);
        assert_eq!(other_dec.reason, DecisionReason::TokenScopeDenied);

        // Team writer allowed, team reader denied.
        let alice_desk = Principal::User {
            username: "alice".into(),
            is_admin: false,
            token_scopes: Some(vec![TokenScope::DeskWrite]),
            repo_grants: None,
        };
        assert!(
            engine
                .evaluate(&AuthzRequest {
                    principal: alice_desk,
                    action: "desk:write".into(),
                    path: team_rp.clone(),
                    ref_name: Some("refs/desk/state".into()),
                    repo: None,
                })
                .unwrap()
                .allowed
        );
        let bob_desk = Principal::User {
            username: "bob".into(),
            is_admin: false,
            token_scopes: Some(vec![TokenScope::DeskWrite]),
            repo_grants: None,
        };
        assert!(
            !engine
                .evaluate(&AuthzRequest {
                    principal: bob_desk.clone(),
                    action: "desk:write".into(),
                    path: team_rp,
                    ref_name: Some("refs/desk/state".into()),
                    repo: None,
                })
                .unwrap()
                .allowed
        );

        // Explicit RuleDeny on ref:push does not override explicit RuleAllow on desk:write.
        assert!(
            engine
                .evaluate(&AuthzRequest {
                    principal: bob_desk,
                    action: "desk:write".into(),
                    path: priv_rp.clone(),
                    ref_name: Some("refs/desk/state".into()),
                    repo: None,
                })
                .unwrap()
                .allowed
        );

        // Archived repository blocks desk:write.
        mgr.set_archived(&priv_rp, true).unwrap();
        let arch = engine
            .evaluate(&AuthzRequest {
                principal: owner_desk,
                action: "desk:write".into(),
                path: priv_rp,
                ref_name: Some("refs/desk/state".into()),
                repo: None,
            })
            .unwrap();
        assert!(!arch.allowed);
        assert_eq!(arch.reason, DecisionReason::ArchivedLock);
    }

    #[test]
    fn root_and_folder_container_repo_acl_and_token_scoping() {
        let (_tmp, _cfg, store, mgr) = setup_fixture();
        let acme_root = RepoPath::parse("acme").unwrap();
        let bresilla_root = RepoPath::parse("bresilla").unwrap();
        let folder_repo = RepoPath::parse("acme/libs").unwrap();
        let child_repo = RepoPath::parse("acme/libs/core").unwrap();

        mgr.create_repo(&acme_root, Some(true), None, None).unwrap();
        mgr.create_repo(&bresilla_root, Some(true), None, None)
            .unwrap();
        mgr.create_repo(&folder_repo, Some(true), None, None)
            .unwrap();
        mgr.create_repo(&child_repo, Some(true), None, None)
            .unwrap();

        let engine = AclEngine::new(Policy::starter(), store);

        // User owns their own root repo; non-owner is denied.
        let owner = Principal::User {
            username: "bresilla".into(),
            is_admin: false,
            token_scopes: None,
            repo_grants: None,
        };
        let bob = Principal::User {
            username: "bob".into(),
            is_admin: false,
            token_scopes: None,
            repo_grants: None,
        };
        assert!(
            engine
                .evaluate(&AuthzRequest {
                    principal: owner.clone(),
                    action: "repo:write".into(),
                    path: bresilla_root.clone(),
                    ref_name: None,
                    repo: None,
                })
                .unwrap()
                .allowed
        );
        assert!(
            !engine
                .evaluate(&AuthzRequest {
                    principal: bob,
                    action: "repo:read".into(),
                    path: bresilla_root,
                    ref_name: None,
                    repo: None,
                })
                .unwrap()
                .allowed
        );

        // Exact token grant on `acme` allows `acme.git` and denies `acme/libs.git`.
        let mut exact_grants = std::collections::BTreeMap::new();
        exact_grants.insert(
            "acme".to_string(),
            crate::auth::VecoRepoPerm {
                read: true,
                write: true,
                admin: false,
            },
        );
        let exact_tok = Principal::User {
            username: "bresilla".into(),
            is_admin: false,
            token_scopes: None,
            repo_grants: Some(exact_grants),
        };
        assert!(
            engine
                .evaluate(&AuthzRequest {
                    principal: exact_tok.clone(),
                    action: "repo:write".into(),
                    path: acme_root.clone(),
                    ref_name: None,
                    repo: None,
                })
                .unwrap()
                .allowed
        );
        assert!(
            !engine
                .evaluate(&AuthzRequest {
                    principal: exact_tok,
                    action: "repo:read".into(),
                    path: folder_repo.clone(),
                    ref_name: None,
                    repo: None,
                })
                .unwrap()
                .allowed
        );

        // Container + subtree grants (`acme/libs` + `acme/libs/**`) cover both container and children.
        let mut folder_grants = std::collections::BTreeMap::new();
        let rw = crate::auth::VecoRepoPerm {
            read: true,
            write: true,
            admin: false,
        };
        folder_grants.insert("acme/libs".to_string(), rw.clone());
        folder_grants.insert("acme/libs/**".to_string(), rw);
        let folder_tok = Principal::User {
            username: "bresilla".into(),
            is_admin: false,
            token_scopes: None,
            repo_grants: Some(folder_grants),
        };
        assert!(
            engine
                .evaluate(&AuthzRequest {
                    principal: folder_tok.clone(),
                    action: "repo:write".into(),
                    path: folder_repo,
                    ref_name: None,
                    repo: None,
                })
                .unwrap()
                .allowed
        );
        assert!(
            engine
                .evaluate(&AuthzRequest {
                    principal: folder_tok.clone(),
                    action: "repo:write".into(),
                    path: child_repo,
                    ref_name: None,
                    repo: None,
                })
                .unwrap()
                .allowed
        );
        assert!(
            !engine
                .evaluate(&AuthzRequest {
                    principal: folder_tok,
                    action: "repo:read".into(),
                    path: acme_root,
                    ref_name: None,
                    repo: None,
                })
                .unwrap()
                .allowed
        );
    }
}
