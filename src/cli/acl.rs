//! CLI subcommands for `veco acl`.

use std::fs;
use std::path::PathBuf;

use clap::{Args, Subcommand};

use crate::acl::{AclEngine, AuditFilter, AuditLog, AuthzRequest, Effect, Policy, PolicyRule};
use crate::auth::Principal;
use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::path::RepoPath;
use crate::store::StateStore;

/// ACL policy and authorization inspection commands.
#[derive(Debug, Args)]
pub struct AclCmd {
    /// ACL subcommand.
    #[command(subcommand)]
    pub action: AclAction,
}

/// ACL subcommands.
#[derive(Debug, Subcommand)]
pub enum AclAction {
    /// Check whether a principal is allowed to perform an action on a path.
    Check {
        /// Principal (`anonymous`, `user:<name>`, `service:<name>`, or plain username).
        principal: String,
        /// Action (e.g. `repo:read`, `ref:push`, `ref:force-push`, `patch:merge`).
        action: String,
        /// Repository path (`owner/[folder/]repo`).
        path: String,
        /// Optional Git ref name (e.g. `refs/heads/main`).
        #[arg(long = "ref")]
        ref_name: Option<String>,
    },
    /// Show full step-by-step evaluation trace for an authorization query.
    Explain {
        /// Principal (`anonymous`, `user:<name>`, `service:<name>`, or plain username).
        principal: String,
        /// Action to evaluate.
        action: String,
        /// Repository path.
        path: String,
        /// Optional Git ref name.
        #[arg(long = "ref")]
        ref_name: Option<String>,
    },
    /// List effective permissions across all standard actions for a principal and path.
    Effective {
        /// Principal (`anonymous`, `user:<name>`, `service:<name>`, or plain username).
        principal: String,
        /// Repository path.
        path: String,
        /// Optional Git ref name.
        #[arg(long = "ref")]
        ref_name: Option<String>,
    },
    /// Add or update an allow or deny rule in `policy.toml`.
    Grant {
        /// Unique rule ID.
        #[arg(long)]
        id: String,
        /// Comma-separated principal specs (`user:alice`, `team:acme/robotics`, `@admins`, `*`).
        #[arg(long)]
        principals: String,
        /// Comma-separated path globs (`acme/robotics/**`).
        #[arg(long)]
        paths: String,
        /// Comma-separated action patterns (`repo:read,ref:push`).
        #[arg(long)]
        actions: String,
        /// Optional comma-separated ref globs (`refs/heads/main`).
        #[arg(long)]
        refs: Option<String>,
        /// Create a deny rule instead of allow.
        #[arg(long)]
        deny: bool,
        /// Optional comma-separated bypass principals.
        #[arg(long)]
        bypass: Option<String>,
    },
    /// Remove a rule by ID from `policy.toml`.
    Revoke {
        /// Rule ID to remove.
        id: String,
    },
    /// Inspect, validate, diff, or apply `policy.toml`.
    Policy {
        /// Policy file action.
        #[command(subcommand)]
        action: PolicyFileAction,
    },
    /// Query the append-only authorization audit log (`logs/authz.jsonl`).
    Audit {
        /// Filter by principal substring.
        #[arg(long)]
        principal: Option<String>,
        /// Filter by path substring.
        #[arg(long)]
        path: Option<String>,
        /// Filter by exact action.
        #[arg(long)]
        action: Option<String>,
        /// Only show denied decisions.
        #[arg(long)]
        denied_only: bool,
        /// Maximum number of recent entries to display.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
}

/// `policy.toml` file operations.
#[derive(Debug, Subcommand)]
pub enum PolicyFileAction {
    /// Print the active `policy.toml`.
    Show,
    /// Validate active or specified `policy.toml` file.
    Validate {
        /// Optional path to a candidate policy file.
        file: Option<PathBuf>,
    },
    /// Show line-by-line diff between active policy and candidate file.
    Diff {
        /// Candidate `policy.toml` file.
        file: PathBuf,
    },
    /// Validate and atomically install a candidate `policy.toml`.
    Apply {
        /// Candidate `policy.toml` file.
        file: PathBuf,
    },
}

/// Parses a CLI principal string into a `Principal` using `StateStore`.
pub fn resolve_principal(raw: &str, store: &StateStore) -> Result<Principal> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("anonymous") || trimmed == "anon" {
        return Ok(Principal::Anonymous);
    }
    if let Some(svc) = trimmed.strip_prefix("service:") {
        return Ok(Principal::Service {
            name: svc.to_ascii_lowercase(),
        });
    }
    let username = trimmed.strip_prefix("user:").unwrap_or(trimmed);
    let is_admin = store.get_user(username)?.is_some_and(|u| u.is_admin);
    Ok(Principal::User {
        username: username.to_ascii_lowercase(),
        is_admin,
        token_scopes: None,
        repo_grants: None,
    })
}

/// Executes `veco acl ...`.
pub fn handle_acl(cmd: AclCmd, cfg: &VecoConfig, store: &StateStore, json: bool) -> Result<()> {
    let policy_path = cfg.policy_path();
    match cmd.action {
        AclAction::Check {
            principal,
            action,
            path,
            ref_name,
        } => {
            let policy = Policy::load_or_default(&policy_path)?;
            let engine = AclEngine::new(policy, store.clone());
            let p = resolve_principal(&principal, store)?;
            let rp = RepoPath::parse(&path)?;
            let dec = engine.evaluate(&AuthzRequest {
                principal: p,
                action,
                path: rp,
                ref_name,
                repo: None,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&dec)?);
            } else if dec.allowed {
                println!("ALLOW ({:?}) {}", dec.reason, dec.effective_path);
            } else {
                println!("DENY ({:?}) {}", dec.reason, dec.effective_path);
            }
            if !dec.allowed {
                return Err(VecoError::Forbidden(format!("denied ({:?})", dec.reason)));
            }
            Ok(())
        }
        AclAction::Explain {
            principal,
            action,
            path,
            ref_name,
        } => {
            let policy = Policy::load_or_default(&policy_path)?;
            let engine = AclEngine::new(policy, store.clone());
            let p = resolve_principal(&principal, store)?;
            let rp = RepoPath::parse(&path)?;
            let dec = engine.evaluate(&AuthzRequest {
                principal: p,
                action: action.clone(),
                path: rp,
                ref_name: ref_name.clone(),
                repo: None,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&dec)?);
                return Ok(());
            }
            println!(
                "decision: {} ({:?})",
                if dec.allowed { "ALLOW" } else { "DENY" },
                dec.reason
            );
            println!("path:     {}", dec.effective_path);
            if let Some(r) = ref_name {
                println!("ref:      {r}");
            }
            println!(
                "reqs:     approvals={} ci={} signed={} codeowners={}",
                dec.requirements.require_approvals,
                dec.requirements.require_ci,
                dec.requirements.require_signed_commits,
                dec.requirements.require_codeowners
            );
            println!("trace:");
            for step in &dec.trace {
                println!(
                    "  [{:<7}] {:<24} {}",
                    step.outcome, step.source, step.detail
                );
            }
            Ok(())
        }
        AclAction::Effective {
            principal,
            path,
            ref_name,
        } => {
            let policy = Policy::load_or_default(&policy_path)?;
            let engine = AclEngine::new(policy, store.clone());
            let p = resolve_principal(&principal, store)?;
            let rp = RepoPath::parse(&path)?;
            let map = engine.effective_permissions(&p, &rp, ref_name)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&map)?);
                return Ok(());
            }
            for (act, allowed) in map {
                println!("{:<18} {}", act, if allowed { "ALLOW" } else { "DENY" });
            }
            Ok(())
        }
        AclAction::Grant {
            id,
            principals,
            paths,
            actions,
            refs,
            deny,
            bypass,
        } => {
            let rule = PolicyRule {
                id,
                principals: split_csv(&principals),
                paths: split_csv(&paths),
                refs: refs.as_deref().map(split_csv).unwrap_or_default(),
                actions: split_csv(&actions),
                effect: if deny { Effect::Deny } else { Effect::Allow },
                bypass: bypass.as_deref().map(split_csv).unwrap_or_default(),
                require_approvals: None,
                require_ci: None,
                require_signed_commits: None,
                require_codeowners: None,
                commit_message_regex: None,
            };
            Policy::mutate_locked(&cfg.state_dir, &policy_path, |policy| {
                policy.upsert_rule(rule.clone())
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rule)?);
            } else {
                println!("saved policy rule '{}'", rule.id);
            }
            Ok(())
        }
        AclAction::Revoke { id } => {
            let removed = Policy::mutate_locked(&cfg.state_dir, &policy_path, |policy| {
                policy.remove_rule(&id)
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&removed)?);
            } else {
                println!("removed policy rule '{}'", removed.id);
            }
            Ok(())
        }
        AclAction::Policy { action } => match action {
            PolicyFileAction::Show => {
                let policy = Policy::load_or_default(&policy_path)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&policy)?);
                } else {
                    print!("{}", policy.to_toml()?);
                }
                Ok(())
            }
            PolicyFileAction::Validate { file } => {
                let policy = match file {
                    Some(p) => Policy::from_toml(&fs::read_to_string(p)?)?,
                    None => Policy::load_or_default(&policy_path)?,
                };
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "valid": true,
                            "rules": policy.rules.len(),
                            "groups": policy.groups.len(),
                        }))?
                    );
                } else {
                    println!(
                        "policy valid ({} rules, {} groups)",
                        policy.rules.len(),
                        policy.groups.len()
                    );
                }
                Ok(())
            }
            PolicyFileAction::Diff { file } => {
                let current = Policy::load_or_default(&policy_path)?.to_toml()?;
                let candidate = Policy::from_toml(&fs::read_to_string(&file)?)?.to_toml()?;
                let diff = simple_line_diff(&current, &candidate);
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "changed": current != candidate,
                            "diff": diff,
                        }))?
                    );
                } else if diff.is_empty() {
                    println!("no changes");
                } else {
                    print!("{diff}");
                }
                Ok(())
            }
            PolicyFileAction::Apply { file } => {
                let candidate = Policy::from_toml(&fs::read_to_string(&file)?)?;
                candidate.save_locked(&cfg.state_dir, &policy_path)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&candidate)?);
                } else {
                    println!("applied policy ({} rules)", candidate.rules.len());
                }
                Ok(())
            }
        },
        AclAction::Audit {
            principal,
            path,
            action,
            denied_only,
            limit,
        } => {
            let log = AuditLog::new(&cfg.state_dir);
            let entries = log.query(&AuditFilter {
                principal,
                path,
                action,
                denied_only,
                limit,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entries)?);
                return Ok(());
            }
            for e in entries {
                println!(
                    "{}  {:<5}  {:<18}  {:<14}  {}  ({:?})",
                    e.timestamp.to_rfc3339(),
                    if e.allowed { "ALLOW" } else { "DENY" },
                    e.principal,
                    e.action,
                    e.path,
                    e.reason
                );
            }
            Ok(())
        }
    }
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

pub fn simple_line_diff(old: &str, new: &str) -> String {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let mut out = String::new();
    let max_len = old_lines.len().max(new_lines.len());
    for i in 0..max_len {
        let a = old_lines.get(i).copied();
        let b = new_lines.get(i).copied();
        if a != b {
            if let Some(line) = a {
                out.push_str(&format!("-{line}\n"));
            }
            if let Some(line) = b {
                out.push_str(&format!("+{line}\n"));
            }
        }
    }
    out
}
