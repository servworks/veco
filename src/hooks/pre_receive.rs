//! Fail-closed `pre-receive` Git hook enforcing internal ref hygiene, ACL rules, and branch protections.

use std::io::{self, BufRead};
use std::path::Path;
use std::process::Command;

use crate::acl::{AclEngine, AuditLog, AuthzRequest, Policy};
use crate::auth::Principal;
use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::events::RefUpdate;
use crate::path::{RepoPath, is_desk_ref, is_internal_ref};
use crate::store::{StateStore, TokenScope};

const ZERO_OID: &str = "0000000000000000000000000000000000000000";

/// Reads Git push options exported by `git-receive-pack` (`GIT_PUSH_OPTION_COUNT` / `GIT_PUSH_OPTION_<i>`).
pub fn read_push_options_from_env() -> Vec<String> {
    let count = std::env::var("GIT_PUSH_OPTION_COUNT")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let mut out = Vec::with_capacity(count.min(64));
    for idx in 0..count.min(64) {
        if let Ok(val) = std::env::var(format!("GIT_PUSH_OPTION_{idx}")) {
            let trimmed = val.trim().to_string();
            if !trimmed.is_empty() {
                out.push(trimmed);
            }
        }
    }
    out
}

/// Parses `<old_oid> <new_oid> <ref_name>` lines from Git hook stdin.
pub fn parse_hook_lines(input: &str) -> Result<Vec<RefUpdate>> {
    let mut updates = Vec::new();
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let (Some(old_oid), Some(new_oid), Some(ref_name)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return Err(VecoError::InvalidInput(format!(
                "malformed hook line: {trimmed}"
            )));
        };
        updates.push(RefUpdate {
            old_oid: old_oid.to_string(),
            new_oid: new_oid.to_string(),
            ref_name: ref_name.to_string(),
        });
    }
    Ok(updates)
}

/// Reconstructs the acting `Principal` from hook environment variables (fail-closed if absent).
pub fn principal_from_env(store: &StateStore) -> Result<Principal> {
    let raw = std::env::var("VECO_PRINCIPAL")
        .map_err(|_| VecoError::Forbidden("missing VECO_PRINCIPAL (fail-closed)".to_string()))?;
    parse_principal_env(&raw, store)
}

/// Reconstructs a `Principal` from a serialized label and optional env scope metadata.
pub fn parse_principal_env(raw: &str, _store: &StateStore) -> Result<Principal> {
    if let Some(username) = raw.strip_prefix("user:") {
        let is_admin = std::env::var("VECO_IS_ADMIN")
            .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let token_scopes = match std::env::var("VECO_TOKEN_SCOPES") {
            Ok(val) if !val.trim().is_empty() => {
                let parsed: Result<Vec<TokenScope>> =
                    val.split(',').map(TokenScope::parse).collect();
                Some(parsed?)
            }
            _ => None,
        };
        let repo_grants = match std::env::var("VECO_JWT_REPOS") {
            Ok(val) if !val.trim().is_empty() => Some(serde_json::from_str(&val).map_err(|e| {
                VecoError::Forbidden(format!("invalid VECO_JWT_REPOS (fail-closed): {e}"))
            })?),
            _ => None,
        };
        return Ok(Principal::User {
            username: username.to_ascii_lowercase(),
            is_admin,
            token_scopes,
            repo_grants,
        });
    }
    if let Some(key_id_str) = raw.strip_prefix("deploy:") {
        let key_id = uuid::Uuid::parse_str(key_id_str)
            .map_err(|_| VecoError::Forbidden("invalid deploy key id in VECO_PRINCIPAL".into()))?;
        let repo_uuid_str = std::env::var("VECO_DEPLOY_REPO_UUID")
            .map_err(|_| VecoError::Forbidden("missing VECO_DEPLOY_REPO_UUID".into()))?;
        let repo_uuid = uuid::Uuid::parse_str(&repo_uuid_str)
            .map_err(|_| VecoError::Forbidden("invalid VECO_DEPLOY_REPO_UUID".into()))?;
        let writable = std::env::var("VECO_DEPLOY_WRITABLE")
            .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        return Ok(Principal::DeployKey {
            key_id,
            repo_uuid,
            writable,
        });
    }
    if let Some(svc) = raw.strip_prefix("service:") {
        return Ok(Principal::Service {
            name: svc.to_ascii_lowercase(),
        });
    }
    Err(VecoError::Forbidden(format!(
        "unrecognized principal '{raw}' (fail-closed)"
    )))
}

/// Evaluates all ref updates in a push against internal ref rules, ACL policy, and audit log.
pub fn check_pre_receive(
    cfg: &VecoConfig,
    store: &StateStore,
    bare_dir: &Path,
    repo_path: &RepoPath,
    principal: &Principal,
    updates: &[RefUpdate],
) -> Result<()> {
    let policy = Policy::load_or_default(&cfg.policy_path())?;
    let engine = AclEngine::new(policy, store.clone());
    let audit = AuditLog::new(&cfg.state_dir);
    let repo_rec = store.get_repo_by_path(repo_path)?;

    if let Some(max_repo_mb) = cfg.limits.max_repo_mb
        && updates.iter().any(|u| u.new_oid != ZERO_OID)
    {
        let current_bytes = dir_disk_bytes(bare_dir);
        let limit_bytes = max_repo_mb.saturating_mul(1024 * 1024);
        if current_bytes > limit_bytes {
            return Err(VecoError::Forbidden(format!(
                "push rejected: repository disk usage ({} MiB) exceeds quota ({max_repo_mb} MiB)",
                current_bytes / (1024 * 1024)
            )));
        }
    }

    for upd in updates {
        if is_internal_ref(&upd.ref_name) {
            return Err(VecoError::Forbidden(format!(
                "ref '{}' is an internal protected namespace",
                upd.ref_name
            )));
        }

        let action = classify_ref_action(bare_dir, upd);
        let decision = engine.evaluate(&AuthzRequest {
            principal: principal.clone(),
            action: action.to_string(),
            path: repo_path.clone(),
            ref_name: Some(upd.ref_name.clone()),
            repo: repo_rec.clone(),
        })?;

        let _ = audit.record(&principal.label(), action, Some(&upd.ref_name), &decision);

        if !decision.allowed {
            return Err(VecoError::Forbidden(format!(
                "push rejected on '{}' ({action}): {:?}",
                upd.ref_name, decision.reason
            )));
        }

        if let Some(max_push_mb) = cfg.limits.max_push_mb
            && upd.new_oid != ZERO_OID
        {
            let mut cmd = Command::new("git");
            cmd.arg("--git-dir")
                .arg(bare_dir)
                .args(["rev-list", "--objects", "--disk-usage"]);
            if upd.old_oid == ZERO_OID {
                cmd.args([upd.new_oid.as_str(), "--not", "--all"]);
            } else {
                cmd.arg(format!("{}..{}", upd.old_oid, upd.new_oid));
            }
            let out = cmd.output()?;
            if !out.status.success() {
                return Err(VecoError::Forbidden(format!(
                    "push rejected on '{}': failed to measure push object size",
                    upd.ref_name
                )));
            }
            let push_bytes = String::from_utf8_lossy(&out.stdout)
                .trim()
                .parse::<u64>()
                .map_err(|_| {
                    VecoError::Forbidden(format!(
                        "push rejected on '{}': unreadable push object size output",
                        upd.ref_name
                    ))
                })?;
            let limit_bytes = max_push_mb.saturating_mul(1024 * 1024);
            if push_bytes > limit_bytes {
                return Err(VecoError::Forbidden(format!(
                    "push rejected on '{}': push size ({} MiB) exceeds max_push_mb ({max_push_mb} MiB)",
                    upd.ref_name,
                    push_bytes / (1024 * 1024)
                )));
            }
        }

        let lint_patterns = decision
            .requirements
            .all_commit_message_regexes(cfg.limits.commit_message_regex.as_deref());
        if !lint_patterns.is_empty()
            && upd.new_oid != ZERO_OID
            && upd.ref_name.starts_with("refs/heads/")
        {
            let compiled: Vec<(&str, regex::Regex)> = lint_patterns
                .into_iter()
                .map(|pat| {
                    regex::Regex::new(pat).map(|re| (pat, re)).map_err(|e| {
                        VecoError::InvalidInput(format!(
                            "invalid commit_message_regex '{pat}': {e}"
                        ))
                    })
                })
                .collect::<Result<_>>()?;
            let mut cmd = Command::new("git");
            cmd.arg("--git-dir").arg(bare_dir).args([
                "log",
                "--max-count=1000",
                "--format=%H%x1f%s%x00",
            ]);
            if upd.old_oid == ZERO_OID {
                cmd.args([upd.new_oid.as_str(), "--not", "--all"]);
            } else {
                cmd.arg(format!("{}..{}", upd.old_oid, upd.new_oid));
            }
            let out = cmd.output()?;
            if !out.status.success() {
                return Err(VecoError::Forbidden(format!(
                    "push rejected on '{}': failed to inspect commit messages",
                    upd.ref_name
                )));
            }
            for rec in String::from_utf8_lossy(&out.stdout).split('\0') {
                let rec = rec.trim_start_matches(['\r', '\n']);
                if rec.is_empty() {
                    continue;
                }
                let Some((cid, subject)) = rec.split_once('\x1f') else {
                    continue;
                };
                for (pat, re) in &compiled {
                    if !re.is_match(subject) {
                        return Err(VecoError::Forbidden(format!(
                            "push rejected on '{}': commit {cid} subject '{subject}' does not match policy regex '{pat}'",
                            upd.ref_name
                        )));
                    }
                }
            }
        }

        // Enforce `require_ci` on direct pushes when configured and not bypassed.
        if decision.requirements.require_ci && upd.new_oid != ZERO_OID {
            let checks_ok = repo_rec.as_ref().is_some_and(|r| {
                let matching: Vec<_> = r
                    .ci_statuses
                    .iter()
                    .filter(|s| s.commit == upd.new_oid)
                    .collect();
                !matching.is_empty() && matching.iter().all(|s| s.state == "success")
            });
            if !checks_ok {
                return Err(VecoError::Forbidden(format!(
                    "push rejected on '{}': passing CI required for {}",
                    upd.ref_name, upd.new_oid
                )));
            }
        }

        // Enforce `require_signed_commits` on direct pushes when configured and not bypassed.
        if decision.requirements.require_signed_commits
            && upd.new_oid != ZERO_OID
            && upd.ref_name.starts_with("refs/heads/")
        {
            let mut cmd = Command::new("git");
            cmd.arg("--git-dir")
                .arg(bare_dir)
                .args(["rev-list", "--max-count=1000"]);
            if upd.old_oid == ZERO_OID {
                cmd.args([upd.new_oid.as_str(), "--not", "--all"]);
            } else {
                cmd.arg(format!("{}..{}", upd.old_oid, upd.new_oid));
            }
            let out = cmd.output()?;
            if !out.status.success() {
                return Err(VecoError::Forbidden(format!(
                    "push rejected on '{}': failed to inspect commit signatures",
                    upd.ref_name
                )));
            }
            for cid in String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
            {
                let sig = crate::git::verify::verify_commit_signature_in_dir(bare_dir, cid, store)?;
                if !sig.verified {
                    return Err(VecoError::Forbidden(format!(
                        "push rejected on '{}': commit {cid} failed signature verification ({})",
                        upd.ref_name, sig.reason
                    )));
                }
            }
        }
    }

    for opt in read_push_options_from_env() {
        if let Some(val) = opt.strip_prefix("repo.private=") {
            if !matches!(val, "true" | "false") {
                return Err(VecoError::InvalidInput(format!(
                    "invalid push option repo.private={val} (expected true or false)"
                )));
            }
            let dec = engine.evaluate(&AuthzRequest {
                principal: principal.clone(),
                action: "repo:admin".to_string(),
                path: repo_path.clone(),
                ref_name: None,
                repo: repo_rec.clone(),
            })?;
            let _ = audit.record(&principal.label(), "repo:admin", None, &dec);
            if !dec.allowed {
                return Err(VecoError::Forbidden(format!(
                    "push option '{opt}' denied: {:?}",
                    dec.reason
                )));
            }
        } else if opt == "patch.create" {
            let dec = engine.evaluate(&AuthzRequest {
                principal: principal.clone(),
                action: "patch:write".to_string(),
                path: repo_path.clone(),
                ref_name: None,
                repo: repo_rec.clone(),
            })?;
            let _ = audit.record(&principal.label(), "patch:write", None, &dec);
            if !dec.allowed {
                return Err(VecoError::Forbidden(format!(
                    "push option 'patch.create' denied: {:?}",
                    dec.reason
                )));
            }
        }
    }

    Ok(())
}

/// Classifies a ref transition into its exact ACL action string.
pub fn classify_ref_action(bare_dir: &Path, upd: &RefUpdate) -> &'static str {
    if upd.ref_name.starts_with("refs/tags/") {
        if upd.new_oid == ZERO_OID {
            "tag:delete"
        } else {
            "tag:create"
        }
    } else if upd.new_oid == ZERO_OID {
        "ref:delete"
    } else if upd.old_oid == ZERO_OID || is_ancestor(bare_dir, &upd.old_oid, &upd.new_oid) {
        if is_desk_ref(&upd.ref_name) {
            "desk:write"
        } else {
            "ref:push"
        }
    } else {
        "ref:force-push"
    }
}

fn dir_disk_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

fn is_ancestor(bare_dir: &Path, old_oid: &str, new_oid: &str) -> bool {
    Command::new("git")
        .arg("--git-dir")
        .arg(bare_dir)
        .arg("merge-base")
        .arg("--is-ancestor")
        .arg(old_oid)
        .arg(new_oid)
        .status()
        .is_ok_and(|s| s.success())
}

/// Runs the `pre-receive` hook reading ref updates from stdin.
pub fn run_from_stdin(cfg: &VecoConfig, store: &StateStore) -> Result<()> {
    let repo_path_str = std::env::var("VECO_REPO_PATH")
        .map_err(|_| VecoError::Forbidden("missing VECO_REPO_PATH (fail-closed)".into()))?;
    let repo_path = RepoPath::parse_transport(&repo_path_str)?;
    let principal = principal_from_env(store)?;
    let bare_dir = std::env::var("GIT_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| repo_path.bare_disk_path(&cfg.repos_dir));

    let mut input = String::new();
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        input.push_str(&line?);
        input.push('\n');
    }
    let updates = parse_hook_lines(&input)?;
    check_pre_receive(cfg, store, &bare_dir, &repo_path, &principal, &updates)
}
