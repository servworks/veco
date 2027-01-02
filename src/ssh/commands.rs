//! SSH quick commands (`ssh veco@host whoami|ls|info|create|mv|perm|trash|restore|list-trash|mirror|rad`).

use crate::acl::{AclEngine, AuditLog, AuthzRequest, DecisionReason, Policy};
use crate::auth::Principal;
use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::events::EventBus;
use crate::git::RepoManager;
use crate::path::{NamespacePath, RepoPath};
use crate::radicle::RadicleEngine;
use crate::store::StateStore;

/// Executes an SSH quick command on behalf of an authenticated `Principal`, returning text output.
pub fn execute_ssh_command(
    raw_cmd: &str,
    principal: &Principal,
    cfg: &VecoConfig,
    store: &StateStore,
    bus: &EventBus,
) -> Result<String> {
    let tokens = split_shell_words(raw_cmd);
    if tokens.is_empty() {
        return Ok(help_text(principal));
    }

    let policy = Policy::load_or_default(&cfg.policy_path())?;
    let acl = AclEngine::new(policy, store.clone());
    let audit = AuditLog::new(&cfg.state_dir);
    let repos = RepoManager::new(cfg.clone(), store.clone(), bus.clone());

    match tokens[0].as_str() {
        "help" | "-h" | "--help" => Ok(help_text(principal)),
        "whoami" => {
            let mut out = format!("principal: {}\n", principal.label());
            if let Principal::User { username, .. } = principal {
                out.push_str(&format!(
                    "username:  {username}\nadmin:     {}\n",
                    principal.is_admin()
                ));
            }
            Ok(out)
        }
        "ls" => {
            let ns = tokens.get(1).map(|s| NamespacePath::parse(s)).transpose()?;
            let list = match ns {
                Some(ref prefix) => store.list_repos_in_subtree(prefix)?,
                None => store.list_repos()?,
            };
            let mut out = String::new();
            for r in list {
                if let Ok(rp) = RepoPath::parse(&r.path) {
                    let dec = acl.evaluate(&AuthzRequest {
                        principal: principal.clone(),
                        action: "repo:read".into(),
                        path: rp,
                        ref_name: None,
                        repo: Some(r.clone()),
                    })?;
                    if dec.allowed {
                        out.push_str(&format!(
                            "{:<36} private={:<5} archived={}\n",
                            r.path, r.private, r.archived
                        ));
                    }
                }
            }
            Ok(out)
        }
        "info" => {
            let path_arg = tokens
                .get(1)
                .ok_or_else(|| VecoError::InvalidInput("usage: info <owner/repo>".into()))?;
            let rp = RepoPath::parse(path_arg)?;
            require_acl(&acl, &audit, principal, "repo:read", &rp, None)?;
            let rec = store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            Ok(format!(
                "path:     {}\nuuid:     {}\nprivate:  {}\narchived: {}\nbranch:   {}\nrid:      {}\n",
                rec.path,
                rec.uuid,
                rec.private,
                rec.archived,
                rec.default_branch,
                rec.rid.as_deref().unwrap_or("-")
            ))
        }
        "create" => {
            let path_arg = tokens.get(1).ok_or_else(|| {
                VecoError::InvalidInput("usage: create <owner/repo> [--private|--public]".into())
            })?;
            let rp = RepoPath::parse(path_arg)?;
            require_acl(&acl, &audit, principal, "repo:create", &rp, None)?;
            let private = if tokens.iter().any(|t| t == "--private") {
                Some(true)
            } else if tokens.iter().any(|t| t == "--public") {
                Some(false)
            } else {
                None
            };
            let rec = repos.create_repo(&rp, private, None, None)?;
            Ok(format!("created {} ({})\n", rec.path, rec.uuid))
        }
        "mv" => {
            if tokens.len() < 3 {
                return Err(VecoError::InvalidInput("usage: mv <src> <dst>".into()));
            }
            let src = RepoPath::parse(&tokens[1])?;
            let dst = RepoPath::parse(&tokens[2])?;
            require_acl(&acl, &audit, principal, "repo:mv", &src, None)?;
            require_acl(&acl, &audit, principal, "repo:create", &dst, None)?;
            let rec = repos.move_repo(&src, &dst)?;
            Ok(format!("moved {} -> {}\n", src.canonical(), rec.path))
        }
        "perm" => handle_perm(&tokens[1..], principal, &acl),
        "trash" => {
            let path_arg = tokens
                .get(1)
                .ok_or_else(|| VecoError::InvalidInput("usage: trash <owner/repo>".into()))?;
            let rp = RepoPath::parse(path_arg)?;
            require_acl(&acl, &audit, principal, "repo:trash", &rp, None)?;
            let entry = repos.trash_repo(&rp, &principal.label())?;
            Ok(format!("trashed {} -> {}\n", entry.original_path, entry.id))
        }
        "restore" => {
            let id = tokens
                .get(1)
                .ok_or_else(|| VecoError::InvalidInput("usage: restore <trash-id>".into()))?;
            let entry = store
                .find_trash(id)?
                .ok_or_else(|| VecoError::NotFound(format!("trash entry not found: {id}")))?;
            let rp = RepoPath::parse(&entry.original_path)?;
            require_acl(&acl, &audit, principal, "repo:restore", &rp, None)?;
            let rec = repos.restore_repo(id, None)?;
            Ok(format!("restored {}\n", rec.path))
        }
        "list-trash" => {
            let mut out = String::new();
            for entry in store.list_trash()? {
                if let Ok(rp) = RepoPath::parse(&entry.original_path) {
                    let dec = acl.evaluate(&AuthzRequest {
                        principal: principal.clone(),
                        action: "repo:restore".into(),
                        path: rp,
                        ref_name: None,
                        repo: None,
                    })?;
                    if dec.allowed {
                        out.push_str(&format!(
                            "{}  {}  by={}\n",
                            entry.id, entry.original_path, entry.deleted_by
                        ));
                    }
                }
            }
            Ok(out)
        }
        "mirror" => {
            if tokens.get(1).map(String::as_str) != Some("sync") || tokens.len() < 3 {
                return Err(VecoError::InvalidInput(
                    "usage: mirror sync <owner/repo>".into(),
                ));
            }
            let rp = RepoPath::parse(&tokens[2])?;
            require_acl(&acl, &audit, principal, "mirror:admin", &rp, None)?;
            let reports =
                crate::mirror::MirrorEngine::new(cfg.clone(), store.clone()).sync_repo(&rp)?;
            let mut out = String::new();
            for r in reports {
                out.push_str(&format!(
                    "{} ({}) state={:?} pushed={} pulled={} diverged={}\n",
                    r.repo_path,
                    r.mirror_name,
                    r.state,
                    r.pushed_branches.len(),
                    r.pulled_branches.len(),
                    r.diverged_branches.len()
                ));
            }
            if out.is_empty() {
                out.push_str("no active mirrors configured\n");
            }
            Ok(out)
        }
        "rad" => {
            if tokens.get(1).map(String::as_str) != Some("status") {
                return Err(VecoError::InvalidInput(
                    "usage: rad status [owner/repo]".into(),
                ));
            }
            let rp = tokens.get(2).map(|p| RepoPath::parse(p)).transpose()?;
            if let Some(ref p) = rp {
                require_acl(&acl, &audit, principal, "repo:read", p, None)?;
            }
            let status = RadicleEngine::new(cfg.clone(), store.clone()).status(rp.as_ref())?;
            let mut out = format!("nid: {}\nnode_online: {}\n", status.nid, status.node_online);
            if let Some(r) = status.repo {
                out.push_str(&format!(
                    "repo: {}\nrid: {}\npublished: {}\nissues: {} patches: {}\n",
                    r.path,
                    r.rid.as_deref().unwrap_or("-"),
                    r.published,
                    r.issue_count,
                    r.patch_count
                ));
            }
            Ok(out)
        }
        other => Err(VecoError::InvalidInput(format!(
            "unknown SSH command '{other}'. Run 'help' for available commands."
        ))),
    }
}

fn handle_perm(args: &[String], principal: &Principal, acl: &AclEngine) -> Result<String> {
    match args.first().map(String::as_str) {
        Some("check") if args.len() >= 3 => {
            let action = &args[1];
            let rp = RepoPath::parse(&args[2])?;
            let ref_name = parse_ref_flag(&args[3..]);
            let mut dec = acl.evaluate(&AuthzRequest {
                principal: principal.clone(),
                action: action.clone(),
                path: rp.clone(),
                ref_name,
                repo: None,
            })?;
            if !principal.is_admin() && !can_read_repo(acl, principal, &rp)? {
                redact_unreadable_decision(&mut dec);
            }
            Ok(format!(
                "{} ({:?}) {}\n",
                if dec.allowed { "ALLOW" } else { "DENY" },
                dec.reason,
                dec.effective_path
            ))
        }
        Some("explain") if args.len() >= 3 => {
            let action = &args[1];
            let rp = RepoPath::parse(&args[2])?;
            let ref_name = parse_ref_flag(&args[3..]);
            let mut dec = acl.evaluate(&AuthzRequest {
                principal: principal.clone(),
                action: action.clone(),
                path: rp.clone(),
                ref_name,
                repo: None,
            })?;
            if !principal.is_admin() && !can_read_repo(acl, principal, &rp)? {
                redact_unreadable_decision(&mut dec);
            }
            let mut out = format!(
                "{} ({:?}) {}\n",
                if dec.allowed { "ALLOW" } else { "DENY" },
                dec.reason,
                dec.effective_path
            );
            for step in dec.trace {
                out.push_str(&format!(
                    "  [{:<7}] {:<24} {}\n",
                    step.outcome, step.source, step.detail
                ));
            }
            Ok(out)
        }
        Some("ls") if args.len() >= 2 => {
            let rp = RepoPath::parse(&args[1])?;
            let map = acl.effective_permissions(principal, &rp, None)?;
            let mut out = String::new();
            for (k, v) in map {
                out.push_str(&format!("{:<18} {}\n", k, if v { "ALLOW" } else { "DENY" }));
            }
            Ok(out)
        }
        _ => Err(VecoError::InvalidInput(
            "usage: perm check|explain <action> <path> [--ref <r>] | perm ls <path>".into(),
        )),
    }
}

fn can_read_repo(acl: &AclEngine, principal: &Principal, rp: &RepoPath) -> Result<bool> {
    Ok(acl
        .evaluate(&AuthzRequest {
            principal: principal.clone(),
            action: "repo:read".to_string(),
            path: rp.clone(),
            ref_name: None,
            repo: None,
        })?
        .allowed)
}

fn redact_unreadable_decision(dec: &mut crate::acl::Decision) {
    dec.trace.clear();
    dec.requirements = Default::default();
    if !dec.allowed && dec.reason == DecisionReason::ArchivedLock {
        dec.reason = DecisionReason::DefaultDeny;
    }
}

fn parse_ref_flag(rest: &[String]) -> Option<String> {
    for i in 0..rest.len() {
        if rest[i] == "--ref" {
            return rest.get(i + 1).cloned();
        }
    }
    None
}

fn require_acl(
    acl: &AclEngine,
    audit: &AuditLog,
    principal: &Principal,
    action: &str,
    path: &RepoPath,
    ref_name: Option<&str>,
) -> Result<()> {
    let dec = acl.evaluate(&AuthzRequest {
        principal: principal.clone(),
        action: action.to_string(),
        path: path.clone(),
        ref_name: ref_name.map(ToString::to_string),
        repo: None,
    })?;
    let _ = audit.record(&principal.label(), action, ref_name, &dec);
    if !dec.allowed {
        return Err(VecoError::Forbidden(format!(
            "permission denied for '{action}' on '{}' ({:?})",
            path.canonical(),
            dec.reason
        )));
    }
    Ok(())
}

fn help_text(principal: &Principal) -> String {
    format!(
        "veco SSH interface (authenticated as {})\n\
         commands:\n  \
         whoami\n  \
         ls [folder]\n  \
         info <path>\n  \
         create <path> [--private|--public]\n  \
         mv <src> <dst>\n  \
         perm check|explain <action> <path> [--ref <r>] | perm ls <path>\n  \
         trash <path>\n  \
         restore <id>\n  \
         list-trash\n  \
         mirror sync <path>\n  \
         rad status [path]\n",
        principal.label()
    )
}

/// Splits an SSH command string honoring single and double quotes.
pub fn split_shell_words(raw: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;

    for ch in raw.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => current.push(ch),
            None if ch == '\'' || ch == '"' => quote = Some(ch),
            None if ch.is_whitespace() => {
                if !current.is_empty() {
                    words.push(std::mem::take(&mut current));
                }
            }
            None => current.push(ch),
        }
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}
