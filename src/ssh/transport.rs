//! SSH Git pack transport (`git-upload-pack`, `git-receive-pack`, `git-upload-archive`) + `GIT_PROTOCOL` v2.

use std::path::PathBuf;
use std::process::Stdio;

use tokio::process::{Child, Command};

use crate::acl::{AclEngine, AuditLog, AuthzRequest, Policy};
use crate::auth::Principal;
use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::events::EventBus;
use crate::git::RepoManager;
use crate::hooks::{hook_env_vars, install_repo_hooks, validate_git_protocol};
use crate::path::RepoPath;
use crate::ssh::commands::split_shell_words;
use crate::store::StateStore;

/// Parsed SSH Git pack service command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitSshCommand {
    /// `git-upload-pack <repo>` (clone / fetch).
    UploadPack(RepoPath),
    /// `git-receive-pack <repo>` (push).
    ReceivePack(RepoPath),
    /// `git-upload-archive <repo>` (`git archive --remote`).
    UploadArchive(RepoPath),
}

impl GitSshCommand {
    /// Attempts to parse an SSH exec command string as a Git transport command.
    pub fn try_parse(raw: &str) -> Result<Option<Self>> {
        let words = split_shell_words(raw);
        if words.len() < 2 {
            return Ok(None);
        }
        let (service, repo_arg) = match (words[0].as_str(), words.get(1).map(String::as_str)) {
            ("git-upload-pack", Some(arg)) => ("git-upload-pack", arg),
            ("git-receive-pack", Some(arg)) => ("git-receive-pack", arg),
            ("git-upload-archive", Some(arg)) => ("git-upload-archive", arg),
            ("git", Some("upload-pack")) if words.len() >= 3 => {
                ("git-upload-pack", words[2].as_str())
            }
            ("git", Some("receive-pack")) if words.len() >= 3 => {
                ("git-receive-pack", words[2].as_str())
            }
            ("git", Some("upload-archive")) if words.len() >= 3 => {
                ("git-upload-archive", words[2].as_str())
            }
            _ => return Ok(None),
        };

        let rp = RepoPath::parse_transport(repo_arg)?;
        Ok(Some(match service {
            "git-upload-pack" => Self::UploadPack(rp),
            "git-receive-pack" => Self::ReceivePack(rp),
            "git-upload-archive" => Self::UploadArchive(rp),
            _ => unreachable!(),
        }))
    }

    /// Returns the target repository path.
    pub fn repo_path(&self) -> &RepoPath {
        match self {
            Self::UploadPack(p) | Self::ReceivePack(p) | Self::UploadArchive(p) => p,
        }
    }

    /// Returns the required ACL action for this Git transport command.
    pub fn acl_action(&self) -> &'static str {
        match self {
            Self::UploadPack(_) | Self::UploadArchive(_) => "repo:read",
            Self::ReceivePack(_) => "repo:write",
        }
    }

    /// Returns the underlying Git binary name.
    pub fn binary_name(&self) -> &'static str {
        match self {
            Self::UploadPack(_) => "git-upload-pack",
            Self::ReceivePack(_) => "git-receive-pack",
            Self::UploadArchive(_) => "git-upload-archive",
        }
    }
}

/// Authorizes a Git SSH command and prepares the bare repository path and environment variables.
pub fn prepare_git_command(
    cmd: &GitSshCommand,
    principal: &Principal,
    cfg: &VecoConfig,
    store: &StateStore,
    bus: &EventBus,
    git_protocol: Option<&str>,
) -> Result<(PathBuf, Vec<(String, String)>)> {
    let rp = cmd.repo_path();
    let policy = Policy::load_or_default(&cfg.policy_path())?;
    let acl = AclEngine::new(policy, store.clone());
    let audit = AuditLog::new(&cfg.state_dir);

    let mut action = cmd.acl_action();
    let mut dec = acl.evaluate(&AuthzRequest {
        principal: principal.clone(),
        action: action.to_string(),
        path: rp.clone(),
        ref_name: None,
        repo: None,
    })?;
    if !dec.allowed && matches!(cmd, GitSshCommand::ReceivePack(_)) && !rp.is_wiki() {
        let desk_dec = acl.evaluate(&AuthzRequest {
            principal: principal.clone(),
            action: "desk:write".to_string(),
            path: rp.clone(),
            ref_name: None,
            repo: None,
        })?;
        if desk_dec.allowed {
            action = "desk:write";
            dec = desk_dec;
        }
    }
    let _ = audit.record(&principal.label(), action, None, &dec);

    if !dec.allowed {
        return Err(VecoError::Forbidden(format!(
            "access denied for {} on '{}' ({:?})",
            cmd.binary_name(),
            rp.canonical(),
            dec.reason
        )));
    }

    let bare_dir = rp.bare_disk_path(&cfg.repos_dir);
    if !bare_dir.exists() {
        if matches!(cmd, GitSshCommand::ReceivePack(_))
            && cfg.server.push_to_create
            && !rp.is_wiki()
        {
            let create_dec = acl.evaluate(&AuthzRequest {
                principal: principal.clone(),
                action: "repo:create".to_string(),
                path: rp.clone(),
                ref_name: None,
                repo: None,
            })?;
            let _ = audit.record(&principal.label(), "repo:create", None, &create_dec);
            if !create_dec.allowed {
                return Err(VecoError::Forbidden(format!(
                    "push-to-create denied on '{}' ({:?})",
                    rp.canonical(),
                    create_dec.reason
                )));
            }
            let mgr = RepoManager::new(cfg.clone(), store.clone(), bus.clone());
            match mgr.create_repo(rp, None, None, None) {
                Ok(_) => {}
                Err(VecoError::Conflict(_)) if bare_dir.exists() => {}
                Err(e) => return Err(e),
            }
        } else {
            return Err(VecoError::NotFound(format!(
                "repository not found: {}",
                rp.canonical()
            )));
        }
    }

    let mut envs = hook_env_vars(cfg, rp, principal);
    if let Some(proto) = git_protocol.and_then(validate_git_protocol) {
        envs.push(("GIT_PROTOCOL".to_string(), proto.to_string()));
    }

    if matches!(cmd, GitSshCommand::ReceivePack(_)) {
        install_repo_hooks(&bare_dir)?;
    }

    Ok((bare_dir, envs))
}

/// Spawns a piped Git transport subprocess for native `russh` channel streaming.
pub fn spawn_git_piped(
    cmd: &GitSshCommand,
    bare_dir: &PathBuf,
    envs: &[(String, String)],
) -> Result<Child> {
    let mut proc = Command::new(cmd.binary_name());
    proc.env_remove("VECO_PROXY_SECRET")
        .env_remove("VECO_CAST_TOKEN")
        .env_remove("VECO_MUROS_TOKEN")
        .arg(bare_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for (k, v) in envs {
        proc.env(k, v);
    }
    Ok(proc.spawn()?)
}

/// Runs a Git transport subprocess attached directly to stdio (for OpenSSH `veco ssh-serve`).
pub async fn run_git_stdio(
    cmd: &GitSshCommand,
    bare_dir: &PathBuf,
    envs: &[(String, String)],
) -> Result<i32> {
    let mut proc = Command::new(cmd.binary_name());
    proc.env_remove("VECO_PROXY_SECRET")
        .env_remove("VECO_CAST_TOKEN")
        .env_remove("VECO_MUROS_TOKEN")
        .arg(bare_dir)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    for (k, v) in envs {
        proc.env(k, v);
    }
    let status = proc.status().await?;
    Ok(status.code().unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_root_and_folder_container_ssh_commands() {
        let root_up = GitSshCommand::try_parse("git-upload-pack 'servworks.git'")
            .unwrap()
            .unwrap();
        assert_eq!(root_up.repo_path().canonical(), "servworks");
        assert!(root_up.repo_path().is_root_repo());

        let root_rx = GitSshCommand::try_parse("git-receive-pack '/bresilla.git'")
            .unwrap()
            .unwrap();
        assert_eq!(root_rx.repo_path().canonical(), "bresilla");
        assert!(root_rx.repo_path().is_root_repo());

        let folder_up = GitSshCommand::try_parse("git-upload-pack 'fol/libraries.git'")
            .unwrap()
            .unwrap();
        assert_eq!(folder_up.repo_path().canonical(), "fol/libraries");
        assert!(!folder_up.repo_path().is_root_repo());
    }
}
