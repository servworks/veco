//! Git `pre-receive` and `post-receive` hook installation and execution.

pub mod post_receive;
pub mod pre_receive;

use std::fs;
use std::path::Path;

use crate::error::Result;

/// Installs executable `pre-receive` and `post-receive` shims into `bare_dir/hooks/`.
pub fn install_repo_hooks(bare_dir: &Path) -> Result<()> {
    let hooks_dir = bare_dir.join("hooks");
    fs::create_dir_all(&hooks_dir)?;

    let exe = std::env::var("VECO_HOOK_BIN")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::current_exe()
                .ok()
                .map(|p| p.display().to_string())
        })
        .unwrap_or_else(|| "veco".to_string());
    let quoted_exe = shell_single_quote(&exe);

    for hook in ["pre-receive", "post-receive"] {
        let script = format!("#!/bin/sh\nexec {quoted_exe} hook {hook} \"$@\"\n");
        let path = hooks_dir.join(hook);
        fs::write(&path, script)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        }
    }
    Ok(())
}

fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

/// Validates a `GIT_PROTOCOL` header or env value against `version=0|1|2` (max 64 bytes).
pub fn validate_git_protocol(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.len() > 64 {
        return None;
    }
    if matches!(trimmed, "version=0" | "version=1" | "version=2") {
        Some(trimmed)
    } else {
        None
    }
}

/// Populates environment variables passed to `git-receive-pack` so hooks enforce ACLs.
pub fn hook_env_vars(
    cfg: &crate::config::VecoConfig,
    repo_path: &crate::path::RepoPath,
    principal: &crate::auth::Principal,
) -> Vec<(String, String)> {
    let mut vars = vec![
        (
            "VECO_REPOS_DIR".to_string(),
            cfg.repos_dir.display().to_string(),
        ),
        (
            "VECO_STATE_DIR".to_string(),
            cfg.state_dir.display().to_string(),
        ),
        (
            "VECO_UNIX_SOCKET".to_string(),
            cfg.server.unix_socket.display().to_string(),
        ),
        ("VECO_REPO_PATH".to_string(), repo_path.canonical()),
        ("VECO_PRINCIPAL".to_string(), principal.label()),
        (
            "VECO_IS_ADMIN".to_string(),
            if principal.is_admin() { "1" } else { "0" }.to_string(),
        ),
    ];

    match principal {
        crate::auth::Principal::User {
            token_scopes,
            repo_grants,
            ..
        } => {
            if let Some(scopes) = token_scopes {
                let csv = scopes
                    .iter()
                    .map(|s| {
                        serde_json::to_string(s)
                            .unwrap_or_default()
                            .trim_matches('"')
                            .to_string()
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                vars.push(("VECO_TOKEN_SCOPES".to_string(), csv));
            }
            if let Some(grants) = repo_grants
                && let Ok(encoded) = serde_json::to_string(grants)
            {
                vars.push(("VECO_JWT_REPOS".to_string(), encoded));
            }
        }
        crate::auth::Principal::DeployKey {
            repo_uuid,
            writable,
            ..
        } => {
            vars.push(("VECO_DEPLOY_REPO_UUID".to_string(), repo_uuid.to_string()));
            vars.push((
                "VECO_DEPLOY_WRITABLE".to_string(),
                if *writable { "1" } else { "0" }.to_string(),
            ));
        }
        _ => {}
    }

    vars
}
