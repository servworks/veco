//! Local Git checkout helpers: repository inference, authenticated fetches, and branch switching.

use std::path::Path;
use std::process::Command;

use url::Url;

use crate::cli::client::RemoteClient;
use crate::cli::config::{load_client_config, resolve_config_path, select_server_profile};
use crate::error::{Result, VecoError};
use crate::path::RepoPath;

/// Git config key holding the default repository of a checkout.
pub const DEFAULT_REPO_KEY: &str = "veco.repository";

/// Parsed Git remote of the current checkout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    /// Remote name.
    pub name: String,
    /// Lowercase remote host.
    pub host: String,
    /// Repository path without the `.git` suffix.
    pub repo: String,
}

/// Runs `git` and returns its trimmed standard output.
pub fn git(args: &[&str]) -> Result<String> {
    let out = Command::new("git").args(args).output()?;
    if !out.status.success() {
        return Err(VecoError::Git(format!(
            "git {} failed: {}",
            args.first().unwrap_or(&""),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Runs `git` with the server token scoped to the server URL.
pub fn git_remote(client: &RemoteClient, dir: Option<&Path>, args: &[&str]) -> Result<()> {
    let mut cmd = Command::new("git");
    if let Some(dir) = dir {
        cmd.current_dir(dir);
    }
    if let Some(token) = client.token() {
        let idx = std::env::var("GIT_CONFIG_COUNT")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        cmd.env("GIT_CONFIG_COUNT", (idx + 1).to_string())
            .env(
                format!("GIT_CONFIG_KEY_{idx}"),
                format!("http.{}/.extraHeader", client.base_url()),
            )
            .env(
                format!("GIT_CONFIG_VALUE_{idx}"),
                format!("Authorization: Bearer {token}"),
            );
    }
    let out = cmd.args(args).output()?;
    if out.status.success() {
        return Ok(());
    }
    Err(VecoError::Git(format!(
        "git {} failed: {}",
        args.first().unwrap_or(&""),
        String::from_utf8_lossy(&out.stderr).trim()
    )))
}

/// Returns the checked-out Git branch, falling back to an enclosing `.jj/` workspace's active
/// bookmark (or `@` change ID prefix) when Git HEAD is detached or non-colocated.
pub fn current_branch() -> Result<String> {
    if let Ok(branch) = git(&["symbolic-ref", "--quiet", "--short", "HEAD"])
        && !branch.is_empty()
    {
        return Ok(branch);
    }
    if let Ok(cwd) = std::env::current_dir()
        && let Some(jj) = crate::jj::detect_workspace(&cwd)
    {
        if let Some(bm) = jj.bookmark {
            return Ok(bm);
        }
        let short_cid: String = jj.change_id.chars().take(12).collect();
        if !short_cid.is_empty() {
            return Ok(short_cid);
        }
    }
    Err(VecoError::InvalidInput(
        "not on a branch in a Git or Jujutsu checkout".into(),
    ))
}

/// Returns Jujutsu workspace metadata when inside a `.jj/` checkout, if any.
pub fn current_jj_workspace() -> Option<crate::jj::JjWorkspaceInfo> {
    let cwd = std::env::current_dir().ok()?;
    crate::jj::detect_workspace(&cwd)
}

/// Splits a Git remote URL into its host and repository path.
pub fn parse_remote_url(raw: &str) -> Option<(String, String)> {
    let raw = raw.trim();
    let (host, path) = if raw.contains("://") {
        let url = Url::parse(raw).ok()?;
        (url.host_str()?.to_string(), url.path().to_string())
    } else {
        let (authority, path) = raw.split_once(':')?;
        if authority.contains('/') {
            return None;
        }
        let host = authority.rsplit('@').next()?;
        (host.to_string(), path.to_string())
    };
    let repo = path.trim_matches('/').trim_end_matches(".git").to_string();
    RepoPath::parse(&repo).ok()?;
    Some((host.to_ascii_lowercase(), repo))
}

/// Lists fetch remotes that point at a hosted repository (supporting colocated and non-colocated `.jj/` workspaces).
pub fn remotes() -> Vec<Remote> {
    let text = match git(&["remote", "-v"]) {
        Ok(t) if !t.is_empty() => t,
        _ => {
            let Some(git_dir) = current_jj_workspace().and_then(|w| w.git_dir) else {
                return Vec::new();
            };
            let Some(gd_str) = git_dir.to_str() else {
                return Vec::new();
            };
            match git(&["--git-dir", gd_str, "remote", "-v"]) {
                Ok(t) => t,
                Err(_) => return Vec::new(),
            }
        }
    };
    text.lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let (name, url, kind) = (parts.next()?, parts.next()?, parts.next()?);
            let (host, repo) = parse_remote_url(url).filter(|_| kind == "(fetch)")?;
            Some(Remote {
                name: name.to_string(),
                host,
                repo,
            })
        })
        .collect()
}

/// Returns the host of the selected server without contacting it.
fn server_host(url: Option<&str>, server: Option<&str>, config: Option<&Path>) -> Option<String> {
    let env = |key: &str| std::env::var(key).ok().filter(|v| !v.trim().is_empty());
    let host = |raw: &str| Some(Url::parse(raw).ok()?.host_str()?.to_ascii_lowercase());
    if let Some(raw) = url.map(ToString::to_string).or_else(|| env("VECO_URL")) {
        return host(&raw);
    }
    let cfg = load_client_config(&resolve_config_path(config).ok()?).ok()?;
    let server = server
        .map(ToString::to_string)
        .or_else(|| env("VECO_SERVER"));
    let (_, profile) = select_server_profile(&cfg, server.as_deref()).ok()?;
    host(profile.url.as_str())
}

/// Picks the remote that names the repository on `host`.
fn pick_remote(remotes: &[Remote], host: Option<&str>) -> Option<Remote> {
    const ORDER: &[&str] = &["upstream", "veco", "origin"];
    let mut hits: Vec<&Remote> = remotes
        .iter()
        .filter(|r| host.is_none_or(|h| r.host == h))
        .collect();
    hits.sort_by_key(|r| {
        ORDER
            .iter()
            .position(|n| *n == r.name)
            .unwrap_or(ORDER.len())
    });
    hits.first().map(|r| (*r).clone())
}

/// Infers the repository of the current checkout from its default setting or remotes.
pub fn infer_repo(
    url: Option<&str>,
    server: Option<&str>,
    config: Option<&Path>,
) -> Result<String> {
    if let Ok(repo) = git(&["config", "--get", DEFAULT_REPO_KEY]) {
        return Ok(RepoPath::parse(&repo)?.canonical());
    }
    if let Some(git_dir) = current_jj_workspace().and_then(|w| w.git_dir)
        && let Some(gd_str) = git_dir.to_str()
        && let Ok(repo) = git(&["--git-dir", gd_str, "config", "--get", DEFAULT_REPO_KEY])
    {
        return Ok(RepoPath::parse(&repo)?.canonical());
    }
    let remotes = remotes();
    if remotes.is_empty() {
        return Err(VecoError::InvalidInput(
            "no repository given and none found here; pass OWNER/REPO or -R".into(),
        ));
    }
    let host = server_host(url, server, config);
    pick_remote(&remotes, host.as_deref())
        .map(|r| r.repo)
        .ok_or_else(|| {
            VecoError::InvalidInput(format!(
                "no Git remote points at {}; pass -R OWNER/REPO",
                host.unwrap_or_default()
            ))
        })
}

/// Returns the remote for `repo`, or its HTTP URL when no remote matches.
pub fn remote_for(client: &RemoteClient, repo: &str) -> String {
    let host = Url::parse(client.base_url())
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase));
    remotes()
        .into_iter()
        .find(|r| r.repo == repo && Some(&r.host) == host.as_ref())
        .map(|r| r.name)
        .unwrap_or_else(|| http_url(client, repo))
}

/// Builds the Smart HTTP URL of a repository.
pub fn http_url(client: &RemoteClient, repo: &str) -> String {
    format!("{}/{repo}.git", client.base_url())
}

/// Checks whether a local branch exists.
pub fn has_branch(name: &str) -> bool {
    let full = format!("refs/heads/{name}");
    git(&["show-ref", "--verify", "--quiet", &full]).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_remote_urls() {
        let cases = [
            ("https://git.example.com/a/b.git", "git.example.com", "a/b"),
            (
                "ssh://veco@Git.example.com:2222/a/t/b.git",
                "git.example.com",
                "a/t/b",
            ),
            ("veco@git.example.com:a/b", "git.example.com", "a/b"),
        ];
        for (raw, host, repo) in cases {
            assert_eq!(
                parse_remote_url(raw),
                Some((host.to_string(), repo.to_string())),
                "{raw}"
            );
        }
        assert_eq!(parse_remote_url("/srv/repos/a/b.git"), None);
        assert_eq!(parse_remote_url("../b.git"), None);
    }

    #[test]
    fn remote_choice_respects_host_and_priority() {
        let remote = |name: &str, host: &str| Remote {
            name: name.into(),
            host: host.into(),
            repo: format!("{name}/repo"),
        };
        let all = [
            remote("origin", "git.example.com"),
            remote("github", "github.com"),
            remote("upstream", "git.example.com"),
        ];
        let pick = |host| pick_remote(&all, host).map(|r| r.name);
        assert_eq!(pick(Some("git.example.com")).as_deref(), Some("upstream"));
        assert_eq!(pick(Some("github.com")).as_deref(), Some("github"));
        assert_eq!(pick(Some("other.example.com")), None);
    }
}
