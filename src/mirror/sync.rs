//! 3-way merge-base Git mirror synchronization (`push`, `pull`, `two_way`) with `ahead`/`diverged` detection.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::git::init_bare_git_dir;
use crate::mirror::ssh::{
    apply_ssh_env, strip_sensitive_env, validate_remote_url, validate_remote_url_basic,
};
use crate::path::RepoPath;
use crate::store::{MirrorDirection, MirrorLink, MirrorSyncState, RepoRecord, StateStore};

/// Outcome of synchronizing a single mirror link on a repository.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MirrorSyncReport {
    /// Repository path.
    pub repo_path: String,
    /// Mirror link ID.
    pub mirror_id: Uuid,
    /// Mirror link name.
    pub mirror_name: String,
    /// Remote URL.
    pub remote_url: String,
    /// Resulting sync state.
    pub state: MirrorSyncState,
    /// Branches pushed from local to remote.
    pub pushed_branches: Vec<String>,
    /// Branches pulled from remote to local.
    pub pulled_branches: Vec<String>,
    /// Branches that diverged on both sides and were left untouched.
    pub diverged_branches: Vec<String>,
    /// Optional error detail.
    #[serde(default)]
    pub error: Option<String>,
}

/// Synchronizes a single `MirrorLink` using an isolated 3-way merge-base work repository.
pub fn sync_mirror_link(
    cfg: &VecoConfig,
    store: &StateStore,
    repo: &RepoRecord,
    link: &MirrorLink,
) -> Result<MirrorSyncReport> {
    sync_mirror_link_inner(cfg, store, repo, link, false)
}

pub(crate) fn sync_mirror_link_inner(
    cfg: &VecoConfig,
    store: &StateStore,
    repo: &RepoRecord,
    link: &MirrorLink,
    allow_local_remotes: bool,
) -> Result<MirrorSyncReport> {
    if allow_local_remotes {
        validate_remote_url_basic(&link.remote_url)?;
    } else {
        validate_remote_url(&link.remote_url)?;
    }
    // Block mirror push on private repositories unless allow_private_push is set.
    if repo.private
        && !cfg.mirror.allow_private_push
        && matches!(
            link.direction,
            MirrorDirection::Push | MirrorDirection::TwoWay
        )
    {
        let err_msg = "private repository mirror push blocked (set mirror.allow_private_push = true to override)".to_string();
        update_link_state(
            store,
            repo.uuid,
            link.id,
            MirrorSyncState::Error,
            None,
            Some(err_msg.clone()),
        )?;
        return Err(VecoError::Forbidden(err_msg));
    }

    let rp = RepoPath::parse(&repo.path)?;
    let local_bare = rp.bare_disk_path(&cfg.repos_dir);
    if !local_bare.exists() {
        return Err(VecoError::NotFound(format!(
            "local bare repo missing: {}",
            repo.path
        )));
    }

    let work_dir = cfg
        .state_dir
        .join("mirror")
        .join("work")
        .join(format!("{}.git", repo.uuid));
    if !work_dir.exists() {
        init_bare_git_dir(&work_dir, &repo.default_branch)?;
    }

    // Clear stale temporary tracking refs inside the work repo.
    clear_ref_prefix(&work_dir, "refs/veco-local/")?;
    clear_ref_prefix(&work_dir, "refs/veco-remote/")?;

    // Fetch local heads into `refs/veco-local/*`.
    fetch_heads_into(
        &work_dir,
        local_bare.to_str().unwrap_or(""),
        "refs/veco-local",
        cfg,
        false,
        allow_local_remotes,
    )?;
    // Fetch remote heads into `refs/veco-remote/*`.
    if let Err(err) = fetch_heads_into(
        &work_dir,
        &link.remote_url,
        "refs/veco-remote",
        cfg,
        true,
        allow_local_remotes,
    ) {
        let msg = err.to_string();
        update_link_state(
            store,
            repo.uuid,
            link.id,
            MirrorSyncState::Error,
            None,
            Some(msg.clone()),
        )?;
        return Ok(MirrorSyncReport {
            repo_path: repo.path.clone(),
            mirror_id: link.id,
            mirror_name: link.name.clone(),
            remote_url: link.remote_url.clone(),
            state: MirrorSyncState::Error,
            pushed_branches: Vec::new(),
            pulled_branches: Vec::new(),
            diverged_branches: Vec::new(),
            error: Some(msg),
        });
    }

    let local_refs = read_prefixed_refs(&work_dir, "refs/veco-local/")?;
    let remote_refs = read_prefixed_refs(&work_dir, "refs/veco-remote/")?;

    let all_branches: BTreeSet<String> = local_refs
        .keys()
        .chain(remote_refs.keys())
        .cloned()
        .collect();

    let mut pushed = Vec::new();
    let mut pulled = Vec::new();
    let mut diverged = Vec::new();
    let mut saw_ahead = false;
    let mut saw_behind = false;
    let mut new_synced_refs = link.last_synced_refs.clone();

    for branch in all_branches {
        let local_oid = local_refs.get(&branch).map(String::as_str);
        let remote_oid = remote_refs.get(&branch).map(String::as_str);
        let base_oid = link.last_synced_refs.get(&branch).map(String::as_str);

        match (local_oid, remote_oid) {
            (Some(l), Some(r)) if l == r => {
                new_synced_refs.insert(branch, l.to_string());
            }
            (Some(l), None) => {
                if matches!(
                    link.direction,
                    MirrorDirection::Push | MirrorDirection::TwoWay
                ) {
                    push_branch(
                        &work_dir,
                        &link.remote_url,
                        l,
                        &branch,
                        cfg,
                        true,
                        allow_local_remotes,
                    )?;
                    pushed.push(branch.clone());
                    new_synced_refs.insert(branch, l.to_string());
                } else {
                    saw_ahead = true;
                }
            }
            (None, Some(r)) => {
                if matches!(
                    link.direction,
                    MirrorDirection::Pull | MirrorDirection::TwoWay
                ) {
                    push_branch(
                        &work_dir,
                        local_bare.to_str().unwrap_or(""),
                        r,
                        &branch,
                        cfg,
                        false,
                        allow_local_remotes,
                    )?;
                    pulled.push(branch.clone());
                    new_synced_refs.insert(branch, r.to_string());
                } else {
                    saw_behind = true;
                }
            }
            (Some(l), Some(r)) => {
                let local_is_descendant = is_ancestor(&work_dir, r, l);
                let remote_is_descendant = is_ancestor(&work_dir, l, r);

                if local_is_descendant && !remote_is_descendant {
                    // Local strictly ahead of remote (or remote matches last_synced_refs).
                    let _ = base_oid;
                    if matches!(
                        link.direction,
                        MirrorDirection::Push | MirrorDirection::TwoWay
                    ) {
                        push_branch(
                            &work_dir,
                            &link.remote_url,
                            l,
                            &branch,
                            cfg,
                            true,
                            allow_local_remotes,
                        )?;
                        pushed.push(branch.clone());
                        new_synced_refs.insert(branch, l.to_string());
                    } else {
                        saw_ahead = true;
                    }
                } else if remote_is_descendant && !local_is_descendant {
                    // Remote strictly ahead of local.
                    if matches!(
                        link.direction,
                        MirrorDirection::Pull | MirrorDirection::TwoWay
                    ) {
                        push_branch(
                            &work_dir,
                            local_bare.to_str().unwrap_or(""),
                            r,
                            &branch,
                            cfg,
                            false,
                            allow_local_remotes,
                        )?;
                        pulled.push(branch.clone());
                        new_synced_refs.insert(branch, r.to_string());
                    } else {
                        saw_behind = true;
                    }
                } else {
                    // 3-way divergence: both local and remote moved independently since merge-base.
                    diverged.push(branch);
                }
            }
            (None, None) => {}
        }
    }

    let final_state = if !diverged.is_empty() {
        MirrorSyncState::Diverged
    } else if saw_ahead {
        MirrorSyncState::Ahead
    } else if saw_behind {
        MirrorSyncState::Behind
    } else {
        MirrorSyncState::Synced
    };

    update_link_state(
        store,
        repo.uuid,
        link.id,
        final_state,
        Some(new_synced_refs),
        None,
    )?;

    if !pulled.is_empty() {
        let _ = crate::git::summary::refresh_repo_language_cache(cfg, store, repo);
    }

    Ok(MirrorSyncReport {
        repo_path: repo.path.clone(),
        mirror_id: link.id,
        mirror_name: link.name.clone(),
        remote_url: link.remote_url.clone(),
        state: final_state,
        pushed_branches: pushed,
        pulled_branches: pulled,
        diverged_branches: diverged,
        error: None,
    })
}

fn update_link_state(
    store: &StateStore,
    repo_uuid: Uuid,
    mirror_id: Uuid,
    state: MirrorSyncState,
    synced_refs: Option<BTreeMap<String, String>>,
    error: Option<String>,
) -> Result<()> {
    store.update_repo_silent(repo_uuid, |r| {
        if let Some(m) = r.mirrors.iter_mut().find(|m| m.id == mirror_id) {
            m.state = state;
            m.last_sync_at = Some(Utc::now());
            m.last_error = error;
            if let Some(refs) = synced_refs {
                m.last_synced_refs = refs;
            }
        }
        Ok(())
    })?;
    Ok(())
}

fn fetch_heads_into(
    work_dir: &Path,
    remote: &str,
    dest_prefix: &str,
    cfg: &VecoConfig,
    use_ssh_env: bool,
    allow_local_remotes: bool,
) -> Result<()> {
    let mut cmd = Command::new("git");
    strip_sensitive_env(&mut cmd);
    if use_ssh_env {
        cmd.args([
            "-c",
            "http.followRedirects=false",
            "-c",
            "protocol.http.allow=never",
            "-c",
            "protocol.ext.allow=never",
        ]);
        if !allow_local_remotes {
            cmd.args(["-c", "protocol.file.allow=never"]);
        }
    } else {
        cmd.args(["-c", "protocol.ext.allow=never"]);
    }
    cmd.arg("--git-dir")
        .arg(work_dir)
        .arg("fetch")
        .arg("--prune")
        .arg("--quiet")
        .arg("--")
        .arg(remote)
        .arg(format!("+refs/heads/*:{dest_prefix}/*"));
    if use_ssh_env {
        apply_ssh_env(&mut cmd, cfg, remote, allow_local_remotes)?;
    }
    let out = cmd.output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        // Ignore missing remote refs when fetching from an empty repository.
        if !stderr.contains("couldn't find remote ref") {
            return Err(VecoError::Git(format!(
                "mirror fetch from '{remote}' failed: {}",
                stderr.trim()
            )));
        }
    }
    Ok(())
}

fn push_branch(
    work_dir: &Path,
    target: &str,
    commit_oid: &str,
    branch: &str,
    cfg: &VecoConfig,
    use_ssh_env: bool,
    allow_local_remotes: bool,
) -> Result<()> {
    let mut cmd = Command::new("git");
    strip_sensitive_env(&mut cmd);
    if use_ssh_env {
        cmd.args([
            "-c",
            "http.followRedirects=false",
            "-c",
            "protocol.http.allow=never",
            "-c",
            "protocol.ext.allow=never",
        ]);
        if !allow_local_remotes {
            cmd.args(["-c", "protocol.file.allow=never"]);
        }
    } else {
        cmd.args(["-c", "protocol.ext.allow=never"]);
    }
    cmd.arg("--git-dir")
        .arg(work_dir)
        .arg("push")
        .arg("--quiet")
        .arg("--")
        .arg(target)
        .arg(format!("{commit_oid}:refs/heads/{branch}"));
    if use_ssh_env {
        apply_ssh_env(&mut cmd, cfg, target, allow_local_remotes)?;
    }
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(VecoError::Git(format!(
            "mirror push '{branch}' to '{target}' failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

fn read_prefixed_refs(work_dir: &Path, prefix: &str) -> Result<BTreeMap<String, String>> {
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(work_dir)
        .args(["for-each-ref", "--format=%(refname) %(objectname)", prefix])
        .output()?;
    if !out.status.success() {
        return Ok(BTreeMap::new());
    }
    let mut map = BTreeMap::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split_whitespace();
        if let (Some(full), Some(oid)) = (parts.next(), parts.next())
            && let Some(short) = full.strip_prefix(prefix)
        {
            map.insert(short.to_string(), oid.to_string());
        }
    }
    Ok(map)
}

fn clear_ref_prefix(work_dir: &Path, prefix: &str) -> Result<()> {
    let refs = read_prefixed_refs(work_dir, prefix)?;
    for short in refs.keys() {
        let full = format!("{prefix}{short}");
        let _ = Command::new("git")
            .arg("--git-dir")
            .arg(work_dir)
            .args(["update-ref", "-d", &full])
            .status();
    }
    let dir = work_dir.join(prefix.trim_end_matches('/'));
    if dir.exists() {
        let _ = fs::remove_dir_all(dir);
    }
    Ok(())
}

fn is_ancestor(work_dir: &Path, ancestor: &str, descendant: &str) -> bool {
    Command::new("git")
        .arg("--git-dir")
        .arg(work_dir)
        .args(["merge-base", "--is-ancestor", ancestor, descendant])
        .status()
        .is_ok_and(|s| s.success())
}
