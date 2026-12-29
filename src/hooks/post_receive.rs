//! `post-receive` Git hook logging pushes to `logs/push.jsonl`, applying push options, and notifying a running `veco` daemon.

use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead};
use std::path::Path;

use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::events::{EventBus, RefUpdate, VecoEvent};
use crate::git::read::{get_commit_detail, open_gix, read_commit_change_id, resolve_commit_oid};
use crate::git::write::CommitAuthor;
use crate::hooks::pre_receive::{parse_hook_lines, read_push_options_from_env};
use crate::path::RepoPath;
use crate::radicle::{CobStore, IssueState, NewPatchRequest, Patch, PatchState};
use crate::store::{StateStore, append_jsonl, lock_file};

const ZERO_OID: &str = "0000000000000000000000000000000000000000";

/// Persistent push audit record written to `state_dir/logs/push.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushLogEntry {
    /// Push timestamp.
    pub timestamp: DateTime<Utc>,
    /// Repository UUID.
    pub repo_uuid: Uuid,
    /// Canonical repository path.
    pub repo_path: String,
    /// Pushing principal label.
    pub actor: String,
    /// Individual ref transitions.
    pub updates: Vec<RefUpdate>,
    /// Whether `-o ci.skip` was set.
    #[serde(default)]
    pub ci_skip: bool,
    /// Raw push options supplied by the client.
    #[serde(default)]
    pub push_options: Vec<String>,
}

/// Records push updates in `logs/push.jsonl` and emits `VecoEvent::Push`.
pub async fn record_post_receive(
    cfg: &VecoConfig,
    store: &StateStore,
    bus: Option<&EventBus>,
    repo_path: &RepoPath,
    actor: &str,
    updates: Vec<RefUpdate>,
) -> Result<()> {
    record_post_receive_with_options(cfg, store, bus, repo_path, actor, updates, Vec::new()).await
}

/// Records push updates, processes Git push options (`-o`), and emits `VecoEvent` notifications.
pub async fn record_post_receive_with_options(
    cfg: &VecoConfig,
    store: &StateStore,
    bus: Option<&EventBus>,
    repo_path: &RepoPath,
    actor: &str,
    updates: Vec<RefUpdate>,
    push_options: Vec<String>,
) -> Result<()> {
    if updates.is_empty() {
        return Ok(());
    }
    let parent = repo_path.parent_repo();
    let repo_rec = store.get_repo_by_path(&parent)?;
    let repo_uuid = repo_rec.as_ref().map(|r| r.uuid).unwrap_or_else(Uuid::nil);
    let ci_skip = push_options.iter().any(|o| o == "ci.skip");

    if ci_skip {
        println!("veco: ci.skip enabled");
    }

    let mut private_override: Option<bool> = None;
    let mut create_patch = false;
    let mut stack_sync = false;
    let mut patch_title: Option<String> = None;
    let mut patch_base: Option<String> = None;
    let mut patch_body = String::new();
    let mut patch_draft = false;

    for opt in &push_options {
        if let Some(val) = opt.strip_prefix("repo.private=") {
            if val == "true" {
                private_override = Some(true);
            } else if val == "false" {
                private_override = Some(false);
            }
        } else if opt == "patch.create" {
            create_patch = true;
        } else if opt == "stack.sync" || opt == "patch.stack" {
            stack_sync = true;
        } else if let Some(val) = opt.strip_prefix("patch.title=") {
            patch_title = Some(val.to_string());
        } else if let Some(val) = opt.strip_prefix("patch.base=") {
            patch_base = Some(val.to_string());
        } else if let Some(val) = opt.strip_prefix("patch.body=") {
            patch_body = val.to_string();
        } else if let Some(val) = opt.strip_prefix("patch.draft=") {
            patch_draft = val.eq_ignore_ascii_case("true") || val == "1";
        }
    }

    if let (Some(priv_flag), Some(rec)) = (private_override, &repo_rec) {
        if priv_flag && (rec.radicle.published || rec.radicle.rid.is_some() || rec.rid.is_some()) {
            let _ =
                crate::radicle::RadicleEngine::new(cfg.clone(), store.clone()).unpublish(&parent);
        }
        store.update_repo(rec.uuid, |r| {
            r.private = priv_flag;
            Ok(())
        })?;
        println!(
            "veco: repository {} visibility set to {}",
            rec.path,
            if priv_flag { "private" } else { "public" }
        );
    }

    let entry = PushLogEntry {
        timestamp: Utc::now(),
        repo_uuid,
        repo_path: parent.canonical(),
        actor: actor.to_string(),
        updates: updates.clone(),
        ci_skip,
        push_options: push_options.clone(),
    };
    let log_path = cfg.state_dir.join("logs").join("push.jsonl");
    append_jsonl(&log_path, &lock_file(&cfg.state_dir, "push_log"), &entry)?;

    let push_event = VecoEvent::Push {
        repo_uuid,
        repo_path: parent.canonical(),
        actor: actor.to_string(),
        updates: updates.clone(),
        ci_skip,
        push_options,
    };
    dispatch_event(cfg, bus, &push_event).await;

    if let Some(ref rec) = repo_rec {
        let _ = crate::git::summary::refresh_repo_language_cache(cfg, store, rec);

        // Clean up stored release metadata and links for tags deleted by push.
        let deleted_tags: Vec<&str> = updates
            .iter()
            .filter(|u| u.new_oid == ZERO_OID)
            .filter_map(|u| u.ref_name.strip_prefix("refs/tags/"))
            .collect();
        if !deleted_tags.is_empty() {
            let _ = store.update_repo(rec.uuid, |r| {
                for tag in &deleted_tags {
                    r.release_meta.remove(*tag);
                    r.release_links.retain(|l| l.tag != *tag);
                }
                Ok(())
            });
        }
    }

    if create_patch
        && let Some(ref rec) = repo_rec
        && let Some(upd) = updates
            .iter()
            .find(|u| u.ref_name.starts_with("refs/heads/") && u.new_oid != ZERO_OID)
    {
        let head_branch = upd
            .ref_name
            .strip_prefix("refs/heads/")
            .unwrap_or(&upd.ref_name)
            .to_string();
        let base_branch = patch_base
            .clone()
            .unwrap_or_else(|| rec.default_branch.clone());
        let bare = parent.bare_disk_path(&cfg.repos_dir);
        let actor_name = actor.strip_prefix("user:").unwrap_or(actor).to_string();
        let title = patch_title.unwrap_or_else(|| {
            get_commit_detail(&bare, &upd.new_oid)
                .map(|c| c.commit.subject)
                .unwrap_or_else(|_| format!("Patch from {head_branch}"))
        });
        let author = CommitAuthor {
            name: actor_name.clone(),
            email: format!("{actor_name}@{}", cfg.domain),
        };
        let patch = CobStore::create_patch(
            &bare,
            &NewPatchRequest {
                title,
                description: patch_body,
                base_branch,
                head_branch,
                labels: Vec::new(),
                draft: patch_draft,
                author,
            },
        )?;
        println!(
            "veco: created patch !{} ({}) {}",
            patch.number, patch.short_id, patch.title
        );
        let cob_event = VecoEvent::CobChanged {
            repo_uuid: rec.uuid,
            kind: "patch".to_string(),
            object_id: patch.id,
            action: "create".to_string(),
            actor: actor_name,
        };
        dispatch_event(cfg, bus, &cob_event).await;
    }

    if let Some(ref rec) = repo_rec {
        let bare = parent.bare_disk_path(&cfg.repos_dir);
        let actor_name = actor.strip_prefix("user:").unwrap_or(actor).to_string();
        let author = CommitAuthor {
            name: actor_name.clone(),
            email: format!("{actor_name}@{}", cfg.domain),
        };
        let jj_sd = cfg.state_dir.clone();
        let jj_bare = bare.clone();
        let jj_uuid = rec.uuid;
        let jj_actor = actor_name.clone();
        let jj_email = author.email.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let _ =
                crate::jj::store::sync_from_git(&jj_sd, &jj_bare, jj_uuid, &jj_actor, &jj_email);
        })
        .await;
        let default_ref = format!("refs/heads/{}", rec.default_branch);

        // Auto-update open/draft patches whose head_branch advanced in this push.
        if let Ok(patches) = CobStore::list_patches(&bare, None) {
            for upd in &updates {
                let Some(branch) = upd.ref_name.strip_prefix("refs/heads/") else {
                    continue;
                };
                if upd.new_oid == ZERO_OID {
                    continue;
                }
                for p in &patches {
                    if matches!(p.state, PatchState::Open | PatchState::Draft)
                        && p.head_branch == branch
                        && p.head_oid != upd.new_oid
                        && let Ok(updated) = CobStore::add_patch_revision(
                            &bare,
                            &p.id,
                            &upd.new_oid,
                            "updated by push",
                            &author,
                        )
                    {
                        let short_oid: String = upd.new_oid.chars().take(7).collect();
                        println!("veco: updated patch !{} -> {short_oid}", updated.number);
                        let cob_event = VecoEvent::CobChanged {
                            repo_uuid: rec.uuid,
                            kind: "patch".to_string(),
                            object_id: updated.id,
                            action: "synchronize".to_string(),
                            actor: actor_name.clone(),
                        };
                        dispatch_event(cfg, bus, &cob_event).await;
                    }
                }
            }
        }

        // Sync open/draft patches matching pushed Jujutsu `change-id` headers, track bookmark renames, and link stacks.
        let bare_jj = bare.clone();
        let updates_jj = updates.to_vec();
        let author_jj = author.clone();
        let jj_synced = tokio::task::spawn_blocking(move || {
            sync_jj_patches_on_push(&bare_jj, &updates_jj, &author_jj)
        })
        .await
        .unwrap_or_default();
        for updated in jj_synced {
            let short_oid: String = updated.head_oid.chars().take(7).collect();
            println!(
                "veco: updated patch !{} via change-id -> {short_oid}",
                updated.number
            );
            let cob_event = VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".to_string(),
                object_id: updated.id,
                action: "synchronize".to_string(),
                actor: actor_name.clone(),
            };
            dispatch_event(cfg, bus, &cob_event).await;
        }

        // `-o stack.sync`: auto-create, update, and link the pushed stack of bookmarks.
        if stack_sync {
            let base_br = patch_base
                .clone()
                .unwrap_or_else(|| rec.default_branch.clone());
            let pushed_branches: Vec<String> = updates
                .iter()
                .filter(|u| u.new_oid != ZERO_OID)
                .filter_map(|u| {
                    u.ref_name
                        .strip_prefix("refs/heads/")
                        .map(ToString::to_string)
                })
                .collect();
            if !pushed_branches.is_empty() {
                let sd_sync = cfg.state_dir.clone();
                let bare_sync = bare.clone();
                let author_sync = author.clone();
                let base_sync = base_br.clone();
                let repo_uuid_sync = rec.uuid;
                if let Ok(Ok(report)) = tokio::task::spawn_blocking(move || {
                    crate::review::sync_patch_stack(
                        &sd_sync,
                        &bare_sync,
                        repo_uuid_sync,
                        &base_sync,
                        patch_draft,
                        Some(&pushed_branches),
                        &author_sync,
                    )
                })
                .await
                {
                    for p in &report.created {
                        println!(
                            "veco: stack.sync created patch !{} ({}) {}",
                            p.number, p.head_branch, p.title
                        );
                        let cob_event = VecoEvent::CobChanged {
                            repo_uuid: rec.uuid,
                            kind: "patch".to_string(),
                            object_id: p.id.clone(),
                            action: "create".to_string(),
                            actor: actor_name.clone(),
                        };
                        dispatch_event(cfg, bus, &cob_event).await;
                    }
                    for p in &report.updated {
                        println!(
                            "veco: stack.sync updated patch !{} ({})",
                            p.number, p.head_branch
                        );
                    }
                }
            }
        }

        // Auto-sync open cross-fork patches targeting this fork's upstream repository (when unarchived and caller has write access).
        if let Some(upstream_uuid) = rec.forked_from
            && let Ok(Some(upstream_rec)) = store.get_repo_by_uuid(upstream_uuid)
            && !upstream_rec.archived
            && let Ok(upstream_rp) = RepoPath::parse(&upstream_rec.path)
        {
            let can_sync_upstream = crate::acl::Policy::load_or_default(&cfg.policy_path())
                .ok()
                .and_then(|policy| {
                    let is_admin = store
                        .get_user(&actor_name)
                        .ok()
                        .flatten()
                        .is_some_and(|u| u.is_admin);
                    let acl = crate::acl::AclEngine::new(policy, store.clone());
                    acl.evaluate(&crate::acl::AuthzRequest {
                        principal: crate::auth::Principal::User {
                            username: actor_name.to_ascii_lowercase(),
                            is_admin,
                            token_scopes: None,
                            repo_grants: None,
                        },
                        action: "patch:write".into(),
                        path: upstream_rp.clone(),
                        ref_name: None,
                        repo: Some(upstream_rec.clone()),
                    })
                    .ok()
                })
                .is_some_and(|d| d.allowed);
            if can_sync_upstream {
                let upstream_bare = upstream_rp.bare_disk_path(&cfg.repos_dir);
                let fork_bare = bare.clone();
                let fork_uuid = rec.uuid;
                let updates_fork = updates.to_vec();
                let author_fork = author.clone();
                let synced_fork_patches = tokio::task::spawn_blocking(move || {
                    sync_cross_fork_patches_on_push(
                        &upstream_bare,
                        &fork_bare,
                        fork_uuid,
                        &updates_fork,
                        &author_fork,
                    )
                })
                .await
                .unwrap_or_default();
                for updated in synced_fork_patches {
                    println!(
                        "veco: updated upstream cross-fork patch !{} ({}) -> {}",
                        updated.number,
                        upstream_rec.path,
                        &updated.head_oid[..updated.head_oid.len().min(7)]
                    );
                    let cob_event = VecoEvent::CobChanged {
                        repo_uuid: upstream_rec.uuid,
                        kind: "patch".to_string(),
                        object_id: updated.id,
                        action: "synchronize".to_string(),
                        actor: actor_name.clone(),
                    };
                    dispatch_event(cfg, bus, &cob_event).await;
                }
            }
        }

        // Auto-close issues referenced via `Fixes #N` / `Closes #N` / `Resolves #N` on default branch.
        for upd in &updates {
            if upd.ref_name != default_ref || upd.new_oid == ZERO_OID {
                continue;
            }
            for (commit_oid, issue_num) in
                extract_closing_issue_refs(&bare, &upd.old_oid, &upd.new_oid)
            {
                let id_str = issue_num.to_string();
                if let Ok(issue) = CobStore::get_issue(&bare, &id_str)
                    && issue.state == IssueState::Open
                {
                    let short: String = commit_oid.chars().take(7).collect();
                    let _ = CobStore::comment_issue(
                        &bare,
                        &issue.id,
                        &format!("Closed automatically by commit `{short}`."),
                        None,
                        &author,
                    );
                    if let Ok(closed) =
                        CobStore::set_issue_state(&bare, &issue.id, IssueState::Closed, &author)
                    {
                        println!("veco: closed issue #{} via {short}", closed.number);
                        let cob_event = VecoEvent::CobChanged {
                            repo_uuid: rec.uuid,
                            kind: "issue".to_string(),
                            object_id: closed.id,
                            action: "close".to_string(),
                            actor: actor_name.clone(),
                        };
                        dispatch_event(cfg, bus, &cob_event).await;
                    }
                }
            }
        }
    }

    Ok(())
}

/// Scans newly pushed commits in `old_oid..new_oid` for `Fixes #N` / `Closes #N` / `Resolves #N`.
pub fn extract_closing_issue_refs(
    bare_dir: &Path,
    old_oid: &str,
    new_oid: &str,
) -> Vec<(String, u64)> {
    let range = if old_oid == ZERO_OID {
        new_oid.to_string()
    } else {
        format!("{old_oid}..{new_oid}")
    };
    let Ok(out) = std::process::Command::new("git")
        .arg("--git-dir")
        .arg(bare_dir)
        .args(["log", "--max-count=100", "--format=%H%x00%B%x1e", &range])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let Ok(re) = Regex::new(
        r"(?i)\b(?:fix|fixes|fixed|close|closes|closed|resolve|resolves|resolved)\s+#(\d+)\b",
    ) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for rec in String::from_utf8_lossy(&out.stdout).split('\x1e') {
        let Some((sha, msg)) = rec.trim().split_once('\0') else {
            continue;
        };
        let sha = sha.trim();
        for caps in re.captures_iter(msg) {
            if let Some(num) = caps.get(1).and_then(|m| m.as_str().parse::<u64>().ok())
                && seen.insert(num)
            {
                found.push((sha.to_string(), num));
            }
        }
    }
    found
}

async fn dispatch_event(cfg: &VecoConfig, bus: Option<&EventBus>, event: &VecoEvent) {
    if let Some(b) = bus {
        b.publish(event.clone());
    }
    let sock_path = &cfg.server.unix_socket;
    if sock_path.exists() {
        let _ = send_event_over_unix_socket(sock_path, event).await;
    }
}

/// Sends a serialized `VecoEvent` to `/api/v1/veco/internal/event` over the Unix socket.
async fn send_event_over_unix_socket(sock_path: &Path, event: &VecoEvent) -> Result<()> {
    #[cfg(unix)]
    {
        let body = serde_json::to_vec(event)?;
        let mut stream = tokio::net::UnixStream::connect(sock_path).await?;
        let req = format!(
            "POST /api/v1/veco/internal/event HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(req.as_bytes()).await?;
        stream.write_all(&body).await?;
        stream.flush().await?;
        let mut resp = [0u8; 256];
        let _ = stream.read(&mut resp).await;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (sock_path, event);
        Ok(())
    }
}

/// Runs the `post-receive` hook reading ref updates and push options from stdin and environment.
pub async fn run_from_stdin(cfg: &VecoConfig, store: &StateStore) -> Result<()> {
    let repo_path_str = std::env::var("VECO_REPO_PATH")
        .map_err(|_| VecoError::InvalidInput("missing VECO_REPO_PATH".into()))?;
    let repo_path = RepoPath::parse_transport(&repo_path_str)?;
    let actor = std::env::var("VECO_PRINCIPAL").unwrap_or_else(|_| "unknown".to_string());
    let push_options = read_push_options_from_env();

    let mut input = String::new();
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        input.push_str(&line?);
        input.push('\n');
    }
    let updates = parse_hook_lines(&input)?;
    record_post_receive_with_options(cfg, store, None, &repo_path, &actor, updates, push_options)
        .await
}

const MAX_JJ_PUSH_COMMITS: usize = 1024;

fn sync_cross_fork_patches_on_push(
    upstream_bare: &Path,
    fork_bare: &Path,
    fork_uuid: uuid::Uuid,
    updates: &[RefUpdate],
    author: &CommitAuthor,
) -> Vec<Patch> {
    let Ok(patches) = CobStore::list_patches(upstream_bare, None) else {
        return Vec::new();
    };
    let mut updated_out = Vec::new();
    for upd in updates {
        let Some(branch) = upd.ref_name.strip_prefix("refs/heads/") else {
            continue;
        };
        if upd.new_oid == ZERO_OID {
            continue;
        }
        for p in &patches {
            if !matches!(p.state, PatchState::Open | PatchState::Draft) {
                continue;
            }
            if p.head_repo_uuid != Some(fork_uuid) || p.head_branch != branch {
                continue;
            }
            if p.head_oid == upd.new_oid {
                continue;
            }
            if let Ok(fetched_oid) = crate::review::fetch_fork_branch_into_repo(
                upstream_bare,
                fork_bare,
                branch,
                &format!("sync-{}-{}", p.number, uuid::Uuid::new_v4().simple()),
            ) && fetched_oid != p.head_oid
                && let Ok(updated) = CobStore::add_patch_revision(
                    upstream_bare,
                    &p.id,
                    &fetched_oid,
                    "updated by fork push",
                    author,
                )
            {
                updated_out.push(updated);
            }
        }
    }
    updated_out
}

/// Inspects pushed branch commits for Jujutsu `change-id` headers, updates matching open patches,
/// tracks bookmark renames for pushed branch tips, and links stacked open patches across ancestry.
pub fn sync_jj_patches_on_push(
    bare_dir: &Path,
    updates: &[RefUpdate],
    author: &CommitAuthor,
) -> Vec<Patch> {
    let Ok(repo) = open_gix(bare_dir) else {
        return Vec::new();
    };

    // Map change-ids across pushed commits and track pushed branch tips for renames.
    let mut pushed_oid_by_change_id: HashMap<String, String> = HashMap::new();
    let mut pushed_tip_branch_by_change_id: HashMap<String, String> = HashMap::new();
    for upd in updates {
        let Some(branch_name) = upd.ref_name.strip_prefix("refs/heads/") else {
            continue;
        };
        if upd.new_oid == ZERO_OID {
            continue;
        }
        let Ok(Some(new_tip)) = resolve_commit_oid(&repo, Some(&upd.new_oid)) else {
            continue;
        };
        if let Some(cid) = read_commit_change_id(&repo, new_tip) {
            pushed_oid_by_change_id.insert(cid.clone(), new_tip.to_string());
            pushed_tip_branch_by_change_id.insert(cid, branch_name.to_string());
        }
        let hidden: Vec<gix::ObjectId> = if upd.old_oid != ZERO_OID {
            resolve_commit_oid(&repo, Some(&upd.old_oid))
                .ok()
                .flatten()
                .into_iter()
                .collect()
        } else {
            Vec::new()
        };
        let walk = if hidden.is_empty() {
            repo.rev_walk([new_tip]).all()
        } else {
            repo.rev_walk([new_tip]).with_hidden(hidden).all()
        };
        let mut inspected = 0usize;
        if let Ok(iter) = walk {
            for item in iter {
                if inspected >= MAX_JJ_PUSH_COMMITS {
                    break;
                }
                let Ok(step) = item else { continue };
                inspected += 1;
                if let Some(cid) = read_commit_change_id(&repo, step.id) {
                    pushed_oid_by_change_id
                        .entry(cid)
                        .or_insert_with(|| step.id.to_string());
                }
            }
        }
    }

    let mut synced = Vec::new();
    if !pushed_oid_by_change_id.is_empty()
        && let Ok(patches) = CobStore::list_patches(bare_dir, None)
    {
        for p in &patches {
            if !matches!(p.state, PatchState::Open | PatchState::Draft) {
                continue;
            }
            let Some(cid) = p.change_id.as_deref() else {
                continue;
            };
            let Some(pushed_oid) = pushed_oid_by_change_id.get(cid) else {
                continue;
            };
            let mut latest = p.clone();
            let mut changed = false;
            if let Some(tip_branch) = pushed_tip_branch_by_change_id.get(cid)
                && latest.head_branch != *tip_branch
                && let Ok(renamed) =
                    CobStore::edit_patch_head_branch(bare_dir, &latest.id, tip_branch, author)
            {
                latest = renamed;
                changed = true;
            }
            if latest.head_oid != *pushed_oid
                && !latest.revisions.iter().any(|r| r.head_oid == *pushed_oid)
                && let Ok(updated) = CobStore::add_patch_revision(
                    bare_dir,
                    &latest.id,
                    pushed_oid,
                    "updated by change-id push",
                    author,
                )
            {
                latest = updated;
                changed = true;
            }
            if changed {
                synced.push(latest);
            }
        }
    }

    link_stacked_patches(bare_dir, &repo, author);
    synced
}

pub(crate) fn link_stacked_patches(bare_dir: &Path, repo: &gix::Repository, author: &CommitAuthor) {
    let Ok(patches) = CobStore::list_patches(bare_dir, None) else {
        return;
    };
    let open_patches: Vec<Patch> = patches
        .into_iter()
        .filter(|p| {
            matches!(p.state, PatchState::Open | PatchState::Draft) && p.change_id.is_some()
        })
        .collect();
    if open_patches.len() < 2 {
        return;
    }

    let by_cid: HashMap<String, &Patch> = open_patches
        .iter()
        .filter_map(|p| p.change_id.clone().map(|cid| (cid, p)))
        .collect();
    let by_oid: HashMap<gix::ObjectId, String> = open_patches
        .iter()
        .filter_map(|p| {
            let cid = p.change_id.clone()?;
            let oid = resolve_commit_oid(repo, Some(&p.head_oid)).ok().flatten()?;
            Some((oid, cid))
        })
        .collect();

    let mut parent_of: HashMap<String, String> = HashMap::new();
    let mut participants: HashSet<String> = HashSet::new();

    // Walk full commit ancestry (BFS up to 256 commits) from each patch head to find its nearest open parent patch.
    for p in &open_patches {
        let Some(ref cid_b) = p.change_id else {
            continue;
        };
        let Ok(Some(start_oid)) = resolve_commit_oid(repo, Some(&p.head_oid)) else {
            continue;
        };
        let base_oid = resolve_commit_oid(repo, Some(&p.base_branch))
            .ok()
            .flatten();
        let stop_oid = base_oid
            .and_then(|b| {
                repo.merge_base(b, start_oid)
                    .ok()
                    .flatten()
                    .map(|id| id.detach())
            })
            .or(base_oid);
        let mut queue = std::collections::VecDeque::new();
        let mut seen = HashSet::new();
        seen.insert(start_oid);
        if let Ok(commit) = repo.find_commit(start_oid) {
            for pid in commit.parent_ids() {
                let d = pid.detach();
                if seen.insert(d) {
                    queue.push_back(d);
                }
            }
        }
        let mut visited_count = 0usize;
        while let Some(cur_oid) = queue.pop_front() {
            if visited_count >= 256 {
                break;
            }
            visited_count += 1;
            if let Some(cid_a) = by_oid.get(&cur_oid)
                && cid_a != cid_b
            {
                parent_of.insert(cid_b.clone(), cid_a.clone());
                participants.insert(cid_a.clone());
                participants.insert(cid_b.clone());
                break;
            }
            if let Some(cid_a) = read_commit_change_id(repo, cur_oid)
                && cid_a != *cid_b
                && by_cid.contains_key(&cid_a)
            {
                parent_of.insert(cid_b.clone(), cid_a.clone());
                participants.insert(cid_a);
                participants.insert(cid_b.clone());
                break;
            }
            if stop_oid == Some(cur_oid) {
                continue;
            }
            if let Ok(c) = repo.find_commit(cur_oid) {
                for pid in c.parent_ids() {
                    let d = pid.detach();
                    if seen.insert(d) {
                        queue.push_back(d);
                    }
                }
            }
        }
    }

    if participants.is_empty() {
        return;
    }

    let mut root_for: HashMap<String, String> = HashMap::new();
    for cid in &participants {
        let mut cur = cid.as_str();
        let mut visited = HashSet::new();
        visited.insert(cur);
        while let Some(parent_cid) = parent_of.get(cur) {
            if !visited.insert(parent_cid.as_str()) {
                break;
            }
            cur = parent_cid.as_str();
        }
        root_for.insert(cid.clone(), cur.to_string());
    }

    let mut stack_id_for_root: HashMap<String, String> = HashMap::new();
    for cid in &participants {
        let root = &root_for[cid];
        if let Some(patch) = by_cid.get(root)
            && let Some(ref existing) = patch.stack_id
        {
            stack_id_for_root
                .entry(root.clone())
                .or_insert_with(|| existing.clone());
        }
    }
    for cid in &participants {
        let root = &root_for[cid];
        if let Some(patch) = by_cid.get(cid)
            && let Some(ref existing) = patch.stack_id
        {
            stack_id_for_root
                .entry(root.clone())
                .or_insert_with(|| existing.clone());
        }
    }
    for root in root_for.values() {
        stack_id_for_root
            .entry(root.clone())
            .or_insert_with(|| format!("stack-{}", &root[..root.len().min(12)]));
    }

    for cid in &participants {
        let Some(patch) = by_cid.get(cid) else {
            continue;
        };
        let desired_stack = Some(stack_id_for_root[&root_for[cid]].clone());
        let desired_parent = parent_of.get(cid).cloned();
        if patch.stack_id == desired_stack && patch.stack_parent_change_id == desired_parent {
            continue;
        }
        let _ = CobStore::set_patch_stack(
            bare_dir,
            &patch.id,
            Some(cid.clone()),
            desired_stack,
            desired_parent,
            author,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};
    use tempfile::tempdir;

    use crate::git::init_bare_git_dir;
    use crate::git::write::{FileWriteRequest, write_file_in_bare_repo};

    fn hash_commit(bare: &Path, raw: &str) -> String {
        let mut child = Command::new("git")
            .arg("--git-dir")
            .arg(bare)
            .args(["hash-object", "-t", "commit", "-w", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(raw.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn set_ref(bare: &Path, full_ref: &str, oid: &str) {
        let out = Command::new("git")
            .arg("--git-dir")
            .arg(bare)
            .args(["update-ref", full_ref, oid])
            .output()
            .unwrap();
        assert!(out.status.success());
    }

    #[test]
    fn syncs_jj_change_id_revisions_and_links_stacked_patches_idempotently() {
        let tmp = tempdir().unwrap();
        let bare = tmp.path().join("stack.git");
        init_bare_git_dir(&bare, "main").unwrap();

        let author = CommitAuthor {
            name: "Alice".into(),
            email: "alice@example.com".into(),
        };
        let base = write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "README.md".into(),
                content: b"# stack\n".to_vec(),
                message: "init".into(),
                author: author.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();

        let tree_oid = {
            let out = Command::new("git")
                .arg("--git-dir")
                .arg(&bare)
                .args(["rev-parse", &format!("{}^{{tree}}", base.commit_oid)])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        let ts = Utc::now().timestamp();
        let cid_a = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzk";
        let cid_b = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzl";

        let commit_a1 = hash_commit(
            &bare,
            &format!(
                "tree {tree_oid}\nparent {}\nauthor Alice <alice@example.com> {ts} +0000\ncommitter Alice <alice@example.com> {ts} +0000\nchange-id {cid_a}\n\npatch A v1\n",
                base.commit_oid
            ),
        );
        let commit_b1 = hash_commit(
            &bare,
            &format!(
                "tree {tree_oid}\nparent {commit_a1}\nauthor Alice <alice@example.com> {} +0000\ncommitter Alice <alice@example.com> {} +0000\nchange-id {cid_b}\n\npatch B v1\n",
                ts + 1,
                ts + 1
            ),
        );
        set_ref(&bare, "refs/heads/feat-a", &commit_a1);
        set_ref(&bare, "refs/heads/feat-b", &commit_b1);

        let patch_a = CobStore::create_patch(
            &bare,
            &NewPatchRequest {
                title: "Patch A".into(),
                description: "base change".into(),
                base_branch: "main".into(),
                head_branch: "feat-a".into(),
                labels: Vec::new(),
                draft: false,
                author: author.clone(),
            },
        )
        .unwrap();
        let patch_b = CobStore::create_patch(
            &bare,
            &NewPatchRequest {
                title: "Patch B".into(),
                description: "stacked change".into(),
                base_branch: "main".into(),
                head_branch: "feat-b".into(),
                labels: Vec::new(),
                draft: false,
                author: author.clone(),
            },
        )
        .unwrap();
        assert_eq!(patch_a.change_id.as_deref(), Some(cid_a));
        assert_eq!(patch_b.change_id.as_deref(), Some(cid_b));

        // Rewrite both commits with new OIDs carrying the same change-ids on a single bookmark push.
        let commit_a2 = hash_commit(
            &bare,
            &format!(
                "tree {tree_oid}\nparent {}\nauthor Alice <alice@example.com> {} +0000\ncommitter Alice <alice@example.com> {} +0000\nchange-id {cid_a}\n\npatch A v2\n",
                base.commit_oid,
                ts + 2,
                ts + 2
            ),
        );
        let commit_b2 = hash_commit(
            &bare,
            &format!(
                "tree {tree_oid}\nparent {commit_a2}\nauthor Alice <alice@example.com> {} +0000\ncommitter Alice <alice@example.com> {} +0000\nchange-id {cid_b}\n\npatch B v2\n",
                ts + 3,
                ts + 3
            ),
        );
        set_ref(&bare, "refs/heads/jj-bookmark", &commit_b2);

        let updates = vec![RefUpdate {
            ref_name: "refs/heads/jj-bookmark".into(),
            old_oid: ZERO_OID.into(),
            new_oid: commit_b2.clone(),
        }];

        let synced = sync_jj_patches_on_push(&bare, &updates, &author);
        assert_eq!(synced.len(), 2);

        let a_after = CobStore::get_patch(&bare, &patch_a.id).unwrap();
        let b_after = CobStore::get_patch(&bare, &patch_b.id).unwrap();
        assert_eq!(a_after.head_oid, commit_a2);
        assert_eq!(b_after.head_oid, commit_b2);
        assert_eq!(a_after.revisions.len(), 2);
        assert_eq!(b_after.revisions.len(), 2);
        assert!(a_after.stack_id.is_some());
        assert_eq!(a_after.stack_id, b_after.stack_id);
        assert_eq!(a_after.stack_parent_change_id, None);
        assert_eq!(b_after.stack_parent_change_id.as_deref(), Some(cid_a));

        // Second identical sync is a no-op (idempotent).
        let synced_again = sync_jj_patches_on_push(&bare, &updates, &author);
        assert!(synced_again.is_empty());
        let a_repeat = CobStore::get_patch(&bare, &patch_a.id).unwrap();
        let b_repeat = CobStore::get_patch(&bare, &patch_b.id).unwrap();
        assert_eq!(a_repeat.cob_head_oid, a_after.cob_head_oid);
        assert_eq!(b_repeat.cob_head_oid, b_after.cob_head_oid);
    }
}
