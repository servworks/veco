//! `post-receive` Git hook logging pushes to `logs/push.jsonl`, applying push options, and notifying a running `veco` daemon.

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
use crate::git::read::get_commit_detail;
use crate::git::write::CommitAuthor;
use crate::hooks::pre_receive::{parse_hook_lines, read_push_options_from_env};
use crate::path::RepoPath;
use crate::radicle::{CobStore, IssueState, NewPatchRequest, PatchState};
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
        let base_branch = patch_base.unwrap_or_else(|| rec.default_branch.clone());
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
