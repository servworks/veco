//! `post-receive` Git hook logging pushes to `logs/push.jsonl` and notifying a running `veco` daemon.

use std::io::{self, BufRead};
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::events::{EventBus, RefUpdate, VecoEvent};
use crate::hooks::pre_receive::parse_hook_lines;
use crate::path::RepoPath;
use crate::store::{StateStore, append_jsonl, lock_file};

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
    if updates.is_empty() {
        return Ok(());
    }
    let parent = repo_path.parent_repo();
    let repo_uuid = store
        .get_repo_by_path(&parent)?
        .map(|r| r.uuid)
        .unwrap_or_else(Uuid::nil);

    let entry = PushLogEntry {
        timestamp: Utc::now(),
        repo_uuid,
        repo_path: parent.canonical(),
        actor: actor.to_string(),
        updates: updates.clone(),
    };
    let log_path = cfg.state_dir.join("logs").join("push.jsonl");
    append_jsonl(&log_path, &lock_file(&cfg.state_dir, "push_log"), &entry)?;

    let event = VecoEvent::Push {
        repo_uuid,
        repo_path: parent.canonical(),
        actor: actor.to_string(),
        updates,
    };

    if let Some(b) = bus {
        b.publish(event.clone());
    }

    // Notify a running daemon over the local Unix socket if present.
    let sock_path = &cfg.server.unix_socket;
    if sock_path.exists() {
        let _ = send_event_over_unix_socket(sock_path, &event).await;
    }

    Ok(())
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

/// Runs the `post-receive` hook reading ref updates from stdin.
pub async fn run_from_stdin(cfg: &VecoConfig, store: &StateStore) -> Result<()> {
    let repo_path_str = std::env::var("VECO_REPO_PATH")
        .map_err(|_| VecoError::InvalidInput("missing VECO_REPO_PATH".into()))?;
    let repo_path = RepoPath::parse_transport(&repo_path_str)?;
    let actor = std::env::var("VECO_PRINCIPAL").unwrap_or_else(|_| "unknown".to_string());

    let mut input = String::new();
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        input.push_str(&line?);
        input.push('\n');
    }
    let updates = parse_hook_lines(&input)?;
    record_post_receive(cfg, store, None, &repo_path, &actor, updates).await
}
