//! In-process Tokio event bus connecting transport, hooks, mirroring, Radicle, webhooks, and CI.

use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use uuid::Uuid;

/// Single Git reference transition recorded on push.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefUpdate {
    /// Previous object ID (40 zeros on creation).
    pub old_oid: String,
    /// New object ID (40 zeros on deletion).
    pub new_oid: String,
    /// Full Git reference name (e.g. `refs/heads/main`).
    pub ref_name: String,
}

/// Domain events broadcast inside a running veco instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum VecoEvent {
    /// One or more refs were updated via SSH, HTTP, or bare-tree write.
    Push {
        /// Repository UUID.
        repo_uuid: Uuid,
        /// Canonical repository path.
        repo_path: String,
        /// Principal username or service that initiated the push.
        actor: String,
        /// Individual reference transitions.
        updates: Vec<RefUpdate>,
        /// Whether `-o ci.skip` was supplied on push.
        #[serde(default)]
        ci_skip: bool,
        /// Raw Git push options received with the push.
        #[serde(default)]
        push_options: Vec<String>,
    },
    /// A new repository was created.
    RepoCreated {
        /// Repository UUID.
        repo_uuid: Uuid,
        /// Canonical repository path.
        repo_path: String,
    },
    /// A repository was moved to trash.
    RepoTrashed {
        /// Repository UUID.
        repo_uuid: Uuid,
        /// Original canonical repository path.
        repo_path: String,
    },
    /// A repository was restored from trash.
    RepoRestored {
        /// Repository UUID.
        repo_uuid: Uuid,
        /// Restored canonical repository path.
        repo_path: String,
    },
    /// A repository was moved to a new path.
    RepoMoved {
        /// Repository UUID.
        repo_uuid: Uuid,
        /// Previous canonical path.
        old_path: String,
        /// New canonical path.
        new_path: String,
    },
    /// A Radicle issue or patch COB changed.
    CobChanged {
        /// Repository UUID.
        repo_uuid: Uuid,
        /// COB type (`issue` or `patch`).
        kind: String,
        /// COB object identifier.
        object_id: String,
        /// Action performed (`create`, `comment`, `review`, `merge`, `close`, `reopen`).
        action: String,
        /// Actor username.
        actor: String,
    },
    /// A CI check status was updated for a commit.
    CiStatusUpdated {
        /// Repository UUID.
        repo_uuid: Uuid,
        /// Commit SHA.
        commit: String,
        /// Check context name.
        context: String,
        /// Check state (`pending`, `success`, `failure`, `error`).
        state: String,
    },
}

/// Cloneable broadcast hub for in-process veco events.
#[derive(Debug, Clone)]
pub struct EventBus {
    sender: broadcast::Sender<VecoEvent>,
}

impl EventBus {
    /// Creates a new event bus with the given ring buffer capacity.
    pub fn new(capacity: usize) -> Self {
        let (sender, _) = broadcast::channel(capacity.max(16));
        Self { sender }
    }

    /// Publishes an event to all current subscribers.
    pub fn publish(&self, event: VecoEvent) {
        let _ = self.sender.send(event);
    }

    /// Subscribes to future events on the bus.
    pub fn subscribe(&self) -> broadcast::Receiver<VecoEvent> {
        self.sender.subscribe()
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new(256)
    }
}
