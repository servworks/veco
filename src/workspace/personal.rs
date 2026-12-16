//! Durable per-user personal workspace state stored separately from rebuildable indexes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Result, VecoError};
use crate::radicle::CommentLocation;
use crate::store::{
    FileLock, StateStore, ensure_private_dir, lock_file, read_json_or_default, write_json_atomic,
};

/// Watch notification preset for a single repository (tracked by stable `repo_uuid`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum WatchPreset {
    /// Receive all repository activity (commits, releases, issues, patches, CI).
    #[default]
    All,
    /// Receive release announcements only.
    Releases,
    /// Receive issues, patches, comments, and review discussions only.
    Discussions,
    /// Ignore all activity unless explicitly mentioned or assigned.
    Ignore,
    /// Custom per-category filter.
    Custom {
        /// Include commit push activity.
        #[serde(default)]
        commits: bool,
        /// Include release tag activity.
        #[serde(default)]
        releases: bool,
        /// Include issue activity.
        #[serde(default)]
        issues: bool,
        /// Include patch and review activity.
        #[serde(default)]
        patches: bool,
        /// Include CI failure notifications.
        #[serde(default)]
        ci: bool,
    },
}

impl WatchPreset {
    /// Parses a watch preset name (`all`, `releases`, `discussions`, `ignore`).
    pub fn parse_simple(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" | "everything" => Ok(Self::All),
            "releases" | "release" => Ok(Self::Releases),
            "discussions" | "participating" => Ok(Self::Discussions),
            "ignore" | "mute" | "muted" | "none" => Ok(Self::Ignore),
            other => Err(VecoError::InvalidInput(format!(
                "invalid watch preset: {other}"
            ))),
        }
    }

    /// Returns whether this preset includes an activity event kind.
    pub fn matches_kind(&self, kind: &str) -> bool {
        match self {
            Self::All => true,
            Self::Releases => kind == "release",
            Self::Discussions => matches!(
                kind,
                "issue" | "patch" | "patch_merged" | "review_request" | "mention" | "assignment"
            ),
            Self::Ignore => false,
            Self::Custom {
                commits,
                releases,
                issues,
                patches,
                ci,
            } => match kind {
                "commit" => *commits,
                "release" => *releases,
                "issue" | "assignment" | "mention" => *issues,
                "patch" | "patch_merged" | "review_request" => *patches,
                "ci_failure" => *ci,
                _ => false,
            },
        }
    }
}

/// Pinned repository (by stable UUID) or nested folder path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PinnedItem {
    /// Pinned repository tracked by stable UUID across renames/moves.
    Repo {
        /// Stable repository UUID.
        repo_uuid: Uuid,
        /// Timestamp pinned.
        pinned_at: DateTime<Utc>,
    },
    /// Pinned nested folder namespace path (e.g. `bresilla/infra`).
    Folder {
        /// Canonical folder path.
        path: String,
        /// Timestamp pinned.
        pinned_at: DateTime<Utc>,
    },
}

/// Saved search query across repositories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedSearch {
    /// Unique saved search ID.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// Search query text or regex.
    pub query: String,
    /// Optional repository path or prefix filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_filter: Option<String>,
    /// Whether to search commit messages instead of code.
    #[serde(default)]
    pub commits: bool,
    /// Whether `query` is a regular expression.
    #[serde(default)]
    pub regex: bool,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Persisted inbox read markers (stored separately from rebuildable activity indexes).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxReadState {
    /// Explicitly marked-as-read inbox event IDs.
    #[serde(default)]
    pub read_ids: BTreeSet<String>,
    /// Optional watermark timestamp; events at or before this time are treated as read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_all_before: Option<DateTime<Utc>>,
}

impl InboxReadState {
    /// Returns whether an inbox item with `id` and `created_at` has been read.
    pub fn is_read(&self, id: &str, created_at: DateTime<Utc>) -> bool {
        if self.read_ids.contains(id) {
            return true;
        }
        self.read_all_before.is_some_and(|cut| created_at <= cut)
    }
}

/// Recent workspace entry powering the "Continue working" panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentWorkItem {
    /// Stable repository UUID.
    pub repo_uuid: Uuid,
    /// Entry type (`repo`, `branch`, `file`, `patch`).
    pub kind: String,
    /// Optional branch or ref name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Optional repository-relative file path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    /// Optional patch or issue ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    /// Last touch timestamp.
    pub touched_at: DateTime<Utc>,
}

/// Private personal note attached optionally to a repository, ref, or file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateNote {
    /// Unique note ID.
    pub id: String,
    /// Note title.
    pub title: String,
    /// Markdown body.
    pub body: String,
    /// Optional stable repository UUID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_uuid: Option<Uuid>,
    /// Optional ref or commit OID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_ref: Option<String>,
    /// Optional file path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Personal bookmark pinned to a commit OID and optional file/line range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bookmark {
    /// Unique bookmark ID.
    pub id: String,
    /// Bookmark label.
    pub title: String,
    /// Stable repository UUID.
    pub repo_uuid: Uuid,
    /// Pinned commit OID (survives branch moves).
    pub commit_oid: String,
    /// Original ref name when bookmarked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_name: Option<String>,
    /// Optional repository-relative file path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    /// Optional 1-based start line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_line: Option<u32>,
    /// Optional 1-based inclusive end line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u32>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Persisted review marker for one file in a patch revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewedFileMarker {
    /// File blob OID when marked reviewed.
    pub blob_oid: String,
    /// Patch revision ID when marked reviewed.
    pub revision_id: String,
    /// Patch head commit OID when marked reviewed.
    pub head_oid: String,
    /// Timestamp marked reviewed.
    pub reviewed_at: DateTime<Utc>,
}

/// Cross-device review progress for one `(repo_uuid, patch_id)`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchReviewProgress {
    /// Last revision ID reviewed by this user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reviewed_revision_id: Option<String>,
    /// Head commit OID of the last reviewed revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reviewed_head_oid: Option<String>,
    /// Timestamp of the last review checkpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reviewed_at: Option<DateTime<Utc>>,
    /// Per-file reviewed markers keyed by repository-relative file path.
    #[serde(default)]
    pub files: BTreeMap<String, ReviewedFileMarker>,
}

/// Draft review comment held until batch submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingReviewComment {
    /// Revision at the time the draft was written.
    #[serde(default)]
    pub revision_id: String,
    /// Unique pending comment ID.
    pub id: String,
    /// Markdown body.
    pub body: String,
    /// Optional reply-to existing comment ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    /// Optional inline location and code suggestion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<CommentLocation>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Durable personal workspace state stored at `<state_dir>/users/<username>.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserWorkspaceState {
    /// Per-repo watch presets keyed by stable `repo_uuid` string.
    #[serde(default)]
    pub watch_presets: BTreeMap<String, WatchPreset>,
    /// Pinned repositories and nested folders.
    #[serde(default)]
    pub pins: Vec<PinnedItem>,
    /// Saved search queries.
    #[serde(default)]
    pub saved_searches: Vec<SavedSearch>,
    /// Persisted inbox read markers.
    #[serde(default)]
    pub inbox_read: InboxReadState,
    /// Recently visited/edited repositories, branches, files, and patches.
    #[serde(default)]
    pub recent_work: Vec<RecentWorkItem>,
    /// Private user notes.
    #[serde(default)]
    pub notes: Vec<PrivateNote>,
    /// Personal bookmarks.
    #[serde(default)]
    pub bookmarks: Vec<Bookmark>,
    /// Cross-device patch review progress keyed by `<repo_uuid>:<patch_id>`.
    #[serde(default)]
    pub review_progress: BTreeMap<String, PatchReviewProgress>,
    /// Pending batch review comments keyed by `<repo_uuid>:<patch_id>`.
    #[serde(default)]
    pub pending_reviews: BTreeMap<String, Vec<PendingReviewComment>>,
}

/// Stable composite key for per-patch user review state.
pub fn patch_progress_key(repo_uuid: Uuid, patch_id: &str) -> String {
    format!("{repo_uuid}:{patch_id}")
}

/// Store for per-user durable workspace files under `<state_dir>/users/`.
pub struct PersonalStateStore;

impl PersonalStateStore {
    fn user_dir(store: &StateStore) -> PathBuf {
        store.state_dir().join("users")
    }

    fn user_path(store: &StateStore, username: &str) -> PathBuf {
        let canonical = username.trim().to_ascii_lowercase();
        Self::user_dir(store).join(format!("{canonical}.json"))
    }

    fn user_lock(store: &StateStore, username: &str) -> PathBuf {
        let canonical = username.trim().to_ascii_lowercase();
        lock_file(store.state_dir(), &format!("user_ws_{canonical}"))
    }

    /// Loads durable workspace state for `username` (defaults if absent).
    pub fn load(store: &StateStore, username: &str) -> Result<UserWorkspaceState> {
        let _lock = FileLock::shared(&Self::user_lock(store, username))?;
        read_json_or_default(&Self::user_path(store, username))
    }

    /// Atomically mutates and persists durable workspace state for `username`.
    pub fn update<F, R>(store: &StateStore, username: &str, f: F) -> Result<R>
    where
        F: FnOnce(&mut UserWorkspaceState) -> Result<R>,
    {
        let _lock = FileLock::exclusive(&Self::user_lock(store, username))?;
        ensure_private_dir(&Self::user_dir(store))?;
        let path = Self::user_path(store, username);
        let mut state: UserWorkspaceState = read_json_or_default(&path)?;
        let out = f(&mut state)?;
        write_json_atomic(&path, &state, true)?;
        Ok(out)
    }
}
