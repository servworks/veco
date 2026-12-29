//! Rebuildable activity index, restart reconciliation, chronological feed, unified inbox, review queue, and dashboard.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::acl::{AclEngine, AuthzRequest, Policy};
use crate::auth::Principal;
use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::events::{EventBus, RefUpdate, VecoEvent};
use crate::git::read::{get_commit_detail, list_tags};
use crate::hooks::post_receive::PushLogEntry;
use crate::path::{NamespacePath, RepoPath};
use crate::radicle::{CobStore, Issue, Patch, PatchState, ReviewVerdict};
use crate::store::{
    FileLock, RepoRecord, StateStore, ensure_private_dir, lock_file, read_json_or_default,
    write_json_atomic,
};
use crate::workspace::personal::{
    Bookmark, InboxReadState, PersonalStateStore, PinnedItem, PrivateNote, RecentWorkItem,
    SavedSearch, UserWorkspaceState, WatchPreset,
};

const ZERO_OID: &str = "0000000000000000000000000000000000000000";
const MAX_ACTIVITY_ITEMS: usize = 10_000;
const MAX_RECENT_WORK_ITEMS: usize = 50;

/// Activity event category indexed in `<state_dir>/index/activity.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityKind {
    /// Branch commit push event.
    Commit,
    /// Git tag or release announcement.
    Release,
    /// Issue creation event.
    Issue,
    /// Patch creation event.
    Patch,
    /// Patch merge event.
    PatchMerged,
    /// Explicit review request targeting one or more reviewers.
    ReviewRequest,
    /// `@username` mention in an issue, patch, comment, or review.
    Mention,
    /// Issue assignment targeting one or more assignees.
    Assignment,
    /// Failing or errored CI check status on a commit.
    CiFailure,
}

impl ActivityKind {
    /// Returns the canonical `snake_case` identifier matching `WatchPreset::matches_kind`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::Release => "release",
            Self::Issue => "issue",
            Self::Patch => "patch",
            Self::PatchMerged => "patch_merged",
            Self::ReviewRequest => "review_request",
            Self::Mention => "mention",
            Self::Assignment => "assignment",
            Self::CiFailure => "ci_failure",
        }
    }

    /// Parses an `ActivityKind` from a case-insensitive string token.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "commit" | "commits" => Ok(Self::Commit),
            "release" | "releases" => Ok(Self::Release),
            "issue" | "issues" => Ok(Self::Issue),
            "patch" | "patches" => Ok(Self::Patch),
            "patch_merged" | "merged" => Ok(Self::PatchMerged),
            "review_request" | "review_requests" | "review" => Ok(Self::ReviewRequest),
            "mention" | "mentions" => Ok(Self::Mention),
            "assignment" | "assignments" => Ok(Self::Assignment),
            "ci_failure" | "ci" => Ok(Self::CiFailure),
            other => Err(VecoError::InvalidInput(format!(
                "invalid activity kind: {other}"
            ))),
        }
    }

    /// Returns whether this category belongs to the chronological repository feed.
    pub fn is_feed_kind(&self) -> bool {
        matches!(
            self,
            Self::Commit | Self::Release | Self::Issue | Self::Patch | Self::PatchMerged
        )
    }

    /// Returns whether this category routes into the unified notification inbox.
    pub fn is_inbox_kind(&self) -> bool {
        matches!(
            self,
            Self::ReviewRequest | Self::Mention | Self::Assignment | Self::CiFailure
        )
    }
}

/// Single indexed activity item stored in `<state_dir>/index/activity.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityItem {
    /// Deterministic deduplication identifier.
    pub id: String,
    /// Stable repository UUID.
    pub repo_uuid: Uuid,
    /// Canonical repository path (refreshed dynamically from live `RepoRecord.path` on read).
    pub repo_path: String,
    /// Event category.
    pub kind: ActivityKind,
    /// Actor username or service identifier.
    pub actor: String,
    /// Short human-readable event title.
    pub title: String,
    /// Detail or excerpt text.
    #[serde(default)]
    pub summary: String,
    /// Optional target object identifier (commit SHA, COB ID, or tag commit).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    /// Optional target Git ref or branch name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_ref: Option<String>,
    /// Explicit lowercase recipient usernames for inbox routing.
    #[serde(default)]
    pub recipients: Vec<String>,
    /// Event timestamp.
    pub created_at: DateTime<Utc>,
}

/// Extracts unique, lowercase `@username` mention tokens from free-form text.
pub fn extract_mentions(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut found = BTreeSet::new();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'@' {
            let boundary_before = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || matches!(bytes[i - 1], b'_' | b'.' | b'-'));
            if boundary_before && i + 1 < bytes.len() && bytes[i + 1].is_ascii_alphanumeric() {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || matches!(bytes[end], b'_' | b'.' | b'-'))
                {
                    end += 1;
                }
                let trimmed = text[start..end].trim_end_matches('.');
                if !trimmed.is_empty() && trimmed.len() <= 64 {
                    found.insert(trimmed.to_ascii_lowercase());
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }

    found.into_iter().collect()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ActivityIndexDoc {
    #[serde(default)]
    items: Vec<ActivityItem>,
    #[serde(default)]
    reviews: HashMap<Uuid, Vec<ReviewSummary>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReviewSummary {
    item: ReviewQueueItem,
    requested: Vec<String>,
    approved: BTreeSet<String>,
}

impl ReviewSummary {
    fn new(repo: &RepoRecord, patch: &Patch) -> Option<Self> {
        if !matches!(patch.state, PatchState::Open | PatchState::Draft) {
            return None;
        }
        let latest = patch.revisions.last()?;
        let mut approved = BTreeSet::new();
        for r in patch.reviews.iter().filter(|r| r.revision_id == latest.id) {
            let name = normalize_actor(&r.reviewer).to_ascii_lowercase();
            if r.verdict == ReviewVerdict::Accept {
                approved.insert(name);
            } else {
                approved.remove(&name);
            }
        }
        let item = ReviewQueueItem {
            repo_uuid: repo.uuid,
            repo_path: repo.path.clone(),
            patch_id: patch.id.clone(),
            short_id: patch.short_id.clone(),
            number: patch.number,
            title: patch.title.clone(),
            state: patch.state,
            author: normalize_actor(&patch.author),
            base_branch: patch.base_branch.clone(),
            head_branch: patch.head_branch.clone(),
            approvals: patch.approval_count(),
            explicitly_requested: false,
            updated_at: patch.updated_at,
        };
        Some(Self {
            item,
            requested: patch.requested_reviewers.clone(),
            approved,
        })
    }
}

/// Rebuildable activity index persisted at `<state_dir>/index/activity.json`.
pub struct ActivityIndexStore;

impl ActivityIndexStore {
    fn index_dir(store: &StateStore) -> PathBuf {
        store.state_dir().join("index")
    }

    /// Returns the filesystem path to the rebuildable activity index JSON file.
    pub fn index_path(store: &StateStore) -> PathBuf {
        Self::index_dir(store).join("activity.json")
    }

    fn index_lock(store: &StateStore) -> PathBuf {
        lock_file(store.state_dir(), "activity_index")
    }

    /// Loads all indexed activity items sorted newest-first.
    pub fn load_all(store: &StateStore) -> Result<Vec<ActivityItem>> {
        let _lock = FileLock::shared(&Self::index_lock(store))?;
        let doc: ActivityIndexDoc = read_json_or_default(&Self::index_path(store))?;
        Ok(doc.items)
    }

    /// Clears the rebuildable activity index file.
    pub fn clear(store: &StateStore) -> Result<()> {
        let _lock = FileLock::exclusive(&Self::index_lock(store))?;
        ensure_private_dir(&Self::index_dir(store))?;
        write_json_atomic(
            &Self::index_path(store),
            &ActivityIndexDoc::default(),
            false,
        )
    }

    /// Upserts `items` deduplicated by deterministic `id`, sorted newest-first, capped at `10_000`.
    pub fn upsert_items(store: &StateStore, items: Vec<ActivityItem>) -> Result<usize> {
        Self::update_index(store, items, HashMap::new())
    }

    fn update_index(
        store: &StateStore,
        items: Vec<ActivityItem>,
        changes: HashMap<Uuid, Vec<ReviewSummary>>,
    ) -> Result<usize> {
        if items.is_empty() && changes.is_empty() {
            return Ok(0);
        }
        let _lock = FileLock::exclusive(&Self::index_lock(store))?;
        ensure_private_dir(&Self::index_dir(store))?;
        let path = Self::index_path(store);
        let doc: ActivityIndexDoc = read_json_or_default(&path)?;

        let mut by_id: HashMap<String, ActivityItem> = doc
            .items
            .into_iter()
            .map(|item| (item.id.clone(), item))
            .collect();
        let incoming = items.len();
        for item in items {
            by_id.insert(item.id.clone(), item);
        }

        let mut merged: Vec<ActivityItem> = by_id.into_values().collect();
        merged.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        merged.truncate(MAX_ACTIVITY_ITEMS);

        let mut reviews = doc.reviews;
        reviews.extend(changes);
        write_json_atomic(
            &path,
            &ActivityIndexDoc {
                items: merged,
                reviews,
            },
            false,
        )?;
        Ok(incoming)
    }

    /// Updates cached `repo_path` fields in the index after a repository rename or move.
    pub fn rewrite_repo_path(store: &StateStore, repo_uuid: Uuid, new_path: &str) -> Result<usize> {
        let _lock = FileLock::exclusive(&Self::index_lock(store))?;
        let path = Self::index_path(store);
        if !path.exists() {
            return Ok(0);
        }
        let mut doc: ActivityIndexDoc = read_json_or_default(&path)?;
        let mut updated = 0usize;
        for item in &mut doc.items {
            if item.repo_uuid == repo_uuid && item.repo_path != new_path {
                item.repo_path = new_path.to_string();
                updated += 1;
            }
        }
        if updated > 0 {
            write_json_atomic(&path, &doc, false)?;
        }
        Ok(updated)
    }

    /// Idempotently scans push logs, CI statuses, Git tags, and Radicle COBs into the activity index.
    pub fn reconcile(cfg: &VecoConfig, store: &StateStore) -> Result<usize> {
        let repos = store.list_repos()?;
        let repos_by_uuid: HashMap<Uuid, RepoRecord> =
            repos.iter().map(|r| (r.uuid, r.clone())).collect();

        let mut collected = Vec::new();
        let mut reviews = HashMap::new();
        let mut commit_pushers: HashMap<(Uuid, String), BTreeSet<String>> = HashMap::new();

        // Scan persistent push log entries for branch commits, tag pushes, and commit pushers.
        for entry in load_push_log(store)? {
            let repo_path = repos_by_uuid
                .get(&entry.repo_uuid)
                .map(|r| r.path.clone())
                .unwrap_or_else(|| entry.repo_path.clone());
            let actor = normalize_actor(&entry.actor);
            for upd in &entry.updates {
                if upd.new_oid != ZERO_OID && !actor.is_empty() {
                    commit_pushers
                        .entry((entry.repo_uuid, upd.new_oid.clone()))
                        .or_default()
                        .insert(actor.clone());
                }
            }
            collected.extend(push_updates_to_items(
                cfg,
                entry.repo_uuid,
                &repo_path,
                &entry.actor,
                &entry.updates,
                entry.timestamp,
            ));
        }

        // Scan each active repository for CI failures, Git tags, and Radicle issue/patch COBs.
        for repo in &repos {
            for ci in &repo.ci_statuses {
                if is_ci_failure_state(&ci.state) {
                    let pushers = commit_pushers.get(&(repo.uuid, ci.commit.clone()));
                    collected.push(ci_failure_item(
                        repo,
                        &ci.commit,
                        &ci.context,
                        &ci.description,
                        ci.updated_at,
                        pushers,
                    ));
                }
            }

            let Ok(rp) = RepoPath::parse(&repo.path) else {
                continue;
            };
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            if !bare.exists() {
                continue;
            }

            if let Ok(tags) = list_tags(&bare) {
                for tag in tags {
                    collected.push(ActivityItem {
                        id: format!("release:{}:{}", repo.uuid, tag.name),
                        repo_uuid: repo.uuid,
                        repo_path: repo.path.clone(),
                        kind: ActivityKind::Release,
                        actor: normalize_actor(&tag.tagger),
                        title: format!("Released {}", tag.name),
                        summary: truncate_summary(&tag.message),
                        target_id: Some(tag.target_commit_oid),
                        target_ref: Some(tag.full_ref),
                        recipients: Vec::new(),
                        created_at: tag.timestamp,
                    });
                }
            }

            if let Ok(issues) = CobStore::list_issues(&bare, None) {
                for issue in &issues {
                    collected.extend(issue_to_items(repo, issue));
                }
            }

            if let Ok(patches) = CobStore::list_patches(&bare, None) {
                reviews.insert(
                    repo.uuid,
                    patches
                        .iter()
                        .filter_map(|p| ReviewSummary::new(repo, p))
                        .collect(),
                );
                for patch in &patches {
                    collected.extend(patch_to_items(repo, patch));
                }
            }
        }

        Self::update_index(store, collected, reviews)
    }

    /// Indexes a single live `VecoEvent` with the same deterministic IDs used by `reconcile`.
    pub fn record_event(cfg: &VecoConfig, store: &StateStore, event: &VecoEvent) -> Result<usize> {
        match event {
            VecoEvent::Push {
                repo_uuid,
                repo_path,
                actor,
                updates,
                ..
            } => {
                let current_path = store
                    .get_repo_by_uuid(*repo_uuid)?
                    .map(|r| r.path)
                    .unwrap_or_else(|| repo_path.clone());
                let items = push_updates_to_items(
                    cfg,
                    *repo_uuid,
                    &current_path,
                    actor,
                    updates,
                    Utc::now(),
                );
                Self::upsert_items(store, items)
            }
            VecoEvent::CobChanged {
                repo_uuid,
                kind,
                object_id,
                ..
            } => {
                let Some(repo) = store.get_repo_by_uuid(*repo_uuid)? else {
                    return Ok(0);
                };
                let bare = RepoPath::parse(&repo.path)?.bare_disk_path(&cfg.repos_dir);
                if !bare.exists() {
                    return Ok(0);
                }
                let items = match kind.as_str() {
                    "issue" => match CobStore::get_issue(&bare, object_id) {
                        Ok(issue) => issue_to_items(&repo, &issue),
                        Err(_) => Vec::new(),
                    },
                    "patch" => {
                        let patches = CobStore::list_patches(&bare, None)?;
                        let rows = patches
                            .iter()
                            .filter_map(|p| ReviewSummary::new(&repo, p))
                            .collect();
                        let items = patches
                            .iter()
                            .find(|p| p.id == *object_id)
                            .map(|p| patch_to_items(&repo, p))
                            .unwrap_or_default();
                        return Self::update_index(
                            store,
                            items,
                            HashMap::from([(repo.uuid, rows)]),
                        );
                    }
                    _ => Vec::new(),
                };
                Self::upsert_items(store, items)
            }
            VecoEvent::CiStatusUpdated {
                repo_uuid,
                commit,
                context,
                state,
            } => {
                if !is_ci_failure_state(state) {
                    return Ok(0);
                }
                let Some(repo) = store.get_repo_by_uuid(*repo_uuid)? else {
                    return Ok(0);
                };
                let (description, updated_at) = repo
                    .ci_statuses
                    .iter()
                    .rev()
                    .find(|c| c.commit == *commit && c.context == *context)
                    .map(|c| (c.description.clone(), c.updated_at))
                    .unwrap_or_else(|| (String::new(), Utc::now()));
                let pushers = find_pushers_for_commit(store, *repo_uuid, commit);
                let item = ci_failure_item(
                    &repo,
                    commit,
                    context,
                    &description,
                    updated_at,
                    Some(&pushers),
                );
                Self::upsert_items(store, vec![item])
            }
            VecoEvent::RepoMoved {
                repo_uuid,
                new_path,
                ..
            } => Self::rewrite_repo_path(store, *repo_uuid, new_path),
            VecoEvent::RepoCreated { .. }
            | VecoEvent::RepoTrashed { .. }
            | VecoEvent::RepoRestored { .. }
            | VecoEvent::Radicle { .. } => Ok(0),
        }
    }

    /// Spawns a background Tokio task subscribing to `EventBus` and indexing live events.
    pub fn spawn_event_listener(
        cfg: VecoConfig,
        store: StateStore,
        bus: EventBus,
    ) -> tokio::task::JoinHandle<()> {
        let mut rx = bus.subscribe();
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        let cfg_cl = cfg.clone();
                        let store_cl = store.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = Self::record_event(&cfg_cl, &store_cl, &ev);
                        })
                        .await;
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let cfg_cl = cfg.clone();
                        let store_cl = store.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = Self::reconcile(&cfg_cl, &store_cl);
                        })
                        .await;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        })
    }
}

/// Single notification entry returned in the unified inbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxItem {
    /// Underlying activity item (with live canonical `repo_path`).
    #[serde(flatten)]
    pub item: ActivityItem,
    /// Whether the user has marked this notification as read.
    pub read: bool,
}

/// Unified inbox response with live ACL-filtered unread counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxResponse {
    /// Number of unread inbox items currently accessible to the caller.
    pub unread_count: usize,
    /// Total number of matching inbox items prior to `limit` truncation.
    pub total: usize,
    /// Matching inbox entries sorted newest-first.
    pub items: Vec<InboxItem>,
}

/// Single open or draft patch entry in the user's review queue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewQueueItem {
    /// Stable repository UUID.
    pub repo_uuid: Uuid,
    /// Live canonical repository path.
    pub repo_path: String,
    /// Root COB commit OID of the patch.
    pub patch_id: String,
    /// Short 7-character patch identifier.
    pub short_id: String,
    /// Repository-local ordinal patch number.
    pub number: u64,
    /// Patch title.
    pub title: String,
    /// Patch lifecycle state (`open` or `draft`).
    pub state: PatchState,
    /// Patch author username or DID.
    pub author: String,
    /// Target base branch name.
    pub base_branch: String,
    /// Source head branch name.
    pub head_branch: String,
    /// Current approval count on the latest revision.
    pub approvals: u32,
    /// Whether the caller was explicitly requested as a reviewer.
    pub explicitly_requested: bool,
    /// Last patch update timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Review queue split between patches awaiting the caller's review and authored by the caller.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewQueueResponse {
    /// Open or draft patches awaiting review from the caller.
    pub awaiting_my_review: Vec<ReviewQueueItem>,
    /// Open or draft patches authored by the caller.
    pub authored_by_me: Vec<ReviewQueueItem>,
}

/// Pinned repository or folder resolved against live ACL visibility and current paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResolvedPin {
    /// Accessible pinned repository with its live canonical path.
    Repo {
        /// Stable repository UUID.
        repo_uuid: Uuid,
        /// Live canonical repository path.
        repo_path: String,
        /// Repository description.
        description: String,
        /// Whether the repository is private.
        private: bool,
        /// Timestamp pinned.
        pinned_at: DateTime<Utc>,
    },
    /// Accessible pinned nested folder namespace.
    Folder {
        /// Canonical folder namespace path.
        path: String,
        /// Number of currently accessible repositories underneath this folder.
        visible_repo_count: usize,
        /// Timestamp pinned.
        pinned_at: DateTime<Utc>,
    },
}

/// Recent workspace entry resolved against live repository visibility and current path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedRecentWork {
    /// Stable repository UUID.
    pub repo_uuid: Uuid,
    /// Live canonical repository path.
    pub repo_path: String,
    /// Entry kind (`repo`, `branch`, `file`, `patch`).
    pub kind: String,
    /// Optional branch or ref name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Optional repository-relative file path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    /// Optional patch or issue identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    /// Last access timestamp.
    pub touched_at: DateTime<Utc>,
}

/// Aggregated personal workspace dashboard payload.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardResponse {
    /// Top chronological feed entries across watched accessible repositories.
    pub feed: Vec<ActivityItem>,
    /// Unified inbox summary with live unread counts and top notifications.
    pub inbox: InboxResponse,
    /// Open patches awaiting review and authored by the user.
    pub review_queue: ReviewQueueResponse,
    /// Recently touched accessible items ("Continue working").
    pub continue_working: Vec<ResolvedRecentWork>,
    /// Accessible pinned repositories and folders.
    pub pinned: Vec<ResolvedPin>,
    /// Saved search queries.
    pub saved_searches: Vec<SavedSearch>,
}

/// ACL-enforced personal workspace query and mutation engine.
pub struct WorkspaceEngine;

impl WorkspaceEngine {
    /// Evaluates live `repo:read` ACL for every active repository and returns accessible repos keyed by UUID.
    pub fn visible_repos_map(
        cfg: &VecoConfig,
        store: &StateStore,
        principal: &Principal,
    ) -> Result<HashMap<Uuid, RepoRecord>> {
        let policy = Policy::load_or_default(&cfg.policy_path())?;
        let acl = AclEngine::new(policy, store.clone());
        let mut visible = HashMap::new();
        for repo in store.list_repos()? {
            let Ok(rp) = RepoPath::parse(&repo.path) else {
                continue;
            };
            let decision = acl.evaluate(&AuthzRequest {
                principal: principal.clone(),
                action: "repo:read".to_string(),
                path: rp,
                ref_name: None,
                repo: Some(repo.clone()),
            })?;
            if decision.allowed {
                visible.insert(repo.uuid, repo);
            }
        }
        Ok(visible)
    }

    /// Resolves the effective watch preset for `username` on `repo`, honoring personal presets and legacy watchers.
    pub fn effective_watch_preset(
        personal: &UserWorkspaceState,
        repo: &RepoRecord,
        username: &str,
    ) -> Option<WatchPreset> {
        if let Some(preset) = personal.watch_presets.get(&repo.uuid.to_string()) {
            return Some(preset.clone());
        }
        if repo
            .watchers
            .iter()
            .any(|w| w.eq_ignore_ascii_case(username))
        {
            return Some(WatchPreset::All);
        }
        None
    }

    /// Returns a live ACL-filtered chronological feed across watched repositories.
    pub fn feed(
        cfg: &VecoConfig,
        store: &StateStore,
        principal: &Principal,
        limit: usize,
        repo_filter: Option<&str>,
    ) -> Result<Vec<ActivityItem>> {
        let visible = Self::visible_repos_map(cfg, store, principal)?;
        let personal = match principal.username() {
            Some(u) => PersonalStateStore::load(store, u)?,
            None => UserWorkspaceState::default(),
        };
        Self::filtered_feed(
            &visible,
            &personal,
            principal,
            ActivityIndexStore::load_all(store)?.into_iter(),
            limit,
            repo_filter,
        )
    }

    fn filtered_feed(
        visible: &HashMap<Uuid, RepoRecord>,
        personal: &UserWorkspaceState,
        principal: &Principal,
        activity: impl Iterator<Item = ActivityItem>,
        limit: usize,
        repo_filter: Option<&str>,
    ) -> Result<Vec<ActivityItem>> {
        let norm_filter = repo_filter
            .map(|s| s.trim().trim_matches('/'))
            .filter(|s| !s.is_empty());

        let mut items = Vec::new();
        for mut item in activity {
            if !item.kind.is_feed_kind() {
                continue;
            }
            let Some(repo) = visible.get(&item.repo_uuid) else {
                continue;
            };
            item.repo_path = repo.path.clone();

            if let Some(filter) = norm_filter
                && !repo_matches_filter(repo, filter)
            {
                continue;
            }

            if let Some(username) = principal.username() {
                match Self::effective_watch_preset(personal, repo, username) {
                    Some(WatchPreset::Ignore) => continue,
                    Some(preset) => {
                        if !preset.matches_kind(item.kind.as_str()) {
                            continue;
                        }
                    }
                    None => {
                        if norm_filter.is_none() {
                            continue;
                        }
                    }
                }
            }

            items.push(item);
        }

        items.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        if limit > 0 {
            items.truncate(limit);
        }
        Ok(items)
    }

    /// Returns the live ACL-filtered unified inbox (mentions, assignments, review requests, CI failures).
    pub fn inbox(
        cfg: &VecoConfig,
        store: &StateStore,
        principal: &Principal,
        unread_only: bool,
        kind_filter: Option<ActivityKind>,
        limit: usize,
    ) -> Result<InboxResponse> {
        let Some(username) = principal.username() else {
            return Ok(InboxResponse::default());
        };
        let user_lower = username.to_ascii_lowercase();
        let visible = Self::visible_repos_map(cfg, store, principal)?;
        let personal = PersonalStateStore::load(store, &user_lower)?;

        Self::filtered_inbox(
            &visible,
            &personal,
            &user_lower,
            ActivityIndexStore::load_all(store)?.into_iter(),
            unread_only,
            kind_filter,
            limit,
        )
    }

    fn filtered_inbox(
        visible: &HashMap<Uuid, RepoRecord>,
        personal: &UserWorkspaceState,
        user_lower: &str,
        activity: impl Iterator<Item = ActivityItem>,
        unread_only: bool,
        kind_filter: Option<ActivityKind>,
        limit: usize,
    ) -> Result<InboxResponse> {
        let mut matched = Vec::new();
        for mut item in activity {
            if !item.kind.is_inbox_kind() {
                continue;
            }
            if let Some(kind) = kind_filter
                && item.kind != kind
            {
                continue;
            }
            let Some(repo) = visible.get(&item.repo_uuid) else {
                continue;
            };
            item.repo_path = repo.path.clone();

            let targeted = match item.kind {
                ActivityKind::Mention | ActivityKind::Assignment | ActivityKind::ReviewRequest => {
                    item.recipients
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case(user_lower))
                }
                ActivityKind::CiFailure => {
                    let is_owner = RepoPath::parse(&repo.path)
                        .ok()
                        .is_some_and(|rp| rp.owner().to_lower() == user_lower);
                    match personal.watch_presets.get(&repo.uuid.to_string()) {
                        Some(preset) => preset.matches_kind("ci_failure"),
                        None => {
                            is_owner
                                || repo
                                    .watchers
                                    .iter()
                                    .any(|w| w.eq_ignore_ascii_case(user_lower))
                                || item
                                    .recipients
                                    .iter()
                                    .any(|r| r.eq_ignore_ascii_case(user_lower))
                        }
                    }
                }
                _ => false,
            };
            if !targeted {
                continue;
            }

            let read = personal.inbox_read.is_read(&item.id, item.created_at);
            matched.push(InboxItem { item, read });
        }

        matched.sort_by(|a, b| {
            b.item
                .created_at
                .cmp(&a.item.created_at)
                .then_with(|| a.item.id.cmp(&b.item.id))
        });

        let unread_count = matched.iter().filter(|entry| !entry.read).count();
        if unread_only {
            matched.retain(|entry| !entry.read);
        }
        let total = matched.len();
        if limit > 0 {
            matched.truncate(limit);
        }

        Ok(InboxResponse {
            unread_count,
            total,
            items: matched,
        })
    }

    /// Persists read markers for specific inbox item IDs and/or marks all items read up to now.
    pub fn mark_inbox_read(
        store: &StateStore,
        username: &str,
        ids: Option<Vec<String>>,
        mark_all: bool,
    ) -> Result<InboxReadState> {
        PersonalStateStore::update(store, username, |state| {
            if mark_all {
                state.inbox_read.read_all_before = Some(Utc::now());
            }
            if let Some(id_list) = ids {
                for id in id_list {
                    let trimmed = id.trim();
                    if !trimmed.is_empty() {
                        state.inbox_read.read_ids.insert(trimmed.to_string());
                    }
                }
            }
            Ok(state.inbox_read.clone())
        })
    }

    /// Scans ACL-visible repositories for open/draft patches awaiting review or authored by the caller.
    pub fn review_queue(
        cfg: &VecoConfig,
        store: &StateStore,
        principal: &Principal,
    ) -> Result<ReviewQueueResponse> {
        let Some(username) = principal.username() else {
            return Ok(ReviewQueueResponse::default());
        };
        let user_lower = username.to_ascii_lowercase();
        let visible = Self::visible_repos_map(cfg, store, principal)?;
        let personal = PersonalStateStore::load(store, &user_lower)?;

        let doc: ActivityIndexDoc = read_json_or_default(&ActivityIndexStore::index_path(store))?;
        Self::filtered_reviews(cfg, &visible, &personal, &user_lower, doc.reviews)
    }

    fn filtered_reviews(
        cfg: &VecoConfig,
        visible: &HashMap<Uuid, RepoRecord>,
        personal: &UserWorkspaceState,
        user_lower: &str,
        mut reviews: HashMap<Uuid, Vec<ReviewSummary>>,
    ) -> Result<ReviewQueueResponse> {
        let mut awaiting_my_review = Vec::new();
        let mut authored_by_me = Vec::new();

        for repo in visible.values() {
            let Ok(rp) = RepoPath::parse(&repo.path) else {
                continue;
            };
            let rows = match reviews.remove(&repo.uuid) {
                Some(rows) => rows,
                None => CobStore::list_patches(&rp.bare_disk_path(&cfg.repos_dir), None)
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|p| ReviewSummary::new(repo, p))
                    .collect(),
            };
            let watching = Self::effective_watch_preset(personal, repo, user_lower).map_or_else(
                || rp.owner().to_lower() == user_lower,
                |p| p.matches_kind("patch"),
            );
            for ReviewSummary {
                mut item,
                requested,
                approved,
            } in rows
            {
                item.repo_path = repo.path.clone();
                item.explicitly_requested =
                    requested.iter().any(|r| r.eq_ignore_ascii_case(user_lower));
                if item.author.eq_ignore_ascii_case(user_lower) {
                    authored_by_me.push(item);
                } else if !approved.contains(user_lower) && (item.explicitly_requested || watching)
                {
                    awaiting_my_review.push(item);
                }
            }
        }

        awaiting_my_review.sort_by(|a, b| {
            b.explicitly_requested
                .cmp(&a.explicitly_requested)
                .then_with(|| b.updated_at.cmp(&a.updated_at))
                .then_with(|| a.repo_path.cmp(&b.repo_path))
                .then_with(|| a.number.cmp(&b.number))
        });
        authored_by_me.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| a.repo_path.cmp(&b.repo_path))
                .then_with(|| a.number.cmp(&b.number))
        });

        Ok(ReviewQueueResponse {
            awaiting_my_review,
            authored_by_me,
        })
    }

    /// Builds the aggregated personal workspace dashboard filtered strictly by live ACLs.
    pub fn dashboard(
        cfg: &VecoConfig,
        store: &StateStore,
        principal: &Principal,
    ) -> Result<DashboardResponse> {
        let visible = Self::visible_repos_map(cfg, store, principal)?;
        let personal = match principal.username() {
            Some(u) => PersonalStateStore::load(store, u)?,
            None => UserWorkspaceState::default(),
        };

        let doc: ActivityIndexDoc = read_json_or_default(&ActivityIndexStore::index_path(store))?;
        let feed = Self::filtered_feed(
            &visible,
            &personal,
            principal,
            doc.items.iter().filter(|i| i.kind.is_feed_kind()).cloned(),
            25,
            None,
        )?;
        let (inbox, review_queue) = if let Some(user) = principal.username() {
            let lower = user.to_ascii_lowercase();
            (
                Self::filtered_inbox(
                    &visible,
                    &personal,
                    &lower,
                    doc.items.into_iter(),
                    false,
                    None,
                    20,
                )?,
                Self::filtered_reviews(cfg, &visible, &personal, &lower, doc.reviews)?,
            )
        } else {
            (InboxResponse::default(), ReviewQueueResponse::default())
        };

        let mut continue_working = Vec::new();
        for entry in &personal.recent_work {
            if let Some(repo) = visible.get(&entry.repo_uuid) {
                continue_working.push(ResolvedRecentWork {
                    repo_uuid: entry.repo_uuid,
                    repo_path: repo.path.clone(),
                    kind: entry.kind.clone(),
                    branch: entry.branch.clone(),
                    file_path: entry.file_path.clone(),
                    target_id: entry.target_id.clone(),
                    touched_at: entry.touched_at,
                });
            }
        }
        continue_working.sort_by_key(|a| std::cmp::Reverse(a.touched_at));
        continue_working.truncate(20);

        let user_lower = principal.username().map(str::to_ascii_lowercase);
        let mut pinned = Vec::new();
        for pin in &personal.pins {
            match pin {
                PinnedItem::Repo {
                    repo_uuid,
                    pinned_at,
                } => {
                    if let Some(repo) = visible.get(repo_uuid) {
                        pinned.push(ResolvedPin::Repo {
                            repo_uuid: *repo_uuid,
                            repo_path: repo.path.clone(),
                            description: repo.description.clone(),
                            private: repo.private,
                            pinned_at: *pinned_at,
                        });
                    }
                }
                PinnedItem::Folder { path, pinned_at } => {
                    if let Ok(ns) = NamespacePath::parse(path) {
                        let count = visible
                            .values()
                            .filter(|r| {
                                RepoPath::parse(&r.path)
                                    .ok()
                                    .is_some_and(|rp| rp.is_under_namespace(&ns))
                            })
                            .count();
                        let owns_ns = principal.is_admin()
                            || user_lower
                                .as_deref()
                                .is_some_and(|u| ns.owner().to_lower() == u);
                        if count > 0 || owns_ns {
                            pinned.push(ResolvedPin::Folder {
                                path: ns.canonical(),
                                visible_repo_count: count,
                                pinned_at: *pinned_at,
                            });
                        }
                    }
                }
            }
        }

        Ok(DashboardResponse {
            feed,
            inbox,
            review_queue,
            continue_working,
            pinned,
            saved_searches: personal.saved_searches,
        })
    }

    // -------------------------------------------------------------------------
    // Personal workspace state mutation helpers
    // -------------------------------------------------------------------------

    /// Sets the user's watch preset for `repo_uuid` and syncs legacy `RepoRecord.watchers`.
    pub fn set_watch_preset(
        store: &StateStore,
        username: &str,
        repo_uuid: Uuid,
        preset: WatchPreset,
    ) -> Result<WatchPreset> {
        if store.get_repo_by_uuid(repo_uuid)?.is_none() {
            return Err(VecoError::NotFound(format!(
                "repository not found: {repo_uuid}"
            )));
        }
        let user_lower = username.trim().to_ascii_lowercase();
        PersonalStateStore::update(store, &user_lower, |state| {
            state
                .watch_presets
                .insert(repo_uuid.to_string(), preset.clone());
            Ok(())
        })?;
        let watching = !matches!(preset, WatchPreset::Ignore);
        store.update_repo(repo_uuid, |r| {
            r.watchers.retain(|w| !w.eq_ignore_ascii_case(&user_lower));
            if watching {
                r.watchers.push(user_lower.clone());
                r.watchers.sort();
            }
            Ok(())
        })?;
        Ok(preset)
    }

    /// Adds or refreshes a pinned repository or nested folder for `username`.
    pub fn add_pin(
        store: &StateStore,
        username: &str,
        item: PinnedItem,
    ) -> Result<Vec<PinnedItem>> {
        PersonalStateStore::update(store, username, |state| {
            match &item {
                PinnedItem::Repo { repo_uuid, .. } => {
                    state.pins.retain(
                        |p| !matches!(p, PinnedItem::Repo { repo_uuid: id, .. } if id == repo_uuid),
                    );
                }
                PinnedItem::Folder { path, .. } => {
                    let ns = NamespacePath::parse(path)?;
                    let canon = ns.canonical();
                    state.pins.retain(|p| {
                        !matches!(p, PinnedItem::Folder { path: existing, .. } if existing.eq_ignore_ascii_case(&canon))
                    });
                }
            }
            state.pins.push(item);
            Ok(state.pins.clone())
        })
    }

    /// Removes a pinned repository (by UUID string) or folder (by path) for `username`.
    pub fn remove_pin(store: &StateStore, username: &str, target: &str) -> Result<Vec<PinnedItem>> {
        let needle = target.trim();
        PersonalStateStore::update(store, username, |state| {
            let before = state.pins.len();
            state.pins.retain(|p| match p {
                PinnedItem::Repo { repo_uuid, .. } => repo_uuid.to_string() != needle,
                PinnedItem::Folder { path, .. } => !path.eq_ignore_ascii_case(needle),
            });
            if state.pins.len() == before {
                return Err(VecoError::NotFound(format!("pin not found: {needle}")));
            }
            Ok(state.pins.clone())
        })
    }

    /// Adds a saved search query for `username`.
    pub fn add_saved_search(
        store: &StateStore,
        username: &str,
        name: String,
        query: String,
        repo_filter: Option<String>,
        commits: bool,
        regex: bool,
    ) -> Result<SavedSearch> {
        let name = name.trim().to_string();
        let query = query.trim().to_string();
        if name.is_empty() {
            return Err(VecoError::InvalidInput(
                "saved search name must not be empty".into(),
            ));
        }
        if query.is_empty() {
            return Err(VecoError::InvalidInput(
                "saved search query must not be empty".into(),
            ));
        }
        let search = SavedSearch {
            id: Uuid::new_v4().to_string(),
            name,
            query,
            repo_filter: repo_filter
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            commits,
            regex,
            created_at: Utc::now(),
        };
        PersonalStateStore::update(store, username, |state| {
            state.saved_searches.push(search.clone());
            Ok(search)
        })
    }

    /// Removes a saved search by ID for `username`.
    pub fn remove_saved_search(
        store: &StateStore,
        username: &str,
        id: &str,
    ) -> Result<SavedSearch> {
        PersonalStateStore::update(store, username, |state| {
            let pos = state
                .saved_searches
                .iter()
                .position(|s| s.id == id)
                .ok_or_else(|| VecoError::NotFound(format!("saved search not found: {id}")))?;
            Ok(state.saved_searches.remove(pos))
        })
    }

    /// Records or bumps a recently visited workspace item for "Continue working".
    pub fn touch_recent_work(
        store: &StateStore,
        username: &str,
        item: RecentWorkItem,
    ) -> Result<Vec<RecentWorkItem>> {
        PersonalStateStore::update(store, username, |state| {
            state.recent_work.retain(|existing| {
                !(existing.repo_uuid == item.repo_uuid
                    && existing.kind == item.kind
                    && existing.branch == item.branch
                    && existing.file_path == item.file_path
                    && existing.target_id == item.target_id)
            });
            state.recent_work.insert(0, item);
            state.recent_work.truncate(MAX_RECENT_WORK_ITEMS);
            Ok(state.recent_work.clone())
        })
    }

    /// Creates or updates a private personal note for `username`.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_note(
        store: &StateStore,
        username: &str,
        id: Option<String>,
        title: String,
        body: String,
        repo_uuid: Option<Uuid>,
        target_ref: Option<String>,
        file_path: Option<String>,
    ) -> Result<PrivateNote> {
        let title = title.trim().to_string();
        if title.is_empty() {
            return Err(VecoError::InvalidInput(
                "note title must not be empty".into(),
            ));
        }
        let now = Utc::now();
        PersonalStateStore::update(store, username, |state| {
            if let Some(ref existing_id) = id
                && let Some(note) = state.notes.iter_mut().find(|n| n.id == *existing_id)
            {
                note.title = title;
                note.body = body;
                note.repo_uuid = repo_uuid;
                note.target_ref = target_ref;
                note.file_path = file_path;
                note.updated_at = now;
                return Ok(note.clone());
            }
            let note = PrivateNote {
                id: id
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| Uuid::new_v4().to_string()),
                title,
                body,
                repo_uuid,
                target_ref,
                file_path,
                created_at: now,
                updated_at: now,
            };
            state.notes.push(note.clone());
            Ok(note)
        })
    }

    /// Deletes a private personal note by ID for `username`.
    pub fn delete_note(store: &StateStore, username: &str, id: &str) -> Result<PrivateNote> {
        PersonalStateStore::update(store, username, |state| {
            let pos = state
                .notes
                .iter()
                .position(|n| n.id == id)
                .ok_or_else(|| VecoError::NotFound(format!("note not found: {id}")))?;
            Ok(state.notes.remove(pos))
        })
    }

    /// Adds a commit-pinned personal bookmark for `username`.
    #[allow(clippy::too_many_arguments)]
    pub fn add_bookmark(
        store: &StateStore,
        username: &str,
        title: String,
        repo_uuid: Uuid,
        commit_oid: String,
        ref_name: Option<String>,
        file_path: Option<String>,
        start_line: Option<u32>,
        end_line: Option<u32>,
    ) -> Result<Bookmark> {
        let title = title.trim().to_string();
        let commit_oid = commit_oid.trim().to_string();
        if title.is_empty() {
            return Err(VecoError::InvalidInput(
                "bookmark title must not be empty".into(),
            ));
        }
        if commit_oid.is_empty() {
            return Err(VecoError::InvalidInput(
                "bookmark commit_oid must not be empty".into(),
            ));
        }
        let bookmark = Bookmark {
            id: Uuid::new_v4().to_string(),
            title,
            repo_uuid,
            commit_oid,
            ref_name,
            file_path,
            start_line,
            end_line,
            created_at: Utc::now(),
        };
        PersonalStateStore::update(store, username, |state| {
            state.bookmarks.push(bookmark.clone());
            Ok(bookmark)
        })
    }

    /// Deletes a personal bookmark by ID for `username`.
    pub fn delete_bookmark(store: &StateStore, username: &str, id: &str) -> Result<Bookmark> {
        PersonalStateStore::update(store, username, |state| {
            let pos = state
                .bookmarks
                .iter()
                .position(|b| b.id == id)
                .ok_or_else(|| VecoError::NotFound(format!("bookmark not found: {id}")))?;
            Ok(state.bookmarks.remove(pos))
        })
    }
}

fn normalize_actor(raw: &str) -> String {
    raw.trim()
        .strip_prefix("user:")
        .unwrap_or(raw.trim())
        .to_string()
}

fn is_ci_failure_state(state: &str) -> bool {
    state.eq_ignore_ascii_case("failure") || state.eq_ignore_ascii_case("error")
}

fn short_oid(oid: &str) -> String {
    oid.chars().take(7).collect()
}

fn truncate_summary(text: &str) -> String {
    let first_line = text.trim().lines().next().unwrap_or("").trim();
    let mut out: String = first_line.chars().take(240).collect();
    if first_line.chars().count() > 240 {
        out.push_str("...");
    }
    out
}

fn repo_matches_filter(repo: &RepoRecord, filter: &str) -> bool {
    if repo.uuid.to_string() == filter || repo.path.eq_ignore_ascii_case(filter) {
        return true;
    }
    let prefix = format!("{}/", filter.to_ascii_lowercase());
    repo.path.to_ascii_lowercase().starts_with(&prefix)
}

fn load_push_log(store: &StateStore) -> Result<Vec<PushLogEntry>> {
    let log_path = store.logs_dir().join("push.jsonl");
    if !log_path.exists() {
        return Ok(Vec::new());
    }
    let _lock = FileLock::shared(&lock_file(store.state_dir(), "push_log"))?;
    let file = fs::File::open(&log_path)?;
    let reader = BufReader::new(file);
    let mut entries = Vec::new();
    for line in reader.lines() {
        let Ok(raw) = line else {
            continue;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<PushLogEntry>(trimmed) {
            entries.push(entry);
        }
    }
    Ok(entries)
}

fn find_pushers_for_commit(store: &StateStore, repo_uuid: Uuid, commit: &str) -> BTreeSet<String> {
    let mut pushers = BTreeSet::new();
    if let Ok(entries) = load_push_log(store) {
        for entry in entries {
            if entry.repo_uuid != repo_uuid {
                continue;
            }
            if entry.updates.iter().any(|u| u.new_oid == commit) {
                let actor = normalize_actor(&entry.actor).to_ascii_lowercase();
                if !actor.is_empty() {
                    pushers.insert(actor);
                }
            }
        }
    }
    pushers
}

fn push_updates_to_items(
    cfg: &VecoConfig,
    repo_uuid: Uuid,
    repo_path: &str,
    actor: &str,
    updates: &[RefUpdate],
    timestamp: DateTime<Utc>,
) -> Vec<ActivityItem> {
    let actor_norm = normalize_actor(actor);
    let bare = RepoPath::parse(repo_path)
        .ok()
        .map(|rp| rp.bare_disk_path(&cfg.repos_dir));
    let mut items = Vec::new();

    for upd in updates {
        if upd.new_oid == ZERO_OID {
            continue;
        }
        if let Some(tag_name) = upd.ref_name.strip_prefix("refs/tags/") {
            items.push(ActivityItem {
                id: format!("release:{repo_uuid}:{tag_name}"),
                repo_uuid,
                repo_path: repo_path.to_string(),
                kind: ActivityKind::Release,
                actor: actor_norm.clone(),
                title: format!("Released {tag_name}"),
                summary: String::new(),
                target_id: Some(upd.new_oid.clone()),
                target_ref: Some(upd.ref_name.clone()),
                recipients: Vec::new(),
                created_at: timestamp,
            });
        } else if let Some(branch) = upd.ref_name.strip_prefix("refs/heads/") {
            let subject = bare
                .as_deref()
                .filter(|p| p.exists())
                .and_then(|p| get_commit_detail(p, &upd.new_oid).ok())
                .map(|detail| detail.commit.subject)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("Pushed {} to {branch}", short_oid(&upd.new_oid)));
            items.push(ActivityItem {
                id: format!("commit:{repo_uuid}:{}:{}", upd.ref_name, upd.new_oid),
                repo_uuid,
                repo_path: repo_path.to_string(),
                kind: ActivityKind::Commit,
                actor: actor_norm.clone(),
                title: subject,
                summary: format!("Branch {branch} ({})", short_oid(&upd.new_oid)),
                target_id: Some(upd.new_oid.clone()),
                target_ref: Some(upd.ref_name.clone()),
                recipients: Vec::new(),
                created_at: timestamp,
            });
        }
    }
    items
}

fn ci_failure_item(
    repo: &RepoRecord,
    commit: &str,
    context: &str,
    description: &str,
    updated_at: DateTime<Utc>,
    pushers: Option<&BTreeSet<String>>,
) -> ActivityItem {
    let mut recipients = BTreeSet::new();
    if let Ok(rp) = RepoPath::parse(&repo.path) {
        recipients.insert(rp.owner().to_lower());
    }
    for w in &repo.watchers {
        recipients.insert(w.to_ascii_lowercase());
    }
    if let Some(pusher_set) = pushers {
        for p in pusher_set {
            recipients.insert(p.to_ascii_lowercase());
        }
    }

    ActivityItem {
        id: format!("ci_failure:{}:{commit}:{context}", repo.uuid),
        repo_uuid: repo.uuid,
        repo_path: repo.path.clone(),
        kind: ActivityKind::CiFailure,
        actor: "ci".to_string(),
        title: format!("CI {context} failed on {}", short_oid(commit)),
        summary: truncate_summary(description),
        target_id: Some(commit.to_string()),
        target_ref: None,
        recipients: recipients.into_iter().collect(),
        created_at: updated_at,
    }
}

fn issue_to_items(repo: &RepoRecord, issue: &Issue) -> Vec<ActivityItem> {
    let mut items = Vec::new();
    let author = normalize_actor(&issue.author);

    items.push(ActivityItem {
        id: format!("issue:{}:{}", repo.uuid, issue.id),
        repo_uuid: repo.uuid,
        repo_path: repo.path.clone(),
        kind: ActivityKind::Issue,
        actor: author.clone(),
        title: format!("#{} {}", issue.number, issue.title),
        summary: truncate_summary(&issue.description),
        target_id: Some(issue.id.clone()),
        target_ref: None,
        recipients: Vec::new(),
        created_at: issue.created_at,
    });

    let mentions = extract_mentions(&format!("{}\n{}", issue.title, issue.description));
    if !mentions.is_empty() {
        items.push(ActivityItem {
            id: format!("mention:issue:{}:{}", repo.uuid, issue.id),
            repo_uuid: repo.uuid,
            repo_path: repo.path.clone(),
            kind: ActivityKind::Mention,
            actor: author.clone(),
            title: format!("Mentioned in issue #{} {}", issue.number, issue.title),
            summary: truncate_summary(&issue.description),
            target_id: Some(issue.id.clone()),
            target_ref: None,
            recipients: mentions,
            created_at: issue.created_at,
        });
    }

    if !issue.assignees.is_empty() {
        let assignees: Vec<String> = issue
            .assignees
            .iter()
            .map(|a| normalize_actor(a).to_ascii_lowercase())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        items.push(ActivityItem {
            id: format!("assignment:issue:{}:{}", repo.uuid, issue.id),
            repo_uuid: repo.uuid,
            repo_path: repo.path.clone(),
            kind: ActivityKind::Assignment,
            actor: author,
            title: format!("Assigned to issue #{} {}", issue.number, issue.title),
            summary: truncate_summary(&issue.description),
            target_id: Some(issue.id.clone()),
            target_ref: None,
            recipients: assignees,
            created_at: issue.updated_at,
        });
    }

    for comment in &issue.comments {
        let c_mentions = extract_mentions(&comment.body);
        if !c_mentions.is_empty() {
            items.push(ActivityItem {
                id: format!(
                    "mention:issue_comment:{}:{}:{}",
                    repo.uuid, issue.id, comment.id
                ),
                repo_uuid: repo.uuid,
                repo_path: repo.path.clone(),
                kind: ActivityKind::Mention,
                actor: normalize_actor(&comment.author),
                title: format!("Mentioned in issue #{} {}", issue.number, issue.title),
                summary: truncate_summary(&comment.body),
                target_id: Some(issue.id.clone()),
                target_ref: None,
                recipients: c_mentions,
                created_at: comment.created_at,
            });
        }
    }

    items
}

fn patch_to_items(repo: &RepoRecord, patch: &Patch) -> Vec<ActivityItem> {
    let mut items = Vec::new();
    let author = normalize_actor(&patch.author);

    items.push(ActivityItem {
        id: format!("patch:{}:{}", repo.uuid, patch.id),
        repo_uuid: repo.uuid,
        repo_path: repo.path.clone(),
        kind: ActivityKind::Patch,
        actor: author.clone(),
        title: format!("!{} {}", patch.number, patch.title),
        summary: truncate_summary(&patch.description),
        target_id: Some(patch.id.clone()),
        target_ref: Some(patch.head_branch.clone()),
        recipients: Vec::new(),
        created_at: patch.created_at,
    });

    let mentions = extract_mentions(&format!("{}\n{}", patch.title, patch.description));
    if !mentions.is_empty() {
        items.push(ActivityItem {
            id: format!("mention:patch:{}:{}", repo.uuid, patch.id),
            repo_uuid: repo.uuid,
            repo_path: repo.path.clone(),
            kind: ActivityKind::Mention,
            actor: author.clone(),
            title: format!("Mentioned in patch !{} {}", patch.number, patch.title),
            summary: truncate_summary(&patch.description),
            target_id: Some(patch.id.clone()),
            target_ref: Some(patch.head_branch.clone()),
            recipients: mentions,
            created_at: patch.created_at,
        });
    }

    if !patch.requested_reviewers.is_empty() {
        let reviewers: Vec<String> = patch
            .requested_reviewers
            .iter()
            .map(|r| normalize_actor(r).to_ascii_lowercase())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        items.push(ActivityItem {
            id: format!("review_request:{}:{}", repo.uuid, patch.id),
            repo_uuid: repo.uuid,
            repo_path: repo.path.clone(),
            kind: ActivityKind::ReviewRequest,
            actor: author,
            title: format!("Review requested on !{} {}", patch.number, patch.title),
            summary: truncate_summary(&patch.description),
            target_id: Some(patch.id.clone()),
            target_ref: Some(patch.head_branch.clone()),
            recipients: reviewers,
            created_at: patch.updated_at,
        });
    }

    for merge in &patch.merges {
        items.push(ActivityItem {
            id: format!(
                "patch_merged:{}:{}:{}",
                repo.uuid, patch.id, merge.commit_oid
            ),
            repo_uuid: repo.uuid,
            repo_path: repo.path.clone(),
            kind: ActivityKind::PatchMerged,
            actor: normalize_actor(&merge.merged_by),
            title: format!("Merged !{} {}", patch.number, patch.title),
            summary: format!("Merged into {}", patch.base_branch),
            target_id: Some(patch.id.clone()),
            target_ref: Some(patch.base_branch.clone()),
            recipients: Vec::new(),
            created_at: merge.merged_at,
        });
    }

    for comment in &patch.comments {
        let c_mentions = extract_mentions(&comment.body);
        if !c_mentions.is_empty() {
            items.push(ActivityItem {
                id: format!(
                    "mention:patch_comment:{}:{}:{}",
                    repo.uuid, patch.id, comment.id
                ),
                repo_uuid: repo.uuid,
                repo_path: repo.path.clone(),
                kind: ActivityKind::Mention,
                actor: normalize_actor(&comment.author),
                title: format!("Mentioned in patch !{} {}", patch.number, patch.title),
                summary: truncate_summary(&comment.body),
                target_id: Some(patch.id.clone()),
                target_ref: Some(patch.head_branch.clone()),
                recipients: c_mentions,
                created_at: comment.created_at,
            });
        }
    }

    for review in &patch.reviews {
        let r_mentions = extract_mentions(&review.summary);
        if !r_mentions.is_empty() {
            items.push(ActivityItem {
                id: format!(
                    "mention:patch_review:{}:{}:{}",
                    repo.uuid, patch.id, review.id
                ),
                repo_uuid: repo.uuid,
                repo_path: repo.path.clone(),
                kind: ActivityKind::Mention,
                actor: normalize_actor(&review.reviewer),
                title: format!("Mentioned in review on !{} {}", patch.number, patch.title),
                summary: truncate_summary(&review.summary),
                target_id: Some(patch.id.clone()),
                target_ref: Some(patch.head_branch.clone()),
                recipients: r_mentions,
                created_at: review.created_at,
            });
        }
    }

    items
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::RepoManager;
    use crate::git::write::{
        CommitAuthor, FileWriteRequest, create_branch, write_file_in_bare_repo,
    };
    use crate::radicle::NewPatchRequest;
    use crate::store::CiStatusRecord;
    use tempfile::tempdir;

    fn user_principal(username: &str, is_admin: bool) -> Principal {
        Principal::User {
            username: username.to_string(),
            is_admin,
            token_scopes: None,
            repo_grants: None,
        }
    }

    #[test]
    fn extract_mentions_handles_punctuation_and_ignores_emails() {
        let mentions = extract_mentions(
            "Hi @Alice, please ask @bob_1 and (@charlie-dev.) — not test@example.com or @alice!",
        );
        assert_eq!(mentions, vec!["alice", "bob_1", "charlie-dev"]);
    }

    #[test]
    fn reconcile_is_idempotent_and_live_acl_revocation_updates_inbox_and_feed() {
        let tmp = tempdir().unwrap();
        let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
        let store = StateStore::open(&cfg.state_dir).unwrap();
        store.create_user("alice", None, None, true, false).unwrap();
        store.create_user("bob", None, None, false, false).unwrap();

        let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());
        let rp = RepoPath::parse("alice/project").unwrap();
        let repo = mgr.create_repo(&rp, Some(false), None, None).unwrap();
        let bare = rp.bare_disk_path(&cfg.repos_dir);

        let alice_author = CommitAuthor {
            name: "alice".into(),
            email: "alice@example.com".into(),
        };
        let commit = write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "README.md".into(),
                content: b"hello\n".to_vec(),
                message: "init".into(),
                author: alice_author.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
        create_branch(&bare, "feat/one", "main").unwrap();

        CobStore::create_issue(
            &bare,
            "Need review",
            "Hey @bob please inspect",
            vec![],
            vec!["bob".into()],
            &alice_author,
        )
        .unwrap();
        let patch = CobStore::create_patch(
            &bare,
            &NewPatchRequest {
                title: "Add feature".into(),
                description: "cc @bob".into(),
                base_branch: "main".into(),
                head_branch: "feat/one".into(),
                labels: vec![],
                draft: false,
                author: alice_author.clone(),
            },
        )
        .unwrap();
        CobStore::request_patch_reviewers(
            &bare,
            &patch.id,
            vec!["bob".into()],
            vec![],
            &alice_author,
        )
        .unwrap();
        store
            .update_repo(repo.uuid, |r| {
                r.ci_statuses.push(CiStatusRecord {
                    commit: commit.commit_oid.clone(),
                    context: "cast/test".into(),
                    state: "failure".into(),
                    target_url: None,
                    description: "unit tests failed".into(),
                    updated_at: Utc::now(),
                });
                Ok(())
            })
            .unwrap();

        let bob = user_principal("bob", false);
        WorkspaceEngine::set_watch_preset(&store, "bob", repo.uuid, WatchPreset::All).unwrap();

        ActivityIndexStore::reconcile(&cfg, &store).unwrap();
        let count_first = ActivityIndexStore::load_all(&store).unwrap().len();
        ActivityIndexStore::reconcile(&cfg, &store).unwrap();
        let count_second = ActivityIndexStore::load_all(&store).unwrap().len();
        assert_eq!(count_first, count_second);

        let inbox_before = WorkspaceEngine::inbox(&cfg, &store, &bob, false, None, 50).unwrap();
        assert!(inbox_before.unread_count >= 4);

        let feed_before = WorkspaceEngine::feed(&cfg, &store, &bob, 50, None).unwrap();
        assert!(!feed_before.is_empty());

        // Make repo private -> Bob immediately loses visibility across inbox, unread_count, and feed.
        store
            .update_repo(repo.uuid, |r| {
                r.private = true;
                Ok(())
            })
            .unwrap();
        let inbox_after = WorkspaceEngine::inbox(&cfg, &store, &bob, false, None, 50).unwrap();
        assert_eq!(inbox_after.unread_count, 0);
        assert!(inbox_after.items.is_empty());
        let feed_after = WorkspaceEngine::feed(&cfg, &store, &bob, 50, None).unwrap();
        assert!(feed_after.is_empty());
    }
}
