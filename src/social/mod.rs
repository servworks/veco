//! Social coding, curated collections, developer profiles, discovery, and non-privilege endorsements.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use gix::bstr::ByteSlice;
use gix::object::tree::EntryKind;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::acl::{AclEngine, AuthzRequest, Policy};
use crate::auth::Principal;
use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::git::lang::{GitAttributesRules, LanguageRegistry};
use crate::git::read::{list_commits, open_gix, read_blob, resolve_commit_oid};
use crate::path::{RepoPath, Segment};
use crate::radicle::{CobStore, PatchState};
use crate::store::{
    FileLock, OrgRole, RepoRecord, StateStore, UserRecord, lock_file, read_json_or_default,
    write_json_atomic,
};

const MAX_NOTE_LEN: usize = 500;
const MAX_URL_LEN: usize = 2048;
const MAX_RELATED_SCAN_FILES: usize = 500;

/// Target entity kind for a social follow edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FollowKind {
    /// Follow a user account.
    User,
    /// Follow an organization namespace.
    Org,
}

impl FollowKind {
    /// Parses a follow target kind (`user` or `org`).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "user" | "users" => Ok(Self::User),
            "org" | "orgs" | "organization" => Ok(Self::Org),
            other => Err(VecoError::InvalidInput(format!(
                "invalid follow target kind: {other}"
            ))),
        }
    }
}

/// Directed follow relationship from a user to another user or organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FollowEdge {
    /// Canonical lowercase username of the follower.
    pub follower: String,
    /// Kind of target followed (`user` or `org`).
    pub target_kind: FollowKind,
    /// Canonical lowercase username or organization name being followed.
    pub target: String,
    /// Timestamp when the follow edge was created.
    pub created_at: DateTime<Utc>,
}

/// Curated list of repositories tracked by stable UUID across repository moves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoCollection {
    /// Unique collection identifier.
    pub id: Uuid,
    /// Canonical lowercase owner username.
    pub owner: String,
    /// URL-safe slug unique within `owner`.
    pub slug: String,
    /// Human-readable collection title.
    pub title: String,
    /// Optional markdown description.
    #[serde(default)]
    pub description: String,
    /// Whether this collection is visible to viewers other than the owner.
    #[serde(default)]
    pub public: bool,
    /// Stable repository UUIDs belonging to this collection.
    #[serde(default)]
    pub repo_uuids: Vec<Uuid>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Revocable social endorsement that never affects ACL or merge approval requirements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endorsement {
    /// Unique endorsement identifier.
    pub id: Uuid,
    /// Canonical lowercase username of the endorser.
    pub from_user: String,
    /// Canonical lowercase username of the endorsed contributor.
    pub to_user: String,
    /// Optional stable repository UUID scoping this endorsement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_uuid: Option<Uuid>,
    /// Optional short endorsement note.
    #[serde(default)]
    pub note: String,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Revocation timestamp when revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
}

impl Endorsement {
    /// Returns whether this endorsement is currently active (not revoked).
    pub fn is_active(&self) -> bool {
        self.revoked_at.is_none()
    }
}

/// Durable social state stored at `<state_dir>/social.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocialState {
    /// Follow edges between users and targets.
    #[serde(default)]
    pub follows: Vec<FollowEdge>,
    /// Curated repository collections.
    #[serde(default)]
    pub collections: Vec<RepoCollection>,
    /// Revocable contributor endorsements.
    #[serde(default)]
    pub endorsements: Vec<Endorsement>,
}

/// Request payload for creating a curated repository collection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateCollectionReq {
    /// URL-safe slug unique within the owning user.
    pub slug: String,
    /// Human-readable collection title.
    pub title: String,
    /// Optional description text.
    #[serde(default)]
    pub description: String,
    /// Whether this collection is publicly visible.
    #[serde(default)]
    pub public: bool,
    /// Initial stable repository UUIDs.
    #[serde(default)]
    pub repo_uuids: Vec<Uuid>,
}

/// Request payload for updating an existing curated repository collection.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateCollectionReq {
    /// Updated title when supplied.
    #[serde(default)]
    pub title: Option<String>,
    /// Updated description when supplied.
    #[serde(default)]
    pub description: Option<String>,
    /// Updated public visibility flag when supplied.
    #[serde(default)]
    pub public: Option<bool>,
    /// Replacement list of repository UUIDs when supplied.
    #[serde(default)]
    pub repo_uuids: Option<Vec<Uuid>>,
}

/// Dynamically resolved repository item inside a visible collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedCollectionRepo {
    /// Stable repository UUID.
    pub repo_uuid: Uuid,
    /// Current canonical repository path after any moves or renames.
    pub path: String,
    /// Repository description.
    pub description: String,
    /// Whether the repository is private.
    pub private: bool,
    /// Repository topics.
    #[serde(default)]
    pub topics: Vec<String>,
    /// Current star count.
    pub stars_count: usize,
}

/// Curated collection with live ACL-filtered and path-resolved repositories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedRepoCollection {
    /// Unique collection identifier.
    pub id: Uuid,
    /// Canonical lowercase owner username.
    pub owner: String,
    /// URL-safe collection slug.
    pub slug: String,
    /// Human-readable collection title.
    pub title: String,
    /// Collection description.
    pub description: String,
    /// Whether this collection is public.
    pub public: bool,
    /// Live ACL-visible repositories with resolved canonical paths.
    pub repos: Vec<ResolvedCollectionRepo>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Request payload for updating public user profile fields.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateProfileReq {
    /// Updated display name (non-empty).
    #[serde(default)]
    pub display_name: Option<String>,
    /// Updated markdown bio.
    #[serde(default)]
    pub bio: Option<String>,
    /// Updated location (empty string clears).
    #[serde(default)]
    pub location: Option<String>,
    /// Updated personal website URL (empty string clears).
    #[serde(default)]
    pub website: Option<String>,
    /// Updated pronouns (empty string clears).
    #[serde(default)]
    pub pronouns: Option<String>,
    /// Updated short status text (empty string clears).
    #[serde(default)]
    pub status_text: Option<String>,
    /// Updated avatar URL (empty string clears).
    #[serde(default)]
    pub avatar_url: Option<String>,
    /// Replacement external profile links.
    #[serde(default)]
    pub links: Option<Vec<String>>,
}

/// Public-safe user profile fields exposed on developer profiles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicUserProfile {
    /// Canonical lowercase username.
    pub username: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Profile bio markdown.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bio: String,
    /// Optional location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Optional website URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    /// Optional pronouns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pronouns: Option<String>,
    /// Optional status text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_text: Option<String>,
    /// Optional avatar URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    /// Additional external links.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<String>,
    /// Optional Radicle decentralized identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did: Option<String>,
    /// Account creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Single contribution event on a developer's timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContributionEvent {
    /// Contribution kind (`commit`, `issue`, `patch`, `review`).
    pub kind: String,
    /// Stable repository UUID.
    pub repo_uuid: Uuid,
    /// Canonical repository path.
    pub repo_path: String,
    /// Commit SHA, issue ID, patch ID, or review ID.
    pub target_id: String,
    /// Subject, title, or review summary.
    pub title: String,
    /// Event timestamp.
    pub timestamp: DateTime<Utc>,
}

/// Aggregated contribution counts across visible repositories.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContributionSummary {
    /// Commits authored within the lookback window.
    pub commits: usize,
    /// Issues opened within the lookback window.
    pub issues: usize,
    /// Patches authored within the lookback window.
    pub patches: usize,
    /// Authored patches in merged state within the lookback window.
    pub merged_patches: usize,
    /// Patch reviews submitted within the lookback window.
    pub reviews: usize,
}

/// Recognition badge earned from visible contributions or endorsements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContributorBadge {
    /// Stable badge identifier (`first_patch`, `prolific_reviewer`, `maintainer`, `ten_commits`, `endorsed`).
    pub id: String,
    /// Human-readable badge title.
    pub label: String,
    /// Description of how the badge was earned.
    pub description: String,
}

/// Full developer profile with timeline, collections, endorsements, and badges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeveloperProfile {
    /// Public-safe user account details.
    pub user: PublicUserProfile,
    /// Number of followers.
    pub followers_count: usize,
    /// Number of users and organizations followed.
    pub following_count: usize,
    /// Visible curated repository collections.
    pub collections: Vec<ResolvedRepoCollection>,
    /// Active visible contributor endorsements.
    pub endorsements: Vec<Endorsement>,
    /// Aggregated visible contribution counts.
    pub summary: ContributionSummary,
    /// Chronological visible contribution timeline (newest-first).
    pub timeline: Vec<ContributionEvent>,
    /// Recognition badges derived strictly from visible contributions and endorsements.
    pub badges: Vec<ContributorBadge>,
    /// Whether private repositories were strictly excluded from this view.
    pub public_only: bool,
}

/// Single ranked public repository returned by trending discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrendingRepo {
    /// Stable repository UUID.
    pub repo_uuid: Uuid,
    /// Canonical repository path.
    pub path: String,
    /// Repository description.
    pub description: String,
    /// Repository topics.
    #[serde(default)]
    pub topics: Vec<String>,
    /// Total stars on the repository.
    pub stars_count: usize,
    /// Commits authored within the trending window.
    pub recent_commits: usize,
    /// Patches created or updated within the trending window.
    pub recent_patches: usize,
    /// Issues created or updated within the trending window.
    pub recent_issues: usize,
    /// Composite trending score.
    pub score: u64,
}

/// Aggregated public topic ranking returned by trending discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrendingTopic {
    /// Normalized lowercase topic name.
    pub topic: String,
    /// Number of public visible repositories carrying this topic.
    pub repo_count: usize,
    /// Aggregated trending score across matching public repositories.
    pub score: u64,
}

/// Trending public repositories and topics discovery response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrendingDiscovery {
    /// Lookback window in days.
    pub days: usize,
    /// Ranked public repositories.
    pub repos: Vec<TrendingRepo>,
    /// Ranked public topics.
    pub topics: Vec<TrendingTopic>,
}

/// Related public repository with explainable similarity breakdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatedRepo {
    /// Stable repository UUID.
    pub repo_uuid: Uuid,
    /// Canonical repository path.
    pub path: String,
    /// Repository description.
    pub description: String,
    /// Composite similarity score.
    pub score: u64,
    /// Primary programming languages shared with the target repository.
    #[serde(default)]
    pub shared_languages: Vec<String>,
    /// Normalized topics shared with the target repository.
    #[serde(default)]
    pub shared_topics: Vec<String>,
    /// Parsed manifest dependencies shared with the target repository.
    #[serde(default)]
    pub shared_dependencies: Vec<String>,
    /// Public commit contributors shared with the target repository.
    #[serde(default)]
    pub shared_contributors: Vec<String>,
}

/// Informational per-contributor reputation summary for a single repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContributorReputation {
    /// Canonical lowercase contributor username or author handle.
    pub username: String,
    /// Total commits authored in this repository.
    pub commits: usize,
    /// Total issues opened in this repository.
    pub issues_opened: usize,
    /// Total patches authored in this repository.
    pub patches_authored: usize,
    /// Authored patches merged in this repository.
    pub patches_merged: usize,
    /// Patch reviews submitted in this repository.
    pub reviews_given: usize,
    /// Count of active endorsements scoped to this repository.
    pub active_endorsements: usize,
    /// Active endorsements scoped to this repository.
    #[serde(default)]
    pub endorsements: Vec<Endorsement>,
}

/// Advisory-only repository reputation report (never influences ACL or branch approvals).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoReputationReport {
    /// Stable repository UUID.
    pub repo_uuid: Uuid,
    /// Canonical repository path.
    pub repo_path: String,
    /// Always `true`: reputation and endorsements never affect ACL or merge policy.
    pub advisory_only: bool,
    /// Contributor reputation entries ranked by visible activity.
    pub contributors: Vec<ContributorReputation>,
}

/// Engine managing social follows, collections, profiles, discovery, and endorsements.
#[derive(Debug, Clone, Default)]
pub struct SocialEngine;

impl SocialEngine {
    fn social_path(store: &StateStore) -> PathBuf {
        store.state_dir().join("social.json")
    }

    fn social_lock(store: &StateStore) -> PathBuf {
        lock_file(store.state_dir(), "social")
    }

    /// Loads durable social state from `<state_dir>/social.json`.
    pub fn load_state(store: &StateStore) -> Result<SocialState> {
        let _lock = FileLock::shared(&Self::social_lock(store))?;
        read_json_or_default(&Self::social_path(store))
    }

    fn update_state<F, R>(store: &StateStore, f: F) -> Result<R>
    where
        F: FnOnce(&mut SocialState) -> Result<R>,
    {
        let _lock = FileLock::exclusive(&Self::social_lock(store))?;
        let path = Self::social_path(store);
        let mut state: SocialState = read_json_or_default(&path)?;
        let out = f(&mut state)?;
        write_json_atomic(&path, &state, false)?;
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // Follow graph
    // -------------------------------------------------------------------------

    /// Creates a follow edge from `follower` to a user or organization (idempotent).
    pub fn follow(
        store: &StateStore,
        follower: &str,
        target_kind: FollowKind,
        target: &str,
    ) -> Result<FollowEdge> {
        let follower_lc = follower.trim().to_ascii_lowercase();
        let target_lc = target.trim().to_ascii_lowercase();
        if follower_lc.is_empty() || target_lc.is_empty() {
            return Err(VecoError::InvalidInput(
                "follower and target must be non-empty".into(),
            ));
        }
        if store.get_user(&follower_lc)?.is_none() {
            return Err(VecoError::NotFound(format!(
                "follower user not found: {follower_lc}"
            )));
        }
        match target_kind {
            FollowKind::User => {
                if follower_lc == target_lc {
                    return Err(VecoError::InvalidInput("cannot follow yourself".into()));
                }
                if store.get_user(&target_lc)?.is_none() {
                    return Err(VecoError::NotFound(format!(
                        "target user not found: {target_lc}"
                    )));
                }
            }
            FollowKind::Org => {
                if store.get_org(&target_lc)?.is_none() {
                    return Err(VecoError::NotFound(format!(
                        "target organization not found: {target_lc}"
                    )));
                }
            }
        }

        Self::update_state(store, |state| {
            if let Some(existing) = state.follows.iter().find(|e| {
                e.follower == follower_lc && e.target_kind == target_kind && e.target == target_lc
            }) {
                return Ok(existing.clone());
            }
            let edge = FollowEdge {
                follower: follower_lc,
                target_kind,
                target: target_lc,
                created_at: Utc::now(),
            };
            state.follows.push(edge.clone());
            Ok(edge)
        })
    }

    /// Removes a follow edge from `follower` to `target`, returning whether one existed.
    pub fn unfollow(
        store: &StateStore,
        follower: &str,
        target_kind: FollowKind,
        target: &str,
    ) -> Result<bool> {
        let follower_lc = follower.trim().to_ascii_lowercase();
        let target_lc = target.trim().to_ascii_lowercase();
        Self::update_state(store, |state| {
            let before = state.follows.len();
            state.follows.retain(|e| {
                !(e.follower == follower_lc
                    && e.target_kind == target_kind
                    && e.target == target_lc)
            });
            Ok(state.follows.len() != before)
        })
    }

    /// Lists all followers of a user or organization sorted newest-first.
    pub fn list_followers(
        store: &StateStore,
        target_kind: FollowKind,
        target: &str,
    ) -> Result<Vec<FollowEdge>> {
        let target_lc = target.trim().to_ascii_lowercase();
        let state = Self::load_state(store)?;
        let mut edges: Vec<FollowEdge> = state
            .follows
            .into_iter()
            .filter(|e| e.target_kind == target_kind && e.target == target_lc)
            .collect();
        edges.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then(a.follower.cmp(&b.follower))
        });
        Ok(edges)
    }

    /// Lists all users and organizations followed by `follower` sorted newest-first.
    pub fn list_following(store: &StateStore, follower: &str) -> Result<Vec<FollowEdge>> {
        let follower_lc = follower.trim().to_ascii_lowercase();
        let state = Self::load_state(store)?;
        let mut edges: Vec<FollowEdge> = state
            .follows
            .into_iter()
            .filter(|e| e.follower == follower_lc)
            .collect();
        edges.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then(a.target.cmp(&b.target))
        });
        Ok(edges)
    }

    // -------------------------------------------------------------------------
    // Curated repository collections
    // -------------------------------------------------------------------------

    /// Creates a new curated repository collection owned by `owner`.
    pub fn create_collection(
        store: &StateStore,
        owner: &str,
        req: CreateCollectionReq,
    ) -> Result<RepoCollection> {
        let owner_lc = owner.trim().to_ascii_lowercase();
        if store.get_user(&owner_lc)?.is_none() {
            return Err(VecoError::NotFound(format!("user not found: {owner_lc}")));
        }
        let slug = Segment::parse(req.slug.trim())?.to_lower();
        let title = req.title.trim().to_string();
        if title.is_empty() {
            return Err(VecoError::InvalidInput(
                "collection title must not be empty".into(),
            ));
        }
        let repo_uuids = dedup_uuids(req.repo_uuids);

        Self::update_state(store, |state| {
            if state
                .collections
                .iter()
                .any(|c| c.owner == owner_lc && c.slug == slug)
            {
                return Err(VecoError::Conflict(format!(
                    "collection '{owner_lc}/{slug}' already exists"
                )));
            }
            let now = Utc::now();
            let col = RepoCollection {
                id: Uuid::new_v4(),
                owner: owner_lc,
                slug,
                title,
                description: req.description.trim().to_string(),
                public: req.public,
                repo_uuids,
                created_at: now,
                updated_at: now,
            };
            state.collections.push(col.clone());
            Ok(col)
        })
    }

    /// Updates a curated collection by UUID or slug (owner or admin only).
    pub fn update_collection(
        store: &StateStore,
        actor: &str,
        is_admin: bool,
        id_or_slug: &str,
        owner_hint: Option<&str>,
        req: UpdateCollectionReq,
    ) -> Result<RepoCollection> {
        let actor_lc = actor.trim().to_ascii_lowercase();
        Self::update_state(store, |state| {
            let idx = find_collection_index(&state.collections, id_or_slug, owner_hint)?;
            let col = &mut state.collections[idx];
            if !is_admin && col.owner != actor_lc {
                return Err(VecoError::Forbidden(
                    "only the collection owner or an admin can update this collection".into(),
                ));
            }
            if let Some(title) = req.title {
                let clean = title.trim().to_string();
                if clean.is_empty() {
                    return Err(VecoError::InvalidInput(
                        "collection title must not be empty".into(),
                    ));
                }
                col.title = clean;
            }
            if let Some(desc) = req.description {
                col.description = desc.trim().to_string();
            }
            if let Some(public) = req.public {
                col.public = public;
            }
            if let Some(uuids) = req.repo_uuids {
                col.repo_uuids = dedup_uuids(uuids);
            }
            col.updated_at = Utc::now();
            Ok(col.clone())
        })
    }

    /// Deletes a curated collection by UUID or slug (owner or admin only).
    pub fn delete_collection(
        store: &StateStore,
        actor: &str,
        is_admin: bool,
        id_or_slug: &str,
        owner_hint: Option<&str>,
    ) -> Result<RepoCollection> {
        let actor_lc = actor.trim().to_ascii_lowercase();
        Self::update_state(store, |state| {
            let idx = find_collection_index(&state.collections, id_or_slug, owner_hint)?;
            if !is_admin && state.collections[idx].owner != actor_lc {
                return Err(VecoError::Forbidden(
                    "only the collection owner or an admin can delete this collection".into(),
                ));
            }
            Ok(state.collections.remove(idx))
        })
    }

    /// Adds a repository UUID to a curated collection (owner or admin only).
    pub fn add_repo_to_collection(
        store: &StateStore,
        actor: &str,
        is_admin: bool,
        collection_id: Uuid,
        repo_uuid: Uuid,
    ) -> Result<RepoCollection> {
        if store.get_repo_by_uuid(repo_uuid)?.is_none() {
            return Err(VecoError::NotFound(format!(
                "repository not found: {repo_uuid}"
            )));
        }
        let actor_lc = actor.trim().to_ascii_lowercase();
        Self::update_state(store, |state| {
            let col = state
                .collections
                .iter_mut()
                .find(|c| c.id == collection_id)
                .ok_or_else(|| {
                    VecoError::NotFound(format!("collection not found: {collection_id}"))
                })?;
            if !is_admin && col.owner != actor_lc {
                return Err(VecoError::Forbidden(
                    "only the collection owner or an admin can modify this collection".into(),
                ));
            }
            if !col.repo_uuids.contains(&repo_uuid) {
                col.repo_uuids.push(repo_uuid);
                col.updated_at = Utc::now();
            }
            Ok(col.clone())
        })
    }

    /// Removes a repository UUID from a curated collection (owner or admin only).
    pub fn remove_repo_from_collection(
        store: &StateStore,
        actor: &str,
        is_admin: bool,
        collection_id: Uuid,
        repo_uuid: Uuid,
    ) -> Result<RepoCollection> {
        let actor_lc = actor.trim().to_ascii_lowercase();
        Self::update_state(store, |state| {
            let col = state
                .collections
                .iter_mut()
                .find(|c| c.id == collection_id)
                .ok_or_else(|| {
                    VecoError::NotFound(format!("collection not found: {collection_id}"))
                })?;
            if !is_admin && col.owner != actor_lc {
                return Err(VecoError::Forbidden(
                    "only the collection owner or an admin can modify this collection".into(),
                ));
            }
            let before = col.repo_uuids.len();
            col.repo_uuids.retain(|u| *u != repo_uuid);
            if col.repo_uuids.len() != before {
                col.updated_at = Utc::now();
            }
            Ok(col.clone())
        })
    }

    /// Resolves a single curated collection with live ACL filtering and dynamic path lookup.
    pub fn get_collection(
        cfg: &VecoConfig,
        store: &StateStore,
        viewer: &Principal,
        owner_hint: Option<&str>,
        id_or_slug: &str,
    ) -> Result<ResolvedRepoCollection> {
        let state = Self::load_state(store)?;
        let idx = find_collection_index(&state.collections, id_or_slug, owner_hint)?;
        let col = &state.collections[idx];
        let public_only = matches!(viewer, Principal::Anonymous);
        if !collection_visible_to(col, viewer, public_only) {
            return Err(VecoError::Forbidden(
                "collection is private to its owner".into(),
            ));
        }
        let policy = Policy::load_or_default(&cfg.policy_path())?;
        let acl = AclEngine::new(policy, store.clone());
        resolve_collection(store, &acl, viewer, col, public_only)
    }

    /// Lists curated collections visible to `viewer`, optionally filtered by `owner`.
    pub fn list_collections(
        cfg: &VecoConfig,
        store: &StateStore,
        viewer: &Principal,
        owner: Option<&str>,
    ) -> Result<Vec<ResolvedRepoCollection>> {
        let state = Self::load_state(store)?;
        let policy = Policy::load_or_default(&cfg.policy_path())?;
        let acl = AclEngine::new(policy, store.clone());
        let owner_filter = owner.map(|o| o.trim().to_ascii_lowercase());
        let public_only = matches!(viewer, Principal::Anonymous);

        let mut out = Vec::new();
        for col in &state.collections {
            if let Some(ref of) = owner_filter
                && col.owner != *of
            {
                continue;
            }
            if !collection_visible_to(col, viewer, public_only) {
                continue;
            }
            out.push(resolve_collection(store, &acl, viewer, col, public_only)?);
        }
        out.sort_by(|a, b| a.owner.cmp(&b.owner).then(a.slug.cmp(&b.slug)));
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // User profile & developer overview
    // -------------------------------------------------------------------------

    /// Updates mutable profile metadata fields on an existing user account.
    pub fn update_profile(
        store: &StateStore,
        username: &str,
        req: UpdateProfileReq,
    ) -> Result<UserRecord> {
        if let Some(ref website) = req.website
            && !website.trim().is_empty()
        {
            validate_profile_url("website", website)?;
        }
        if let Some(ref avatar) = req.avatar_url
            && !avatar.trim().is_empty()
        {
            validate_profile_url("avatar_url", avatar)?;
        }
        if let Some(ref links) = req.links {
            for link in links {
                if !link.trim().is_empty() {
                    validate_profile_url("links", link)?;
                }
            }
        }

        store.update_user(username, |u| {
            if let Some(dn) = req.display_name {
                let clean = dn.trim().to_string();
                if clean.is_empty() {
                    return Err(VecoError::InvalidInput(
                        "display_name must not be empty".into(),
                    ));
                }
                u.display_name = clean;
            }
            if let Some(bio) = req.bio {
                u.bio = bio.trim().to_string();
            }
            if let Some(loc) = req.location {
                u.location = non_empty_trimmed(loc);
            }
            if let Some(web) = req.website {
                u.website = non_empty_trimmed(web);
            }
            if let Some(pronouns) = req.pronouns {
                u.pronouns = non_empty_trimmed(pronouns);
            }
            if let Some(status) = req.status_text {
                u.status_text = non_empty_trimmed(status);
            }
            if let Some(avatar) = req.avatar_url {
                u.avatar_url = non_empty_trimmed(avatar);
            }
            if let Some(links) = req.links {
                u.links = links
                    .into_iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            Ok(())
        })
    }

    /// Builds a developer profile scoped to `viewer`'s ACL (excluding private repos for anonymous viewers).
    pub fn developer_profile(
        cfg: &VecoConfig,
        store: &StateStore,
        viewer: &Principal,
        username: &str,
        days: usize,
    ) -> Result<DeveloperProfile> {
        let public_only = matches!(viewer, Principal::Anonymous);
        Self::developer_profile_scoped(cfg, store, viewer, username, days, public_only)
    }

    /// Builds a developer profile with an explicit `public_only` guard that strictly excludes private repos.
    pub fn developer_profile_scoped(
        cfg: &VecoConfig,
        store: &StateStore,
        viewer: &Principal,
        username: &str,
        days: usize,
        public_only: bool,
    ) -> Result<DeveloperProfile> {
        let target_lc = username.trim().to_ascii_lowercase();
        let user = store
            .get_user(&target_lc)?
            .ok_or_else(|| VecoError::NotFound(format!("user not found: {target_lc}")))?;

        let effective_public_only = public_only || matches!(viewer, Principal::Anonymous);
        let state = Self::load_state(store)?;
        let policy = Policy::load_or_default(&cfg.policy_path())?;
        let acl = AclEngine::new(policy, store.clone());

        let followers_count = state
            .follows
            .iter()
            .filter(|e| e.target_kind == FollowKind::User && e.target == target_lc)
            .count();
        let following_count = state
            .follows
            .iter()
            .filter(|e| e.follower == target_lc)
            .count();

        let mut collections = Vec::new();
        for col in &state.collections {
            if col.owner == target_lc && collection_visible_to(col, viewer, effective_public_only) {
                collections.push(resolve_collection(
                    store,
                    &acl,
                    viewer,
                    col,
                    effective_public_only,
                )?);
            }
        }
        collections.sort_by(|a, b| a.slug.cmp(&b.slug));

        // Filter active endorsements so private repo endorsements never leak into public views.
        let mut endorsements = Vec::new();
        for end in &state.endorsements {
            if end.to_user != target_lc || !end.is_active() {
                continue;
            }
            if let Some(ruuid) = end.repo_uuid {
                let Some(rec) = store.get_repo_by_uuid(ruuid)? else {
                    continue;
                };
                if !repo_visible_to(&acl, viewer, &rec, effective_public_only)? {
                    continue;
                }
            }
            endorsements.push(end.clone());
        }
        endorsements.sort_by_key(|a| std::cmp::Reverse(a.created_at));

        let owner_orgs: BTreeSet<String> = store
            .list_orgs()?
            .into_iter()
            .filter(|org| {
                org.members
                    .iter()
                    .any(|m| m.username == target_lc && m.role == OrgRole::Owner)
            })
            .map(|o| o.name)
            .collect();

        let window_days = days.clamp(1, 365);
        let cutoff = Utc::now() - Duration::days(window_days as i64);
        let mut summary = ContributionSummary::default();
        let mut timeline = Vec::new();
        let mut is_maintainer = false;

        for rec in store.list_repos()? {
            if !repo_visible_to(&acl, viewer, &rec, effective_public_only)? {
                continue;
            }
            let Ok(rp) = RepoPath::parse(&rec.path) else {
                continue;
            };
            let repo_owner = rp.owner().to_lower();
            if repo_owner == target_lc || owner_orgs.contains(&repo_owner) {
                is_maintainer = true;
            }

            let bare = rp.bare_disk_path(&cfg.repos_dir);
            if !bare.exists() {
                continue;
            }

            if let Ok(commits) = list_commits(&bare, None, 500, 0, None) {
                for c in commits {
                    if c.authored_at < cutoff {
                        continue;
                    }
                    if commit_matches_user(&c.author_name, &c.author_email, &user) {
                        summary.commits += 1;
                        timeline.push(ContributionEvent {
                            kind: "commit".to_string(),
                            repo_uuid: rec.uuid,
                            repo_path: rec.path.clone(),
                            target_id: c.oid,
                            title: c.subject,
                            timestamp: c.authored_at,
                        });
                    }
                }
            }

            if let Ok(issues) = CobStore::list_issues(&bare, None) {
                for issue in issues {
                    if issue.created_at >= cutoff && handle_matches_user(&issue.author, &user) {
                        summary.issues += 1;
                        timeline.push(ContributionEvent {
                            kind: "issue".to_string(),
                            repo_uuid: rec.uuid,
                            repo_path: rec.path.clone(),
                            target_id: issue.id,
                            title: issue.title,
                            timestamp: issue.created_at,
                        });
                    }
                }
            }

            if let Ok(patches) = CobStore::list_patches(&bare, None) {
                for patch in patches {
                    if patch.created_at >= cutoff && handle_matches_user(&patch.author, &user) {
                        summary.patches += 1;
                        if patch.state == PatchState::Merged {
                            summary.merged_patches += 1;
                        }
                        timeline.push(ContributionEvent {
                            kind: "patch".to_string(),
                            repo_uuid: rec.uuid,
                            repo_path: rec.path.clone(),
                            target_id: patch.id.clone(),
                            title: patch.title.clone(),
                            timestamp: patch.created_at,
                        });
                    }
                    for review in patch.reviews {
                        if review.created_at >= cutoff
                            && handle_matches_user(&review.reviewer, &user)
                        {
                            summary.reviews += 1;
                            timeline.push(ContributionEvent {
                                kind: "review".to_string(),
                                repo_uuid: rec.uuid,
                                repo_path: rec.path.clone(),
                                target_id: review.id,
                                title: if review.summary.trim().is_empty() {
                                    format!("Reviewed patch #{}: {}", patch.number, patch.title)
                                } else {
                                    review.summary
                                },
                                timestamp: review.created_at,
                            });
                        }
                    }
                }
            }
        }

        timeline.sort_by(|a, b| {
            b.timestamp
                .cmp(&a.timestamp)
                .then(a.repo_path.cmp(&b.repo_path))
                .then(a.target_id.cmp(&b.target_id))
        });

        let badges = compute_badges(&summary, is_maintainer, !endorsements.is_empty());

        Ok(DeveloperProfile {
            user: PublicUserProfile {
                username: user.username,
                display_name: user.display_name,
                bio: user.bio,
                location: user.location,
                website: user.website,
                pronouns: user.pronouns,
                status_text: user.status_text,
                avatar_url: user.avatar_url,
                links: user.links,
                did: user.did,
                created_at: user.created_at,
            },
            followers_count,
            following_count,
            collections,
            endorsements,
            summary,
            timeline,
            badges,
            public_only: effective_public_only,
        })
    }

    // -------------------------------------------------------------------------
    // Public trending discovery & related projects
    // -------------------------------------------------------------------------

    /// Computes trending repositories and topics strictly over public ACL-visible repositories.
    pub fn trending(
        cfg: &VecoConfig,
        store: &StateStore,
        viewer: &Principal,
        days: usize,
        limit: usize,
    ) -> Result<TrendingDiscovery> {
        let window_days = days.clamp(1, 365);
        let max_items = limit.clamp(1, 100);
        let cutoff = Utc::now() - Duration::days(window_days as i64);
        let policy = Policy::load_or_default(&cfg.policy_path())?;
        let acl = AclEngine::new(policy, store.clone());

        let mut repos = Vec::new();
        let mut topic_agg: BTreeMap<String, (usize, u64)> = BTreeMap::new();

        for rec in store.list_repos()? {
            // Public trending strictly excludes all private repositories.
            if !repo_visible_to(&acl, viewer, &rec, true)? {
                continue;
            }
            let Ok(rp) = RepoPath::parse(&rec.path) else {
                continue;
            };
            let bare = rp.bare_disk_path(&cfg.repos_dir);

            let mut recent_commits = 0usize;
            let mut recent_patches = 0usize;
            let mut recent_issues = 0usize;
            if bare.exists() {
                if let Ok(commits) = list_commits(&bare, None, 200, 0, None) {
                    recent_commits = commits.iter().filter(|c| c.authored_at >= cutoff).count();
                }
                if let Ok(patches) = CobStore::list_patches(&bare, None) {
                    recent_patches = patches.iter().filter(|p| p.updated_at >= cutoff).count();
                }
                if let Ok(issues) = CobStore::list_issues(&bare, None) {
                    recent_issues = issues.iter().filter(|i| i.updated_at >= cutoff).count();
                }
            }

            let stars_count = rec.stars.len();
            let recency_bonus = u64::from(rec.updated_at >= cutoff);
            let score = (stars_count as u64) * 5
                + (recent_commits as u64) * 2
                + (recent_patches as u64) * 4
                + (recent_issues as u64) * 2
                + recency_bonus;

            for raw_topic in &rec.topics {
                let norm = raw_topic.trim().to_ascii_lowercase();
                if !norm.is_empty() {
                    let slot = topic_agg.entry(norm).or_insert((0, 0));
                    slot.0 += 1;
                    slot.1 += score.max(1);
                }
            }

            repos.push(TrendingRepo {
                repo_uuid: rec.uuid,
                path: rec.path,
                description: rec.description,
                topics: rec.topics,
                stars_count,
                recent_commits,
                recent_patches,
                recent_issues,
                score,
            });
        }

        repos.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then(b.stars_count.cmp(&a.stars_count))
                .then(a.path.cmp(&b.path))
        });
        repos.truncate(max_items);

        let mut topics: Vec<TrendingTopic> = topic_agg
            .into_iter()
            .map(|(topic, (repo_count, score))| TrendingTopic {
                topic,
                repo_count,
                score,
            })
            .collect();
        topics.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then(b.repo_count.cmp(&a.repo_count))
                .then(a.topic.cmp(&b.topic))
        });
        topics.truncate(max_items);

        Ok(TrendingDiscovery {
            days: window_days,
            repos,
            topics,
        })
    }

    /// Computes related public repositories scored by shared languages, topics, dependencies, and contributors.
    pub fn related_projects(
        cfg: &VecoConfig,
        store: &StateStore,
        viewer: &Principal,
        target_repo: &RepoPath,
        limit: usize,
    ) -> Result<Vec<RelatedRepo>> {
        let parent = target_repo.parent_repo();
        let target_rec = store
            .get_repo_by_path(&parent)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;

        let policy = Policy::load_or_default(&cfg.policy_path())?;
        let acl = AclEngine::new(policy, store.clone());
        let target_allowed = acl
            .evaluate(&AuthzRequest {
                principal: viewer.clone(),
                action: "repo:read".to_string(),
                path: parent.clone(),
                ref_name: None,
                repo: Some(target_rec.clone()),
            })?
            .allowed;
        if !target_allowed {
            return Err(VecoError::Forbidden(format!(
                "read access denied for repository: {parent}"
            )));
        }

        let registry =
            LanguageRegistry::load(&cfg.state_dir).unwrap_or_else(|_| LanguageRegistry::builtin());
        let target_bare = parent.bare_disk_path(&cfg.repos_dir);
        let target_sig = extract_repo_signals(&target_bare, &target_rec, &registry);
        let max_items = limit.clamp(1, 50);

        let mut scored = Vec::new();
        for cand in store.list_repos()? {
            if cand.uuid == target_rec.uuid {
                continue;
            }
            // Related discovery strictly excludes private candidates and their signals.
            if !repo_visible_to(&acl, viewer, &cand, true)? {
                continue;
            }
            let Ok(cand_rp) = RepoPath::parse(&cand.path) else {
                continue;
            };
            let cand_bare = cand_rp.bare_disk_path(&cfg.repos_dir);
            let cand_sig = extract_repo_signals(&cand_bare, &cand, &registry);

            let shared_languages = intersect_sets(&target_sig.languages, &cand_sig.languages);
            let shared_topics = intersect_sets(&target_sig.topics, &cand_sig.topics);
            let shared_dependencies =
                intersect_sets(&target_sig.dependencies, &cand_sig.dependencies);
            let shared_contributors = if target_rec.private {
                Vec::new()
            } else {
                intersect_sets(&target_sig.contributors, &cand_sig.contributors)
            };

            let score = (shared_languages.len() as u64) * 3
                + (shared_topics.len() as u64) * 5
                + (shared_dependencies.len() as u64) * 4
                + (shared_contributors.len() as u64) * 2;
            if score == 0 {
                continue;
            }

            scored.push(RelatedRepo {
                repo_uuid: cand.uuid,
                path: cand.path,
                description: cand.description,
                score,
                shared_languages,
                shared_topics,
                shared_dependencies,
                shared_contributors,
            });
        }

        scored.sort_by(|a, b| b.score.cmp(&a.score).then(a.path.cmp(&b.path)));
        scored.truncate(max_items);
        Ok(scored)
    }

    // -------------------------------------------------------------------------
    // Endorsements & advisory-only repository reputation
    // -------------------------------------------------------------------------

    /// Records a revocable social endorsement (strictly non-privilege; never feeds into ACL).
    pub fn endorse_contributor(
        store: &StateStore,
        from_user: &str,
        to_user: &str,
        repo_uuid: Option<Uuid>,
        note: &str,
    ) -> Result<Endorsement> {
        let from_lc = from_user.trim().to_ascii_lowercase();
        let to_lc = to_user.trim().to_ascii_lowercase();
        if from_lc.is_empty() || to_lc.is_empty() {
            return Err(VecoError::InvalidInput(
                "from_user and to_user must be non-empty".into(),
            ));
        }
        if from_lc == to_lc {
            return Err(VecoError::InvalidInput("cannot endorse yourself".into()));
        }
        if store.get_user(&from_lc)?.is_none() {
            return Err(VecoError::NotFound(format!(
                "endorsing user not found: {from_lc}"
            )));
        }
        if store.get_user(&to_lc)?.is_none() {
            return Err(VecoError::NotFound(format!(
                "target user not found: {to_lc}"
            )));
        }
        if let Some(uid) = repo_uuid
            && store.get_repo_by_uuid(uid)?.is_none()
        {
            return Err(VecoError::NotFound(format!("repository not found: {uid}")));
        }

        let clean_note = note.trim().to_string();
        if clean_note.len() > MAX_NOTE_LEN {
            return Err(VecoError::InvalidInput(format!(
                "endorsement note exceeds {MAX_NOTE_LEN} bytes"
            )));
        }

        Self::update_state(store, |state| {
            let rec = Endorsement {
                id: Uuid::new_v4(),
                from_user: from_lc,
                to_user: to_lc,
                repo_uuid,
                note: clean_note,
                created_at: Utc::now(),
                revoked_at: None,
            };
            state.endorsements.push(rec.clone());
            Ok(rec)
        })
    }

    /// Revokes an existing endorsement (permitted for the original endorser or an admin).
    pub fn revoke_endorsement(
        store: &StateStore,
        actor: &str,
        is_admin: bool,
        endorsement_id: Uuid,
    ) -> Result<Endorsement> {
        let actor_lc = actor.trim().to_ascii_lowercase();
        Self::update_state(store, |state| {
            let end = state
                .endorsements
                .iter_mut()
                .find(|e| e.id == endorsement_id)
                .ok_or_else(|| {
                    VecoError::NotFound(format!("endorsement not found: {endorsement_id}"))
                })?;
            if !is_admin && end.from_user != actor_lc {
                return Err(VecoError::Forbidden(
                    "only the endorser or an admin can revoke this endorsement".into(),
                ));
            }
            if end.revoked_at.is_none() {
                end.revoked_at = Some(Utc::now());
            }
            Ok(end.clone())
        })
    }

    /// Lists endorsements filtered by optional recipient, repository UUID, and revocation state.
    pub fn list_endorsements(
        store: &StateStore,
        to_user: Option<&str>,
        repo_uuid: Option<Uuid>,
        include_revoked: bool,
    ) -> Result<Vec<Endorsement>> {
        let state = Self::load_state(store)?;
        let to_filter = to_user.map(|u| u.trim().to_ascii_lowercase());
        let mut out: Vec<Endorsement> = state
            .endorsements
            .into_iter()
            .filter(|e| {
                if !include_revoked && !e.is_active() {
                    return false;
                }
                if let Some(ref target) = to_filter
                    && e.to_user != *target
                {
                    return false;
                }
                if let Some(uid) = repo_uuid
                    && e.repo_uuid != Some(uid)
                {
                    return false;
                }
                true
            })
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        Ok(out)
    }

    /// Computes an advisory-only repository contributor reputation report with zero effect on ACL.
    pub fn repo_reputation(
        cfg: &VecoConfig,
        store: &StateStore,
        viewer: &Principal,
        repo_path: &RepoPath,
    ) -> Result<RepoReputationReport> {
        let parent = repo_path.parent_repo();
        let rec = store
            .get_repo_by_path(&parent)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;

        let policy = Policy::load_or_default(&cfg.policy_path())?;
        let acl = AclEngine::new(policy, store.clone());
        let allowed = acl
            .evaluate(&AuthzRequest {
                principal: viewer.clone(),
                action: "repo:read".to_string(),
                path: parent.clone(),
                ref_name: None,
                repo: Some(rec.clone()),
            })?
            .allowed;
        if !allowed {
            return Err(VecoError::Forbidden(format!(
                "read access denied for repository: {parent}"
            )));
        }

        let bare = parent.bare_disk_path(&cfg.repos_dir);
        let mut by_user: BTreeMap<String, ContributorReputation> = BTreeMap::new();

        if bare.exists() {
            if let Ok(commits) = list_commits(&bare, None, 1000, 0, None) {
                for c in commits {
                    if let Some(slot) = ensure_reputation_slot(&mut by_user, &c.author_name) {
                        slot.commits += 1;
                    }
                }
            }
            if let Ok(issues) = CobStore::list_issues(&bare, None) {
                for issue in issues {
                    if let Some(slot) = ensure_reputation_slot(&mut by_user, &issue.author) {
                        slot.issues_opened += 1;
                    }
                }
            }
            if let Ok(patches) = CobStore::list_patches(&bare, None) {
                for patch in patches {
                    if let Some(slot) = ensure_reputation_slot(&mut by_user, &patch.author) {
                        slot.patches_authored += 1;
                        if patch.state == PatchState::Merged {
                            slot.patches_merged += 1;
                        }
                    }
                    for review in patch.reviews {
                        if let Some(slot) = ensure_reputation_slot(&mut by_user, &review.reviewer) {
                            slot.reviews_given += 1;
                        }
                    }
                }
            }
        }

        let state = Self::load_state(store)?;
        for end in state.endorsements {
            if end.repo_uuid == Some(rec.uuid)
                && end.is_active()
                && let Some(slot) = ensure_reputation_slot(&mut by_user, &end.to_user)
            {
                slot.active_endorsements += 1;
                slot.endorsements.push(end);
            }
        }

        let mut contributors: Vec<ContributorReputation> = by_user.into_values().collect();
        contributors.sort_by(|a, b| {
            let score = |c: &ContributorReputation| {
                c.patches_merged * 5
                    + c.reviews_given * 3
                    + c.commits
                    + c.issues_opened
                    + c.active_endorsements * 2
            };
            score(b).cmp(&score(a)).then(a.username.cmp(&b.username))
        });

        Ok(RepoReputationReport {
            repo_uuid: rec.uuid,
            repo_path: rec.path,
            advisory_only: true,
            contributors,
        })
    }
}

// -----------------------------------------------------------------------------
// Internal helpers
// -----------------------------------------------------------------------------

fn ensure_reputation_slot<'a>(
    map: &'a mut BTreeMap<String, ContributorReputation>,
    handle: &str,
) -> Option<&'a mut ContributorReputation> {
    let key = handle.trim().to_ascii_lowercase();
    if key.is_empty() {
        return None;
    }
    Some(
        map.entry(key.clone())
            .or_insert_with(|| ContributorReputation {
                username: key,
                commits: 0,
                issues_opened: 0,
                patches_authored: 0,
                patches_merged: 0,
                reviews_given: 0,
                active_endorsements: 0,
                endorsements: Vec::new(),
            }),
    )
}

fn dedup_uuids(uuids: Vec<Uuid>) -> Vec<Uuid> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for id in uuids {
        if seen.insert(id) {
            out.push(id);
        }
    }
    out
}

fn non_empty_trimmed(raw: String) -> Option<String> {
    let clean = raw.trim().to_string();
    if clean.is_empty() { None } else { Some(clean) }
}

fn validate_profile_url(field: &str, raw: &str) -> Result<()> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_URL_LEN {
        return Err(VecoError::InvalidInput(format!(
            "{field} URL exceeds {MAX_URL_LEN} characters"
        )));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| VecoError::InvalidInput(format!("invalid {field} URL: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(VecoError::InvalidInput(format!(
            "{field} URL must use http or https"
        )));
    }
    if parsed.host_str().is_none() {
        return Err(VecoError::InvalidInput(format!("{field} URL missing host")));
    }
    Ok(())
}

fn find_collection_index(
    collections: &[RepoCollection],
    id_or_slug: &str,
    owner_hint: Option<&str>,
) -> Result<usize> {
    let needle = id_or_slug.trim();
    if let Ok(uuid) = Uuid::parse_str(needle)
        && let Some(pos) = collections.iter().position(|c| c.id == uuid)
    {
        return Ok(pos);
    }

    let slug_lc = needle.to_ascii_lowercase();
    let owner_lc = owner_hint.map(|o| o.trim().to_ascii_lowercase());
    let matches: Vec<usize> = collections
        .iter()
        .enumerate()
        .filter(|(_, c)| c.slug == slug_lc && owner_lc.as_ref().is_none_or(|o| c.owner == *o))
        .map(|(i, _)| i)
        .collect();
    match matches.len() {
        1 => Ok(matches[0]),
        0 => Err(VecoError::NotFound(format!(
            "collection not found: {id_or_slug}"
        ))),
        _ => Err(VecoError::Conflict(format!(
            "ambiguous collection slug '{id_or_slug}'; specify owner or UUID"
        ))),
    }
}

fn collection_visible_to(col: &RepoCollection, viewer: &Principal, public_only: bool) -> bool {
    if public_only {
        return col.public;
    }
    col.public
        || viewer.is_admin()
        || viewer
            .username()
            .is_some_and(|u| u.eq_ignore_ascii_case(&col.owner))
}

fn repo_visible_to(
    acl: &AclEngine,
    viewer: &Principal,
    rec: &RepoRecord,
    public_only: bool,
) -> Result<bool> {
    if public_only && rec.private {
        return Ok(false);
    }
    let Ok(rp) = RepoPath::parse(&rec.path) else {
        return Ok(false);
    };
    let dec = acl.evaluate(&AuthzRequest {
        principal: viewer.clone(),
        action: "repo:read".to_string(),
        path: rp,
        ref_name: None,
        repo: Some(rec.clone()),
    })?;
    Ok(dec.allowed)
}

fn resolve_collection(
    store: &StateStore,
    acl: &AclEngine,
    viewer: &Principal,
    col: &RepoCollection,
    public_only: bool,
) -> Result<ResolvedRepoCollection> {
    let mut repos = Vec::new();
    for uid in &col.repo_uuids {
        let Some(rec) = store.get_repo_by_uuid(*uid)? else {
            continue;
        };
        if !repo_visible_to(acl, viewer, &rec, public_only)? {
            continue;
        }
        repos.push(ResolvedCollectionRepo {
            repo_uuid: rec.uuid,
            path: rec.path,
            description: rec.description,
            private: rec.private,
            topics: rec.topics,
            stars_count: rec.stars.len(),
        });
    }
    Ok(ResolvedRepoCollection {
        id: col.id,
        owner: col.owner.clone(),
        slug: col.slug.clone(),
        title: col.title.clone(),
        description: col.description.clone(),
        public: col.public,
        repos,
        created_at: col.created_at,
        updated_at: col.updated_at,
    })
}

fn commit_matches_user(author_name: &str, author_email: &str, user: &UserRecord) -> bool {
    author_name.eq_ignore_ascii_case(&user.username)
        || (!user.display_name.is_empty() && author_name.eq_ignore_ascii_case(&user.display_name))
        || (!user.email.is_empty() && author_email.eq_ignore_ascii_case(&user.email))
}

fn handle_matches_user(handle: &str, user: &UserRecord) -> bool {
    handle.eq_ignore_ascii_case(&user.username)
        || (!user.display_name.is_empty() && handle.eq_ignore_ascii_case(&user.display_name))
        || user
            .did
            .as_deref()
            .is_some_and(|did| handle.eq_ignore_ascii_case(did))
}

fn compute_badges(
    summary: &ContributionSummary,
    is_maintainer: bool,
    has_endorsement: bool,
) -> Vec<ContributorBadge> {
    let mut badges = Vec::new();
    if summary.patches >= 1 {
        badges.push(ContributorBadge {
            id: "first_patch".to_string(),
            label: "First Patch".to_string(),
            description: "Authored a patch in a visible repository".to_string(),
        });
    }
    if summary.commits >= 10 {
        badges.push(ContributorBadge {
            id: "ten_commits".to_string(),
            label: "Consistent Committer".to_string(),
            description: "Authored at least 10 visible commits".to_string(),
        });
    }
    if summary.reviews >= 5 {
        badges.push(ContributorBadge {
            id: "prolific_reviewer".to_string(),
            label: "Prolific Reviewer".to_string(),
            description: "Submitted at least 5 visible patch reviews".to_string(),
        });
    }
    if is_maintainer {
        badges.push(ContributorBadge {
            id: "maintainer".to_string(),
            label: "Maintainer".to_string(),
            description: "Maintains one or more visible repositories".to_string(),
        });
    }
    if has_endorsement {
        badges.push(ContributorBadge {
            id: "endorsed".to_string(),
            label: "Endorsed".to_string(),
            description: "Received an active contributor endorsement".to_string(),
        });
    }
    badges
}

#[derive(Default)]
struct RepoSignals {
    languages: BTreeSet<String>,
    topics: BTreeSet<String>,
    dependencies: BTreeSet<String>,
    contributors: BTreeSet<String>,
}

fn extract_repo_signals(
    bare_dir: &Path,
    rec: &RepoRecord,
    registry: &LanguageRegistry,
) -> RepoSignals {
    let mut sig = RepoSignals::default();
    for topic in &rec.topics {
        let norm = topic.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            sig.topics.insert(norm);
        }
    }
    if !bare_dir.exists() {
        return sig;
    }

    if let Ok(commits) = list_commits(bare_dir, None, 100, 0, None) {
        for c in commits {
            let name = c.author_name.trim().to_ascii_lowercase();
            if !name.is_empty() {
                sig.contributors.insert(name);
            }
        }
    }

    if let Ok(repo) = open_gix(bare_dir)
        && let Some(tip) = resolve_commit_oid(&repo, Some(&rec.default_branch))
            .ok()
            .flatten()
            .or_else(|| resolve_commit_oid(&repo, None).ok().flatten())
        && let Ok(commit) = repo.find_commit(tip)
        && let Ok(tree) = commit.tree()
    {
        let attrs = load_gitattributes(&repo, &tree);
        let mut lang_bytes: BTreeMap<String, u64> = BTreeMap::new();
        let mut visited = 0usize;
        walk_tree_languages(
            &repo,
            &tree,
            "",
            registry,
            attrs.as_ref(),
            &mut lang_bytes,
            &mut visited,
        );
        let mut ranked: Vec<(String, u64)> = lang_bytes.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        for (lang, _) in ranked.into_iter().take(5) {
            sig.languages.insert(lang);
        }
    }

    extract_manifest_dependencies(bare_dir, &mut sig.dependencies);
    sig
}

fn load_gitattributes(repo: &gix::Repository, tree: &gix::Tree<'_>) -> Option<GitAttributesRules> {
    let entry = tree.lookup_entry_by_path(".gitattributes").ok()??;
    if !matches!(
        entry.mode().kind(),
        EntryKind::Blob | EntryKind::BlobExecutable
    ) {
        return None;
    }
    let blob = repo.find_blob(entry.oid()).ok()?;
    let text = std::str::from_utf8(&blob.data).ok()?;
    Some(GitAttributesRules::parse(text))
}

fn walk_tree_languages(
    repo: &gix::Repository,
    tree: &gix::Tree<'_>,
    prefix: &str,
    registry: &LanguageRegistry,
    attrs: Option<&GitAttributesRules>,
    acc: &mut BTreeMap<String, u64>,
    visited: &mut usize,
) {
    for item in tree.iter() {
        if *visited >= MAX_RELATED_SCAN_FILES {
            return;
        }
        let Ok(entry) = item else { continue };
        let name = entry.filename().to_str_lossy();
        let rel = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        if attrs.is_some_and(|a| a.is_ignored(&rel)) {
            continue;
        }
        match entry.mode().kind() {
            EntryKind::Tree => {
                if matches!(
                    name.as_ref(),
                    "vendor" | "node_modules" | "target" | ".git" | "dist"
                ) {
                    continue;
                }
                if let Ok(sub) = repo.find_tree(entry.oid()) {
                    walk_tree_languages(repo, &sub, &rel, registry, attrs, acc, visited);
                }
            }
            EntryKind::Blob | EntryKind::BlobExecutable => {
                *visited += 1;
                if let Some(lang) = registry.detect_for_path(&rel, attrs)
                    && let Ok(hdr) = repo.find_header(entry.oid())
                {
                    *acc.entry(lang.name.clone()).or_insert(0) += hdr.size();
                }
            }
            _ => {}
        }
    }
}

fn extract_manifest_dependencies(bare_dir: &Path, deps: &mut BTreeSet<String>) {
    if let Ok(blob) = read_blob(bare_dir, None, "Cargo.toml")
        && let Some(ref text) = blob.text
        && let Ok(doc) = toml::from_str::<toml::Value>(text)
    {
        for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
            if let Some(tbl) = doc.get(section).and_then(toml::Value::as_table) {
                for key in tbl.keys() {
                    deps.insert(format!("cargo:{}", key.to_ascii_lowercase()));
                }
            }
        }
        if let Some(tbl) = doc
            .get("workspace")
            .and_then(|w| w.get("dependencies"))
            .and_then(toml::Value::as_table)
        {
            for key in tbl.keys() {
                deps.insert(format!("cargo:{}", key.to_ascii_lowercase()));
            }
        }
    }

    if let Ok(blob) = read_blob(bare_dir, None, "package.json")
        && let Some(ref text) = blob.text
        && let Ok(doc) = serde_json::from_str::<serde_json::Value>(text)
    {
        for section in ["dependencies", "devDependencies", "peerDependencies"] {
            if let Some(obj) = doc.get(section).and_then(serde_json::Value::as_object) {
                for key in obj.keys() {
                    deps.insert(format!("npm:{}", key.to_ascii_lowercase()));
                }
            }
        }
    }

    if let Ok(blob) = read_blob(bare_dir, None, "go.mod")
        && let Some(ref text) = blob.text
    {
        let mut in_require_block = false;
        for raw_line in text.lines() {
            let line = raw_line.split("//").next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with("require (") || line == "require(" {
                in_require_block = true;
                continue;
            }
            if in_require_block {
                if line == ")" {
                    in_require_block = false;
                    continue;
                }
                if let Some(mod_path) = line.split_whitespace().next() {
                    deps.insert(format!("go:{}", mod_path.to_ascii_lowercase()));
                }
            } else if let Some(rest) = line.strip_prefix("require ")
                && let Some(mod_path) = rest.split_whitespace().next()
            {
                deps.insert(format!("go:{}", mod_path.to_ascii_lowercase()));
            }
        }
    }

    if let Ok(blob) = read_blob(bare_dir, None, "flake.nix")
        && let Some(ref text) = blob.text
    {
        parse_flake_inputs(text, deps);
    }
}

fn parse_flake_inputs(text: &str, deps: &mut BTreeSet<String>) {
    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if let Some(rest) = line.strip_prefix("inputs.")
            && let Some(name) = rest.split(['.', ' ', '=']).next()
            && is_flake_ident(name)
        {
            deps.insert(format!("nix:{}", name.to_ascii_lowercase()));
        } else if line.contains(".url")
            && let Some(lhs) = line.split('=').next()
            && let Some(name) = lhs.trim().strip_suffix(".url")
        {
            let clean = name.trim().trim_start_matches("inputs.");
            if is_flake_ident(clean) {
                deps.insert(format!("nix:{}", clean.to_ascii_lowercase()));
            }
        }
    }
}

fn is_flake_ident(raw: &str) -> bool {
    !raw.is_empty()
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn intersect_sets(a: &BTreeSet<String>, b: &BTreeSet<String>) -> Vec<String> {
    a.intersection(b).cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::EventBus;
    use crate::git::RepoManager;
    use crate::git::write::{CommitAuthor, FileWriteRequest, write_file_in_bare_repo};
    use tempfile::tempdir;

    fn setup_social_fixture() -> (tempfile::TempDir, VecoConfig, StateStore, RepoManager) {
        let tmp = tempdir().unwrap();
        let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
        let store = StateStore::open(&cfg.state_dir).unwrap();
        store
            .create_user(
                "alice",
                Some("Alice"),
                Some("alice@example.com"),
                true,
                false,
            )
            .unwrap();
        store
            .create_user("bob", Some("Bob"), Some("bob@example.com"), false, false)
            .unwrap();
        let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());
        (tmp, cfg, store, mgr)
    }

    fn alice_principal() -> Principal {
        Principal::User {
            username: "alice".to_string(),
            is_admin: true,
            token_scopes: None,
            repo_grants: None,
        }
    }

    fn bob_principal() -> Principal {
        Principal::User {
            username: "bob".to_string(),
            is_admin: false,
            token_scopes: None,
            repo_grants: None,
        }
    }

    #[test]
    fn follows_collections_move_preservation_and_profile_update() {
        let (_tmp, cfg, store, mgr) = setup_social_fixture();
        let rp = RepoPath::parse("alice/demo").unwrap();
        let rec = mgr
            .create_repo(&rp, Some(false), Some("public demo"), None)
            .unwrap();
        let priv_rp = RepoPath::parse("alice/secret").unwrap();
        let priv_rec = mgr
            .create_repo(&priv_rp, Some(true), Some("private repo"), None)
            .unwrap();

        let edge = SocialEngine::follow(&store, "bob", FollowKind::User, "alice").unwrap();
        assert_eq!(edge.follower, "bob");
        assert_eq!(
            SocialEngine::list_followers(&store, FollowKind::User, "alice")
                .unwrap()
                .len(),
            1
        );
        assert!(SocialEngine::unfollow(&store, "bob", FollowKind::User, "alice").unwrap());
        assert!(
            SocialEngine::list_followers(&store, FollowKind::User, "alice")
                .unwrap()
                .is_empty()
        );

        let col = SocialEngine::create_collection(
            &store,
            "alice",
            CreateCollectionReq {
                slug: "featured".into(),
                title: "Featured".into(),
                description: "Best repos".into(),
                public: true,
                repo_uuids: vec![rec.uuid, priv_rec.uuid],
            },
        )
        .unwrap();

        // Move public repo -> collection resolves updated canonical path dynamically.
        let moved_rp = RepoPath::parse("alice/tools/demo-moved").unwrap();
        mgr.move_repo(&rp, &moved_rp).unwrap();

        let anon_view = SocialEngine::get_collection(
            &cfg,
            &store,
            &Principal::Anonymous,
            Some("alice"),
            "featured",
        )
        .unwrap();
        assert_eq!(anon_view.repos.len(), 1);
        assert_eq!(anon_view.repos[0].path, "alice/tools/demo-moved");

        let owner_view = SocialEngine::get_collection(
            &cfg,
            &store,
            &alice_principal(),
            Some("alice"),
            &col.id.to_string(),
        )
        .unwrap();
        assert_eq!(owner_view.repos.len(), 2);

        let updated = SocialEngine::update_profile(
            &store,
            "alice",
            UpdateProfileReq {
                bio: Some("Systems engineer".into()),
                location: Some("Zurich".into()),
                website: Some("https://alice.example.com".into()),
                pronouns: Some("she/her".into()),
                ..UpdateProfileReq::default()
            },
        )
        .unwrap();
        assert_eq!(updated.bio, "Systems engineer");
        assert_eq!(updated.location.as_deref(), Some("Zurich"));
    }

    #[test]
    fn private_activity_never_leaks_into_public_profile_trending_or_related() {
        let (_tmp, cfg, store, mgr) = setup_social_fixture();
        let pub_rp = RepoPath::parse("alice/rust-a").unwrap();
        let pub_b_rp = RepoPath::parse("alice/rust-b").unwrap();
        let priv_rp = RepoPath::parse("alice/private-vault").unwrap();

        let pub_rec = mgr.create_repo(&pub_rp, Some(false), None, None).unwrap();
        let pub_b = mgr.create_repo(&pub_b_rp, Some(false), None, None).unwrap();
        let priv_rec = mgr.create_repo(&priv_rp, Some(true), None, None).unwrap();

        store
            .update_repo(pub_rec.uuid, |r| {
                r.topics = vec!["rust".into(), "systems".into()];
                Ok(())
            })
            .unwrap();
        store
            .update_repo(pub_b.uuid, |r| {
                r.topics = vec!["rust".into()];
                Ok(())
            })
            .unwrap();
        store
            .update_repo(priv_rec.uuid, |r| {
                r.topics = vec!["top-secret-topic".into(), "rust".into()];
                r.stars = vec!["alice".into()];
                Ok(())
            })
            .unwrap();

        let alice = CommitAuthor {
            name: "alice".into(),
            email: "alice@example.com".into(),
        };
        for (rp, cargo_toml) in [
            (
                &pub_rp,
                "[package]\nname = \"a\"\n[dependencies]\nserde = \"1\"\n",
            ),
            (
                &pub_b_rp,
                "[package]\nname = \"b\"\n[dependencies]\nserde = \"1\"\n",
            ),
            (
                &priv_rp,
                "[package]\nname = \"s\"\n[dependencies]\nserde = \"1\"\n",
            ),
        ] {
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            write_file_in_bare_repo(
                &bare,
                &FileWriteRequest {
                    branch: "main".into(),
                    file_path: "Cargo.toml".into(),
                    content: cargo_toml.as_bytes().to_vec(),
                    message: "add cargo manifest".into(),
                    author: alice.clone(),
                    expected_old_oid: None,
                    mode: None,
                },
            )
            .unwrap();
        }

        let end_priv = SocialEngine::endorse_contributor(
            &store,
            "bob",
            "alice",
            Some(priv_rec.uuid),
            "secret work",
        )
        .unwrap();
        let end_pub = SocialEngine::endorse_contributor(
            &store,
            "bob",
            "alice",
            Some(pub_rec.uuid),
            "great rust work",
        )
        .unwrap();

        // Anonymous profile must exclude private commits and private endorsements.
        let anon_prof =
            SocialEngine::developer_profile(&cfg, &store, &Principal::Anonymous, "alice", 30)
                .unwrap();
        assert!(anon_prof.public_only);
        assert!(
            anon_prof
                .timeline
                .iter()
                .all(|e| e.repo_path != "alice/private-vault")
        );
        assert_eq!(anon_prof.endorsements.len(), 1);
        assert_eq!(anon_prof.endorsements[0].id, end_pub.id);

        // Trending excludes private repos and private topics even for an admin viewer.
        let trend = SocialEngine::trending(&cfg, &store, &alice_principal(), 30, 20).unwrap();
        assert!(trend.repos.iter().all(|r| r.path != "alice/private-vault"));
        assert!(trend.topics.iter().all(|t| t.topic != "top-secret-topic"));

        // Related projects excludes private repos even for an admin viewer.
        let related =
            SocialEngine::related_projects(&cfg, &store, &alice_principal(), &pub_rp, 10).unwrap();
        assert_eq!(related.len(), 1);
        assert_eq!(related[0].path, "alice/rust-b");
        assert!(
            related[0]
                .shared_dependencies
                .contains(&"cargo:serde".to_string())
        );

        // Revoking endorsement removes it from active reputation report.
        SocialEngine::revoke_endorsement(&store, "bob", false, end_priv.id).unwrap();
        let rep = SocialEngine::repo_reputation(&cfg, &store, &bob_principal(), &pub_rp).unwrap();
        assert!(rep.advisory_only);
        assert_eq!(rep.contributors[0].active_endorsements, 1);
    }
}
