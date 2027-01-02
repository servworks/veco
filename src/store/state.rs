//! Persistent JSON state store for users, orgs, keys, tokens, repositories, and trash.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Result, VecoError};
use crate::path::{NamespacePath, RepoPath, Segment};
use crate::store::{
    FileLock, ensure_private_dir, lock_file, read_json_or_default, write_json_atomic,
};

/// GPG public key entry attached to a user account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpgKeyRecord {
    /// Unique record ID.
    pub id: Uuid,
    /// Key fingerprint or long key ID.
    pub key_id: String,
    /// Armored public key text.
    pub public_key: String,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// User account record stored in `users.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRecord {
    /// Canonical lowercase username.
    pub username: String,
    /// Human-readable display name.
    pub display_name: String,
    /// Contact email address.
    pub email: String,
    /// Whether this user has global administrator privileges.
    pub is_admin: bool,
    /// Whether this user was auto-provisioned via external OIDC/Kanidm login.
    #[serde(default)]
    pub external: bool,
    /// Optional Radicle decentralized identifier (`did:key:...`).
    #[serde(default)]
    pub did: Option<String>,
    /// Optional default remote namespace used for mirror creation.
    #[serde(default)]
    pub mirror_namespace: Option<String>,
    /// User's registered GPG keys.
    #[serde(default)]
    pub gpg_keys: Vec<GpgKeyRecord>,
    /// Optional profile bio markdown.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bio: String,
    /// Optional profile location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Optional personal website URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    /// Optional pronouns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pronouns: Option<String>,
    /// Optional short status message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_text: Option<String>,
    /// Optional avatar URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    /// Additional external profile links.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<String>,
    /// Linked external Gate / OIDC subject identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_subject: Option<String>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Organization visibility setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OrgVisibility {
    /// Visible to everyone including anonymous users.
    #[default]
    Public,
    /// Visible only to authenticated users.
    Limited,
    /// Visible only to organization members.
    Private,
}

/// Membership role inside an organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OrgRole {
    /// Organization owner with full administrative rights.
    Owner,
    /// Standard organization member.
    #[default]
    Member,
}

/// Organization member entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgMember {
    /// Member username (canonical lowercase).
    pub username: String,
    /// Role within the organization.
    pub role: OrgRole,
}

/// Default permission level attached to an organization team.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TeamPermission {
    /// Read-only repository access.
    #[default]
    Read,
    /// Read and write repository access.
    Write,
    /// Full administrative repository access.
    Admin,
}

/// Team inside an organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamRecord {
    /// Team name (validated segment).
    pub name: String,
    /// Optional description.
    #[serde(default)]
    pub description: String,
    /// Default team permission tier.
    #[serde(default)]
    pub permission: TeamPermission,
    /// Usernames belonging to this team.
    #[serde(default)]
    pub members: Vec<String>,
}

/// Organization record stored in `orgs.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgRecord {
    /// Organization namespace name (canonical lowercase).
    pub name: String,
    /// Display name.
    pub display_name: String,
    /// Optional description.
    #[serde(default)]
    pub description: String,
    /// Organization visibility.
    #[serde(default)]
    pub visibility: OrgVisibility,
    /// Optional default mirror namespace for this organization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror_namespace: Option<String>,
    /// Organization members.
    #[serde(default)]
    pub members: Vec<OrgMember>,
    /// Teams defined under this organization.
    #[serde(default)]
    pub teams: Vec<TeamRecord>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Ownership classification of an SSH public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SshKeyKind {
    /// Personal user SSH key.
    User {
        /// Owning username.
        username: String,
    },
    /// Repository-scoped deploy key.
    Deploy {
        /// Bound repository UUID.
        repo_uuid: Uuid,
        /// Whether this deploy key permits Git pushes.
        writable: bool,
    },
}

/// SSH public key entry stored in `ssh_keys.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyRecord {
    /// Unique key ID.
    pub id: Uuid,
    /// SHA-256 fingerprint (`SHA256:...`).
    pub fingerprint: String,
    /// OpenSSH public key line.
    pub public_key: String,
    /// Human-readable label.
    pub title: String,
    /// User or deploy key binding.
    pub kind: SshKeyKind,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last authentication timestamp.
    #[serde(default)]
    pub last_used: Option<DateTime<Utc>>,
    /// Optional repo-grant cap inherited from the caller that registered this key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_grants: Option<std::collections::BTreeMap<String, crate::auth::VecoRepoPerm>>,
    /// Optional admin cap inherited from the caller that registered this key (`Some(false)` caps to non-admin).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_cap: Option<bool>,
    /// Optional expiration timestamp inherited from an expiring caller token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// Optional JTI of the token that registered this SSH key for revocation cascade.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_jti: Option<String>,
    /// Optional token scopes cap bound to this SSH key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_scopes: Option<Vec<TokenScope>>,
}

/// Fine-grained personal access token capability scopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenScope {
    /// Global read access.
    Read,
    /// Global write access.
    Write,
    /// Full administrative access.
    Admin,
    /// Read repositories and git trees.
    RepoRead,
    /// Write repositories, push refs, edit files.
    RepoWrite,
    /// Sync Desk orphan refs (`refs/desk/*`), read repo metadata, and manage Radicle issues.
    DeskWrite,
    /// Create and edit issues.
    IssueWrite,
    /// Create, review, and merge patches.
    PatchWrite,
    /// Manage organizations and teams.
    OrgAdmin,
    /// Manage mirrors.
    MirrorAdmin,
    /// Manage Radicle publishing and sync.
    RadicleAdmin,
    /// Manage webhooks.
    WebhookAdmin,
}

impl TokenScope {
    /// Parses a scope string from CLI or API input.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read" | "all:read" => Ok(Self::Read),
            "write" | "all:write" => Ok(Self::Write),
            "admin" | "*" => Ok(Self::Admin),
            "repo:read" | "repo_read" => Ok(Self::RepoRead),
            "repo:write" | "repo_write" => Ok(Self::RepoWrite),
            "desk:write" | "desk_write" => Ok(Self::DeskWrite),
            "issue:write" | "issue_write" => Ok(Self::IssueWrite),
            "patch:write" | "patch_write" => Ok(Self::PatchWrite),
            "org:admin" | "org_admin" => Ok(Self::OrgAdmin),
            "mirror:admin" | "mirror_admin" => Ok(Self::MirrorAdmin),
            "radicle:admin" | "radicle_admin" => Ok(Self::RadicleAdmin),
            "webhook:admin" | "webhook_admin" => Ok(Self::WebhookAdmin),
            other => Err(VecoError::InvalidInput(format!(
                "unknown token scope: {other}"
            ))),
        }
    }

    /// Checks whether this scope permits the given ACL action string.
    pub fn allows_action(&self, action: &str) -> bool {
        match self {
            Self::Admin => true,
            Self::Write => {
                !action.ends_with(":admin")
                    && !matches!(
                        action,
                        "repo:purge" | "repo:trash" | "repo:mv" | "repo:archive"
                    )
                    && !action.starts_with("org:")
                    && !action.starts_with("acl:")
                    && !action.starts_with("system:")
                    && !action.starts_with("user:")
            }
            Self::Read => is_read_action(action),
            Self::RepoRead => {
                matches!(
                    action,
                    "repo:read" | "folder:read" | "issue:read" | "patch:read" | "release:read"
                )
            }
            Self::RepoWrite => matches!(
                action,
                "repo:read"
                    | "repo:write"
                    | "repo:create"
                    | "folder:read"
                    | "folder:create"
                    | "desk:write"
                    | "ref:push"
                    | "tag:create"
                    | "release:read"
                    | "release:write"
                    | "wiki:write"
                    | "issue:read"
                    | "issue:write"
                    | "patch:read"
                    | "patch:write"
                    | "patch:review"
                    | "patch:merge"
                    | "ci:read"
                    | "ci:trigger"
                    | "ci:write"
            ),
            Self::DeskWrite => matches!(
                action,
                "desk:write"
                    | "repo:read"
                    | "folder:read"
                    | "issue:read"
                    | "issue:write"
                    | "patch:read"
                    | "release:read"
            ),
            Self::IssueWrite => action.starts_with("issue:") || action == "repo:read",
            Self::PatchWrite => action.starts_with("patch:") || action == "repo:read",
            Self::OrgAdmin => action.starts_with("org:"),
            Self::MirrorAdmin => action.starts_with("mirror:") || action == "repo:read",
            Self::RadicleAdmin => action.starts_with("radicle:") || action == "repo:read",
            Self::WebhookAdmin => action.starts_with("webhook:") || action == "repo:read",
        }
    }
}

fn is_read_action(action: &str) -> bool {
    action.ends_with(":read") || action == "acl:check" || action == "acl:explain"
}

/// Personal access token metadata stored in `tokens.json` (hash only, never plaintext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenRecord {
    /// Unique token ID.
    pub id: Uuid,
    /// Human-readable token name.
    pub name: String,
    /// Owning username.
    pub username: String,
    /// Short non-secret token prefix for display.
    pub prefix: String,
    /// Hex-encoded SHA-256 hash of the raw token.
    pub hash: String,
    /// Granted token scopes.
    pub scopes: Vec<TokenScope>,
    /// Optional expiration timestamp.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last authentication timestamp.
    #[serde(default)]
    pub last_used: Option<DateTime<Utc>>,
    /// Optional admin cap inherited from the caller that created this token (`Some(false)` caps to non-admin).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_cap: Option<bool>,
    /// Optional repository/folder/org glob grants restricting where this token is valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_grants: Option<std::collections::BTreeMap<String, crate::auth::VecoRepoPerm>>,
}

/// Direction of a Git mirror link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MirrorDirection {
    /// Push local changes to remote.
    #[default]
    Push,
    /// Pull remote changes into local bare repo.
    Pull,
    /// Bidirectional 3-way merge-base synchronization.
    TwoWay,
}

/// Sync health status of a mirror link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MirrorSyncState {
    /// Never synchronized yet.
    #[default]
    Idle,
    /// Local and remote are aligned.
    Synced,
    /// Local has commits ahead of remote.
    Ahead,
    /// Remote has commits ahead of local.
    Behind,
    /// Local and remote diverged and require manual resolution.
    Diverged,
    /// Last sync failed with an error.
    Error,
}

/// Configured remote Git mirror on a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorLink {
    /// Unique mirror ID.
    pub id: Uuid,
    /// Mirror name (e.g. `github`).
    pub name: String,
    /// Remote Git URL (SSH or HTTPS).
    pub remote_url: String,
    /// Synchronization direction.
    pub direction: MirrorDirection,
    /// Whether this mirror is active.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Last recorded sync state.
    #[serde(default)]
    pub state: MirrorSyncState,
    /// Last synchronized branch OIDs (`ref_name -> oid`) used as 3-way merge-base anchor.
    #[serde(default)]
    pub last_synced_refs: BTreeMap<String, String>,
    /// Last sync timestamp.
    #[serde(default)]
    pub last_sync_at: Option<DateTime<Utc>>,
    /// Last error message if sync failed.
    #[serde(default)]
    pub last_error: Option<String>,
}

/// Repository webhook configuration (signing secret lives in `webhook_secrets.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookConfig {
    /// Unique webhook ID (key into `webhook_secrets.json`).
    pub id: Uuid,
    /// Target HTTP(S) URL.
    pub url: String,
    /// Subscribed event types (`push`, `issue`, `patch`, `release`, `*`).
    pub events: Vec<String>,
    /// Whether delivery is enabled.
    #[serde(default = "default_true")]
    pub active: bool,
    /// Optional content type (`application/json`).
    #[serde(default = "default_json_content_type")]
    pub content_type: String,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Radicle publishing configuration for a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RadicleRepoConfig {
    /// Whether this repository is announced on the public Radicle P2P network.
    #[serde(default)]
    pub published: bool,
    /// Radicle repository identifier (`rad:...`).
    #[serde(default)]
    pub rid: Option<String>,
    /// Configured delegate DIDs.
    #[serde(default)]
    pub delegates: Vec<String>,
    /// Last synchronization timestamp with `radicle-node`.
    #[serde(default)]
    pub last_sync_at: Option<DateTime<Utc>>,
    /// Explicit opt-in flag allowing `Visibility::Private` Radicle federation when server enables `allow_private_publish`.
    #[serde(default)]
    pub private_federation: bool,
}

/// CI check status recorded against a commit SHA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiStatusRecord {
    /// Commit SHA.
    pub commit: String,
    /// Check context name (e.g. `cast/build`).
    pub context: String,
    /// State (`pending`, `success`, `failure`, `error`).
    pub state: String,
    /// Optional target URL for build logs.
    #[serde(default)]
    pub target_url: Option<String>,
    /// Optional human description.
    #[serde(default)]
    pub description: String,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

/// External binary/artifact link attached to a release tag (e.g. hosted in `bank`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAssetLink {
    /// Release Git tag name (e.g. `v1.0.0`).
    pub tag: String,
    /// Human-readable asset filename or label (e.g. `veco-linux-x86_64.tar.gz`).
    pub name: String,
    /// External download URL (e.g. `https://bank.example.com/...`).
    pub url: String,
    /// Optional lowercase hex SHA-256 digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Optional artifact size in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Optional MIME content type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// Optional target platform/architecture label (e.g. `x86_64-linux`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// Timestamp when this link was attached.
    pub created_at: DateTime<Utc>,
}

/// Recorded deployment event associated with a commit SHA and environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentRecord {
    /// Unique deployment identifier.
    pub id: String,
    /// Target environment name (e.g. `production`, `staging`, `hive`).
    pub environment: String,
    /// Deployed commit SHA.
    pub commit_oid: String,
    /// Optional ref or tag deployed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_name: Option<String>,
    /// Deployment state (`pending`, `in_progress`, `success`, `failure`, `rolled_back`).
    pub status: String,
    /// Optional deployment or run URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Actor or service that recorded the deployment.
    #[serde(default)]
    pub actor: String,
    /// Optional Cast run identifier that produced this deployment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cast_run_id: Option<String>,
    /// Deployment timestamp.
    pub deployed_at: DateTime<Utc>,
}

/// Repository label definition shared by issues and patches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelRecord {
    /// Label name.
    pub name: String,
    /// Six-digit lowercase hex color without `#`.
    pub color: String,
    /// Label description.
    #[serde(default)]
    pub description: String,
}

/// Repository milestone grouping issues and patches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MilestoneRecord {
    /// Milestone title, unique within the repository.
    pub title: String,
    /// Milestone description.
    #[serde(default)]
    pub description: String,
    /// Optional due date.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due_on: Option<chrono::NaiveDate>,
    /// Whether the milestone is closed.
    #[serde(default)]
    pub closed: bool,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Per-tag release flags persisted alongside Git annotated tags.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReleaseMeta {
    /// Whether this release is marked as a draft.
    #[serde(default)]
    pub draft: bool,
    /// Whether this release is marked as a pre-release.
    #[serde(default)]
    pub prerelease: bool,
}

/// Persistent repository metadata record stored in `state_dir/repos/<uuid>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoRecord {
    /// Stable repository UUID.
    pub uuid: Uuid,
    /// Canonical nested path (`owner/[folder/.../]repo`).
    pub path: String,
    /// Optional Radicle repository ID (`rad:...`).
    #[serde(default)]
    pub rid: Option<String>,
    /// Whether the repository is private.
    #[serde(default)]
    pub private: bool,
    /// Whether the repository is archived (read-only lock).
    #[serde(default)]
    pub archived: bool,
    /// Whether the repository is listed in the template catalog.
    #[serde(default)]
    pub is_template: bool,
    /// Repository description.
    #[serde(default)]
    pub description: String,
    /// Optional repository homepage or documentation URL.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub website: String,
    /// Default branch name.
    pub default_branch: String,
    /// Repository topics/tags.
    #[serde(default)]
    pub topics: Vec<String>,
    /// Usernames who starred this repository.
    #[serde(default)]
    pub stars: Vec<String>,
    /// Usernames watching this repository.
    #[serde(default)]
    pub watchers: Vec<String>,
    /// Parent repository UUID if created via fork.
    #[serde(default)]
    pub forked_from: Option<Uuid>,
    /// Whether a sibling `.wiki.git` repository is enabled.
    #[serde(default)]
    pub has_wiki: bool,
    /// Configured repository webhooks.
    #[serde(default)]
    pub webhooks: Vec<WebhookConfig>,
    /// Configured Git mirrors.
    #[serde(default)]
    pub mirrors: Vec<MirrorLink>,
    /// Radicle publishing and sync metadata.
    #[serde(default)]
    pub radicle: RadicleRepoConfig,
    /// Recorded CI check statuses.
    #[serde(default)]
    pub ci_statuses: Vec<CiStatusRecord>,
    /// External release artifact links (e.g. static binaries hosted in `bank`).
    #[serde(default)]
    pub release_links: Vec<ReleaseAssetLink>,
    /// Per-tag release flags (`draft` / `prerelease`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub release_meta: BTreeMap<String, ReleaseMeta>,
    /// Recorded deployments targeting this repository's commits.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deployments: Vec<DeploymentRecord>,
    /// Label definitions for issues and patches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<LabelRecord>,
    /// Milestones for issues and patches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub milestones: Vec<MilestoneRecord>,
    /// Cached primary programming language detected at `primary_language_oid`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_language: Option<String>,
    /// Cached hex color for `primary_language`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_language_color: Option<String>,
    /// Commit OID (or `"empty"`) for which `primary_language` was computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_language_oid: Option<String>,
    /// Timestamp of the latest Git commit across repository branches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pushed_at: Option<DateTime<Utc>>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
}

impl RepoRecord {
    /// Returns the latest Git commit timestamp, falling back to `created_at` for empty repositories.
    pub fn last_activity_at(&self) -> DateTime<Utc> {
        self.pushed_at.unwrap_or(self.created_at)
    }
}

/// Persistent Git LFS file lock entry for a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LfsLockRecord {
    /// Unique opaque lock ID.
    pub id: String,
    /// Repository-relative locked file path.
    pub path: String,
    /// Username who owns the lock.
    pub owner: String,
    /// Creation timestamp.
    pub locked_at: DateTime<Utc>,
}

/// Soft-deleted repository record stored in `state_dir/trash/<id>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashEntry {
    /// Trash entry identifier (`<ts>_<uuid>_<slug>`).
    pub id: String,
    /// Original repository metadata at time of deletion.
    pub repo: RepoRecord,
    /// Original canonical path.
    pub original_path: String,
    /// Deletion timestamp.
    pub deleted_at: DateTime<Utc>,
    /// Username who trashed the repository.
    pub deleted_by: String,
    /// Directory name of the moved bare repo inside `state_dir/trash/`.
    pub git_dir_name: String,
    /// Optional directory name of the moved wiki bare repo inside `state_dir/trash/`.
    #[serde(default)]
    pub wiki_dir_name: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_json_content_type() -> String {
    "application/json".to_string()
}

/// Concurrent-safe persistent state store rooted at `state_dir`.
#[derive(Debug, Clone)]
pub struct StateStore {
    state_dir: PathBuf,
}

impl StateStore {
    /// Opens a state store at `state_dir` and ensures required subdirectories exist.
    pub fn open(state_dir: impl Into<PathBuf>) -> Result<Self> {
        let state_dir = state_dir.into();
        ensure_private_dir(&state_dir)?;
        fs::create_dir_all(state_dir.join("repos"))?;
        fs::create_dir_all(state_dir.join("trash"))?;
        fs::create_dir_all(state_dir.join("logs"))?;
        fs::create_dir_all(state_dir.join("mirror").join("work"))?;
        fs::create_dir_all(state_dir.join(".locks"))?;
        Ok(Self { state_dir })
    }

    /// Returns the root `state_dir` path.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    fn users_path(&self) -> PathBuf {
        self.state_dir.join("users.json")
    }

    fn orgs_path(&self) -> PathBuf {
        self.state_dir.join("orgs.json")
    }

    fn ssh_keys_path(&self) -> PathBuf {
        self.state_dir.join("ssh_keys.json")
    }

    fn tokens_path(&self) -> PathBuf {
        self.state_dir.join("tokens.json")
    }

    fn webhook_secrets_path(&self) -> PathBuf {
        self.state_dir.join("webhook_secrets.json")
    }

    fn repo_meta_path(&self, uuid: Uuid) -> PathBuf {
        self.state_dir.join("repos").join(format!("{uuid}.json"))
    }

    /// Returns the trash directory under `state_dir`.
    pub fn trash_dir(&self) -> PathBuf {
        self.state_dir.join("trash")
    }

    /// Returns the logs directory under `state_dir`.
    pub fn logs_dir(&self) -> PathBuf {
        self.state_dir.join("logs")
    }

    /// Returns the mirror state directory under `state_dir`.
    pub fn mirror_dir(&self) -> PathBuf {
        self.state_dir.join("mirror")
    }

    // -------------------------------------------------------------------------
    // Users
    // -------------------------------------------------------------------------

    /// Lists all users sorted by username.
    pub fn list_users(&self) -> Result<Vec<UserRecord>> {
        let _lock = FileLock::shared(&lock_file(&self.state_dir, "namespaces"))?;
        let mut users: Vec<UserRecord> = read_json_or_default(&self.users_path())?;
        users.sort_by(|a, b| a.username.cmp(&b.username));
        Ok(users)
    }

    /// Looks up a user by username (case-insensitive).
    pub fn get_user(&self, username: &str) -> Result<Option<UserRecord>> {
        let needle = username.to_ascii_lowercase();
        let users = self.list_users()?;
        Ok(users.into_iter().find(|u| u.username == needle))
    }

    /// Creates a new user, enforcing global root namespace uniqueness across users and orgs.
    pub fn create_user(
        &self,
        username: &str,
        display_name: Option<&str>,
        email: Option<&str>,
        is_admin: bool,
        external: bool,
    ) -> Result<UserRecord> {
        let seg = Segment::parse(username)?;
        let canonical = seg.to_lower();
        if crate::path::is_reserved_root_name(&canonical) {
            return Err(VecoError::InvalidPath(format!(
                "username '{canonical}' is reserved"
            )));
        }

        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "namespaces"))?;
        let mut users: Vec<UserRecord> = read_json_or_default(&self.users_path())?;
        let orgs: Vec<OrgRecord> = read_json_or_default(&self.orgs_path())?;

        if users.iter().any(|u| u.username == canonical) {
            return Err(VecoError::Conflict(format!(
                "user already exists: {canonical}"
            )));
        }
        if orgs.iter().any(|o| o.name == canonical) {
            return Err(VecoError::Conflict(format!(
                "namespace '{canonical}' is already taken by an organization"
            )));
        }

        let now = Utc::now();
        let record = UserRecord {
            username: canonical.clone(),
            display_name: display_name.unwrap_or(&canonical).to_string(),
            email: email.unwrap_or("").to_string(),
            is_admin,
            external,
            did: None,
            mirror_namespace: None,
            gpg_keys: Vec::new(),
            bio: String::new(),
            location: None,
            website: None,
            pronouns: None,
            status_text: None,
            avatar_url: None,
            links: Vec::new(),
            gate_subject: None,
            created_at: now,
            updated_at: now,
        };
        users.push(record.clone());
        write_json_atomic(&self.users_path(), &users, false)?;
        Ok(record)
    }

    /// Updates an existing user record via closure under the namespace lock.
    pub fn update_user<F>(&self, username: &str, f: F) -> Result<UserRecord>
    where
        F: FnOnce(&mut UserRecord) -> Result<()>,
    {
        let needle = username.to_ascii_lowercase();
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "namespaces"))?;
        let mut users: Vec<UserRecord> = read_json_or_default(&self.users_path())?;
        let user = users
            .iter_mut()
            .find(|u| u.username == needle)
            .ok_or_else(|| VecoError::NotFound(format!("user not found: {needle}")))?;
        f(user)?;
        user.updated_at = Utc::now();
        let updated = user.clone();
        write_json_atomic(&self.users_path(), &users, false)?;
        Ok(updated)
    }

    /// Deletes a user and removes their SSH keys, tokens, and org memberships.
    pub fn delete_user(&self, username: &str) -> Result<UserRecord> {
        let needle = username.to_ascii_lowercase();
        let _ns_lock = FileLock::exclusive(&lock_file(&self.state_dir, "namespaces"))?;
        let mut users: Vec<UserRecord> = read_json_or_default(&self.users_path())?;
        let pos = users
            .iter()
            .position(|u| u.username == needle)
            .ok_or_else(|| VecoError::NotFound(format!("user not found: {needle}")))?;
        let removed = users.remove(pos);
        write_json_atomic(&self.users_path(), &users, false)?;

        // Strip deleted user from all org memberships and teams.
        let mut orgs: Vec<OrgRecord> = read_json_or_default(&self.orgs_path())?;
        let mut orgs_changed = false;
        for org in &mut orgs {
            let before = org.members.len();
            org.members.retain(|m| m.username != needle);
            if org.members.len() != before {
                orgs_changed = true;
            }
            for team in &mut org.teams {
                let tb = team.members.len();
                team.members.retain(|u| u != &needle);
                if team.members.len() != tb {
                    orgs_changed = true;
                }
            }
        }
        if orgs_changed {
            write_json_atomic(&self.orgs_path(), &orgs, false)?;
        }

        // Clean up user SSH keys and PATs.
        {
            let _k_lock = FileLock::exclusive(&lock_file(&self.state_dir, "ssh_keys"))?;
            let mut keys: Vec<SshKeyRecord> = read_json_or_default(&self.ssh_keys_path())?;
            keys.retain(|k| !matches!(&k.kind, SshKeyKind::User { username: u } if u == &needle));
            write_json_atomic(&self.ssh_keys_path(), &keys, false)?;
        }
        {
            let _t_lock = FileLock::exclusive(&lock_file(&self.state_dir, "tokens"))?;
            let mut tokens: Vec<TokenRecord> = read_json_or_default(&self.tokens_path())?;
            tokens.retain(|t| t.username != needle);
            write_json_atomic(&self.tokens_path(), &tokens, true)?;
        }

        Ok(removed)
    }

    /// Adds a validated OpenPGP public key to a user record, enforcing global key uniqueness across all users.
    pub fn add_user_gpg_key(
        &self,
        username: &str,
        key_id: &str,
        public_key: &str,
    ) -> Result<GpgKeyRecord> {
        let public_key_clean = public_key.trim();
        if public_key_clean.is_empty() {
            return Err(VecoError::InvalidInput(
                "GPG public_key must be non-empty".to_string(),
            ));
        }
        let (canonical_fp, new_fps) =
            crate::git::verify::parse_and_validate_pgp_public_key(public_key_clean)?;
        let requested_id = key_id.trim();
        let key_id_clean = if requested_id.is_empty() {
            canonical_fp.clone()
        } else {
            requested_id.to_string()
        };

        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "namespaces"))?;
        let mut users: Vec<UserRecord> = read_json_or_default(&self.users_path())?;
        let needle = username.trim().to_ascii_lowercase();

        for existing_user in &users {
            for k in &existing_user.gpg_keys {
                if k.key_id.eq_ignore_ascii_case(&key_id_clean)
                    || k.key_id.eq_ignore_ascii_case(&canonical_fp)
                {
                    return Err(VecoError::Conflict(format!(
                        "GPG key already registered: {key_id_clean}"
                    )));
                }
                if let Ok((_, existing_fps)) =
                    crate::git::verify::parse_and_validate_pgp_public_key(&k.public_key)
                    && !existing_fps.is_disjoint(&new_fps)
                {
                    return Err(VecoError::Conflict(format!(
                        "GPG key fingerprint {canonical_fp} is already registered"
                    )));
                }
            }
        }

        let target = users
            .iter_mut()
            .find(|u| u.username == needle)
            .ok_or_else(|| VecoError::NotFound(format!("user not found: {username}")))?;
        let rec = GpgKeyRecord {
            id: Uuid::new_v4(),
            key_id: key_id_clean,
            public_key: public_key_clean.to_string(),
            created_at: Utc::now(),
        };
        target.gpg_keys.push(rec.clone());
        write_json_atomic(&self.users_path(), &users, false)?;
        Ok(rec)
    }

    /// Removes a GPG key by UUID or key ID from a user record.
    pub fn remove_user_gpg_key(&self, username: &str, id_or_key_id: &str) -> Result<GpgKeyRecord> {
        let mut removed = None;
        self.update_user(username, |u| {
            let pos = u
                .gpg_keys
                .iter()
                .position(|k| {
                    k.id.to_string() == id_or_key_id || k.key_id.eq_ignore_ascii_case(id_or_key_id)
                })
                .ok_or_else(|| VecoError::NotFound(format!("GPG key not found: {id_or_key_id}")))?;
            removed = Some(u.gpg_keys.remove(pos));
            Ok(())
        })?;
        Ok(removed.expect("removed GPG key"))
    }

    // -------------------------------------------------------------------------
    // Organizations & Teams
    // -------------------------------------------------------------------------

    /// Lists all organizations sorted by name.
    pub fn list_orgs(&self) -> Result<Vec<OrgRecord>> {
        let _lock = FileLock::shared(&lock_file(&self.state_dir, "namespaces"))?;
        let mut orgs: Vec<OrgRecord> = read_json_or_default(&self.orgs_path())?;
        orgs.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(orgs)
    }

    /// Looks up an organization by name (case-insensitive).
    pub fn get_org(&self, name: &str) -> Result<Option<OrgRecord>> {
        let needle = name.to_ascii_lowercase();
        let orgs = self.list_orgs()?;
        Ok(orgs.into_iter().find(|o| o.name == needle))
    }

    /// Creates an organization, enforcing global root namespace uniqueness.
    pub fn create_org(
        &self,
        name: &str,
        display_name: Option<&str>,
        description: Option<&str>,
        visibility: OrgVisibility,
        owner: Option<&str>,
    ) -> Result<OrgRecord> {
        let seg = Segment::parse(name)?;
        let canonical = seg.to_lower();
        if crate::path::is_reserved_root_name(&canonical) {
            return Err(VecoError::InvalidPath(format!(
                "organization name '{canonical}' is reserved"
            )));
        }

        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "namespaces"))?;
        let users: Vec<UserRecord> = read_json_or_default(&self.users_path())?;
        let mut orgs: Vec<OrgRecord> = read_json_or_default(&self.orgs_path())?;

        if orgs.iter().any(|o| o.name == canonical) {
            return Err(VecoError::Conflict(format!(
                "organization already exists: {canonical}"
            )));
        }
        if users.iter().any(|u| u.username == canonical) {
            return Err(VecoError::Conflict(format!(
                "namespace '{canonical}' is already taken by a user"
            )));
        }

        let mut members = Vec::new();
        if let Some(owner_name) = owner {
            let owner_lower = owner_name.to_ascii_lowercase();
            if !users.iter().any(|u| u.username == owner_lower) {
                return Err(VecoError::NotFound(format!(
                    "owner user not found: {owner_lower}"
                )));
            }
            members.push(OrgMember {
                username: owner_lower,
                role: OrgRole::Owner,
            });
        }

        let record = OrgRecord {
            name: canonical.clone(),
            display_name: display_name.unwrap_or(&canonical).to_string(),
            description: description.unwrap_or("").to_string(),
            visibility,
            mirror_namespace: None,
            members,
            teams: Vec::new(),
            created_at: Utc::now(),
        };
        orgs.push(record.clone());
        write_json_atomic(&self.orgs_path(), &orgs, false)?;
        Ok(record)
    }

    /// Updates an organization's display name, description, or visibility.
    pub fn update_org(
        &self,
        name: &str,
        display_name: Option<&str>,
        description: Option<&str>,
        visibility: Option<OrgVisibility>,
    ) -> Result<OrgRecord> {
        let needle = name.to_ascii_lowercase();
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "namespaces"))?;
        let mut orgs: Vec<OrgRecord> = read_json_or_default(&self.orgs_path())?;
        let org = orgs
            .iter_mut()
            .find(|o| o.name == needle)
            .ok_or_else(|| VecoError::NotFound(format!("organization not found: {needle}")))?;
        if let Some(dn) = display_name {
            org.display_name = dn.trim().to_string();
        }
        if let Some(desc) = description {
            org.description = desc.trim().to_string();
        }
        if let Some(vis) = visibility {
            org.visibility = vis;
        }
        let updated = org.clone();
        write_json_atomic(&self.orgs_path(), &orgs, false)?;
        Ok(updated)
    }

    /// Sets or clears an organization's default mirror namespace.
    pub fn set_org_mirror_namespace(
        &self,
        name: &str,
        namespace: Option<String>,
    ) -> Result<OrgRecord> {
        let needle = name.to_ascii_lowercase();
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "namespaces"))?;
        let mut orgs: Vec<OrgRecord> = read_json_or_default(&self.orgs_path())?;
        let org = orgs
            .iter_mut()
            .find(|o| o.name == needle)
            .ok_or_else(|| VecoError::NotFound(format!("organization not found: {needle}")))?;
        org.mirror_namespace = namespace;
        let updated = org.clone();
        write_json_atomic(&self.orgs_path(), &orgs, false)?;
        Ok(updated)
    }

    /// Deletes an organization by name.
    pub fn delete_org(&self, name: &str) -> Result<OrgRecord> {
        let needle = name.to_ascii_lowercase();
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "namespaces"))?;
        let mut orgs: Vec<OrgRecord> = read_json_or_default(&self.orgs_path())?;
        let pos = orgs
            .iter()
            .position(|o| o.name == needle)
            .ok_or_else(|| VecoError::NotFound(format!("organization not found: {needle}")))?;
        let removed = orgs.remove(pos);
        write_json_atomic(&self.orgs_path(), &orgs, false)?;
        Ok(removed)
    }

    /// Adds or updates a member in an organization.
    pub fn add_org_member(
        &self,
        org_name: &str,
        username: &str,
        role: OrgRole,
    ) -> Result<OrgRecord> {
        let org_lower = org_name.to_ascii_lowercase();
        let user_lower = username.to_ascii_lowercase();

        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "namespaces"))?;
        let users: Vec<UserRecord> = read_json_or_default(&self.users_path())?;
        if !users.iter().any(|u| u.username == user_lower) {
            return Err(VecoError::NotFound(format!("user not found: {user_lower}")));
        }

        let mut orgs: Vec<OrgRecord> = read_json_or_default(&self.orgs_path())?;
        let org = orgs
            .iter_mut()
            .find(|o| o.name == org_lower)
            .ok_or_else(|| VecoError::NotFound(format!("organization not found: {org_lower}")))?;

        if let Some(existing) = org
            .members
            .iter_mut()
            .find(|m| m.username.eq_ignore_ascii_case(&user_lower))
        {
            existing.role = role;
        } else {
            org.members.push(OrgMember {
                username: user_lower,
                role,
            });
        }
        let updated = org.clone();
        write_json_atomic(&self.orgs_path(), &orgs, false)?;
        Ok(updated)
    }

    /// Removes a member from an organization (case-insensitive) and strips all team memberships.
    pub fn remove_org_member(&self, org_name: &str, username: &str) -> Result<OrgRecord> {
        let org_lower = org_name.to_ascii_lowercase();
        let user_lower = username.to_ascii_lowercase();

        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "namespaces"))?;
        let mut orgs: Vec<OrgRecord> = read_json_or_default(&self.orgs_path())?;
        let org = orgs
            .iter_mut()
            .find(|o| o.name == org_lower)
            .ok_or_else(|| VecoError::NotFound(format!("organization not found: {org_lower}")))?;

        let before = org.members.len();
        org.members
            .retain(|m| !m.username.eq_ignore_ascii_case(&user_lower));
        if org.members.len() == before {
            return Err(VecoError::NotFound(format!(
                "user '{user_lower}' is not a member of '{org_lower}'"
            )));
        }

        for team in &mut org.teams {
            team.members
                .retain(|m| !m.eq_ignore_ascii_case(&user_lower));
        }

        let updated = org.clone();
        write_json_atomic(&self.orgs_path(), &orgs, false)?;
        Ok(updated)
    }

    /// Creates a team inside an organization.
    pub fn create_org_team(
        &self,
        org_name: &str,
        team_name: &str,
        description: Option<&str>,
        permission: TeamPermission,
    ) -> Result<TeamRecord> {
        let org_lower = org_name.to_ascii_lowercase();
        let team_seg = Segment::parse(team_name)?;
        let team_lower = team_seg.to_lower();

        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "namespaces"))?;
        let mut orgs: Vec<OrgRecord> = read_json_or_default(&self.orgs_path())?;
        let org = orgs
            .iter_mut()
            .find(|o| o.name == org_lower)
            .ok_or_else(|| VecoError::NotFound(format!("organization not found: {org_lower}")))?;

        if org
            .teams
            .iter()
            .any(|t| t.name.eq_ignore_ascii_case(&team_lower))
        {
            return Err(VecoError::Conflict(format!(
                "team '{team_lower}' already exists in '{org_lower}'"
            )));
        }

        let team = TeamRecord {
            name: team_lower,
            description: description.unwrap_or("").to_string(),
            permission,
            members: Vec::new(),
        };
        org.teams.push(team.clone());
        write_json_atomic(&self.orgs_path(), &orgs, false)?;
        Ok(team)
    }

    /// Deletes a team from an organization.
    pub fn delete_org_team(&self, org_name: &str, team_name: &str) -> Result<TeamRecord> {
        let org_lower = org_name.to_ascii_lowercase();
        let team_lower = team_name.to_ascii_lowercase();

        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "namespaces"))?;
        let mut orgs: Vec<OrgRecord> = read_json_or_default(&self.orgs_path())?;
        let org = orgs
            .iter_mut()
            .find(|o| o.name == org_lower)
            .ok_or_else(|| VecoError::NotFound(format!("organization not found: {org_lower}")))?;

        let pos = org
            .teams
            .iter()
            .position(|t| t.name.eq_ignore_ascii_case(&team_lower))
            .ok_or_else(|| {
                VecoError::NotFound(format!("team '{team_lower}' not found in '{org_lower}'"))
            })?;
        let removed = org.teams.remove(pos);
        write_json_atomic(&self.orgs_path(), &orgs, false)?;
        Ok(removed)
    }

    /// Adds a user to an organization team (auto-adding them as an org member if absent).
    pub fn add_team_member(
        &self,
        org_name: &str,
        team_name: &str,
        username: &str,
    ) -> Result<TeamRecord> {
        let org_lower = org_name.to_ascii_lowercase();
        let team_lower = team_name.to_ascii_lowercase();
        let user_lower = username.to_ascii_lowercase();

        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "namespaces"))?;
        let users: Vec<UserRecord> = read_json_or_default(&self.users_path())?;
        if !users.iter().any(|u| u.username == user_lower) {
            return Err(VecoError::NotFound(format!("user not found: {user_lower}")));
        }

        let mut orgs: Vec<OrgRecord> = read_json_or_default(&self.orgs_path())?;
        let org = orgs
            .iter_mut()
            .find(|o| o.name == org_lower)
            .ok_or_else(|| VecoError::NotFound(format!("organization not found: {org_lower}")))?;

        if !org
            .members
            .iter()
            .any(|m| m.username.eq_ignore_ascii_case(&user_lower))
        {
            org.members.push(OrgMember {
                username: user_lower.clone(),
                role: OrgRole::Member,
            });
        }

        let team = org
            .teams
            .iter_mut()
            .find(|t| t.name.eq_ignore_ascii_case(&team_lower))
            .ok_or_else(|| {
                VecoError::NotFound(format!("team '{team_lower}' not found in '{org_lower}'"))
            })?;
        if !team
            .members
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&user_lower))
        {
            team.members.push(user_lower);
        }
        let updated = team.clone();
        write_json_atomic(&self.orgs_path(), &orgs, false)?;
        Ok(updated)
    }

    /// Removes a user from an organization team (case-insensitive).
    pub fn remove_team_member(
        &self,
        org_name: &str,
        team_name: &str,
        username: &str,
    ) -> Result<TeamRecord> {
        let org_lower = org_name.to_ascii_lowercase();
        let team_lower = team_name.to_ascii_lowercase();
        let user_lower = username.to_ascii_lowercase();

        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "namespaces"))?;
        let mut orgs: Vec<OrgRecord> = read_json_or_default(&self.orgs_path())?;
        let org = orgs
            .iter_mut()
            .find(|o| o.name == org_lower)
            .ok_or_else(|| VecoError::NotFound(format!("organization not found: {org_lower}")))?;

        let team = org
            .teams
            .iter_mut()
            .find(|t| t.name.eq_ignore_ascii_case(&team_lower))
            .ok_or_else(|| {
                VecoError::NotFound(format!("team '{team_lower}' not found in '{org_lower}'"))
            })?;
        let before = team.members.len();
        team.members
            .retain(|m| !m.eq_ignore_ascii_case(&user_lower));
        if team.members.len() == before {
            return Err(VecoError::NotFound(format!(
                "user '{user_lower}' not in team '{org_lower}/{team_lower}'"
            )));
        }
        let updated = team.clone();
        write_json_atomic(&self.orgs_path(), &orgs, false)?;
        Ok(updated)
    }

    /// Checks whether a root namespace exists as either a user or an organization.
    pub fn root_namespace_exists(&self, root: &str) -> Result<bool> {
        let lower = root.to_ascii_lowercase();
        let _lock = FileLock::shared(&lock_file(&self.state_dir, "namespaces"))?;
        let users: Vec<UserRecord> = read_json_or_default(&self.users_path())?;
        if users.iter().any(|u| u.username == lower) {
            return Ok(true);
        }
        let orgs: Vec<OrgRecord> = read_json_or_default(&self.orgs_path())?;
        Ok(orgs.iter().any(|o| o.name == lower))
    }

    // -------------------------------------------------------------------------
    // SSH Keys & Deploy Keys
    // -------------------------------------------------------------------------

    /// Lists all SSH keys (both user keys and deploy keys).
    pub fn list_ssh_keys(&self) -> Result<Vec<SshKeyRecord>> {
        let _lock = FileLock::shared(&lock_file(&self.state_dir, "ssh_keys"))?;
        read_json_or_default(&self.ssh_keys_path())
    }

    /// Looks up an SSH key by its SHA-256 fingerprint.
    pub fn find_ssh_key_by_fingerprint(&self, fingerprint: &str) -> Result<Option<SshKeyRecord>> {
        let keys = self.list_ssh_keys()?;
        Ok(keys.into_iter().find(|k| k.fingerprint == fingerprint))
    }

    /// Inserts a new SSH key record, rejecting duplicate fingerprints and enforcing per-user key caps.
    pub fn insert_ssh_key(&self, record: SshKeyRecord) -> Result<SshKeyRecord> {
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "ssh_keys"))?;
        let mut keys: Vec<SshKeyRecord> = read_json_or_default(&self.ssh_keys_path())?;
        if keys.iter().any(|k| k.fingerprint == record.fingerprint) {
            return Err(VecoError::Conflict(format!(
                "SSH key already registered: {}",
                record.fingerprint
            )));
        }
        if let SshKeyKind::User { ref username } = record.kind {
            let user_key_count = keys
                .iter()
                .filter(|k| matches!(&k.kind, SshKeyKind::User { username: u } if u.eq_ignore_ascii_case(username)))
                .count();
            if user_key_count >= crate::auth::MAX_SSH_KEYS_PER_USER {
                return Err(VecoError::InvalidInput(format!(
                    "user '{username}' has reached the maximum limit of {} SSH keys",
                    crate::auth::MAX_SSH_KEYS_PER_USER
                )));
            }
        }
        keys.push(record.clone());
        write_json_atomic(&self.ssh_keys_path(), &keys, false)?;
        Ok(record)
    }

    /// Deletes an SSH key by UUID or fingerprint.
    pub fn delete_ssh_key(&self, id_or_fp: &str) -> Result<SshKeyRecord> {
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "ssh_keys"))?;
        let mut keys: Vec<SshKeyRecord> = read_json_or_default(&self.ssh_keys_path())?;
        let pos = keys
            .iter()
            .position(|k| k.id.to_string() == id_or_fp || k.fingerprint == id_or_fp)
            .ok_or_else(|| VecoError::NotFound(format!("SSH key not found: {id_or_fp}")))?;
        let removed = keys.remove(pos);
        write_json_atomic(&self.ssh_keys_path(), &keys, false)?;
        Ok(removed)
    }

    /// Revokes all deploy keys bound to `repo_uuid` (called on repo transfer or trash).
    pub fn revoke_repo_deploy_keys(&self, repo_uuid: Uuid) -> Result<usize> {
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "ssh_keys"))?;
        let mut keys: Vec<SshKeyRecord> = read_json_or_default(&self.ssh_keys_path())?;
        let before = keys.len();
        keys.retain(
            |k| !matches!(k.kind, SshKeyKind::Deploy { repo_uuid: id, .. } if id == repo_uuid),
        );
        let removed = before - keys.len();
        if removed > 0 {
            write_json_atomic(&self.ssh_keys_path(), &keys, false)?;
        }
        Ok(removed)
    }

    /// Updates `last_used` on the SSH key matching `fingerprint`.
    pub fn touch_ssh_key(&self, fingerprint: &str) -> Result<()> {
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "ssh_keys"))?;
        let mut keys: Vec<SshKeyRecord> = read_json_or_default(&self.ssh_keys_path())?;
        if let Some(k) = keys.iter_mut().find(|k| k.fingerprint == fingerprint) {
            k.last_used = Some(Utc::now());
            write_json_atomic(&self.ssh_keys_path(), &keys, false)?;
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Tokens (PATs)
    // -------------------------------------------------------------------------

    /// Lists all token records (never contains plaintext secrets).
    pub fn list_tokens(&self) -> Result<Vec<TokenRecord>> {
        let _lock = FileLock::shared(&lock_file(&self.state_dir, "tokens"))?;
        read_json_or_default(&self.tokens_path())
    }

    /// Inserts a new hashed token record.
    pub fn insert_token(&self, record: TokenRecord) -> Result<TokenRecord> {
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "tokens"))?;
        let mut tokens: Vec<TokenRecord> = read_json_or_default(&self.tokens_path())?;
        tokens.push(record.clone());
        write_json_atomic(&self.tokens_path(), &tokens, true)?;
        Ok(record)
    }

    /// Looks up a token record by its SHA-256 hex digest.
    pub fn find_token_by_hash(&self, hash: &str) -> Result<Option<TokenRecord>> {
        let tokens = self.list_tokens()?;
        Ok(tokens.into_iter().find(|t| t.hash == hash))
    }

    /// Revokes a token by UUID or prefix.
    pub fn revoke_token(&self, id_or_prefix: &str) -> Result<TokenRecord> {
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "tokens"))?;
        let mut tokens: Vec<TokenRecord> = read_json_or_default(&self.tokens_path())?;
        let pos = tokens
            .iter()
            .position(|t| t.id.to_string() == id_or_prefix || t.prefix == id_or_prefix)
            .ok_or_else(|| VecoError::NotFound(format!("token not found: {id_or_prefix}")))?;
        let removed = tokens.remove(pos);
        write_json_atomic(&self.tokens_path(), &tokens, true)?;
        Ok(removed)
    }

    /// Updates `last_used` on the token with the given ID.
    pub fn touch_token(&self, id: Uuid) -> Result<()> {
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "tokens"))?;
        let mut tokens: Vec<TokenRecord> = read_json_or_default(&self.tokens_path())?;
        if let Some(tok) = tokens.iter_mut().find(|t| t.id == id) {
            tok.last_used = Some(Utc::now());
            write_json_atomic(&self.tokens_path(), &tokens, true)?;
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Webhook Secrets (mode 0600, never exposed in API)
    // -------------------------------------------------------------------------

    /// Stores a webhook signing secret in `webhook_secrets.json` (0600).
    pub fn set_webhook_secret(&self, webhook_id: Uuid, secret: String) -> Result<()> {
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "webhook_secrets"))?;
        let mut map: BTreeMap<Uuid, String> = read_json_or_default(&self.webhook_secrets_path())?;
        map.insert(webhook_id, secret);
        write_json_atomic(&self.webhook_secrets_path(), &map, true)
    }

    /// Fetches a webhook signing secret by webhook ID.
    pub fn get_webhook_secret(&self, webhook_id: Uuid) -> Result<Option<String>> {
        let _lock = FileLock::shared(&lock_file(&self.state_dir, "webhook_secrets"))?;
        let map: BTreeMap<Uuid, String> = read_json_or_default(&self.webhook_secrets_path())?;
        Ok(map.get(&webhook_id).cloned())
    }

    /// Removes a webhook signing secret by webhook ID.
    pub fn remove_webhook_secret(&self, webhook_id: Uuid) -> Result<()> {
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "webhook_secrets"))?;
        let mut map: BTreeMap<Uuid, String> = read_json_or_default(&self.webhook_secrets_path())?;
        map.remove(&webhook_id);
        write_json_atomic(&self.webhook_secrets_path(), &map, true)
    }

    // -------------------------------------------------------------------------
    // Repositories
    // -------------------------------------------------------------------------

    /// Lists all active repository metadata records sorted by canonical path.
    pub fn list_repos(&self) -> Result<Vec<RepoRecord>> {
        let _lock = FileLock::shared(&lock_file(&self.state_dir, "repos"))?;
        self.list_repos_unlocked()
    }

    fn list_repos_unlocked(&self) -> Result<Vec<RepoRecord>> {
        let dir = self.state_dir.join("repos");
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut repos = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("json") {
                let bytes = fs::read(&path)?;
                let mut rec: RepoRecord = serde_json::from_slice(&bytes)?;
                enforce_private_radicle_invariant(&mut rec);
                repos.push(rec);
            }
        }
        repos.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(repos)
    }

    /// Fetches a repository record by UUID.
    pub fn get_repo_by_uuid(&self, uuid: Uuid) -> Result<Option<RepoRecord>> {
        let _lock = FileLock::shared(&lock_file(&self.state_dir, "repos"))?;
        let path = self.repo_meta_path(uuid);
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&path)?;
        let mut rec: RepoRecord = serde_json::from_slice(&bytes)?;
        enforce_private_radicle_invariant(&mut rec);
        Ok(Some(rec))
    }

    /// Fetches a repository record by path (normalizes `.git` and `.wiki` to parent repo).
    pub fn get_repo_by_path(&self, repo_path: &RepoPath) -> Result<Option<RepoRecord>> {
        let target = repo_path.parent_repo().canonical().to_ascii_lowercase();
        let repos = self.list_repos()?;
        Ok(repos
            .into_iter()
            .find(|r| r.path.to_ascii_lowercase() == target))
    }

    /// Lists repositories strictly inside a given namespace subtree.
    pub fn list_repos_under(&self, prefix: &NamespacePath) -> Result<Vec<RepoRecord>> {
        let repos = self.list_repos()?;
        let mut matched = Vec::new();
        for repo in repos {
            if let Ok(rp) = RepoPath::parse(&repo.path)
                && rp.is_under_namespace(prefix)
            {
                matched.push(repo);
            }
        }
        Ok(matched)
    }

    /// Lists repositories matching `prefix` itself (container repo) or strictly inside it.
    pub fn list_repos_in_subtree(&self, prefix: &NamespacePath) -> Result<Vec<RepoRecord>> {
        let repos = self.list_repos()?;
        let mut matched = Vec::new();
        for repo in repos {
            if let Ok(rp) = RepoPath::parse(&repo.path)
                && rp.matches_namespace_or_descendant(prefix)
            {
                matched.push(repo);
            }
        }
        Ok(matched)
    }

    /// Saves a new repository record, rejecting case-insensitive path collisions.
    pub fn insert_repo(&self, mut record: RepoRecord) -> Result<RepoRecord> {
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "repos"))?;
        let existing = self.list_repos_unlocked()?;
        let lower = record.path.to_ascii_lowercase();
        if existing
            .iter()
            .any(|r| r.path.to_ascii_lowercase() == lower)
        {
            return Err(VecoError::Conflict(format!(
                "repository already exists: {}",
                record.path
            )));
        }
        enforce_private_radicle_invariant(&mut record);
        write_json_atomic(&self.repo_meta_path(record.uuid), &record, false)?;
        Ok(record)
    }

    /// Updates a repository record atomically under the repository lock and bumps `updated_at`.
    pub fn update_repo<F>(&self, uuid: Uuid, f: F) -> Result<RepoRecord>
    where
        F: FnOnce(&mut RepoRecord) -> Result<()>,
    {
        self.update_repo_inner(uuid, f, true)
    }

    /// Updates a repository record atomically under the repository lock without bumping `updated_at`.
    pub fn update_repo_silent<F>(&self, uuid: Uuid, f: F) -> Result<RepoRecord>
    where
        F: FnOnce(&mut RepoRecord) -> Result<()>,
    {
        self.update_repo_inner(uuid, f, false)
    }

    fn update_repo_inner<F>(&self, uuid: Uuid, f: F, touch_updated_at: bool) -> Result<RepoRecord>
    where
        F: FnOnce(&mut RepoRecord) -> Result<()>,
    {
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "repos"))?;
        let path = self.repo_meta_path(uuid);
        if !path.exists() {
            return Err(VecoError::NotFound(format!("repository not found: {uuid}")));
        }
        let mut record: RepoRecord = serde_json::from_slice(&fs::read(&path)?)?;
        let old_path = record.path.clone();
        f(&mut record)?;
        enforce_private_radicle_invariant(&mut record);
        if !record.path.eq_ignore_ascii_case(&old_path) {
            let new_lower = record.path.to_ascii_lowercase();
            let all = self.list_repos_unlocked()?;
            if all
                .iter()
                .any(|r| r.uuid != uuid && r.path.to_ascii_lowercase() == new_lower)
            {
                return Err(VecoError::Conflict(format!(
                    "target repository path already exists: {}",
                    record.path
                )));
            }
        }
        if touch_updated_at {
            record.updated_at = Utc::now();
        }
        write_json_atomic(&path, &record, false)?;
        Ok(record)
    }

    /// Updates cached primary language and latest commit timestamp without bumping `updated_at`.
    pub fn set_repo_language_cache(
        &self,
        uuid: Uuid,
        language: Option<String>,
        color: Option<String>,
        oid: Option<String>,
        pushed_at: Option<DateTime<Utc>>,
    ) -> Result<RepoRecord> {
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "repos"))?;
        let path = self.repo_meta_path(uuid);
        if !path.exists() {
            return Err(VecoError::NotFound(format!("repository not found: {uuid}")));
        }
        let mut record: RepoRecord = serde_json::from_slice(&fs::read(&path)?)?;
        if record.primary_language == language
            && record.primary_language_color == color
            && record.primary_language_oid == oid
            && record.pushed_at == pushed_at
        {
            return Ok(record);
        }
        record.primary_language = language;
        record.primary_language_color = color;
        record.primary_language_oid = oid;
        record.pushed_at = pushed_at;
        write_json_atomic(&path, &record, false)?;
        Ok(record)
    }

    /// Updates cached latest commit timestamp without bumping `updated_at`.
    pub fn set_repo_pushed_at(
        &self,
        uuid: Uuid,
        pushed_at: Option<DateTime<Utc>>,
    ) -> Result<RepoRecord> {
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "repos"))?;
        let path = self.repo_meta_path(uuid);
        if !path.exists() {
            return Err(VecoError::NotFound(format!("repository not found: {uuid}")));
        }
        let mut record: RepoRecord = serde_json::from_slice(&fs::read(&path)?)?;
        if record.pushed_at == pushed_at {
            return Ok(record);
        }
        record.pushed_at = pushed_at;
        write_json_atomic(&path, &record, false)?;
        Ok(record)
    }

    /// Deletes a repository metadata JSON file by UUID.
    pub fn delete_repo_meta(&self, uuid: Uuid) -> Result<()> {
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "repos"))?;
        let path = self.repo_meta_path(uuid);
        if path.exists() {
            fs::remove_file(path)?;
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Trash
    // -------------------------------------------------------------------------

    fn trash_meta_path(&self, id: &str) -> PathBuf {
        self.trash_dir().join(format!("{id}.json"))
    }

    /// Saves a trash entry metadata record.
    pub fn insert_trash(&self, entry: &TrashEntry) -> Result<()> {
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "trash"))?;
        write_json_atomic(&self.trash_meta_path(&entry.id), entry, false)
    }

    /// Lists all trash entries sorted newest-first.
    pub fn list_trash(&self) -> Result<Vec<TrashEntry>> {
        let _lock = FileLock::shared(&lock_file(&self.state_dir, "trash"))?;
        let dir = self.trash_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut entries = Vec::new();
        for item in fs::read_dir(&dir)? {
            let item = item?;
            let path = item.path();
            if path.extension().and_then(|s| s.to_str()) == Some("json") {
                let rec: TrashEntry = serde_json::from_slice(&fs::read(&path)?)?;
                entries.push(rec);
            }
        }
        entries.sort_by_key(|a| std::cmp::Reverse(a.deleted_at));
        Ok(entries)
    }

    /// Looks up a trash entry by exact ID, UUID string, or unique prefix.
    pub fn find_trash(&self, query: &str) -> Result<Option<TrashEntry>> {
        let entries = self.list_trash()?;
        if let Some(exact) = entries
            .iter()
            .find(|e| e.id == query || e.repo.uuid.to_string() == query)
        {
            return Ok(Some(exact.clone()));
        }
        let matches: Vec<_> = entries
            .into_iter()
            .filter(|e| e.id.starts_with(query))
            .collect();
        if matches.len() == 1 {
            Ok(matches.into_iter().next())
        } else if matches.len() > 1 {
            Err(VecoError::Conflict(format!(
                "ambiguous trash identifier: {query}"
            )))
        } else {
            Ok(None)
        }
    }

    /// Removes a trash entry metadata file.
    pub fn delete_trash_meta(&self, id: &str) -> Result<()> {
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "trash"))?;
        let path = self.trash_meta_path(id);
        if path.exists() {
            fs::remove_file(path)?;
        }
        Ok(())
    }

    fn lfs_locks_path(&self) -> PathBuf {
        self.state_dir.join("lfs_locks.json")
    }

    /// Lists active Git LFS locks for a repository.
    pub fn list_lfs_locks(&self, repo_uuid: Uuid) -> Result<Vec<LfsLockRecord>> {
        let _lock = FileLock::shared(&lock_file(&self.state_dir, "lfs_locks"))?;
        let map: BTreeMap<Uuid, Vec<LfsLockRecord>> = read_json_or_default(&self.lfs_locks_path())?;
        Ok(map.get(&repo_uuid).cloned().unwrap_or_default())
    }

    /// Creates a Git LFS lock on `path` for `owner`; returns `Ok((lock, false))` if already locked.
    pub fn create_lfs_lock(
        &self,
        repo_uuid: Uuid,
        path: &str,
        owner: &str,
    ) -> Result<(LfsLockRecord, bool)> {
        let trimmed = path.trim();
        let clean = trimmed.trim_start_matches('/').to_string();
        if clean.is_empty()
            || clean.ends_with('/')
            || clean.contains('\0')
            || clean.contains('\\')
            || clean
                .split('/')
                .any(|s| s.is_empty() || s == "." || s == "..")
        {
            return Err(VecoError::InvalidInput("invalid LFS lock path".into()));
        }
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "lfs_locks"))?;
        let mut map: BTreeMap<Uuid, Vec<LfsLockRecord>> =
            read_json_or_default(&self.lfs_locks_path())?;
        let entry = map.entry(repo_uuid).or_default();
        if let Some(existing) = entry.iter().find(|l| l.path == clean) {
            return Ok((existing.clone(), false));
        }
        let rec = LfsLockRecord {
            id: Uuid::new_v4().simple().to_string(),
            path: clean,
            owner: owner.to_ascii_lowercase(),
            locked_at: Utc::now(),
        };
        entry.push(rec.clone());
        write_json_atomic(&self.lfs_locks_path(), &map, false)?;
        Ok((rec, true))
    }

    /// Removes a Git LFS lock by `id`, requiring lock ownership unless `force` is true.
    pub fn delete_lfs_lock(
        &self,
        repo_uuid: Uuid,
        lock_id: &str,
        actor: &str,
        force: bool,
    ) -> Result<LfsLockRecord> {
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "lfs_locks"))?;
        let mut map: BTreeMap<Uuid, Vec<LfsLockRecord>> =
            read_json_or_default(&self.lfs_locks_path())?;
        let Some(locks) = map.get_mut(&repo_uuid) else {
            return Err(VecoError::NotFound(format!(
                "LFS lock not found: {lock_id}"
            )));
        };
        let Some(pos) = locks.iter().position(|l| l.id == lock_id) else {
            return Err(VecoError::NotFound(format!(
                "LFS lock not found: {lock_id}"
            )));
        };
        if !force && !locks[pos].owner.eq_ignore_ascii_case(actor) {
            return Err(VecoError::Forbidden(format!(
                "lock '{}' is owned by '{}' (use force unlock)",
                lock_id, locks[pos].owner
            )));
        }
        let removed = locks.remove(pos);
        if locks.is_empty() {
            map.remove(&repo_uuid);
        }
        write_json_atomic(&self.lfs_locks_path(), &map, false)?;
        Ok(removed)
    }

    /// Removes all Git LFS locks for a permanently purged repository.
    pub fn clear_repo_lfs_locks(&self, repo_uuid: Uuid) -> Result<()> {
        let _lock = FileLock::exclusive(&lock_file(&self.state_dir, "lfs_locks"))?;
        let mut map: BTreeMap<Uuid, Vec<LfsLockRecord>> =
            read_json_or_default(&self.lfs_locks_path())?;
        if map.remove(&repo_uuid).is_some() {
            write_json_atomic(&self.lfs_locks_path(), &map, false)?;
        }
        Ok(())
    }
}

fn enforce_private_radicle_invariant(record: &mut RepoRecord) {
    if record.private && !record.radicle.private_federation {
        record.rid = None;
        record.radicle.published = false;
        record.radicle.rid = None;
        record.radicle.delegates.clear();
        record.radicle.last_sync_at = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;
    use tempfile::tempdir;

    #[test]
    fn enforces_namespace_collisions_across_users_and_orgs() {
        let tmp = tempdir().unwrap();
        let store = StateStore::open(tmp.path()).unwrap();

        store
            .create_user("Alice", None, None, false, false)
            .unwrap();
        assert!(
            store
                .create_user("alice", None, None, false, false)
                .is_err()
        );
        assert!(
            store
                .create_org("ALICE", None, None, OrgVisibility::Public, None)
                .is_err()
        );

        store
            .create_org("Acme", None, None, OrgVisibility::Public, Some("alice"))
            .unwrap();
        assert!(store.create_user("acme", None, None, false, false).is_err());
    }

    #[test]
    fn remove_org_member_is_case_insensitive_and_strips_teams() {
        let tmp = tempdir().unwrap();
        let store = StateStore::open(tmp.path()).unwrap();

        store
            .create_user("alice", None, None, false, false)
            .unwrap();
        store.create_user("bob", None, None, false, false).unwrap();
        store
            .create_org("acme", None, None, OrgVisibility::Public, Some("alice"))
            .unwrap();
        store
            .create_org_team("acme", "robotics", None, TeamPermission::Write)
            .unwrap();
        store.add_team_member("acme", "robotics", "bob").unwrap();

        let org = store.remove_org_member("ACME", "BOB").unwrap();
        assert!(!org.members.iter().any(|m| m.username == "bob"));
        assert!(org.teams[0].members.is_empty());
    }

    #[test]
    fn concurrent_user_creation_is_lock_safe() {
        let tmp = tempdir().unwrap();
        let store = Arc::new(StateStore::open(tmp.path()).unwrap());

        let handles: Vec<_> = (0..12)
            .map(|i| {
                let s = Arc::clone(&store);
                thread::spawn(move || {
                    s.create_user(&format!("user{i}"), None, None, false, false)
                        .unwrap();
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(store.list_users().unwrap().len(), 12);
    }

    #[test]
    fn private_repo_clears_all_radicle_state() {
        let tmp = tempdir().unwrap();
        let store = StateStore::open(tmp.path()).unwrap();
        let now = Utc::now();
        let uuid = Uuid::new_v4();
        let mut rec = RepoRecord {
            uuid,
            path: "alice/secret".into(),
            rid: Some("rad:z3gqcJUoA1n9HaHKufZs5FCSGgv5".into()),
            private: true,
            archived: false,
            is_template: false,
            description: String::new(),
            website: String::new(),
            default_branch: "main".into(),
            topics: Vec::new(),
            stars: Vec::new(),
            watchers: Vec::new(),
            forked_from: None,
            has_wiki: false,
            webhooks: Vec::new(),
            mirrors: Vec::new(),
            radicle: RadicleRepoConfig {
                published: true,
                rid: Some("rad:z3gqcJUoA1n9HaHKufZs5FCSGgv5".into()),
                delegates: vec!["did:key:z6Mktest".into()],
                last_sync_at: Some(now),
                private_federation: false,
            },
            ci_statuses: Vec::new(),
            release_links: Vec::new(),
            release_meta: BTreeMap::new(),
            deployments: Vec::new(),
            labels: Vec::new(),
            milestones: Vec::new(),
            primary_language: None,
            primary_language_color: None,
            primary_language_oid: None,
            pushed_at: None,
            created_at: now,
            updated_at: now,
        };
        let saved = store.insert_repo(rec.clone()).unwrap();
        assert!(!saved.radicle.published);
        assert!(saved.radicle.rid.is_none());
        assert!(saved.rid.is_none());
        assert!(saved.radicle.delegates.is_empty());

        rec.uuid = Uuid::new_v4();
        rec.path = "alice/public-then-private".into();
        rec.private = false;
        let pub_saved = store.insert_repo(rec).unwrap();
        assert!(pub_saved.radicle.published);

        let now_priv = store
            .update_repo(pub_saved.uuid, |r| {
                r.private = true;
                Ok(())
            })
            .unwrap();
        assert!(now_priv.private);
        assert!(!now_priv.radicle.published);
        assert!(now_priv.radicle.rid.is_none());
        assert!(now_priv.rid.is_none());
        assert!(now_priv.radicle.delegates.is_empty());
    }
}
