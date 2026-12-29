//! CLI subcommands for personal workspace, social coding, snippets, advanced patch review, repository intelligence, and ecosystem traceability.

use chrono::Utc;
use clap::{Args, Subcommand};
use serde::Serialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::acl::{AclEngine, AuthzRequest, BranchRequirements, Policy};
use crate::auth::Principal;
use crate::cli::client::{RemoteClient, url_encode};
use crate::cli::git::{SearchArgs, SearchScope};
use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::events::{EventBus, VecoEvent};
use crate::git::merge::MergeStrategy;
use crate::git::read::{open_gix, resolve_commit_oid};
use crate::git::write::CommitAuthor;
use crate::integrations::{
    BankIntegration, CastIntegration, GateIntegration, radicle_availability, trace_commit,
};
use crate::intel::{
    SymbolSearchOptions, compare_releases, dependency_graph, file_evolution, linked_references,
    repo_health, repo_ownership_and_churn, search_symbols,
};
use crate::path::{NamespacePath, RepoPath};
use crate::radicle::{CobStore, CommentLocation, ReviewVerdict};
use crate::review::{
    MergeQueueEngine, add_pending_comment, apply_suggestion, build_patch_stack,
    changes_since_last_review, discard_pending_comments, inspect_conflicts, list_pending_comments,
    mark_file_reviewed, merge_readiness, patch_timeline, submit_pending_review, suggest_reviewers,
};
use crate::social::{
    CreateCollectionReq, FollowKind, SocialEngine, UpdateCollectionReq, UpdateProfileReq,
};
use crate::store::{DeploymentRecord, RepoRecord, StateStore};
use crate::workspace::{
    ActivityIndexStore, ActivityKind, BulkActionKind, PersonalStateStore, PinnedItem, ResolvedPin,
    SnippetFile, SnippetStore, SnippetVisibility, WatchPreset, WorkspaceEngine,
    build_palette_index, compare_multi_repos, copy_ready_git_commands, execute_bulk_action,
    resolve_permalink,
};

// -----------------------------------------------------------------------------
// Feed & Inbox CLI
// -----------------------------------------------------------------------------

/// Arguments for `veco feed`.
#[derive(Debug, Args)]
pub struct FeedArgs {
    /// Maximum number of feed items to display.
    #[arg(long, default_value_t = 30)]
    pub limit: usize,
    /// Optional repository path or prefix filter.
    #[arg(long)]
    pub repo: Option<String>,
}

/// Unified notification inbox command (`veco inbox`).
#[derive(Debug, Args)]
pub struct InboxCmd {
    /// Inbox subcommand.
    #[command(subcommand)]
    pub action: InboxAction,
}

/// Unified notification inbox actions.
#[derive(Debug, Subcommand)]
pub enum InboxAction {
    /// List inbox notifications filtered by live repository ACLs.
    Ls {
        /// Show only unread notifications.
        #[arg(long)]
        unread: bool,
        /// Optional kind filter (`review_request`, `mention`, `assignment`, `ci_failure`).
        #[arg(long)]
        kind: Option<String>,
        /// Maximum number of items to return.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Mark specific notification IDs or all notifications as read.
    Read {
        /// Notification ID(s) to mark as read.
        #[arg(long = "id")]
        ids: Vec<String>,
        /// Mark all notifications up to the current time as read.
        #[arg(long)]
        all: bool,
    },
    /// Rebuild/reconcile the activity index from push logs, tags, CI statuses, and COBs.
    Reconcile,
}

// -----------------------------------------------------------------------------
// Workspace & Developer Experience CLI
// -----------------------------------------------------------------------------

/// Personal workspace and developer experience command (`veco workspace`).
#[derive(Debug, Args)]
pub struct WorkspaceCmd {
    /// Workspace subcommand.
    #[command(subcommand)]
    pub action: WorkspaceAction,
}

/// Workspace and developer experience actions.
#[derive(Debug, Subcommand)]
pub enum WorkspaceAction {
    /// Show the aggregated personal workspace dashboard.
    #[command(alias = "status")]
    Dashboard,
    /// Show the chronological activity feed across watched repositories.
    Feed(FeedArgs),
    /// Manage the unified notification inbox and activity reconciliation.
    Inbox(InboxCmd),
    /// Show open patches awaiting review and authored by the caller.
    ReviewQueue,
    /// Show aggregated daily contribution heatmap across readable repositories.
    Heatmap {
        /// Lookback window in days.
        #[arg(long, default_value_t = 365)]
        days: u32,
    },
    /// Search code, commits, repositories, issues, or patches.
    Search(crate::cli::git::SearchCmd),
    /// Set the watch notification preset for a repository.
    Watch {
        /// Repository path (`owner/[folder/]repo`).
        repo: String,
        /// Preset (`all`, `releases`, `discussions`, `ignore`).
        preset: String,
    },
    /// Manage pinned repositories and nested folders.
    Pin {
        /// Pin action.
        #[command(subcommand)]
        action: PinAction,
    },
    /// Manage saved search queries.
    SavedSearch {
        /// Saved search action.
        #[command(subcommand)]
        action: SavedSearchAction,
    },
    /// Manage private personal notes.
    Note {
        /// Note action.
        #[command(subcommand)]
        action: NoteAction,
    },
    /// Manage commit-pinned personal bookmarks.
    Bookmark {
        /// Bookmark action.
        #[command(subcommand)]
        action: BookmarkAction,
    },
    /// Generate an immutable commit-pinned permalink URL for a file or line range.
    Permalink {
        /// Repository path.
        repo: String,
        /// Repository-relative file path.
        file: String,
        /// Branch, tag, or commit revision (defaults to repository default branch).
        #[arg(long)]
        rev: Option<String>,
        /// Optional 1-based start line number.
        #[arg(long)]
        start_line: Option<u32>,
        /// Optional 1-based inclusive end line number.
        #[arg(long)]
        end_line: Option<u32>,
    },
    /// Print copy-ready Git and Jujutsu CLI commands for a repository.
    Commands {
        /// Repository path.
        repo: String,
        /// Optional branch or ref name.
        #[arg(long)]
        rev: Option<String>,
        /// Optional patch number for patch fetch snippet.
        #[arg(long)]
        patch: Option<u64>,
    },
    /// Search the ranked global command palette across visible entities.
    Palette {
        /// Optional filter query.
        #[arg(long)]
        query: Option<String>,
        /// Maximum number of results.
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// List accessible template repositories.
    #[command(alias = "templates")]
    Template,
    /// Manage standalone code snippets.
    Snippet(SnippetCmd),
    /// Manage developer profiles, follows, curated collections, discovery, and endorsements.
    Social(SocialCmd),
    /// Repository intelligence, symbol search, release changelog, health, and ecosystem traceability.
    Intel(IntelCmd),
    /// Manage organizations, members, and teams.
    Org(crate::cli::OrgCmd),
    /// Compare metadata, refs, COBs, and CI across multiple repositories.
    Compare {
        /// Repository paths to compare.
        #[arg(required = true)]
        repos: Vec<String>,
    },
    /// Preview (dry-run by default) or apply a bulk action across multiple repositories.
    Bulk {
        /// Bulk action (`archive`, `unarchive`, `add-topic`, `remove-topic`, `set-watch`, `set-template`).
        #[arg(long)]
        action: String,
        /// Optional action value (topic name, watch preset, or `true`/`false` for `set-template`).
        #[arg(long)]
        value: Option<String>,
        /// Apply changes instead of running a dry-run preview.
        #[arg(long)]
        apply: bool,
        /// Target repository paths.
        #[arg(required = true)]
        repos: Vec<String>,
    },
}

/// Pin subcommands (`veco workspace pin`).
#[derive(Debug, Subcommand)]
pub enum PinAction {
    /// Pin a repository by path.
    AddRepo {
        /// Repository path.
        repo: String,
    },
    /// Pin a nested namespace folder.
    AddFolder {
        /// Namespace folder path (`owner/folder`).
        path: String,
    },
    /// List pinned repositories and folders visible to the caller.
    Ls,
    /// Remove a pinned repository (path or UUID) or folder path.
    Rm {
        /// Pinned repository path, repository UUID, or folder path.
        target: String,
    },
}

/// Saved search subcommands (`veco workspace saved-search`).
#[derive(Debug, Subcommand)]
pub enum SavedSearchAction {
    /// Save a reusable search query.
    Add {
        /// Human-readable saved search name.
        name: String,
        /// Search query text or regex.
        query: String,
        /// Optional repository path or prefix filter.
        #[arg(long)]
        repo: Option<String>,
        /// Search commit messages instead of code.
        #[arg(long)]
        commits: bool,
        /// Interpret query as a regular expression.
        #[arg(long)]
        regex: bool,
    },
    /// List saved search queries.
    Ls,
    /// Remove a saved search query by ID.
    Rm {
        /// Saved search ID.
        id: String,
    },
}

/// Private note subcommands (`veco workspace note`).
#[derive(Debug, Subcommand)]
pub enum NoteAction {
    /// Add a private personal note.
    Add {
        /// Note title.
        title: String,
        /// Note markdown body.
        body: String,
        /// Optional repository path to attach the note to.
        #[arg(long)]
        repo: Option<String>,
    },
    /// List private personal notes.
    Ls,
    /// Remove a private personal note by ID.
    Rm {
        /// Note ID.
        id: String,
    },
}

/// Personal bookmark subcommands (`veco workspace bookmark`).
#[derive(Debug, Subcommand)]
pub enum BookmarkAction {
    /// Add a commit-pinned personal bookmark.
    Add {
        /// Repository path.
        repo: String,
        /// Bookmark title.
        title: String,
        /// Branch, tag, or commit revision to pin (defaults to repository default branch).
        #[arg(long)]
        rev: Option<String>,
        /// Optional repository-relative file path.
        #[arg(long)]
        path: Option<String>,
        /// Optional 1-based start line number.
        #[arg(long)]
        start_line: Option<u32>,
        /// Optional 1-based inclusive end line number.
        #[arg(long)]
        end_line: Option<u32>,
    },
    /// List personal bookmarks.
    Ls,
    /// Remove a personal bookmark by ID.
    Rm {
        /// Bookmark ID.
        id: String,
    },
}

// -----------------------------------------------------------------------------
// Social Coding CLI
// -----------------------------------------------------------------------------

/// Social coding, profiles, collections, discovery, and endorsements command (`veco social`).
#[derive(Debug, Args)]
pub struct SocialCmd {
    /// Social subcommand.
    #[command(subcommand)]
    pub action: SocialAction,
}

/// Social coding actions.
#[derive(Debug, Subcommand)]
pub enum SocialAction {
    /// View, edit, or link developer profiles.
    Profile {
        /// Profile action.
        #[command(subcommand)]
        action: SocialProfileAction,
    },
    /// Manage user/organization follows.
    Follow {
        /// Follow action.
        #[command(subcommand)]
        action: SocialFollowAction,
    },
    /// Manage curated repository collections.
    Collection {
        /// Collection action.
        #[command(subcommand)]
        action: CollectionAction,
    },
    /// Discover trending public repositories and topics.
    Trending {
        /// Lookback window in days.
        #[arg(long, default_value_t = 30)]
        days: usize,
        /// Maximum number of repositories and topics to return.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Find related public repositories for a given repository.
    Related {
        /// Target repository path.
        repo: String,
        /// Maximum number of related repositories.
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// Manage advisory contributor endorsements.
    Endorse {
        /// Endorsement action.
        #[command(subcommand)]
        action: SocialEndorseAction,
    },
    /// View advisory-only contributor reputation summary for a repository.
    Reputation {
        /// Repository path.
        repo: String,
    },
}

/// Social profile subcommands (`veco workspace social profile`).
#[derive(Debug, Subcommand)]
pub enum SocialProfileAction {
    /// View a developer profile, timeline, collections, endorsements, and badges.
    #[command(alias = "get", alias = "view")]
    Show {
        /// Target username.
        username: String,
        /// Lookback window in days.
        #[arg(long, default_value_t = 90)]
        days: usize,
    },
    /// Update the acting user's public profile fields.
    #[command(alias = "set")]
    Edit {
        /// Updated markdown bio.
        #[arg(long)]
        bio: Option<String>,
        /// Updated location (empty string clears).
        #[arg(long)]
        location: Option<String>,
        /// Updated website URL (empty string clears).
        #[arg(long)]
        website: Option<String>,
        /// Updated pronouns (empty string clears).
        #[arg(long)]
        pronouns: Option<String>,
        /// Updated status text (empty string clears).
        #[arg(long)]
        status: Option<String>,
    },
    /// Link a Gate/OIDC subject and sync profile metadata on a user record.
    GateLink {
        /// Target username.
        username: String,
        /// Gate/OIDC subject identifier.
        subject: String,
        /// Optional display name to sync.
        #[arg(long)]
        display_name: Option<String>,
        /// Optional email address to sync.
        #[arg(long)]
        email: Option<String>,
        /// Optional avatar URL to sync.
        #[arg(long)]
        avatar: Option<String>,
    },
}

/// Social follow subcommands (`veco workspace social follow`).
#[derive(Debug, Subcommand)]
pub enum SocialFollowAction {
    /// Show followers and following lists for a user.
    #[command(alias = "list")]
    Ls {
        /// Target username.
        username: String,
    },
    /// Follow a user or organization.
    #[command(alias = "create")]
    Add {
        /// Target kind (`user` or `org`).
        kind: String,
        /// Target username or organization name.
        target: String,
    },
    /// Unfollow a user or organization.
    #[command(alias = "delete", alias = "remove")]
    Rm {
        /// Target kind (`user` or `org`).
        kind: String,
        /// Target username or organization name.
        target: String,
    },
}

/// Social endorsement subcommands (`veco workspace social endorse`).
#[derive(Debug, Subcommand)]
pub enum SocialEndorseAction {
    /// List visible contributor endorsements.
    #[command(alias = "list")]
    Ls {
        /// Optional target username filter.
        #[arg(long)]
        user: Option<String>,
        /// Optional repository path filter.
        #[arg(long)]
        repo: Option<String>,
    },
    /// Record an advisory non-privilege endorsement for a contributor.
    #[command(alias = "create")]
    Add {
        /// Target username to endorse.
        user: String,
        /// Optional repository path scoping the endorsement.
        #[arg(long)]
        repo: Option<String>,
        /// Optional short endorsement note.
        #[arg(long)]
        note: Option<String>,
    },
    /// Revoke an endorsement by UUID.
    #[command(alias = "delete", alias = "revoke")]
    Rm {
        /// Endorsement UUID.
        id: Uuid,
    },
}

/// Curated collection subcommands (`veco workspace social collection`).
#[derive(Debug, Subcommand)]
pub enum CollectionAction {
    /// List visible curated collections.
    #[command(alias = "list")]
    Ls {
        /// Optional owner username filter.
        #[arg(long)]
        owner: Option<String>,
    },
    /// Show a single curated collection by UUID or slug.
    #[command(alias = "get", alias = "view")]
    Show {
        /// Collection UUID or slug.
        id: String,
    },
    /// Create a curated repository collection.
    Create {
        /// Human-readable collection title.
        title: String,
        /// Optional URL-safe slug (derived from title when omitted).
        #[arg(long)]
        slug: Option<String>,
        /// Optional collection description.
        #[arg(long, default_value = "")]
        description: String,
        /// Make the collection private to the owner.
        #[arg(long)]
        private: bool,
    },
    /// Update a curated repository collection.
    Edit {
        /// Collection UUID or slug.
        id: String,
        /// Updated title.
        #[arg(long)]
        title: Option<String>,
        /// Updated description.
        #[arg(long)]
        description: Option<String>,
        /// Set collection visibility to private.
        #[arg(long)]
        private: bool,
        /// Set collection visibility to public.
        #[arg(long, conflicts_with = "private")]
        public: bool,
    },
    /// Delete a curated collection by UUID or slug.
    #[command(alias = "delete")]
    Rm {
        /// Collection UUID or slug.
        id: String,
    },
    /// Manage repositories inside a curated collection.
    Repo {
        /// Collection repository action.
        #[command(subcommand)]
        action: CollectionRepoAction,
    },
}

/// Collection repository membership actions.
#[derive(Debug, Subcommand)]
pub enum CollectionRepoAction {
    /// Add a repository to a curated collection.
    Add {
        /// Collection UUID.
        id: Uuid,
        /// Repository path.
        repo: String,
    },
    /// Remove a repository from a curated collection.
    #[command(alias = "delete", alias = "remove")]
    Rm {
        /// Collection UUID.
        id: Uuid,
        /// Repository path or UUID.
        repo: String,
    },
}

// -----------------------------------------------------------------------------
// Snippets CLI
// -----------------------------------------------------------------------------

/// Standalone code snippets (gists) command (`veco workspace snippet`).
#[derive(Debug, Args)]
pub struct SnippetCmd {
    /// Snippet subcommand.
    #[command(subcommand)]
    pub action: SnippetAction,
}

/// Code snippet actions.
#[derive(Debug, Subcommand)]
pub enum SnippetAction {
    /// List visible code snippets.
    #[command(alias = "list")]
    Ls {
        /// Optional owner username filter.
        #[arg(long)]
        owner: Option<String>,
    },
    /// View a code snippet by UUID.
    #[command(alias = "get", alias = "view")]
    Show {
        /// Snippet UUID.
        id: Uuid,
    },
    /// Create a new standalone code snippet.
    Create {
        /// Snippet title.
        title: String,
        /// Files to include (`-` for standard input).
        #[arg(required_unless_present = "content")]
        files: Vec<std::path::PathBuf>,
        /// Filename inside the snippet for `--content` or standard input.
        #[arg(long, default_value = "snippet.txt")]
        file: String,
        /// File text content.
        #[arg(long, conflicts_with = "files")]
        content: Option<String>,
        /// Mark the snippet private to its owner.
        #[arg(long)]
        private: bool,
    },
    /// Edit a standalone code snippet.
    Edit {
        /// Snippet UUID.
        id: Uuid,
        /// Optional updated title.
        #[arg(long)]
        title: Option<String>,
        /// Optional updated description.
        #[arg(long)]
        description: Option<String>,
        /// Optional replacement filename.
        #[arg(long)]
        file: Option<String>,
        /// Optional replacement content.
        #[arg(long)]
        content: Option<String>,
    },
    /// Delete a code snippet by UUID.
    #[command(alias = "delete")]
    Rm {
        /// Snippet UUID.
        id: Uuid,
    },
}

// -----------------------------------------------------------------------------
// Advanced Patch Review CLI (Phase 3)
// -----------------------------------------------------------------------------

/// Advanced patch review, patch stacks, inline suggestions, conflicts, and merge queue command (`veco review`).
#[derive(Debug, Args)]
pub struct ReviewCmd {
    /// Review subcommand.
    #[command(subcommand)]
    pub action: ReviewAction,
}

/// Advanced patch review actions.
#[derive(Debug, Subcommand)]
pub enum ReviewAction {
    /// Inspect the topological dependency graph of a patch stack.
    Stack {
        /// Repository path.
        repo: String,
        /// Optional anchor patch number or COB OID.
        #[arg(long)]
        id: Option<String>,
    },
    /// Show incremental changes since last review and per-file review markers.
    Changes {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
    },
    /// Mark or unmark a file as reviewed at the current patch head blob OID.
    ReviewFile {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Repository-relative file path.
        file: String,
        /// Clear the reviewed marker instead of setting it.
        #[arg(long)]
        unmark: bool,
    },
    /// Queue a draft comment into the user's pending batch review for a patch.
    PendingAdd {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Comment markdown body.
        body: String,
        /// Optional file path for an inline comment or suggestion.
        #[arg(long)]
        file: Option<String>,
        /// Optional 1-based start line number.
        #[arg(long)]
        line: Option<u32>,
        /// Optional 1-based inclusive end line number.
        #[arg(long)]
        end_line: Option<u32>,
        /// Optional suggested replacement code block.
        #[arg(long)]
        suggestion: Option<String>,
    },
    /// List queued draft comments in the user's pending batch review for a patch.
    PendingLs {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
    },
    /// Atomically submit all pending draft comments along with a review verdict.
    PendingSubmit {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Review verdict (`accept`, `reject`, `comment`).
        #[arg(long)]
        verdict: String,
        /// Optional review summary text.
        #[arg(long)]
        summary: Option<String>,
    },
    /// Discard all queued draft comments for a patch.
    PendingDiscard {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
    },
    /// Apply an inline review code suggestion directly onto the patch head branch.
    ApplySuggestion {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Comment OID or unique prefix carrying the suggestion.
        comment_id: String,
    },
    /// Suggest reviewers ranked by commit history on files modified by a patch.
    SuggestReviewers {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
    },
    /// Display the unified chronological timeline for a patch.
    Timeline {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
    },
    /// Evaluate the live ACL-backed merge readiness checklist for a patch.
    Readiness {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
    },
    /// Inspect worktree-free per-file merge conflicts for a patch.
    Conflicts {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
    },
    /// Add or remove requested reviewers on a patch.
    RequestReviewers {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Reviewer username(s) to request.
        #[arg(long = "add")]
        add: Vec<String>,
        /// Reviewer username(s) to remove.
        #[arg(long = "remove")]
        remove: Vec<String>,
    },
    /// Resolve or reopen an inline comment thread on a patch.
    ResolveThread {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Comment ID to resolve or reopen.
        comment_id: String,
        /// Reopen the thread instead of resolving it.
        #[arg(long)]
        reopen: bool,
    },
    /// Enable or disable opt-in auto-merge on a patch.
    AutoMerge {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Disable auto-merge instead of enabling it.
        #[arg(long)]
        disable: bool,
        /// Merge strategy (`merge`, `squash`, `rebase`).
        #[arg(long, default_value = "merge")]
        strategy: String,
    },
    /// Enqueue a ready patch onto the merge queue.
    QueueAdd {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Merge strategy (`merge`, `squash`, `rebase`).
        #[arg(long, default_value = "merge")]
        strategy: String,
    },
    /// Re-validate live invariants and process a queued patch merge.
    QueueProcess {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
    },
    /// Remove a patch from the merge queue.
    QueueRemove {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
    },
}

// -----------------------------------------------------------------------------
// Repository Intelligence & Ecosystem Traceability CLI (Phases 4 & 5)
// -----------------------------------------------------------------------------

/// Repository intelligence and ecosystem traceability command (`veco intel`).
#[derive(Debug, Args)]
pub struct IntelCmd {
    /// Intelligence subcommand.
    #[command(subcommand)]
    pub action: IntelAction,
}

/// Repository intelligence and traceability actions.
#[derive(Debug, Subcommand)]
pub enum IntelAction {
    /// Follow a file's history across renames with per-commit churn stats.
    Evolution {
        /// Repository path.
        repo: String,
        /// Repository-relative file path.
        path: String,
        /// Optional starting revision (defaults to `HEAD`).
        #[arg(long)]
        rev: Option<String>,
        /// Maximum number of commits to inspect.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Compute CODEOWNERS rules, directory ownership, heatmap, churn, and file hotspots.
    Ownership {
        /// Repository path.
        repo: String,
        /// Optional starting revision (defaults to `HEAD`).
        #[arg(long)]
        rev: Option<String>,
        /// Maximum number of hotspots to return.
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// Build an ACL-filtered cross-repository dependency graph from manifests.
    Deps {
        /// Optional single repository filter.
        #[arg(long)]
        repo: Option<String>,
    },
    /// Extract ACL-resolved intra-repo and cross-repo issue, patch, and commit references.
    References {
        /// Repository path.
        repo: String,
    },
    /// Search source symbols across one or all ACL-visible repositories.
    Symbols {
        /// Case-insensitive symbol query.
        query: String,
        /// Optional single repository filter.
        #[arg(long)]
        repo: Option<String>,
        /// Optional symbol kind filter (`fn`, `struct`, `enum`, `trait`, `class`, etc.).
        #[arg(long)]
        kind: Option<String>,
        /// Maximum number of symbol matches to return.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Compare two refs and generate a grouped release changelog with linked COBs.
    Changelog {
        /// Repository path.
        repo: String,
        /// Base revision or tag.
        from_ref: String,
        /// Target revision or tag.
        to_ref: String,
    },
    /// Compute repository hygiene, activity, review, build health, and composite score.
    Health {
        /// Repository path.
        repo: String,
        /// Optional revision (defaults to `HEAD`).
        #[arg(long)]
        rev: Option<String>,
    },
    /// Trace a commit end-to-end across Git, Cast CI, Bank artifacts, deployments, and Radicle.
    Trace {
        /// Repository path.
        repo: String,
        /// Optional revision or commit SHA (defaults to `HEAD`).
        #[arg(long)]
        rev: Option<String>,
    },
    /// Manage deployment records for a repository.
    Deployment {
        /// Deployment action.
        #[command(subcommand)]
        action: IntelDeploymentAction,
    },
    /// Discover published artifacts for a commit or tag from manual links and Bank.
    Artifacts {
        /// Repository path.
        repo: String,
        /// Optional revision or commit SHA (defaults to `HEAD`).
        #[arg(long)]
        rev: Option<String>,
        /// Optional release tag filter.
        #[arg(long)]
        tag: Option<String>,
    },
    /// Inspect Radicle replication and peer/seed availability for a repository.
    RadAvailability {
        /// Repository path.
        repo: String,
    },
}

/// Deployment record subcommands (`veco workspace intel deployment`).
#[derive(Debug, Subcommand)]
pub enum IntelDeploymentAction {
    /// List recorded deployments for a repository.
    #[command(alias = "list")]
    Ls {
        /// Repository path.
        repo: String,
        /// Optional revision or commit SHA filter.
        #[arg(long)]
        rev: Option<String>,
    },
    /// Record a deployment event for a repository commit.
    Record {
        /// Repository path.
        repo: String,
        /// Target environment name (e.g. `production`, `staging`).
        env: String,
        /// Deployed commit SHA.
        commit: String,
        /// Deployment status (`pending`, `in_progress`, `success`, `failure`, `rolled_back`).
        #[arg(long, default_value = "success")]
        status: String,
        /// Optional deployment URL.
        #[arg(long = "deploy-url", value_name = "URL")]
        deploy_url: Option<String>,
    },
}

// -----------------------------------------------------------------------------
// Local Handlers
// -----------------------------------------------------------------------------

/// Handles `veco dashboard`.
pub fn handle_dashboard(
    cfg: &VecoConfig,
    store: &StateStore,
    actor: &str,
    json: bool,
) -> Result<()> {
    let principal = resolve_actor_principal(store, actor)?;
    let dash = WorkspaceEngine::dashboard(cfg, store, &principal)?;
    if json {
        return emit_json(&dash);
    }
    println!(
        "dashboard: unread={} awaiting_review={} authored={} pins={} saved_searches={} feed={}",
        dash.inbox.unread_count,
        dash.review_queue.awaiting_my_review.len(),
        dash.review_queue.authored_by_me.len(),
        dash.pinned.len(),
        dash.saved_searches.len(),
        dash.feed.len()
    );
    if !dash.pinned.is_empty() {
        println!("\npinned:");
        for pin in &dash.pinned {
            match pin {
                ResolvedPin::Repo {
                    repo_path,
                    private,
                    description,
                    ..
                } => {
                    println!(
                        "  [repo]   {:<32} private={:<5} {}",
                        repo_path, private, description
                    );
                }
                ResolvedPin::Folder {
                    path,
                    visible_repo_count,
                    ..
                } => {
                    println!("  [folder] {:<32} repos={visible_repo_count}", path);
                }
            }
        }
    }
    if !dash.inbox.items.is_empty() {
        println!("\ninbox:");
        for item in dash.inbox.items.iter().take(10) {
            let state = if item.read { "read" } else { "UNREAD" };
            println!(
                "  [{:<6}] {:<14} {:<24} {}",
                state,
                item.item.kind.as_str(),
                item.item.repo_path,
                item.item.title
            );
        }
    }
    if !dash.review_queue.awaiting_my_review.is_empty() {
        println!("\nawaiting review:");
        for item in dash.review_queue.awaiting_my_review.iter().take(10) {
            println!(
                "  {} !{} [{}] {} (approvals={})",
                item.repo_path,
                item.number,
                if item.explicitly_requested {
                    "requested"
                } else {
                    "watching"
                },
                item.title,
                item.approvals
            );
        }
    }
    if !dash.feed.is_empty() {
        println!("\nrecent feed:");
        for item in dash.feed.iter().take(10) {
            println!(
                "  {}  {:<12}  {:<24}  {:<14}  {}",
                item.created_at.to_rfc3339(),
                item.kind.as_str(),
                item.repo_path,
                item.actor,
                item.title
            );
        }
    }
    Ok(())
}

/// Handles `veco feed`.
pub fn handle_feed(
    args: FeedArgs,
    cfg: &VecoConfig,
    store: &StateStore,
    actor: &str,
    json: bool,
) -> Result<()> {
    let principal = resolve_actor_principal(store, actor)?;
    let items = WorkspaceEngine::feed(cfg, store, &principal, args.limit, args.repo.as_deref())?;
    if json {
        return emit_json(&items);
    }
    for item in items {
        println!(
            "{}  {:<12}  {:<24}  {:<14}  {}",
            item.created_at.to_rfc3339(),
            item.kind.as_str(),
            item.repo_path,
            item.actor,
            item.title
        );
    }
    Ok(())
}

/// Handles `veco inbox ...`.
pub fn handle_inbox(
    cmd: InboxCmd,
    cfg: &VecoConfig,
    store: &StateStore,
    actor: &str,
    json: bool,
) -> Result<()> {
    let principal = resolve_actor_principal(store, actor)?;
    match cmd.action {
        InboxAction::Ls {
            unread,
            kind,
            limit,
        } => {
            let parsed_kind = kind.as_deref().map(ActivityKind::parse).transpose()?;
            let res = WorkspaceEngine::inbox(cfg, store, &principal, unread, parsed_kind, limit)?;
            if json {
                return emit_json(&res);
            }
            println!("unread={} total={}", res.unread_count, res.total);
            for entry in res.items {
                let marker = if entry.read { "read" } else { "UNREAD" };
                println!(
                    "[{:<6}] {}  {:<14}  {:<24}  {}  {}",
                    marker,
                    entry.item.id,
                    entry.item.kind.as_str(),
                    entry.item.repo_path,
                    entry.item.actor,
                    entry.item.title
                );
            }
            Ok(())
        }
        InboxAction::Read { ids, all } => {
            let username = require_username(&principal)?;
            let flat_ids = expand_csv_list(ids);
            if !all && flat_ids.is_empty() {
                return Err(VecoError::InvalidInput(
                    "specify at least one --id or pass --all".into(),
                ));
            }
            let ids_opt = if flat_ids.is_empty() {
                None
            } else {
                Some(flat_ids)
            };
            let state = WorkspaceEngine::mark_inbox_read(store, username, ids_opt, all)?;
            if json {
                return emit_json(&state);
            }
            println!(
                "updated inbox read state (read_ids={}, read_all_before={:?})",
                state.read_ids.len(),
                state.read_all_before
            );
            Ok(())
        }
        InboxAction::Reconcile => {
            let indexed = ActivityIndexStore::reconcile(cfg, store)?;
            if json {
                return emit_json(&json!({ "reconciled": indexed }));
            }
            println!("reconciled workspace activity index ({indexed} items processed)");
            Ok(())
        }
    }
}

/// Handles `veco workspace ...`.
pub async fn handle_workspace(
    cmd: WorkspaceCmd,
    cfg: &VecoConfig,
    store: &StateStore,
    bus: &EventBus,
    actor: &str,
    json: bool,
) -> Result<()> {
    let principal = resolve_actor_principal(store, actor)?;
    match cmd.action {
        WorkspaceAction::Dashboard => handle_dashboard(cfg, store, actor, json),
        WorkspaceAction::Feed(args) => handle_feed(args, cfg, store, actor, json),
        WorkspaceAction::Inbox(inbox_cmd) => handle_inbox(inbox_cmd, cfg, store, actor, json),
        WorkspaceAction::ReviewQueue => {
            let rq = WorkspaceEngine::review_queue(cfg, store, &principal)?;
            if json {
                return emit_json(&rq);
            }
            println!(
                "awaiting_review={} authored={}",
                rq.awaiting_my_review.len(),
                rq.authored_by_me.len()
            );
            for item in &rq.awaiting_my_review {
                println!(
                    "  [review]   {} !{} {} (approvals={})",
                    item.repo_path, item.number, item.title, item.approvals
                );
            }
            for item in &rq.authored_by_me {
                println!(
                    "  [authored] {} !{} {} (approvals={})",
                    item.repo_path, item.number, item.title, item.approvals
                );
            }
            Ok(())
        }
        WorkspaceAction::Heatmap { days } => {
            let visible = WorkspaceEngine::visible_repos_map(cfg, store, &principal)?;
            let mut dailies = Vec::new();
            for rec in visible.values() {
                if let Ok(rp) = RepoPath::parse(&rec.path) {
                    let bare = rp.bare_disk_path(&cfg.repos_dir);
                    if bare.exists()
                        && let Ok(pulse) = crate::git::read::build_repo_pulse(&bare, None, days)
                    {
                        dailies.push(pulse.daily);
                    }
                }
            }
            let hm = crate::git::read::aggregate_activity_heatmap(
                principal.username().map(ToOwned::to_owned),
                days,
                &dailies,
            );
            if json {
                return emit_json(&hm);
            }
            println!(
                "heatmap: total={} days={} repos={} streak={}",
                hm.total_commits, hm.days, hm.repo_count, hm.current_streak
            );
            Ok(())
        }
        WorkspaceAction::Search(cmd) => {
            let args = match (cmd.scope, cmd.args) {
                (Some(SearchScope::Code(args)), _) | (None, Some(args)) => args,
                (Some(SearchScope::Commits(args)), _) => SearchArgs {
                    commits: true,
                    ..args
                },
                _ => return Err(crate::cli::radicle::needs_server()),
            };
            crate::cli::git::handle_search(args, cfg, store, json)
        }
        WorkspaceAction::Snippet(snippet_cmd) => handle_snippet(snippet_cmd, store, actor, json),
        WorkspaceAction::Social(social_cmd) => handle_social(social_cmd, cfg, store, actor, json),
        WorkspaceAction::Intel(intel_cmd) => handle_intel(intel_cmd, cfg, store, actor, json).await,
        WorkspaceAction::Org(org_cmd) => crate::cli::handle_org(org_cmd, store, json),
        WorkspaceAction::Watch { repo, preset } => {
            let username = require_username(&principal)?;
            let rec = resolve_repo_record(store, &repo)?;
            let parsed = WatchPreset::parse_simple(&preset)?;
            let updated = WorkspaceEngine::set_watch_preset(store, username, rec.uuid, parsed)?;
            if json {
                return emit_json(&json!({
                    "repo": rec.path,
                    "repo_uuid": rec.uuid,
                    "preset": updated,
                }));
            }
            println!("set watch preset for {} -> {preset}", rec.path);
            Ok(())
        }
        WorkspaceAction::Pin { action } => match action {
            PinAction::AddRepo { repo } => {
                let username = require_username(&principal)?;
                let rec = resolve_repo_record(store, &repo)?;
                let pins = WorkspaceEngine::add_pin(
                    store,
                    username,
                    PinnedItem::Repo {
                        repo_uuid: rec.uuid,
                        pinned_at: Utc::now(),
                    },
                )?;
                if json {
                    return emit_json(&pins);
                }
                println!("pinned repo {} ({} total pins)", rec.path, pins.len());
                Ok(())
            }
            PinAction::AddFolder { path } => {
                let username = require_username(&principal)?;
                let ns = NamespacePath::parse(&path)?;
                let pins = WorkspaceEngine::add_pin(
                    store,
                    username,
                    PinnedItem::Folder {
                        path: ns.canonical(),
                        pinned_at: Utc::now(),
                    },
                )?;
                if json {
                    return emit_json(&pins);
                }
                println!(
                    "pinned folder {} ({} total pins)",
                    ns.canonical(),
                    pins.len()
                );
                Ok(())
            }
            PinAction::Ls => {
                let username = require_username(&principal)?;
                let visible = WorkspaceEngine::visible_repos_map(cfg, store, &principal)?;
                let personal = PersonalStateStore::load(store, username)?;
                let user_lower = username.to_ascii_lowercase();
                let mut resolved = Vec::new();
                for pin in &personal.pins {
                    match pin {
                        PinnedItem::Repo {
                            repo_uuid,
                            pinned_at,
                        } => {
                            if let Some(repo) = visible.get(repo_uuid) {
                                resolved.push(ResolvedPin::Repo {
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
                                if count > 0
                                    || principal.is_admin()
                                    || ns.owner().to_lower() == user_lower
                                {
                                    resolved.push(ResolvedPin::Folder {
                                        path: ns.canonical(),
                                        visible_repo_count: count,
                                        pinned_at: *pinned_at,
                                    });
                                }
                            }
                        }
                    }
                }
                if json {
                    return emit_json(&resolved);
                }
                for pin in resolved {
                    match pin {
                        ResolvedPin::Repo {
                            repo_uuid,
                            repo_path,
                            private,
                            ..
                        } => {
                            println!(
                                "repo    {:<32} private={:<5} {}",
                                repo_path, private, repo_uuid
                            );
                        }
                        ResolvedPin::Folder {
                            path,
                            visible_repo_count,
                            ..
                        } => {
                            println!("folder  {:<32} repos={visible_repo_count}", path);
                        }
                    }
                }
                Ok(())
            }
            PinAction::Rm { target } => {
                let username = require_username(&principal)?;
                let resolved_target = if Uuid::parse_str(target.trim()).is_ok() {
                    target.trim().to_string()
                } else if let Ok(rp) = RepoPath::parse(&target)
                    && let Ok(Some(rec)) = store.get_repo_by_path(&rp.parent_repo())
                {
                    rec.uuid.to_string()
                } else {
                    target.trim().to_string()
                };
                let pins = WorkspaceEngine::remove_pin(store, username, &resolved_target)?;
                if json {
                    return emit_json(&pins);
                }
                println!("removed pin {target} ({} remaining)", pins.len());
                Ok(())
            }
        },
        WorkspaceAction::SavedSearch { action } => match action {
            SavedSearchAction::Add {
                name,
                query,
                repo,
                commits,
                regex,
            } => {
                let username = require_username(&principal)?;
                let saved = WorkspaceEngine::add_saved_search(
                    store, username, name, query, repo, commits, regex,
                )?;
                if json {
                    return emit_json(&saved);
                }
                println!(
                    "saved search {} ({}): {}",
                    saved.name, saved.id, saved.query
                );
                Ok(())
            }
            SavedSearchAction::Ls => {
                let username = require_username(&principal)?;
                let list = PersonalStateStore::load(store, username)?.saved_searches;
                if json {
                    return emit_json(&list);
                }
                for item in list {
                    println!(
                        "{}  {:<20}  q={:?}  repo={}  commits={}  regex={}",
                        item.id,
                        item.name,
                        item.query,
                        item.repo_filter.as_deref().unwrap_or("*"),
                        item.commits,
                        item.regex
                    );
                }
                Ok(())
            }
            SavedSearchAction::Rm { id } => {
                let username = require_username(&principal)?;
                let removed = WorkspaceEngine::remove_saved_search(store, username, &id)?;
                if json {
                    return emit_json(&removed);
                }
                println!("removed saved search {} ({})", removed.name, removed.id);
                Ok(())
            }
        },
        WorkspaceAction::Note { action } => match action {
            NoteAction::Add { title, body, repo } => {
                let username = require_username(&principal)?;
                let repo_uuid = match repo {
                    Some(ref r) => Some(resolve_repo_record(store, r)?.uuid),
                    None => None,
                };
                let note = WorkspaceEngine::upsert_note(
                    store, username, None, title, body, repo_uuid, None, None,
                )?;
                if json {
                    return emit_json(&note);
                }
                println!("created note {} ({})", note.title, note.id);
                Ok(())
            }
            NoteAction::Ls => {
                let username = require_username(&principal)?;
                let notes = PersonalStateStore::load(store, username)?.notes;
                if json {
                    return emit_json(&notes);
                }
                for n in notes {
                    println!(
                        "{}  {:<24}  updated={}",
                        n.id,
                        n.title,
                        n.updated_at.to_rfc3339()
                    );
                }
                Ok(())
            }
            NoteAction::Rm { id } => {
                let username = require_username(&principal)?;
                let removed = WorkspaceEngine::delete_note(store, username, &id)?;
                if json {
                    return emit_json(&removed);
                }
                println!("removed note {} ({})", removed.title, removed.id);
                Ok(())
            }
        },
        WorkspaceAction::Bookmark { action } => match action {
            BookmarkAction::Add {
                repo,
                title,
                rev,
                path,
                start_line,
                end_line,
            } => {
                let username = require_username(&principal)?;
                let rp = RepoPath::parse(&repo)?.parent_repo();
                let rec = resolve_repo_record(store, &repo)?;
                let bare = rp.bare_disk_path(&cfg.repos_dir);
                let gix_repo = open_gix(&bare)?;
                let ref_label = rev
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&rec.default_branch);
                let commit_oid = resolve_commit_oid(&gix_repo, Some(ref_label))?
                    .ok_or_else(|| VecoError::NotFound(format!("revision not found: {ref_label}")))?
                    .to_string();
                let bm = WorkspaceEngine::add_bookmark(
                    store,
                    username,
                    title,
                    rec.uuid,
                    commit_oid,
                    Some(ref_label.to_string()),
                    path,
                    start_line,
                    end_line,
                )?;
                if json {
                    return emit_json(&bm);
                }
                println!(
                    "created bookmark {} ({}) -> {}",
                    bm.title,
                    bm.id,
                    short_sha(&bm.commit_oid)
                );
                Ok(())
            }
            BookmarkAction::Ls => {
                let username = require_username(&principal)?;
                let list = PersonalStateStore::load(store, username)?.bookmarks;
                if json {
                    return emit_json(&list);
                }
                for bm in list {
                    let loc = bm.file_path.as_deref().unwrap_or("");
                    println!(
                        "{}  {:<22}  {}  {}",
                        bm.id,
                        bm.title,
                        short_sha(&bm.commit_oid),
                        loc
                    );
                }
                Ok(())
            }
            BookmarkAction::Rm { id } => {
                let username = require_username(&principal)?;
                let removed = WorkspaceEngine::delete_bookmark(store, username, &id)?;
                if json {
                    return emit_json(&removed);
                }
                println!("removed bookmark {} ({})", removed.title, removed.id);
                Ok(())
            }
        },
        WorkspaceAction::Permalink {
            repo,
            file,
            rev,
            start_line,
            end_line,
        } => {
            let rp = RepoPath::parse(&repo)?;
            let link = resolve_permalink(
                cfg,
                store,
                &principal,
                &rp,
                rev.as_deref(),
                &file,
                start_line,
                end_line,
            )?;
            if json {
                return emit_json(&link);
            }
            println!("{}", link.url);
            Ok(())
        }
        WorkspaceAction::Commands { repo, rev, patch } => {
            let rp = RepoPath::parse(&repo)?.parent_repo();
            let cmds = copy_ready_git_commands(cfg, &rp.canonical(), rev.as_deref(), patch);
            if json {
                return emit_json(&cmds);
            }
            println!("ssh_clone:       {}", cmds.ssh_clone);
            println!("http_clone:      {}", cmds.http_clone);
            println!("checkout_branch: {}", cmds.checkout_branch);
            println!("fetch_patch:     {}", cmds.fetch_patch);
            println!("jj_git_clone:    {}", cmds.jj_git_clone);
            println!("jj_track_branch: {}", cmds.jj_track_branch);
            Ok(())
        }
        WorkspaceAction::Palette { query, limit } => {
            let entries = build_palette_index(
                cfg,
                store,
                &principal,
                query.as_deref().unwrap_or(""),
                limit,
            )?;
            if json {
                return emit_json(&entries);
            }
            for e in entries {
                println!(
                    "{:<12} score={:<4} {:<32} {}",
                    e.kind, e.score, e.label, e.description
                );
            }
            Ok(())
        }
        WorkspaceAction::Template => {
            let visible = WorkspaceEngine::visible_repos_map(cfg, store, &principal)?;
            let mut templates: Vec<RepoRecord> =
                visible.into_values().filter(|r| r.is_template).collect();
            templates.sort_by(|a, b| a.path.cmp(&b.path));
            if json {
                return emit_json(&templates);
            }
            for r in templates {
                println!("{:<32} private={:<5} {}", r.path, r.private, r.description);
            }
            Ok(())
        }
        WorkspaceAction::Compare { repos } => {
            let rows = compare_multi_repos(cfg, store, &principal, &repos)?;
            if json {
                return emit_json(&rows);
            }
            for row in rows {
                println!(
                    "{:<28} branch={:<10} head={} tags={} issues={} patches={} ci={}",
                    row.repo_path,
                    row.default_branch,
                    row.head_oid.as_deref().map(short_sha).unwrap_or("-"),
                    row.tag_count,
                    row.open_issues,
                    row.open_patches,
                    row.latest_ci_state.as_deref().unwrap_or("-")
                );
            }
            Ok(())
        }
        WorkspaceAction::Bulk {
            action,
            value,
            apply,
            repos,
        } => {
            let bulk_kind = parse_bulk_action(&action, value.as_deref())?;
            let report =
                execute_bulk_action(cfg, store, bus, &principal, &repos, &bulk_kind, !apply)?;
            if json {
                return emit_json(&report);
            }
            println!(
                "bulk action (dry_run={}): {} repositories",
                report.dry_run,
                report.results.len()
            );
            for item in report.results {
                println!(
                    "  {:<28} allowed={:<5} applied={:<5} {}",
                    item.repo_path, item.allowed, item.applied, item.reason
                );
            }
            Ok(())
        }
    }
}

/// Handles `veco social ...`.
pub fn handle_social(
    cmd: SocialCmd,
    cfg: &VecoConfig,
    store: &StateStore,
    actor: &str,
    json: bool,
) -> Result<()> {
    let principal = resolve_actor_principal(store, actor)?;
    match cmd.action {
        SocialAction::Profile { action } => match action {
            SocialProfileAction::Show { username, days } => {
                let prof =
                    SocialEngine::developer_profile(cfg, store, &principal, &username, days)?;
                if json {
                    return emit_json(&prof);
                }
                println!("{} ({})", prof.user.username, prof.user.display_name);
                if !prof.user.bio.is_empty() {
                    println!("bio:        {}", prof.user.bio);
                }
                if let Some(ref loc) = prof.user.location {
                    println!("location:   {loc}");
                }
                if let Some(ref web) = prof.user.website {
                    println!("website:    {web}");
                }
                if let Some(ref st) = prof.user.status_text {
                    println!("status:     {st}");
                }
                println!(
                    "social:     followers={} following={} collections={} endorsements={}",
                    prof.followers_count,
                    prof.following_count,
                    prof.collections.len(),
                    prof.endorsements.len()
                );
                println!(
                    "activity:   commits={} issues={} patches={} merged={} reviews={}",
                    prof.summary.commits,
                    prof.summary.issues,
                    prof.summary.patches,
                    prof.summary.merged_patches,
                    prof.summary.reviews
                );
                if !prof.badges.is_empty() {
                    let labels: Vec<&str> = prof.badges.iter().map(|b| b.label.as_str()).collect();
                    println!("badges:     {}", labels.join(", "));
                }
                Ok(())
            }
            SocialProfileAction::Edit {
                bio,
                location,
                website,
                pronouns,
                status,
            } => {
                let username = require_username(&principal)?;
                let updated = SocialEngine::update_profile(
                    store,
                    username,
                    UpdateProfileReq {
                        display_name: None,
                        bio,
                        location,
                        website,
                        pronouns,
                        status_text: status,
                        avatar_url: None,
                        links: None,
                    },
                )?;
                if json {
                    return emit_json(&updated);
                }
                println!("updated profile for {}", updated.username);
                Ok(())
            }
            SocialProfileAction::GateLink {
                username,
                subject,
                display_name,
                email,
                avatar,
            } => {
                let updated = GateIntegration::link_gate_profile(
                    store,
                    &username,
                    &subject,
                    display_name.as_deref(),
                    email.as_deref(),
                    avatar.as_deref(),
                )?;
                if json {
                    return emit_json(&updated);
                }
                println!(
                    "linked gate subject {} -> {}",
                    updated.gate_subject.as_deref().unwrap_or(""),
                    updated.username
                );
                Ok(())
            }
        },
        SocialAction::Follow { action } => match action {
            SocialFollowAction::Ls { username } => {
                let followers = SocialEngine::list_followers(store, FollowKind::User, &username)?;
                let following = SocialEngine::list_following(store, &username)?;
                if json {
                    return emit_json(&json!({
                        "username": username,
                        "followers": followers,
                        "following": following,
                    }));
                }
                println!(
                    "{}: {} follower(s), {} following",
                    username,
                    followers.len(),
                    following.len()
                );
                for f in &followers {
                    println!("  follower:  {}", f.follower);
                }
                for f in &following {
                    println!("  following: {:?}:{}", f.target_kind, f.target);
                }
                Ok(())
            }
            SocialFollowAction::Add { kind, target } => {
                let username = require_username(&principal)?;
                let edge =
                    SocialEngine::follow(store, username, FollowKind::parse(&kind)?, &target)?;
                if json {
                    return emit_json(&edge);
                }
                println!(
                    "{} now follows {:?}:{}",
                    edge.follower, edge.target_kind, edge.target
                );
                Ok(())
            }
            SocialFollowAction::Rm { kind, target } => {
                let username = require_username(&principal)?;
                let parsed_kind = FollowKind::parse(&kind)?;
                let removed = SocialEngine::unfollow(store, username, parsed_kind, &target)?;
                if json {
                    return emit_json(&json!({
                        "unfollowed": removed,
                        "target_kind": parsed_kind,
                        "target": target,
                    }));
                }
                println!("unfollowed {kind}:{target} (existed={removed})");
                Ok(())
            }
        },
        SocialAction::Collection { action } => match action {
            CollectionAction::Ls { owner } => {
                let list =
                    SocialEngine::list_collections(cfg, store, &principal, owner.as_deref())?;
                if json {
                    return emit_json(&list);
                }
                for c in list {
                    println!(
                        "{}  {}/{:<18}  public={:<5}  repos={}  {}",
                        c.id,
                        c.owner,
                        c.slug,
                        c.public,
                        c.repos.len(),
                        c.title
                    );
                }
                Ok(())
            }
            CollectionAction::Show { id } => {
                let col = SocialEngine::get_collection(
                    cfg,
                    store,
                    &principal,
                    principal.username(),
                    &id,
                )?;
                if json {
                    return emit_json(&col);
                }
                println!(
                    "{}/{} ({}) public={} repos={}",
                    col.owner,
                    col.slug,
                    col.id,
                    col.public,
                    col.repos.len()
                );
                Ok(())
            }
            CollectionAction::Create {
                title,
                slug,
                description,
                private,
            } => {
                let username = require_username(&principal)?;
                let effective_slug = slug
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| slugify(&title));
                let col = SocialEngine::create_collection(
                    store,
                    username,
                    CreateCollectionReq {
                        slug: effective_slug,
                        title,
                        description,
                        public: !private,
                        repo_uuids: Vec::new(),
                    },
                )?;
                if json {
                    return emit_json(&col);
                }
                println!(
                    "created collection {}/{} ({}) public={}",
                    col.owner, col.slug, col.id, col.public
                );
                Ok(())
            }
            CollectionAction::Edit {
                id,
                title,
                description,
                private,
                public,
            } => {
                let username = require_username(&principal)?;
                let pub_opt = if private {
                    Some(false)
                } else if public {
                    Some(true)
                } else {
                    None
                };
                let col = SocialEngine::update_collection(
                    store,
                    username,
                    principal.is_admin(),
                    &id,
                    Some(username),
                    UpdateCollectionReq {
                        title,
                        description,
                        public: pub_opt,
                        repo_uuids: None,
                    },
                )?;
                if json {
                    return emit_json(&col);
                }
                println!("updated collection {}/{} ({})", col.owner, col.slug, col.id);
                Ok(())
            }
            CollectionAction::Rm { id } => {
                let username = require_username(&principal)?;
                let removed = SocialEngine::delete_collection(
                    store,
                    username,
                    principal.is_admin(),
                    &id,
                    Some(username),
                )?;
                if json {
                    return emit_json(&removed);
                }
                println!(
                    "deleted collection {}/{} ({})",
                    removed.owner, removed.slug, removed.id
                );
                Ok(())
            }
            CollectionAction::Repo { action } => match action {
                CollectionRepoAction::Add { id, repo } => {
                    let username = require_username(&principal)?;
                    let rec = resolve_repo_record(store, &repo)?;
                    let col = SocialEngine::add_repo_to_collection(
                        store,
                        username,
                        principal.is_admin(),
                        id,
                        rec.uuid,
                    )?;
                    if json {
                        return emit_json(&col);
                    }
                    println!(
                        "added {} to collection {}/{} ({} repos)",
                        rec.path,
                        col.owner,
                        col.slug,
                        col.repo_uuids.len()
                    );
                    Ok(())
                }
                CollectionRepoAction::Rm { id, repo } => {
                    let username = require_username(&principal)?;
                    let repo_uuid = match Uuid::parse_str(repo.trim()) {
                        Ok(u) => u,
                        Err(_) => resolve_repo_record(store, &repo)?.uuid,
                    };
                    let col = SocialEngine::remove_repo_from_collection(
                        store,
                        username,
                        principal.is_admin(),
                        id,
                        repo_uuid,
                    )?;
                    if json {
                        return emit_json(&col);
                    }
                    println!(
                        "removed {} from collection {}/{} ({} repos)",
                        repo,
                        col.owner,
                        col.slug,
                        col.repo_uuids.len()
                    );
                    Ok(())
                }
            },
        },
        SocialAction::Trending { days, limit } => {
            let rep = SocialEngine::trending(cfg, store, &principal, days, limit)?;
            if json {
                return emit_json(&rep);
            }
            println!("trending (last {} days):", rep.days);
            for r in &rep.repos {
                println!(
                    "  {:<28} score={:<4} stars={} commits={} patches={} issues={}",
                    r.path,
                    r.score,
                    r.stars_count,
                    r.recent_commits,
                    r.recent_patches,
                    r.recent_issues
                );
            }
            if !rep.topics.is_empty() {
                println!("\ntopics:");
                for t in &rep.topics {
                    println!("  {:<20} repos={} score={}", t.topic, t.repo_count, t.score);
                }
            }
            Ok(())
        }
        SocialAction::Related { repo, limit } => {
            let rp = RepoPath::parse(&repo)?;
            let related = SocialEngine::related_projects(cfg, store, &principal, &rp, limit)?;
            if json {
                return emit_json(&related);
            }
            for r in related {
                println!(
                    "{:<28} score={:<4} langs=[{}] topics=[{}] deps=[{}]",
                    r.path,
                    r.score,
                    r.shared_languages.join(","),
                    r.shared_topics.join(","),
                    r.shared_dependencies.join(",")
                );
            }
            Ok(())
        }
        SocialAction::Endorse { action } => match action {
            SocialEndorseAction::Ls { user, repo } => {
                let repo_uuid = match repo {
                    Some(ref r) => Some(resolve_repo_record(store, r)?.uuid),
                    None => None,
                };
                let list =
                    SocialEngine::list_endorsements(store, user.as_deref(), repo_uuid, false)?;
                if json {
                    return emit_json(&list);
                }
                for e in list {
                    println!("{}  {} -> {}  {}", e.id, e.from_user, e.to_user, e.note);
                }
                Ok(())
            }
            SocialEndorseAction::Add { user, repo, note } => {
                let username = require_username(&principal)?;
                let repo_uuid = match repo {
                    Some(ref r) => Some(resolve_repo_record(store, r)?.uuid),
                    None => None,
                };
                let rec = SocialEngine::endorse_contributor(
                    store,
                    username,
                    &user,
                    repo_uuid,
                    note.as_deref().unwrap_or(""),
                )?;
                if json {
                    return emit_json(&rec);
                }
                println!("endorsed {} -> {} ({})", rec.from_user, rec.to_user, rec.id);
                Ok(())
            }
            SocialEndorseAction::Rm { id } => {
                let username = require_username(&principal)?;
                let rec =
                    SocialEngine::revoke_endorsement(store, username, principal.is_admin(), id)?;
                if json {
                    return emit_json(&rec);
                }
                println!("revoked endorsement {}", rec.id);
                Ok(())
            }
        },
        SocialAction::Reputation { repo } => {
            let rp = RepoPath::parse(&repo)?;
            let rep = SocialEngine::repo_reputation(cfg, store, &principal, &rp)?;
            if json {
                return emit_json(&rep);
            }
            println!(
                "reputation for {} (advisory_only={}):",
                rep.repo_path, rep.advisory_only
            );
            for c in rep.contributors {
                println!(
                    "  {:<18} commits={} issues={} patches={}/{} reviews={} endorsements={}",
                    c.username,
                    c.commits,
                    c.issues_opened,
                    c.patches_merged,
                    c.patches_authored,
                    c.reviews_given,
                    c.active_endorsements
                );
            }
            Ok(())
        }
    }
}

/// Handles `veco snippet ...`.
pub fn handle_snippet(cmd: SnippetCmd, store: &StateStore, actor: &str, json: bool) -> Result<()> {
    let principal = resolve_actor_principal(store, actor)?;
    match cmd.action {
        SnippetAction::Ls { owner } => {
            let list = SnippetStore::list_visible(store, &principal, owner.as_deref())?;
            if json {
                return emit_json(&list);
            }
            for s in list {
                println!(
                    "{}  {:<14}  {:?}  files={}  {}",
                    s.id,
                    s.owner,
                    s.visibility,
                    s.files.len(),
                    s.title
                );
            }
            Ok(())
        }
        SnippetAction::Show { id } => {
            let s = SnippetStore::get_visible(store, &principal, id)?;
            if json {
                return emit_json(&s);
            }
            println!("{} ({:?}) by {}", s.title, s.visibility, s.owner);
            for f in &s.files {
                println!("\n--- {} ---\n{}", f.filename, f.content);
            }
            Ok(())
        }
        SnippetAction::Edit {
            id,
            title,
            description,
            file,
            content,
        } => {
            let files = match (file, content) {
                (Some(filename), Some(text)) => Some(vec![SnippetFile {
                    filename,
                    content: text,
                    language: None,
                }]),
                _ => None,
            };
            let updated =
                SnippetStore::update(store, &principal, id, title, description, None, files)?;
            if json {
                return emit_json(&updated);
            }
            println!("updated snippet {} ({})", updated.title, updated.id);
            Ok(())
        }
        SnippetAction::Create {
            title,
            files,
            file,
            content,
            private,
        } => {
            let files = snippet_files(&files, &file, content.as_deref())?;
            let visibility = if private {
                SnippetVisibility::Private
            } else {
                SnippetVisibility::Public
            };
            let created =
                SnippetStore::create(store, &principal, title, String::new(), visibility, files)?;
            if json {
                return emit_json(&created);
            }
            println!(
                "created snippet {} ({:?}) {}",
                created.id, created.visibility, created.title
            );
            Ok(())
        }
        SnippetAction::Rm { id } => {
            let removed = SnippetStore::delete(store, &principal, id)?;
            if json {
                return emit_json(&removed);
            }
            println!("deleted snippet {} ({})", removed.id, removed.title);
            Ok(())
        }
    }
}

/// Handles `veco review ...`.
pub fn handle_review(
    cmd: ReviewCmd,
    cfg: &VecoConfig,
    store: &StateStore,
    bus: &EventBus,
    actor: &str,
    json: bool,
) -> Result<()> {
    let principal = resolve_actor_principal(store, actor)?;
    let author = commit_author(cfg, store, actor);
    match cmd.action {
        ReviewAction::Stack { repo, id } => {
            let (rp, rec) = resolve_repo_path_and_record(store, &repo)?;
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let target_branch = if let Some(ref pid) = id {
                CobStore::get_patch(&bare, pid)
                    .map(|p| p.base_branch)
                    .unwrap_or_else(|_| rec.default_branch.clone())
            } else {
                rec.default_branch.clone()
            };
            let reqs = eval_branch_requirements(cfg, store, &rp, &rec, &target_branch, &principal)?;
            let report = build_patch_stack(&bare, id.as_deref(), Some(&reqs), &rec.ci_statuses)?;
            if json {
                return emit_json(&report);
            }
            println!(
                "stack nodes={} has_cycle={} missing_parents={}",
                report.nodes.len(),
                report.has_cycle,
                report.missing_parents.len()
            );
            for node in report.nodes {
                let indent = "  ".repeat(node.depth);
                let blockers = if node.blocked_reasons.is_empty() {
                    "ready".to_string()
                } else {
                    node.blocked_reasons.join(",")
                };
                println!(
                    "{indent}!{} ({}) [{:?}] {} [{}]",
                    node.number, node.short_id, node.state, node.title, blockers
                );
            }
            Ok(())
        }
        ReviewAction::Changes { repo, id } => {
            let username = require_username(&principal)?;
            let (rp, rec) = resolve_repo_path_and_record(store, &repo)?;
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let rep = changes_since_last_review(cfg, store, username, rec.uuid, &bare, &id)?;
            if json {
                return emit_json(&rep);
            }
            println!(
                "patch {} delta {}..{} (reviewed={} stale={} unreviewed={})",
                short_sha(&rep.patch_id),
                short_sha(&rep.delta_from_oid),
                short_sha(&rep.head_oid),
                rep.reviewed_count,
                rep.stale_count,
                rep.unreviewed_count
            );
            for f in rep.files {
                println!(
                    "  {:<22} {:<10} {}",
                    format!("{:?}", f.review_status),
                    f.diff_status,
                    f.path
                );
            }
            Ok(())
        }
        ReviewAction::ReviewFile {
            repo,
            id,
            file,
            unmark,
        } => {
            let username = require_username(&principal)?;
            let (rp, rec) = resolve_repo_path_and_record(store, &repo)?;
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let progress =
                mark_file_reviewed(cfg, store, username, rec.uuid, &bare, &id, &file, !unmark)?;
            if json {
                return emit_json(&progress);
            }
            println!(
                "{} {} (total reviewed files: {})",
                if unmark { "unmarked" } else { "reviewed" },
                file,
                progress.files.len()
            );
            Ok(())
        }
        ReviewAction::PendingAdd {
            repo,
            id,
            body,
            file,
            line,
            end_line,
            suggestion,
        } => {
            let username = require_username(&principal)?;
            let (rp, rec) = resolve_repo_path_and_record(store, &repo)?;
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let location = match (file, line) {
                (Some(file_path), Some(ln)) => Some(CommentLocation {
                    file_path,
                    line: ln,
                    end_line,
                    side: None,
                    commit_oid: None,
                    suggestion,
                }),
                (None, None) => None,
                _ => {
                    return Err(VecoError::InvalidInput(
                        "inline pending comment requires both --file and --line".into(),
                    ));
                }
            };
            let item =
                add_pending_comment(store, username, rec.uuid, &bare, &id, &body, None, location)?;
            if json {
                return emit_json(&item);
            }
            println!("queued pending review comment {}", item.id);
            Ok(())
        }
        ReviewAction::PendingLs { repo, id } => {
            let username = require_username(&principal)?;
            let (rp, rec) = resolve_repo_path_and_record(store, &repo)?;
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let items = list_pending_comments(store, username, rec.uuid, &bare, &id)?;
            if json {
                return emit_json(&items);
            }
            for item in items {
                let loc = item
                    .location
                    .as_ref()
                    .map(|l| format!("{}:{}", l.file_path, l.line))
                    .unwrap_or_else(|| "general".to_string());
                println!("{}  {:<24}  {}", item.id, loc, item.body);
            }
            Ok(())
        }
        ReviewAction::PendingSubmit {
            repo,
            id,
            verdict,
            summary,
        } => {
            let (rp, rec) = resolve_repo_path_and_record(store, &repo)?;
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let parsed_verdict = ReviewVerdict::parse(&verdict)?;
            let res = submit_pending_review(
                cfg,
                store,
                bus,
                &rec,
                &bare,
                &id,
                parsed_verdict,
                summary.as_deref().unwrap_or(""),
                &author,
            )?;
            if json {
                return emit_json(&res);
            }
            println!(
                "submitted review ({:?}) with {} pending comment(s) on patch !{}",
                res.verdict, res.comments_posted, res.patch.number
            );
            Ok(())
        }
        ReviewAction::PendingDiscard { repo, id } => {
            let username = require_username(&principal)?;
            let (rp, rec) = resolve_repo_path_and_record(store, &repo)?;
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let discarded = discard_pending_comments(store, username, rec.uuid, &bare, &id)?;
            if json {
                return emit_json(&json!({ "discarded": discarded }));
            }
            println!("discarded {discarded} pending review comment(s)");
            Ok(())
        }
        ReviewAction::ApplySuggestion {
            repo,
            id,
            comment_id,
        } => {
            let (rp, rec) = resolve_repo_path_and_record(store, &repo)?;
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let patch = CobStore::get_patch(&bare, &id)?;
            let acl = AclEngine::new(Policy::load_or_default(&cfg.policy_path())?, store.clone());
            let decision = acl.evaluate(&AuthzRequest {
                principal,
                action: "ref:push".into(),
                path: rp,
                ref_name: Some(format!("refs/heads/{}", patch.head_branch)),
                repo: Some(rec.clone()),
            })?;
            if !decision.allowed
                || decision.requirements.require_approvals > 0
                || decision.requirements.require_ci
                || decision.requirements.require_signed_commits
            {
                return Err(VecoError::Forbidden(
                    "cannot edit patch head directly".into(),
                ));
            }
            let id = patch.id;
            let res = apply_suggestion(bus, &rec, &bare, &id, &comment_id, None, &author)?;
            if json {
                return emit_json(&res);
            }
            println!(
                "applied suggestion on {}:{}-{} -> {}",
                res.file_path,
                res.start_line,
                res.end_line,
                short_sha(&res.commit_oid)
            );
            Ok(())
        }
        ReviewAction::SuggestReviewers { repo, id } => {
            let rp = RepoPath::parse(&repo)?.parent_repo();
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let suggestions = suggest_reviewers(cfg, store, &rp, &bare, &id, 10)?;
            if json {
                return emit_json(&suggestions);
            }
            for s in suggestions {
                println!(
                    "{:<18} score={:<4} commits={} files=[{}]",
                    s.username,
                    s.score,
                    s.commit_count,
                    s.touched_files.join(",")
                );
            }
            Ok(())
        }
        ReviewAction::Timeline { repo, id } => {
            let (rp, rec) = resolve_repo_path_and_record(store, &repo)?;
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let entries = patch_timeline(&rec, &bare, &id)?;
            if json {
                return emit_json(&entries);
            }
            for e in entries {
                println!(
                    "{}  {:<15}  {:<14}  {}  {}",
                    e.timestamp.to_rfc3339(),
                    e.kind,
                    e.actor,
                    e.status.as_deref().unwrap_or("-"),
                    e.summary
                );
            }
            Ok(())
        }
        ReviewAction::Readiness { repo, id } => {
            let rp = RepoPath::parse(&repo)?.parent_repo();
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let rep = merge_readiness(cfg, store, &rp, &bare, &id, &principal)?;
            if json {
                return emit_json(&rep);
            }
            println!(
                "readiness for {} -> {} (ready={})",
                short_sha(&rep.patch_id),
                rep.base_branch,
                rep.ready
            );
            for item in rep.items {
                let mark = if item.passed { "PASS" } else { "FAIL" };
                let req_tag = if item.required {
                    "required"
                } else {
                    "optional"
                };
                println!("  [{mark}] ({req_tag:<8}) {:<20} {}", item.key, item.detail);
            }
            Ok(())
        }
        ReviewAction::Conflicts { repo, id } => {
            let rp = RepoPath::parse(&repo)?.parent_repo();
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let rep = inspect_conflicts(&bare, &id)?;
            if json {
                return emit_json(&rep);
            }
            println!(
                "conflicts={} ({} <- {})",
                rep.has_conflicts, rep.base_branch, rep.head_branch
            );
            for f in rep.files {
                println!(
                    "  {:<36} binary={} hunks={}",
                    f.path,
                    f.is_binary,
                    f.hunks.len()
                );
            }
            Ok(())
        }
        ReviewAction::RequestReviewers {
            repo,
            id,
            add,
            remove,
        } => {
            let (rp, rec) = resolve_repo_path_and_record(store, &repo)?;
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let patch = CobStore::request_patch_reviewers(
                &bare,
                &id,
                expand_csv_list(add),
                expand_csv_list(remove),
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".to_string(),
                object_id: patch.id.clone(),
                action: "request_reviewers".to_string(),
                actor: author.name.clone(),
            });
            if json {
                return emit_json(&patch);
            }
            println!(
                "patch !{} requested reviewers: {}",
                patch.number,
                patch.requested_reviewers.join(", ")
            );
            Ok(())
        }
        ReviewAction::ResolveThread {
            repo,
            id,
            comment_id,
            reopen,
        } => {
            let (rp, rec) = resolve_repo_path_and_record(store, &repo)?;
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let patch = CobStore::resolve_patch_thread(&bare, &id, &comment_id, !reopen, &author)?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".to_string(),
                object_id: patch.id.clone(),
                action: "resolve_thread".to_string(),
                actor: author.name.clone(),
            });
            if json {
                return emit_json(&patch);
            }
            println!(
                "{} thread {} on patch !{}",
                if reopen { "reopened" } else { "resolved" },
                comment_id,
                patch.number
            );
            Ok(())
        }
        ReviewAction::AutoMerge {
            repo,
            id,
            disable,
            strategy,
        } => {
            let (rp, rec) = resolve_repo_path_and_record(store, &repo)?;
            let strat = MergeStrategy::parse(&strategy)?;
            let patch = if disable {
                MergeQueueEngine::cancel(cfg, store, &rp, &id, &principal, &author)?
            } else {
                MergeQueueEngine::schedule(cfg, store, &rp, &id, strat, &principal, &author, true)?
            };
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".to_string(),
                object_id: patch.id.clone(),
                action: "auto_merge".to_string(),
                actor: author.name.clone(),
            });
            if json {
                return emit_json(&patch);
            }
            println!(
                "patch !{} auto_merge={}",
                patch.number,
                patch.auto_merge.as_ref().is_some_and(|a| a.enabled)
            );
            Ok(())
        }
        ReviewAction::QueueAdd { repo, id, strategy } => {
            let (rp, rec) = resolve_repo_path_and_record(store, &repo)?;
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let strat = MergeStrategy::parse(&strategy)?;
            let patch = MergeQueueEngine::enqueue_patch(
                cfg, store, &bare, &rp, &id, strat, &principal, &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".to_string(),
                object_id: patch.id.clone(),
                action: "queue_add".to_string(),
                actor: author.name.clone(),
            });
            if json {
                return emit_json(&patch);
            }
            println!("queued patch !{} ({strategy})", patch.number);
            Ok(())
        }
        ReviewAction::QueueProcess { repo, id } => {
            let rp = RepoPath::parse(&repo)?.parent_repo();
            let outcome = MergeQueueEngine::process_queue_item(
                cfg, store, bus, &rp, &id, &principal, &author,
            )?;
            if json {
                return emit_json(&outcome);
            }
            println!(
                "queue process: status={} merged={} {}",
                outcome.status, outcome.merged, outcome.detail
            );
            Ok(())
        }
        ReviewAction::QueueRemove { repo, id } => {
            let (rp, rec) = resolve_repo_path_and_record(store, &repo)?;
            let patch = MergeQueueEngine::cancel(cfg, store, &rp, &id, &principal, &author)?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".to_string(),
                object_id: patch.id.clone(),
                action: "queue_remove".to_string(),
                actor: author.name.clone(),
            });
            if json {
                return emit_json(&patch);
            }
            println!("removed patch !{} from merge queue", patch.number);
            Ok(())
        }
    }
}

/// Handles `veco intel ...`.
pub async fn handle_intel(
    cmd: IntelCmd,
    cfg: &VecoConfig,
    store: &StateStore,
    actor: &str,
    json: bool,
) -> Result<()> {
    let principal = resolve_actor_principal(store, actor)?;
    match cmd.action {
        IntelAction::Evolution {
            repo,
            path,
            rev,
            limit,
        } => {
            let rp = RepoPath::parse(&repo)?.parent_repo();
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let rep = file_evolution(&bare, rev.as_deref(), &path, limit)?;
            if json {
                return emit_json(&rep);
            }
            println!(
                "evolution {} @ {} ({} commits):",
                rep.path,
                rep.rev,
                rep.entries.len()
            );
            for e in rep.entries {
                let rename_note = e
                    .previous_path
                    .as_deref()
                    .map(|p| format!(" (from {p})"))
                    .unwrap_or_default();
                println!(
                    "  {}  {}  +{:<4} -{:<4}  {:<16}  {}{}",
                    e.short_oid,
                    e.timestamp.format("%Y-%m-%d"),
                    e.additions,
                    e.deletions,
                    e.author,
                    e.subject,
                    rename_note
                );
            }
            Ok(())
        }
        IntelAction::Ownership { repo, rev, limit } => {
            let rp = RepoPath::parse(&repo)?.parent_repo();
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let rep = repo_ownership_and_churn(&bare, rev.as_deref(), 500, limit)?;
            if json {
                return emit_json(&rep);
            }
            println!(
                "ownership @ {} (scanned={} commits, codeowners={})",
                rep.rev,
                rep.scanned_commits,
                rep.codeowners_path.as_deref().unwrap_or("none")
            );
            if !rep.hotspots.is_empty() {
                println!("\nhotspots:");
                for h in &rep.hotspots {
                    println!(
                        "  {:<36} commits={:<4} +{:<5} -{:<5} authors={}",
                        h.path, h.commits, h.additions, h.deletions, h.distinct_authors
                    );
                }
            }
            Ok(())
        }
        IntelAction::Deps { repo } => {
            let policy = Policy::load_or_default(&cfg.policy_path())?;
            let acl = AclEngine::new(policy, store.clone());
            let rp = repo.as_deref().map(RepoPath::parse).transpose()?;
            let graph = dependency_graph(cfg, store, &acl, &principal, rp.as_ref())?;
            if json {
                return emit_json(&graph);
            }
            println!(
                "dependency graph: {} nodes, {} edges",
                graph.nodes.len(),
                graph.edges.len()
            );
            for e in graph.edges {
                let target = e
                    .target_repo
                    .as_deref()
                    .unwrap_or(e.spec.as_deref().unwrap_or("external"));
                println!(
                    "  {:<24} -> {:<22} [{}] ({})",
                    e.from_repo, e.package, e.ecosystem, target
                );
            }
            Ok(())
        }
        IntelAction::References { repo } => {
            let policy = Policy::load_or_default(&cfg.policy_path())?;
            let acl = AclEngine::new(policy, store.clone());
            let rp = RepoPath::parse(&repo)?;
            let rep = linked_references(cfg, store, &acl, &principal, &rp, 200)?;
            if json {
                return emit_json(&rep);
            }
            println!(
                "references for {} ({}):",
                rep.repo_path,
                rep.references.len()
            );
            for r in rep.references {
                println!(
                    "  {}:{} -> {}:{} ({}) {}",
                    r.source_kind,
                    r.source_id,
                    r.target_repo,
                    r.target_id,
                    r.target_state.as_deref().unwrap_or("-"),
                    r.target_title.as_deref().unwrap_or("")
                );
            }
            Ok(())
        }
        IntelAction::Symbols {
            query,
            repo,
            kind,
            limit,
        } => {
            let policy = Policy::load_or_default(&cfg.policy_path())?;
            let acl = AclEngine::new(policy, store.clone());
            let opts = SymbolSearchOptions {
                query,
                kind,
                repo_filter: repo.as_deref().map(RepoPath::parse).transpose()?,
                limit,
                ..SymbolSearchOptions::default()
            };
            let hits = search_symbols(cfg, store, &acl, &principal, &opts)?;
            if json {
                return emit_json(&hits);
            }
            for h in hits {
                println!(
                    "{}:{}:{}-{}\t{}\t{}",
                    h.repo_path, h.file_path, h.line, h.end_line, h.kind, h.name
                );
            }
            Ok(())
        }
        IntelAction::Changelog {
            repo,
            from_ref,
            to_ref,
        } => {
            let rp = RepoPath::parse(&repo)?.parent_repo();
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let rep = compare_releases(&bare, &from_ref, &to_ref)?;
            if json {
                return emit_json(&rep);
            }
            println!("{}", rep.markdown_changelog);
            Ok(())
        }
        IntelAction::Health { repo, rev } => {
            let (rp, rec) = resolve_repo_path_and_record(store, &repo)?;
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let rep = repo_health(&bare, &rec, rev.as_deref())?;
            if json {
                return emit_json(&rep);
            }
            println!("{} health score: {}/100", rep.repo_path, rep.score);
            println!(
                "  hygiene:  readme={} license={} codeowners={} ci_config={}",
                rep.hygiene.has_readme,
                rep.hygiene.has_license,
                rep.hygiene.has_codeowners,
                rep.hygiene.has_ci_config
            );
            println!(
                "  activity: commits_30d={} contributors_90d={} bus_factor={}",
                rep.activity.commits_30d,
                rep.activity.active_contributors_90d,
                rep.activity.bus_factor
            );
            println!(
                "  review:   open={} draft={} stale={} avg_reviews={:.2}",
                rep.review.open_patches,
                rep.review.draft_patches,
                rep.review.stale_patches,
                rep.review.average_review_count
            );
            println!(
                "  build:    total={} passed={} failed={} pending={}",
                rep.build.total_checks, rep.build.passed, rep.build.failed, rep.build.pending
            );
            Ok(())
        }
        IntelAction::Trace { repo, rev } => {
            let rp = RepoPath::parse(&repo)?;
            let rep = trace_commit(cfg, store, &principal, &rp, rev.as_deref()).await?;
            if json {
                return emit_json(&rep);
            }
            println!(
                "trace {} @ {} ({})",
                rep.repo_path,
                rep.rev,
                short_sha(&rep.commit_oid)
            );
            println!(
                "  commit:      {} ({})",
                rep.commit.subject, rep.commit.author_name
            );
            println!("  cast:        {:?} - {}", rep.cast_status, rep.cast_detail);
            println!("  bank:        {:?} - {}", rep.bank_status, rep.bank_detail);
            println!(
                "  deployments: {:?} ({})",
                rep.deployments_status,
                rep.deployments.len()
            );
            println!(
                "  radicle:     {:?} (published={}, peers={})",
                rep.radicle.status, rep.radicle.published, rep.radicle.peer_count
            );
            Ok(())
        }
        IntelAction::Deployment { action } => match action {
            IntelDeploymentAction::Ls { repo, rev } => {
                let rp = RepoPath::parse(&repo)?.parent_repo();
                let bare = rp.bare_disk_path(&cfg.repos_dir);
                let commit_filter = rev.as_deref().map(|r| {
                    open_gix(&bare)
                        .ok()
                        .and_then(|g| resolve_commit_oid(&g, Some(r)).ok().flatten())
                        .map(|oid| oid.to_string())
                        .unwrap_or_else(|| r.to_string())
                });
                let list = CastIntegration::list_deployments(store, &rp, commit_filter.as_deref())?;
                if json {
                    return emit_json(&list);
                }
                for d in list {
                    println!(
                        "{}  {:<12}  {:<11}  {}  by={}  {}",
                        d.deployed_at.to_rfc3339(),
                        d.environment,
                        d.status,
                        short_sha(&d.commit_oid),
                        d.actor,
                        d.url.as_deref().unwrap_or("")
                    );
                }
                Ok(())
            }
            IntelDeploymentAction::Record {
                repo,
                env,
                commit,
                status,
                deploy_url,
            } => {
                let rp = RepoPath::parse(&repo)?;
                let rec = CastIntegration::record_deployment(
                    store,
                    &rp,
                    DeploymentRecord {
                        id: String::new(),
                        environment: env,
                        commit_oid: commit,
                        ref_name: None,
                        status,
                        url: deploy_url,
                        actor: actor.to_string(),
                        cast_run_id: None,
                        deployed_at: Utc::now(),
                    },
                )?;
                if json {
                    return emit_json(&rec);
                }
                println!(
                    "recorded deployment {} ({} @ {} = {})",
                    rec.id,
                    rec.environment,
                    short_sha(&rec.commit_oid),
                    rec.status
                );
                Ok(())
            }
        },
        IntelAction::Artifacts { repo, rev, tag } => {
            let rp = RepoPath::parse(&repo)?.parent_repo();
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let fallback = rev.clone().unwrap_or_default();
            let target_rev = rev.as_deref().or(tag.as_deref()).unwrap_or("HEAD");
            let commit_oid = open_gix(&bare)
                .ok()
                .and_then(|g| resolve_commit_oid(&g, Some(target_rev)).ok().flatten())
                .map(|oid| oid.to_string())
                .unwrap_or(fallback);
            let rep = BankIntegration::fetch_commit_artifacts(
                cfg,
                store,
                &rp,
                &commit_oid,
                tag.as_deref(),
            )
            .await?;
            if json {
                return emit_json(&rep);
            }
            println!("artifacts ({:?}): {}", rep.status, rep.detail);
            for a in rep.artifacts {
                println!(
                    "  {:<28} source={:<6} version={} {}",
                    a.name,
                    a.source,
                    a.version.as_deref().unwrap_or("-"),
                    a.url
                );
            }
            Ok(())
        }
        IntelAction::RadAvailability { repo } => {
            let rp = RepoPath::parse(&repo)?;
            let rep = radicle_availability(cfg, store, &rp)?;
            if json {
                return emit_json(&rep);
            }
            println!(
                "radicle availability ({:?}): {} (published={}, online={}, peers={})",
                rep.status, rep.detail, rep.published, rep.node_online, rep.peer_count
            );
            for p in rep.peers {
                println!(
                    "  {}  role={:<8} connected={:<5} replicated={:<5} {}",
                    p.nid,
                    p.role,
                    p.connected,
                    p.replicated,
                    p.address.as_deref().unwrap_or("")
                );
            }
            Ok(())
        }
    }
}

// -----------------------------------------------------------------------------
// Remote HTTP Dispatch Helpers
// -----------------------------------------------------------------------------

/// Dispatches `veco dashboard` over HTTP (`GET /api/v1/veco/dashboard`).
pub async fn remote_dashboard(client: &RemoteClient) -> Result<Value> {
    client.get_json("/api/v1/veco/dashboard").await
}

/// Dispatches `veco feed` over HTTP (`GET /api/v1/veco/feed`).
pub async fn remote_feed(client: &RemoteClient, args: &FeedArgs) -> Result<Value> {
    let mut qs = format!("/api/v1/veco/feed?limit={}", args.limit);
    if let Some(ref repo) = args.repo {
        qs.push_str(&format!("&repo={}", url_encode(repo)));
    }
    client.get_json(&qs).await
}

/// Dispatches `veco inbox ...` over HTTP.
pub async fn remote_inbox(client: &RemoteClient, action: &InboxAction) -> Result<Value> {
    match action {
        InboxAction::Ls {
            unread,
            kind,
            limit,
        } => {
            let mut qs = format!("/api/v1/veco/inbox?unread={unread}&limit={limit}");
            if let Some(k) = kind {
                qs.push_str(&format!("&kind={}", url_encode(k)));
            }
            client.get_json(&qs).await
        }
        InboxAction::Read { ids, all } => {
            let flat_ids = expand_csv_list(ids.clone());
            client
                .post_json(
                    "/api/v1/veco/inbox/read",
                    &json!({ "ids": flat_ids, "all": all }),
                )
                .await
        }
        InboxAction::Reconcile => {
            client
                .post_json("/api/v1/veco/workspace/reconcile", &json!({}))
                .await
        }
    }
}

/// Dispatches `veco workspace ...` over HTTP.
pub async fn remote_workspace(client: &RemoteClient, action: &WorkspaceAction) -> Result<Value> {
    match action {
        WorkspaceAction::Dashboard => remote_dashboard(client).await,
        WorkspaceAction::Feed(args) => remote_feed(client, args).await,
        WorkspaceAction::Inbox(cmd) => remote_inbox(client, &cmd.action).await,
        WorkspaceAction::ReviewQueue => client.get_json("/api/v1/veco/review-queue").await,
        WorkspaceAction::Heatmap { days } => {
            client
                .get_json(&format!("/api/v1/veco/activity/heatmap?days={days}"))
                .await
        }
        WorkspaceAction::Search(cmd) => crate::cli::forge::search(client, cmd).await,
        WorkspaceAction::Snippet(cmd) => remote_snippet(client, &cmd.action).await,
        WorkspaceAction::Social(cmd) => remote_social(client, &cmd.action).await,
        WorkspaceAction::Intel(cmd) => remote_intel(client, &cmd.action).await,
        WorkspaceAction::Org(cmd) => client.exec_org(&cmd.action).await,
        WorkspaceAction::Watch { repo, preset } => {
            client
                .post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/watch/preset"),
                    &json!({ "preset": preset }),
                )
                .await
        }
        WorkspaceAction::Pin { action } => match action {
            PinAction::AddRepo { repo } => {
                client
                    .post_json(
                        "/api/v1/veco/workspace/pins",
                        &json!({ "kind": "repo", "repo": repo }),
                    )
                    .await
            }
            PinAction::AddFolder { path } => {
                client
                    .post_json(
                        "/api/v1/veco/workspace/pins",
                        &json!({ "kind": "folder", "path": path }),
                    )
                    .await
            }
            PinAction::Ls => client.get_json("/api/v1/veco/workspace/pins").await,
            PinAction::Rm { target } => {
                client
                    .delete_json(&format!(
                        "/api/v1/veco/workspace/pins/{}",
                        url_encode(target)
                    ))
                    .await
            }
        },
        WorkspaceAction::SavedSearch { action } => match action {
            SavedSearchAction::Add {
                name,
                query,
                repo,
                commits,
                regex,
            } => {
                client
                    .post_json(
                        "/api/v1/veco/workspace/saved-searches",
                        &json!({
                            "name": name,
                            "query": query,
                            "repo_filter": repo,
                            "commits": commits,
                            "regex": regex,
                        }),
                    )
                    .await
            }
            SavedSearchAction::Ls => {
                client
                    .get_json("/api/v1/veco/workspace/saved-searches")
                    .await
            }
            SavedSearchAction::Rm { id } => {
                client
                    .delete_json(&format!(
                        "/api/v1/veco/workspace/saved-searches/{}",
                        url_encode(id)
                    ))
                    .await
            }
        },
        WorkspaceAction::Note { action } => match action {
            NoteAction::Add { title, body, repo } => {
                client
                    .post_json(
                        "/api/v1/veco/workspace/notes",
                        &json!({ "title": title, "body": body, "repo": repo }),
                    )
                    .await
            }
            NoteAction::Ls => client.get_json("/api/v1/veco/workspace/notes").await,
            NoteAction::Rm { id } => {
                client
                    .delete_json(&format!("/api/v1/veco/workspace/notes/{}", url_encode(id)))
                    .await
            }
        },
        WorkspaceAction::Bookmark { action } => match action {
            BookmarkAction::Add {
                repo,
                title,
                rev,
                path,
                start_line,
                end_line,
            } => {
                client
                    .post_json(
                        "/api/v1/veco/workspace/bookmarks",
                        &json!({
                            "repo": repo,
                            "title": title,
                            "ref_name": rev,
                            "file_path": path,
                            "start_line": start_line,
                            "end_line": end_line,
                        }),
                    )
                    .await
            }
            BookmarkAction::Ls => client.get_json("/api/v1/veco/workspace/bookmarks").await,
            BookmarkAction::Rm { id } => {
                client
                    .delete_json(&format!(
                        "/api/v1/veco/workspace/bookmarks/{}",
                        url_encode(id)
                    ))
                    .await
            }
        },
        WorkspaceAction::Permalink {
            repo,
            file,
            rev,
            start_line,
            end_line,
        } => {
            let mut qs = format!(
                "/api/v1/veco/repo/{repo}/-/permalink?path={}",
                url_encode(file)
            );
            if let Some(r) = rev {
                qs.push_str(&format!("&rev={}", url_encode(r)));
            }
            if let Some(s) = start_line {
                qs.push_str(&format!("&start_line={s}"));
            }
            if let Some(e) = end_line {
                qs.push_str(&format!("&end_line={e}"));
            }
            client.get_json(&qs).await
        }
        WorkspaceAction::Commands { repo, rev, patch } => {
            let mut qs = format!("/api/v1/veco/repo/{repo}/-/commands?");
            if let Some(r) = rev {
                qs.push_str(&format!("rev={}&", url_encode(r)));
            }
            if let Some(p) = patch {
                qs.push_str(&format!("patch_number={p}&"));
            }
            client.get_json(qs.trim_end_matches(['?', '&'])).await
        }
        WorkspaceAction::Palette { query, limit } => {
            let mut qs = format!("/api/v1/veco/palette?limit={limit}");
            if let Some(q) = query {
                qs.push_str(&format!("&q={}", url_encode(q)));
            }
            client.get_json(&qs).await
        }
        WorkspaceAction::Template => client.get_json("/api/v1/veco/templates").await,
        WorkspaceAction::Compare { repos } => {
            client
                .post_json("/api/v1/veco/repos/compare", &json!({ "repos": repos }))
                .await
        }
        WorkspaceAction::Bulk {
            action,
            value,
            apply,
            repos,
        } => {
            let bulk_kind = parse_bulk_action(action, value.as_deref())?;
            client
                .post_json(
                    "/api/v1/veco/repos/bulk",
                    &json!({
                        "repos": repos,
                        "action": bulk_kind,
                        "dry_run": !apply,
                    }),
                )
                .await
        }
    }
}

/// Dispatches `veco workspace social ...` over HTTP.
pub async fn remote_social(client: &RemoteClient, action: &SocialAction) -> Result<Value> {
    match action {
        SocialAction::Profile { action } => match action {
            SocialProfileAction::Show { username, days } => {
                client
                    .get_json(&format!(
                        "/api/v1/veco/users/{}/profile?days={days}",
                        url_encode(username)
                    ))
                    .await
            }
            SocialProfileAction::Edit {
                bio,
                location,
                website,
                pronouns,
                status,
            } => {
                let whoami = client.get_json("/api/v1/veco/whoami").await?;
                let username = whoami
                    .get("username")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        VecoError::Unauthorized(
                            "authenticated user required to edit profile".into(),
                        )
                    })?;
                client
                    .patch_json(
                        &format!("/api/v1/veco/users/{}/profile", url_encode(username)),
                        &json!({
                            "bio": bio,
                            "location": location,
                            "website": website,
                            "pronouns": pronouns,
                            "status_text": status,
                        }),
                    )
                    .await
            }
            SocialProfileAction::GateLink {
                username,
                subject,
                display_name,
                email,
                avatar,
            } => {
                client
                    .post_json(
                        &format!("/api/v1/veco/users/{}/gate-link", url_encode(username)),
                        &json!({
                            "gate_subject": subject,
                            "display_name": display_name,
                            "email": email,
                            "avatar_url": avatar,
                        }),
                    )
                    .await
            }
        },
        SocialAction::Follow { action } => match action {
            SocialFollowAction::Ls { username } => {
                client
                    .get_json(&format!(
                        "/api/v1/veco/users/{}/follows",
                        url_encode(username)
                    ))
                    .await
            }
            SocialFollowAction::Add { kind, target } => {
                client
                    .post_json(
                        &format!(
                            "/api/v1/veco/follow/{}/{}",
                            url_encode(kind),
                            url_encode(target)
                        ),
                        &json!({}),
                    )
                    .await
            }
            SocialFollowAction::Rm { kind, target } => {
                client
                    .delete_json(&format!(
                        "/api/v1/veco/follow/{}/{}",
                        url_encode(kind),
                        url_encode(target)
                    ))
                    .await
            }
        },
        SocialAction::Collection { action } => match action {
            CollectionAction::Ls { owner } => {
                let path = match owner {
                    Some(o) => format!("/api/v1/veco/collections?owner={}", url_encode(o)),
                    None => "/api/v1/veco/collections".to_string(),
                };
                client.get_json(&path).await
            }
            CollectionAction::Show { id } => {
                client
                    .get_json(&format!("/api/v1/veco/collections/{}", url_encode(id)))
                    .await
            }
            CollectionAction::Create {
                title,
                slug,
                description,
                private,
            } => {
                let effective_slug = slug
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| slugify(title));
                client
                    .post_json(
                        "/api/v1/veco/collections",
                        &json!({
                            "slug": effective_slug,
                            "title": title,
                            "description": description,
                            "public": !private,
                        }),
                    )
                    .await
            }
            CollectionAction::Edit {
                id,
                title,
                description,
                private,
                public,
            } => {
                let pub_opt = if *private {
                    Some(false)
                } else if *public {
                    Some(true)
                } else {
                    None
                };
                client
                    .patch_json(
                        &format!("/api/v1/veco/collections/{}", url_encode(id)),
                        &json!({
                            "title": title,
                            "description": description,
                            "public": pub_opt,
                        }),
                    )
                    .await
            }
            CollectionAction::Rm { id } => {
                client
                    .delete_json(&format!("/api/v1/veco/collections/{}", url_encode(id)))
                    .await
            }
            CollectionAction::Repo { action } => match action {
                CollectionRepoAction::Add { id, repo } => {
                    client
                        .post_json(
                            &format!("/api/v1/veco/collections/{id}/repos"),
                            &json!({ "repo": repo }),
                        )
                        .await
                }
                CollectionRepoAction::Rm { id, repo } => {
                    client
                        .delete_json_with_body(
                            &format!("/api/v1/veco/collections/{id}/repos"),
                            &json!({ "repo": repo }),
                        )
                        .await
                }
            },
        },
        SocialAction::Trending { days, limit } => {
            client
                .get_json(&format!(
                    "/api/v1/veco/discover/trending?days={days}&limit={limit}"
                ))
                .await
        }
        SocialAction::Related { repo, limit } => {
            client
                .get_json(&format!("/api/v1/veco/repo/{repo}/-/related?limit={limit}"))
                .await
        }
        SocialAction::Endorse { action } => match action {
            SocialEndorseAction::Ls { user, repo } => {
                let mut qs = "/api/v1/veco/endorsements?".to_string();
                if let Some(u) = user {
                    qs.push_str(&format!("user={}&", url_encode(u)));
                }
                if let Some(r) = repo {
                    qs.push_str(&format!("repo={}&", url_encode(r)));
                }
                client.get_json(qs.trim_end_matches(['?', '&'])).await
            }
            SocialEndorseAction::Add { user, repo, note } => {
                client
                    .post_json(
                        "/api/v1/veco/endorsements",
                        &json!({
                            "to_user": user,
                            "repo": repo,
                            "note": note.as_deref().unwrap_or(""),
                        }),
                    )
                    .await
            }
            SocialEndorseAction::Rm { id } => {
                client
                    .delete_json(&format!(
                        "/api/v1/veco/endorsements/{}",
                        url_encode(&id.to_string())
                    ))
                    .await
            }
        },
        SocialAction::Reputation { repo } => {
            client
                .get_json(&format!("/api/v1/veco/repo/{repo}/-/reputation"))
                .await
        }
    }
}

/// Dispatches `veco workspace snippet ...` over HTTP.
pub async fn remote_snippet(client: &RemoteClient, action: &SnippetAction) -> Result<Value> {
    match action {
        SnippetAction::Ls { owner } => {
            let path = match owner {
                Some(o) => format!("/api/v1/veco/snippets?owner={}", url_encode(o)),
                None => "/api/v1/veco/snippets".to_string(),
            };
            client.get_json(&path).await
        }
        SnippetAction::Show { id } => {
            client
                .get_json(&format!(
                    "/api/v1/veco/snippets/{}",
                    url_encode(&id.to_string())
                ))
                .await
        }
        SnippetAction::Create {
            title,
            files,
            file,
            content,
            private,
        } => {
            let files = snippet_files(files, file, content.as_deref())?;
            client
                .post_json(
                    "/api/v1/veco/snippets",
                    &json!({
                        "title": title,
                        "description": "",
                        "visibility": if *private { "private" } else { "public" },
                        "files": files,
                    }),
                )
                .await
        }
        SnippetAction::Edit {
            id,
            title,
            description,
            file,
            content,
        } => {
            let mut body = serde_json::Map::new();
            if let Some(t) = title {
                body.insert("title".into(), json!(t));
            }
            if let Some(d) = description {
                body.insert("description".into(), json!(d));
            }
            if let (Some(f), Some(c)) = (file, content) {
                body.insert("files".into(), json!([{ "filename": f, "content": c }]));
            }
            client
                .patch_json(
                    &format!("/api/v1/veco/snippets/{}", url_encode(&id.to_string())),
                    &Value::Object(body),
                )
                .await
        }
        SnippetAction::Rm { id } => {
            client
                .delete_json(&format!(
                    "/api/v1/veco/snippets/{}",
                    url_encode(&id.to_string())
                ))
                .await
        }
    }
}

/// Dispatches `veco review ...` over HTTP.
pub async fn remote_review(client: &RemoteClient, action: &ReviewAction) -> Result<Value> {
    match action {
        ReviewAction::Stack { repo, id } => {
            let mut qs = format!("/api/v1/veco/repo/{repo}/-/patches/stack");
            if let Some(pid) = id {
                qs.push_str(&format!("?id={}", url_encode(pid)));
            }
            client.get_json(&qs).await
        }
        ReviewAction::Changes { repo, id } => {
            client
                .get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/patches/changes?id={}",
                    url_encode(id)
                ))
                .await
        }
        ReviewAction::ReviewFile {
            repo,
            id,
            file,
            unmark,
        } => {
            client
                .post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/review-file"),
                    &json!({
                        "id": id,
                        "file_path": file,
                        "reviewed": !unmark,
                    }),
                )
                .await
        }
        ReviewAction::PendingAdd {
            repo,
            id,
            body,
            file,
            line,
            end_line,
            suggestion,
        } => {
            client
                .post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/pending"),
                    &json!({
                        "id": id,
                        "body": body,
                        "file_path": file,
                        "line": line,
                        "end_line": end_line,
                        "suggestion": suggestion,
                    }),
                )
                .await
        }
        ReviewAction::PendingLs { repo, id } => {
            client
                .get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/patches/pending?id={}",
                    url_encode(id)
                ))
                .await
        }
        ReviewAction::PendingSubmit {
            repo,
            id,
            verdict,
            summary,
        } => {
            client
                .post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/pending/submit"),
                    &json!({
                        "id": id,
                        "verdict": verdict,
                        "summary": summary.as_deref().unwrap_or(""),
                    }),
                )
                .await
        }
        ReviewAction::PendingDiscard { repo, id } => {
            client
                .post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/pending/discard"),
                    &json!({ "id": id }),
                )
                .await
        }
        ReviewAction::ApplySuggestion {
            repo,
            id,
            comment_id,
        } => {
            client
                .post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/apply-suggestion"),
                    &json!({ "id": id, "comment_id": comment_id }),
                )
                .await
        }
        ReviewAction::SuggestReviewers { repo, id } => {
            client
                .get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/patches/reviewers/suggest?id={}",
                    url_encode(id)
                ))
                .await
        }
        ReviewAction::Timeline { repo, id } => {
            client
                .get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/patches/timeline?id={}",
                    url_encode(id)
                ))
                .await
        }
        ReviewAction::Readiness { repo, id } => {
            client
                .get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/patches/readiness?id={}",
                    url_encode(id)
                ))
                .await
        }
        ReviewAction::Conflicts { repo, id } => {
            client
                .get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/patches/conflicts?id={}",
                    url_encode(id)
                ))
                .await
        }
        ReviewAction::RequestReviewers {
            repo,
            id,
            add,
            remove,
        } => {
            client
                .post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/reviewers"),
                    &json!({
                        "id": id,
                        "add": expand_csv_list(add.clone()),
                        "remove": expand_csv_list(remove.clone()),
                    }),
                )
                .await
        }
        ReviewAction::ResolveThread {
            repo,
            id,
            comment_id,
            reopen,
        } => {
            client
                .post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/resolve-thread"),
                    &json!({
                        "id": id,
                        "comment_id": comment_id,
                        "resolved": !reopen,
                    }),
                )
                .await
        }
        ReviewAction::AutoMerge {
            repo,
            id,
            disable,
            strategy,
        } => {
            client
                .post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/auto-merge"),
                    &json!({
                        "id": id,
                        "enabled": !disable,
                        "strategy": strategy,
                    }),
                )
                .await
        }
        ReviewAction::QueueAdd { repo, id, strategy } => {
            client
                .post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/queue"),
                    &json!({ "id": id, "strategy": strategy }),
                )
                .await
        }
        ReviewAction::QueueProcess { repo, id } => {
            client
                .post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/queue/process"),
                    &json!({ "id": id }),
                )
                .await
        }
        ReviewAction::QueueRemove { repo, id } => {
            client
                .post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/queue/dequeue"),
                    &json!({ "id": id }),
                )
                .await
        }
    }
}

/// Dispatches `veco intel ...` over HTTP.
pub async fn remote_intel(client: &RemoteClient, action: &IntelAction) -> Result<Value> {
    match action {
        IntelAction::Evolution {
            repo,
            path,
            rev,
            limit,
        } => {
            let mut qs = format!(
                "/api/v1/veco/repo/{repo}/-/evolution?path={}&limit={limit}",
                url_encode(path)
            );
            if let Some(r) = rev {
                qs.push_str(&format!("&rev={}", url_encode(r)));
            }
            client.get_json(&qs).await
        }
        IntelAction::Ownership { repo, rev, limit } => {
            let mut qs = format!("/api/v1/veco/repo/{repo}/-/ownership?top_hotspots={limit}");
            if let Some(r) = rev {
                qs.push_str(&format!("&rev={}", url_encode(r)));
            }
            client.get_json(&qs).await
        }
        IntelAction::Deps { repo } => {
            let path = match repo {
                Some(r) => format!("/api/v1/veco/intel/deps?repo={}", url_encode(r)),
                None => "/api/v1/veco/intel/deps".to_string(),
            };
            client.get_json(&path).await
        }
        IntelAction::References { repo } => {
            client
                .get_json(&format!("/api/v1/veco/repo/{repo}/-/references"))
                .await
        }
        IntelAction::Symbols {
            query,
            repo,
            kind,
            limit,
        } => {
            let mut qs = format!(
                "/api/v1/veco/intel/symbols?q={}&limit={limit}",
                url_encode(query)
            );
            if let Some(r) = repo {
                qs.push_str(&format!("&repo={}", url_encode(r)));
            }
            if let Some(k) = kind {
                qs.push_str(&format!("&kind={}", url_encode(k)));
            }
            client.get_json(&qs).await
        }
        IntelAction::Changelog {
            repo,
            from_ref,
            to_ref,
        } => {
            client
                .get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/releases/compare?from={}&to={}",
                    url_encode(from_ref),
                    url_encode(to_ref)
                ))
                .await
        }
        IntelAction::Health { repo, rev } => {
            let mut qs = format!("/api/v1/veco/repo/{repo}/-/health");
            if let Some(r) = rev {
                qs.push_str(&format!("?rev={}", url_encode(r)));
            }
            client.get_json(&qs).await
        }
        IntelAction::Trace { repo, rev } => {
            let mut qs = format!("/api/v1/veco/repo/{repo}/-/trace");
            if let Some(r) = rev {
                qs.push_str(&format!("?rev={}", url_encode(r)));
            }
            client.get_json(&qs).await
        }
        IntelAction::Deployment { action } => match action {
            IntelDeploymentAction::Ls { repo, rev } => {
                let mut qs = format!("/api/v1/veco/repo/{repo}/-/deployments");
                if let Some(r) = rev {
                    qs.push_str(&format!("?rev={}", url_encode(r)));
                }
                client.get_json(&qs).await
            }
            IntelDeploymentAction::Record {
                repo,
                env,
                commit,
                status,
                deploy_url,
            } => {
                client
                    .post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/deployments"),
                        &json!({
                            "environment": env,
                            "commit_oid": commit,
                            "status": status,
                            "url": deploy_url,
                        }),
                    )
                    .await
            }
        },
        IntelAction::Artifacts { repo, rev, tag } => {
            let mut qs = format!("/api/v1/veco/repo/{repo}/-/artifacts?");
            if let Some(r) = rev {
                qs.push_str(&format!("rev={}&", url_encode(r)));
            }
            if let Some(t) = tag {
                qs.push_str(&format!("tag={}&", url_encode(t)));
            }
            client.get_json(qs.trim_end_matches(['?', '&'])).await
        }
        IntelAction::RadAvailability { repo } => {
            client
                .get_json(&format!("/api/v1/veco/repo/{repo}/-/rad/availability"))
                .await
        }
    }
}

// -----------------------------------------------------------------------------
// Internal Helpers
// -----------------------------------------------------------------------------

fn emit_json<T: Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// Collects snippet files from paths, standard input, or inline content.
fn snippet_files(
    paths: &[std::path::PathBuf],
    name: &str,
    content: Option<&str>,
) -> Result<Vec<SnippetFile>> {
    let entry = |filename: String, content: String| SnippetFile {
        filename,
        language: None,
        content,
    };
    if let Some(text) = content {
        return Ok(vec![entry(name.to_string(), text.to_string())]);
    }
    paths
        .iter()
        .map(|path| {
            let text = crate::cli::input::read_file_or_stdin(path)?;
            let base = path.file_name().filter(|n| *n != "-");
            let base = base.map_or(name.to_string(), |n| n.to_string_lossy().into_owned());
            Ok(entry(base, text))
        })
        .collect()
}

fn short_sha(sha: &str) -> &str {
    sha.get(..7).unwrap_or(sha)
}

fn resolve_actor_principal(store: &StateStore, actor: &str) -> Result<Principal> {
    let trimmed = actor.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("anonymous") {
        return Ok(Principal::Anonymous);
    }
    if let Some(user) = store.get_user(trimmed)? {
        return Ok(Principal::User {
            username: user.username,
            is_admin: user.is_admin,
            token_scopes: None,
            repo_grants: None,
        });
    }
    Ok(Principal::User {
        username: trimmed.to_ascii_lowercase(),
        is_admin: trimmed.eq_ignore_ascii_case("root"),
        token_scopes: None,
        repo_grants: None,
    })
}

fn require_username(principal: &Principal) -> Result<&str> {
    principal.username().ok_or_else(|| {
        VecoError::Unauthorized("authenticated user required (pass --as <user>)".into())
    })
}

fn commit_author(cfg: &VecoConfig, store: &StateStore, actor: &str) -> CommitAuthor {
    let email = store
        .get_user(actor)
        .ok()
        .flatten()
        .map(|u| u.email)
        .filter(|e| !e.trim().is_empty())
        .unwrap_or_else(|| format!("{actor}@{}", cfg.domain));
    CommitAuthor {
        name: actor.to_string(),
        email,
    }
}

fn resolve_repo_record(store: &StateStore, repo: &str) -> Result<RepoRecord> {
    let rp = RepoPath::parse(repo)?.parent_repo();
    store
        .get_repo_by_path(&rp)?
        .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))
}

fn resolve_repo_path_and_record(store: &StateStore, repo: &str) -> Result<(RepoPath, RepoRecord)> {
    let rp = RepoPath::parse(repo)?.parent_repo();
    let rec = store
        .get_repo_by_path(&rp)?
        .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
    Ok((rp, rec))
}

fn eval_branch_requirements(
    cfg: &VecoConfig,
    store: &StateStore,
    repo_path: &RepoPath,
    repo_rec: &RepoRecord,
    base_branch: &str,
    principal: &Principal,
) -> Result<BranchRequirements> {
    let policy = Policy::load_or_default(&cfg.policy_path())?;
    let acl = AclEngine::new(policy, store.clone());
    let base_ref = format!("refs/heads/{base_branch}");
    let merge_dec = acl.evaluate(&AuthzRequest {
        principal: principal.clone(),
        action: "patch:merge".to_string(),
        path: repo_path.clone(),
        ref_name: Some(base_ref.clone()),
        repo: Some(repo_rec.clone()),
    })?;
    let push_dec = acl.evaluate(&AuthzRequest {
        principal: principal.clone(),
        action: "ref:push".to_string(),
        path: repo_path.clone(),
        ref_name: Some(base_ref),
        repo: Some(repo_rec.clone()),
    })?;
    Ok(BranchRequirements {
        require_approvals: merge_dec
            .requirements
            .require_approvals
            .max(push_dec.requirements.require_approvals),
        require_ci: merge_dec.requirements.require_ci || push_dec.requirements.require_ci,
        require_signed_commits: merge_dec.requirements.require_signed_commits
            || push_dec.requirements.require_signed_commits,
        require_codeowners: merge_dec.requirements.require_codeowners
            || push_dec.requirements.require_codeowners,
        commit_message_regex: merge_dec
            .requirements
            .commit_message_regex
            .or(push_dec.requirements.commit_message_regex),
        commit_message_regexes: merge_dec
            .requirements
            .commit_message_regexes
            .into_iter()
            .chain(push_dec.requirements.commit_message_regexes)
            .collect(),
    })
}

fn parse_bulk_action(action: &str, value: Option<&str>) -> Result<BulkActionKind> {
    match action.trim().to_ascii_lowercase().as_str() {
        "archive" => Ok(BulkActionKind::Archive),
        "unarchive" => Ok(BulkActionKind::Unarchive),
        "add-topic" | "add_topic" => {
            let topic = value
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    VecoError::InvalidInput("add-topic requires --value <topic>".into())
                })?;
            Ok(BulkActionKind::AddTopic {
                topic: topic.to_string(),
            })
        }
        "remove-topic" | "remove_topic" => {
            let topic = value
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    VecoError::InvalidInput("remove-topic requires --value <topic>".into())
                })?;
            Ok(BulkActionKind::RemoveTopic {
                topic: topic.to_string(),
            })
        }
        "set-watch" | "set_watch" => {
            let raw = value
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    VecoError::InvalidInput(
                        "set-watch requires --value <all|releases|discussions|ignore>".into(),
                    )
                })?;
            Ok(BulkActionKind::SetWatch {
                preset: WatchPreset::parse_simple(raw)?,
            })
        }
        "set-template" | "set_template" => {
            let enabled = match value.map(str::trim).filter(|s| !s.is_empty()) {
                None => true,
                Some(raw) => match raw.to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" | "on" => true,
                    "false" | "0" | "no" | "off" => false,
                    other => {
                        return Err(VecoError::InvalidInput(format!(
                            "invalid boolean --value for set-template: {other}"
                        )));
                    }
                },
            };
            Ok(BulkActionKind::SetTemplate { enabled })
        }
        other => Err(VecoError::InvalidInput(format!(
            "unknown bulk action '{other}' (expected archive|unarchive|add-topic|remove-topic|set-watch|set-template)"
        ))),
    }
}

fn expand_csv_list(items: Vec<String>) -> Vec<String> {
    items
        .into_iter()
        .flat_map(|s| {
            s.split(',')
                .map(|part| part.trim().to_string())
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
        })
        .collect()
}

fn slugify(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "collection".to_string()
    } else {
        trimmed
    }
}
