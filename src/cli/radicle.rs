//! CLI subcommands for native Radicle issues (`veco issue`), patches (`veco patch`), and P2P sync (`veco rad`).

use clap::{Args, Subcommand};

use crate::acl::{AclEngine, AuthzRequest, Policy};
use crate::auth::Principal;
use crate::cli::filter::TrackerFilter;
use crate::cli::input::BodyArgs;
use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::events::{EventBus, VecoEvent};
use crate::git::merge::MergeStrategy;
use crate::git::write::CommitAuthor;
use crate::path::RepoPath;
use crate::radicle::{
    CobStore, IssueState, NewPatchRequest, PatchState, RadicleEngine, ReviewVerdict,
};
use crate::store::StateStore;

/// Issue COB management command (`xyz.radicle.issue`).
#[derive(Debug, Args)]
pub struct IssueCmd {
    /// Issue subcommand.
    #[command(subcommand)]
    pub action: IssueAction,
}

/// Issue subcommands.
#[derive(Debug, Subcommand)]
pub enum IssueAction {
    /// List issues in a repository.
    #[command(alias = "list")]
    Ls {
        /// Repository path.
        repo: String,
        /// Optional state filter (`open`, `closed`, `all`).
        #[arg(short, long, default_value = "open")]
        state: String,
        /// List filters.
        #[command(flatten)]
        filter: IssueFilterArgs,
    },
    /// Show open issues assigned to you or opened by you.
    Status {
        /// Repository path.
        repo: String,
    },
    /// Create a new issue.
    #[command(alias = "new")]
    Create {
        /// Repository path.
        repo: String,
        /// Issue title (prompted for on a terminal).
        #[arg(short, long)]
        title: Option<String>,
        /// Issue description.
        #[command(flatten)]
        body: BodyArgs,
        /// Comma-separated labels.
        #[arg(short, long, alias = "label")]
        labels: Option<String>,
        /// Comma-separated assignees (`@me` for yourself).
        #[arg(short, long, alias = "assignee")]
        assignees: Option<String>,
        /// Milestone title.
        #[arg(short, long)]
        milestone: Option<String>,
    },
    /// View an issue and its comments.
    #[command(alias = "view", alias = "get")]
    Show {
        /// Repository path.
        repo: String,
        /// Issue number (`#1`/`1`) or COB OID/prefix.
        id: String,
    },
    /// Edit an issue's text, labels, assignees, milestone, pin, or lock.
    Edit {
        /// Repository path.
        repo: String,
        /// Issue number or COB OID.
        id: String,
        /// New title.
        #[arg(short, long)]
        title: Option<String>,
        /// New description.
        #[command(flatten)]
        body: BodyArgs,
        /// Metadata changes.
        #[command(flatten)]
        meta: IssueMetaArgs,
    },
    /// Add, edit, or delete a comment on an issue.
    Comment {
        /// Repository path.
        repo: String,
        /// Issue number or COB OID.
        id: String,
        /// Comment markdown body.
        #[arg(value_name = "BODY", conflicts_with_all = ["body", "body_file"])]
        text: Option<String>,
        /// Comment body from a file or editor.
        #[command(flatten)]
        body: BodyArgs,
        /// Existing comment to change.
        #[command(flatten)]
        target: CommentTargetArgs,
    },
    /// Add or remove labels on an issue (see `issue edit`).
    #[command(hide = true)]
    Label {
        /// Repository path.
        repo: String,
        /// Issue number or COB OID.
        id: String,
        /// Comma-separated labels to add.
        #[arg(long)]
        add: Option<String>,
        /// Comma-separated labels to remove.
        #[arg(long)]
        remove: Option<String>,
    },
    /// Add or remove assignees on an issue (see `issue edit`).
    #[command(hide = true)]
    Assign {
        /// Repository path.
        repo: String,
        /// Issue number or COB OID.
        id: String,
        /// Comma-separated assignees to add.
        #[arg(long)]
        add: Option<String>,
        /// Comma-separated assignees to remove.
        #[arg(long)]
        remove: Option<String>,
    },
    /// Close an issue.
    Close {
        /// Repository path.
        repo: String,
        /// Issue number or COB OID.
        id: String,
        /// Closing details.
        #[command(flatten)]
        extra: IssueCloseArgs,
    },
    /// Reopen a closed issue.
    Reopen {
        /// Repository path.
        repo: String,
        /// Issue number or COB OID.
        id: String,
        /// Comment to add when reopening.
        #[arg(short, long)]
        comment: Option<String>,
    },
    /// Delete an issue permanently from listings.
    #[command(alias = "delete")]
    Rm {
        /// Repository path.
        repo: String,
        /// Issue number or COB OID.
        id: String,
        /// Skip the confirmation prompt.
        #[arg(short, long)]
        yes: bool,
    },
    /// Move an issue to another repository.
    Transfer {
        /// Repository path.
        repo: String,
        /// Issue number or COB OID.
        id: String,
        /// Destination repository path.
        dst: String,
    },
    /// Create a branch for working on an issue.
    Develop {
        /// Repository path.
        repo: String,
        /// Issue number or COB OID.
        id: String,
        /// Branch name (defaults to one derived from the issue).
        #[arg(short, long)]
        name: Option<String>,
        /// Branch or revision to start from (defaults to the default branch).
        #[arg(short = 'B', long)]
        base: Option<String>,
        /// Check the branch out in the current checkout.
        #[arg(short, long)]
        checkout: bool,
    },
}

/// Issue list filters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct IssueFilterArgs {
    /// Filter by author (`@me` for yourself).
    #[arg(long)]
    pub author: Option<String>,
    /// Filter by assignee (`@me` for yourself).
    #[arg(short, long)]
    pub assignee: Option<String>,
    /// Filter by comma-separated labels.
    #[arg(short, long, alias = "labels")]
    pub label: Option<String>,
    /// Filter by milestone title.
    #[arg(short, long)]
    pub milestone: Option<String>,
    /// Filter by words in the title or description.
    #[arg(short = 'S', long)]
    pub search: Option<String>,
    /// Show only the newest matches.
    #[arg(short = 'L', long)]
    pub limit: Option<usize>,
}

/// Issue metadata changes accepted by `issue edit`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct IssueMetaArgs {
    /// Comma-separated labels to add.
    #[arg(long)]
    pub add_label: Option<String>,
    /// Comma-separated labels to remove.
    #[arg(long)]
    pub remove_label: Option<String>,
    /// Comma-separated assignees to add.
    #[arg(long)]
    pub add_assignee: Option<String>,
    /// Comma-separated assignees to remove.
    #[arg(long)]
    pub remove_assignee: Option<String>,
    /// Set the milestone.
    #[arg(short, long)]
    pub milestone: Option<String>,
    /// Clear the milestone.
    #[arg(long, conflicts_with = "milestone")]
    pub remove_milestone: bool,
    /// Pin the issue.
    #[arg(long)]
    pub pin: bool,
    /// Unpin the issue.
    #[arg(long, conflicts_with = "pin")]
    pub unpin: bool,
    /// Restrict commenting to repository writers.
    #[arg(long)]
    pub lock: bool,
    /// Lift the commenting restriction.
    #[arg(long, conflicts_with = "lock")]
    pub unlock: bool,
}

/// Selects an existing comment instead of adding a new one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct CommentTargetArgs {
    /// Replace the body of a comment (ID, unique prefix, or `last` for your latest).
    #[arg(long, value_name = "COMMENT")]
    pub edit: Option<String>,
    /// Delete a comment (ID, unique prefix, or `last` for your latest).
    #[arg(long, value_name = "COMMENT", conflicts_with = "edit")]
    pub delete: Option<String>,
}

/// Closing details accepted by `issue close`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct IssueCloseArgs {
    /// Closing reason.
    #[arg(short, long, value_parser = ["completed", "not-planned", "duplicate"])]
    pub reason: Option<String>,
    /// Comment to add when closing.
    #[arg(short, long)]
    pub comment: Option<String>,
}

/// Patch COB management command (`xyz.radicle.patch`).
#[derive(Debug, Args)]
pub struct PatchCmd {
    /// Patch subcommand.
    #[command(subcommand)]
    pub action: PatchAction,
}

/// Patch subcommands.
#[derive(Debug, Subcommand)]
pub enum PatchAction {
    /// List patches in a repository.
    #[command(alias = "list")]
    Ls {
        /// Repository path.
        repo: String,
        /// State filter (`open`, `draft`, `merged`, `archived`, `all`).
        #[arg(short, long, default_value = "open")]
        state: String,
        /// List filters.
        #[command(flatten)]
        filter: PatchFilterArgs,
    },
    /// Show the current branch's patch, your patches, and requested reviews.
    Status {
        /// Repository path.
        repo: String,
    },
    /// Create a new patch proposal.
    #[command(alias = "new")]
    Create {
        /// Repository path.
        repo: String,
        /// Patch title (prompted for on a terminal).
        #[arg(short, long)]
        title: Option<String>,
        /// Patch description.
        #[command(flatten)]
        body: BodyArgs,
        /// Target base branch (defaults to repository default branch).
        #[arg(short = 'B', long)]
        base: Option<String>,
        /// Source head branch or commit SHA (defaults to the current branch, which is pushed).
        #[arg(short = 'H', long)]
        head: Option<String>,
        /// Optional source fork repository path (`OWNER/REPO`) for cross-fork patches.
        #[arg(long)]
        head_repo: Option<String>,
        /// Comma-separated labels.
        #[arg(short, long, alias = "label")]
        labels: Option<String>,
        /// Open as a draft patch.
        #[arg(short, long)]
        draft: bool,
        /// Additional patch options.
        #[command(flatten)]
        extra: PatchCreateArgs,
    },
    /// Check out a patch in the current checkout.
    #[command(alias = "co")]
    Checkout {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Local branch name (defaults to the patch's head branch).
        #[arg(short, long)]
        branch: Option<String>,
    },
    /// Show CI checks for a patch.
    Checks {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Wait until all checks finish.
        #[arg(short, long)]
        watch: bool,
        /// Seconds between refreshes.
        #[arg(short, long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..))]
        interval: u64,
    },
    /// Edit a patch's text, base, labels, reviewers, milestone, state, or lock.
    Edit {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// New title.
        #[arg(short, long)]
        title: Option<String>,
        /// New description.
        #[command(flatten)]
        body: BodyArgs,
        /// New target branch.
        #[arg(short = 'B', long)]
        base: Option<String>,
        /// Metadata changes.
        #[command(flatten)]
        meta: PatchMetaArgs,
    },
    /// Propose a patch that reverts a merged patch.
    Revert {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Title of the reverting patch.
        #[arg(short, long)]
        title: Option<String>,
        /// Open as a draft patch.
        #[arg(short, long)]
        draft: bool,
    },
    /// View a patch, revisions, reviews, and comments.
    #[command(alias = "view", alias = "get")]
    Show {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
    },
    /// Show commits and unified file diff for a patch.
    Diff {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Show only changed file names.
        #[arg(long)]
        name_only: bool,
        /// Show only per-file line counts.
        #[arg(long, conflicts_with = "name_only")]
        stat: bool,
    },
    /// Check whether a patch merges cleanly into its base branch without conflicts.
    Mergeable {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
    },
    /// Append a new revision to a patch from its head branch or a specified revision.
    Update {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Optional head revision (defaults to the patch's head branch).
        #[arg(long)]
        head: Option<String>,
        /// Revision description.
        #[arg(long, default_value = "updated revision")]
        description: String,
        /// Bring the head branch up to date with its base instead.
        #[arg(long, conflicts_with = "head")]
        sync_base: bool,
        /// Rebase instead of merging the base branch.
        #[arg(long, requires = "sync_base")]
        rebase: bool,
    },
    /// Add, edit, or delete a general or inline code-review comment on a patch.
    Comment {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Comment markdown body.
        #[arg(value_name = "BODY", conflicts_with_all = ["body", "body_file"])]
        text: Option<String>,
        /// Comment body from a file or editor.
        #[command(flatten)]
        body: BodyArgs,
        /// Existing comment to change.
        #[command(flatten)]
        target: CommentTargetArgs,
        /// Optional file path for an inline diff comment.
        #[arg(long)]
        file: Option<String>,
        /// Optional 1-based line number for an inline diff comment.
        #[arg(long)]
        line: Option<u32>,
        /// Optional diff side (`old` or `new`).
        #[arg(long)]
        side: Option<String>,
        /// Optional commit SHA for the inline comment.
        #[arg(long)]
        commit: Option<String>,
    },
    /// Code review workflows, pending comments, conflicts, suggestions, and auto-merge.
    Review(PatchReviewCmd),
    /// Merge a patch into its base branch (`merge`, `squash`, or `rebase`).
    Merge {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Merge strategy (`merge`, `squash`, `rebase`).
        #[arg(long, default_value = "merge")]
        strategy: String,
        /// Delete the head branch after a successful merge.
        #[arg(short, long)]
        delete_branch: bool,
        /// Merge automatically once all requirements are met.
        #[arg(long, conflicts_with = "delete_branch")]
        auto: bool,
    },
    /// Close (archive) a patch without merging.
    Close {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Closing details.
        #[command(flatten)]
        extra: PatchCloseArgs,
    },
    /// Reopen a closed or draft patch.
    Reopen {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Comment to add when reopening.
        #[arg(short, long)]
        comment: Option<String>,
    },
    /// Inspect or attach stacked patch metadata.
    Stack(PatchStackCmd),
    /// Manage the merge queue for patches.
    Queue(PatchQueueCmd),
}

/// Patch list filters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct PatchFilterArgs {
    /// Filter by author (`@me` for yourself).
    #[arg(long)]
    pub author: Option<String>,
    /// Filter by requested reviewer (`@me` for yourself).
    #[arg(short, long)]
    pub reviewer: Option<String>,
    /// Filter by comma-separated labels.
    #[arg(short, long, alias = "labels")]
    pub label: Option<String>,
    /// Filter by milestone title.
    #[arg(short, long)]
    pub milestone: Option<String>,
    /// Filter by target branch.
    #[arg(short = 'B', long)]
    pub base: Option<String>,
    /// Filter by source branch.
    #[arg(short = 'H', long)]
    pub head: Option<String>,
    /// Filter by words in the title or description.
    #[arg(short = 'S', long)]
    pub search: Option<String>,
    /// Show only the newest matches.
    #[arg(short = 'L', long)]
    pub limit: Option<usize>,
}

/// Additional options accepted by `patch create`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct PatchCreateArgs {
    /// Take the title and description from the commits.
    #[arg(long)]
    pub fill: bool,
    /// Comma-separated reviewers to request.
    #[arg(short, long, alias = "reviewer")]
    pub reviewers: Option<String>,
    /// Milestone title.
    #[arg(short, long)]
    pub milestone: Option<String>,
    /// Do not push the current branch first.
    #[arg(long)]
    pub no_push: bool,
}

/// Patch metadata changes accepted by `patch edit`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct PatchMetaArgs {
    /// Comma-separated labels to add.
    #[arg(long)]
    pub add_label: Option<String>,
    /// Comma-separated labels to remove.
    #[arg(long)]
    pub remove_label: Option<String>,
    /// Comma-separated reviewers to request.
    #[arg(long)]
    pub add_reviewer: Option<String>,
    /// Comma-separated reviewers to remove.
    #[arg(long)]
    pub remove_reviewer: Option<String>,
    /// Set the milestone.
    #[arg(short, long)]
    pub milestone: Option<String>,
    /// Clear the milestone.
    #[arg(long, conflicts_with = "milestone")]
    pub remove_milestone: bool,
    /// Mark a draft as ready for review.
    #[arg(long)]
    pub ready: bool,
    /// Convert to a draft.
    #[arg(long, conflicts_with = "ready")]
    pub draft: bool,
    /// Restrict commenting to repository writers.
    #[arg(long)]
    pub lock: bool,
    /// Lift the commenting restriction.
    #[arg(long, conflicts_with = "lock")]
    pub unlock: bool,
}

/// Closing details accepted by `patch close`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct PatchCloseArgs {
    /// Comment to add when closing.
    #[arg(short, long)]
    pub comment: Option<String>,
    /// Delete the head branch.
    #[arg(short, long)]
    pub delete_branch: bool,
}

/// Patch code review command (`veco patch review`).
#[derive(Debug, Args)]
pub struct PatchReviewCmd {
    /// Patch review subcommand.
    #[command(subcommand)]
    pub action: PatchReviewAction,
}

/// Patch review subcommands.
#[derive(Debug, Subcommand)]
pub enum PatchReviewAction {
    /// Submit a code review verdict (`accept`, `reject`, `comment`).
    Submit {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Verdict (`accept`, `reject`, `comment`).
        #[arg(long)]
        verdict: String,
        /// Review summary comment.
        #[arg(long, default_value = "")]
        summary: String,
    },
    /// Show incremental changes since last review and per-file review markers.
    Changes {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
    },
    /// Mark or unmark a file as reviewed at the current patch head blob OID.
    #[command(alias = "review-file")]
    File {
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
    /// Commit conflict resolutions onto a patch's head branch.
    ResolveConflicts {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Per-file resolution as `<path>=<content_or_@file>` (repeatable).
        #[arg(long = "resolution")]
        resolutions: Vec<String>,
        /// JSON object mapping file paths to resolved contents.
        #[arg(long)]
        resolutions_json: Option<String>,
        /// Optional expected base OID for optimistic CAS check.
        #[arg(long)]
        base_oid: Option<String>,
        /// Optional expected head OID for optimistic CAS check.
        #[arg(long)]
        head_oid: Option<String>,
    },
    /// Suggest reviewers ranked by commit history on files modified by a patch.
    SuggestReviewers {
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
    /// Apply an inline review code suggestion directly onto the patch head branch.
    ApplySuggestion {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Comment OID or unique prefix carrying the suggestion.
        comment_id: String,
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
    /// Manage pending batch review comments.
    Pending {
        /// Pending review action.
        #[command(subcommand)]
        action: PendingReviewAction,
    },
}

/// Pending batch review comment actions (`veco patch review pending`).
#[derive(Debug, Subcommand)]
pub enum PendingReviewAction {
    /// List queued draft comments in the user's pending batch review for a patch.
    #[command(alias = "list")]
    Ls {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
    },
    /// Queue a draft comment into the user's pending batch review for a patch.
    Add {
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
    /// Atomically submit all pending draft comments along with a review verdict.
    Submit {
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
    Discard {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
    },
}

/// Patch stack management command (`veco patch stack`).
#[derive(Debug, Args)]
pub struct PatchStackCmd {
    /// Patch stack subcommand.
    #[command(subcommand)]
    pub action: PatchStackAction,
}

/// Patch stack actions.
#[derive(Debug, Subcommand)]
pub enum PatchStackAction {
    /// Inspect the topological dependency graph of a patch stack.
    #[command(alias = "ls", alias = "get")]
    Show {
        /// Repository path.
        repo: String,
        /// Optional anchor patch number or COB OID.
        #[arg(long)]
        id: Option<String>,
    },
    /// Attach or update stack metadata on a patch.
    #[command(alias = "set")]
    Create {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Optional change ID.
        #[arg(long)]
        change_id: Option<String>,
        /// Optional stack ID.
        #[arg(long)]
        stack_id: Option<String>,
        /// Optional parent change ID in the stack.
        #[arg(long)]
        parent_change_id: Option<String>,
    },
    /// Auto-create, update, and link patches for all bookmarks ahead of the base branch.
    Sync {
        /// Repository path.
        repo: String,
        /// Optional base branch (defaults to repository default branch).
        #[arg(long)]
        base: Option<String>,
        /// Create new stack patches as drafts.
        #[arg(long)]
        draft: bool,
    },
    /// Rebase all open patches in a stack via `jj-lib` while preserving change IDs.
    Restack {
        /// Repository path.
        repo: String,
        /// Stack ID or anchor patch ID / number.
        target: String,
    },
    /// Merge an entire approved stack in topological order, auto-restacking children.
    Merge {
        /// Repository path.
        repo: String,
        /// Stack ID or anchor patch ID / number.
        target: String,
        /// Integration strategy (`rebase`, `merge`, or `squash`).
        #[arg(long, default_value = "rebase")]
        strategy: String,
        /// Delete merged head branches after landing.
        #[arg(long)]
        delete_branches: bool,
    },
}

/// Merge queue command (`veco patch queue`).
#[derive(Debug, Args)]
pub struct PatchQueueCmd {
    /// Merge queue subcommand.
    #[command(subcommand)]
    pub action: PatchQueueAction,
}

/// Merge queue actions.
#[derive(Debug, Subcommand)]
pub enum PatchQueueAction {
    /// Enqueue a ready patch onto the merge queue.
    Add {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Merge strategy (`merge`, `squash`, `rebase`).
        #[arg(long, default_value = "merge")]
        strategy: String,
    },
    /// Re-validate live invariants and process a queued patch merge.
    Process {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
    },
    /// Remove a patch from the merge queue.
    #[command(alias = "remove", alias = "dequeue")]
    Rm {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
    },
}

/// Radicle P2P node and publication command (`veco rad`).
#[derive(Debug, Args)]
pub struct RadCmd {
    /// Radicle subcommand.
    #[command(subcommand)]
    pub action: RadAction,
}

/// Radicle subcommands.
#[derive(Debug, Subcommand)]
pub enum RadAction {
    /// Show Radicle node and optional repository publication status.
    Status {
        /// Optional repository path.
        repo: Option<String>,
    },
    /// Publish a repository to Radicle storage and announce to `radicle-node`.
    Publish {
        /// Repository path.
        repo: String,
        /// Optional seeding scope (`followed` or `all`).
        #[arg(long)]
        scope: Option<String>,
    },
    /// Unpublish a repository from public Radicle announcements.
    Unpublish {
        /// Repository path.
        repo: String,
    },
    /// Sync refs and COBs between the bare repo and Radicle storage.
    Sync {
        /// Repository path.
        repo: String,
        /// Wait for connected seeds to confirm receipt of updated refs.
        #[arg(long)]
        confirm: bool,
    },
    /// List configured Radicle seeds.
    Seeds,
    /// Show per-seed sync status for a repository path or Radicle RID.
    RepoSeeds {
        /// Repository path or Radicle RID (`rad:z...`).
        target: String,
    },
    /// List or update repository delegates.
    Delegates {
        /// Repository path.
        repo: String,
        /// Add a delegate DID.
        #[arg(long)]
        add: Option<String>,
        /// Remove a delegate DID.
        #[arg(long)]
        remove: Option<String>,
    },
    /// Update the delegate quorum threshold on a published repository.
    Threshold {
        /// Repository path.
        repo: String,
        /// Minimum delegate approvals required.
        threshold: usize,
    },
    /// List or act on identity revision proposals (`accept`, `reject`, `redact`).
    Proposals {
        /// Repository path.
        repo: String,
        /// Optional revision OID to act on (requires `--action`).
        #[arg(long, requires = "action")]
        revision: Option<String>,
        /// Action (`accept`, `reject`, or `redact`; requires `--revision`).
        #[arg(long, requires = "revision")]
        action: Option<String>,
    },
    /// Update private peer DID allow-list for an opt-in private Radicle repository.
    Allow {
        /// Repository path.
        repo: String,
        /// Add a peer DID (`did:key:z6Mk...`).
        #[arg(long)]
        add: Option<String>,
        /// Remove a peer DID (`did:key:z6Mk...`).
        #[arg(long)]
        remove: Option<String>,
    },
    /// Print the local Radicle node ID (`nid`).
    Nid,
    /// List live connected and attempting Radicle peer sessions.
    #[command(alias = "sessions")]
    Peers,
    /// Connect the Radicle node to a peer (`<nid>@<host>:<port>`).
    Connect {
        /// Peer address (`<nid>@<host>:<port>`).
        addr: String,
        /// Maintain a persistent connection to this peer.
        #[arg(long)]
        persistent: bool,
    },
    /// Disconnect the Radicle node from a peer by Node ID.
    Disconnect {
        /// Peer Node ID (`z6Mk...`).
        nid: String,
    },
    /// List all repositories seeded or stored in Radicle storage (local + external).
    #[command(alias = "repos")]
    Seeded,
    /// Seed an external Radicle repository by RID (`rad:z...`).
    Seed {
        /// Radicle repository ID (`rad:z...`).
        rid: String,
        /// Optional seeding scope (`followed` or `all`).
        #[arg(long)]
        scope: Option<String>,
        /// Immediately fetch the repository from connected peers.
        #[arg(long)]
        fetch: bool,
    },
    /// Unseed an external Radicle repository by RID and remove it from Radicle storage.
    Unseed {
        /// Radicle repository ID (`rad:z...`).
        rid: String,
    },
    /// Fetch a seeded Radicle repository from connected peers.
    Fetch {
        /// Radicle repository ID (`rad:z...`).
        rid: String,
        /// Optional specific peer Node ID to fetch from.
        #[arg(long)]
        from: Option<String>,
    },
    /// List peer follow and block policies.
    Following,
    /// Follow a peer Node ID (`z6Mk...`).
    Follow {
        /// Peer Node ID (`z6Mk...`).
        nid: String,
        /// Optional human-readable alias.
        #[arg(long)]
        alias: Option<String>,
    },
    /// Remove a peer from the follow policy table.
    Unfollow {
        /// Peer Node ID (`z6Mk...`).
        nid: String,
    },
    /// Block a peer Node ID.
    Block {
        /// Peer Node ID (`z6Mk...`).
        nid: String,
    },
    /// Announce this node's inventory to connected peers.
    Inventory,
    /// Inspect the node routing table.
    Routing {
        /// Optional Radicle RID filter.
        #[arg(long)]
        rid: Option<String>,
        /// Optional peer Node ID filter.
        #[arg(long)]
        nid: Option<String>,
        /// Maximum entries to display.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Show embedded `radicle-node` runtime diagnostics and listen addresses.
    Debug,
    /// Import an externally seeded Radicle repository into a local Veco repo.
    Import {
        /// Radicle repository ID (`rad:z...`).
        rid: String,
        /// Destination Veco repository path (`owner/repo`).
        target: String,
        /// Mark the imported Veco repository private.
        #[arg(long)]
        private: bool,
    },
}

fn split_csv(raw: Option<String>) -> Vec<String> {
    raw.map(|s| {
        s.split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToString::to_string)
            .collect()
    })
    .unwrap_or_default()
}

/// Error for commands and options that only work against a server.
pub(crate) fn needs_server() -> VecoError {
    VecoError::InvalidInput("this command or option needs a server; remove `--local`".into())
}

/// Rejects options that local storage mode does not support.
pub(crate) fn server_only<T: Default + PartialEq>(options: &T) -> Result<()> {
    if *options == T::default() {
        Ok(())
    } else {
        Err(needs_server())
    }
}

fn required_title(title: Option<String>) -> Result<String> {
    title.ok_or_else(|| VecoError::InvalidInput("--title is required".into()))
}

impl IssueFilterArgs {
    /// Builds a list filter, resolving `@me` to `me`.
    pub fn build<'a>(&'a self, me: Option<&'a str>) -> TrackerFilter<'a> {
        TrackerFilter {
            equals: vec![
                ("author", resolve_me(&self.author, me)),
                ("milestone", self.milestone.as_deref()),
            ],
            contains: vec![("assignees", resolve_me(&self.assignee, me))],
            labels: self.label.as_deref(),
            search: self.search.as_deref(),
            limit: self.limit,
        }
    }
}

impl PatchFilterArgs {
    /// Builds a list filter, resolving `@me` to `me`.
    pub fn build<'a>(&'a self, me: Option<&'a str>) -> TrackerFilter<'a> {
        TrackerFilter {
            equals: vec![
                ("author", resolve_me(&self.author, me)),
                ("milestone", self.milestone.as_deref()),
                ("base_branch", self.base.as_deref()),
                ("head_branch", self.head.as_deref()),
            ],
            contains: vec![("requested_reviewers", resolve_me(&self.reviewer, me))],
            labels: self.label.as_deref(),
            search: self.search.as_deref(),
            limit: self.limit,
        }
    }
}

fn resolve_me<'a>(value: &'a Option<String>, me: Option<&'a str>) -> Option<&'a str> {
    match value.as_deref() {
        Some("@me") => me,
        other => other,
    }
}

fn author_for(actor: &str) -> CommitAuthor {
    CommitAuthor {
        name: actor.to_string(),
        email: format!("{actor}@localhost"),
    }
}

fn check_not_archived(store: &StateStore, rp: &RepoPath) -> Result<crate::store::RepoRecord> {
    let rec = store
        .get_repo_by_path(rp)?
        .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
    if rec.archived {
        return Err(VecoError::Locked(format!(
            "repository '{}' is archived and read-only",
            rec.path
        )));
    }
    Ok(rec)
}

/// Executes `veco issue ...`.
pub fn handle_issue(
    cmd: IssueCmd,
    cfg: &VecoConfig,
    store: &StateStore,
    bus: &EventBus,
    actor: &str,
    json: bool,
) -> Result<()> {
    let author = author_for(actor);
    match cmd.action {
        IssueAction::Ls {
            repo,
            state,
            filter: wanted,
        } => {
            let rp = RepoPath::parse(&repo)?;
            let filter = match state.to_ascii_lowercase().as_str() {
                "open" => Some(IssueState::Open),
                "closed" => Some(IssueState::Closed),
                "all" => None,
                other => {
                    return Err(VecoError::InvalidInput(format!(
                        "invalid issue state filter: {other}"
                    )));
                }
            };
            let issues = CobStore::list_issues(&rp.bare_disk_path(&cfg.repos_dir), filter)?;
            let kept = wanted
                .build(Some(actor))
                .apply(serde_json::to_value(issues)?);
            let issues: Vec<crate::radicle::Issue> = serde_json::from_value(kept)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&issues)?);
                return Ok(());
            }
            for i in issues {
                println!(
                    "#{:<4} {}  {:<6}  {:<14}  {}",
                    i.number,
                    i.short_id,
                    format!("{:?}", i.state).to_ascii_lowercase(),
                    i.author,
                    i.title
                );
            }
            Ok(())
        }
        IssueAction::Create {
            repo,
            title,
            body,
            labels,
            assignees,
            milestone,
        } => {
            server_only(&milestone)?;
            let title = required_title(title)?;
            let body = body.resolve("")?.unwrap_or_default();
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let issue = CobStore::create_issue(
                &rp.bare_disk_path(&cfg.repos_dir),
                &title,
                &body,
                split_csv(labels),
                split_csv(assignees),
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "issue".into(),
                object_id: issue.id.clone(),
                action: "create".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&issue)?);
            } else {
                println!(
                    "created issue #{} ({}) {}",
                    issue.number, issue.short_id, issue.title
                );
            }
            Ok(())
        }
        IssueAction::Show { repo, id } => {
            let rp = RepoPath::parse(&repo)?;
            let issue = CobStore::get_issue(&rp.bare_disk_path(&cfg.repos_dir), &id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&issue)?);
                return Ok(());
            }
            println!("#{} {} ({})", issue.number, issue.title, issue.id);
            println!("state:     {:?}", issue.state);
            println!("author:    {}", issue.author);
            println!("labels:    {}", issue.labels.join(", "));
            println!("assignees: {}", issue.assignees.join(", "));
            if !issue.description.is_empty() {
                println!("\n{}\n", issue.description);
            }
            for c in &issue.comments {
                println!(
                    "--- {} ({}) ---\n{}\n",
                    c.author,
                    c.created_at.to_rfc3339(),
                    c.body
                );
            }
            Ok(())
        }
        IssueAction::Edit {
            repo,
            id,
            title,
            body,
            meta,
        } => {
            server_only(&meta)?;
            let body = body.resolve("")?;
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let issue = CobStore::edit_issue(
                &rp.bare_disk_path(&cfg.repos_dir),
                &id,
                title,
                body,
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "issue".into(),
                object_id: issue.id.clone(),
                action: "edit".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&issue)?);
            } else {
                println!("updated issue #{}", issue.number);
            }
            Ok(())
        }
        IssueAction::Comment {
            repo,
            id,
            text,
            body,
            target,
        } => {
            server_only(&target)?;
            let body = body.require(text.as_deref())?;
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let issue = CobStore::comment_issue(
                &rp.bare_disk_path(&cfg.repos_dir),
                &id,
                &body,
                None,
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "issue".into(),
                object_id: issue.id.clone(),
                action: "comment".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&issue)?);
            } else {
                println!("commented on issue #{}", issue.number);
            }
            Ok(())
        }
        IssueAction::Label {
            repo,
            id,
            add,
            remove,
        } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let issue = CobStore::label_issue(
                &rp.bare_disk_path(&cfg.repos_dir),
                &id,
                split_csv(add),
                split_csv(remove),
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "issue".into(),
                object_id: issue.id.clone(),
                action: "label".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&issue)?);
            } else {
                println!("labels on #{}: {}", issue.number, issue.labels.join(", "));
            }
            Ok(())
        }
        IssueAction::Assign {
            repo,
            id,
            add,
            remove,
        } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let issue = CobStore::assign_issue(
                &rp.bare_disk_path(&cfg.repos_dir),
                &id,
                split_csv(add),
                split_csv(remove),
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "issue".into(),
                object_id: issue.id.clone(),
                action: "assign".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&issue)?);
            } else {
                println!(
                    "assignees on #{}: {}",
                    issue.number,
                    issue.assignees.join(", ")
                );
            }
            Ok(())
        }
        IssueAction::Close { repo, id, extra } => {
            server_only(&extra)?;
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let issue = CobStore::set_issue_state(
                &rp.bare_disk_path(&cfg.repos_dir),
                &id,
                IssueState::Closed,
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "issue".into(),
                object_id: issue.id.clone(),
                action: "close".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&issue)?);
            } else {
                println!("closed issue #{}", issue.number);
            }
            Ok(())
        }
        IssueAction::Reopen { repo, id, comment } => {
            server_only(&comment)?;
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let issue = CobStore::set_issue_state(
                &rp.bare_disk_path(&cfg.repos_dir),
                &id,
                IssueState::Open,
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "issue".into(),
                object_id: issue.id.clone(),
                action: "reopen".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&issue)?);
            } else {
                println!("reopened issue #{}", issue.number);
            }
            Ok(())
        }
        IssueAction::Status { .. }
        | IssueAction::Rm { .. }
        | IssueAction::Transfer { .. }
        | IssueAction::Develop { .. } => Err(needs_server()),
    }
}

/// Executes `veco patch ...`.
pub fn handle_patch(
    cmd: PatchCmd,
    cfg: &VecoConfig,
    store: &StateStore,
    bus: &EventBus,
    actor: &str,
    json: bool,
) -> Result<()> {
    let author = author_for(actor);
    match cmd.action {
        PatchAction::Ls {
            repo,
            state,
            filter: wanted,
        } => {
            let rp = RepoPath::parse(&repo)?;
            let filter = match state.to_ascii_lowercase().as_str() {
                "open" => Some(PatchState::Open),
                "draft" => Some(PatchState::Draft),
                "merged" => Some(PatchState::Merged),
                "archived" | "closed" => Some(PatchState::Archived),
                "all" => None,
                other => {
                    return Err(VecoError::InvalidInput(format!(
                        "invalid patch state filter: {other}"
                    )));
                }
            };
            let patches = CobStore::list_patches(&rp.bare_disk_path(&cfg.repos_dir), filter)?;
            let kept = wanted
                .build(Some(actor))
                .apply(serde_json::to_value(patches)?);
            let patches: Vec<crate::radicle::Patch> = serde_json::from_value(kept)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&patches)?);
                return Ok(());
            }
            for p in patches {
                println!(
                    "!{:<4} {}  {:<8}  {} -> {}  {}",
                    p.number,
                    p.short_id,
                    format!("{:?}", p.state).to_ascii_lowercase(),
                    p.head_branch,
                    p.base_branch,
                    p.title
                );
            }
            Ok(())
        }
        PatchAction::Create {
            repo,
            title,
            body,
            base,
            head,
            head_repo,
            labels,
            draft,
            extra,
        } => {
            server_only(&extra)?;
            let title = required_title(title)?;
            let body = body.resolve("")?.unwrap_or_default();
            let head = head.ok_or_else(|| VecoError::InvalidInput("--head is required".into()))?;
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let base_branch = base.unwrap_or_else(|| rec.default_branch.clone());
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let req = NewPatchRequest {
                title,
                description: body,
                base_branch,
                head_branch: head.clone(),
                labels: split_csv(labels),
                draft,
                author: author.clone(),
            };
            let mut patch = if let Some(fork_spec) = head_repo
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let fork_rp = RepoPath::parse(fork_spec)?;
                if fork_rp.canonical() == rp.canonical() {
                    CobStore::create_patch(&bare, &req)?
                } else {
                    let fork_rec = store.get_repo_by_path(&fork_rp)?.ok_or_else(|| {
                        VecoError::NotFound(format!("source fork not found: {fork_rp}"))
                    })?;
                    let fork_bare = fork_rp.bare_disk_path(&cfg.repos_dir);
                    let fetched_oid = crate::review::fetch_fork_branch_into_repo(
                        &bare,
                        &fork_bare,
                        &head,
                        &uuid::Uuid::new_v4().simple().to_string(),
                    )?;
                    CobStore::create_cross_fork_patch(
                        &bare,
                        &req,
                        fork_rec.uuid,
                        fork_rec.path,
                        fetched_oid,
                    )?
                }
            } else {
                CobStore::create_patch(&bare, &req)?
            };
            if let Ok(with_owners) =
                crate::review::auto_request_codeowners(store, &bare, &patch, &author)
            {
                patch = with_owners;
            }
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".into(),
                object_id: patch.id.clone(),
                action: "create".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&patch)?);
            } else {
                println!(
                    "created patch !{} ({}) {}",
                    patch.number, patch.short_id, patch.title
                );
            }
            Ok(())
        }
        PatchAction::Show { repo, id } => {
            let rp = RepoPath::parse(&repo)?;
            let patch = CobStore::get_patch(&rp.bare_disk_path(&cfg.repos_dir), &id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&patch)?);
                return Ok(());
            }
            println!("!{} {} ({})", patch.number, patch.title, patch.id);
            println!("state:     {:?}", patch.state);
            println!("branches:  {} -> {}", patch.head_branch, patch.base_branch);
            println!("approvals: {}", patch.approval_count());
            if !patch.description.is_empty() {
                println!("\n{}\n", patch.description);
            }
            for r in &patch.reviews {
                println!("review {:?} by {}: {}", r.verdict, r.reviewer, r.summary);
            }
            for c in &patch.comments {
                println!("comment by {}: {}", c.author, c.body);
            }
            Ok(())
        }
        PatchAction::Diff {
            repo,
            id,
            name_only,
            stat,
        } => {
            server_only(&(name_only || stat))?;
            let rp = RepoPath::parse(&repo)?;
            let diff = CobStore::diff_patch(&rp.bare_disk_path(&cfg.repos_dir), &id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&diff)?);
                return Ok(());
            }
            for f in diff.files {
                print!("{}", f.patch);
            }
            Ok(())
        }
        PatchAction::Mergeable { repo, id } => {
            let rp = RepoPath::parse(&repo)?;
            let rep = CobStore::check_mergeable(&rp.bare_disk_path(&cfg.repos_dir), &id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
                return Ok(());
            }
            println!("mergeable: {}", rep.mergeable);
            for c in rep.conflicts {
                println!("conflict:  {c}");
            }
            Ok(())
        }
        PatchAction::Update {
            repo,
            id,
            head,
            description,
            sync_base,
            ..
        } => {
            server_only(&sync_base)?;
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let preview = CobStore::get_patch(&bare, &id)?;
            let head_ref = head.unwrap_or(preview.head_branch);
            let patch = CobStore::add_patch_revision(&bare, &id, &head_ref, &description, &author)?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".into(),
                object_id: patch.id.clone(),
                action: "synchronize".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&patch)?);
            } else {
                println!(
                    "updated patch !{} (revisions={})",
                    patch.number,
                    patch.revisions.len()
                );
            }
            Ok(())
        }
        PatchAction::Comment {
            repo,
            id,
            text,
            body,
            target,
            file,
            line,
            side,
            commit,
        } => {
            server_only(&target)?;
            let body = body.require(text.as_deref())?;
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let location = match (file, line) {
                (Some(file_path), Some(line)) => Some(crate::radicle::CommentLocation {
                    file_path,
                    line,
                    end_line: None,
                    side,
                    commit_oid: commit,
                    suggestion: None,
                }),
                _ => None,
            };
            let patch = CobStore::comment_patch_inline(
                &rp.bare_disk_path(&cfg.repos_dir),
                &id,
                &body,
                None,
                location,
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".into(),
                object_id: patch.id.clone(),
                action: "comment".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&patch)?);
            } else {
                println!("commented on patch !{}", patch.number);
            }
            Ok(())
        }
        PatchAction::Review(rev_cmd) => handle_patch_review(rev_cmd, cfg, store, bus, actor, json),
        PatchAction::Stack(stack_cmd) => match stack_cmd.action {
            PatchStackAction::Show { repo, id } => crate::cli::workspace::handle_review(
                crate::cli::workspace::ReviewCmd {
                    action: crate::cli::workspace::ReviewAction::Stack { repo, id },
                },
                cfg,
                store,
                bus,
                actor,
                json,
            ),
            PatchStackAction::Create {
                repo,
                id,
                change_id,
                stack_id,
                parent_change_id,
            } => {
                let rp = RepoPath::parse(&repo)?;
                let rec = check_not_archived(store, &rp)?;
                let patch = CobStore::set_patch_stack(
                    &rp.bare_disk_path(&cfg.repos_dir),
                    &id,
                    change_id,
                    stack_id,
                    parent_change_id,
                    &author,
                )?;
                bus.publish(VecoEvent::CobChanged {
                    repo_uuid: rec.uuid,
                    kind: "patch".into(),
                    object_id: patch.id.clone(),
                    action: "stack".into(),
                    actor: actor.to_string(),
                });
                if json {
                    println!("{}", serde_json::to_string_pretty(&patch)?);
                } else {
                    println!("updated stack metadata on patch !{}", patch.number);
                }
                Ok(())
            }
            PatchStackAction::Sync { repo, base, draft } => {
                let rp = RepoPath::parse(&repo)?;
                let rec = check_not_archived(store, &rp)?;
                let base_br = base.unwrap_or_else(|| rec.default_branch.clone());
                let report = crate::review::sync_patch_stack(
                    &cfg.state_dir,
                    &rp.bare_disk_path(&cfg.repos_dir),
                    rec.uuid,
                    &base_br,
                    draft,
                    None,
                    &author,
                )?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "stack sync: created={} updated={} linked={}",
                        report.created.len(),
                        report.updated.len(),
                        report.linked
                    );
                }
                Ok(())
            }
            PatchStackAction::Restack { repo, target } => {
                let rp = RepoPath::parse(&repo)?;
                let rec = check_not_archived(store, &rp)?;
                let report = crate::review::restack_patch_stack(
                    &cfg.state_dir,
                    &rp.bare_disk_path(&cfg.repos_dir),
                    rec.uuid,
                    &target,
                    &author,
                )?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "restacked {} patch(es) in stack {}",
                        report.restacked.len(),
                        report.stack_id
                    );
                }
                Ok(())
            }
            PatchStackAction::Merge {
                repo,
                target,
                strategy,
                delete_branches,
            } => {
                let rp = RepoPath::parse(&repo)?;
                let rec = check_not_archived(store, &rp)?;
                let strat = MergeStrategy::parse(&strategy)?;
                let bare = rp.bare_disk_path(&cfg.repos_dir);
                let policy = Policy::load_or_default(&cfg.policy_path())?;
                let engine = AclEngine::new(policy, store.clone());
                let is_admin = store.get_user(actor)?.is_some_and(|u| u.is_admin);
                let principal = Principal::User {
                    username: actor.to_ascii_lowercase(),
                    is_admin,
                    token_scopes: None,
                    repo_grants: None,
                };
                let all_patches = CobStore::list_patches(&bare, None)?;
                let anchor = all_patches
                    .iter()
                    .find(|p| p.stack_id.as_deref() == Some(target.as_str()))
                    .cloned()
                    .or_else(|| CobStore::get_patch(&bare, &target).ok())
                    .ok_or_else(|| {
                        VecoError::NotFound(format!("stack or patch not found: {target}"))
                    })?;
                let preview = crate::review::build_patch_stack(&bare, Some(&anchor.id), None, &[])?;
                let mut reqs_by_branch = std::collections::BTreeMap::new();
                let mut restack_allowed = std::collections::BTreeSet::new();
                for node in &preview.nodes {
                    if !matches!(node.state, PatchState::Open | PatchState::Draft) {
                        continue;
                    }
                    if !reqs_by_branch.contains_key(&node.base_branch) {
                        let dec = engine.evaluate(&AuthzRequest {
                            principal: principal.clone(),
                            action: "patch:merge".into(),
                            path: rp.clone(),
                            ref_name: Some(format!("refs/heads/{}", node.base_branch)),
                            repo: Some(rec.clone()),
                        })?;
                        reqs_by_branch.insert(node.base_branch.clone(), dec.requirements);
                    }
                    if node.head_branch != rec.default_branch
                        && engine
                            .evaluate(&AuthzRequest {
                                principal: principal.clone(),
                                action: "ref:force-push".into(),
                                path: rp.clone(),
                                ref_name: Some(format!("refs/heads/{}", node.head_branch)),
                                repo: Some(rec.clone()),
                            })
                            .is_ok()
                    {
                        restack_allowed.insert(node.head_branch.clone());
                    }
                }
                for node in &preview.nodes {
                    if !matches!(node.state, PatchState::Open | PatchState::Draft) {
                        continue;
                    }
                    if reqs_by_branch
                        .get(&node.base_branch)
                        .is_some_and(|r| r.require_codeowners)
                        && let Ok(patch_full) = CobStore::get_patch(&bare, &node.patch_id)
                    {
                        let co_eval = crate::review::evaluate_codeowners_for_patch(
                            store,
                            &bare,
                            &patch_full,
                        )?;
                        if !co_eval.satisfied {
                            return Err(VecoError::Forbidden(format!(
                                "patch !{} requires CODEOWNERS approval from: {}",
                                node.number,
                                co_eval.missing_owners.join(", ")
                            )));
                        }
                    }
                }
                let report = crate::review::merge_patch_stack(
                    &cfg.state_dir,
                    &bare,
                    rec.uuid,
                    &target,
                    strat,
                    delete_branches,
                    &rec.ci_statuses,
                    &reqs_by_branch,
                    &rec.default_branch,
                    &restack_allowed,
                    &author,
                )?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "merged {} patch(es) in stack {}",
                        report.merged.len(),
                        report.stack_id
                    );
                }
                Ok(())
            }
        },
        PatchAction::Queue(q_cmd) => {
            let action = match q_cmd.action {
                PatchQueueAction::Add { repo, id, strategy } => {
                    crate::cli::workspace::ReviewAction::QueueAdd { repo, id, strategy }
                }
                PatchQueueAction::Process { repo, id } => {
                    crate::cli::workspace::ReviewAction::QueueProcess { repo, id }
                }
                PatchQueueAction::Rm { repo, id } => {
                    crate::cli::workspace::ReviewAction::QueueRemove { repo, id }
                }
            };
            crate::cli::workspace::handle_review(
                crate::cli::workspace::ReviewCmd { action },
                cfg,
                store,
                bus,
                actor,
                json,
            )
        }
        PatchAction::Merge {
            repo,
            id,
            strategy,
            delete_branch,
            auto,
        } => {
            server_only(&auto)?;
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let strat = MergeStrategy::parse(&strategy)?;
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let patch_preview = CobStore::get_patch(&bare, &id)?;

            // Evaluate policy requirements for `patch:merge` on the target branch.
            let policy = Policy::load_or_default(&cfg.policy_path())?;
            let engine = AclEngine::new(policy, store.clone());
            let is_admin = store.get_user(actor)?.is_some_and(|u| u.is_admin);
            let dec = engine.evaluate(&AuthzRequest {
                principal: Principal::User {
                    username: actor.to_ascii_lowercase(),
                    is_admin,
                    token_scopes: None,
                    repo_grants: None,
                },
                action: "patch:merge".into(),
                path: rp.clone(),
                ref_name: Some(format!("refs/heads/{}", patch_preview.base_branch)),
                repo: Some(rec.clone()),
            })?;

            if dec.requirements.require_codeowners {
                let co_eval =
                    crate::review::evaluate_codeowners_for_patch(store, &bare, &patch_preview)?;
                if !co_eval.satisfied {
                    return Err(VecoError::Forbidden(format!(
                        "CODEOWNERS approval required from: {}",
                        co_eval.missing_owners.join(", ")
                    )));
                }
            }
            let (merged, res) = CobStore::merge_patch_with_store(
                &bare,
                &id,
                strat,
                &author,
                dec.requirements,
                rec.ci_statuses.clone(),
                delete_branch,
                Some(store),
            )?;
            let _ = crate::review::retarget_stack_children(&bare, &merged, &author);
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".into(),
                object_id: merged.id.clone(),
                action: "merge".into(),
                actor: actor.to_string(),
            });
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "patch": merged,
                        "merge": res,
                    }))?
                );
            } else {
                println!(
                    "merged patch !{} into {} ({:?}, commit {})",
                    merged.number,
                    merged.base_branch,
                    res.strategy,
                    &res.commit_oid[..7]
                );
            }
            Ok(())
        }
        PatchAction::Close { repo, id, extra } => {
            server_only(&extra)?;
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let patch = CobStore::set_patch_state(
                &rp.bare_disk_path(&cfg.repos_dir),
                &id,
                PatchState::Archived,
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".into(),
                object_id: patch.id.clone(),
                action: "close".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&patch)?);
            } else {
                println!("closed patch !{}", patch.number);
            }
            Ok(())
        }
        PatchAction::Reopen { repo, id, comment } => {
            server_only(&comment)?;
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let patch = CobStore::set_patch_state(
                &rp.bare_disk_path(&cfg.repos_dir),
                &id,
                PatchState::Open,
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".into(),
                object_id: patch.id.clone(),
                action: "reopen".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&patch)?);
            } else {
                println!("reopened patch !{}", patch.number);
            }
            Ok(())
        }
        PatchAction::Status { .. }
        | PatchAction::Checkout { .. }
        | PatchAction::Checks { .. }
        | PatchAction::Edit { .. }
        | PatchAction::Revert { .. } => Err(needs_server()),
    }
}

/// Parses `--resolution path=content_or_@file` pairs and optional `--resolutions-json` into a resolution map.
pub fn parse_conflict_resolutions(
    pairs: &[String],
    json_raw: Option<&str>,
) -> Result<std::collections::BTreeMap<String, String>> {
    let mut map = std::collections::BTreeMap::new();
    if let Some(raw) = json_raw {
        let parsed: std::collections::BTreeMap<String, String> = serde_json::from_str(raw)
            .map_err(|e| VecoError::InvalidInput(format!("invalid --resolutions-json: {e}")))?;
        map.extend(parsed);
    }
    for pair in pairs {
        let (path, value) = pair.split_once('=').ok_or_else(|| {
            VecoError::InvalidInput(format!(
                "invalid --resolution '{pair}' (expected <path>=<content_or_@file>)"
            ))
        })?;
        let resolved = if let Some(file_path) = value.strip_prefix('@') {
            std::fs::read_to_string(file_path)?
        } else {
            value.to_string()
        };
        map.insert(path.trim().to_string(), resolved);
    }
    if map.is_empty() {
        return Err(VecoError::InvalidInput(
            "provide at least one --resolution <path>=<content> or --resolutions-json".into(),
        ));
    }
    Ok(map)
}

fn handle_patch_review(
    cmd: PatchReviewCmd,
    cfg: &VecoConfig,
    store: &StateStore,
    bus: &EventBus,
    actor: &str,
    json: bool,
) -> Result<()> {
    let author = author_for(actor);
    match cmd.action {
        PatchReviewAction::Submit {
            repo,
            id,
            verdict,
            summary,
        } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let v = ReviewVerdict::parse(&verdict)?;
            let patch = CobStore::review_patch(
                &rp.bare_disk_path(&cfg.repos_dir),
                &id,
                v,
                &summary,
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".into(),
                object_id: patch.id.clone(),
                action: "review".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&patch)?);
            } else {
                println!(
                    "reviewed patch !{} ({:?}, approvals={})",
                    patch.number,
                    v,
                    patch.approval_count()
                );
            }
            Ok(())
        }
        PatchReviewAction::ResolveConflicts {
            repo,
            id,
            resolutions,
            resolutions_json,
            base_oid,
            head_oid,
        } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let res_map = parse_conflict_resolutions(&resolutions, resolutions_json.as_deref())?;
            let patch = crate::review::resolve_conflicts_at(
                &bare,
                &id,
                res_map,
                &author,
                base_oid.as_deref(),
                head_oid.as_deref(),
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".into(),
                object_id: patch.id.clone(),
                action: "synchronize".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&patch)?);
            } else {
                println!(
                    "resolved conflicts on patch !{} (head={})",
                    patch.number,
                    &patch.head_oid[..7.min(patch.head_oid.len())]
                );
            }
            Ok(())
        }
        other => {
            let action = match other {
                PatchReviewAction::Changes { repo, id } => {
                    crate::cli::workspace::ReviewAction::Changes { repo, id }
                }
                PatchReviewAction::File {
                    repo,
                    id,
                    file,
                    unmark,
                } => crate::cli::workspace::ReviewAction::ReviewFile {
                    repo,
                    id,
                    file,
                    unmark,
                },
                PatchReviewAction::Timeline { repo, id } => {
                    crate::cli::workspace::ReviewAction::Timeline { repo, id }
                }
                PatchReviewAction::Readiness { repo, id } => {
                    crate::cli::workspace::ReviewAction::Readiness { repo, id }
                }
                PatchReviewAction::Conflicts { repo, id } => {
                    crate::cli::workspace::ReviewAction::Conflicts { repo, id }
                }
                PatchReviewAction::SuggestReviewers { repo, id } => {
                    crate::cli::workspace::ReviewAction::SuggestReviewers { repo, id }
                }
                PatchReviewAction::RequestReviewers {
                    repo,
                    id,
                    add,
                    remove,
                } => crate::cli::workspace::ReviewAction::RequestReviewers {
                    repo,
                    id,
                    add,
                    remove,
                },
                PatchReviewAction::ResolveThread {
                    repo,
                    id,
                    comment_id,
                    reopen,
                } => crate::cli::workspace::ReviewAction::ResolveThread {
                    repo,
                    id,
                    comment_id,
                    reopen,
                },
                PatchReviewAction::ApplySuggestion {
                    repo,
                    id,
                    comment_id,
                } => crate::cli::workspace::ReviewAction::ApplySuggestion {
                    repo,
                    id,
                    comment_id,
                },
                PatchReviewAction::AutoMerge {
                    repo,
                    id,
                    disable,
                    strategy,
                } => crate::cli::workspace::ReviewAction::AutoMerge {
                    repo,
                    id,
                    disable,
                    strategy,
                },
                PatchReviewAction::Pending { action } => match action {
                    PendingReviewAction::Ls { repo, id } => {
                        crate::cli::workspace::ReviewAction::PendingLs { repo, id }
                    }
                    PendingReviewAction::Add {
                        repo,
                        id,
                        body,
                        file,
                        line,
                        end_line,
                        suggestion,
                    } => crate::cli::workspace::ReviewAction::PendingAdd {
                        repo,
                        id,
                        body,
                        file,
                        line,
                        end_line,
                        suggestion,
                    },
                    PendingReviewAction::Submit {
                        repo,
                        id,
                        verdict,
                        summary,
                    } => crate::cli::workspace::ReviewAction::PendingSubmit {
                        repo,
                        id,
                        verdict,
                        summary,
                    },
                    PendingReviewAction::Discard { repo, id } => {
                        crate::cli::workspace::ReviewAction::PendingDiscard { repo, id }
                    }
                },
                PatchReviewAction::Submit { .. } | PatchReviewAction::ResolveConflicts { .. } => {
                    unreachable!()
                }
            };
            crate::cli::workspace::handle_review(
                crate::cli::workspace::ReviewCmd { action },
                cfg,
                store,
                bus,
                actor,
                json,
            )
        }
    }
}

/// Executes `veco rad ...`.
pub fn handle_rad(cmd: RadCmd, cfg: &VecoConfig, store: &StateStore, json: bool) -> Result<()> {
    let rad = RadicleEngine::new(cfg.clone(), store.clone());
    match cmd.action {
        RadAction::Status { repo } => {
            let rp = repo.as_deref().map(RepoPath::parse).transpose()?;
            let status = rad.status(rp.as_ref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
                return Ok(());
            }
            println!("nid:         {}", status.nid);
            println!("node_online: {}", status.node_online);
            println!("rad_home:    {}", status.rad_home.display());
            println!(
                "seeding:     {} (scope={})",
                status.seeding_policy, status.seeding_scope
            );
            println!(
                "peers:       {} connected ({} in / {} out), {} followed",
                status.connected_peers,
                status.inbound_peers,
                status.outbound_peers,
                status.followed_peers
            );
            println!(
                "seeded:      {} total ({} external), {} bytes",
                status.seeded_repos, status.external_seeded_repos, status.storage_bytes
            );
            if let Some(r) = status.repo {
                println!("repo:        {}", r.path);
                println!("rid:         {}", r.rid.unwrap_or_else(|| "-".into()));
                println!("published:   {}", r.published);
                println!("issues/pats: {}/{}", r.issue_count, r.patch_count);
            }
            Ok(())
        }
        RadAction::Publish { repo, scope } => {
            let parsed_scope = crate::radicle::sync::parse_rad_scope(scope.as_deref())?;
            let rp = RepoPath::parse(&repo)?;
            let rec = rad.publish_with_scope(&rp, parsed_scope)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rec)?);
            } else {
                println!(
                    "published {} ({})",
                    rec.path,
                    rec.rid.as_deref().unwrap_or("-")
                );
            }
            Ok(())
        }
        RadAction::Unpublish { repo } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = rad.unpublish(&rp)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rec)?);
            } else {
                println!("unpublished {}", rec.path);
            }
            Ok(())
        }
        RadAction::Sync { repo, confirm } => {
            let rp = RepoPath::parse(&repo)?;
            let report = rad.sync_with_options(&rp, None, confirm)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "synced {} ({}) pushed={} announced={}",
                    report.repo_path,
                    report.rid,
                    report.pushed_to_storage,
                    report.announced_to_node
                );
            }
            Ok(())
        }
        RadAction::Seeds => {
            let seeds = &cfg.radicle.default_seeds;
            if json {
                println!("{}", serde_json::to_string_pretty(seeds)?);
                return Ok(());
            }
            for s in seeds {
                println!("{s}");
            }
            Ok(())
        }
        RadAction::RepoSeeds { target } => {
            let rid = if target.starts_with("rad:z") {
                target
            } else {
                let rp = RepoPath::parse(&target)?;
                let rec = store
                    .get_repo_by_path(&rp)?
                    .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
                let Some(rid) = rec.rid.or(rec.radicle.rid) else {
                    if json {
                        println!("[]");
                    }
                    return Ok(());
                };
                rid
            };
            let list = rad.repo_seeds(&rid)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
                return Ok(());
            }
            for s in list {
                println!(
                    "{}\t{}\t{}\t{}",
                    s.nid,
                    if s.connected { "connected" } else { "offline" },
                    s.sync_status,
                    s.addrs.join(",")
                );
            }
            Ok(())
        }
        RadAction::Delegates { repo, add, remove } => {
            let rp = RepoPath::parse(&repo)?;
            let delegates = rad.update_delegates(&rp, add.as_deref(), remove.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&delegates)?);
                return Ok(());
            }
            for d in delegates {
                println!("{d}");
            }
            Ok(())
        }
        RadAction::Threshold { repo, threshold } => {
            let rp = RepoPath::parse(&repo)?;
            let res = rad.update_threshold(&rp, threshold)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!("threshold for {} -> {}", rp, res["threshold"]);
            }
            Ok(())
        }
        RadAction::Proposals {
            repo,
            revision,
            action,
        } => {
            let rp = RepoPath::parse(&repo)?;
            if let (Some(rev), Some(act)) = (revision.as_deref(), action.as_deref()) {
                let prop = rad.act_identity_proposal(&rp, rev, act)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&prop)?);
                } else {
                    println!("proposal {} -> {}", prop.id, prop.state);
                }
            } else {
                let list = rad.list_identity_proposals(&rp)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&list)?);
                } else {
                    for p in list {
                        println!("{}\t{}\t{}\t{}", p.id, p.state, p.threshold, p.title);
                    }
                }
            }
            Ok(())
        }
        RadAction::Allow { repo, add, remove } => {
            let rp = RepoPath::parse(&repo)?;
            let allowed = rad.update_private_allow(&rp, add.as_deref(), remove.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&allowed)?);
            } else {
                for d in allowed {
                    println!("{d}");
                }
            }
            Ok(())
        }
        RadAction::Nid => {
            let nid = rad.nid()?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "nid": nid }))?
                );
            } else {
                println!("{nid}");
            }
            Ok(())
        }
        RadAction::Peers => {
            let peers = rad.list_sessions()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&peers)?);
                return Ok(());
            }
            for p in peers {
                println!("{}\t{}\t{}\t{}", p.nid, p.link, p.state, p.addr);
            }
            Ok(())
        }
        RadAction::Connect { addr, persistent } => {
            let sess = rad.connect_peer_opts(&addr, persistent)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&sess)?);
            } else {
                println!("connected {} ({})", sess.nid, sess.addr);
            }
            Ok(())
        }
        RadAction::Disconnect { nid } => {
            rad.disconnect_peer(&nid)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "disconnected": nid }))?
                );
            } else {
                println!("disconnected {nid}");
            }
            Ok(())
        }
        RadAction::Seeded => {
            let repos = rad.list_seeded_repos()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&repos)?);
                return Ok(());
            }
            for r in repos {
                println!(
                    "{}\t{}\t{}\t{}\t{}B",
                    r.rid,
                    r.kind,
                    r.name.as_deref().unwrap_or("-"),
                    r.scope,
                    r.disk_bytes
                );
            }
            Ok(())
        }
        RadAction::Seed { rid, scope, fetch } => {
            let parsed_scope = crate::radicle::sync::parse_rad_scope(scope.as_deref())?;
            let (repo, fetch_report) = rad.seed_external(&rid, parsed_scope, fetch)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({ "repo": repo, "fetch": fetch_report })
                    )?
                );
            } else {
                println!("seeded {} (scope={})", repo.rid, repo.scope);
            }
            Ok(())
        }
        RadAction::Unseed { rid } => {
            let removed = rad.unseed_external(&rid)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({ "rid": rid, "unseeded": removed })
                    )?
                );
            } else {
                println!("unseeded {rid} ({removed})");
            }
            Ok(())
        }
        RadAction::Fetch { rid, from } => {
            let report = rad.fetch_rid(&rid, from.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if report.ok {
                println!(
                    "fetched {} from {} ({} refs)",
                    report.rid,
                    report.peer.as_deref().unwrap_or("-"),
                    report.updated_refs
                );
            }
            if !report.ok {
                return Err(VecoError::Radicle(format!(
                    "fetch failed for {}: {}",
                    report.rid,
                    report.error.as_deref().unwrap_or("unknown error")
                )));
            }
            Ok(())
        }
        RadAction::Following => {
            let list = rad.list_followed_peers()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
                return Ok(());
            }
            for f in list {
                println!(
                    "{}\t{}\t{}",
                    f.nid,
                    f.policy,
                    f.alias.as_deref().unwrap_or("-")
                );
            }
            Ok(())
        }
        RadAction::Follow { nid, alias } => {
            let entry = rad.follow_peer(&nid, alias.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entry)?);
            } else {
                println!("following {}", entry.nid);
            }
            Ok(())
        }
        RadAction::Unfollow { nid } => {
            let removed = rad.unfollow_peer(&nid)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({ "nid": nid, "unfollowed": removed })
                    )?
                );
            } else {
                println!("unfollowed {nid} ({removed})");
            }
            Ok(())
        }
        RadAction::Block { nid } => {
            let entry = rad.block_peer(&nid)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entry)?);
            } else {
                println!("blocked {}", entry.nid);
            }
            Ok(())
        }
        RadAction::Inventory => {
            let announced = rad.announce_inventory()?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "announced": announced }))?
                );
            } else {
                println!("announced inventory ({announced})");
            }
            Ok(())
        }
        RadAction::Routing { rid, nid, limit } => {
            let entries = rad.routing_table(rid.as_deref(), nid.as_deref(), limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entries)?);
                return Ok(());
            }
            for e in entries {
                println!(
                    "{}\t{}\t{}",
                    e.rid,
                    e.seed_count,
                    if e.local { "local" } else { "remote" }
                );
            }
            Ok(())
        }
        RadAction::Debug => {
            let info = rad.debug_info()?;
            println!("{}", serde_json::to_string_pretty(&info)?);
            Ok(())
        }
        RadAction::Import {
            rid,
            target,
            private,
        } => {
            let rp = RepoPath::parse(&target)?;
            let rec = rad.import_external_rid(&rid, &rp, private, true, EventBus::default())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rec)?);
            } else {
                println!("imported {} -> {}", rid, rec.path);
            }
            Ok(())
        }
    }
}
