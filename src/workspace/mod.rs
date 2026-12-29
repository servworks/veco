//! Personal workspace state, rebuildable activity index, standalone snippets, and developer experience utilities.

pub mod activity;
pub mod dx;
pub mod notify;
pub mod personal;
pub mod snippets;

pub use activity::{
    ActivityIndexStore, ActivityItem, ActivityKind, DashboardResponse, InboxItem, InboxResponse,
    ResolvedPin, ResolvedRecentWork, ReviewQueueItem, ReviewQueueResponse, WorkspaceEngine,
    extract_mentions,
};
pub use dx::{
    BulkActionKind, BulkActionReport, BulkRepoResult, GitCommandSet, OpenedPermalink, PaletteEntry,
    RepoCompareRow, ResolvedPermalink, build_palette_index, compare_multi_repos,
    copy_ready_git_commands, execute_bulk_action, open_permalink, resolve_permalink,
};
pub use personal::{
    Bookmark, InboxReadState, PatchReviewProgress, PendingReviewComment, PersonalStateStore,
    PinnedItem, PrivateNote, RecentWorkItem, ReviewedFileMarker, SavedSearch, UserWorkspaceState,
    WatchPreset, patch_progress_key,
};
pub use snippets::{Snippet, SnippetFile, SnippetStore, SnippetVisibility};
