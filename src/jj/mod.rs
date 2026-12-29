//! Native Jujutsu (`jj-lib`) engine backed directly by `veco`'s bare Git repositories.

pub mod conflicts;
pub mod evolog;
pub mod interdiff;
pub mod op_log;
pub mod revset;
pub mod rewrite;
pub mod store;
pub mod workspace;

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use jj_lib::config::{ConfigLayer, ConfigSource, StackedConfig};
use jj_lib::settings::UserSettings;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VecoError};

pub use conflicts::{
    JjConflictTerm, JjFileConflict, inspect_commit_conflicts, inspect_merge_conflicts_jj,
};
pub use evolog::{EvologEntry, EvologReport, get_evolog};
pub use interdiff::{InterdiffResult, compute_interdiff, patch_interdiff};
pub use op_log::{JjBookmarkDelta, JjOpEntry, JjUndoReport, list_ops, undo_op};
pub use revset::{
    DEFAULT_REVSET_TIMEOUT, JjRevsetResult, build_commit_graph_jj, evaluate_revset_for_repo,
    list_commits_revset_jj,
};
pub use rewrite::{
    RebaseBranchSpec, RebasedBranchResult, generate_fresh_change_id,
    rebase_branch_onto_preserving_change_id, rebase_branch_preserving_change_id,
    rebase_branches_atomic, rewrite_commit_tree_preserving_change_id,
};
pub use store::{
    JjSidecarStore, inspect_commit, remove_sidecar, resolve_and_inspect_commit, resolve_change_id,
    sync_from_git, update_git_target,
};
pub use workspace::{JjWorkspaceInfo, detect_workspace};

/// Jujutsu commit metadata computed via `jj-lib` against the repository index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JjCommitMeta {
    /// Full commit hex OID.
    pub commit_oid: String,
    /// Normalized lowercase reverse-hex change ID.
    pub change_id: String,
    /// Shortest unique change ID prefix length across the repository (minimum 4).
    pub change_id_prefix_len: usize,
    /// Whether the commit introduces no tree changes relative to its parents.
    pub is_empty: bool,
    /// Whether the commit's root tree contains unresolved JJ conflicts.
    pub has_conflict: bool,
    /// Whether multiple visible commits share this change ID.
    #[serde(default)]
    pub divergent: bool,
}

/// Constructs `jj-lib` `UserSettings` for server-side operations without reading host user configs.
pub(crate) fn server_user_settings(name: &str, email: &str) -> Result<UserSettings> {
    let safe_name = if name.trim().is_empty() {
        "veco"
    } else {
        name.trim()
    };
    let safe_email = if email.trim().is_empty() {
        "veco@localhost"
    } else {
        email.trim()
    };
    let mut config = StackedConfig::with_defaults();
    let toml_text = format!(
        "[user]\nname = {name:?}\nemail = {email:?}\n\
         [operation]\nhostname = \"veco\"\nusername = {name:?}\n\
         [signing]\nbackend = \"none\"\nbehavior = \"drop\"\n\
         [git]\nexecutable-path = \"git\"\nwrite-change-id-header = true\n\
         abandon-unreachable-commits = true\nrecord-synthetic-predecessors = true\n",
        name = safe_name,
        email = safe_email,
    );
    let layer = ConfigLayer::parse(ConfigSource::User, &toml_text)
        .map_err(|e| VecoError::Internal(format!("failed to build jj config: {e}")))?;
    config.add_layer(layer);
    UserSettings::from_config_and_home_dir(config, None)
        .map_err(|e| VecoError::Internal(format!("failed to initialize jj settings: {e}")))
}

struct ThreadWaker(Thread);

impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

/// Drives a local `?Send` `jj-lib` future to completion on the current thread.
pub(crate) fn block_on_local<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => thread::park(),
        }
    }
}
