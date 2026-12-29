//! Server-side Jujutsu operation log (`op log`) inspection and atomic `undo` with dry-run preview.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::slice;

use chrono::{DateTime, TimeZone, Utc};
use futures_util::TryStreamExt as _;
use jj_lib::object_id::ObjectId as _;
use jj_lib::op_walk::{resolve_op_with_repo, walk_ancestors};
use jj_lib::repo::Repo as _;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Result, VecoError};
use crate::jj::block_on_local;
use crate::jj::store::JjSidecarStore;

/// Single operation entry in the repository's server-side JJ operation log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JjOpEntry {
    /// Full operation hex ID.
    pub id: String,
    /// Short 12-char operation ID prefix.
    pub short_id: String,
    /// Parent operation hex IDs.
    pub parents: Vec<String>,
    /// Human-readable description of the operation.
    pub description: String,
    /// Actor username recorded in operation metadata.
    pub user: String,
    /// Hostname recorded in operation metadata.
    pub hostname: String,
    /// Operation completion timestamp.
    pub timestamp: DateTime<Utc>,
    /// Snapshot of local bookmarks (`name -> commit_oid`) after this operation.
    pub bookmarks: BTreeMap<String, String>,
}

/// Bookmark transition caused by undoing a JJ operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JjBookmarkDelta {
    /// Bookmark (branch) short name.
    pub name: String,
    /// Commit OID before undo (`None` if bookmark did not exist).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_oid: Option<String>,
    /// Commit OID after undo (`None` if bookmark will be deleted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_oid: Option<String>,
}

/// Outcome (or dry-run preview) of undoing a server-side JJ operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JjUndoReport {
    /// Operation ID that was undone (or targeted for undo).
    pub undone_op_id: String,
    /// Parent operation ID whose ref targets were restored (or would be restored).
    pub restored_op_id: String,
    /// New operation ID created by the undo (`None` on dry-run).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_op_id: Option<String>,
    /// Whether this call was a dry-run preview with zero mutations.
    pub dry_run: bool,
    /// Bookmark changes applied (or previewed).
    pub bookmark_changes: Vec<JjBookmarkDelta>,
    /// Tag changes applied (or previewed).
    #[serde(default)]
    pub tag_changes: Vec<JjBookmarkDelta>,
}

/// Lists recent server-side Jujutsu operations (newest first).
pub fn list_ops(
    state_dir: &Path,
    bare_dir: &Path,
    repo_uuid: Uuid,
    limit: usize,
) -> Result<Vec<JjOpEntry>> {
    let limit = limit.clamp(1, 200);
    JjSidecarStore::with_synced_repo(
        state_dir,
        bare_dir,
        repo_uuid,
        "veco",
        "veco@localhost",
        |repo| {
            block_on_local(async {
                let root_op_id = repo.op_store().root_operation_id().clone();
                let mut stream = std::pin::pin!(walk_ancestors(slice::from_ref(repo.operation())));
                let mut out = Vec::new();
                while let Some(op) = stream
                    .try_next()
                    .await
                    .map_err(|e| VecoError::Git(format!("op log walk failed: {e}")))?
                {
                    if *op.id() == root_op_id {
                        break;
                    }
                    let id_hex = op.id().hex();
                    let meta = op.metadata();
                    let ts = Utc
                        .timestamp_millis_opt(meta.time.end.timestamp.0)
                        .single()
                        .unwrap_or_else(Utc::now);
                    let mut bookmarks = BTreeMap::new();
                    if let Ok(view) = op.view().await {
                        for (name, target) in view.local_bookmarks() {
                            if let Some(cid) = target.as_normal() {
                                bookmarks.insert(name.as_str().to_string(), cid.hex());
                            }
                        }
                    }
                    out.push(JjOpEntry {
                        short_id: id_hex.chars().take(12).collect(),
                        id: id_hex,
                        parents: op.parent_ids().iter().map(|p| p.hex()).collect(),
                        description: meta.description.clone(),
                        user: meta.username.clone(),
                        hostname: meta.hostname.clone(),
                        timestamp: ts,
                        bookmarks,
                    });
                    if out.len() >= limit {
                        break;
                    }
                }
                Ok(out)
            })
        },
    )
}

/// Atomically undoes a server-side JJ operation (defaulting to the latest operation)
/// by reverting only the ref changes introduced by that operation and exporting refs back to bare Git.
pub fn undo_op(
    state_dir: &Path,
    bare_dir: &Path,
    repo_uuid: Uuid,
    op_id: Option<&str>,
    dry_run: bool,
    actor_name: &str,
    actor_email: &str,
) -> Result<JjUndoReport> {
    let op_spec = op_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("@");

    if dry_run {
        return JjSidecarStore::with_synced_repo(
            state_dir,
            bare_dir,
            repo_uuid,
            actor_name,
            actor_email,
            |repo| {
                block_on_local(async {
                    let root_op_id = repo.op_store().root_operation_id().clone();
                    let target_op =
                        resolve_op_with_repo(repo.as_ref(), op_spec)
                            .await
                            .map_err(|e| {
                                VecoError::NotFound(format!("operation not found '{op_spec}': {e}"))
                            })?;
                    let parents = target_op
                        .parents()
                        .await
                        .map_err(|e| VecoError::Git(format!("failed to load op parent: {e}")))?;
                    let parent_op = parents.into_iter().next().ok_or_else(|| {
                        VecoError::InvalidInput("cannot undo the root operation".into())
                    })?;
                    if *parent_op.id() == root_op_id {
                        return Err(VecoError::InvalidInput(
                            "cannot undo the initial repository import operation".into(),
                        ));
                    }
                    let target_view = target_op
                        .view()
                        .await
                        .map_err(|e| VecoError::Git(format!("failed to load target view: {e}")))?;
                    let parent_view = parent_op
                        .view()
                        .await
                        .map_err(|e| VecoError::Git(format!("failed to load parent view: {e}")))?;
                    let (bookmark_changes, tag_changes) =
                        compute_op_undo_deltas(repo.view(), &target_view, &parent_view);
                    Ok(JjUndoReport {
                        undone_op_id: target_op.id().hex(),
                        restored_op_id: parent_op.id().hex(),
                        new_op_id: None,
                        dry_run: true,
                        bookmark_changes,
                        tag_changes,
                    })
                })
            },
        );
    }

    let (mut report, new_op_id) = JjSidecarStore::mutate_and_export_with_op(
        state_dir,
        bare_dir,
        repo_uuid,
        actor_name,
        actor_email,
        &format!("undo operation {op_spec}"),
        |tx| {
            block_on_local(async {
                let base_repo = tx.base_repo();
                let root_op_id = base_repo.op_store().root_operation_id().clone();
                let target_op = resolve_op_with_repo(base_repo, op_spec)
                    .await
                    .map_err(|e| {
                        VecoError::NotFound(format!("operation not found '{op_spec}': {e}"))
                    })?;
                let parents = target_op
                    .parents()
                    .await
                    .map_err(|e| VecoError::Git(format!("failed to load op parent: {e}")))?;
                let parent_op = parents.into_iter().next().ok_or_else(|| {
                    VecoError::InvalidInput("cannot undo the root operation".into())
                })?;
                if *parent_op.id() == root_op_id {
                    return Err(VecoError::InvalidInput(
                        "cannot undo the initial repository import operation".into(),
                    ));
                }
                let target_view = target_op
                    .view()
                    .await
                    .map_err(|e| VecoError::Git(format!("failed to load target view: {e}")))?;
                let parent_view = parent_op
                    .view()
                    .await
                    .map_err(|e| VecoError::Git(format!("failed to load parent view: {e}")))?;
                let (bookmark_changes, tag_changes) =
                    compute_op_undo_deltas(tx.repo().view(), &target_view, &parent_view);

                for delta in &bookmark_changes {
                    let ref_name = jj_lib::ref_name::RefName::new(&delta.name);
                    let target = parent_view.get_local_bookmark(ref_name).clone();
                    tx.repo_mut().set_local_bookmark_target(ref_name, target);
                }

                for delta in &tag_changes {
                    let ref_name = jj_lib::ref_name::RefName::new(&delta.name);
                    let target = parent_view.get_local_tag(ref_name).clone();
                    tx.repo_mut().set_local_tag_target(ref_name, target);
                }

                Ok(JjUndoReport {
                    undone_op_id: target_op.id().hex(),
                    restored_op_id: parent_op.id().hex(),
                    new_op_id: None,
                    dry_run: false,
                    bookmark_changes,
                    tag_changes,
                })
            })
        },
    )?;
    report.new_op_id = Some(new_op_id);
    Ok(report)
}

fn compute_op_undo_deltas(
    current: &jj_lib::view::View,
    target_op_view: &jj_lib::view::View,
    parent_op_view: &jj_lib::view::View,
) -> (Vec<JjBookmarkDelta>, Vec<JjBookmarkDelta>) {
    let bm_names: BTreeSet<String> = target_op_view
        .local_bookmarks()
        .map(|(n, _)| n.as_str().to_string())
        .chain(
            parent_op_view
                .local_bookmarks()
                .map(|(n, _)| n.as_str().to_string()),
        )
        .collect();
    let mut bookmark_changes = Vec::new();
    for name in bm_names {
        let r = jj_lib::ref_name::RefName::new(&name);
        if target_op_view.get_local_bookmark(r) == parent_op_view.get_local_bookmark(r) {
            continue;
        }
        let from_oid = current.get_local_bookmark(r).as_normal().map(|c| c.hex());
        let to_oid = parent_op_view
            .get_local_bookmark(r)
            .as_normal()
            .map(|c| c.hex());
        if from_oid != to_oid {
            bookmark_changes.push(JjBookmarkDelta {
                name,
                from_oid,
                to_oid,
            });
        }
    }

    let tag_names: BTreeSet<String> = target_op_view
        .local_tags()
        .map(|(n, _)| n.as_str().to_string())
        .chain(
            parent_op_view
                .local_tags()
                .map(|(n, _)| n.as_str().to_string()),
        )
        .collect();
    let mut tag_changes = Vec::new();
    for name in tag_names {
        let r = jj_lib::ref_name::RefName::new(&name);
        if target_op_view.get_local_tag(r) == parent_op_view.get_local_tag(r) {
            continue;
        }
        let from_oid = current.get_local_tag(r).as_normal().map(|c| c.hex());
        let to_oid = parent_op_view.get_local_tag(r).as_normal().map(|c| c.hex());
        if from_oid != to_oid {
            tag_changes.push(JjBookmarkDelta {
                name,
                from_oid,
                to_oid,
            });
        }
    }

    (bookmark_changes, tag_changes)
}
