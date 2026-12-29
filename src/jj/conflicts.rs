//! Structured N-way Jujutsu conflict inspection via `jj-lib::merged_tree::MergedTree`.

use std::path::Path;

use futures_util::StreamExt as _;
use jj_lib::backend::CommitId;
use jj_lib::conflicts::{
    ConflictMarkerStyle, ConflictMaterializeOptions, MaterializedTreeValue,
    materialize_merge_result_to_bytes, materialize_tree_value,
};
use jj_lib::files::MergeOptions;
use jj_lib::merge::Merge;
use jj_lib::merged_tree::MergedTree;
use jj_lib::repo::Repo as _;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Result, VecoError};
use crate::git::read::{is_binary_bytes, open_gix, resolve_commit_oid};
use crate::jj::block_on_local;
use crate::jj::store::JjSidecarStore;

/// One base or side term inside a structured N-way Jujutsu file conflict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JjConflictTerm {
    /// Human-readable label for this term (if present).
    #[serde(default)]
    pub label: String,
    /// UTF-8 file content for this term (`None` when binary or absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// True if this side's content is binary.
    pub is_binary: bool,
    /// True if the file was deleted/absent on this side.
    pub absent: bool,
}

/// Structured N-way conflict for a single file path inside a JJ commit or virtual merge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JjFileConflict {
    /// Repository-relative conflicted file path.
    pub path: String,
    /// Base terms (removed sides of the N-way merge).
    pub bases: Vec<JjConflictTerm>,
    /// Positive terms (added sides of the N-way merge).
    pub adds: Vec<JjConflictTerm>,
    /// Materialized JJ diff-style conflict markers text.
    pub conflict_markers: String,
}

/// Inspects structured N-way JJ conflicts present inside a single commit's `MergedTree`.
pub fn inspect_commit_conflicts(
    state_dir: &Path,
    bare_dir: &Path,
    repo_uuid: Uuid,
    rev: &str,
) -> Result<Vec<JjFileConflict>> {
    let gix_repo = open_gix(bare_dir)?;
    JjSidecarStore::with_synced_repo(
        state_dir,
        bare_dir,
        repo_uuid,
        "veco",
        "veco@localhost",
        |repo| {
            let oid_hex = match resolve_commit_oid(&gix_repo, Some(rev)) {
                Ok(Some(oid)) => oid.to_string(),
                Ok(None) => return Ok(Vec::new()),
                Err(VecoError::Conflict(m)) => return Err(VecoError::Conflict(m)),
                Err(VecoError::NotFound(_)) => {
                    JjSidecarStore::resolve_change_id_in_repo(repo, rev)?
                        .ok_or_else(|| VecoError::NotFound(format!("revision not found: {rev}")))?
                }
                Err(e) => return Err(e),
            };
            let bytes = hex::decode(&oid_hex)
                .map_err(|e| VecoError::Git(format!("invalid OID '{oid_hex}': {e}")))?;
            let commit_id = CommitId::from_bytes(&bytes);
            block_on_local(async {
                let commit = repo
                    .store()
                    .get_commit_async(&commit_id)
                    .await
                    .map_err(|e| VecoError::NotFound(format!("commit not found: {e}")))?;
                extract_tree_conflicts(repo.store(), &commit.tree()).await
            })
        },
    )
}

const MAX_CONFLICT_FILES: usize = 64;
const MAX_CONFLICT_BLOB_BYTES: usize = 1024 * 1024;

/// Computes structured N-way JJ conflicts for a virtual 3-way merge of `base` and `head`.
pub fn inspect_merge_conflicts_jj(
    state_dir: &Path,
    bare_dir: &Path,
    repo_uuid: Uuid,
    base_rev: &str,
    head_rev: &str,
) -> Result<Vec<JjFileConflict>> {
    let gix_repo = open_gix(bare_dir)?;
    JjSidecarStore::with_synced_repo(
        state_dir,
        bare_dir,
        repo_uuid,
        "veco",
        "veco@localhost",
        |repo| {
            let resolve = |spec: &str, label: &str| -> Result<gix::ObjectId> {
                match resolve_commit_oid(&gix_repo, Some(spec)) {
                    Ok(Some(oid)) => Ok(oid),
                    Ok(None) => Err(VecoError::NotFound(format!(
                        "{label} revision not found: {spec}"
                    ))),
                    Err(VecoError::Conflict(m)) => Err(VecoError::Conflict(m)),
                    Err(VecoError::NotFound(_)) => {
                        let hex_oid = JjSidecarStore::resolve_change_id_in_repo(repo, spec)?
                            .ok_or_else(|| {
                                VecoError::NotFound(format!("{label} revision not found: {spec}"))
                            })?;
                        gix::ObjectId::from_hex(hex_oid.as_bytes())
                            .map_err(|e| VecoError::Git(format!("invalid OID '{hex_oid}': {e}")))
                    }
                    Err(e) => Err(e),
                }
            };
            let base_oid = resolve(base_rev, "base")?;
            let head_oid = resolve(head_rev, "head")?;
            let mb_oid = gix_repo
                .merge_base(base_oid, head_oid)
                .ok()
                .flatten()
                .map(|id| id.detach());

            block_on_local(async {
                let store = repo.store();
                let base_c = store
                    .get_commit_async(&CommitId::from_bytes(base_oid.as_bytes()))
                    .await
                    .map_err(|e| VecoError::NotFound(format!("base commit missing: {e}")))?;
                let head_c = store
                    .get_commit_async(&CommitId::from_bytes(head_oid.as_bytes()))
                    .await
                    .map_err(|e| VecoError::NotFound(format!("head commit missing: {e}")))?;
                let ancestor_tree = match mb_oid {
                    Some(mb) => store
                        .get_commit_async(&CommitId::from_bytes(mb.as_bytes()))
                        .await
                        .map_err(|e| VecoError::Git(format!("merge base commit missing: {e}")))?
                        .tree(),
                    None => MergedTree::resolved(store.clone(), store.empty_tree_id().clone()),
                };

                let merged = MergedTree::merge(Merge::from_vec(vec![
                    (base_c.tree(), format!("base ({base_rev})")),
                    (ancestor_tree, "merge-base".to_string()),
                    (head_c.tree(), format!("head ({head_rev})")),
                ]))
                .await
                .map_err(|e| VecoError::Git(format!("virtual JJ merge failed: {e}")))?;

                extract_tree_conflicts(store, &merged).await
            })
        },
    )
}

async fn extract_tree_conflicts(
    store: &std::sync::Arc<jj_lib::store::Store>,
    tree: &MergedTree,
) -> Result<Vec<JjFileConflict>> {
    if !tree.has_conflict() {
        return Ok(Vec::new());
    }
    let mat_opts = ConflictMaterializeOptions {
        marker_style: ConflictMarkerStyle::Diff,
        marker_len: None,
        merge: MergeOptions {
            hunk_level: jj_lib::files::FileMergeHunkLevel::Line,
            same_change: jj_lib::merge::SameChange::Accept,
        },
    };
    let mut out = Vec::new();
    let mut stream = tree.conflicts();
    while let Some((path, value_res)) = stream.next().await {
        if out.len() >= MAX_CONFLICT_FILES {
            break;
        }
        let value = value_res.map_err(|e| VecoError::Git(format!("conflict stream error: {e}")))?;
        let path_str = path.as_internal_file_string().to_string();
        let mat = materialize_tree_value(store, &path, value, tree.labels())
            .await
            .map_err(|e| VecoError::Git(format!("conflict materialize error: {e}")))?;
        match mat {
            MaterializedTreeValue::FileConflict(fc) => {
                let labels = fc.labels.as_merge();
                let mut any_binary_or_large = false;

                let mut bases = Vec::new();
                for (i, content) in fc.contents.removes().enumerate() {
                    let lbl = labels
                        .removes()
                        .nth(i)
                        .cloned()
                        .unwrap_or_else(|| format!("base {}", i + 1));
                    let absent = fc.ids.removes().nth(i).is_none_or(|id| id.is_none());
                    let bytes = content.as_ref();
                    let bin = is_binary_bytes(bytes);
                    let too_large = bytes.len() > MAX_CONFLICT_BLOB_BYTES;
                    if bin || too_large {
                        any_binary_or_large = true;
                    }
                    bases.push(JjConflictTerm {
                        label: lbl,
                        content: (!absent && !bin && !too_large)
                            .then(|| String::from_utf8_lossy(bytes).into_owned()),
                        is_binary: bin,
                        absent,
                    });
                }

                let mut adds = Vec::new();
                for (i, content) in fc.contents.adds().enumerate() {
                    let lbl = labels
                        .adds()
                        .nth(i)
                        .cloned()
                        .unwrap_or_else(|| format!("side {}", i + 1));
                    let absent = fc.ids.adds().nth(i).is_none_or(|id| id.is_none());
                    let bytes = content.as_ref();
                    let bin = is_binary_bytes(bytes);
                    let too_large = bytes.len() > MAX_CONFLICT_BLOB_BYTES;
                    if bin || too_large {
                        any_binary_or_large = true;
                    }
                    adds.push(JjConflictTerm {
                        label: lbl,
                        content: (!absent && !bin && !too_large)
                            .then(|| String::from_utf8_lossy(bytes).into_owned()),
                        is_binary: bin,
                        absent,
                    });
                }

                let markers = if any_binary_or_large {
                    "<binary or oversized file conflict>".to_string()
                } else {
                    let markers_bytes =
                        materialize_merge_result_to_bytes(&fc.contents, &fc.labels, &mat_opts);
                    String::from_utf8_lossy(markers_bytes.as_ref()).into_owned()
                };

                out.push(JjFileConflict {
                    path: path_str,
                    bases,
                    adds,
                    conflict_markers: markers,
                });
            }
            MaterializedTreeValue::OtherConflict { .. } => {
                out.push(JjFileConflict {
                    path: path_str,
                    bases: Vec::new(),
                    adds: Vec::new(),
                    conflict_markers: "Unresolved non-file tree conflict (mode/symlink/directory)"
                        .to_string(),
                });
            }
            _ => {}
        }
    }
    Ok(out)
}
