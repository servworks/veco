//! Full upstream `jj-lib` revset parsing and bounded server-side evaluation.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::StreamExt as _;
use jj_lib::backend::CommitId;
use jj_lib::fileset::FilesetAliasesMap;
use jj_lib::git::REMOTE_NAME_FOR_LOCAL_GIT_REPO;
use jj_lib::id_prefix::IdPrefixContext;
use jj_lib::object_id::ObjectId as _;
use jj_lib::ref_name::WorkspaceName;
use jj_lib::repo::{ReadonlyRepo, Repo as _};
use jj_lib::revset::{
    RevsetAliasesMap, RevsetDiagnostics, RevsetExtensions, RevsetParseContext,
    RevsetWorkspaceContext, SymbolResolver, parse as parse_jj_revset,
};
use jj_lib::ui_path::RepoPathUiConverter;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Result, VecoError};
use crate::git::read::{
    CommitGraphResponse, CommitInfo, GraphCommit, collect_graph_refs, commit_to_base_info,
    open_gix, resolve_commit_oid,
};
use crate::jj::store::JjSidecarStore;
use crate::jj::{JjCommitMeta, block_on_local};

/// Default server-side timeout guarding pathological revset scans (e.g. `diff_contains()`).
pub const DEFAULT_REVSET_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum revset expression byte length accepted by server APIs.
pub const MAX_REVSET_LEN: usize = 2048;

/// Result of evaluating a `jj-lib` revset expression against a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JjRevsetResult {
    /// Matched commit metadata ordered as returned by `jj-lib`.
    pub commits: Vec<JjCommitMeta>,
    /// Whether additional commits matched beyond `limit`.
    pub truncated: bool,
}

fn escape_jj_string(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
}

fn build_forge_aliases(default_branch: Option<&str>) -> RevsetAliasesMap {
    let mut aliases = RevsetAliasesMap::new();
    let trunk_expr = match default_branch.map(str::trim).filter(|s| !s.is_empty()) {
        Some(br) => {
            let escaped = escape_jj_string(br);
            format!("coalesce(present(\"{escaped}\"), present(main), present(master))")
        }
        None => "coalesce(present(main), present(master))".to_string(),
    };
    let _ = aliases.insert("trunk()", trunk_expr, None);
    let _ = aliases.insert("immutable_heads()", "trunk() | tags()", None);
    let _ = aliases.insert("immutable()", "::immutable_heads()", None);
    let _ = aliases.insert("mutable()", "~immutable()", None);
    let _ = aliases.insert("branches()", "bookmarks()", None);
    let _ = aliases.insert("HEAD", "trunk()", None);
    aliases
}

/// Evaluates a full `jj-lib` revset expression on a loaded `ReadonlyRepo` with result and time bounds.
pub(crate) fn evaluate_revset_in_loaded(
    repo: &Arc<ReadonlyRepo>,
    default_branch: Option<&str>,
    expr: &str,
    limit: usize,
    timeout: Duration,
) -> Result<JjRevsetResult> {
    let limit = limit.clamp(1, 1000);
    let expr_trimmed = expr.trim();
    if expr_trimmed.is_empty() {
        return Err(VecoError::InvalidInput("revset expression is empty".into()));
    }
    if expr_trimmed.len() > MAX_REVSET_LEN {
        return Err(VecoError::InvalidInput(format!(
            "revset expression exceeds maximum length of {MAX_REVSET_LEN} bytes"
        )));
    }

    let aliases = build_forge_aliases(default_branch);
    let fileset_aliases = FilesetAliasesMap::new();
    let extensions = Arc::new(RevsetExtensions::default());
    let now = jiff::Timestamp::now().to_zoned_datetime(jiff::tz::TimeZone::UTC);
    let path_converter = RepoPathUiConverter::Fs {
        cwd: PathBuf::from("/"),
        base: PathBuf::from("/"),
    };
    let ws_ctx = RevsetWorkspaceContext {
        path_converter: &path_converter,
        workspace_name: WorkspaceName::DEFAULT,
    };
    let parse_ctx = RevsetParseContext {
        aliases_map: &aliases,
        local_variables: HashMap::new(),
        user_email: "",
        current_time: now,
        default_ignored_remote: Some(REMOTE_NAME_FOR_LOCAL_GIT_REPO),
        fileset_aliases_map: &fileset_aliases,
        extensions: &extensions,
        workspace: Some(ws_ctx),
    };

    let mut diagnostics = RevsetDiagnostics::new();
    let user_expr = parse_jj_revset(&mut diagnostics, expr_trimmed, &parse_ctx)
        .map_err(|e| VecoError::InvalidInput(format!("invalid revset '{expr_trimmed}': {e}")))?;

    let started = Instant::now();
    let root_id = repo.store().root_commit_id().clone();

    block_on_local(async {
        let id_ctx = IdPrefixContext::new(extensions.clone());
        let id_index = id_ctx
            .populate(repo.as_ref())
            .await
            .map_err(|e| VecoError::Git(format!("jj id prefix index error: {e}")))?;
        let resolver = SymbolResolver::new(repo.as_ref(), extensions.symbol_resolvers())
            .with_id_prefix_context(&id_ctx);
        let resolved = user_expr
            .resolve_user_expression(repo.as_ref(), &resolver)
            .await
            .map_err(|e| {
                VecoError::InvalidInput(format!(
                    "revset resolution failed for '{expr_trimmed}': {e}"
                ))
            })?;
        let revset = resolved
            .evaluate()
            .map_err(|e| VecoError::Git(format!("revset evaluation failed: {e}")))?;
        if started.elapsed() > timeout {
            return Err(VecoError::ServiceUnavailable(
                "revset evaluation timed out".into(),
            ));
        }

        let mut stream = revset.stream();
        let mut matched_ids: Vec<CommitId> = Vec::new();
        let mut truncated = false;

        loop {
            if started.elapsed() > timeout {
                return Err(VecoError::ServiceUnavailable(
                    "revset evaluation timed out".into(),
                ));
            }
            let Some(item) = stream.next().await else {
                break;
            };
            if started.elapsed() > timeout {
                return Err(VecoError::ServiceUnavailable(
                    "revset evaluation timed out".into(),
                ));
            }
            let cid = item.map_err(|e| VecoError::Git(format!("revset stream error: {e}")))?;
            if cid == root_id {
                continue;
            }
            if matched_ids.len() >= limit {
                truncated = true;
                break;
            }
            matched_ids.push(cid);
        }
        if started.elapsed() > timeout {
            return Err(VecoError::ServiceUnavailable(
                "revset evaluation timed out".into(),
            ));
        }

        let mut commits = Vec::with_capacity(matched_ids.len());
        for commit_id in matched_ids {
            if started.elapsed() > timeout {
                return Err(VecoError::ServiceUnavailable(
                    "revset evaluation timed out".into(),
                ));
            }
            let commit = repo
                .store()
                .get_commit_async(&commit_id)
                .await
                .map_err(|e| VecoError::Git(format!("failed to load commit: {e}")))?;
            let change_id = commit.change_id();
            let prefix_len = id_index
                .shortest_change_prefix_len(repo.as_ref(), change_id)
                .await
                .map(|n| n.max(4).min(change_id.reverse_hex().len()))
                .unwrap_or_else(|_| 4.min(change_id.reverse_hex().len()));
            let is_empty = commit.is_empty(repo.index()).await.unwrap_or(false);
            let has_conflict = commit.has_conflict();
            let divergent = repo
                .resolve_change_id(change_id)
                .await
                .ok()
                .flatten()
                .is_some_and(|t| t.is_divergent());
            commits.push(JjCommitMeta {
                commit_oid: commit.id().hex(),
                change_id: change_id.reverse_hex(),
                change_id_prefix_len: prefix_len,
                is_empty,
                has_conflict,
                divergent,
            });
        }

        Ok(JjRevsetResult { commits, truncated })
    })
}

/// Opens the repo's synced JJ sidecar and evaluates a revset expression.
pub fn evaluate_revset_for_repo(
    state_dir: &Path,
    bare_dir: &Path,
    repo_uuid: Uuid,
    default_branch: Option<&str>,
    expr: &str,
    limit: usize,
) -> Result<JjRevsetResult> {
    JjSidecarStore::with_synced_repo(
        state_dir,
        bare_dir,
        repo_uuid,
        "veco",
        "veco@localhost",
        |repo| evaluate_revset_in_loaded(repo, default_branch, expr, limit, DEFAULT_REVSET_TIMEOUT),
    )
}

/// Builds a decorated commit graph using native `jj-lib` revset evaluation and ID prefix lengths.
pub fn build_commit_graph_jj(
    state_dir: &Path,
    bare_dir: &Path,
    repo_uuid: Uuid,
    default_branch: Option<&str>,
    rev: Option<&str>,
    limit: usize,
    revset: Option<&str>,
) -> Result<CommitGraphResponse> {
    let limit = limit.clamp(1, 300);
    let revset_clean = revset
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let rev_trimmed = rev.map(str::trim).filter(|s| !s.is_empty());
    let rev_label = rev_trimmed
        .filter(|s| !s.eq_ignore_ascii_case("all"))
        .unwrap_or("all")
        .to_string();

    let scoped_rev = match rev_trimmed {
        Some(spec) if !spec.eq_ignore_ascii_case("all") => {
            match scope_rev_to_jj_expr(state_dir, bare_dir, repo_uuid, spec)? {
                Some(expr) => Some(expr),
                None => {
                    return Ok(CommitGraphResponse {
                        rev: rev_label,
                        revset: revset_clean,
                        commits: Vec::new(),
                        truncated: false,
                    });
                }
            }
        }
        _ => None,
    };

    let effective_expr = match (scoped_rev.as_deref(), revset_clean.as_deref()) {
        (Some(scoped), Some(rs)) => format!("(::({scoped})) & ({rs})"),
        (None, Some(rs)) => rs.to_string(),
        (Some(scoped), None) => format!("::({scoped})"),
        (None, None) => "all()".to_string(),
    };

    let eval = evaluate_revset_for_repo(
        state_dir,
        bare_dir,
        repo_uuid,
        default_branch,
        &effective_expr,
        limit,
    )?;

    let gix_repo = open_gix(bare_dir)?;
    let ref_map = collect_graph_refs(&gix_repo)?;
    let mut commits = Vec::with_capacity(eval.commits.len());

    for meta in eval.commits {
        let Ok(oid) = gix::ObjectId::from_hex(meta.commit_oid.as_bytes()) else {
            continue;
        };
        let Ok(commit) = gix_repo.find_commit(oid) else {
            continue;
        };
        let info = commit_to_base_info(&commit)?;
        let refs = ref_map.get(&oid).cloned().unwrap_or_default();
        commits.push(GraphCommit {
            sha: info.oid,
            short_sha: info.short_oid,
            parents: info.parents,
            refs,
            change_id: Some(meta.change_id),
            change_id_prefix_len: Some(meta.change_id_prefix_len),
            is_empty: meta.is_empty,
            has_conflict: meta.has_conflict,
            divergent: meta.divergent,
            message: info.message,
            subject: info.subject,
            author: info.author_name,
            email: info.author_email,
            date: info.authored_at,
        });
    }

    Ok(CommitGraphResponse {
        rev: rev_label,
        revset: revset_clean,
        commits,
        truncated: eval.truncated,
    })
}

/// Lists commits matching a `jj-lib` revset expression (for `/-/commits?revset=...`),
/// honoring optional `?rev=` and `?path=` filters.
#[allow(clippy::too_many_arguments)]
pub fn list_commits_revset_jj(
    state_dir: &Path,
    bare_dir: &Path,
    repo_uuid: Uuid,
    default_branch: Option<&str>,
    rev: Option<&str>,
    path_filter: Option<&str>,
    revset: &str,
    limit: usize,
    skip: usize,
) -> Result<Vec<CommitInfo>> {
    let mut expr = format!("({revset})");
    if let Some(spec) = rev
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
    {
        let Some(scoped) = scope_rev_to_jj_expr(state_dir, bare_dir, repo_uuid, spec)? else {
            return Ok(Vec::new());
        };
        expr = format!("(::({scoped})) & {expr}");
    }
    if let Some(path) = path_filter
        .map(|s| s.trim().trim_matches('/'))
        .filter(|s| !s.is_empty())
    {
        let escaped = escape_jj_string(path);
        expr = format!("{expr} & files(\"{escaped}\")");
    }

    let fetch = limit.saturating_add(skip).clamp(1, 1000);
    let eval =
        evaluate_revset_for_repo(state_dir, bare_dir, repo_uuid, default_branch, &expr, fetch)?;
    let gix_repo = open_gix(bare_dir)?;
    let mut out = Vec::new();
    for meta in eval.commits.into_iter().skip(skip).take(limit) {
        let Ok(oid) = gix::ObjectId::from_hex(meta.commit_oid.as_bytes()) else {
            continue;
        };
        let Ok(commit) = gix_repo.find_commit(oid) else {
            continue;
        };
        let mut info = commit_to_base_info(&commit)?;
        info.change_id = Some(meta.change_id);
        info.change_id_prefix_len = Some(meta.change_id_prefix_len);
        info.is_empty = meta.is_empty;
        info.has_conflict = meta.has_conflict;
        info.divergent = meta.divergent;
        out.push(info);
    }
    Ok(out)
}

fn scope_rev_to_jj_expr(
    state_dir: &Path,
    bare_dir: &Path,
    repo_uuid: Uuid,
    spec: &str,
) -> Result<Option<String>> {
    let gix_repo = open_gix(bare_dir)?;
    match resolve_commit_oid(&gix_repo, Some(spec)) {
        Ok(Some(oid)) => Ok(Some(oid.to_string())),
        Ok(None) => Ok(None),
        Err(VecoError::Conflict(msg)) => Err(VecoError::Conflict(msg)),
        Err(VecoError::NotFound(_)) => {
            if let Some(oid) =
                crate::jj::store::resolve_change_id(state_dir, bare_dir, repo_uuid, spec)?
            {
                Ok(Some(oid))
            } else {
                Err(VecoError::NotFound(format!("revision not found: {spec}")))
            }
        }
        Err(e) => Err(e),
    }
}
