//! Pure-Rust `gix` bare-repository read operations (branches, tags, commits, trees, blobs, diffs, blame).

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use chrono::{DateTime, TimeZone, Utc};
use gix::bstr::ByteSlice;
use gix::object::tree::EntryKind;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VecoError};

/// Branch summary returned by `list_branches`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchInfo {
    /// Branch short name (e.g. `main`, `feat/foo`).
    pub name: String,
    /// Full ref name (`refs/heads/...`).
    pub full_ref: String,
    /// Tip commit SHA.
    pub commit_oid: String,
    /// First line of commit message.
    pub subject: String,
    /// Author name.
    pub author: String,
    /// Author timestamp.
    pub timestamp: DateTime<Utc>,
    /// Whether this branch is the repository's default HEAD target.
    pub is_default: bool,
}

/// Tag summary with peeled target commit SHA (real target SHA for annotated tags).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagInfo {
    /// Tag short name (e.g. `v1.0.0`).
    pub name: String,
    /// Full ref name (`refs/tags/...`).
    pub full_ref: String,
    /// Direct ref object ID (tag object SHA for annotated tags, commit SHA for lightweight tags).
    pub tag_oid: String,
    /// Peeled target commit SHA.
    pub target_commit_oid: String,
    /// Whether this tag is an annotated Git tag object.
    pub is_annotated: bool,
    /// Annotation message (empty for lightweight tags).
    pub message: String,
    /// Tagger or commit author name.
    pub tagger: String,
    /// Tag or commit timestamp.
    pub timestamp: DateTime<Utc>,
}

/// Commit summary returned by `list_commits` and `compare`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitInfo {
    /// Full 40-char commit SHA.
    pub oid: String,
    /// Short 7-char SHA prefix.
    pub short_oid: String,
    /// Parent commit SHAs.
    pub parents: Vec<String>,
    /// Author name.
    pub author_name: String,
    /// Author email.
    pub author_email: String,
    /// Author timestamp.
    pub authored_at: DateTime<Utc>,
    /// Committer name.
    pub committer_name: String,
    /// Committer email.
    pub committer_email: String,
    /// Commit timestamp.
    pub committed_at: DateTime<Utc>,
    /// First line of commit message.
    pub subject: String,
    /// Full commit message.
    pub message: String,
}

/// File-level diff entry between two trees.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffFile {
    /// Path relative to repository root.
    pub path: String,
    /// Previous path when renamed, if any.
    #[serde(default)]
    pub old_path: Option<String>,
    /// Change status (`added`, `deleted`, `modified`, `mode_changed`).
    pub status: String,
    /// Number of added lines.
    pub additions: usize,
    /// Number of removed lines.
    pub deletions: usize,
    /// Whether either side is binary.
    pub is_binary: bool,
    /// Unified diff patch text (empty for binary blobs).
    pub patch: String,
}

/// Detailed commit view including file diffs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitDetail {
    /// Commit metadata.
    pub commit: CommitInfo,
    /// Changed files compared to first parent (or empty tree for root commits).
    pub files: Vec<DiffFile>,
    /// Total lines added across all files.
    pub total_additions: usize,
    /// Total lines deleted across all files.
    pub total_deletions: usize,
    /// Cryptographic commit signature verification status, when hydrated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<crate::git::verify::CommitSignature>,
}

/// Single entry inside a repository tree listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeEntryInfo {
    /// Filename or directory name.
    pub name: String,
    /// Full path relative to repository root.
    pub path: String,
    /// Entry kind (`blob`, `tree`, `symlink`, `submodule`).
    pub kind: String,
    /// Git mode string (`100644`, `100755`, `040000`, `120000`, `160000`).
    pub mode: String,
    /// Object SHA.
    pub oid: String,
    /// Blob byte size (`None` for directories/submodules).
    #[serde(default)]
    pub size: Option<u64>,
}

/// Binary-safe on-demand blob payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobContent {
    /// File path relative to repository root.
    pub path: String,
    /// Blob object SHA.
    pub oid: String,
    /// Git mode string (`100644`, `100755`, `120000`).
    pub mode: String,
    /// Exact byte length.
    pub size: usize,
    /// Whether the blob contains NUL bytes (binary content).
    pub is_binary: bool,
    /// UTF-8 text if non-binary and valid UTF-8.
    #[serde(default)]
    pub text: Option<String>,
    /// Detected language display name (e.g. `FOL`, `Rust`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// Detected language hex color (e.g. `#b380ff`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language_color: Option<String>,
    /// Syntax highlight token spans when highlighting is requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highlight_spans: Option<Vec<crate::git::highlight::HighlightSpan>>,
    /// Sanitized syntax-highlighted HTML when `?highlight=html` is requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highlight_html: Option<String>,
    /// Raw bytes (omitted from JSON serialization unless callers request base64).
    #[serde(skip)]
    pub bytes: Vec<u8>,
}

/// Single blamed source line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlameLine {
    /// 1-based line number.
    pub line_no: usize,
    /// Commit SHA introducing this line.
    pub commit_oid: String,
    /// Author name.
    pub author: String,
    /// Author timestamp.
    pub timestamp: DateTime<Utc>,
    /// Line text (without trailing newline).
    pub content: String,
}

/// Comparison summary between `base` and `head` revisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompareResult {
    /// Resolved base commit SHA.
    pub base_oid: String,
    /// Resolved head commit SHA.
    pub head_oid: String,
    /// Merge base commit SHA, if the two histories share an ancestor.
    #[serde(default)]
    pub merge_base_oid: Option<String>,
    /// Commits reachable from `head` but not `base`.
    pub ahead_commits: Vec<CommitInfo>,
    /// Number of commits `base` is ahead of `head`.
    pub behind_count: usize,
    /// File diffs from `base` (or merge-base) to `head`.
    pub files: Vec<DiffFile>,
}

/// Opens a bare repository with `gix`.
pub fn open_gix(bare_dir: &Path) -> Result<gix::Repository> {
    gix::open(bare_dir).map_err(|e| VecoError::Git(format!("failed to open repo: {e}")))
}

/// Resolves a revision spec (`HEAD`, branch name including `feat/foo`, tag, or SHA) to a commit OID.
pub fn resolve_commit_oid(
    repo: &gix::Repository,
    rev: Option<&str>,
) -> Result<Option<gix::ObjectId>> {
    let spec = rev.unwrap_or("HEAD").trim();
    if spec.is_empty() || spec == "HEAD" {
        let mut head = repo
            .head()
            .map_err(|e| VecoError::Git(format!("failed to read HEAD: {e}")))?;
        if head.is_unborn() {
            return Ok(None);
        }
        let commit = head
            .peel_to_commit()
            .map_err(|e| VecoError::Git(format!("failed to peel HEAD: {e}")))?;
        return Ok(Some(commit.id));
    }

    // Resolve direct branch and tag refs before falling back to rev-parse.
    for candidate in [
        spec.to_string(),
        format!("refs/heads/{spec}"),
        format!("refs/tags/{spec}"),
    ] {
        if let Ok(mut reference) = repo.find_reference(&candidate)
            && let Ok(id) = reference.follow_to_object()
            && let Ok(obj) = id.object()
            && let Ok(commit) = obj.peel_to_commit()
        {
            return Ok(Some(commit.id));
        }
    }

    match repo.rev_parse_single(spec) {
        Ok(id) => {
            let obj = id
                .object()
                .map_err(|e| VecoError::NotFound(format!("object not found for '{spec}': {e}")))?;
            let commit = obj
                .peel_to_commit()
                .map_err(|e| VecoError::NotFound(format!("'{spec}' is not a commit: {e}")))?;
            Ok(Some(commit.id))
        }
        Err(_) => Err(VecoError::NotFound(format!("revision not found: {spec}"))),
    }
}

/// Lists all branches (`refs/heads/*`) sorted with default branch first.
pub fn list_branches(bare_dir: &Path) -> Result<Vec<BranchInfo>> {
    let repo = open_gix(bare_dir)?;
    let head_target = repo
        .head_name()
        .ok()
        .flatten()
        .map(|n| n.as_bstr().to_str_lossy().into_owned());

    let refs = repo
        .references()
        .map_err(|e| VecoError::Git(format!("failed to iterate references: {e}")))?;
    let iter = refs
        .local_branches()
        .map_err(|e| VecoError::Git(format!("failed to list local branches: {e}")))?;

    let mut branches = Vec::new();
    for item in iter {
        let mut r = match item {
            Ok(r) => r,
            Err(_) => continue,
        };
        let full_ref = r.name().as_bstr().to_str_lossy().into_owned();
        let name = full_ref
            .strip_prefix("refs/heads/")
            .unwrap_or(&full_ref)
            .to_string();
        let Ok(commit) = r.peel_to_commit() else {
            continue;
        };
        let info = commit_to_info(&commit)?;
        let is_default = head_target.as_deref() == Some(full_ref.as_str());
        branches.push(BranchInfo {
            name,
            full_ref,
            commit_oid: info.oid,
            subject: info.subject,
            author: info.author_name,
            timestamp: info.authored_at,
            is_default,
        });
    }

    branches.sort_by(|a, b| b.is_default.cmp(&a.is_default).then(a.name.cmp(&b.name)));
    Ok(branches)
}

/// Lists all tags (`refs/tags/*`) with real peeled target commit SHAs.
pub fn list_tags(bare_dir: &Path) -> Result<Vec<TagInfo>> {
    let repo = open_gix(bare_dir)?;
    let refs = repo
        .references()
        .map_err(|e| VecoError::Git(format!("failed to iterate references: {e}")))?;
    let iter = refs
        .tags()
        .map_err(|e| VecoError::Git(format!("failed to list tags: {e}")))?;

    let mut tags = Vec::new();
    for item in iter {
        let mut r = match item {
            Ok(r) => r,
            Err(_) => continue,
        };
        let full_ref = r.name().as_bstr().to_str_lossy().into_owned();
        let name = full_ref
            .strip_prefix("refs/tags/")
            .unwrap_or(&full_ref)
            .to_string();

        let Ok(direct_id) = r.follow_to_object() else {
            continue;
        };
        let Ok(direct_obj) = direct_id.object() else {
            continue;
        };
        let tag_oid = direct_obj.id.to_string();
        let is_annotated = direct_obj.kind == gix::object::Kind::Tag;

        let (message, tagger, tag_ts) = if is_annotated {
            let tag_obj = direct_obj.clone().into_tag();
            let decoded = tag_obj
                .decode()
                .map_err(|e| VecoError::Git(format!("failed to decode tag: {e}")))?;
            let msg = decoded.message.to_str_lossy().trim().to_string();
            let (t_name, t_ts) = match decoded.tagger() {
                Ok(Some(sig)) => (
                    sig.name.to_str_lossy().into_owned(),
                    Utc.timestamp_opt(sig.seconds(), 0).single(),
                ),
                _ => (String::new(), None),
            };
            (msg, t_name, t_ts)
        } else {
            (String::new(), String::new(), None)
        };

        let Ok(commit) = direct_obj.peel_to_commit() else {
            continue;
        };
        let commit_info = commit_to_info(&commit)?;
        tags.push(TagInfo {
            name,
            full_ref,
            tag_oid,
            target_commit_oid: commit_info.oid,
            is_annotated,
            message,
            tagger: if tagger.is_empty() {
                commit_info.author_name
            } else {
                tagger
            },
            timestamp: tag_ts.unwrap_or(commit_info.authored_at),
        });
    }

    tags.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then(a.name.cmp(&b.name)));
    Ok(tags)
}

/// Lists commits reachable from `rev` (returns empty Vec for empty unborn repositories).
pub fn list_commits(
    bare_dir: &Path,
    rev: Option<&str>,
    limit: usize,
    skip: usize,
    path_filter: Option<&str>,
) -> Result<Vec<CommitInfo>> {
    let repo = open_gix(bare_dir)?;
    let Some(tip) = resolve_commit_oid(&repo, rev)? else {
        return Ok(Vec::new());
    };

    let walk = repo
        .rev_walk([tip])
        .sorting(gix::revision::walk::Sorting::ByCommitTime(
            gix::traverse::commit::simple::CommitTimeOrder::NewestFirst,
        ))
        .all()
        .map_err(|e| VecoError::Git(format!("rev_walk failed: {e}")))?;

    let mut out = Vec::new();
    let mut skipped = 0usize;
    let normalized_filter = path_filter
        .map(|p| p.trim_matches('/').to_string())
        .filter(|p| !p.is_empty());

    for item in walk {
        let info = item.map_err(|e| VecoError::Git(format!("walk step failed: {e}")))?;
        let commit = info
            .object()
            .map_err(|e| VecoError::Git(format!("failed to load commit: {e}")))?;

        if let Some(ref pf) = normalized_filter
            && !commit_touches_path(&repo, &commit, pf)?
        {
            continue;
        }

        if skipped < skip {
            skipped += 1;
            continue;
        }

        out.push(commit_to_info(&commit)?);
        if limit > 0 && out.len() >= limit {
            break;
        }
    }
    Ok(out)
}

/// Returns detailed commit metadata and unified file diffs against the first parent.
pub fn get_commit_detail(bare_dir: &Path, rev: &str) -> Result<CommitDetail> {
    let repo = open_gix(bare_dir)?;
    let oid = resolve_commit_oid(&repo, Some(rev))?
        .ok_or_else(|| VecoError::NotFound(format!("commit not found: {rev}")))?;
    let commit = repo
        .find_commit(oid)
        .map_err(|e| VecoError::NotFound(format!("commit not found: {e}")))?;
    let info = commit_to_info(&commit)?;

    let new_tree = commit
        .tree()
        .map_err(|e| VecoError::Git(format!("failed to load commit tree: {e}")))?;
    let old_tree = if let Some(parent_id) = commit.parent_ids().next() {
        let parent = parent_id
            .object()
            .map_err(|e| VecoError::Git(format!("failed to load parent commit: {e}")))?
            .into_commit();
        Some(
            parent
                .tree()
                .map_err(|e| VecoError::Git(format!("failed to load parent tree: {e}")))?,
        )
    } else {
        None
    };

    let files = diff_trees(&repo, old_tree.as_ref(), &new_tree)?;
    let total_additions = files.iter().map(|f| f.additions).sum();
    let total_deletions = files.iter().map(|f| f.deletions).sum();

    Ok(CommitDetail {
        commit: info,
        files,
        total_additions,
        total_deletions,
        signature: None,
    })
}

/// Lists all entries inside a tree directory with no entry cap.
pub fn list_tree(
    bare_dir: &Path,
    rev: Option<&str>,
    subpath: Option<&str>,
) -> Result<Vec<TreeEntryInfo>> {
    let repo = open_gix(bare_dir)?;
    let Some(oid) = resolve_commit_oid(&repo, rev)? else {
        return Ok(Vec::new());
    };
    let commit = repo
        .find_commit(oid)
        .map_err(|e| VecoError::Git(format!("failed to find commit: {e}")))?;
    let root_tree = commit
        .tree()
        .map_err(|e| VecoError::Git(format!("failed to load tree: {e}")))?;

    let prefix = subpath.unwrap_or("").trim_matches('/');
    let target_tree = if prefix.is_empty() {
        root_tree
    } else {
        let entry = root_tree
            .lookup_entry_by_path(prefix)
            .map_err(|e| VecoError::Git(format!("tree lookup failed: {e}")))?
            .ok_or_else(|| VecoError::NotFound(format!("path not found: {prefix}")))?;
        if entry.mode().kind() != EntryKind::Tree {
            return Err(VecoError::InvalidInput(format!(
                "path is not a directory: {prefix}"
            )));
        }
        entry
            .object()
            .map_err(|e| VecoError::Git(format!("failed to load subtree: {e}")))?
            .into_tree()
    };

    let mut entries = Vec::new();
    for item in target_tree.iter() {
        let entry = item.map_err(|e| VecoError::Git(format!("tree entry decode failed: {e}")))?;
        let name = entry.filename().to_str_lossy().into_owned();
        let full_path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let (kind, mode_str, size) = match entry.mode().kind() {
            EntryKind::Tree => ("tree", "040000", None),
            EntryKind::Blob => {
                let sz = repo.find_header(entry.oid()).map(|h| h.size()).ok();
                ("blob", "100644", sz)
            }
            EntryKind::BlobExecutable => {
                let sz = repo.find_header(entry.oid()).map(|h| h.size()).ok();
                ("blob", "100755", sz)
            }
            EntryKind::Link => {
                let sz = repo.find_header(entry.oid()).map(|h| h.size()).ok();
                ("symlink", "120000", sz)
            }
            EntryKind::Commit => ("submodule", "160000", None),
        };
        entries.push(TreeEntryInfo {
            name,
            path: full_path,
            kind: kind.to_string(),
            mode: mode_str.to_string(),
            oid: entry.oid().to_string(),
            size,
        });
    }

    entries.sort_by(|a, b| {
        let a_dir = a.kind == "tree";
        let b_dir = b.kind == "tree";
        b_dir.cmp(&a_dir).then(a.name.cmp(&b.name))
    });
    Ok(entries)
}

/// Reads a single blob on-demand with binary safety and no artificial size blanking.
pub fn read_blob(bare_dir: &Path, rev: Option<&str>, file_path: &str) -> Result<BlobContent> {
    let repo = open_gix(bare_dir)?;
    let oid = resolve_commit_oid(&repo, rev)?
        .ok_or_else(|| VecoError::NotFound("repository is empty".to_string()))?;
    let commit = repo
        .find_commit(oid)
        .map_err(|e| VecoError::Git(format!("failed to load commit: {e}")))?;
    let root_tree = commit
        .tree()
        .map_err(|e| VecoError::Git(format!("failed to load tree: {e}")))?;

    let clean_path = file_path.trim_matches('/');
    let entry = root_tree
        .lookup_entry_by_path(clean_path)
        .map_err(|e| VecoError::Git(format!("blob lookup failed: {e}")))?
        .ok_or_else(|| VecoError::NotFound(format!("file not found: {clean_path}")))?;

    let mode_str = match entry.mode().kind() {
        EntryKind::Blob => "100644",
        EntryKind::BlobExecutable => "100755",
        EntryKind::Link => "120000",
        _ => {
            return Err(VecoError::InvalidInput(format!(
                "path is not a file blob: {clean_path}"
            )));
        }
    };

    let blob = entry
        .object()
        .map_err(|e| VecoError::Git(format!("failed to read blob: {e}")))?
        .into_blob();
    let bytes = blob.data.clone();
    let is_binary = is_binary_bytes(&bytes);
    let text = if is_binary {
        None
    } else {
        std::str::from_utf8(&bytes).ok().map(ToString::to_string)
    };

    Ok(BlobContent {
        path: clean_path.to_string(),
        oid: entry.oid().to_string(),
        mode: mode_str.to_string(),
        size: bytes.len(),
        is_binary,
        text,
        language: None,
        language_color: None,
        highlight_spans: None,
        highlight_html: None,
        bytes,
    })
}

/// Computes line-by-line blame for a file using `gix`'s pure-Rust blame engine.
pub fn blame_file(bare_dir: &Path, rev: Option<&str>, file_path: &str) -> Result<Vec<BlameLine>> {
    let repo = open_gix(bare_dir)?;
    let oid = resolve_commit_oid(&repo, rev)?
        .ok_or_else(|| VecoError::NotFound("repository is empty".to_string()))?;
    let clean_path = file_path.trim_matches('/');

    let outcome = repo
        .blame_file(clean_path.as_bytes().as_bstr(), oid, Default::default())
        .map_err(|e| VecoError::Git(format!("blame failed for '{clean_path}': {e}")))?;

    let mut commit_cache: BTreeMap<gix::ObjectId, (String, DateTime<Utc>)> = BTreeMap::new();
    let mut lines = Vec::new();
    for (entry, chunk_lines) in outcome.entries_with_lines() {
        let cid = entry.commit_id;
        let (author, ts) = if let Some(cached) = commit_cache.get(&cid) {
            cached.clone()
        } else {
            let c = repo
                .find_commit(cid)
                .map_err(|e| VecoError::Git(format!("blame commit lookup failed: {e}")))?;
            let ci = commit_to_info(&c)?;
            let pair = (ci.author_name, ci.authored_at);
            commit_cache.insert(cid, pair.clone());
            pair
        };

        let start = entry.start_in_blamed_file as usize;
        for (offset, line_bytes) in chunk_lines.iter().enumerate() {
            let text = line_bytes
                .to_str_lossy()
                .trim_end_matches(['\r', '\n'])
                .to_string();
            lines.push(BlameLine {
                line_no: start + offset + 1,
                commit_oid: cid.to_string(),
                author: author.clone(),
                timestamp: ts,
                content: text,
            });
        }
    }
    Ok(lines)
}

/// Computes file-level diffs between two revisions `base` and `head`.
pub fn diff_revs(bare_dir: &Path, base: &str, head: &str) -> Result<Vec<DiffFile>> {
    let repo = open_gix(bare_dir)?;
    let base_oid = resolve_commit_oid(&repo, Some(base))?
        .ok_or_else(|| VecoError::NotFound(format!("base revision not found: {base}")))?;
    let head_oid = resolve_commit_oid(&repo, Some(head))?
        .ok_or_else(|| VecoError::NotFound(format!("head revision not found: {head}")))?;
    let base_tree = repo
        .find_commit(base_oid)
        .map_err(|e| VecoError::Git(e.to_string()))?
        .tree()
        .map_err(|e| VecoError::Git(e.to_string()))?;
    let head_tree = repo
        .find_commit(head_oid)
        .map_err(|e| VecoError::Git(e.to_string()))?
        .tree()
        .map_err(|e| VecoError::Git(e.to_string()))?;
    diff_trees(&repo, Some(&base_tree), &head_tree)
}

/// Compares `base` and `head`, returning ahead commits, behind count, merge-base, and diffs.
pub fn compare_revs(bare_dir: &Path, base: &str, head: &str) -> Result<CompareResult> {
    let repo = open_gix(bare_dir)?;
    let base_oid = resolve_commit_oid(&repo, Some(base))?
        .ok_or_else(|| VecoError::NotFound(format!("base revision not found: {base}")))?;
    let head_oid = resolve_commit_oid(&repo, Some(head))?
        .ok_or_else(|| VecoError::NotFound(format!("head revision not found: {head}")))?;

    let merge_base_oid = repo
        .merge_base(base_oid, head_oid)
        .ok()
        .flatten()
        .map(|id| id.detach());

    let base_ancestors = collect_ancestors(&repo, base_oid)?;
    let head_ancestors = collect_ancestors(&repo, head_oid)?;

    let mut ahead_commits = Vec::new();
    let walk = repo
        .rev_walk([head_oid])
        .with_hidden([base_oid])
        .sorting(gix::revision::walk::Sorting::ByCommitTime(
            gix::traverse::commit::simple::CommitTimeOrder::NewestFirst,
        ))
        .all()
        .map_err(|e| VecoError::Git(format!("compare walk failed: {e}")))?;

    for item in walk {
        let info = item.map_err(|e| VecoError::Git(e.to_string()))?;
        if base_ancestors.contains(&info.id) {
            continue;
        }
        let commit = info.object().map_err(|e| VecoError::Git(e.to_string()))?;
        ahead_commits.push(commit_to_info(&commit)?);
    }

    let behind_count = base_ancestors
        .iter()
        .filter(|id| !head_ancestors.contains(*id))
        .count();

    let diff_base = merge_base_oid.unwrap_or(base_oid);
    let base_tree = repo
        .find_commit(diff_base)
        .map_err(|e| VecoError::Git(e.to_string()))?
        .tree()
        .map_err(|e| VecoError::Git(e.to_string()))?;
    let head_tree = repo
        .find_commit(head_oid)
        .map_err(|e| VecoError::Git(e.to_string()))?
        .tree()
        .map_err(|e| VecoError::Git(e.to_string()))?;
    let files = diff_trees(&repo, Some(&base_tree), &head_tree)?;

    Ok(CompareResult {
        base_oid: base_oid.to_string(),
        head_oid: head_oid.to_string(),
        merge_base_oid: merge_base_oid.map(|o| o.to_string()),
        ahead_commits,
        behind_count,
        files,
    })
}

fn collect_ancestors(repo: &gix::Repository, tip: gix::ObjectId) -> Result<HashSet<gix::ObjectId>> {
    let mut set = HashSet::new();
    let walk = repo
        .rev_walk([tip])
        .all()
        .map_err(|e| VecoError::Git(e.to_string()))?;
    for item in walk {
        let info = item.map_err(|e| VecoError::Git(e.to_string()))?;
        set.insert(info.id);
    }
    Ok(set)
}

/// Checks whether a byte slice looks binary (NUL byte in the first 8 KiB).
pub fn is_binary_bytes(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(8192)];
    memchr::memchr(0, sample).is_some()
}

pub(crate) fn commit_to_info(commit: &gix::Commit<'_>) -> Result<CommitInfo> {
    let decoded = commit
        .decode()
        .map_err(|e| VecoError::Git(format!("failed to decode commit: {e}")))?;
    let author = decoded
        .author()
        .map_err(|e| VecoError::Git(format!("failed to decode author: {e}")))?;
    let committer = decoded
        .committer()
        .map_err(|e| VecoError::Git(format!("failed to decode committer: {e}")))?;

    let authored_secs = author.seconds();
    let committed_secs = committer.seconds();
    let authored_at = Utc
        .timestamp_opt(authored_secs, 0)
        .single()
        .unwrap_or_else(Utc::now);
    let committed_at = Utc
        .timestamp_opt(committed_secs, 0)
        .single()
        .unwrap_or_else(Utc::now);

    let full_msg = decoded.message.to_str_lossy().into_owned();
    let subject = full_msg.lines().next().unwrap_or("").trim().to_string();
    let oid = commit.id.to_string();
    let short_oid = oid.chars().take(7).collect();
    let parents = commit.parent_ids().map(|p| p.to_string()).collect();

    Ok(CommitInfo {
        oid,
        short_oid,
        parents,
        author_name: author.name.to_str_lossy().into_owned(),
        author_email: author.email.to_str_lossy().into_owned(),
        authored_at,
        committer_name: committer.name.to_str_lossy().into_owned(),
        committer_email: committer.email.to_str_lossy().into_owned(),
        committed_at,
        subject,
        message: full_msg,
    })
}

fn commit_touches_path(
    repo: &gix::Repository,
    commit: &gix::Commit<'_>,
    path: &str,
) -> Result<bool> {
    let new_tree = commit.tree().map_err(|e| VecoError::Git(e.to_string()))?;
    let new_oid = new_tree
        .lookup_entry_by_path(path)
        .ok()
        .flatten()
        .map(|e| e.oid().to_owned());

    let Some(parent_id) = commit.parent_ids().next() else {
        return Ok(new_oid.is_some());
    };
    let parent_tree = repo
        .find_commit(parent_id)
        .map_err(|e| VecoError::Git(e.to_string()))?
        .tree()
        .map_err(|e| VecoError::Git(e.to_string()))?;
    let old_oid = parent_tree
        .lookup_entry_by_path(path)
        .ok()
        .flatten()
        .map(|e| e.oid().to_owned());
    Ok(new_oid != old_oid)
}

/// Flattens a `gix::Tree` into `path -> (mode, oid)` map for deterministic diffing.
fn flatten_tree(
    repo: &gix::Repository,
    tree: &gix::Tree<'_>,
    prefix: &str,
    out: &mut BTreeMap<String, (EntryKind, gix::ObjectId)>,
) -> Result<()> {
    for item in tree.iter() {
        let entry = item.map_err(|e| VecoError::Git(e.to_string()))?;
        let name = entry.filename().to_str_lossy();
        let full = if prefix.is_empty() {
            name.into_owned()
        } else {
            format!("{prefix}/{name}")
        };
        match entry.mode().kind() {
            EntryKind::Tree => {
                let sub = repo
                    .find_tree(entry.oid())
                    .map_err(|e| VecoError::Git(e.to_string()))?;
                flatten_tree(repo, &sub, &full, out)?;
            }
            kind => {
                out.insert(full, (kind, entry.oid().to_owned()));
            }
        }
    }
    Ok(())
}

fn diff_trees(
    repo: &gix::Repository,
    old_tree: Option<&gix::Tree<'_>>,
    new_tree: &gix::Tree<'_>,
) -> Result<Vec<DiffFile>> {
    let mut old_map = BTreeMap::new();
    if let Some(t) = old_tree {
        flatten_tree(repo, t, "", &mut old_map)?;
    }
    let mut new_map = BTreeMap::new();
    flatten_tree(repo, new_tree, "", &mut new_map)?;

    let mut all_paths: Vec<String> = old_map.keys().chain(new_map.keys()).cloned().collect();
    all_paths.sort();
    all_paths.dedup();

    let mut files = Vec::new();
    for path in all_paths {
        let old_entry = old_map.get(&path);
        let new_entry = new_map.get(&path);
        if old_entry == new_entry {
            continue;
        }

        let (status, old_bytes, new_bytes) = match (old_entry, new_entry) {
            (None, Some((_, nid))) => ("added", Vec::new(), read_blob_bytes(repo, *nid)),
            (Some((_, oid)), None) => ("deleted", read_blob_bytes(repo, *oid), Vec::new()),
            (Some((ok, oid)), Some((nk, nid))) if oid == nid && ok != nk => {
                ("mode_changed", Vec::new(), Vec::new())
            }
            (Some((_, oid)), Some((_, nid))) => (
                "modified",
                read_blob_bytes(repo, *oid),
                read_blob_bytes(repo, *nid),
            ),
            (None, None) => continue,
        };

        let is_binary = is_binary_bytes(&old_bytes) || is_binary_bytes(&new_bytes);
        let (additions, deletions, patch) = if is_binary || status == "mode_changed" {
            (0, 0, String::new())
        } else {
            compute_unified_diff(&path, &old_bytes, &new_bytes)
        };

        files.push(DiffFile {
            path,
            old_path: None,
            status: status.to_string(),
            additions,
            deletions,
            is_binary,
            patch,
        });
    }
    Ok(files)
}

fn read_blob_bytes(repo: &gix::Repository, oid: gix::ObjectId) -> Vec<u8> {
    repo.find_blob(oid)
        .map(|b| b.data.clone())
        .unwrap_or_default()
}

/// Computes a unified diff using `gix::diff::blob` (Histogram algorithm).
fn compute_unified_diff(path: &str, old: &[u8], new: &[u8]) -> (usize, usize, String) {
    use gix::diff::blob::{Algorithm, Diff, InternedInput};

    let old_str = std::str::from_utf8(old).unwrap_or("");
    let new_str = std::str::from_utf8(new).unwrap_or("");
    let old_lines: Vec<&str> = old_str.lines().collect();
    let new_lines: Vec<&str> = new_str.lines().collect();

    let mut additions = 0usize;
    let mut deletions = 0usize;
    let line_input = InternedInput::new(old_str, new_str);
    let computed = Diff::compute(Algorithm::Histogram, &line_input);
    let mut hunks = String::new();
    for hunk in computed.hunks() {
        let b_start = hunk.before.start as usize;
        let b_end = hunk.before.end as usize;
        let a_start = hunk.after.start as usize;
        let a_end = hunk.after.end as usize;
        hunks.push_str(&format!(
            "@@ -{},{} +{},{} @@\n",
            b_start + 1,
            b_end - b_start,
            a_start + 1,
            a_end - a_start
        ));
        for l in &old_lines[b_start..b_end.min(old_lines.len())] {
            deletions += 1;
            hunks.push('-');
            hunks.push_str(l);
            hunks.push('\n');
        }
        for l in &new_lines[a_start..a_end.min(new_lines.len())] {
            additions += 1;
            hunks.push('+');
            hunks.push_str(l);
            hunks.push('\n');
        }
    }

    let body = if hunks.is_empty() {
        String::new()
    } else {
        format!("--- a/{path}\n+++ b/{path}\n{hunks}")
    };
    (additions, deletions, body)
}
