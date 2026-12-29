//! Pure-Rust `gix` bare-repository read operations (branches, tags, commits, trees, blobs, diffs, blame).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::Path;

use chrono::{DateTime, Datelike, Duration, NaiveDate, TimeZone, Timelike, Utc};
use gix::bstr::ByteSlice;
use gix::object::tree::EntryKind;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VecoError};
use crate::git::lang::{GitAttributesRules, LanguageRegistry};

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
    /// Optional cryptographic signature verification result for signed annotated tags.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<crate::git::verify::CommitSignature>,
}

/// Commit summary returned by `list_commits` and `compare`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitInfo {
    /// Full 40-char commit SHA.
    pub oid: String,
    /// Short 7-char SHA prefix.
    pub short_oid: String,
    /// Parent commit SHAs.
    #[serde(default)]
    pub parents: Vec<String>,
    /// Normalized Jujutsu reverse-hex change ID, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_id: Option<String>,
    /// Shortest unique change ID prefix length among returned commits (min 4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_id_prefix_len: Option<usize>,
    /// Whether this commit's tree matches its first parent (or empty tree for root).
    #[serde(default)]
    pub is_empty: bool,
    /// Whether this commit carries Jujutsu conflict metadata or `.jjconflict` entries.
    #[serde(default)]
    pub has_conflict: bool,
    /// Whether multiple visible commits share this change ID.
    #[serde(default)]
    pub divergent: bool,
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
    /// Structured N-way Jujutsu conflict hunks when this commit is conflicted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jj_conflicts: Vec<crate::jj::JjFileConflict>,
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
        Err(_) => {
            if let Some(oid) = resolve_change_id_prefix_gix(repo, spec)? {
                return Ok(Some(oid));
            }
            Err(VecoError::NotFound(format!("revision not found: {spec}")))
        }
    }
}

/// Scans commits reachable from local refs for a unique Jujutsu `change-id` prefix match.
fn resolve_change_id_prefix_gix(
    repo: &gix::Repository,
    spec: &str,
) -> Result<Option<gix::ObjectId>> {
    let trimmed = spec.trim();
    if trimmed.len() < 4 {
        return Ok(None);
    }
    let Some(norm) = normalize_change_id(trimmed) else {
        return Ok(None);
    };
    let mut tips = Vec::new();
    let mut seen_tips = HashSet::new();
    if let Ok(mut head) = repo.head()
        && !head.is_unborn()
        && let Ok(c) = head.peel_to_commit()
        && seen_tips.insert(c.id)
    {
        tips.push(c.id);
    }
    if let Ok(refs) = repo.references() {
        if let Ok(iter) = refs.local_branches() {
            for r in iter.flatten() {
                let mut r = r;
                if let Ok(c) = r.peel_to_commit()
                    && seen_tips.insert(c.id)
                {
                    tips.push(c.id);
                }
            }
        }
        if let Ok(iter) = refs.tags() {
            for r in iter.flatten() {
                let mut r = r;
                if let Ok(c) = r.peel_to_commit()
                    && seen_tips.insert(c.id)
                {
                    tips.push(c.id);
                }
            }
        }
    }
    if tips.is_empty() {
        return Ok(None);
    }
    let Ok(walk) = repo.rev_walk(tips).all() else {
        return Ok(None);
    };
    let mut matches: Vec<gix::ObjectId> = Vec::new();
    for item in walk.take(10_000) {
        let Ok(info) = item else { continue };
        if let Some(cid) = read_commit_change_id(repo, info.id)
            && cid.starts_with(&norm)
        {
            matches.push(info.id);
            if matches.len() > 1 {
                return Err(VecoError::Conflict(format!(
                    "ambiguous change_id prefix: {trimmed}"
                )));
            }
        }
    }
    Ok(matches.into_iter().next())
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
        let mut info = commit_to_info(&commit)?;
        if let Some(ref cid) = info.change_id {
            info.change_id_prefix_len = Some(4.min(cid.len()));
        }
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
            signature: None,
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
    let mut conflict_cache: HashMap<gix::ObjectId, bool> = HashMap::new();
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

        out.push(commit_to_info_cached(&repo, &commit, &mut conflict_cache)?);
        if limit > 0 && out.len() >= limit {
            break;
        }
    }
    populate_commit_prefix_lens(&mut out);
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
    let mut info = commit_to_info(&commit)?;
    if let Some(ref cid) = info.change_id {
        info.change_id_prefix_len = Some(4.min(cid.len()));
    }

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
        jj_conflicts: Vec::new(),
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
    read_blob_inner(bare_dir, rev, file_path, None)
}

/// Reads a single blob on-demand, rejecting blobs larger than `max_bytes` before loading their payload into memory.
pub fn read_blob_with_limit(
    bare_dir: &Path,
    rev: Option<&str>,
    file_path: &str,
    max_bytes: usize,
) -> Result<BlobContent> {
    read_blob_inner(bare_dir, rev, file_path, Some(max_bytes))
}

fn read_blob_inner(
    bare_dir: &Path,
    rev: Option<&str>,
    file_path: &str,
    max_bytes: Option<usize>,
) -> Result<BlobContent> {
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

    if let Some(limit) = max_bytes {
        let hdr = repo
            .find_header(entry.oid())
            .map_err(|e| VecoError::Git(format!("failed to read blob header: {e}")))?;
        if hdr.size() > limit as u64 {
            return Err(VecoError::InvalidInput(format!(
                "blob exceeds maximum size of {limit} bytes"
            )));
        }
    }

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

    let mut conflict_cache: HashMap<gix::ObjectId, bool> = HashMap::new();
    for item in walk {
        let info = item.map_err(|e| VecoError::Git(e.to_string()))?;
        if base_ancestors.contains(&info.id) {
            continue;
        }
        let commit = info.object().map_err(|e| VecoError::Git(e.to_string()))?;
        ahead_commits.push(commit_to_info_cached(&repo, &commit, &mut conflict_cache)?);
    }
    populate_commit_prefix_lens(&mut ahead_commits);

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

pub(crate) fn commit_to_base_info(commit: &gix::Commit<'_>) -> Result<CommitInfo> {
    let decoded = commit
        .decode()
        .map_err(|e| VecoError::Git(format!("failed to decode commit: {e}")))?;
    let author = decoded
        .author()
        .map_err(|e| VecoError::Git(format!("failed to decode author: {e}")))?;
    let committer = decoded
        .committer()
        .map_err(|e| VecoError::Git(format!("failed to decode committer: {e}")))?;

    let authored_at = Utc
        .timestamp_opt(author.seconds(), 0)
        .single()
        .unwrap_or_else(Utc::now);
    let committed_at = Utc
        .timestamp_opt(committer.seconds(), 0)
        .single()
        .unwrap_or_else(Utc::now);

    let full_msg = decoded.message.to_str_lossy().into_owned();
    let subject = full_msg.lines().next().unwrap_or("").trim().to_string();
    let oid = commit.id.to_string();
    let short_oid = oid.chars().take(7).collect();
    let parents: Vec<String> = commit.parent_ids().map(|p| p.to_string()).collect();

    Ok(CommitInfo {
        oid,
        short_oid,
        parents,
        change_id: None,
        change_id_prefix_len: None,
        is_empty: false,
        has_conflict: false,
        divergent: false,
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

pub(crate) fn commit_to_info(commit: &gix::Commit<'_>) -> Result<CommitInfo> {
    let mut cache = HashMap::new();
    commit_to_info_cached(commit.repo, commit, &mut cache)
}

pub(crate) fn commit_to_info_cached(
    repo: &gix::Repository,
    commit: &gix::Commit<'_>,
    conflict_cache: &mut HashMap<gix::ObjectId, bool>,
) -> Result<CommitInfo> {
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
    let parents: Vec<String> = commit.parent_ids().map(|p| p.to_string()).collect();

    let (change_id, header_conflict) = extract_jj_headers(&decoded);
    let is_empty = commit_is_empty(repo, commit);
    let tree_conflict = if header_conflict {
        true
    } else if let Ok(tree_id) = commit.tree_id() {
        tree_has_jj_conflict(repo, tree_id.detach(), conflict_cache, 0)
    } else {
        false
    };

    Ok(CommitInfo {
        oid,
        short_oid,
        parents,
        change_id,
        change_id_prefix_len: None,
        is_empty,
        has_conflict: header_conflict || tree_conflict,
        divergent: false,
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
pub(crate) fn compute_unified_diff(path: &str, old: &[u8], new: &[u8]) -> (usize, usize, String) {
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

// -----------------------------------------------------------------------------
// Jujutsu (`jj`) commit metadata, commit graph, revset evaluation, treemap & pulse
// -----------------------------------------------------------------------------

const REV_HEX_DIGITS: &[u8; 16] = b"zyxwvutsrqponmlk";

/// Normalizes a Jujutsu `change-id` string into canonical lowercase reverse-hex (`k-z`).
pub fn normalize_change_id(raw: &str) -> Option<String> {
    normalize_change_id_bytes(raw.as_bytes())
}

/// Normalizes raw `change-id` header bytes (reverse-hex `k-z`, ASCII hex, or raw 16/20-byte digest).
pub fn normalize_change_id_bytes(raw: &[u8]) -> Option<String> {
    if let Ok(s) = std::str::from_utf8(raw) {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return None;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.bytes().all(|b| (b'k'..=b'z').contains(&b)) {
            return Some(lower);
        }
        if lower.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut out = String::with_capacity(lower.len());
            for b in lower.bytes() {
                let nibble = match b {
                    b'0'..=b'9' => (b - b'0') as usize,
                    b'a'..=b'f' => (b - b'a' + 10) as usize,
                    _ => return None,
                };
                out.push(REV_HEX_DIGITS[nibble] as char);
            }
            return Some(out);
        }
    }

    if raw.len() == 16 || raw.len() == 20 {
        let mut out = String::with_capacity(raw.len() * 2);
        for &byte in raw {
            out.push(REV_HEX_DIGITS[(byte >> 4) as usize] as char);
            out.push(REV_HEX_DIGITS[(byte & 0x0f) as usize] as char);
        }
        return Some(out);
    }
    None
}

/// Computes shortest unique prefix lengths (minimum 4) across a slice of optional change IDs.
pub fn compute_change_id_prefix_lens(change_ids: &[Option<&str>]) -> Vec<Option<usize>> {
    let distinct: Vec<&str> = {
        let mut seen = HashSet::new();
        change_ids
            .iter()
            .filter_map(|opt| *opt)
            .filter(|cid| seen.insert(*cid))
            .collect()
    };

    change_ids
        .iter()
        .map(|opt| {
            let cid = (*opt)?;
            let mut max_common = 0usize;
            for other in &distinct {
                if *other == cid {
                    continue;
                }
                let common = cid
                    .bytes()
                    .zip(other.bytes())
                    .take_while(|(a, b)| a == b)
                    .count();
                if common > max_common {
                    max_common = common;
                }
            }
            Some((max_common + 1).max(4).min(cid.len()))
        })
        .collect()
}

fn populate_commit_prefix_lens(commits: &mut [CommitInfo]) {
    let refs: Vec<Option<&str>> = commits.iter().map(|c| c.change_id.as_deref()).collect();
    let lens = compute_change_id_prefix_lens(&refs);
    for (commit, len) in commits.iter_mut().zip(lens) {
        commit.change_id_prefix_len = len;
    }
}

/// Reads the normalized Jujutsu `change-id` header of a commit, if present.
pub fn read_commit_change_id(repo: &gix::Repository, oid: gix::ObjectId) -> Option<String> {
    let commit = repo.find_commit(oid).ok()?;
    let decoded = commit.decode().ok()?;
    extract_jj_headers(&decoded).0
}

fn extract_jj_headers(decoded: &gix::objs::CommitRef<'_>) -> (Option<String>, bool) {
    let mut change_id = None;
    let mut has_conflict = false;
    for (key, val) in &decoded.extra_headers {
        let key_bytes: &[u8] = key.as_ref();
        let val_bytes: &[u8] = val.as_ref();
        if key_bytes.eq_ignore_ascii_case(b"change-id") {
            if change_id.is_none() {
                change_id = normalize_change_id_bytes(val_bytes);
            }
        } else if key_bytes.eq_ignore_ascii_case(b"jj:conflict")
            || key_bytes.eq_ignore_ascii_case(b"jj-conflict")
            || key_bytes.eq_ignore_ascii_case(b"conflict")
        {
            let v = std::str::from_utf8(val_bytes).unwrap_or("").trim();
            if !v.eq_ignore_ascii_case("false") && v != "0" {
                has_conflict = true;
            }
        } else if key_bytes.eq_ignore_ascii_case(b"jj:trees") && !val_bytes.is_empty() {
            has_conflict = true;
        }
    }
    if change_id.is_none() {
        change_id = extract_change_id_trailer(&decoded.message.to_str_lossy());
    }
    (change_id, has_conflict)
}

fn extract_change_id_trailer(message: &str) -> Option<String> {
    let mut in_trailer_block = false;
    for line in message.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if in_trailer_block {
                break;
            }
            continue;
        }
        in_trailer_block = true;
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("change-id")
        {
            let val = v.trim();
            let cleaned = val
                .strip_prefix(['I', 'i'])
                .filter(|rest| rest.len() == 40 && rest.bytes().all(|b| b.is_ascii_hexdigit()))
                .unwrap_or(val);
            if let Some(norm) = normalize_change_id(cleaned)
                && matches!(norm.len(), 32 | 40)
            {
                return Some(norm);
            }
        }
    }
    None
}

fn commit_is_empty(repo: &gix::Repository, commit: &gix::Commit<'_>) -> bool {
    let Ok(tree_id) = commit.tree_id() else {
        return false;
    };
    if let Some(parent_id) = commit.parent_ids().next() {
        let Ok(parent) = repo.find_commit(parent_id.detach()) else {
            return false;
        };
        let Ok(parent_tree_id) = parent.tree_id() else {
            return false;
        };
        return tree_id.detach() == parent_tree_id.detach();
    }
    commit
        .tree()
        .ok()
        .is_some_and(|tree| tree.iter().next().is_none())
}

fn tree_has_jj_conflict(
    repo: &gix::Repository,
    tree_id: gix::ObjectId,
    cache: &mut HashMap<gix::ObjectId, bool>,
    depth: usize,
) -> bool {
    if depth > 8 {
        return false;
    }
    if let Some(&cached) = cache.get(&tree_id) {
        return cached;
    }
    let Ok(tree) = repo.find_tree(tree_id) else {
        cache.insert(tree_id, false);
        return false;
    };
    let mut found = false;
    for item in tree.iter() {
        let Ok(entry) = item else { continue };
        let name = entry.filename().to_str_lossy();
        if name == ".jjconflict" || name.starts_with(".jjconflict") {
            found = true;
            break;
        }
        if entry.mode().kind() == EntryKind::Tree
            && tree_has_jj_conflict(repo, entry.oid().to_owned(), cache, depth + 1)
        {
            found = true;
            break;
        }
    }
    cache.insert(tree_id, found);
    found
}

/// Reference decoration attached to a commit in the commit graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphRef {
    /// Reference short name (`main`, `v1.0.0`, `HEAD`).
    pub name: String,
    /// Reference kind (`branch`, `tag`, or `head`).
    pub kind: String,
}

/// Commit node returned by `build_commit_graph`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphCommit {
    /// Full 40-char commit SHA.
    pub sha: String,
    /// Short 7-char commit SHA.
    pub short_sha: String,
    /// Parent commit SHAs.
    #[serde(default)]
    pub parents: Vec<String>,
    /// Refs decorating this commit.
    #[serde(default)]
    pub refs: Vec<GraphRef>,
    /// Normalized Jujutsu reverse-hex change ID, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_id: Option<String>,
    /// Shortest unique change ID prefix length among returned commits (min 4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_id_prefix_len: Option<usize>,
    /// Whether this commit's tree matches its first parent (or empty tree for root).
    #[serde(default)]
    pub is_empty: bool,
    /// Whether this commit carries Jujutsu conflict metadata or `.jjconflict` entries.
    #[serde(default)]
    pub has_conflict: bool,
    /// Whether multiple visible commits share this change ID.
    #[serde(default)]
    pub divergent: bool,
    /// Full commit message.
    pub message: String,
    /// First line of commit message.
    pub subject: String,
    /// Author name.
    pub author: String,
    /// Author email.
    pub email: String,
    /// Author timestamp.
    pub date: DateTime<Utc>,
}

/// Commit graph payload returned by `/-/graph`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitGraphResponse {
    /// Resolved starting revision or `"all"`.
    pub rev: String,
    /// Applied revset filter expression, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revset: Option<String>,
    /// Ordered commit graph nodes.
    pub commits: Vec<GraphCommit>,
    /// Whether additional matching commits were truncated by `limit`.
    #[serde(default)]
    pub truncated: bool,
}

/// Walks commits and builds a decorated commit graph with optional Jujutsu-style revset filtering.
pub fn build_commit_graph(
    bare_dir: &Path,
    rev: Option<&str>,
    limit: usize,
    revset: Option<&str>,
) -> Result<CommitGraphResponse> {
    let limit = limit.clamp(1, 300);
    let revset_clean = revset
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let parsed_revset = match revset_clean.as_deref() {
        Some(expr) => Some(parse_revset(expr)?),
        None => None,
    };

    let repo = open_gix(bare_dir)?;
    let ref_map = collect_graph_refs(&repo)?;

    let (rev_label, tips) = match rev.map(str::trim).filter(|s| !s.is_empty()) {
        Some(spec) if !spec.eq_ignore_ascii_case("all") => {
            let Some(oid) = resolve_commit_oid(&repo, Some(spec))? else {
                return Ok(CommitGraphResponse {
                    rev: spec.to_string(),
                    revset: revset_clean,
                    commits: Vec::new(),
                    truncated: false,
                });
            };
            (spec.to_string(), vec![oid])
        }
        _ => {
            let mut all_tips = Vec::new();
            let mut seen = HashSet::new();
            if let Some(head_oid) = resolve_commit_oid(&repo, None)?
                && seen.insert(head_oid)
            {
                all_tips.push(head_oid);
            }
            for (oid, refs) in &ref_map {
                if refs.iter().any(|r| r.kind == "branch") && seen.insert(*oid) {
                    all_tips.push(*oid);
                }
            }
            if all_tips.is_empty() {
                for oid in ref_map.keys() {
                    if seen.insert(*oid) {
                        all_tips.push(*oid);
                    }
                }
            }
            if all_tips.is_empty() {
                return Ok(CommitGraphResponse {
                    rev: "all".to_string(),
                    revset: revset_clean,
                    commits: Vec::new(),
                    truncated: false,
                });
            }
            ("all".to_string(), all_tips)
        }
    };

    let mut ancestor_cache: HashMap<(String, Option<usize>), HashSet<gix::ObjectId>> =
        HashMap::new();
    let mut single_rev_cache: HashMap<String, Option<gix::ObjectId>> = HashMap::new();
    if let Some(ref expr) = parsed_revset {
        precompute_revset_sets(&repo, expr, &mut ancestor_cache, &mut single_rev_cache)?;
    }

    let walk = repo
        .rev_walk(tips)
        .sorting(gix::revision::walk::Sorting::ByCommitTime(
            gix::traverse::commit::simple::CommitTimeOrder::NewestFirst,
        ))
        .all()
        .map_err(|e| VecoError::Git(format!("graph rev_walk failed: {e}")))?;

    let scan_cap = if parsed_revset.is_some() {
        (limit * 20).clamp(2000, 10_000)
    } else {
        limit + 1
    };

    let mut commits = Vec::new();
    let mut conflict_cache: HashMap<gix::ObjectId, bool> = HashMap::new();
    let mut truncated = false;

    for (scanned, item) in walk.enumerate() {
        if scanned >= scan_cap {
            break;
        }
        let step = item.map_err(|e| VecoError::Git(format!("graph walk step failed: {e}")))?;
        let commit = step
            .object()
            .map_err(|e| VecoError::Git(format!("failed to load commit: {e}")))?;
        let info = commit_to_info_cached(&repo, &commit, &mut conflict_cache)?;
        let refs = ref_map.get(&step.id).cloned().unwrap_or_default();
        let node = GraphCommit {
            sha: info.oid,
            short_sha: info.short_oid,
            parents: info.parents,
            refs,
            change_id: info.change_id,
            change_id_prefix_len: None,
            is_empty: info.is_empty,
            has_conflict: info.has_conflict,
            divergent: info.divergent,
            message: info.message,
            subject: info.subject,
            author: info.author_name,
            email: info.author_email,
            date: info.authored_at,
        };

        if let Some(ref expr) = parsed_revset
            && !eval_revset(expr, step.id, &node, &ancestor_cache, &single_rev_cache)
        {
            continue;
        }

        if commits.len() >= limit {
            truncated = true;
            break;
        }
        commits.push(node);
    }

    let cid_refs: Vec<Option<&str>> = commits.iter().map(|c| c.change_id.as_deref()).collect();
    let lens = compute_change_id_prefix_lens(&cid_refs);
    for (node, len) in commits.iter_mut().zip(lens) {
        node.change_id_prefix_len = len;
    }

    Ok(CommitGraphResponse {
        rev: rev_label,
        revset: revset_clean,
        commits,
        truncated,
    })
}

pub(crate) fn collect_graph_refs(
    repo: &gix::Repository,
) -> Result<HashMap<gix::ObjectId, Vec<GraphRef>>> {
    let mut map: HashMap<gix::ObjectId, Vec<GraphRef>> = HashMap::new();
    if let Some(head_oid) = resolve_commit_oid(repo, None)? {
        map.entry(head_oid).or_default().push(GraphRef {
            name: "HEAD".to_string(),
            kind: "head".to_string(),
        });
    }

    let refs = repo
        .references()
        .map_err(|e| VecoError::Git(format!("failed to iterate references: {e}")))?;
    if let Ok(iter) = refs.local_branches() {
        for item in iter.flatten() {
            let mut r = item;
            let full = r.name().as_bstr().to_str_lossy().into_owned();
            let name = full
                .strip_prefix("refs/heads/")
                .unwrap_or(&full)
                .to_string();
            if let Ok(commit) = r.peel_to_commit() {
                map.entry(commit.id).or_default().push(GraphRef {
                    name,
                    kind: "branch".to_string(),
                });
            }
        }
    }
    if let Ok(iter) = refs.tags() {
        for item in iter.flatten() {
            let mut r = item;
            let full = r.name().as_bstr().to_str_lossy().into_owned();
            let name = full.strip_prefix("refs/tags/").unwrap_or(&full).to_string();
            if let Ok(commit) = r.peel_to_commit() {
                map.entry(commit.id).or_default().push(GraphRef {
                    name,
                    kind: "tag".to_string(),
                });
            }
        }
    }

    for list in map.values_mut() {
        list.sort_by(|a, b| {
            let rank = |k: &str| match k {
                "head" => 0,
                "branch" => 1,
                _ => 2,
            };
            rank(&a.kind).cmp(&rank(&b.kind)).then(a.name.cmp(&b.name))
        });
    }
    Ok(map)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RevsetExpr {
    And(Box<RevsetExpr>, Box<RevsetExpr>),
    Or(Box<RevsetExpr>, Box<RevsetExpr>),
    Not(Box<RevsetExpr>),
    Ancestors { rev: String, depth: Option<usize> },
    Author(String),
    Description(String),
    Empty,
    Merges,
    Bookmarks,
    Tags,
    ChangeId(String),
    Conflicts,
    All,
    None,
    Rev(String),
}

struct RevsetParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> RevsetParser<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.rest().chars().next() {
            if ch.is_whitespace() {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn eat_char(&mut self, expected: char) -> bool {
        self.skip_ws();
        if self.peek() == Some(expected) {
            self.pos += expected.len_utf8();
            true
        } else {
            false
        }
    }

    fn parse_expr(&mut self) -> Result<RevsetExpr> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> Result<RevsetExpr> {
        let mut lhs = self.parse_and()?;
        while self.eat_char('|') {
            let rhs = self.parse_and()?;
            lhs = RevsetExpr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<RevsetExpr> {
        let mut lhs = self.parse_not()?;
        while self.eat_char('&') {
            let rhs = self.parse_not()?;
            lhs = RevsetExpr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_not(&mut self) -> Result<RevsetExpr> {
        self.skip_ws();
        if self.eat_char('~') {
            let inner = self.parse_not()?;
            Ok(RevsetExpr::Not(Box::new(inner)))
        } else {
            self.parse_primary()
        }
    }

    fn parse_primary(&mut self) -> Result<RevsetExpr> {
        self.skip_ws();
        if self.eat_char('(') {
            let inner = self.parse_expr()?;
            if !self.eat_char(')') {
                return Err(VecoError::InvalidInput(
                    "revset syntax error: missing ')'".into(),
                ));
            }
            return Ok(inner);
        }

        let token = self.read_atom()?;
        if token.is_empty() {
            return Err(VecoError::InvalidInput(
                "revset syntax error: unexpected end of expression".into(),
            ));
        }

        self.skip_ws();
        if self.peek() == Some('(') {
            self.pos += 1;
            let args = self.read_arg_list()?;
            return build_revset_call(&token, args);
        }

        Ok(RevsetExpr::Rev(token))
    }

    fn read_atom(&mut self) -> Result<String> {
        self.skip_ws();
        match self.peek() {
            Some('"') | Some('\'') => self.read_quoted(),
            Some(_) => {
                let start = self.pos;
                while let Some(ch) = self.rest().chars().next() {
                    if ch.is_whitespace() || matches!(ch, '(' | ')' | '&' | '|' | '~' | ',') {
                        break;
                    }
                    self.pos += ch.len_utf8();
                }
                Ok(self.src[start..self.pos].to_string())
            }
            None => Ok(String::new()),
        }
    }

    fn read_quoted(&mut self) -> Result<String> {
        let quote = self
            .peek()
            .ok_or_else(|| VecoError::InvalidInput("revset syntax error: expected quote".into()))?;
        self.pos += quote.len_utf8();
        let mut out = String::new();
        let mut escaped = false;
        while let Some(ch) = self.rest().chars().next() {
            self.pos += ch.len_utf8();
            if escaped {
                out.push(ch);
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == quote {
                return Ok(out);
            }
            out.push(ch);
        }
        Err(VecoError::InvalidInput(
            "revset syntax error: unterminated string literal".into(),
        ))
    }

    fn read_arg_list(&mut self) -> Result<Vec<String>> {
        let mut args = Vec::new();
        self.skip_ws();
        if self.eat_char(')') {
            return Ok(args);
        }
        loop {
            self.skip_ws();
            let arg = match self.peek() {
                Some('"') | Some('\'') => self.read_quoted()?,
                Some(_) => {
                    let start = self.pos;
                    while let Some(ch) = self.rest().chars().next() {
                        if matches!(ch, ',' | ')') {
                            break;
                        }
                        self.pos += ch.len_utf8();
                    }
                    self.src[start..self.pos].trim().to_string()
                }
                None => {
                    return Err(VecoError::InvalidInput(
                        "revset syntax error: missing ')' in function call".into(),
                    ));
                }
            };
            args.push(arg);
            self.skip_ws();
            if self.eat_char(',') {
                continue;
            }
            if self.eat_char(')') {
                return Ok(args);
            }
            return Err(VecoError::InvalidInput(
                "revset syntax error: expected ',' or ')'".into(),
            ));
        }
    }
}

fn build_revset_call(name: &str, args: Vec<String>) -> Result<RevsetExpr> {
    match name.to_ascii_lowercase().as_str() {
        "ancestors" => match args.len() {
            1 if !args[0].is_empty() => Ok(RevsetExpr::Ancestors {
                rev: args[0].clone(),
                depth: None,
            }),
            2 if !args[0].is_empty() => {
                let depth = args[1].parse::<usize>().map_err(|_| {
                    VecoError::InvalidInput(format!(
                        "revset ancestors() depth must be an integer: '{}'",
                        args[1]
                    ))
                })?;
                Ok(RevsetExpr::Ancestors {
                    rev: args[0].clone(),
                    depth: Some(depth),
                })
            }
            _ => Err(VecoError::InvalidInput(
                "revset ancestors() requires 1 or 2 arguments".into(),
            )),
        },
        "author" => {
            if args.len() != 1 {
                return Err(VecoError::InvalidInput(
                    "revset author() requires 1 argument".into(),
                ));
            }
            Ok(RevsetExpr::Author(args[0].to_ascii_lowercase()))
        }
        "description" => {
            if args.len() != 1 {
                return Err(VecoError::InvalidInput(
                    "revset description() requires 1 argument".into(),
                ));
            }
            Ok(RevsetExpr::Description(args[0].to_ascii_lowercase()))
        }
        "empty" => {
            if !args.is_empty() {
                return Err(VecoError::InvalidInput(
                    "revset empty() takes no arguments".into(),
                ));
            }
            Ok(RevsetExpr::Empty)
        }
        "merges" => {
            if !args.is_empty() {
                return Err(VecoError::InvalidInput(
                    "revset merges() takes no arguments".into(),
                ));
            }
            Ok(RevsetExpr::Merges)
        }
        "bookmarks" | "branches" => {
            if !args.is_empty() {
                return Err(VecoError::InvalidInput(
                    "revset bookmarks() takes no arguments".into(),
                ));
            }
            Ok(RevsetExpr::Bookmarks)
        }
        "tags" => {
            if !args.is_empty() {
                return Err(VecoError::InvalidInput(
                    "revset tags() takes no arguments".into(),
                ));
            }
            Ok(RevsetExpr::Tags)
        }
        "change_id" => {
            if args.len() != 1 || args[0].is_empty() {
                return Err(VecoError::InvalidInput(
                    "revset change_id() requires 1 non-empty argument".into(),
                ));
            }
            let normalized =
                normalize_change_id(&args[0]).unwrap_or_else(|| args[0].to_ascii_lowercase());
            Ok(RevsetExpr::ChangeId(normalized))
        }
        "conflicts" | "conflict" => {
            if !args.is_empty() {
                return Err(VecoError::InvalidInput(
                    "revset conflicts() takes no arguments".into(),
                ));
            }
            Ok(RevsetExpr::Conflicts)
        }
        "all" => Ok(RevsetExpr::All),
        "none" => Ok(RevsetExpr::None),
        other => Err(VecoError::InvalidInput(format!(
            "unknown revset function: {other}()"
        ))),
    }
}

fn parse_revset(input: &str) -> Result<RevsetExpr> {
    let mut parser = RevsetParser::new(input);
    let expr = parser.parse_expr()?;
    parser.skip_ws();
    if !parser.rest().is_empty() {
        return Err(VecoError::InvalidInput(format!(
            "revset syntax error: unexpected trailing input '{}'",
            parser.rest()
        )));
    }
    Ok(expr)
}

fn resolve_revset_target(repo: &gix::Repository, spec: &str) -> Option<gix::ObjectId> {
    let target = if spec == "@" { "HEAD" } else { spec };
    resolve_commit_oid(repo, Some(target)).ok().flatten()
}

fn collect_bounded_ancestors(
    repo: &gix::Repository,
    start: gix::ObjectId,
    depth: Option<usize>,
) -> HashSet<gix::ObjectId> {
    let mut set = HashSet::new();
    if depth == Some(0) {
        return set;
    }
    let max_depth = depth.unwrap_or(usize::MAX);
    let mut queue: VecDeque<(gix::ObjectId, usize)> = VecDeque::new();
    queue.push_back((start, 1));
    set.insert(start);

    while let Some((oid, depth_step)) = queue.pop_front() {
        if set.len() >= 10_000 || depth_step >= max_depth {
            continue;
        }
        if let Ok(commit) = repo.find_commit(oid) {
            for parent_id in commit.parent_ids() {
                let p = parent_id.detach();
                if set.insert(p) {
                    queue.push_back((p, depth_step + 1));
                }
            }
        }
    }
    set
}

fn precompute_revset_sets(
    repo: &gix::Repository,
    expr: &RevsetExpr,
    ancestors: &mut HashMap<(String, Option<usize>), HashSet<gix::ObjectId>>,
    singles: &mut HashMap<String, Option<gix::ObjectId>>,
) -> Result<()> {
    match expr {
        RevsetExpr::And(a, b) | RevsetExpr::Or(a, b) => {
            precompute_revset_sets(repo, a, ancestors, singles)?;
            precompute_revset_sets(repo, b, ancestors, singles)?;
        }
        RevsetExpr::Not(inner) => {
            precompute_revset_sets(repo, inner, ancestors, singles)?;
        }
        RevsetExpr::Ancestors { rev, depth } => {
            let key = (rev.clone(), *depth);
            if let std::collections::hash_map::Entry::Vacant(slot) = ancestors.entry(key) {
                let set = match resolve_revset_target(repo, rev) {
                    Some(oid) => collect_bounded_ancestors(repo, oid, *depth),
                    None => HashSet::new(),
                };
                slot.insert(set);
            }
        }
        RevsetExpr::Rev(spec) => {
            singles
                .entry(spec.clone())
                .or_insert_with(|| resolve_revset_target(repo, spec));
        }
        _ => {}
    }
    Ok(())
}

fn eval_revset(
    expr: &RevsetExpr,
    oid: gix::ObjectId,
    node: &GraphCommit,
    ancestors: &HashMap<(String, Option<usize>), HashSet<gix::ObjectId>>,
    singles: &HashMap<String, Option<gix::ObjectId>>,
) -> bool {
    match expr {
        RevsetExpr::And(a, b) => {
            eval_revset(a, oid, node, ancestors, singles)
                && eval_revset(b, oid, node, ancestors, singles)
        }
        RevsetExpr::Or(a, b) => {
            eval_revset(a, oid, node, ancestors, singles)
                || eval_revset(b, oid, node, ancestors, singles)
        }
        RevsetExpr::Not(inner) => !eval_revset(inner, oid, node, ancestors, singles),
        RevsetExpr::Ancestors { rev, depth } => ancestors
            .get(&(rev.clone(), *depth))
            .is_some_and(|set| set.contains(&oid)),
        RevsetExpr::Author(needle) => {
            node.author.to_ascii_lowercase().contains(needle)
                || node.email.to_ascii_lowercase().contains(needle)
        }
        RevsetExpr::Description(needle) => node.message.to_ascii_lowercase().contains(needle),
        RevsetExpr::Empty => node.is_empty,
        RevsetExpr::Merges => node.parents.len() > 1,
        RevsetExpr::Bookmarks => node.refs.iter().any(|r| r.kind == "branch"),
        RevsetExpr::Tags => node.refs.iter().any(|r| r.kind == "tag"),
        RevsetExpr::ChangeId(prefix) => node
            .change_id
            .as_deref()
            .is_some_and(|cid| cid.starts_with(prefix)),
        RevsetExpr::Conflicts => node.has_conflict,
        RevsetExpr::All => true,
        RevsetExpr::None => false,
        RevsetExpr::Rev(spec) => {
            if singles
                .get(spec)
                .and_then(|opt| *opt)
                .is_some_and(|target| target == oid)
            {
                return true;
            }
            let lower = spec.to_ascii_lowercase();
            node.sha.starts_with(&lower)
                || node
                    .change_id
                    .as_deref()
                    .is_some_and(|cid| cid.starts_with(&lower))
        }
    }
}

/// Directory or file node in a repository codebase treemap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreemapNode {
    /// Entry basename (`"."` for repository root).
    pub name: String,
    /// Repository-relative path (empty for root).
    pub path: String,
    /// Node kind: `"dir"` or `"file"`.
    pub kind: String,
    /// Exact blob byte size (recursive sum for directories).
    pub bytes: u64,
    /// Detected language display name for files, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// Detected language hex color for files, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    /// Child entries sorted descending by bytes (empty for files).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<TreemapNode>,
}

/// Codebase treemap payload returned by `/-/treemap`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreemapResponse {
    /// Resolved revision label or commit SHA.
    pub rev: String,
    /// Total blob bytes across all walked files.
    pub total_bytes: u64,
    /// Total number of walked files.
    pub file_count: usize,
    /// Root directory node.
    pub root: TreemapNode,
}

const TREEMAP_MAX_FILES: usize = 5000;
const TREEMAP_MAX_DEPTH: usize = 12;

/// Builds a codebase treemap at `rev` using built-in language definitions.
pub fn build_treemap(bare_dir: &Path, rev: Option<&str>) -> Result<TreemapResponse> {
    build_treemap_with_registry(bare_dir, rev, &LanguageRegistry::builtin())
}

/// Builds a codebase treemap at `rev` using a loaded `LanguageRegistry`.
pub fn build_treemap_with_registry(
    bare_dir: &Path,
    rev: Option<&str>,
    registry: &LanguageRegistry,
) -> Result<TreemapResponse> {
    let repo = open_gix(bare_dir)?;
    let rev_label = rev
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let Some(oid) = resolve_commit_oid(&repo, rev)? else {
        return Ok(TreemapResponse {
            rev: rev_label.unwrap_or_else(|| "HEAD".to_string()),
            total_bytes: 0,
            file_count: 0,
            root: TreemapNode {
                name: ".".to_string(),
                path: String::new(),
                kind: "dir".to_string(),
                bytes: 0,
                language: None,
                color: None,
                children: Vec::new(),
            },
        });
    };

    let commit = repo
        .find_commit(oid)
        .map_err(|e| VecoError::Git(format!("failed to load commit: {e}")))?;
    let root_tree = commit
        .tree()
        .map_err(|e| VecoError::Git(format!("failed to load tree: {e}")))?;
    let attrs = load_tree_gitattributes(&repo, &root_tree);

    let mut file_count = 0usize;
    let children = walk_treemap_dir(
        &repo,
        &root_tree,
        "",
        0,
        registry,
        attrs.as_ref(),
        &mut file_count,
    );
    let total_bytes: u64 = children.iter().map(|c| c.bytes).sum();

    Ok(TreemapResponse {
        rev: rev_label.unwrap_or_else(|| oid.to_string()),
        total_bytes,
        file_count,
        root: TreemapNode {
            name: ".".to_string(),
            path: String::new(),
            kind: "dir".to_string(),
            bytes: total_bytes,
            language: None,
            color: None,
            children,
        },
    })
}

fn load_tree_gitattributes(
    repo: &gix::Repository,
    tree: &gix::Tree<'_>,
) -> Option<GitAttributesRules> {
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

fn walk_treemap_dir(
    repo: &gix::Repository,
    tree: &gix::Tree<'_>,
    prefix: &str,
    depth: usize,
    registry: &LanguageRegistry,
    attrs: Option<&GitAttributesRules>,
    file_count: &mut usize,
) -> Vec<TreemapNode> {
    let mut nodes = Vec::new();
    for item in tree.iter() {
        if *file_count >= TREEMAP_MAX_FILES {
            break;
        }
        let Ok(entry) = item else { continue };
        let name = entry.filename().to_str_lossy().into_owned();
        let rel_path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };

        match entry.mode().kind() {
            EntryKind::Tree => {
                if depth >= TREEMAP_MAX_DEPTH {
                    continue;
                }
                if let Ok(sub) = repo.find_tree(entry.oid()) {
                    let children = walk_treemap_dir(
                        repo,
                        &sub,
                        &rel_path,
                        depth + 1,
                        registry,
                        attrs,
                        file_count,
                    );
                    if !children.is_empty() {
                        let dir_bytes: u64 = children.iter().map(|c| c.bytes).sum();
                        nodes.push(TreemapNode {
                            name,
                            path: rel_path,
                            kind: "dir".to_string(),
                            bytes: dir_bytes,
                            language: None,
                            color: None,
                            children,
                        });
                    }
                }
            }
            EntryKind::Blob | EntryKind::BlobExecutable => {
                let bytes = repo.find_header(entry.oid()).map(|h| h.size()).unwrap_or(0);
                let lang = registry.detect_for_path(&rel_path, attrs);
                *file_count += 1;
                nodes.push(TreemapNode {
                    name,
                    path: rel_path,
                    kind: "file".to_string(),
                    bytes,
                    language: lang.map(|l| l.name.clone()),
                    color: lang.map(|l| l.color.clone()),
                    children: Vec::new(),
                });
            }
            _ => {}
        }
    }

    nodes.sort_by(|a, b| b.bytes.cmp(&a.bytes).then(a.name.cmp(&b.name)));
    nodes
}

/// Daily commit count bucket (`YYYY-MM-DD`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailyCount {
    /// UTC calendar date (`YYYY-MM-DD`).
    pub date: String,
    /// Number of commits on this date.
    pub count: u32,
}

/// Day-of-week by hour-of-day commit density cell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PunchcardCell {
    /// Day of week (`0` = Sunday .. `6` = Saturday).
    pub day: u8,
    /// Hour of day in UTC (`0..=23`).
    pub hour: u8,
    /// Commit count in this slot.
    pub count: u32,
}

/// Per-author commit statistics over a pulse window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorStat {
    /// Author display name.
    pub name: String,
    /// Author email address.
    pub email: String,
    /// Total commits in the window.
    pub commits: u32,
    /// RFC 3339 timestamp of the author's latest commit in the window.
    pub last_commit: String,
}

/// Repository activity pulse, heatmap, sparkline, punchcard, and streak summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoPulse {
    /// Window size in days (`7..=365`).
    pub days: u32,
    /// Daily commit counts sorted oldest to newest (`YYYY-MM-DD`).
    pub daily: Vec<DailyCount>,
    /// Weekly commit totals (oldest to newest, up to 52 weeks).
    pub weekly: Vec<u32>,
    /// Non-zero day-of-week by hour-of-day punchcard cells.
    pub punchcard: Vec<PunchcardCell>,
    /// Authors sorted descending by commit count.
    pub authors: Vec<AuthorStat>,
    /// Total commits in the window.
    pub total_commits: u32,
    /// Number of distinct days with at least one commit.
    pub active_days: u32,
    /// Current consecutive active-day streak ending today or yesterday.
    pub current_streak: u32,
    /// Longest consecutive active-day streak within the window.
    pub longest_streak: u32,
}

/// Aggregated cross-repository daily contribution heatmap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityHeatmap {
    /// Optional owner or namespace filter applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Window size in days (`7..=365`).
    pub days: u32,
    /// Number of readable repositories included in aggregation.
    pub repo_count: usize,
    /// Daily aggregated commit counts sorted oldest to newest (`YYYY-MM-DD`).
    pub daily: Vec<DailyCount>,
    /// Weekly aggregated commit totals (oldest to newest, up to 52 weeks).
    pub weekly: Vec<u32>,
    /// Total commits across aggregated repositories.
    pub total_commits: u32,
    /// Number of distinct active days.
    pub active_days: u32,
    /// Current consecutive active-day streak.
    pub current_streak: u32,
    /// Longest consecutive active-day streak within the window.
    pub longest_streak: u32,
}

const PULSE_MAX_COMMITS: usize = 2000;

/// Computes commit heatmap, weekly sparkline, punchcard, authors, and streaks over `days` (`7..=365`).
pub fn build_repo_pulse(bare_dir: &Path, rev: Option<&str>, days: u32) -> Result<RepoPulse> {
    let window_days = days.clamp(7, 365);
    let today = Utc::now().date_naive();
    let start_date = today - Duration::days((window_days - 1) as i64);

    let repo = open_gix(bare_dir)?;
    let Some(tip) = resolve_commit_oid(&repo, rev)? else {
        let (daily, weekly, active_days, current_streak, longest_streak) =
            finalize_daily_series(&BTreeMap::new(), start_date, today, window_days);
        return Ok(RepoPulse {
            days: window_days,
            daily,
            weekly,
            punchcard: Vec::new(),
            authors: Vec::new(),
            total_commits: 0,
            active_days,
            current_streak,
            longest_streak,
        });
    };

    let walk = repo
        .rev_walk([tip])
        .sorting(gix::revision::walk::Sorting::ByCommitTime(
            gix::traverse::commit::simple::CommitTimeOrder::NewestFirst,
        ))
        .all()
        .map_err(|e| VecoError::Git(format!("pulse rev_walk failed: {e}")))?;

    let mut daily_counts: BTreeMap<NaiveDate, u32> = BTreeMap::new();
    let mut punch_counts: BTreeMap<(u8, u8), u32> = BTreeMap::new();
    let mut author_map: HashMap<String, (String, String, u32, DateTime<Utc>)> = HashMap::new();
    let mut total_commits = 0u32;
    let cutoff_stop = start_date - Duration::days(14);

    for (visited, item) in walk.enumerate() {
        if visited >= PULSE_MAX_COMMITS {
            break;
        }
        let step = item.map_err(|e| VecoError::Git(format!("pulse walk step failed: {e}")))?;
        let commit = step
            .object()
            .map_err(|e| VecoError::Git(format!("failed to load commit: {e}")))?;
        let decoded = commit
            .decode()
            .map_err(|e| VecoError::Git(format!("failed to decode commit: {e}")))?;
        let author = decoded
            .author()
            .map_err(|e| VecoError::Git(format!("failed to decode author: {e}")))?;
        let authored_at = Utc
            .timestamp_opt(author.seconds(), 0)
            .single()
            .unwrap_or_else(Utc::now);
        let cdate = authored_at.date_naive();

        if cdate < cutoff_stop {
            let committer_date = decoded
                .committer()
                .ok()
                .and_then(|c| Utc.timestamp_opt(c.seconds(), 0).single())
                .map(|dt| dt.date_naive())
                .unwrap_or(cdate);
            if committer_date < cutoff_stop {
                break;
            }
            continue;
        }
        if cdate < start_date || cdate > today + Duration::days(1) {
            continue;
        }

        let bucket_date = cdate.min(today);
        *daily_counts.entry(bucket_date).or_insert(0) += 1;

        let dow = authored_at.weekday().num_days_from_sunday() as u8;
        let hour = authored_at.hour() as u8;
        *punch_counts.entry((dow, hour)).or_insert(0) += 1;

        let name = author.name.to_str_lossy().into_owned();
        let email = author.email.to_str_lossy().into_owned();
        let key = if !email.is_empty() {
            email.to_ascii_lowercase()
        } else {
            name.to_ascii_lowercase()
        };
        let entry = author_map
            .entry(key)
            .or_insert_with(|| (name.clone(), email.clone(), 0, authored_at));
        entry.2 += 1;
        if authored_at > entry.3 {
            entry.0 = name;
            entry.1 = email;
            entry.3 = authored_at;
        }

        total_commits += 1;
    }

    let (daily, weekly, active_days, current_streak, longest_streak) =
        finalize_daily_series(&daily_counts, start_date, today, window_days);

    let punchcard: Vec<PunchcardCell> = punch_counts
        .into_iter()
        .map(|((day, hour), count)| PunchcardCell { day, hour, count })
        .collect();

    let mut authors: Vec<AuthorStat> = author_map
        .into_values()
        .map(|(name, email, commits, last_dt)| AuthorStat {
            name,
            email,
            commits,
            last_commit: last_dt.to_rfc3339(),
        })
        .collect();
    authors.sort_by(|a, b| {
        b.commits
            .cmp(&a.commits)
            .then(b.last_commit.cmp(&a.last_commit))
            .then(a.name.cmp(&b.name))
    });

    Ok(RepoPulse {
        days: window_days,
        daily,
        weekly,
        punchcard,
        authors,
        total_commits,
        active_days,
        current_streak,
        longest_streak,
    })
}

/// Aggregates daily commit counts across multiple repositories into a unified heatmap.
pub fn aggregate_activity_heatmap(
    owner: Option<String>,
    days: u32,
    repo_dailies: &[Vec<DailyCount>],
) -> ActivityHeatmap {
    let window_days = days.clamp(7, 365);
    let today = Utc::now().date_naive();
    let start_date = today - Duration::days((window_days - 1) as i64);

    let mut merged: BTreeMap<NaiveDate, u32> = BTreeMap::new();
    let mut total_commits = 0u32;
    for series in repo_dailies {
        for item in series {
            if item.count == 0 {
                continue;
            }
            if let Ok(date) = NaiveDate::parse_from_str(&item.date, "%Y-%m-%d")
                && date >= start_date
                && date <= today
            {
                *merged.entry(date).or_insert(0) += item.count;
                total_commits += item.count;
            }
        }
    }

    let (daily, weekly, active_days, current_streak, longest_streak) =
        finalize_daily_series(&merged, start_date, today, window_days);

    ActivityHeatmap {
        owner,
        days: window_days,
        repo_count: repo_dailies.len(),
        daily,
        weekly,
        total_commits,
        active_days,
        current_streak,
        longest_streak,
    }
}

fn finalize_daily_series(
    counts: &BTreeMap<NaiveDate, u32>,
    start_date: NaiveDate,
    today: NaiveDate,
    window_days: u32,
) -> (Vec<DailyCount>, Vec<u32>, u32, u32, u32) {
    let num_weeks = ((window_days as usize).div_ceil(7)).min(52);
    let mut weekly = vec![0u32; num_weeks];
    let mut daily = Vec::with_capacity(window_days as usize);

    let mut active_days = 0u32;
    let mut longest_streak = 0u32;
    let mut running_streak = 0u32;

    let mut cur = start_date;
    while cur <= today {
        let count = counts.get(&cur).copied().unwrap_or(0);
        if count > 0 {
            active_days += 1;
            running_streak += 1;
            if running_streak > longest_streak {
                longest_streak = running_streak;
            }
            let days_ago = (today - cur).num_days() as usize;
            let week_from_end = days_ago / 7;
            if week_from_end < num_weeks {
                weekly[num_weeks - 1 - week_from_end] += count;
            }
        } else {
            running_streak = 0;
        }
        daily.push(DailyCount {
            date: cur.format("%Y-%m-%d").to_string(),
            count,
        });
        cur += Duration::days(1);
    }

    let mut current_streak = 0u32;
    let mut probe = if counts.get(&today).copied().unwrap_or(0) > 0 {
        Some(today)
    } else {
        let yesterday = today - Duration::days(1);
        if yesterday >= start_date && counts.get(&yesterday).copied().unwrap_or(0) > 0 {
            Some(yesterday)
        } else {
            None
        }
    };
    while let Some(d) = probe {
        if d < start_date || counts.get(&d).copied().unwrap_or(0) == 0 {
            break;
        }
        current_streak += 1;
        probe = Some(d - Duration::days(1));
    }

    (daily, weekly, active_days, current_streak, longest_streak)
}

/// Parsed repository issue or patch template discovered from `.veco/` or `.github/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoTemplate {
    /// Human-readable template name.
    pub name: String,
    /// Short description from YAML frontmatter.
    #[serde(default)]
    pub about: String,
    /// Default title prefix/suggestion from YAML frontmatter.
    #[serde(default)]
    pub title: String,
    /// Default labels from YAML frontmatter.
    #[serde(default)]
    pub labels: Vec<String>,
    /// Markdown body with YAML frontmatter stripped.
    pub body: String,
    /// Repository-relative source path.
    pub path: String,
}

/// Discovered issue and patch templates for a repository.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoTemplates {
    /// Issue templates from `.veco/ISSUE_TEMPLATE/*.md` and `.github/ISSUE_TEMPLATE/*.md`.
    pub issue_templates: Vec<RepoTemplate>,
    /// Patch templates from `.veco/PATCH_TEMPLATE*.md` and `.github/PULL_REQUEST_TEMPLATE*.md`.
    pub patch_templates: Vec<RepoTemplate>,
}

const MAX_TEMPLATE_BYTES: usize = 64 * 1024;

/// Discovers issue and patch Markdown templates (with optional YAML frontmatter) at `rev`.
pub fn discover_templates(bare_dir: &Path, rev: Option<&str>) -> Result<RepoTemplates> {
    let mut issue_templates = Vec::new();
    let mut patch_templates = Vec::new();
    let mut seen_paths = HashSet::new();

    for dir in [".veco/ISSUE_TEMPLATE", ".github/ISSUE_TEMPLATE"] {
        if let Ok(entries) = list_tree(bare_dir, rev, Some(dir)) {
            for entry in entries.into_iter().take(50) {
                if entry.kind != "blob"
                    || !entry.name.to_ascii_lowercase().ends_with(".md")
                    || !seen_paths.insert(entry.path.clone())
                {
                    continue;
                }
                if let Ok(blob) =
                    read_blob_with_limit(bare_dir, rev, &entry.path, MAX_TEMPLATE_BYTES)
                    && !blob.is_binary
                    && let Some(text) = blob.text.as_deref()
                {
                    issue_templates.push(parse_markdown_template(&entry.path, &entry.name, text));
                }
            }
        }
    }

    for single in [
        ".veco/PATCH_TEMPLATE.md",
        ".github/PULL_REQUEST_TEMPLATE.md",
        "PULL_REQUEST_TEMPLATE.md",
    ] {
        if seen_paths.contains(single) {
            continue;
        }
        if let Ok(blob) = read_blob_with_limit(bare_dir, rev, single, MAX_TEMPLATE_BYTES)
            && !blob.is_binary
            && let Some(text) = blob.text.as_deref()
        {
            seen_paths.insert(single.to_string());
            let name = single.rsplit('/').next().unwrap_or(single);
            patch_templates.push(parse_markdown_template(single, name, text));
        }
    }

    for dir in [".veco/PATCH_TEMPLATE", ".github/PULL_REQUEST_TEMPLATE"] {
        if let Ok(entries) = list_tree(bare_dir, rev, Some(dir)) {
            for entry in entries.into_iter().take(50) {
                if entry.kind != "blob"
                    || !entry.name.to_ascii_lowercase().ends_with(".md")
                    || !seen_paths.insert(entry.path.clone())
                {
                    continue;
                }
                if let Ok(blob) =
                    read_blob_with_limit(bare_dir, rev, &entry.path, MAX_TEMPLATE_BYTES)
                    && !blob.is_binary
                    && let Some(text) = blob.text.as_deref()
                {
                    patch_templates.push(parse_markdown_template(&entry.path, &entry.name, text));
                }
            }
        }
    }

    Ok(RepoTemplates {
        issue_templates,
        patch_templates,
    })
}

fn parse_markdown_template(path: &str, filename: &str, raw: &str) -> RepoTemplate {
    let default_name = filename
        .strip_suffix(".md")
        .or_else(|| filename.strip_suffix(".MD"))
        .unwrap_or(filename)
        .replace(['-', '_'], " ");
    let mut name = default_name;
    let mut about = String::new();
    let mut title = String::new();
    let mut labels = Vec::new();
    let mut body = raw.to_string();

    let normalized = raw.replace("\r\n", "\n");
    if let Some(after_open) = normalized.strip_prefix("---\n") {
        let mut fm_lines = Vec::new();
        let mut body_start_line = None;
        let all_lines: Vec<&str> = after_open.split('\n').collect();
        for (idx, line) in all_lines.iter().enumerate() {
            if line.trim() == "---" {
                body_start_line = Some(idx + 1);
                break;
            }
            fm_lines.push(*line);
        }
        if let Some(start_idx) = body_start_line {
            let rest = all_lines[start_idx..].join("\n");
            body = rest.trim_start_matches('\n').to_string();
            let mut in_labels_list = false;
            for line in fm_lines {
                let trimmed = line.trim();
                if in_labels_list {
                    if let Some(item) = trimmed.strip_prefix('-') {
                        let val = unquote_yaml_scalar(item);
                        if !val.is_empty() {
                            labels.push(val);
                        }
                        continue;
                    }
                    in_labels_list = false;
                }
                let Some((k, v)) = trimmed.split_once(':') else {
                    continue;
                };
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim();
                match key.as_str() {
                    "name" => {
                        let s = unquote_yaml_scalar(val);
                        if !s.is_empty() {
                            name = s;
                        }
                    }
                    "about" | "description" => about = unquote_yaml_scalar(val),
                    "title" => title = unquote_yaml_scalar(val),
                    "labels" => {
                        if val.is_empty() {
                            in_labels_list = true;
                        } else {
                            let inner = val.trim_start_matches('[').trim_end_matches(']');
                            for item in inner.split(',') {
                                let s = unquote_yaml_scalar(item);
                                if !s.is_empty() {
                                    labels.push(s);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    RepoTemplate {
        name,
        about,
        title,
        labels,
        body,
        path: path.to_string(),
    }
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].trim().to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};
    use tempfile::tempdir;

    fn hash_raw_commit(bare: &Path, raw: &str) -> String {
        let mut child = Command::new("git")
            .arg("--git-dir")
            .arg(bare)
            .args(["hash-object", "-t", "commit", "-w", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(raw.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "hash-object commit failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn update_ref(bare: &Path, full_ref: &str, oid: &str) {
        let out = Command::new("git")
            .arg("--git-dir")
            .arg(bare)
            .args(["update-ref", full_ref, oid])
            .output()
            .unwrap();
        assert!(out.status.success());
    }

    #[test]
    fn normalizes_change_id_and_computes_unique_prefix_lens() {
        assert_eq!(
            normalize_change_id("0123456789abcdef0123456789abcdef").as_deref(),
            Some("zyxwvutsrqponmlkzyxwvutsrqponmlk")
        );
        assert_eq!(
            normalize_change_id("ZYXWVUTSRQPONMLKzyxwvutsrqponmlk").as_deref(),
            Some("zyxwvutsrqponmlkzyxwvutsrqponmlk")
        );
        assert_eq!(
            normalize_change_id("000000000000000000000000000000000000000f").as_deref(),
            Some("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzk")
        );
        assert!(normalize_change_id("not-valid!").is_none());

        let ids = [
            Some("zzzzkmpqrstuvwxyz"),
            Some("zzzzlmnpqrstuvwxy"),
            Some("yyyyabcdef"),
            None,
        ];
        let lens = compute_change_id_prefix_lens(&ids);
        assert_eq!(lens, vec![Some(5), Some(5), Some(4), None]);
    }

    #[test]
    fn graph_revsets_jj_metadata_treemap_and_pulse() {
        use crate::git::init_bare_git_dir;
        use crate::git::write::{CommitAuthor, FileWriteRequest, write_file_in_bare_repo};

        let tmp = tempdir().unwrap();
        let bare = tmp.path().join("demo.git");
        init_bare_git_dir(&bare, "main").unwrap();

        let alice = CommitAuthor {
            name: "Alice".into(),
            email: "alice@example.com".into(),
        };
        let r1 = write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "src/lib.rs".into(),
                content: b"pub fn hello() -> i32 { 1 }\n".to_vec(),
                message: "init rust lib".into(),
                author: alice.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
        let r2 = write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "README.md".into(),
                content: b"# Demo\n".to_vec(),
                message: "add readme".into(),
                author: alice.clone(),
                expected_old_oid: Some(r1.commit_oid.clone()),
                mode: None,
            },
        )
        .unwrap();

        // Create a commit with a hex change-id header and empty tree delta against r2.
        let tree_oid = {
            let out = Command::new("git")
                .arg("--git-dir")
                .arg(&bare)
                .args(["rev-parse", &format!("{}^{{tree}}", r2.commit_oid)])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let now_ts = Utc::now().timestamp();
        let raw_jj_empty = format!(
            "tree {tree_oid}\nparent {}\nauthor Bob <bob@example.com> {now_ts} +0000\ncommitter Bob <bob@example.com> {now_ts} +0000\nchange-id 0123456789abcdef0123456789abcdef\n\nempty jj change\n",
            r2.commit_oid
        );
        let jj_empty_oid = hash_raw_commit(&bare, &raw_jj_empty);
        update_ref(&bare, "refs/heads/jj-feat", &jj_empty_oid);

        // Create a second commit with reverse-hex change-id and conflict header.
        let raw_jj_conflict = format!(
            "tree {tree_oid}\nparent {jj_empty_oid}\nauthor Bob <bob@example.com> {} +0000\ncommitter Bob <bob@example.com> {} +0000\nchange-id zyxwknopqrstuvwxzyxwknopqrstuvwx\njj:conflict true\n\nconflicted jj change\n",
            now_ts + 1,
            now_ts + 1
        );
        let jj_conflict_oid = hash_raw_commit(&bare, &raw_jj_conflict);
        update_ref(&bare, "refs/heads/jj-feat", &jj_conflict_oid);
        update_ref(&bare, "refs/tags/v0.1.0", &r2.commit_oid);

        let commits = list_commits(&bare, Some("jj-feat"), 10, 0, None).unwrap();
        assert_eq!(commits.len(), 4);
        assert_eq!(
            commits[0].change_id.as_deref(),
            Some("zyxwknopqrstuvwxzyxwknopqrstuvwx")
        );
        assert_eq!(commits[0].change_id_prefix_len, Some(5));
        assert!(commits[0].is_empty);
        assert!(commits[0].has_conflict);
        assert_eq!(
            commits[1].change_id.as_deref(),
            Some("zyxwvutsrqponmlkzyxwvutsrqponmlk")
        );
        assert_eq!(commits[1].change_id_prefix_len, Some(5));
        assert!(commits[1].is_empty);
        assert!(!commits[1].has_conflict);

        // Graph + revsets.
        let full = build_commit_graph(&bare, None, 100, None).unwrap();
        assert_eq!(full.commits.len(), 4);

        let only_empty_bob =
            build_commit_graph(&bare, None, 100, Some("empty() & author(bob)")).unwrap();
        assert_eq!(only_empty_bob.commits.len(), 2);

        let by_cid = build_commit_graph(&bare, None, 100, Some("change_id(01234)")).unwrap();
        assert_eq!(by_cid.commits.len(), 1);
        assert_eq!(by_cid.commits[0].sha, jj_empty_oid);

        let tagged_or_bookmarked =
            build_commit_graph(&bare, None, 100, Some("tags() | bookmarks()")).unwrap();
        assert_eq!(tagged_or_bookmarked.commits.len(), 2);

        let anc_depth =
            build_commit_graph(&bare, None, 100, Some("ancestors(jj-feat, 2) & ~merges()"))
                .unwrap();
        assert_eq!(anc_depth.commits.len(), 2);

        let desc_filter =
            build_commit_graph(&bare, None, 100, Some("description(\"rust lib\")")).unwrap();
        assert_eq!(desc_filter.commits.len(), 1);
        assert_eq!(desc_filter.commits[0].sha, r1.commit_oid);

        assert!(build_commit_graph(&bare, None, 100, Some("unknown_fn()")).is_err());

        // Treemap.
        let tm = build_treemap(&bare, Some("main")).unwrap();
        assert_eq!(tm.file_count, 2);
        assert!(tm.total_bytes > 0);
        assert_eq!(tm.root.kind, "dir");
        assert!(
            tm.root
                .children
                .iter()
                .any(|n| n.name == "src" && n.kind == "dir")
        );
        assert!(
            tm.root
                .children
                .iter()
                .any(|n| n.name == "README.md" && n.language.as_deref() == Some("Markdown"))
        );

        // Repo pulse.
        let pulse = build_repo_pulse(&bare, Some("jj-feat"), 30).unwrap();
        assert_eq!(pulse.days, 30);
        assert_eq!(pulse.total_commits, 4);
        assert_eq!(pulse.active_days, 1);
        assert_eq!(pulse.current_streak, 1);
        assert_eq!(pulse.longest_streak, 1);
        assert_eq!(pulse.authors.len(), 2);
        assert!(!pulse.punchcard.is_empty());
        assert_eq!(pulse.weekly.iter().sum::<u32>(), 4);
    }
}
