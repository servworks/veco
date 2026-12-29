//! Bare-tree writes (file save/delete preserving mode, symlink rejection, CAS refs), branches, tags, wiki, and releases.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use chrono::{DateTime, Utc};
use gix::bstr::ByteSlice;
use gix::object::tree::EntryKind;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VecoError};
use crate::git::read::{open_gix, read_blob, resolve_commit_oid};

const ZERO_OID: &str = "0000000000000000000000000000000000000000";

/// Author and committer identity for bare-tree commits.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitAuthor {
    /// Author name.
    pub name: String,
    /// Author email.
    pub email: String,
}

impl Default for CommitAuthor {
    fn default() -> Self {
        Self {
            name: "veco".to_string(),
            email: "veco@localhost".to_string(),
        }
    }
}

/// Request to create or update a file directly in a bare repository branch.
#[derive(Debug, Clone)]
pub struct FileWriteRequest {
    /// Branch name (without `refs/heads/` prefix, supports slash branches like `feat/foo`).
    pub branch: String,
    /// File path relative to repository root.
    pub file_path: String,
    /// New raw file contents.
    pub content: Vec<u8>,
    /// Commit message.
    pub message: String,
    /// Commit author identity.
    pub author: CommitAuthor,
    /// Optional expected branch tip SHA for optimistic CAS protection.
    pub expected_old_oid: Option<String>,
    /// Optional explicit Git mode (`100644` or `100755`); preserves existing mode if `None`.
    pub mode: Option<String>,
}

/// Result of a bare-tree write or delete operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeWriteResult {
    /// New commit SHA.
    pub commit_oid: String,
    /// Updated full reference name (`refs/heads/...`).
    pub full_ref: String,
    /// Resulting file mode (`100644`, `100755`, or `deleted`).
    pub mode: String,
}

/// Release view backed by an annotated Git tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseInfo {
    /// Tag name (e.g. `v1.0.0`).
    pub tag: String,
    /// Release title (first line of tag annotation).
    pub title: String,
    /// Release body (remaining lines of tag annotation).
    pub body: String,
    /// Peeled target commit SHA.
    pub target_commit_oid: String,
    /// Release author/tagger name.
    pub author: String,
    /// Release timestamp.
    pub created_at: DateTime<Utc>,
    /// External binary/artifact links attached to this release (e.g. hosted in `bank`).
    #[serde(default)]
    pub links: Vec<crate::store::ReleaseAssetLink>,
    /// Whether this release is marked as a draft.
    #[serde(default)]
    pub draft: bool,
    /// Whether this release is marked as a pre-release.
    #[serde(default)]
    pub prerelease: bool,
}

/// Wiki page summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WikiPageInfo {
    /// Page slug (filename without `.md`).
    pub slug: String,
    /// Backing filename in the wiki repository.
    pub path: String,
    /// Blob SHA.
    pub oid: String,
    /// Size in bytes.
    pub size: Option<u64>,
}

/// Validates and splits a repository-relative file path.
fn validate_repo_file_path(raw: &str) -> Result<Vec<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.ends_with('/') {
        return Err(VecoError::InvalidPath(format!("invalid file path: {raw}")));
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg == ".git" || seg.contains('\0') {
            return Err(VecoError::InvalidPath(format!(
                "invalid file path segment '{seg}' in '{raw}'"
            )));
        }
        parts.push(seg.to_string());
    }
    Ok(parts)
}

/// Validates a short branch or tag name per Git `check-ref-format` rules.
pub fn validate_ref_short_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.starts_with('/')
        || name.ends_with('/')
        || name.starts_with('.')
        || name.ends_with('.')
        || name.starts_with('-')
        || name.ends_with(".lock")
        || name.contains("..")
        || name.contains("//")
        || name.contains("@{")
        || name == "@"
        || name.bytes().any(|b| {
            b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        })
    {
        return Err(VecoError::InvalidInput(format!("invalid ref name: {name}")));
    }
    for part in name.split('/') {
        if part.is_empty() || part.starts_with('.') || part.ends_with(".lock") {
            return Err(VecoError::InvalidInput(format!("invalid ref name: {name}")));
        }
    }
    Ok(())
}

/// Creates or updates a file directly in a bare repository on any branch with CAS ref update.
pub fn write_file_in_bare_repo(bare_dir: &Path, req: &FileWriteRequest) -> Result<TreeWriteResult> {
    let (result, expected) = prepare_file_write(bare_dir, req)?;
    update_ref_cas(bare_dir, &result.full_ref, &result.commit_oid, &expected)?;
    Ok(result)
}

pub(crate) fn prepare_file_write(
    bare_dir: &Path,
    req: &FileWriteRequest,
) -> Result<(TreeWriteResult, String)> {
    prepare_file_write_preserving_change_id(bare_dir, req, None)
}

pub(crate) fn prepare_file_write_preserving_change_id(
    bare_dir: &Path,
    req: &FileWriteRequest,
    preserve_change_id: Option<&str>,
) -> Result<(TreeWriteResult, String)> {
    validate_ref_short_name(&req.branch)?;
    let parts = validate_repo_file_path(&req.file_path)?;

    if let Some(ref m) = req.mode
        && m != "100644"
        && m != "100755"
    {
        return Err(VecoError::InvalidInput(format!(
            "unsupported file mode '{m}' (allowed: 100644, 100755)"
        )));
    }

    let full_ref = format!("refs/heads/{}", req.branch);
    let repo = open_gix(bare_dir)?;
    let current_oid = resolve_exact_ref(&repo, &full_ref)?;

    if let Some(ref expected) = req.expected_old_oid {
        let actual = current_oid.as_deref().unwrap_or(ZERO_OID);
        if actual != expected {
            return Err(VecoError::Conflict(format!(
                "ref '{full_ref}' moved: expected {expected}, found {actual}"
            )));
        }
    }

    // Inspect existing tree to reject symlinks and preserve executable mode (100755).
    let root_tree = match &current_oid {
        Some(oid_hex) => {
            let oid = gix::ObjectId::from_hex(oid_hex.as_bytes())
                .map_err(|e| VecoError::Git(e.to_string()))?;
            let commit = repo
                .find_commit(oid)
                .map_err(|e| VecoError::Git(e.to_string()))?;
            Some(commit.tree().map_err(|e| VecoError::Git(e.to_string()))?)
        }
        None => None,
    };

    let existing_mode = inspect_existing_path(&repo, root_tree.as_ref(), &parts)?;
    let effective_mode = req
        .mode
        .clone()
        .or(existing_mode)
        .unwrap_or_else(|| "100644".to_string());

    let blob_oid = hash_object_blob(bare_dir, &req.content)?;
    let new_root_tree = rebuild_tree_with_change(
        bare_dir,
        &repo,
        root_tree.as_ref(),
        &parts,
        Some((&effective_mode, &blob_oid)),
    )?;

    let parent_refs: Vec<&str> = current_oid.as_deref().into_iter().collect();
    let new_commit = if let Some(cid) = preserve_change_id {
        crate::jj::rewrite::rewrite_commit_tree_preserving_change_id(
            bare_dir,
            &new_root_tree,
            &parent_refs,
            &req.author.name,
            &req.author.email,
            None,
            &req.author,
            &req.message,
            Some(cid),
        )?
    } else {
        commit_tree(
            bare_dir,
            &new_root_tree,
            &parent_refs,
            &req.message,
            &req.author,
        )?
    };

    let cas_old = current_oid.as_deref().unwrap_or(ZERO_OID);
    Ok((
        TreeWriteResult {
            commit_oid: new_commit,
            full_ref,
            mode: effective_mode,
        },
        cas_old.to_owned(),
    ))
}

/// Deletes a file directly in a bare repository on any branch with CAS ref update.
pub fn delete_file_in_bare_repo(
    bare_dir: &Path,
    branch: &str,
    file_path: &str,
    message: &str,
    author: &CommitAuthor,
    expected_old_oid: Option<&str>,
) -> Result<TreeWriteResult> {
    validate_ref_short_name(branch)?;
    let parts = validate_repo_file_path(file_path)?;

    let full_ref = format!("refs/heads/{branch}");
    let repo = open_gix(bare_dir)?;
    let current_oid = resolve_exact_ref(&repo, &full_ref)?
        .ok_or_else(|| VecoError::NotFound(format!("branch not found: {branch}")))?;

    if let Some(expected) = expected_old_oid
        && current_oid != expected
    {
        return Err(VecoError::Conflict(format!(
            "ref '{full_ref}' moved: expected {expected}, found {current_oid}"
        )));
    }

    let oid = gix::ObjectId::from_hex(current_oid.as_bytes())
        .map_err(|e| VecoError::Git(e.to_string()))?;
    let root_tree = repo
        .find_commit(oid)
        .map_err(|e| VecoError::Git(e.to_string()))?
        .tree()
        .map_err(|e| VecoError::Git(e.to_string()))?;

    let existing = inspect_existing_path(&repo, Some(&root_tree), &parts)?;
    if existing.is_none() {
        return Err(VecoError::NotFound(format!("file not found: {file_path}")));
    }

    let new_root_tree = rebuild_tree_with_change(bare_dir, &repo, Some(&root_tree), &parts, None)?;
    let new_commit = commit_tree(bare_dir, &new_root_tree, &[&current_oid], message, author)?;
    update_ref_cas(bare_dir, &full_ref, &new_commit, &current_oid)?;

    Ok(TreeWriteResult {
        commit_oid: new_commit,
        full_ref,
        mode: "deleted".to_string(),
    })
}

/// Creates a branch pointing at `target_rev` using CAS (`old = ZERO_OID`).
pub fn create_branch(bare_dir: &Path, branch: &str, target_rev: &str) -> Result<String> {
    validate_ref_short_name(branch)?;
    let repo = open_gix(bare_dir)?;
    let oid = resolve_commit_oid(&repo, Some(target_rev))?
        .ok_or_else(|| VecoError::NotFound(format!("target revision not found: {target_rev}")))?;
    let full_ref = format!("refs/heads/{branch}");
    update_ref_cas(bare_dir, &full_ref, &oid.to_string(), ZERO_OID)?;
    Ok(oid.to_string())
}

/// Deletes an existing branch.
pub fn delete_branch(bare_dir: &Path, branch: &str) -> Result<()> {
    validate_ref_short_name(branch)?;
    let full_ref = format!("refs/heads/{branch}");
    let repo = open_gix(bare_dir)?;
    let old = resolve_exact_ref(&repo, &full_ref)?
        .ok_or_else(|| VecoError::NotFound(format!("branch not found: {branch}")))?;
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(bare_dir)
        .arg("update-ref")
        .arg("-d")
        .arg(&full_ref)
        .arg(&old)
        .output()?;
    if !out.status.success() {
        return Err(VecoError::Conflict(format!(
            "failed to delete branch '{branch}': {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

/// Creates a lightweight or annotated Git tag.
pub fn create_tag(
    bare_dir: &Path,
    tag_name: &str,
    target_rev: &str,
    message: Option<&str>,
    author: &CommitAuthor,
) -> Result<String> {
    write_tag(bare_dir, tag_name, target_rev, message, author, ZERO_OID)
}

/// Writes a tag whose ref must currently hold `expected_old_oid`.
fn write_tag(
    bare_dir: &Path,
    tag_name: &str,
    target_rev: &str,
    message: Option<&str>,
    author: &CommitAuthor,
    expected_old_oid: &str,
) -> Result<String> {
    validate_ref_short_name(tag_name)?;
    let repo = open_gix(bare_dir)?;
    let target_oid = resolve_commit_oid(&repo, Some(target_rev))?
        .ok_or_else(|| VecoError::NotFound(format!("target revision not found: {target_rev}")))?;
    let full_ref = format!("refs/tags/{tag_name}");

    let ref_oid = if let Some(msg) = message {
        let mut cmd = Command::new("git");
        cmd.arg("--git-dir")
            .arg(bare_dir)
            .arg("mktag")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn()?;
        let now_ts = Utc::now().timestamp();
        let payload = format!(
            "object {target_oid}\ntype commit\ntag {tag_name}\ntagger {} <{}> {now_ts} +0000\n\n{msg}\n",
            author.name, author.email
        );
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(payload.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            return Err(VecoError::Git(format!(
                "git mktag failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    } else {
        target_oid.to_string()
    };

    update_ref_cas(bare_dir, &full_ref, &ref_oid, expected_old_oid)?;
    Ok(ref_oid)
}

/// Returns the object a tag ref points at, without peeling annotated tags.
fn tag_ref_oid(bare_dir: &Path, tag_name: &str) -> Result<String> {
    validate_ref_short_name(tag_name)?;
    let repo = open_gix(bare_dir)?;
    let reference = repo
        .try_find_reference(&format!("refs/tags/{tag_name}"))
        .map_err(|e| VecoError::Git(format!("ref lookup failed: {e}")))?
        .ok_or_else(|| VecoError::NotFound(format!("tag not found: {tag_name}")))?;
    Ok(reference.id().to_string())
}

/// Deletes an existing Git tag.
pub fn delete_tag(bare_dir: &Path, tag_name: &str) -> Result<()> {
    let full_ref = format!("refs/tags/{tag_name}");
    let old = tag_ref_oid(bare_dir, tag_name)?;
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(bare_dir)
        .arg("update-ref")
        .arg("-d")
        .arg(&full_ref)
        .arg(&old)
        .output()?;
    if !out.status.success() {
        return Err(VecoError::Conflict(format!(
            "failed to delete tag '{tag_name}': {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Releases (backed by annotated Git tags)
// -----------------------------------------------------------------------------

/// Lists releases derived from annotated Git tags.
pub fn list_releases(bare_dir: &Path) -> Result<Vec<ReleaseInfo>> {
    let tags = crate::git::read::list_tags(bare_dir)?;
    let mut releases = Vec::new();
    for t in tags {
        if !t.is_annotated {
            continue;
        }
        let mut lines = t.message.lines();
        let title = lines.next().unwrap_or(&t.name).trim().to_string();
        let body = lines.collect::<Vec<_>>().join("\n").trim().to_string();
        releases.push(ReleaseInfo {
            tag: t.name,
            title,
            body,
            target_commit_oid: t.target_commit_oid,
            author: t.tagger,
            created_at: t.timestamp,
            links: Vec::new(),
            draft: false,
            prerelease: false,
        });
    }
    Ok(releases)
}

/// Attaches matching `ReleaseAssetLink` metadata entries onto each `ReleaseInfo`.
pub fn hydrate_release_links(
    releases: &mut [ReleaseInfo],
    links: &[crate::store::ReleaseAssetLink],
) {
    for rel in releases {
        rel.links = links.iter().filter(|l| l.tag == rel.tag).cloned().collect();
    }
}

/// Attaches persisted `draft` / `prerelease` flags onto each `ReleaseInfo`.
pub fn hydrate_release_meta(
    releases: &mut [ReleaseInfo],
    meta: &std::collections::BTreeMap<String, crate::store::ReleaseMeta>,
) {
    for rel in releases {
        if let Some(m) = meta.get(&rel.tag) {
            rel.draft = m.draft;
            rel.prerelease = m.prerelease;
        }
    }
}

/// Validates an external release artifact or CI link URL (`http` or `https`, no credentials, max 2048 bytes).
pub fn validate_release_link_url(raw: &str) -> Result<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err(VecoError::InvalidInput(
            "link URL must be between 1 and 2048 characters".into(),
        ));
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| VecoError::InvalidInput(format!("invalid release link URL: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(VecoError::InvalidInput(
            "release link URL must use http or https".into(),
        ));
    }
    if parsed.host_str().is_none() {
        return Err(VecoError::InvalidInput("link URL missing host".into()));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(VecoError::InvalidInput(
            "link URL must not contain userinfo credentials".into(),
        ));
    }
    Ok(())
}

/// Creates a release as an annotated Git tag.
pub fn create_release(
    bare_dir: &Path,
    tag: &str,
    target_rev: &str,
    title: &str,
    body: &str,
    author: &CommitAuthor,
) -> Result<ReleaseInfo> {
    write_release(bare_dir, tag, target_rev, title, body, author, ZERO_OID)
}

fn write_release(
    bare_dir: &Path,
    tag: &str,
    target_rev: &str,
    title: &str,
    body: &str,
    author: &CommitAuthor,
    expected_old_oid: &str,
) -> Result<ReleaseInfo> {
    let msg = if body.trim().is_empty() {
        title.trim().to_string()
    } else {
        format!("{}\n\n{}", title.trim(), body.trim())
    };
    let msg = Some(msg.as_str());
    write_tag(bare_dir, tag, target_rev, msg, author, expected_old_oid)?;
    list_releases(bare_dir)?
        .into_iter()
        .find(|r| r.tag == tag)
        .ok_or_else(|| VecoError::Internal("created release tag not found".into()))
}

/// Updates an existing release's title/body by replacing its annotated tag atomically.
pub fn edit_release(
    bare_dir: &Path,
    tag: &str,
    title: &str,
    body: &str,
    author: &CommitAuthor,
) -> Result<ReleaseInfo> {
    let existing = list_releases(bare_dir)?
        .into_iter()
        .find(|r| r.tag == tag)
        .ok_or_else(|| VecoError::NotFound(format!("release not found: {tag}")))?;
    let old = tag_ref_oid(bare_dir, tag)?;
    let target = &existing.target_commit_oid;
    write_release(bare_dir, tag, target, title, body, author, &old)
}

/// Removes a release tag.
pub fn delete_release(bare_dir: &Path, tag: &str) -> Result<()> {
    delete_tag(bare_dir, tag)
}

// -----------------------------------------------------------------------------
// Wiki (backed by `<repo>.wiki.git`)
// -----------------------------------------------------------------------------

/// Lists markdown pages recursively in a bare wiki repository.
pub fn wiki_list(wiki_dir: &Path) -> Result<Vec<WikiPageInfo>> {
    if !wiki_dir.exists() {
        return Ok(Vec::new());
    }
    let mut pages = Vec::new();
    collect_wiki_pages(wiki_dir, None, 0, &mut pages)?;
    pages.sort_by(|a, b| a.slug.cmp(&b.slug));
    Ok(pages)
}

fn collect_wiki_pages(
    wiki_dir: &Path,
    subdir: Option<&str>,
    depth: usize,
    out: &mut Vec<WikiPageInfo>,
) -> Result<()> {
    if depth > 8 {
        return Ok(());
    }
    let entries = crate::git::read::list_tree(wiki_dir, None, subdir)?;
    for e in entries {
        if e.kind == "tree" {
            collect_wiki_pages(wiki_dir, Some(&e.path), depth + 1, out)?;
        } else if e.kind == "blob" && e.name.ends_with(".md") {
            let slug = e.path.strip_suffix(".md").unwrap_or(&e.path).to_string();
            out.push(WikiPageInfo {
                slug,
                path: e.path,
                oid: e.oid,
                size: e.size,
            });
        }
    }
    Ok(())
}

/// Reads a wiki page markdown body by slug.
pub fn wiki_get(wiki_dir: &Path, slug: &str) -> Result<String> {
    let file_name = normalize_wiki_filename(slug)?;
    let blob = read_blob(wiki_dir, None, &file_name)?;
    blob.text
        .ok_or_else(|| VecoError::InvalidInput("wiki page is binary".into()))
}

/// Saves a wiki page to the default branch of `<repo>.wiki.git`.
pub fn wiki_save(
    wiki_dir: &Path,
    branch: &str,
    slug: &str,
    content: &str,
    message: Option<&str>,
    author: &CommitAuthor,
) -> Result<TreeWriteResult> {
    let file_name = normalize_wiki_filename(slug)?;
    let msg = message
        .filter(|m| !m.trim().is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("wiki: update {slug}"));
    write_file_in_bare_repo(
        wiki_dir,
        &FileWriteRequest {
            branch: branch.to_string(),
            file_path: file_name,
            content: content.as_bytes().to_vec(),
            message: msg,
            author: author.clone(),
            expected_old_oid: None,
            mode: Some("100644".to_string()),
        },
    )
}

/// Deletes a wiki page from `<repo>.wiki.git`.
pub fn wiki_delete(
    wiki_dir: &Path,
    branch: &str,
    slug: &str,
    author: &CommitAuthor,
) -> Result<TreeWriteResult> {
    let file_name = normalize_wiki_filename(slug)?;
    delete_file_in_bare_repo(
        wiki_dir,
        branch,
        &file_name,
        &format!("wiki: delete {slug}"),
        author,
        None,
    )
}

fn normalize_wiki_filename(slug: &str) -> Result<String> {
    let trimmed = slug.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err(VecoError::InvalidPath(format!("invalid wiki slug: {slug}")));
    }
    let clean = trimmed.strip_suffix(".md").unwrap_or(trimmed);
    if clean.is_empty() || clean.ends_with('/') {
        return Err(VecoError::InvalidPath(format!("invalid wiki slug: {slug}")));
    }
    let parts: Vec<&str> = clean.split('/').collect();
    if parts.len() > 8 {
        return Err(VecoError::InvalidPath(format!(
            "wiki slug too deeply nested: {slug}"
        )));
    }
    for seg in &parts {
        if seg.is_empty() || *seg == "." || *seg == ".." || *seg == ".git" || seg.starts_with('.') {
            return Err(VecoError::InvalidPath(format!("invalid wiki slug: {slug}")));
        }
    }
    Ok(format!("{}.md", parts.join("/")))
}

// -----------------------------------------------------------------------------
// Low-level bare Git plumbing helpers
// -----------------------------------------------------------------------------

pub(crate) fn resolve_exact_ref(repo: &gix::Repository, full_ref: &str) -> Result<Option<String>> {
    match repo.try_find_reference(full_ref) {
        Ok(Some(mut r)) => {
            let commit = r
                .peel_to_commit()
                .map_err(|e| VecoError::Git(format!("failed to peel ref '{full_ref}': {e}")))?;
            Ok(Some(commit.id.to_string()))
        }
        Ok(None) => Ok(None),
        Err(e) => Err(VecoError::Git(format!("ref lookup failed: {e}"))),
    }
}

/// Walks existing tree along `parts`, rejecting symlinks and returning existing blob mode if any.
fn inspect_existing_path(
    repo: &gix::Repository,
    root_tree: Option<&gix::Tree<'_>>,
    parts: &[String],
) -> Result<Option<String>> {
    let Some(tree) = root_tree else {
        return Ok(None);
    };
    let mut current_tree = tree.clone();
    for (idx, seg) in parts.iter().enumerate() {
        let is_last = idx + 1 == parts.len();
        let entry = current_tree
            .iter()
            .filter_map(|e| e.ok())
            .find(|e| e.filename().to_str_lossy() == seg.as_str());

        let Some(entry) = entry else {
            return Ok(None);
        };

        match entry.mode().kind() {
            EntryKind::Link => {
                return Err(VecoError::InvalidInput(format!(
                    "symlink component '{seg}' is rejected for bare-tree writes"
                )));
            }
            EntryKind::Tree => {
                if is_last {
                    return Err(VecoError::InvalidInput(format!(
                        "target path '{seg}' is a directory, not a file"
                    )));
                }
                current_tree = repo
                    .find_tree(entry.oid())
                    .map_err(|e| VecoError::Git(e.to_string()))?;
            }
            EntryKind::Blob => {
                if !is_last {
                    return Err(VecoError::InvalidInput(format!(
                        "intermediate path '{seg}' is a file, not a directory"
                    )));
                }
                return Ok(Some("100644".to_string()));
            }
            EntryKind::BlobExecutable => {
                if !is_last {
                    return Err(VecoError::InvalidInput(format!(
                        "intermediate path '{seg}' is a file, not a directory"
                    )));
                }
                return Ok(Some("100755".to_string()));
            }
            EntryKind::Commit => {
                return Err(VecoError::InvalidInput(format!(
                    "submodule entry '{seg}' cannot be overwritten"
                )));
            }
        }
    }
    Ok(None)
}

/// Recursively rebuilds tree objects up to the root via `git mktree`.
fn rebuild_tree_with_change(
    bare_dir: &Path,
    repo: &gix::Repository,
    existing_tree: Option<&gix::Tree<'_>>,
    parts: &[String],
    leaf: Option<(&str, &str)>,
) -> Result<String> {
    let target_name = &parts[0];
    let mut entries: Vec<(String, String, String, String)> = Vec::new();
    let mut existing_child_tree: Option<gix::Tree<'_>> = None;

    if let Some(tree) = existing_tree {
        for item in tree.iter() {
            let entry = item.map_err(|e| VecoError::Git(e.to_string()))?;
            let name = entry.filename().to_str_lossy().into_owned();
            if name == *target_name {
                if parts.len() > 1 && entry.mode().kind() == EntryKind::Tree {
                    existing_child_tree = Some(
                        repo.find_tree(entry.oid())
                            .map_err(|e| VecoError::Git(e.to_string()))?,
                    );
                }
                continue;
            }
            let (mode, kind) = match entry.mode().kind() {
                EntryKind::Tree => ("040000", "tree"),
                EntryKind::Blob => ("100644", "blob"),
                EntryKind::BlobExecutable => ("100755", "blob"),
                EntryKind::Link => ("120000", "blob"),
                EntryKind::Commit => ("160000", "commit"),
            };
            entries.push((
                mode.to_string(),
                kind.to_string(),
                entry.oid().to_string(),
                name,
            ));
        }
    }

    if parts.len() == 1 {
        if let Some((mode, blob_oid)) = leaf {
            entries.push((
                mode.to_string(),
                "blob".to_string(),
                blob_oid.to_string(),
                target_name.clone(),
            ));
        }
    } else {
        let sub_oid = rebuild_tree_with_change(
            bare_dir,
            repo,
            existing_child_tree.as_ref(),
            &parts[1..],
            leaf,
        )?;
        // Omit empty subtrees when deleting the last file in a directory.
        let sub_tree = repo
            .find_tree(
                gix::ObjectId::from_hex(sub_oid.as_bytes())
                    .map_err(|e| VecoError::Git(e.to_string()))?,
            )
            .map_err(|e| VecoError::Git(e.to_string()))?;
        if sub_tree.iter().next().is_some() {
            entries.push((
                "040000".to_string(),
                "tree".to_string(),
                sub_oid,
                target_name.clone(),
            ));
        }
    }

    mktree(bare_dir, &entries)
}

fn hash_object_blob(bare_dir: &Path, content: &[u8]) -> Result<String> {
    let mut child = Command::new("git")
        .arg("--git-dir")
        .arg(bare_dir)
        .arg("hash-object")
        .arg("-w")
        .arg("--stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(content)?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(VecoError::Git(format!(
            "git hash-object failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn mktree(bare_dir: &Path, entries: &[(String, String, String, String)]) -> Result<String> {
    let mut child = Command::new("git")
        .arg("--git-dir")
        .arg(bare_dir)
        .arg("mktree")
        .arg("-z")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        for (mode, kind, oid, name) in entries {
            write!(stdin, "{mode} {kind} {oid}\t{name}\0")?;
        }
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(VecoError::Git(format!(
            "git mktree failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub(crate) fn commit_tree(
    bare_dir: &Path,
    tree_oid: &str,
    parents: &[&str],
    message: &str,
    author: &CommitAuthor,
) -> Result<String> {
    let mut cmd = Command::new("git");
    cmd.arg("--git-dir")
        .arg(bare_dir)
        .arg("commit-tree")
        .arg(tree_oid)
        .env("GIT_AUTHOR_NAME", &author.name)
        .env("GIT_AUTHOR_EMAIL", &author.email)
        .env("GIT_COMMITTER_NAME", &author.name)
        .env("GIT_COMMITTER_EMAIL", &author.email)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for p in parents {
        cmd.arg("-p").arg(p);
    }
    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(message.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(VecoError::Git(format!(
            "git commit-tree failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub(crate) fn update_ref_cas(
    bare_dir: &Path,
    full_ref: &str,
    new_oid: &str,
    expected_old_oid: &str,
) -> Result<()> {
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(bare_dir)
        .arg("update-ref")
        .arg(full_ref)
        .arg(new_oid)
        .arg(expected_old_oid)
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(VecoError::Conflict(format!(
            "CAS update-ref failed for '{full_ref}': {}",
            stderr.trim()
        )));
    }
    Ok(())
}
