//! Issue and patch tracking API: labels, milestones, conversation moderation, CI runs, and search.

use std::collections::BTreeMap;
use std::path::Path;

use axum::extract::{Extension, Query, State};
use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::acl::{AclEngine, AuthzRequest, BranchRequirements, Policy};
use crate::auth::Principal;
use crate::error::{Result, VecoError};
use crate::git::merge::{MergeRequest, MergeStrategy, merge_branches, prepare_merge};
use crate::git::write::{CommitAuthor, update_ref_cas};
use crate::http::api_veco::{
    authorize, publish_api_cob, publish_api_push, str_field, str_vec_field,
};
use crate::http::{ApiError, AppState, PeerIp, ViaUnixSocket, extract_principal_with_peer};
use crate::integrations::CastIntegration;
use crate::path::RepoPath;
use crate::radicle::{CobComment, CobStore, IssueState, Patch, PatchState};
use crate::store::{LabelRecord, MilestoneRecord, RepoRecord};

const DEFAULT_LABEL_COLOR: &str = "ededed";
const MAX_SEARCH_RESULTS: usize = 500;

/// Builds the cross-repository issue and patch search routes.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/veco/search/issues", get(search_issues))
        .route("/api/v1/veco/search/patches", get(search_patches))
}

/// Authenticated request scope shared by all repository tracker operations.
pub(super) struct Scope<'a> {
    pub state: &'a AppState,
    pub principal: &'a Principal,
    pub rp: &'a RepoPath,
    pub bare: &'a Path,
}

impl Scope<'_> {
    fn allow(&self, action: &str) -> Result<()> {
        authorize(self.state, self.principal, action, self.rp, None).map(|_| ())
    }

    fn record(&self) -> Result<RepoRecord> {
        self.state
            .store
            .get_repo_by_path(self.rp)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {}", self.rp)))
    }

    fn actor(&self) -> &str {
        self.principal.username().unwrap_or("anonymous")
    }

    fn author(&self) -> CommitAuthor {
        let actor = self.actor();
        CommitAuthor {
            name: actor.to_string(),
            email: format!("{actor}@{}", self.state.config.domain),
        }
    }

    fn publish(&self, kind: &str, id: &str, action: &str) {
        publish_api_cob(self.state, self.rp, kind, id, action, self.actor());
    }

    /// Rejects comments on a locked conversation unless the caller can write to the repository.
    pub fn check_unlocked(&self, locked: bool) -> Result<()> {
        if locked && self.allow("repo:write").is_err() {
            return Err(VecoError::Locked("conversation is locked".into()));
        }
        Ok(())
    }

    fn check_comment_owner(&self, comments: &[CobComment], id: &str) -> Result<()> {
        let comment = crate::radicle::cob::find_comment(comments, id)?;
        if comment.author.eq_ignore_ascii_case(self.actor()) {
            return Ok(());
        }
        self.allow("repo:write")
    }

    /// Resolves the `milestone` field, where `null` or an empty string clears it.
    fn milestone_field(&self, body: &Value) -> Result<Option<String>> {
        let Some(title) = body
            .get("milestone")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|t| !t.is_empty())
        else {
            return Ok(None);
        };
        self.record()?
            .milestones
            .into_iter()
            .find(|m| m.title.eq_ignore_ascii_case(title))
            .map(|m| Some(m.title))
            .ok_or_else(|| VecoError::NotFound(format!("milestone not found: {title}")))
    }

    /// Validates a milestone named in a create request before anything is written.
    pub fn new_item_milestone(&self, body: &Value) -> Result<Option<String>> {
        self.milestone_field(body)
    }
}

// -----------------------------------------------------------------------------
// Repository operations
// -----------------------------------------------------------------------------

/// Handles tracker `GET /repo/{path}/-/{op}` operations.
pub(super) async fn repo_get(
    scope: &Scope<'_>,
    op: &str,
    id: Option<&str>,
    branch: Option<&str>,
    status: Option<&str>,
    limit: Option<usize>,
) -> Result<Value> {
    let cfg = &scope.state.config;
    match op {
        "labels" => list_labels(scope),
        "milestones" => list_milestones(scope),
        "ci/runs" => match id {
            Some(id) => Ok(json!(CastIntegration::get_run(cfg, scope.rp, id).await?)),
            None => {
                let limit = limit.unwrap_or(20).clamp(1, MAX_SEARCH_RESULTS);
                let runs = CastIntegration::list_runs(cfg, scope.rp, branch, status, limit).await?;
                Ok(json!(runs))
            }
        },
        other => Err(VecoError::NotFound(format!(
            "unknown repo operation: {other}"
        ))),
    }
}

/// Handles tracker `POST /repo/{path}/-/{op}` operations.
pub(super) async fn repo_post(scope: &Scope<'_>, op: &str, body: &Value) -> Result<Value> {
    match op {
        "labels" => save_label(scope, body),
        "milestones" => save_milestone(scope, body),
        "ci/runs/cancel" => {
            scope.allow("repo:write")?;
            let id = str_field(body, "id")?;
            CastIntegration::cancel_run(&scope.state.config, scope.rp, &id).await?;
            Ok(json!({ "id": id, "status": "cancelled" }))
        }
        _ => match op.split_once('/') {
            Some(("issues", action)) => issue_post(scope, action, body),
            Some(("patches", action)) => patch_post(scope, action, body),
            _ => Err(VecoError::NotFound(format!("unknown POST repo op: {op}"))),
        },
    }
}

/// Handles tracker `DELETE /repo/{path}/-/{op}` operations.
pub(super) fn repo_delete(scope: &Scope<'_>, op: &str, name: Option<&str>) -> Result<Value> {
    let name = name
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .ok_or_else(|| VecoError::InvalidInput("missing ?name=".into()));
    match op {
        "labels" => {
            let name = name?;
            scope.allow("repo:write")?;
            retag(scope, name, None)?;
            let mut found = false;
            scope.state.store.update_repo(scope.record()?.uuid, |r| {
                let before = r.labels.len();
                r.labels.retain(|l| !l.name.eq_ignore_ascii_case(name));
                found = r.labels.len() != before;
                Ok(())
            })?;
            Ok(json!({ "name": name, "deleted": true, "registered": found }))
        }
        "milestones" => {
            let name = name?;
            scope.allow("repo:write")?;
            let title = find_milestone(&scope.record()?, name)?.title;
            move_milestone(scope, &title, None)?;
            scope.state.store.update_repo(scope.record()?.uuid, |r| {
                r.milestones.retain(|m| m.title != title);
                Ok(())
            })?;
            Ok(json!({ "title": title, "deleted": true }))
        }
        other => Err(VecoError::NotFound(format!(
            "unknown DELETE repo op: {other}"
        ))),
    }
}

fn issue_post(scope: &Scope<'_>, action: &str, body: &Value) -> Result<Value> {
    let bare = scope.bare;
    let author = scope.author();
    let id = str_field(body, "id")?;
    let flag = |key: &str| body.get(key).and_then(Value::as_bool).unwrap_or(true);
    let issue = match action {
        "milestone" => {
            scope.allow("issue:write")?;
            let milestone = scope.milestone_field(body)?;
            CobStore::set_issue_milestone(bare, &id, milestone, &author)?
        }
        "pin" => {
            scope.allow("repo:write")?;
            CobStore::set_issue_pinned(bare, &id, flag("pinned"), &author)?
        }
        "lock" => {
            scope.allow("repo:write")?;
            CobStore::set_issue_locked(bare, &id, flag("locked"), &author)?
        }
        "comment/edit" => {
            scope.allow("issue:write")?;
            let comment = str_field(body, "comment_id")?;
            let issue = CobStore::get_issue(bare, &id)?;
            scope.check_comment_owner(&issue.comments, &comment)?;
            let text = body.get("body").and_then(Value::as_str).map(Into::into);
            CobStore::edit_issue_comment(bare, &issue.id, &comment, text, &author)?
        }
        "delete" => {
            scope.allow("repo:admin")?;
            CobStore::delete_issue(bare, &id, &author)?
        }
        "transfer" => return transfer_issue(scope, &id, &str_field(body, "dst")?),
        other => {
            return Err(VecoError::NotFound(format!(
                "unknown POST repo op: issues/{other}"
            )));
        }
    };
    scope.publish("issue", &issue.id, action);
    Ok(serde_json::to_value(issue)?)
}

fn patch_post(scope: &Scope<'_>, action: &str, body: &Value) -> Result<Value> {
    let bare = scope.bare;
    let author = scope.author();
    let id = str_field(body, "id")?;
    let text = |key: &str| {
        body.get(key)
            .and_then(Value::as_str)
            .map(ToString::to_string)
    };
    let patch = match action {
        "edit" => {
            scope.allow("patch:write")?;
            let (title, desc, base) = (text("title"), text("body"), text("base"));
            CobStore::edit_patch(bare, &id, title, desc, base, &author)?
        }
        "label" => {
            scope.allow("patch:write")?;
            let (add, remove) = (str_vec_field(body, "add"), str_vec_field(body, "remove"));
            CobStore::label_patch(bare, &id, add, remove, &author)?
        }
        "milestone" => {
            scope.allow("patch:write")?;
            let milestone = scope.milestone_field(body)?;
            CobStore::set_patch_milestone(bare, &id, milestone, &author)?
        }
        "lock" => {
            scope.allow("repo:write")?;
            let locked = body.get("locked").and_then(Value::as_bool).unwrap_or(true);
            CobStore::set_patch_locked(bare, &id, locked, &author)?
        }
        "comment/edit" => {
            scope.allow("patch:write")?;
            let comment = str_field(body, "comment_id")?;
            let patch = CobStore::get_patch(bare, &id)?;
            scope.check_comment_owner(&patch.comments, &comment)?;
            CobStore::edit_patch_comment(bare, &patch.id, &comment, text("body"), &author)?
        }
        "update-branch" => {
            let rebase = body.get("rebase").and_then(Value::as_bool) == Some(true);
            update_patch_branch(scope, &id, rebase)?
        }
        other => {
            return Err(VecoError::NotFound(format!(
                "unknown POST repo op: patches/{other}"
            )));
        }
    };
    scope.publish("patch", &patch.id, action);
    Ok(serde_json::to_value(patch)?)
}

/// Recreates an issue in another repository, then closes the original with a pointer to it.
fn transfer_issue(scope: &Scope<'_>, id: &str, dst: &str) -> Result<Value> {
    scope.allow("repo:write")?;
    let dst = RepoPath::parse(dst)?;
    if dst == *scope.rp {
        return Err(VecoError::InvalidInput(
            "destination is the same repository".into(),
        ));
    }
    let target_bare = dst.bare_disk_path(&scope.state.config.repos_dir);
    let target = Scope {
        state: scope.state,
        principal: scope.principal,
        rp: &dst,
        bare: &target_bare,
    };
    target.allow("issue:write")?;
    let target_rec = target.record()?;
    let source_rec = scope.record()?;
    if source_rec.private && !target_rec.private {
        return Err(VecoError::Forbidden(
            "cannot transfer an issue from a private to a public repository".into(),
        ));
    }

    let issue = CobStore::get_issue(scope.bare, id)?;
    let as_user = |name: &str| CommitAuthor {
        name: name.to_string(),
        email: format!("{name}@{}", scope.state.config.domain),
    };
    let mut moved = CobStore::create_issue(
        &target_bare,
        &issue.title,
        &issue.description,
        issue.labels,
        issue.assignees,
        &as_user(&issue.author),
    )?;
    for comment in &issue.comments {
        let by = as_user(&comment.author);
        moved = CobStore::comment_issue(&target_bare, &moved.id, &comment.body, None, &by)?;
    }

    let author = scope.author();
    let note = format!("Transferred to {dst}#{}", moved.number);
    CobStore::comment_issue(scope.bare, &issue.id, &note, None, &author)?;
    CobStore::close_issue(scope.bare, &issue.id, Some("transferred".into()), &author)?;
    scope.publish("issue", &issue.id, "transfer");
    target.publish("issue", &moved.id, "create");
    Ok(json!({ "repo_path": dst.canonical(), "issue": moved }))
}

/// Brings a patch head branch up to date with its base by merging or rebasing.
fn update_patch_branch(scope: &Scope<'_>, id: &str, rebase: bool) -> Result<Patch> {
    scope.allow("patch:write")?;
    let patch = CobStore::get_patch(scope.bare, id)?;
    if matches!(patch.state, PatchState::Merged | PatchState::Archived) {
        return Err(VecoError::Conflict(
            "cannot update a merged or archived patch".into(),
        ));
    }
    if patch.head_repo_uuid.is_some() {
        return Err(VecoError::Conflict(
            "cross-fork patches must be updated in their source fork repository".into(),
        ));
    }
    let head_ref = format!("refs/heads/{}", patch.head_branch);
    let dec = authorize(
        scope.state,
        scope.principal,
        if rebase { "ref:force-push" } else { "ref:push" },
        scope.rp,
        Some(&head_ref),
    )?;
    let req = &dec.requirements;
    if req.require_approvals > 0
        || req.require_ci
        || req.require_signed_commits
        || req.require_codeowners
    {
        return Err(VecoError::Forbidden(
            "cannot edit protected branch directly".into(),
        ));
    }
    if is_ancestor(scope.bare, &patch.base_branch, &patch.head_oid)? {
        return Ok(patch);
    }

    let author = scope.author();
    let merge = |onto: &str, head: &str, strategy| MergeRequest {
        base_branch: onto.to_string(),
        head_rev: head.to_string(),
        strategy,
        message: format!(
            "Merge branch '{}' into {}",
            patch.base_branch, patch.head_branch
        ),
        author: author.clone(),
        expected_base_oid: (strategy == MergeStrategy::Merge).then(|| patch.head_oid.clone()),
        requirements: BranchRequirements::default(),
        approvals: 0,
        ci_statuses: Vec::new(),
        signature_store: Some(scope.state.store.clone()),
    };
    let new_head = if rebase {
        let req = merge(&patch.base_branch, &patch.head_oid, MergeStrategy::Rebase);
        let (_, res) = prepare_merge(scope.bare, &req)?;
        update_ref_cas(scope.bare, &head_ref, &res.commit_oid, &patch.head_oid)?;
        res.commit_oid
    } else {
        let base_ref = format!("refs/heads/{}", patch.base_branch);
        let req = merge(&patch.head_branch, &base_ref, MergeStrategy::Merge);
        merge_branches(scope.bare, &req)?.commit_oid
    };
    let desc = format!("updated from {}", patch.base_branch);
    let updated = CobStore::add_patch_revision(scope.bare, &patch.id, &new_head, &desc, &author)?;
    publish_api_push(scope.state, scope.rp, scope.actor(), &head_ref, &new_head);
    Ok(updated)
}

fn is_ancestor(bare: &Path, base_branch: &str, head: &str) -> Result<bool> {
    let out = std::process::Command::new("git")
        .arg("--git-dir")
        .arg(bare)
        .args(["merge-base", "--is-ancestor"])
        .arg(format!("refs/heads/{base_branch}"))
        .arg(head)
        .output()?;
    match out.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(VecoError::Git(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        )),
    }
}

// -----------------------------------------------------------------------------
// Labels
// -----------------------------------------------------------------------------

fn list_labels(scope: &Scope<'_>) -> Result<Value> {
    let mut used: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for issue in CobStore::list_issues(scope.bare, Some(IssueState::Open))? {
        for label in issue.labels {
            used.entry(label).or_default().0 += 1;
        }
    }
    for patch in CobStore::list_patches(scope.bare, None)? {
        if matches!(patch.state, PatchState::Open | PatchState::Draft) {
            for label in patch.labels {
                used.entry(label).or_default().1 += 1;
            }
        }
    }
    let mut labels = scope.record()?.labels;
    for name in used.keys() {
        if !labels.iter().any(|l| l.name.eq_ignore_ascii_case(name)) {
            labels.push(LabelRecord {
                name: name.clone(),
                color: DEFAULT_LABEL_COLOR.into(),
                description: String::new(),
            });
        }
    }
    labels.sort_by_key(|l| l.name.to_ascii_lowercase());
    Ok(labels
        .into_iter()
        .map(|l| {
            let (issues, patches) = used.get(&l.name).copied().unwrap_or_default();
            json!({
                "name": l.name,
                "color": l.color,
                "description": l.description,
                "open_issues": issues,
                "open_patches": patches,
            })
        })
        .collect())
}

fn save_label(scope: &Scope<'_>, body: &Value) -> Result<Value> {
    scope.allow("repo:write")?;
    let clean = |raw: String| -> Result<String> {
        let name = raw.trim().to_string();
        if name.is_empty() || name.len() > 64 || name.contains([',', '\n']) {
            return Err(VecoError::InvalidInput(format!(
                "invalid label name: {name}"
            )));
        }
        Ok(name)
    };
    let name = clean(str_field(body, "name")?)?;
    let text = |key: &str| body.get(key).and_then(Value::as_str);
    let renamed = text("new_name").map(|n| clean(n.into())).transpose()?;
    let color = text("color").map(parse_color).transpose()?;

    let rec = scope.record()?;
    let existing = rec
        .labels
        .iter()
        .find(|l| l.name.eq_ignore_ascii_case(&name));
    if let Some(new) = &renamed
        && !new.eq_ignore_ascii_case(&name)
        && rec.labels.iter().any(|l| l.name.eq_ignore_ascii_case(new))
    {
        return Err(VecoError::Conflict(format!("label already exists: {new}")));
    }
    check_mode(body, "label", &name, existing.is_some(), || {
        let labels = list_labels(scope)?;
        let mut names = labels.as_array().into_iter().flatten();
        Ok(names.any(|l| {
            l["name"]
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(&name))
        }))
    })?;
    let old = existing.map_or(name.clone(), |l| l.name.clone());
    let label = LabelRecord {
        name: renamed.unwrap_or_else(|| old.clone()),
        color: color
            .or_else(|| existing.map(|l| l.color.clone()))
            .unwrap_or_else(|| DEFAULT_LABEL_COLOR.into()),
        description: text("description")
            .map(Into::into)
            .or_else(|| existing.map(|l| l.description.clone()))
            .unwrap_or_default(),
    };
    scope.state.store.update_repo(rec.uuid, |r| {
        r.labels.retain(|l| !l.name.eq_ignore_ascii_case(&old));
        r.labels.push(label.clone());
        Ok(())
    })?;
    if label.name != old {
        retag(scope, &old, Some(&label.name))?;
    }
    Ok(serde_json::to_value(label)?)
}

/// Enforces the optional `mode` field: `create` rejects existing items, `edit` requires one.
fn check_mode<F>(body: &Value, kind: &str, name: &str, exists: bool, in_use: F) -> Result<()>
where
    F: FnOnce() -> Result<bool>,
{
    match body.get("mode").and_then(Value::as_str) {
        Some("create") if exists => Err(VecoError::Conflict(format!(
            "{kind} already exists: {name}"
        ))),
        Some("edit") if !exists && !in_use()? => {
            Err(VecoError::NotFound(format!("{kind} not found: {name}")))
        }
        _ => Ok(()),
    }
}

fn parse_color(raw: &str) -> Result<String> {
    let hex = raw.trim().trim_start_matches('#').to_ascii_lowercase();
    if hex.len() == 6 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(hex)
    } else {
        Err(VecoError::InvalidInput(format!(
            "invalid label color '{raw}' (expected six hex digits)"
        )))
    }
}

/// Renames or removes a label on every issue and patch that carries it.
fn retag(scope: &Scope<'_>, old: &str, new: Option<&str>) -> Result<()> {
    let author = scope.author();
    let add = || new.map(ToString::to_string).into_iter().collect::<Vec<_>>();
    let matching = |labels: &[String]| -> Vec<String> {
        let hits = labels.iter().filter(|l| l.eq_ignore_ascii_case(old));
        hits.cloned().collect()
    };
    for issue in CobStore::list_issues(scope.bare, None)? {
        let hits = matching(&issue.labels);
        if !hits.is_empty() {
            CobStore::label_issue(scope.bare, &issue.id, add(), hits, &author)?;
        }
    }
    for patch in CobStore::list_patches(scope.bare, None)? {
        let hits = matching(&patch.labels);
        if !hits.is_empty() {
            CobStore::label_patch(scope.bare, &patch.id, add(), hits, &author)?;
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Milestones
// -----------------------------------------------------------------------------

fn find_milestone(rec: &RepoRecord, title: &str) -> Result<MilestoneRecord> {
    rec.milestones
        .iter()
        .find(|m| m.title.eq_ignore_ascii_case(title.trim()))
        .cloned()
        .ok_or_else(|| VecoError::NotFound(format!("milestone not found: {title}")))
}

fn list_milestones(scope: &Scope<'_>) -> Result<Value> {
    let mut counts: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut tally = |milestone: Option<String>, open: bool| {
        if let Some(title) = milestone {
            let entry = counts.entry(title).or_default();
            if open { entry.0 += 1 } else { entry.1 += 1 }
        }
    };
    for issue in CobStore::list_issues(scope.bare, None)? {
        tally(issue.milestone, issue.state == IssueState::Open);
    }
    for patch in CobStore::list_patches(scope.bare, None)? {
        let open = matches!(patch.state, PatchState::Open | PatchState::Draft);
        tally(patch.milestone, open);
    }
    let mut milestones = scope.record()?.milestones;
    milestones.sort_by_key(|m| (m.closed, m.due_on.is_none(), m.due_on, m.title.clone()));
    Ok(milestones
        .into_iter()
        .map(|m| {
            let (open, closed) = counts.get(&m.title).copied().unwrap_or_default();
            json!({
                "title": m.title,
                "description": m.description,
                "state": if m.closed { "closed" } else { "open" },
                "due_on": m.due_on,
                "open_items": open,
                "closed_items": closed,
                "created_at": m.created_at,
            })
        })
        .collect())
}

fn save_milestone(scope: &Scope<'_>, body: &Value) -> Result<Value> {
    scope.allow("repo:write")?;
    let title = str_field(body, "title")?.trim().to_string();
    let text = |key: &str| body.get(key).and_then(Value::as_str).map(str::trim);
    let rec = scope.record()?;
    let existing = find_milestone(&rec, &title).ok();
    let old = existing.as_ref().map(|m| m.title.clone());
    check_mode(body, "milestone", &title, existing.is_some(), || Ok(false))?;

    let mut next = existing.unwrap_or(MilestoneRecord {
        title,
        description: String::new(),
        due_on: None,
        closed: false,
        created_at: chrono::Utc::now(),
    });
    if let Some(new) = text("new_title") {
        next.title = new.to_string();
    }
    if next.title.is_empty() {
        return Err(VecoError::InvalidInput(
            "milestone title must not be empty".into(),
        ));
    }
    let taken = rec
        .milestones
        .iter()
        .any(|m| m.title.eq_ignore_ascii_case(&next.title) && Some(&m.title) != old.as_ref());
    if taken {
        return Err(VecoError::Conflict(format!(
            "milestone already exists: {}",
            next.title
        )));
    }
    if let Some(desc) = text("description") {
        next.description = desc.to_string();
    }
    match text("due_on") {
        Some("") => next.due_on = None,
        Some(raw) => {
            let date = raw.parse().map_err(|_| {
                VecoError::InvalidInput(format!("invalid due date '{raw}' (expected YYYY-MM-DD)"))
            })?;
            next.due_on = Some(date);
        }
        None => {}
    }
    match text("state") {
        Some("open") => next.closed = false,
        Some("closed") => next.closed = true,
        Some(other) => {
            return Err(VecoError::InvalidInput(format!(
                "invalid milestone state: {other}"
            )));
        }
        None => {}
    }

    scope.state.store.update_repo(rec.uuid, |r| {
        r.milestones
            .retain(|m| Some(&m.title) != old.as_ref() && m.title != next.title);
        r.milestones.push(next.clone());
        Ok(())
    })?;
    if let Some(old) = old
        && old != next.title
    {
        move_milestone(scope, &old, Some(&next.title))?;
    }
    Ok(serde_json::to_value(next)?)
}

/// Moves every issue and patch from one milestone to another, or out of it.
fn move_milestone(scope: &Scope<'_>, old: &str, new: Option<&str>) -> Result<()> {
    let author = scope.author();
    let next = || new.map(ToString::to_string);
    for issue in CobStore::list_issues(scope.bare, None)? {
        if issue.milestone.as_deref() == Some(old) {
            CobStore::set_issue_milestone(scope.bare, &issue.id, next(), &author)?;
        }
    }
    for patch in CobStore::list_patches(scope.bare, None)? {
        if patch.milestone.as_deref() == Some(old) {
            CobStore::set_patch_milestone(scope.bare, &patch.id, next(), &author)?;
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Cross-repository search
// -----------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct TrackerQuery {
    #[serde(default)]
    q: String,
    repo: Option<String>,
    state: Option<String>,
    author: Option<String>,
    assignee: Option<String>,
    reviewer: Option<String>,
    label: Option<String>,
    milestone: Option<String>,
    limit: Option<usize>,
}

impl TrackerQuery {
    /// Matches a serialized issue or patch against every given filter.
    fn matches(&self, item: &Value) -> bool {
        let text = |key: &str| item[key].as_str().unwrap_or_default();
        let is = |want: &Option<String>, have: &str| {
            want.as_deref().is_none_or(|w| w.eq_ignore_ascii_case(have))
        };
        let has = |want: &str, key: &str| {
            item[key].as_array().is_some_and(|values| {
                let mut values = values.iter().filter_map(Value::as_str);
                values.any(|v| v.eq_ignore_ascii_case(want))
            })
        };
        let labels = self.label.as_deref().unwrap_or_default();
        let mut labels = labels.split(',').map(str::trim).filter(|l| !l.is_empty());
        let haystack = format!("{}\n{}", text("title"), text("description")).to_lowercase();
        let query = self.q.to_lowercase();
        let state = match self.state.as_deref() {
            Some("all") => true,
            Some("closed") => matches!(text("state"), "closed" | "archived" | "merged"),
            Some(want) => want.eq_ignore_ascii_case(text("state")),
            None => matches!(text("state"), "open" | "draft"),
        };
        state
            && is(&self.author, text("author"))
            && is(&self.milestone, text("milestone"))
            && self.assignee.as_deref().is_none_or(|a| has(a, "assignees"))
            && self
                .reviewer
                .as_deref()
                .is_none_or(|r| has(r, "requested_reviewers"))
            && labels.all(|l| has(l, "labels"))
            && query.split_whitespace().all(|word| haystack.contains(word))
    }
}

async fn search_issues(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Query(query): Query<TrackerQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let load = |bare: &Path| Ok(serde_json::to_value(CobStore::list_issues(bare, None)?)?);
    Ok(Json(search_tracker(state, principal, query, load).await?))
}

async fn search_patches(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Query(query): Query<TrackerQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let load = |bare: &Path| Ok(serde_json::to_value(CobStore::list_patches(bare, None)?)?);
    Ok(Json(search_tracker(state, principal, query, load).await?))
}

async fn search_tracker<F>(
    state: AppState,
    principal: Principal,
    query: TrackerQuery,
    load: F,
) -> Result<Value>
where
    F: Fn(&Path) -> Result<Value> + Send + 'static,
{
    let task = move || -> Result<Value> {
        let policy = Policy::load_or_default(&state.config.policy_path())?;
        let acl = AclEngine::new(policy, state.store.clone());
        let mut hits: Vec<Value> = Vec::new();
        for rec in state.store.list_repos()? {
            let in_scope = query.repo.as_deref().is_none_or(|prefix| {
                let prefix = prefix.trim_matches('/');
                rec.path == prefix || rec.path.starts_with(&format!("{prefix}/"))
            });
            let Ok(rp) = RepoPath::parse(&rec.path) else {
                continue;
            };
            if !in_scope {
                continue;
            }
            let request = AuthzRequest {
                principal: principal.clone(),
                action: "repo:read".into(),
                path: rp.clone(),
                ref_name: None,
                repo: Some(rec.clone()),
            };
            let bare = rp.bare_disk_path(&state.config.repos_dir);
            if !acl.evaluate(&request)?.allowed || !bare.exists() {
                continue;
            }
            let Value::Array(items) = load(&bare)? else {
                continue;
            };
            for mut item in items.into_iter().filter(|i| query.matches(i)) {
                if let Some(map) = item.as_object_mut() {
                    let comments = map.remove("comments");
                    let count = comments.and_then(|c| c.as_array().map(Vec::len));
                    map.remove("revisions");
                    map.insert("comment_count".into(), json!(count.unwrap_or(0)));
                    map.insert("repo_path".into(), json!(rec.path));
                }
                hits.push(item);
            }
        }
        hits.sort_by(|a, b| b["updated_at"].as_str().cmp(&a["updated_at"].as_str()));
        hits.truncate(query.limit.unwrap_or(50).clamp(1, MAX_SEARCH_RESULTS));
        Ok(Value::Array(hits))
    };
    tokio::task::spawn_blocking(task)
        .await
        .map_err(|e| VecoError::Internal(format!("search task failed: {e}")))?
}
