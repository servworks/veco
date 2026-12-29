//! Remote issue and patch workflows, including the steps that touch the local checkout.

use std::time::Duration;

use serde_json::{Value, json};

use crate::cli::client::{RemoteClient, url_encode};
use crate::cli::filter::csv;
use crate::cli::input::{self, BodyArgs};
use crate::cli::radicle::{
    CommentTargetArgs, IssueAction, IssueMetaArgs, PatchAction, PatchCreateArgs, PatchMetaArgs,
    PatchQueueAction, PatchStackAction,
};
use crate::cli::workdir;
use crate::error::{Result, VecoError};

/// Builds a repository operation path.
pub(crate) fn op(repo: &str, name: &str) -> String {
    format!("/api/v1/veco/repo/{repo}/-/{name}")
}

/// Returns the authenticated username.
pub(crate) async fn whoami(client: &RemoteClient) -> Result<String> {
    let me = client.get_json("/api/v1/auth/whoami").await?;
    text(&me, "sub")
        .map(ToString::to_string)
        .ok_or_else(|| VecoError::Unauthorized("not logged in; run `veco auth login`".into()))
}

/// Reads a string field of a JSON object.
pub(crate) fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn field(value: &Value, key: &str) -> String {
    text(value, key).unwrap_or_default().to_string()
}

/// Splits a user list, resolving `@me` to the authenticated user.
async fn users(client: &RemoteClient, raw: &Option<String>) -> Result<Vec<String>> {
    let mut list = csv(raw.as_deref());
    if list.iter().any(|u| u == "@me") {
        let me = whoami(client).await?;
        for user in list.iter_mut().filter(|u| *u == "@me") {
            *user = me.clone();
        }
    }
    Ok(list)
}

async fn get_item(client: &RemoteClient, repo: &str, kind: &str, id: &str) -> Result<Value> {
    let path = format!("{}?id={}", op(repo, kind), url_encode(id));
    client.get_json(&path).await
}

async fn default_branch(client: &RemoteClient, repo: &str) -> Result<String> {
    Ok(field(&client.repo_info(repo).await?, "default_branch"))
}

/// Prompts for a missing title.
fn title_or_prompt(title: &Option<String>, suggestion: &str) -> Result<String> {
    match title {
        Some(title) => Ok(title.clone()),
        None if input::can_prompt() => input::prompt("Title", suggestion),
        None => Err(VecoError::InvalidInput("--title is required".into())),
    }
}

/// Resolves a new item's body, offering an editor when the title was prompted for.
fn body_or_prompt(body: &BodyArgs, prompted: bool, suggestion: &str) -> Result<String> {
    if let Some(text) = body.resolve(suggestion)? {
        return Ok(text);
    }
    if prompted && input::prompt("Body: (e) to open an editor, enter to skip", "")? == "e" {
        return input::edit_text(suggestion);
    }
    Ok(suggestion.to_string())
}

/// Adds, edits, or deletes a comment on an issue or patch.
async fn comment(
    client: &RemoteClient,
    kind: &str,
    repo: &str,
    id: &str,
    text_arg: &Option<String>,
    body: &BodyArgs,
    target: &CommentTargetArgs,
) -> Result<Value> {
    let Some(wanted) = target.edit.as_ref().or(target.delete.as_ref()) else {
        let body = body.require(text_arg.as_deref())?;
        let payload = json!({ "id": id, "body": body });
        return client
            .post_json(&op(repo, &format!("{kind}/comment")), &payload)
            .await;
    };
    let item = get_item(client, repo, kind, id).await?;
    let comments = item["comments"].as_array().cloned().unwrap_or_default();
    let found = if wanted == "last" {
        let me = whoami(client).await?;
        let mut mine = comments.iter().rev();
        mine.find(|c| field(c, "author").eq_ignore_ascii_case(&me))
    } else {
        comments
            .iter()
            .find(|c| field(c, "id").starts_with(wanted.as_str()))
    };
    let current = found.ok_or_else(|| VecoError::NotFound(format!("comment: {wanted}")))?;
    let comment_id = if wanted == "last" {
        field(current, "id")
    } else {
        wanted.clone()
    };
    let new_body = match (&target.delete, text_arg) {
        (Some(_), _) => None,
        (None, Some(text)) => Some(text.clone()),
        (None, None) => match body.resolve(&field(current, "body"))? {
            Some(text) => Some(text),
            None => Some(input::edit_text(&field(current, "body"))?),
        },
    };
    let payload = json!({ "id": id, "comment_id": comment_id, "body": new_body });
    let path = op(repo, &format!("{kind}/comment/edit"));
    client.post_json(&path, &payload).await
}

async fn quick_comment(
    client: &RemoteClient,
    kind: &str,
    repo: &str,
    id: &str,
    body: &Option<String>,
) -> Result<()> {
    if let Some(body) = body {
        let payload = json!({ "id": id, "body": body });
        client
            .post_json(&op(repo, &format!("{kind}/comment")), &payload)
            .await?;
    }
    Ok(())
}

/// Milestone change requested by set and clear options.
fn milestone_change(set: &Option<String>, clear: bool) -> Option<Value> {
    match set {
        Some(title) => Some(json!(title)),
        None => clear.then_some(Value::Null),
    }
}

/// Resolves a pair of opposite switches.
fn switch(on: bool, off: bool) -> Option<bool> {
    (on || off).then_some(on)
}

/// Runs edit steps in order and returns the last response.
async fn apply(client: &RemoteClient, repo: &str, steps: Vec<(&str, Value)>) -> Result<Value> {
    let mut last = Err(VecoError::InvalidInput("nothing to change".into()));
    for (name, payload) in steps {
        last = Ok(client.post_json(&op(repo, name), &payload).await?);
    }
    last
}

// -----------------------------------------------------------------------------
// Issues
// -----------------------------------------------------------------------------

/// Executes `veco issue ...` against the server.
pub async fn issue(client: &RemoteClient, action: &IssueAction) -> Result<Value> {
    let state = |repo: &str| op(repo, "issues/state");
    match action {
        IssueAction::Ls {
            repo,
            state,
            filter,
        } => {
            let path = format!("{}?state={}", op(repo, "issues"), url_encode(state));
            let items = client.get_json(&path).await?;
            let asks_me = [&filter.author, &filter.assignee];
            let me = resolve_me(client, &asks_me).await?;
            Ok(filter.build(me.as_deref()).apply(items))
        }
        IssueAction::Status { repo } => {
            let me = whoami(client).await?;
            let path = format!("{}?state=open", op(repo, "issues"));
            let items = client.get_json(&path).await?;
            let items = items.as_array().cloned().unwrap_or_default();
            let pick = |keep: &dyn Fn(&Value) -> bool| -> Vec<Value> {
                items.iter().filter(|i| keep(i)).cloned().collect()
            };
            Ok(json!({
                "assigned": pick(&|i| lists(i, "assignees", &me)),
                "created": pick(&|i| field(i, "author").eq_ignore_ascii_case(&me)),
            }))
        }
        IssueAction::Create {
            repo,
            title,
            body,
            labels,
            assignees,
            milestone,
        } => {
            let assignees = users(client, assignees).await?;
            let name = title_or_prompt(title, "")?;
            let payload = json!({
                "title": name,
                "body": body_or_prompt(body, title.is_none(), "")?,
                "labels": csv(labels.as_deref()),
                "assignees": assignees,
                "milestone": milestone,
            });
            client.post_json(&op(repo, "issues"), &payload).await
        }
        IssueAction::Show { repo, id } => get_item(client, repo, "issues", id).await,
        IssueAction::Edit {
            repo,
            id,
            title,
            body,
            meta,
        } => {
            let current = if body.editor {
                field(&get_item(client, repo, "issues", id).await?, "description")
            } else {
                String::new()
            };
            let body = body.resolve(&current)?;
            let mut steps = Vec::new();
            if title.is_some() || body.is_some() {
                let payload = json!({ "id": id, "title": title, "body": body });
                steps.push(("issues/edit", payload));
            }
            steps.extend(issue_meta(client, id, meta).await?);
            apply(client, repo, steps).await
        }
        IssueAction::Comment {
            repo,
            id,
            text,
            body,
            target,
        } => comment(client, "issues", repo, id, text, body, target).await,
        IssueAction::Label {
            repo,
            id,
            add,
            remove,
        } => {
            let (add, remove) = (csv(add.as_deref()), csv(remove.as_deref()));
            let payload = json!({ "id": id, "add": add, "remove": remove });
            client.post_json(&op(repo, "issues/label"), &payload).await
        }
        IssueAction::Assign {
            repo,
            id,
            add,
            remove,
        } => {
            let (add, remove) = (users(client, add).await?, users(client, remove).await?);
            let payload = json!({ "id": id, "add": add, "remove": remove });
            client.post_json(&op(repo, "issues/assign"), &payload).await
        }
        IssueAction::Close { repo, id, extra } => {
            quick_comment(client, "issues", repo, id, &extra.comment).await?;
            let payload = json!({ "id": id, "state": "closed", "reason": extra.reason });
            client.post_json(&state(repo), &payload).await
        }
        IssueAction::Reopen { repo, id, comment } => {
            quick_comment(client, "issues", repo, id, comment).await?;
            let payload = json!({ "id": id, "state": "open" });
            client.post_json(&state(repo), &payload).await
        }
        IssueAction::Rm { repo, id, yes } => {
            let issue = get_item(client, repo, "issues", id).await?;
            let label = format!(
                "delete issue #{} '{}'",
                issue["number"],
                field(&issue, "title")
            );
            input::confirm(&label, *yes)?;
            let payload = json!({ "id": issue["id"] });
            client.post_json(&op(repo, "issues/delete"), &payload).await
        }
        IssueAction::Transfer { repo, id, dst } => {
            let payload = json!({ "id": id, "dst": dst });
            client
                .post_json(&op(repo, "issues/transfer"), &payload)
                .await
        }
        IssueAction::Develop {
            repo,
            id,
            name,
            base,
            checkout,
        } => {
            let issue = get_item(client, repo, "issues", id).await?;
            let branch = match name {
                Some(name) => name.clone(),
                None => issue_branch(&issue),
            };
            let target = match base {
                Some(base) => base.clone(),
                None => default_branch(client, repo).await?,
            };
            let payload = json!({ "name": branch, "target": target });
            client.post_json(&op(repo, "branch"), &payload).await?;
            if *checkout {
                check_out(
                    client,
                    repo,
                    &format!("refs/heads/{branch}"),
                    &branch,
                    &branch,
                )?;
            }
            Ok(json!({
                "issue": issue["number"],
                "branch": branch,
                "base": target,
                "checked_out": checkout,
            }))
        }
    }
}

async fn resolve_me(client: &RemoteClient, values: &[&Option<String>]) -> Result<Option<String>> {
    if values.iter().any(|v| v.as_deref() == Some("@me")) {
        return whoami(client).await.map(Some);
    }
    Ok(None)
}

fn lists(item: &Value, key: &str, user: &str) -> bool {
    let values = item[key].as_array().into_iter().flatten();
    let mut names = values.filter_map(Value::as_str);
    names.any(|n| n.eq_ignore_ascii_case(user))
}

async fn issue_meta(
    client: &RemoteClient,
    id: &str,
    meta: &IssueMetaArgs,
) -> Result<Vec<(&'static str, Value)>> {
    let mut steps = Vec::new();
    if meta.add_label.is_some() || meta.remove_label.is_some() {
        let add = csv(meta.add_label.as_deref());
        let remove = csv(meta.remove_label.as_deref());
        steps.push((
            "issues/label",
            json!({ "id": id, "add": add, "remove": remove }),
        ));
    }
    if meta.add_assignee.is_some() || meta.remove_assignee.is_some() {
        let add = users(client, &meta.add_assignee).await?;
        let remove = users(client, &meta.remove_assignee).await?;
        steps.push((
            "issues/assign",
            json!({ "id": id, "add": add, "remove": remove }),
        ));
    }
    if let Some(milestone) = milestone_change(&meta.milestone, meta.remove_milestone) {
        steps.push((
            "issues/milestone",
            json!({ "id": id, "milestone": milestone }),
        ));
    }
    if let Some(pinned) = switch(meta.pin, meta.unpin) {
        steps.push(("issues/pin", json!({ "id": id, "pinned": pinned })));
    }
    if let Some(locked) = switch(meta.lock, meta.unlock) {
        steps.push(("issues/lock", json!({ "id": id, "locked": locked })));
    }
    Ok(steps)
}

/// Derives a branch name such as `issue-12-fix-login` from an issue.
fn issue_branch(issue: &Value) -> String {
    let title = field(issue, "title").to_ascii_lowercase();
    let words: Vec<&str> = title
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .take(6)
        .collect();
    format!("issue-{}-{}", issue["number"], words.join("-"))
        .trim_end_matches('-')
        .to_string()
}

// -----------------------------------------------------------------------------
// Local checkout steps
// -----------------------------------------------------------------------------

/// Fetches `remote_ref` and checks it out as `local`, supporting both Git and `.jj/` workspaces.
fn check_out(
    client: &RemoteClient,
    repo: &str,
    remote_ref: &str,
    local: &str,
    upstream: &str,
) -> Result<()> {
    let remote = workdir::remote_for(client, repo);
    if workdir::git(&["rev-parse", "--git-dir"]).is_err() {
        if let Some(jj) = workdir::current_jj_workspace()
            && let Some(git_dir) = jj.git_dir
            && let Some(gd_str) = git_dir.to_str()
        {
            let fetch_spec = format!("{remote_ref}:refs/heads/{local}");
            workdir::git_remote(
                client,
                None,
                &["--git-dir", gd_str, "fetch", &remote, &fetch_spec],
            )?;
            let status = std::process::Command::new("jj")
                .args(["git", "import"])
                .status();
            if status.is_ok_and(|s| s.success()) {
                let _ = std::process::Command::new("jj")
                    .args(["new", local])
                    .status();
            }
            return Ok(());
        }
        return Err(VecoError::InvalidInput(
            "not inside a Git or Jujutsu checkout".into(),
        ));
    }
    workdir::git_remote(client, None, &["fetch", &remote, remote_ref])?;
    if workdir::has_branch(local) {
        workdir::git(&["checkout", local])?;
        workdir::git(&["merge", "--ff-only", "FETCH_HEAD"])?;
    } else {
        workdir::git(&["checkout", "--no-track", "-b", local, "FETCH_HEAD"])?;
    }
    if !remote.contains("://") {
        workdir::git(&["config", &format!("branch.{local}.remote"), &remote])?;
        let merge = format!("refs/heads/{upstream}");
        workdir::git(&["config", &format!("branch.{local}.merge"), &merge])?;
    }
    Ok(())
}

/// Pushes the current branch (or JJ `@` commit) and returns its branch name.
fn push_current(client: &RemoteClient, repo: &str, no_push: bool) -> Result<String> {
    let branch = workdir::current_branch()?;
    if !no_push {
        let remote = workdir::remote_for(client, repo);
        let on_git_branch = workdir::git(&["symbolic-ref", "--quiet", "--short", "HEAD"])
            .ok()
            .is_some_and(|b| !b.is_empty());
        if !on_git_branch && let Some(jj) = workdir::current_jj_workspace() {
            let refspec = format!("{}:refs/heads/{branch}", jj.commit_oid);
            if let Some(git_dir) = jj.git_dir
                && let Some(gd_str) = git_dir.to_str()
            {
                workdir::git_remote(
                    client,
                    None,
                    &[
                        "--git-dir",
                        gd_str,
                        "push",
                        remote.as_str(),
                        refspec.as_str(),
                    ],
                )?;
                return Ok(branch);
            }
            workdir::git_remote(client, None, &["push", remote.as_str(), refspec.as_str()])?;
            return Ok(branch);
        }
        let refspec = format!("HEAD:refs/heads/{branch}");
        let mut args = vec!["push"];
        if !remote.contains("://") {
            args.push("--set-upstream");
        }
        args.extend([remote.as_str(), refspec.as_str()]);
        workdir::git_remote(client, None, &args)?;
    }
    Ok(branch)
}

// -----------------------------------------------------------------------------
// Patches
// -----------------------------------------------------------------------------

/// Executes `veco patch ...` against the server.
pub async fn patch(client: &RemoteClient, action: &PatchAction) -> Result<Value> {
    let state = |repo: &str| op(repo, "patches/state");
    match action {
        PatchAction::Ls {
            repo,
            state,
            filter,
        } => {
            let path = format!("{}?state={}", op(repo, "patches"), url_encode(state));
            let items = client.get_json(&path).await?;
            let me = resolve_me(client, &[&filter.author, &filter.reviewer]).await?;
            Ok(filter.build(me.as_deref()).apply(items))
        }
        PatchAction::Status { repo } => patch_status(client, repo).await,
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
            let base = match base {
                Some(base) => base.clone(),
                None => default_branch(client, repo).await?,
            };
            let push_repo = head_repo.as_deref().unwrap_or(repo);
            let head = match head {
                Some(head) => head.clone(),
                None if head_repo.is_none() && workdir::current_branch()? == base => {
                    return Err(VecoError::InvalidInput(format!(
                        "the current branch is the base branch '{base}'; pass --head or switch"
                    )));
                }
                None => push_current(client, push_repo, extra.no_push)?,
            };
            let (name, desc) = if head_repo.is_some() {
                let t = title.clone().ok_or_else(|| {
                    VecoError::InvalidInput("--title is required for cross-fork patches".into())
                })?;
                let d = body.resolve("")?.unwrap_or_default();
                (t, d)
            } else {
                describe_patch(client, repo, (&base, &head), title, body, extra).await?
            };
            let mut payload = json!({
                "title": name,
                "body": desc,
                "base": base,
                "head": head,
                "labels": csv(labels.as_deref()),
                "draft": draft,
                "milestone": extra.milestone,
                "reviewers": users(client, &extra.reviewers).await?,
            });
            if let Some(hr) = head_repo
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                payload["head_repo"] = json!(hr);
            }
            client.post_json(&op(repo, "patches"), &payload).await
        }
        PatchAction::Checkout { repo, id, branch } => {
            let patch = get_item(client, repo, "patches", id).await?;
            let head = field(&patch, "head_branch");
            let local = branch.as_ref().unwrap_or(&head);
            let pull = format!("refs/pull/{}/head", patch["number"]);
            check_out(client, repo, &pull, local, &head)?;
            Ok(json!({
                "patch": patch["number"],
                "branch": local,
                "head_oid": patch["head_oid"],
            }))
        }
        PatchAction::Checks {
            repo,
            id,
            watch,
            interval,
        } => loop {
            let patch = get_item(client, repo, "patches", id).await?;
            let path = format!("{}?rev={}", op(repo, "ci"), field(&patch, "head_oid"));
            let checks = client.get_json(&path).await?;
            let pending = checks.as_array().into_iter().flatten();
            let pending = pending
                .filter(|c| text(c, "state") == Some("pending"))
                .count();
            if !watch || pending == 0 {
                break Ok(checks);
            }
            eprintln!("{pending} check(s) pending");
            tokio::time::sleep(Duration::from_secs(*interval)).await;
        },
        PatchAction::Show { repo, id } => get_item(client, repo, "patches", id).await,
        PatchAction::Diff {
            repo,
            id,
            name_only,
            stat,
        } => {
            let path = format!("{}?id={}", op(repo, "patches/diff"), url_encode(id));
            let mut diff = client.get_json(&path).await?;
            let files = diff["files"].as_array_mut().map(std::mem::take);
            let files = files.unwrap_or_default();
            if *name_only {
                return Ok(files.iter().map(|f| f["path"].clone()).collect());
            }
            if *stat {
                let counts = files.iter().map(|f| {
                    json!({
                        "path": f["path"],
                        "status": f["status"],
                        "additions": f["additions"],
                        "deletions": f["deletions"],
                    })
                });
                return Ok(counts.collect());
            }
            diff["files"] = Value::Array(files);
            Ok(diff)
        }
        PatchAction::Mergeable { repo, id } => {
            let path = format!("{}?id={}", op(repo, "patches/mergeable"), url_encode(id));
            client.get_json(&path).await
        }
        PatchAction::Update {
            repo,
            id,
            head,
            description,
            sync_base,
            rebase,
        } => {
            if *sync_base {
                let payload = json!({ "id": id, "rebase": rebase });
                return client
                    .post_json(&op(repo, "patches/update-branch"), &payload)
                    .await;
            }
            let payload = json!({ "id": id, "head": head, "description": description });
            client
                .post_json(&op(repo, "patches/update"), &payload)
                .await
        }
        PatchAction::Edit {
            repo,
            id,
            title,
            body,
            base,
            meta,
        } => {
            let current = if body.editor {
                field(&get_item(client, repo, "patches", id).await?, "description")
            } else {
                String::new()
            };
            let body = body.resolve(&current)?;
            let mut steps = Vec::new();
            if title.is_some() || body.is_some() || base.is_some() {
                let payload = json!({ "id": id, "title": title, "body": body, "base": base });
                steps.push(("patches/edit", payload));
            }
            steps.extend(patch_meta(client, id, meta).await?);
            apply(client, repo, steps).await
        }
        PatchAction::Comment {
            repo,
            id,
            text,
            body,
            target,
            file: Some(file),
            line,
            side,
            commit,
        } if target.edit.is_none() && target.delete.is_none() => {
            let payload = json!({
                "id": id,
                "body": body.require(text.as_deref())?,
                "file_path": file,
                "line": line,
                "side": side,
                "commit_oid": commit,
            });
            client
                .post_json(&op(repo, "patches/comment"), &payload)
                .await
        }
        PatchAction::Comment {
            repo,
            id,
            text,
            body,
            target,
            ..
        } => comment(client, "patches", repo, id, text, body, target).await,
        PatchAction::Review(cmd) => client.exec_patch_review(&cmd.action).await,
        PatchAction::Stack(cmd) => match &cmd.action {
            PatchStackAction::Show { repo, id } => {
                let mut qs = format!("/api/v1/veco/repo/{repo}/-/patches/stack");
                if let Some(pid) = id {
                    qs.push_str(&format!("?id={}", url_encode(pid)));
                }
                client.get_json(&qs).await
            }
            PatchStackAction::Create {
                repo,
                id,
                change_id,
                stack_id,
                parent_change_id,
            } => {
                client
                    .post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/patches/stack"),
                        &json!({
                            "id": id,
                            "change_id": change_id,
                            "stack_id": stack_id,
                            "stack_parent_change_id": parent_change_id,
                        }),
                    )
                    .await
            }
            PatchStackAction::Sync { repo, base, draft } => {
                client
                    .post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/patches/stack/sync"),
                        &json!({
                            "base_branch": base,
                            "draft": draft,
                        }),
                    )
                    .await
            }
            PatchStackAction::Restack { repo, target } => {
                client
                    .post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/patches/stack/restack"),
                        &json!({ "stack_id": target }),
                    )
                    .await
            }
            PatchStackAction::Merge {
                repo,
                target,
                strategy,
                delete_branches,
            } => {
                client
                    .post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/patches/stack/merge"),
                        &json!({
                            "stack_id": target,
                            "strategy": strategy,
                            "delete_branches": delete_branches,
                        }),
                    )
                    .await
            }
        },
        PatchAction::Queue(cmd) => match &cmd.action {
            PatchQueueAction::Add { repo, id, strategy } => {
                client
                    .post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/patches/queue"),
                        &json!({ "id": id, "strategy": strategy }),
                    )
                    .await
            }
            PatchQueueAction::Process { repo, id } => {
                client
                    .post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/patches/queue/process"),
                        &json!({ "id": id }),
                    )
                    .await
            }
            PatchQueueAction::Rm { repo, id } => {
                client
                    .post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/patches/queue/dequeue"),
                        &json!({ "id": id }),
                    )
                    .await
            }
        },
        PatchAction::Merge {
            repo,
            id,
            strategy,
            delete_branch,
            auto,
        } => {
            let mut payload = json!({ "id": id, "strategy": strategy });
            if *auto {
                payload["enabled"] = json!(true);
                return client
                    .post_json(&op(repo, "patches/auto-merge"), &payload)
                    .await;
            }
            payload["delete_branch"] = json!(delete_branch);
            client.post_json(&op(repo, "patches/merge"), &payload).await
        }
        PatchAction::Close { repo, id, extra } => {
            quick_comment(client, "patches", repo, id, &extra.comment).await?;
            let payload = json!({ "id": id, "state": "archived" });
            let closed = client.post_json(&state(repo), &payload).await?;
            if extra.delete_branch {
                let head = field(&closed, "head_branch");
                if head == default_branch(client, repo).await? {
                    return Err(VecoError::Forbidden(format!(
                        "patch closed; refusing to delete the default branch '{head}'"
                    )));
                }
                let path = format!("{}?rev={}", op(repo, "branch"), url_encode(&head));
                client.delete_json(&path).await?;
            }
            Ok(closed)
        }
        PatchAction::Reopen { repo, id, comment } => {
            quick_comment(client, "patches", repo, id, comment).await?;
            let payload = json!({ "id": id, "state": "open" });
            client.post_json(&state(repo), &payload).await
        }
        PatchAction::Revert {
            repo,
            id,
            title,
            draft,
        } => revert(client, repo, id, title, *draft).await,
    }
}

async fn patch_status(client: &RemoteClient, repo: &str) -> Result<Value> {
    let me = whoami(client).await?;
    let items = client
        .get_json(&format!("{}?state=all", op(repo, "patches")))
        .await?;
    let items = items.as_array().cloned().unwrap_or_default();
    let live = |p: &Value| matches!(text(p, "state"), Some("open" | "draft"));
    let pick = |keep: &dyn Fn(&Value) -> bool| -> Vec<Value> {
        let kept = items.iter().filter(|p| live(p) && keep(p));
        kept.cloned().collect()
    };
    let jj_cid = workdir::current_jj_workspace().map(|w| w.change_id);
    let current = workdir::current_branch().ok().and_then(|branch| {
        let mut on_branch = items.iter().rev();
        let matches = |p: &&Value| {
            text(p, "head_branch") == Some(branch.as_str())
                || jj_cid.as_deref().is_some_and(|cid| {
                    text(p, "change_id")
                        .is_some_and(|pcid| pcid == cid || pcid.starts_with(&branch))
                })
        };
        let live_first = on_branch.clone().find(|p| live(p) && matches(p));
        live_first.or_else(|| on_branch.find(matches)).cloned()
    });
    Ok(json!({
        "current_branch": current,
        "created": pick(&|p| field(p, "author").eq_ignore_ascii_case(&me)),
        "review_requested": pick(&|p| lists(p, "requested_reviewers", &me)),
    }))
}

/// Resolves the title and body of a new patch from options, commits, or prompts.
async fn describe_patch(
    client: &RemoteClient,
    repo: &str,
    (base, head): (&str, &str),
    title: &Option<String>,
    body: &BodyArgs,
    extra: &PatchCreateArgs,
) -> Result<(String, String)> {
    let interactive = title.is_none() && !extra.fill;
    let (mut name, mut desc) = (String::new(), String::new());
    if extra.fill || (interactive && input::can_prompt()) {
        let (base, head) = (url_encode(base), url_encode(head));
        let path = format!("{}?base={base}&head={head}", op(repo, "compare"));
        let compare = client.get_json(&path).await?;
        let commits = compare["ahead_commits"].as_array().cloned();
        (name, desc) = describe_commits(&commits.unwrap_or_default());
    }
    if extra.fill {
        let desc = body.resolve(&desc)?.unwrap_or(desc);
        return Ok((title.clone().unwrap_or(name), desc));
    }
    let name = title_or_prompt(title, &name)?;
    Ok((name, body_or_prompt(body, interactive, &desc)?))
}

/// Uses a single commit's message, or the newest subject with a list of all subjects.
fn describe_commits(commits: &[Value]) -> (String, String) {
    let subject = commits
        .first()
        .map(|c| field(c, "subject"))
        .unwrap_or_default();
    let body = match commits {
        [] => String::new(),
        [only] => {
            let message = field(only, "message");
            let (_, rest) = message.split_once('\n').unwrap_or_default();
            rest.trim().to_string()
        }
        many => {
            let subjects = many.iter().rev();
            let list: Vec<String> = subjects
                .map(|c| format!("- {}", field(c, "subject")))
                .collect();
            list.join("\n")
        }
    };
    (subject, body)
}

async fn patch_meta(
    client: &RemoteClient,
    id: &str,
    meta: &PatchMetaArgs,
) -> Result<Vec<(&'static str, Value)>> {
    let mut steps = Vec::new();
    if meta.add_label.is_some() || meta.remove_label.is_some() {
        let add = csv(meta.add_label.as_deref());
        let remove = csv(meta.remove_label.as_deref());
        steps.push((
            "patches/label",
            json!({ "id": id, "add": add, "remove": remove }),
        ));
    }
    if meta.add_reviewer.is_some() || meta.remove_reviewer.is_some() {
        let add = users(client, &meta.add_reviewer).await?;
        let remove = users(client, &meta.remove_reviewer).await?;
        steps.push((
            "patches/reviewers",
            json!({ "id": id, "add": add, "remove": remove }),
        ));
    }
    if let Some(milestone) = milestone_change(&meta.milestone, meta.remove_milestone) {
        steps.push((
            "patches/milestone",
            json!({ "id": id, "milestone": milestone }),
        ));
    }
    if let Some(ready) = switch(meta.ready, meta.draft) {
        let state = if ready { "open" } else { "draft" };
        steps.push(("patches/state", json!({ "id": id, "state": state })));
    }
    if let Some(locked) = switch(meta.lock, meta.unlock) {
        steps.push(("patches/lock", json!({ "id": id, "locked": locked })));
    }
    Ok(steps)
}

/// Reverts a merged patch on a new branch in a temporary clone and proposes it as a patch.
async fn revert(
    client: &RemoteClient,
    repo: &str,
    id: &str,
    title: &Option<String>,
    draft: bool,
) -> Result<Value> {
    let patch = get_item(client, repo, "patches", id).await?;
    let merge = patch["merges"].as_array().and_then(|m| m.last());
    let merge =
        merge.ok_or_else(|| VecoError::Conflict("only merged patches can be reverted".into()))?;
    let (commit, strategy) = (field(merge, "commit_oid"), field(merge, "strategy"));
    let base = field(&patch, "base_branch");
    let branch = format!(
        "revert-{}-{}",
        patch["number"],
        field(&patch, "head_branch")
    );
    let me = whoami(client).await?;

    let dir = tempfile::tempdir()?;
    let work = dir.path().join("repo");
    let url = workdir::http_url(client, repo);
    let target = work.to_string_lossy();
    let clone = ["clone", "--quiet", "--branch", &base, &url, &target];
    workdir::git_remote(client, None, &clone)?;

    let range = match strategy.as_str() {
        "rebase" => {
            let count = patch_commits(client, repo, id).await?;
            format!("{commit}~{count}..{commit}")
        }
        _ => commit,
    };
    let (user, email) = (
        format!("user.name={me}"),
        format!("user.email={me}@localhost"),
    );
    let mut args = vec!["-c", &user, "-c", &email, "revert", "--no-edit"];
    if strategy == "merge" {
        args.extend(["-m", "1"]);
    }
    args.push(&range);
    workdir::git_remote(client, Some(&work), &["checkout", "--quiet", "-b", &branch])?;
    workdir::git_remote(client, Some(&work), &args)?;
    let refspec = format!("HEAD:refs/heads/{branch}");
    workdir::git_remote(
        client,
        Some(&work),
        &["push", "--quiet", "origin", &refspec],
    )?;

    let original = field(&patch, "title");
    let payload = json!({
        "title": title.clone().unwrap_or_else(|| format!("Revert \"{original}\"")),
        "body": format!("Reverts !{}", patch["number"]),
        "base": base,
        "head": branch,
        "draft": draft,
    });
    client.post_json(&op(repo, "patches"), &payload).await
}

async fn patch_commits(client: &RemoteClient, repo: &str, id: &str) -> Result<usize> {
    let path = format!("{}?id={}", op(repo, "patches/diff"), url_encode(id));
    let diff = client.get_json(&path).await?;
    let count = diff["ahead_commits"].as_array().map_or(0, Vec::len);
    if count == 0 {
        return Err(VecoError::Conflict(
            "cannot determine the commits of this patch".into(),
        ));
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_branches_are_short_slugs() {
        let issue =
            json!({ "number": 12, "title": "Fix: login/logout (again) on slow, old phones" });
        assert_eq!(
            issue_branch(&issue),
            "issue-12-fix-login-logout-again-on-slow"
        );
        assert_eq!(
            issue_branch(&json!({ "number": 3, "title": "???" })),
            "issue-3"
        );
    }

    #[test]
    fn commits_describe_a_patch() {
        let commit =
            |subject: &str, message: &str| json!({ "subject": subject, "message": message });
        let one = [commit("feat: a", "feat: a\n\nwhy\n")];
        assert_eq!(describe_commits(&one), ("feat: a".into(), "why".into()));
        let two = [commit("fix: b", "fix: b"), commit("feat: a", "feat: a")];
        assert_eq!(
            describe_commits(&two),
            ("fix: b".into(), "- feat: a\n- fix: b".into())
        );
    }
}
