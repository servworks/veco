//! Remote repository workflows: lists, checkouts, labels, milestones, releases, CI runs, and search.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Subcommand};
use globset::{Glob, GlobSetBuilder};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::cli::client::{RemoteClient, url_encode};
use crate::cli::filter::csv;
use crate::cli::git::{
    ReleaseAction, ReleaseAssetAction, ReleaseLinkAction, SearchCmd, SearchScope, TrackerSearchArgs,
};
use crate::cli::ops::CiRunAction;
use crate::cli::settings::Settings;
use crate::cli::tracker::{op, text, whoami};
use crate::cli::{input, workdir};
use crate::error::{Result, VecoError};
use crate::path::RepoPath;

/// Run states that are still in progress.
const ACTIVE: &[&str] = &["queued", "pending", "evaluating", "building", "running"];

// -----------------------------------------------------------------------------
// Arguments
// -----------------------------------------------------------------------------

/// Repository list filters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct RepoFilterArgs {
    /// Filter by visibility.
    #[arg(long, value_parser = ["public", "private"])]
    pub visibility: Option<String>,
    /// Filter by topic.
    #[arg(long)]
    pub topic: Option<String>,
    /// Filter by primary language.
    #[arg(short, long)]
    pub language: Option<String>,
    /// Show only archived repositories.
    #[arg(long)]
    pub archived: bool,
    /// Hide archived repositories.
    #[arg(long, conflicts_with = "archived")]
    pub no_archived: bool,
    /// Show only forks.
    #[arg(long)]
    pub fork: bool,
    /// Hide forks.
    #[arg(long, conflicts_with = "fork")]
    pub source: bool,
    /// Filter by words in the path, description, or topics.
    #[arg(short = 'S', long)]
    pub search: Option<String>,
    /// Maximum repositories to show.
    #[arg(short = 'L', long)]
    pub limit: Option<usize>,
}

/// Checkout steps after `repo create`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct RepoCreateArgs {
    /// Clone the new repository.
    #[arg(long, conflicts_with = "source")]
    pub clone: bool,
    /// Existing local checkout to connect to the new repository.
    #[arg(long, value_name = "DIR")]
    pub source: Option<PathBuf>,
    /// Remote name added to the source checkout (defaults to `origin`).
    #[arg(long, requires = "source")]
    pub remote: Option<String>,
    /// Push the source checkout's current branch.
    #[arg(long, requires = "source")]
    pub push: bool,
}

/// Incremental changes accepted by `repo edit`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct RepoEditArgs {
    /// Comma-separated topics to add.
    #[arg(long, conflicts_with = "topics")]
    pub add_topic: Option<String>,
    /// Comma-separated topics to remove.
    #[arg(long, conflicts_with = "topics")]
    pub remove_topic: Option<String>,
    /// Offer the repository as a template.
    #[arg(long, value_name = "BOOL")]
    pub template: Option<bool>,
}

/// Checkout steps after `repo fork`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct RepoForkArgs {
    /// Clone the fork.
    #[arg(long)]
    pub clone: bool,
    /// Add the fork to the current checkout as this remote.
    #[arg(long, value_name = "NAME")]
    pub remote: Option<String>,
}

/// Transport and extra Git arguments for `repo clone`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct RepoCloneArgs {
    /// Clone over SSH instead of HTTPS.
    #[arg(long)]
    pub ssh: bool,
    /// Arguments passed to `git clone`.
    #[arg(last = true, value_name = "GIT_ARGS")]
    pub git_args: Vec<String>,
}

/// Label actions.
#[derive(Debug, Subcommand)]
pub enum LabelAction {
    /// List labels with their open issue and patch counts.
    #[command(alias = "list")]
    Ls {
        /// Repository path.
        repo: String,
    },
    /// Create a label.
    #[command(alias = "new")]
    Create {
        /// Repository path.
        repo: String,
        /// Label name.
        name: String,
        /// Six-digit hex color.
        #[arg(short, long)]
        color: Option<String>,
        /// Label description.
        #[arg(short, long)]
        description: Option<String>,
    },
    /// Rename or change a label everywhere it is used.
    Edit {
        /// Repository path.
        repo: String,
        /// Label name.
        name: String,
        /// New label name.
        #[arg(short, long)]
        new_name: Option<String>,
        /// Six-digit hex color.
        #[arg(short, long)]
        color: Option<String>,
        /// Label description.
        #[arg(short, long)]
        description: Option<String>,
    },
    /// Delete a label and remove it from issues and patches.
    #[command(alias = "delete")]
    Rm {
        /// Repository path.
        repo: String,
        /// Label name.
        name: String,
        /// Skip the confirmation prompt.
        #[arg(short, long)]
        yes: bool,
    },
    /// Copy labels from another repository.
    Clone {
        /// Repository path.
        repo: String,
        /// Repository to copy from.
        from: String,
    },
}

/// Milestone actions.
#[derive(Debug, Subcommand)]
pub enum MilestoneAction {
    /// List milestones with their progress.
    #[command(alias = "list")]
    Ls {
        /// Repository path.
        repo: String,
        /// State filter.
        #[arg(short, long, default_value = "open", value_parser = ["open", "closed", "all"])]
        state: String,
    },
    /// Show a milestone with its issues and patches.
    #[command(alias = "view", alias = "get")]
    Show {
        /// Repository path.
        repo: String,
        /// Milestone title.
        title: String,
    },
    /// Create a milestone.
    #[command(alias = "new")]
    Create {
        /// Repository path.
        repo: String,
        /// Milestone title.
        title: String,
        /// Milestone description.
        #[arg(short, long)]
        description: Option<String>,
        /// Due date (`YYYY-MM-DD`).
        #[arg(long)]
        due: Option<String>,
    },
    /// Rename, reschedule, close, or reopen a milestone.
    Edit {
        /// Repository path.
        repo: String,
        /// Milestone title.
        title: String,
        /// New title.
        #[arg(short, long)]
        new_title: Option<String>,
        /// Milestone description.
        #[arg(short, long)]
        description: Option<String>,
        /// Due date (`YYYY-MM-DD`, empty to clear).
        #[arg(long)]
        due: Option<String>,
        /// Close the milestone.
        #[arg(long)]
        close: bool,
        /// Reopen the milestone.
        #[arg(long, conflicts_with = "close")]
        reopen: bool,
    },
    /// Delete a milestone and clear it from issues and patches.
    #[command(alias = "delete")]
    Rm {
        /// Repository path.
        repo: String,
        /// Milestone title.
        title: String,
        /// Skip the confirmation prompt.
        #[arg(short, long)]
        yes: bool,
    },
}

// -----------------------------------------------------------------------------
// Repositories
// -----------------------------------------------------------------------------

impl RepoFilterArgs {
    /// Applies the filters to a JSON repository list.
    pub fn apply(&self, value: Value) -> Value {
        let Value::Array(mut items) = value else {
            return value;
        };
        items.retain(|repo| self.matches(repo));
        items.truncate(self.limit.unwrap_or(usize::MAX));
        Value::Array(items)
    }

    fn matches(&self, repo: &Value) -> bool {
        let field = |key: &str| text(repo, key).unwrap_or_default();
        let private = repo["private"] == true;
        let archived = repo["archived"] == true;
        let is_fork = repo["forked_from"].is_string();
        let topics: Vec<&str> = repo["topics"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let haystack = format!(
            "{}\n{}\n{}",
            field("path"),
            field("description"),
            topics.join("\n")
        );
        let haystack = haystack.to_lowercase();
        let query = self.search.as_deref().unwrap_or_default().to_lowercase();
        self.visibility
            .as_deref()
            .is_none_or(|v| private == (v == "private"))
            && self
                .topic
                .as_deref()
                .is_none_or(|t| topics.iter().any(|have| have.eq_ignore_ascii_case(t)))
            && self
                .language
                .as_deref()
                .is_none_or(|l| field("primary_language").eq_ignore_ascii_case(l))
            && (!self.archived || archived)
            && !(self.no_archived && archived)
            && (!self.fork || is_fork)
            && !(self.source && is_fork)
            && query.split_whitespace().all(|word| haystack.contains(word))
    }
}

impl RepoCreateArgs {
    /// Checks the source checkout before anything is created.
    pub fn validate(&self) -> Result<()> {
        let Some(dir) = &self.source else {
            return Ok(());
        };
        workdir::git(&["-C", &dir.to_string_lossy(), "rev-parse", "--git-dir"])
            .map(|_| ())
            .map_err(|_| VecoError::InvalidInput(format!("not a Git checkout: {}", dir.display())))
    }
}

/// Returns the clone URL for the preferred protocol.
async fn clone_url(client: &RemoteClient, repo: &str, ssh: bool) -> Result<String> {
    if !ssh && Settings::load()?.get("git-protocol") != Some("ssh") {
        return Ok(workdir::http_url(client, repo));
    }
    let commands = client.get_json(&op(repo, "commands")).await?;
    text(&commands, "ssh_clone")
        .and_then(|c| c.strip_prefix("git clone "))
        .map(ToString::to_string)
        .ok_or_else(|| VecoError::Internal("server did not return an SSH URL".into()))
}

/// Clones a repository into a local directory.
pub async fn clone(
    client: &RemoteClient,
    path: &str,
    dest: Option<&Path>,
    extra: &RepoCloneArgs,
) -> Result<Value> {
    let rp = RepoPath::parse(path)?;
    let url = clone_url(client, &rp.canonical(), extra.ssh).await?;
    let dir = dest.map_or_else(|| PathBuf::from(rp.name().as_str()), Path::to_path_buf);
    let target = dir.to_string_lossy();
    let mut args = vec!["clone"];
    args.extend(extra.git_args.iter().map(String::as_str));
    args.extend(["--", url.as_str(), &target]);
    workdir::git_remote(client, None, &args)?;
    Ok(json!({ "repo": rp.canonical(), "remote": url, "dest": dir }))
}

/// Clones a new repository or connects an existing checkout to it.
pub async fn after_create(client: &RemoteClient, path: &str, local: &RepoCreateArgs) -> Result<()> {
    if local.clone {
        clone(client, path, None, &RepoCloneArgs::default()).await?;
    }
    if let Some(dir) = &local.source {
        let remote = local.remote.as_deref().unwrap_or("origin");
        let url = clone_url(client, path, false).await?;
        workdir::git(&["-C", &dir.to_string_lossy(), "remote", "add", remote, &url])?;
        if local.push {
            let args = ["push", "--set-upstream", remote, "HEAD"];
            workdir::git_remote(client, Some(dir), &args)?;
        }
    }
    Ok(())
}

/// Adds incremental topic and template changes to a settings payload.
pub async fn edit_payload(
    client: &RemoteClient,
    path: &str,
    extra: &RepoEditArgs,
    payload: &mut Map<String, Value>,
) -> Result<()> {
    if let Some(template) = extra.template {
        payload.insert("is_template".into(), json!(template));
    }
    if extra.add_topic.is_some() || extra.remove_topic.is_some() {
        let info = client.repo_info(path).await?;
        let mut topics: Vec<String> = serde_json::from_value(info["topics"].clone())?;
        let removed = csv(extra.remove_topic.as_deref());
        topics.retain(|t| !removed.contains(t));
        for topic in csv(extra.add_topic.as_deref()) {
            if !topics.contains(&topic) {
                topics.push(topic);
            }
        }
        payload.insert("topics".into(), json!(topics));
    }
    Ok(())
}

/// Forks a repository, optionally cloning it or adding it as a remote.
pub async fn fork(
    client: &RemoteClient,
    src: &str,
    dst: Option<&str>,
    private: bool,
    local: &RepoForkArgs,
) -> Result<Value> {
    let source = RepoPath::parse(src)?;
    let dst = match dst {
        Some(dst) => dst.to_string(),
        None => format!("{}/{}", whoami(client).await?, source.name().as_str()),
    };
    let payload = json!({ "dst": dst, "private": private.then_some(true) });
    let forked = client.post_json(&op(src, "fork"), &payload).await?;
    if let Some(remote) = &local.remote {
        let url = clone_url(client, &dst, false).await?;
        workdir::git(&["remote", "add", remote, &url])?;
    }
    if local.clone {
        clone(client, &dst, None, &RepoCloneArgs::default()).await?;
    }
    Ok(forked)
}

/// Shows, sets, or clears the default repository of the current checkout.
pub fn default_repo(target: Option<&str>, unset: bool) -> Result<Value> {
    let key = workdir::DEFAULT_REPO_KEY;
    if unset {
        workdir::git(&["config", "--unset", key])
            .map_err(|_| VecoError::NotFound("no default repository set".into()))?;
        return Ok(json!({ "default": null }));
    }
    if let Some(target) = target {
        let repo = RepoPath::parse(target)?.canonical();
        workdir::git(&["config", key, &repo])?;
        return Ok(json!({ "default": repo }));
    }
    let repo = workdir::git(&["config", "--get", key]);
    let repo = repo.map_err(|_| VecoError::NotFound("no default repository set".into()))?;
    Ok(json!({ "default": repo }))
}

/// Opens or prints the web URL of a repository or file.
pub async fn browse(
    client: &RemoteClient,
    path: &str,
    file: Option<&str>,
    rev: Option<&str>,
    no_browser: bool,
) -> Result<Value> {
    let web = Settings::load()?
        .get("web-url")
        .unwrap_or(client.base_url())
        .trim_end_matches('/')
        .to_string();
    let url = match file {
        Some(file) => {
            let (file, start, end) = split_lines(file);
            let mut query = format!("{}?path={}", op(path, "permalink"), url_encode(file));
            for (key, value) in [("rev", rev), ("start_line", start), ("end_line", end)] {
                if let Some(value) = value {
                    query.push_str(&format!("&{key}={}", url_encode(value)));
                }
            }
            let link = client.get_json(&query).await?;
            let url = text(&link, "url").unwrap_or_default();
            let at = url.find("/r/").unwrap_or(0);
            format!("{web}{}", &url[at..])
        }
        None if rev.is_some() => {
            return Err(VecoError::InvalidInput("--rev requires --file".into()));
        }
        None => {
            let info = client.repo_info(path).await?;
            format!("{web}/r/{}", text(&info, "uuid").unwrap_or_default())
        }
    };
    if !no_browser {
        input::open_url(&url)?;
    }
    Ok(json!({ "url": url }))
}

/// Splits `path:START-END` into its path and line numbers.
fn split_lines(file: &str) -> (&str, Option<&str>, Option<&str>) {
    let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    match file.rsplit_once(':') {
        Some((path, lines)) => match lines.split_once('-') {
            Some((a, b)) if numeric(a) && numeric(b) => (path, Some(a), Some(b)),
            None if numeric(lines) => (path, Some(lines), None),
            _ => (file, None, None),
        },
        None => (file, None, None),
    }
}

// -----------------------------------------------------------------------------
// Labels and milestones
// -----------------------------------------------------------------------------

/// Executes `veco repo label ...`.
pub async fn label(client: &RemoteClient, action: &LabelAction) -> Result<Value> {
    match action {
        LabelAction::Ls { repo } => client.get_json(&op(repo, "labels")).await,
        LabelAction::Create {
            repo,
            name,
            color,
            description,
        } => {
            let payload = json!({
                "mode": "create",
                "name": name,
                "color": color,
                "description": description,
            });
            client.post_json(&op(repo, "labels"), &payload).await
        }
        LabelAction::Edit {
            repo,
            name,
            new_name,
            color,
            description,
        } => {
            let payload = json!({
                "mode": "edit",
                "name": name,
                "new_name": new_name,
                "color": color,
                "description": description,
            });
            client.post_json(&op(repo, "labels"), &payload).await
        }
        LabelAction::Rm { repo, name, yes } => {
            input::confirm(&format!("delete label '{name}' from {repo}"), *yes)?;
            let path = format!("{}?name={}", op(repo, "labels"), url_encode(name));
            client.delete_json(&path).await
        }
        LabelAction::Clone { repo, from } => {
            let labels = client.get_json(&op(from, "labels")).await?;
            let labels = labels.as_array().cloned().unwrap_or_default();
            for label in &labels {
                let payload = json!({
                    "name": label["name"],
                    "color": label["color"],
                    "description": label["description"],
                });
                client.post_json(&op(repo, "labels"), &payload).await?;
            }
            Ok(json!({ "repo": repo, "from": from, "copied": labels.len() }))
        }
    }
}

/// Executes `veco repo milestone ...`.
pub async fn milestone(client: &RemoteClient, action: &MilestoneAction) -> Result<Value> {
    match action {
        MilestoneAction::Ls { repo, state } => {
            let mut all = client.get_json(&op(repo, "milestones")).await?;
            if let Some(items) = all.as_array_mut() {
                items.retain(|m| state == "all" || text(m, "state") == Some(state));
            }
            Ok(all)
        }
        MilestoneAction::Show { repo, title } => {
            let all = client.get_json(&op(repo, "milestones")).await?;
            let same = |item: &Value, key: &str| {
                text(item, key).is_some_and(|t| t.eq_ignore_ascii_case(title))
            };
            let mut found = all.as_array().into_iter().flatten();
            let mut found = found
                .find(|m| same(m, "title"))
                .cloned()
                .ok_or_else(|| VecoError::NotFound(format!("milestone not found: {title}")))?;
            for kind in ["issues", "patches"] {
                let path = format!("{}?state=all", op(repo, kind));
                let mut items = client.get_json(&path).await?;
                if let Some(items) = items.as_array_mut() {
                    items.retain(|i| same(i, "milestone"));
                }
                found[kind] = items;
            }
            Ok(found)
        }
        MilestoneAction::Create {
            repo,
            title,
            description,
            due,
        } => {
            let payload = json!({
                "mode": "create",
                "title": title,
                "description": description,
                "due_on": due,
            });
            client.post_json(&op(repo, "milestones"), &payload).await
        }
        MilestoneAction::Edit {
            repo,
            title,
            new_title,
            description,
            due,
            close,
            reopen,
        } => {
            let state = match (close, reopen) {
                (true, _) => Some("closed"),
                (_, true) => Some("open"),
                _ => None,
            };
            let payload = json!({
                "mode": "edit",
                "title": title,
                "new_title": new_title,
                "description": description,
                "due_on": due,
                "state": state,
            });
            client.post_json(&op(repo, "milestones"), &payload).await
        }
        MilestoneAction::Rm { repo, title, yes } => {
            input::confirm(&format!("delete milestone '{title}' from {repo}"), *yes)?;
            let path = format!("{}?name={}", op(repo, "milestones"), url_encode(title));
            client.delete_json(&path).await
        }
    }
}

// -----------------------------------------------------------------------------
// Releases
// -----------------------------------------------------------------------------

/// Executes `veco repo release ...`.
pub async fn release(client: &RemoteClient, action: &ReleaseAction) -> Result<Value> {
    match action {
        ReleaseAction::Ls { repo } => client.get_json(&op(repo, "releases")).await,
        ReleaseAction::Show { repo, tag } => find_release(client, repo, tag.as_deref()).await,
        ReleaseAction::Create {
            repo,
            tag,
            files,
            target,
            title,
            body,
            generate_notes,
            notes_from,
        } => {
            if let Some(missing) = files.iter().find(|f| !f.is_file()) {
                return Err(VecoError::InvalidInput(format!(
                    "asset file not found: {}",
                    missing.display()
                )));
            }
            let mut notes = String::new();
            if *generate_notes {
                notes = release_notes(client, repo, notes_from.as_deref(), target).await?;
            }
            let payload = json!({
                "tag": tag,
                "target": target,
                "title": title.as_ref().unwrap_or(tag),
                "body": body.resolve(&notes)?.unwrap_or(notes),
            });
            let created = client.post_json(&op(repo, "release"), &payload).await?;
            if files.is_empty() {
                return Ok(created);
            }
            upload(client, repo, tag, files, None).await?;
            find_release(client, repo, Some(tag)).await
        }
        ReleaseAction::Edit {
            repo,
            tag,
            title,
            body,
        } => {
            let current = find_release(client, repo, Some(tag)).await?;
            let notes = text(&current, "body").unwrap_or_default();
            let payload = json!({
                "tag": tag,
                "title": title.as_deref().or(text(&current, "title")),
                "body": body.resolve(notes)?.unwrap_or_else(|| notes.to_string()),
            });
            client.post_json(&op(repo, "release/edit"), &payload).await
        }
        ReleaseAction::Rm { repo, tag } => {
            let path = format!("{}?rev={}", op(repo, "release"), url_encode(tag));
            client.delete_json(&path).await
        }
        ReleaseAction::Asset { action } => release_asset(client, action).await,
        ReleaseAction::Link { action } => match action {
            ReleaseLinkAction::Ls { repo, tag } => {
                let mut qs = format!("/api/v1/veco/repo/{repo}/-/releases/links");
                if let Some(t) = tag {
                    qs.push_str(&format!("?tag={}", url_encode(t)));
                }
                client.get_json(&qs).await
            }
            ReleaseLinkAction::Add {
                repo,
                tag,
                name,
                asset_url,
                sha256,
                size,
                content_type,
                platform,
            } => {
                client
                    .post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/releases/links"),
                        &json!({
                            "tag": tag,
                            "name": name,
                            "url": asset_url,
                            "sha256": sha256,
                            "size": size,
                            "content_type": content_type,
                            "platform": platform,
                        }),
                    )
                    .await
            }
            ReleaseLinkAction::Rm { repo, tag, name } => {
                client
                    .delete_json(&format!(
                        "/api/v1/veco/repo/{repo}/-/releases/links?tag={}&name={}",
                        url_encode(tag),
                        url_encode(name)
                    ))
                    .await
            }
        },
    }
}

async fn release_asset(client: &RemoteClient, action: &ReleaseAssetAction) -> Result<Value> {
    match action {
        ReleaseAssetAction::Ls { repo, tag } => {
            let query = tag.as_ref().map(|t| format!("?tag={}", url_encode(t)));
            let path = op(repo, "releases/links");
            client
                .get_json(&format!("{path}{}", query.unwrap_or_default()))
                .await
        }
        ReleaseAssetAction::Upload {
            repo,
            tag,
            files,
            platform,
        } => upload(client, repo, tag, files, platform.as_deref()).await,
        ReleaseAssetAction::Download {
            repo,
            tag,
            pattern,
            dir,
            clobber,
        } => {
            let release = find_release(client, repo, tag.as_deref()).await?;
            download(client, repo, &release, pattern, dir, *clobber).await
        }
        ReleaseAssetAction::Link {
            repo,
            tag,
            name,
            asset_url,
            sha256,
            platform,
        } => {
            let payload = json!({
                "tag": tag,
                "name": name,
                "url": asset_url,
                "sha256": sha256,
                "platform": platform,
            });
            client
                .post_json(&op(repo, "releases/links"), &payload)
                .await
        }
        ReleaseAssetAction::Rm { repo, tag, name } => {
            let path = op(repo, "releases/links");
            let query = format!("?tag={}&name={}", url_encode(tag), url_encode(name));
            client.delete_json(&format!("{path}{query}")).await
        }
    }
}

/// Returns the release for `tag`, or the most recent one.
async fn find_release(client: &RemoteClient, repo: &str, tag: Option<&str>) -> Result<Value> {
    let all = client.get_json(&op(repo, "releases")).await?;
    let mut all = all.as_array().into_iter().flatten();
    let found = match tag {
        Some(tag) => all.find(|r| text(r, "tag") == Some(tag)).cloned(),
        None => all
            .max_by(|a, b| text(a, "created_at").cmp(&text(b, "created_at")))
            .cloned(),
    };
    found.ok_or_else(|| match tag {
        Some(tag) => VecoError::NotFound(format!("release not found: {tag}")),
        None => VecoError::NotFound("repository has no releases".into()),
    })
}

/// Generates a changelog from the previous release to `target`.
async fn release_notes(
    client: &RemoteClient,
    repo: &str,
    from: Option<&str>,
    target: &str,
) -> Result<String> {
    let from = match from {
        Some(from) => from.to_string(),
        None => match find_release(client, repo, None).await {
            Ok(latest) => text(&latest, "tag").unwrap_or_default().to_string(),
            Err(VecoError::NotFound(_)) => return Ok("Initial release".into()),
            Err(err) => return Err(err),
        },
    };
    let (from, to) = (url_encode(&from), url_encode(target));
    let path = format!("{}?from={from}&to={to}", op(repo, "releases/compare"));
    let report = client.get_json(&path).await?;
    Ok(text(&report, "markdown_changelog")
        .unwrap_or_default()
        .to_string())
}

/// Returns the asset endpoint of a release.
async fn assets_path(client: &RemoteClient, repo: &str, tag: &str) -> Result<String> {
    let base = format!("/api/v1/repos/{repo}/releases");
    let release = client
        .get_json(&format!("{base}/tags/{}", url_encode(tag)))
        .await?;
    Ok(format!("{base}/{}/assets", release["id"]))
}

async fn upload(
    client: &RemoteClient,
    repo: &str,
    tag: &str,
    files: &[PathBuf],
    platform: Option<&str>,
) -> Result<Value> {
    let path = assets_path(client, repo, tag).await?;
    let mut done = Vec::new();
    for file in files {
        let name = file.file_name().map(|n| n.to_string_lossy().into_owned());
        let name =
            name.ok_or_else(|| VecoError::InvalidInput(format!("not a file: {}", file.display())))?;
        let bytes = std::fs::read(file)
            .map_err(|e| VecoError::InvalidInput(format!("{}: {e}", file.display())))?;
        let mut target = format!("{path}?name={}", url_encode(&name));
        if let Some(platform) = platform {
            target.push_str(&format!("&platform={}", url_encode(platform)));
        }
        done.push(client.post_file(&target, &name, &bytes).await?);
    }
    Ok(Value::Array(done))
}

async fn download(
    client: &RemoteClient,
    repo: &str,
    release: &Value,
    patterns: &[String],
    dir: &Path,
    clobber: bool,
) -> Result<Value> {
    let mut globs = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = Glob::new(pattern)
            .map_err(|e| VecoError::InvalidInput(format!("invalid pattern '{pattern}': {e}")))?;
        globs.add(glob);
    }
    let globs = globs
        .build()
        .map_err(|e| VecoError::InvalidInput(format!("invalid pattern: {e}")))?;
    let tag = text(release, "tag").unwrap_or_default();
    let assets: Vec<&Value> = release["links"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|a| patterns.is_empty() || globs.is_match(text(a, "name").unwrap_or_default()))
        .collect();
    if assets.is_empty() {
        return Err(VecoError::NotFound(format!("no matching assets on {tag}")));
    }

    std::fs::create_dir_all(dir)?;
    let base = assets_path(client, repo, tag).await?;
    let mut saved = Vec::new();
    for asset in assets {
        let name = text(asset, "name").unwrap_or_default();
        if name.is_empty() || name.starts_with('.') || name.contains(['/', '\\']) {
            return Err(VecoError::InvalidInput(format!(
                "unsafe asset name: '{name}'"
            )));
        }
        let bytes = client
            .download(&format!("{base}/{}", url_encode(name)))
            .await?;
        if let Some(want) = text(asset, "sha256")
            && !want.eq_ignore_ascii_case(&hex::encode(Sha256::digest(&bytes)))
        {
            return Err(VecoError::Conflict(format!("checksum mismatch: {name}")));
        }
        let path = dir.join(name);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        if !clobber {
            options.create_new(true);
        }
        let mut file = options.open(&path).map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => VecoError::Conflict(format!(
                "{} already exists; pass --clobber to overwrite",
                path.display()
            )),
            _ => e.into(),
        })?;
        file.write_all(&bytes)?;
        saved.push(json!({ "name": name, "path": path, "size": bytes.len() }));
    }
    Ok(Value::Array(saved))
}

// -----------------------------------------------------------------------------
// CI runs
// -----------------------------------------------------------------------------

/// Triggers CI for a commit, defaulting to the tip of the ref.
pub async fn ci_trigger(
    client: &RemoteClient,
    repo: &str,
    commit: Option<&str>,
    ref_name: Option<&str>,
) -> Result<Value> {
    let ref_name = match ref_name {
        Some(name) => name.to_string(),
        None => {
            let info = client.repo_info(repo).await?;
            let branch = text(&info, "default_branch").unwrap_or("main");
            format!("refs/heads/{branch}")
        }
    };
    let commit = match commit {
        Some(commit) => commit.to_string(),
        None => {
            let rev = ref_name.trim_start_matches("refs/heads/");
            let path = format!("{}?limit=1&rev={}", op(repo, "commits"), url_encode(rev));
            let tip = client.get_json(&path).await?;
            let tip = text(&tip[0], "oid").map(ToString::to_string);
            tip.ok_or_else(|| VecoError::NotFound(format!("no commits on {ref_name}")))?
        }
    };
    let payload = json!({ "commit": commit, "ref_name": ref_name });
    client.post_json(&op(repo, "ci/trigger"), &payload).await
}

/// Executes `veco repo ci run ...`.
pub async fn ci_run(client: &RemoteClient, action: &CiRunAction) -> Result<Value> {
    match action {
        CiRunAction::Ls {
            repo,
            branch,
            status,
            limit,
        } => {
            let mut path = format!("{}?limit={limit}", op(repo, "ci/runs"));
            for (key, value) in [("branch", branch), ("state", status)] {
                if let Some(value) = value {
                    path.push_str(&format!("&{key}={}", url_encode(value)));
                }
            }
            client.get_json(&path).await
        }
        CiRunAction::Show { repo, id } => get_run(client, repo, id).await,
        CiRunAction::Watch { repo, id, interval } => {
            let mut last = String::new();
            loop {
                let run = get_run(client, repo, id).await?;
                let status = text(&run, "status").unwrap_or("unknown").to_string();
                if !ACTIVE.contains(&status.as_str()) {
                    return Ok(run);
                }
                if status != last {
                    eprintln!("run {id}: {status}");
                    last = status;
                }
                tokio::time::sleep(Duration::from_secs(*interval)).await;
            }
        }
        CiRunAction::Log {
            repo,
            id,
            job,
            failed,
        } => {
            let run = get_run(client, repo, id).await?;
            let jobs = run["jobs"].as_array().into_iter().flatten();
            let jobs: Vec<&Value> = jobs
                .filter(|j| match job {
                    Some(want) => {
                        text(j, "id") == Some(want.as_str())
                            || text(j, "name") == Some(want.as_str())
                    }
                    None => !failed || text(j, "status") == Some("failed"),
                })
                .collect();
            if jobs.is_empty() {
                return Err(VecoError::NotFound(format!("no matching jobs in run {id}")));
            }
            let mut logs = Vec::new();
            for found in jobs {
                let job_id = text(found, "id").unwrap_or_default();
                let mut log = job_log(client, repo, id, job_id).await?;
                log["name"] = found["name"].clone();
                logs.push(log);
            }
            Ok(Value::Array(logs))
        }
        CiRunAction::Cancel { repo, id } => {
            let payload = json!({ "id": id });
            client
                .post_json(&op(repo, "ci/runs/cancel"), &payload)
                .await
        }
        CiRunAction::Rerun { repo, id } => rerun(client, repo, id).await,
    }
}

async fn get_run(client: &RemoteClient, repo: &str, id: &str) -> Result<Value> {
    let path = format!("{}?id={}", op(repo, "ci/runs"), url_encode(id));
    client.get_json(&path).await
}

/// Fetches the log of one job.
pub async fn job_log(client: &RemoteClient, repo: &str, run: &str, job: &str) -> Result<Value> {
    let path = format!(
        "/api/v1/veco/cast/jobs/{}/log?repo={}&run_id={}",
        url_encode(job),
        url_encode(repo),
        url_encode(run)
    );
    client.get_json(&path).await
}

/// Restarts a finished run.
pub async fn rerun(client: &RemoteClient, repo: &str, run: &str) -> Result<Value> {
    let path = format!("/api/v1/veco/cast/runs/{}/rebuild", url_encode(run));
    client.post_json(&path, &json!({ "repo": repo })).await
}

/// Returns whether a run finished without success.
pub fn run_failed(run: &Value) -> bool {
    let status = text(run, "status").unwrap_or_default();
    !ACTIVE.contains(&status) && !matches!(status, "succeeded" | "success")
}

// -----------------------------------------------------------------------------
// Search
// -----------------------------------------------------------------------------

/// Executes `veco workspace search ...`.
pub async fn search(client: &RemoteClient, cmd: &SearchCmd) -> Result<Value> {
    let (args, commits) = match (&cmd.scope, &cmd.args) {
        (Some(SearchScope::Repos { query, filter }), _) => {
            let mut filter = filter.clone();
            let words = [query.join(" "), filter.search.unwrap_or_default()];
            filter.search = Some(words.join(" "));
            return Ok(filter.apply(client.list_repos(None).await?));
        }
        (Some(SearchScope::Issues(args)), _) => {
            return search_tracker(client, "issues", args).await;
        }
        (Some(SearchScope::Patches(args)), _) => {
            return search_tracker(client, "patches", args).await;
        }
        (Some(SearchScope::Commits(args)), _) => (args, true),
        (Some(SearchScope::Code(args)), _) | (None, Some(args)) => (args, args.commits),
        (None, None) => return Err(VecoError::InvalidInput("a search query is required".into())),
    };
    let repo = args.repo.as_deref();
    client
        .search(&args.query, repo, commits, args.regex, args.limit)
        .await
}

async fn search_tracker(
    client: &RemoteClient,
    kind: &str,
    args: &TrackerSearchArgs,
) -> Result<Value> {
    let mut path = format!(
        "/api/v1/veco/search/{kind}?limit={}&q={}&state={}",
        args.limit,
        url_encode(&args.query.join(" ")),
        url_encode(&args.state)
    );
    let filters = [
        ("repo", &args.repo),
        ("author", &args.author),
        ("assignee", &args.assignee),
        ("reviewer", &args.reviewer),
        ("label", &args.label),
        ("milestone", &args.milestone),
    ];
    for (key, value) in filters {
        let Some(value) = value else { continue };
        let value = match value.as_str() {
            "@me" => whoami(client).await?,
            other => other.to_string(),
        };
        path.push_str(&format!("&{key}={}", url_encode(&value)));
    }
    client.get_json(&path).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_line_suffixes_are_split() {
        assert_eq!(split_lines("src/a.rs"), ("src/a.rs", None, None));
        assert_eq!(split_lines("src/a.rs:7"), ("src/a.rs", Some("7"), None));
        assert_eq!(split_lines("a:7-9"), ("a", Some("7"), Some("9")));
        assert_eq!(split_lines("a:b"), ("a:b", None, None));
    }

    #[test]
    fn repository_filters_combine() {
        let repos = json!([
            { "path": "a/web", "private": false, "archived": false, "topics": ["ui"],
              "primary_language": "Rust", "description": "Site" },
            { "path": "a/old", "private": true, "archived": true, "topics": [],
              "forked_from": "x", "description": "" },
        ]);
        let paths = |filter: RepoFilterArgs| -> Vec<String> {
            let kept = filter.apply(repos.clone());
            let kept = kept.as_array().unwrap().iter();
            kept.map(|r| r["path"].as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(paths(RepoFilterArgs::default()), ["a/web", "a/old"]);
        let public = RepoFilterArgs {
            visibility: Some("public".into()),
            topic: Some("UI".into()),
            language: Some("rust".into()),
            search: Some("site".into()),
            ..Default::default()
        };
        assert_eq!(paths(public), ["a/web"]);
        let forks = RepoFilterArgs {
            fork: true,
            archived: true,
            ..Default::default()
        };
        assert_eq!(paths(forks), ["a/old"]);
    }
}
