//! CLI subcommands for mirrors (`veco mirror`), webhooks (`veco webhook`), CI (`veco ci`), `veco doctor`, and `veco maint`.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use uuid::Uuid;

use crate::ci::CiEngine;
use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::events::EventBus;
use crate::maint::{
    compute_stats, create_verified_backup, prune_trash, run_commit_graph, run_doctor, run_fsck,
    run_gc, upload_backup_to_s3,
};
use crate::mirror::{MirrorEngine, trust_host_key};
use crate::path::RepoPath;
use crate::store::{MirrorDirection, StateStore};
use crate::webhooks::WebhookEngine;

// -----------------------------------------------------------------------------
// Mirror CLI
// -----------------------------------------------------------------------------

/// Git mirror management command.
#[derive(Debug, Args)]
pub struct MirrorCmd {
    /// Mirror subcommand.
    #[command(subcommand)]
    pub action: MirrorAction,
}

/// Mirror actions.
#[derive(Debug, Subcommand)]
pub enum MirrorAction {
    /// List configured mirrors (optionally scoped to one repository).
    Ls {
        /// Optional repository path.
        repo: Option<String>,
    },
    /// Show sync status across mirrors.
    Status {
        /// Optional repository path.
        repo: Option<String>,
    },
    /// Probe SSH/HTTPS reachability of a remote URL.
    Probe {
        /// Remote Git URL.
        #[arg(value_name = "URL")]
        mirror_url: String,
        /// Optional repository path for repo-scoped mirror permission evaluation.
        #[arg(long)]
        repo: Option<String>,
    },
    /// Add a mirror link to a repository.
    Add {
        /// Repository path.
        repo: String,
        /// Mirror name (e.g. `github`).
        #[arg(long, default_value = "origin")]
        name: String,
        /// Remote Git URL.
        #[arg(value_name = "URL")]
        mirror_url: String,
        /// Sync direction (`push`, `pull`, `two-way`).
        #[arg(long, default_value = "push")]
        direction: String,
    },
    /// Remove a mirror link by name or UUID.
    Rm {
        /// Repository path.
        repo: String,
        /// Mirror name or UUID.
        name_or_id: String,
    },
    /// Run 3-way merge-base sync on a repository's mirrors.
    Sync {
        /// Repository path.
        repo: String,
    },
    /// Trust an additional SSH host key line in `state_dir/mirror/known_hosts`.
    TrustHostkey {
        /// OpenSSH known_hosts line (`<host> <key-type> <base64>`).
        line: String,
    },
    /// View or set a user's default mirror namespace.
    Namespace {
        /// Username.
        user: String,
        /// Optional new default mirror namespace.
        namespace: Option<String>,
    },
}

// -----------------------------------------------------------------------------
// Webhook CLI
// -----------------------------------------------------------------------------

/// Webhook management command.
#[derive(Debug, Args)]
pub struct WebhookCmd {
    /// Webhook subcommand.
    #[command(subcommand)]
    pub action: WebhookAction,
}

/// Webhook actions.
#[derive(Debug, Subcommand)]
pub enum WebhookAction {
    /// List webhooks on a repository.
    Ls {
        /// Repository path.
        repo: String,
    },
    /// Add a webhook to a repository (validates URL against SSRF).
    Add {
        /// Repository path.
        repo: String,
        /// Target HTTP(S) URL.
        #[arg(value_name = "URL")]
        target_url: String,
        /// Comma-separated events (`push,issue,patch` or `*`).
        #[arg(long, default_value = "push")]
        events: String,
        /// Optional HMAC-SHA256 signing secret (stored in mode `0600` file).
        #[arg(long)]
        secret: Option<String>,
    },
    /// Remove a webhook by UUID.
    Rm {
        /// Repository path.
        repo: String,
        /// Webhook UUID.
        id: Uuid,
    },
    /// Send a test `ping` delivery to a webhook.
    Test {
        /// Repository path.
        repo: String,
        /// Webhook UUID.
        id: Uuid,
    },
    /// Show recent webhook deliveries.
    Deliveries {
        /// Optional repository path filter.
        #[arg(long)]
        repo: Option<String>,
        /// Maximum entries.
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
    /// Replay a previously logged delivery by its delivery UUID.
    Replay {
        /// Delivery UUID.
        delivery_id: Uuid,
        /// Optional repository path for repo-scoped replay endpoint.
        #[arg(long)]
        repo: Option<String>,
    },
}

// -----------------------------------------------------------------------------
// CI CLI
// -----------------------------------------------------------------------------

/// CI (`cast`) management command.
#[derive(Debug, Args)]
pub struct CiCmd {
    /// CI subcommand.
    #[command(subcommand)]
    pub action: CiAction,
}

/// CI actions.
#[derive(Debug, Subcommand)]
pub enum CiAction {
    /// List recorded CI statuses for a repository.
    Status {
        /// Repository path.
        repo: String,
        /// Optional commit SHA filter.
        #[arg(long)]
        commit: Option<String>,
    },
    /// Trigger a `cast` CI run for a commit.
    Trigger {
        /// Repository path.
        repo: String,
        /// Commit SHA (defaults to the tip of the ref).
        #[arg(long)]
        commit: Option<String>,
        /// Git ref name (defaults to the default branch).
        #[arg(long = "ref")]
        ref_name: Option<String>,
    },
    /// List, inspect, watch, cancel, or rerun `cast` runs and read their logs.
    Run {
        /// CI run action.
        #[command(subcommand)]
        action: CiRunAction,
    },
    /// Record or update a CI check status for a commit.
    Set {
        /// Repository path.
        repo: String,
        /// Commit SHA.
        #[arg(long)]
        commit: String,
        /// Check context name (e.g. `cast/build`).
        #[arg(long, default_value = "cast")]
        context: String,
        /// Status state (`pending`, `success`, `failure`, `error`).
        #[arg(long)]
        state: String,
        /// Optional target log URL.
        #[arg(long = "target-url", value_name = "URL")]
        target_url: Option<String>,
        /// Optional description.
        #[arg(long, default_value = "")]
        description: String,
    },
    /// Fetch plain-text build log for a Cast CI job (see `ci run log`).
    #[command(hide = true)]
    JobLog {
        /// Cast job ID.
        id: String,
        /// Repository path (required for remote servers).
        #[arg(long)]
        repo: Option<String>,
        /// Cast run ID (required for remote servers).
        #[arg(long)]
        run: Option<String>,
    },
    /// Trigger a Cast CI run rebuild (see `ci run rerun`).
    #[command(hide = true)]
    Rebuild {
        /// Cast run ID.
        id: String,
        /// Repository path (required for remote servers).
        #[arg(long)]
        repo: Option<String>,
    },
}

/// Cast CI run actions.
#[derive(Debug, Subcommand)]
pub enum CiRunAction {
    /// List recent runs.
    #[command(alias = "list")]
    Ls {
        /// Repository path.
        repo: String,
        /// Filter by branch.
        #[arg(short, long)]
        branch: Option<String>,
        /// Filter by status.
        #[arg(short, long)]
        status: Option<String>,
        /// Maximum runs to return.
        #[arg(short = 'L', long, default_value_t = 20)]
        limit: usize,
    },
    /// Show a run and its jobs.
    #[command(alias = "view", alias = "get")]
    Show {
        /// Repository path.
        repo: String,
        /// Cast run ID.
        id: String,
    },
    /// Wait for a run to finish, failing when the run fails.
    Watch {
        /// Repository path.
        repo: String,
        /// Cast run ID.
        id: String,
        /// Seconds between refreshes.
        #[arg(short, long, default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..))]
        interval: u64,
    },
    /// Print job logs of a run.
    #[command(alias = "logs")]
    Log {
        /// Repository path.
        repo: String,
        /// Cast run ID.
        id: String,
        /// Only this job (ID or name).
        #[arg(short, long)]
        job: Option<String>,
        /// Only failed jobs.
        #[arg(long, conflicts_with = "job")]
        failed: bool,
    },
    /// Cancel an active run.
    Cancel {
        /// Repository path.
        repo: String,
        /// Cast run ID.
        id: String,
    },
    /// Run a finished run again.
    Rerun {
        /// Repository path.
        repo: String,
        /// Cast run ID.
        id: String,
    },
}

// -----------------------------------------------------------------------------
// Maintenance CLI
// -----------------------------------------------------------------------------

/// Maintenance operations command (`veco maint`).
#[derive(Debug, Args)]
pub struct MaintCmd {
    /// Maintenance subcommand.
    #[command(subcommand)]
    pub action: MaintAction,
}

/// Maintenance actions.
#[derive(Debug, Subcommand)]
pub enum MaintAction {
    /// Run `git gc --auto` across one or all repositories.
    Gc {
        /// Optional single repository path.
        repo: Option<String>,
    },
    /// Run `git fsck --full --no-dangling` across one or all repositories.
    Fsck {
        /// Optional single repository path.
        repo: Option<String>,
    },
    /// Rebuild `commit-graph` across one or all repositories.
    CommitGraph {
        /// Optional single repository path.
        repo: Option<String>,
    },
    /// Show aggregate user, org, repo, COB, and disk usage stats.
    Stats,
    /// Permanently purge trashed repositories older than retention days.
    TrashPrune {
        /// Override retention days from config.
        #[arg(long)]
        days: Option<u64>,
    },
    /// Create and verify a `.tar.gz` backup of `state_dir` and `repos_dir` (with optional S3 upload).
    Backup {
        /// Output `.tar.gz` file path.
        output: PathBuf,
        /// Optional S3-compatible endpoint URL override (e.g. `https://s3.example.com`).
        #[arg(long)]
        s3_endpoint: Option<String>,
        /// Optional S3 target bucket override.
        #[arg(long)]
        s3_bucket: Option<String>,
        /// Optional S3 object key prefix override.
        #[arg(long)]
        s3_prefix: Option<String>,
        /// Optional S3 signing region override (defaults to `us-east-1`).
        #[arg(long)]
        s3_region: Option<String>,
        /// Optional path to file containing S3 access key ID.
        #[arg(long)]
        s3_access_key_file: Option<PathBuf>,
        /// Optional path to file containing S3 secret access key.
        #[arg(long)]
        s3_secret_key_file: Option<PathBuf>,
        /// Optional ephemeral S3 credential exchange URL.
        #[arg(long)]
        s3_credentials_url: Option<String>,
        /// Optional path to Bearer token file for `--s3-credentials-url`.
        #[arg(long)]
        s3_token_file: Option<PathBuf>,
    },
}

/// Handles `veco mirror ...`.
pub async fn handle_mirror(
    cmd: MirrorCmd,
    cfg: &VecoConfig,
    store: &StateStore,
    json: bool,
) -> Result<()> {
    let eng = MirrorEngine::new(cfg.clone(), store.clone());
    match cmd.action {
        MirrorAction::Ls { repo } | MirrorAction::Status { repo } => {
            let rp = repo.as_deref().map(RepoPath::parse).transpose()?;
            let list = eng.list_mirrors(rp.as_ref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
                return Ok(());
            }
            for (path, m) in list {
                println!(
                    "{:<28} {:<12} {:?}  {:?}  {}",
                    path, m.name, m.direction, m.state, m.remote_url
                );
            }
            Ok(())
        }
        MirrorAction::Probe { mirror_url, .. } => {
            let rep = eng.probe(&mirror_url).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "{} reachable={} latency={}ms refs={}",
                    rep.remote_url, rep.reachable, rep.latency_ms, rep.ref_count
                );
            }
            Ok(())
        }
        MirrorAction::Add {
            repo,
            name,
            mirror_url,
            direction,
        } => {
            let dir = match direction.to_ascii_lowercase().as_str() {
                "push" => MirrorDirection::Push,
                "pull" => MirrorDirection::Pull,
                "two-way" | "two_way" | "twoway" | "both" => MirrorDirection::TwoWay,
                other => {
                    return Err(VecoError::InvalidInput(format!(
                        "invalid mirror direction: {other}"
                    )));
                }
            };
            let link = eng.add_mirror(&RepoPath::parse(&repo)?, &name, &mirror_url, dir)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&link)?);
            } else {
                println!(
                    "added mirror {} ({:?}) -> {}",
                    link.name, link.direction, link.remote_url
                );
            }
            Ok(())
        }
        MirrorAction::Rm { repo, name_or_id } => {
            let removed = eng.remove_mirror(&RepoPath::parse(&repo)?, &name_or_id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&removed)?);
            } else {
                println!("removed mirror {}", removed.name);
            }
            Ok(())
        }
        MirrorAction::Sync { repo } => {
            let reports = eng.sync_repo(&RepoPath::parse(&repo)?)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&reports)?);
                return Ok(());
            }
            for r in reports {
                println!(
                    "{} ({}) state={:?} pushed={} pulled={} diverged={}",
                    r.repo_path,
                    r.mirror_name,
                    r.state,
                    r.pushed_branches.len(),
                    r.pulled_branches.len(),
                    r.diverged_branches.len()
                );
            }
            Ok(())
        }
        MirrorAction::TrustHostkey { line } => {
            let path = trust_host_key(cfg, &line)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "known_hosts": path }))?
                );
            } else {
                println!("trusted host key in {}", path.display());
            }
            Ok(())
        }
        MirrorAction::Namespace { user, namespace } => {
            let ns = eng.set_user_namespace(&user, namespace.as_deref())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "user": user,
                        "mirror_namespace": ns,
                    }))?
                );
            } else {
                println!("{user}: {}", ns.as_deref().unwrap_or("-"));
            }
            Ok(())
        }
    }
}

/// Handles `veco webhook ...`.
pub async fn handle_webhook(
    cmd: WebhookCmd,
    cfg: &VecoConfig,
    store: &StateStore,
    json: bool,
) -> Result<()> {
    let eng = WebhookEngine::new(cfg.clone(), store.clone());
    match cmd.action {
        WebhookAction::Ls { repo } => {
            let list = eng.list_webhooks(&RepoPath::parse(&repo)?)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
                return Ok(());
            }
            for w in list {
                println!(
                    "{}  active={:<5}  {:?}  {}",
                    w.id, w.active, w.events, w.url
                );
            }
            Ok(())
        }
        WebhookAction::Add {
            repo,
            target_url,
            events,
            secret,
        } => {
            let evs: Vec<String> = events
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            let wh = eng.add_webhook(&RepoPath::parse(&repo)?, &target_url, evs, secret)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&wh)?);
            } else {
                println!("added webhook {} -> {}", wh.id, wh.url);
            }
            Ok(())
        }
        WebhookAction::Rm { repo, id } => {
            let removed = eng.remove_webhook(&RepoPath::parse(&repo)?, id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&removed)?);
            } else {
                println!("removed webhook {}", removed.id);
            }
            Ok(())
        }
        WebhookAction::Test { repo, id } => {
            let d = eng.test_webhook(&RepoPath::parse(&repo)?, id).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&d)?);
            } else {
                println!(
                    "delivery {} success={} status={:?} attempts={}",
                    d.id, d.success, d.status_code, d.attempts
                );
            }
            Ok(())
        }
        WebhookAction::Deliveries { repo, limit } => {
            let repo_uuid = match repo {
                Some(p) => store
                    .get_repo_by_path(&RepoPath::parse(&p)?)?
                    .map(|r| r.uuid),
                None => None,
            };
            let list = eng.list_deliveries(repo_uuid, limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
                return Ok(());
            }
            for d in list {
                println!(
                    "{}  {}  ok={:<5}  status={:?}  {}",
                    d.id, d.event, d.success, d.status_code, d.url
                );
            }
            Ok(())
        }
        WebhookAction::Replay { delivery_id, .. } => {
            let orig = eng
                .list_deliveries(None, 0)?
                .into_iter()
                .find(|d| d.id == delivery_id)
                .ok_or_else(|| VecoError::NotFound(format!("delivery not found: {delivery_id}")))?;
            let d = eng.replay_delivery(orig.repo_uuid, delivery_id).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&d)?);
            } else {
                println!(
                    "replayed -> {} success={} status={:?}",
                    d.id, d.success, d.status_code
                );
            }
            Ok(())
        }
    }
}

/// Handles `veco ci ...`.
pub async fn handle_ci(
    cmd: CiCmd,
    cfg: &VecoConfig,
    store: &StateStore,
    bus: &EventBus,
    actor: &str,
    json: bool,
) -> Result<()> {
    let ci = CiEngine::new(cfg.clone(), store.clone(), bus.clone());
    match cmd.action {
        CiAction::Status { repo, commit } => {
            let list = ci.list_statuses(&RepoPath::parse(&repo)?, commit.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
                return Ok(());
            }
            for s in list {
                println!(
                    "{}  {:<16}  {:<8}  {}",
                    &s.commit[..7.min(s.commit.len())],
                    s.context,
                    s.state,
                    s.description
                );
            }
            Ok(())
        }
        CiAction::Trigger {
            repo,
            commit,
            ref_name,
        } => {
            let commit =
                commit.ok_or_else(|| VecoError::InvalidInput("--commit is required".into()))?;
            let ref_name = ref_name.unwrap_or_else(|| "refs/heads/main".into());
            let rep = ci
                .trigger(&RepoPath::parse(&repo)?, &commit, &ref_name, actor)
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "ci trigger {} triggered={} ({})",
                    rep.repo_path, rep.triggered, rep.detail
                );
            }
            Ok(())
        }
        CiAction::Set {
            repo,
            commit,
            context,
            state,
            target_url,
            description,
        } => {
            let rec = ci.record_status(
                &RepoPath::parse(&repo)?,
                &commit,
                &context,
                &state,
                target_url,
                &description,
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rec)?);
            } else {
                println!("recorded {} {}={}", rec.commit, rec.context, rec.state);
            }
            Ok(())
        }
        CiAction::Run { .. } => Err(crate::cli::radicle::needs_server()),
        CiAction::JobLog { id, .. } => {
            let log = crate::integrations::CastIntegration::fetch_job_log(cfg, &id).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&log)?);
            } else {
                print!("{}", log.log.as_deref().unwrap_or(""));
            }
            Ok(())
        }
        CiAction::Rebuild { id, .. } => {
            let rep = crate::integrations::CastIntegration::trigger_rebuild(cfg, &id).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!("triggered rebuild for run {id}");
            }
            Ok(())
        }
    }
}

/// Handles `veco doctor`.
pub fn handle_doctor(cfg: &VecoConfig, store: &StateStore, json: bool) -> Result<()> {
    let rep = run_doctor(cfg, store)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&rep)?);
    } else {
        for c in &rep.checks {
            println!(
                "[{:<4}] {:<18} {}",
                c.status.to_uppercase(),
                c.name,
                c.detail
            );
        }
    }
    if !rep.ok {
        return Err(VecoError::Internal("doctor reported failing checks".into()));
    }
    Ok(())
}

/// Handles `veco maint ...`.
pub async fn handle_maint(
    cmd: MaintCmd,
    cfg: &VecoConfig,
    store: &StateStore,
    json: bool,
) -> Result<()> {
    match cmd.action {
        MaintAction::Gc { repo } => {
            let rp = repo.as_deref().map(RepoPath::parse).transpose()?;
            let res = run_gc(cfg, store, rp.as_ref())?;
            emit_maint(&res, json)
        }
        MaintAction::Fsck { repo } => {
            let rp = repo.as_deref().map(RepoPath::parse).transpose()?;
            let res = run_fsck(cfg, store, rp.as_ref())?;
            emit_maint(&res, json)
        }
        MaintAction::CommitGraph { repo } => {
            let rp = repo.as_deref().map(RepoPath::parse).transpose()?;
            let res = run_commit_graph(cfg, store, rp.as_ref())?;
            emit_maint(&res, json)
        }
        MaintAction::Stats => {
            let st = compute_stats(cfg, store)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                println!(
                    "users={} orgs={} repos={} trash={} issues={} patches={} repos_bytes={} state_bytes={}",
                    st.users,
                    st.orgs,
                    st.repos,
                    st.trash_entries,
                    st.total_issues,
                    st.total_patches,
                    st.repos_bytes,
                    st.state_bytes
                );
            }
            Ok(())
        }
        MaintAction::TrashPrune { days } => {
            let purged = prune_trash(cfg, store, days)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&purged)?);
            } else {
                println!("purged {} expired trash entry(s)", purged.len());
            }
            Ok(())
        }
        MaintAction::Backup {
            output,
            s3_endpoint,
            s3_bucket,
            s3_prefix,
            s3_region,
            s3_access_key_file,
            s3_secret_key_file,
            s3_credentials_url,
            s3_token_file,
        } => {
            let mut rep = create_verified_backup(cfg, &output)?;
            let has_s3_cli = s3_endpoint.is_some()
                || s3_bucket.is_some()
                || s3_prefix.is_some()
                || s3_region.is_some()
                || s3_access_key_file.is_some()
                || s3_secret_key_file.is_some()
                || s3_credentials_url.is_some()
                || s3_token_file.is_some();
            if has_s3_cli || cfg.backup.s3.is_some() {
                let mut s3_cfg = cfg.backup.s3.clone().unwrap_or_default();
                if let Some(v) = s3_endpoint {
                    s3_cfg.endpoint = v;
                }
                if let Some(v) = s3_bucket {
                    s3_cfg.bucket = v;
                }
                if let Some(v) = s3_prefix {
                    s3_cfg.prefix = v;
                }
                if let Some(v) = s3_region {
                    s3_cfg.region = v;
                }
                if let Some(v) = s3_access_key_file {
                    s3_cfg.access_key_file = Some(v);
                }
                if let Some(v) = s3_secret_key_file {
                    s3_cfg.secret_key_file = Some(v);
                }
                if let Some(v) = s3_credentials_url {
                    s3_cfg.credentials_url = Some(v);
                }
                if let Some(v) = s3_token_file {
                    s3_cfg.token_file = Some(v);
                }
                if !s3_cfg.endpoint.trim().is_empty() || !s3_cfg.bucket.trim().is_empty() {
                    let uri = upload_backup_to_s3(&s3_cfg, &output, &rep.sha256).await?;
                    rep.s3_uri = Some(uri);
                }
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else if let Some(ref s3_uri) = rep.s3_uri {
                println!(
                    "verified backup {} ({} bytes, {} entries, sha256={}, uploaded={})",
                    rep.output.display(),
                    rep.bytes,
                    rep.entries_verified,
                    rep.sha256,
                    s3_uri
                );
            } else {
                println!(
                    "verified backup {} ({} bytes, {} entries, sha256={})",
                    rep.output.display(),
                    rep.bytes,
                    rep.entries_verified,
                    rep.sha256
                );
            }
            Ok(())
        }
    }
}

fn emit_maint(results: &[crate::maint::MaintTaskResult], json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(results)?);
        return Ok(());
    }
    for r in results {
        println!(
            "{:<32} {:<12} ok={:<5} {}",
            r.repo_path, r.operation, r.ok, r.detail
        );
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Live Event Stream CLI (`veco events tail`)
// -----------------------------------------------------------------------------

/// Real-time event stream command (`veco events`).
#[derive(Debug, Args)]
pub struct EventsCmd {
    /// Events subcommand.
    #[command(subcommand)]
    pub action: EventsAction,
}

/// Event stream actions.
#[derive(Debug, Subcommand)]
pub enum EventsAction {
    /// Tail live ACL-filtered server events over SSE (or local push log when `--local`).
    Tail {
        /// Optional repository or namespace filter.
        #[arg(long)]
        repo: Option<String>,
        /// Optional comma-separated event types (`push,cob_changed,ci_status_updated,...`).
        #[arg(long = "type")]
        event_type: Option<String>,
        /// Stop after receiving N events (0 = unlimited).
        #[arg(long, default_value_t = 0)]
        count: usize,
    },
}

/// Streams SSE events from a remote veco server.
pub async fn handle_events_remote(
    base_url: &str,
    token: Option<&str>,
    cmd: &EventsCmd,
    json: bool,
) -> Result<()> {
    let EventsAction::Tail {
        repo,
        event_type,
        count,
    } = &cmd.action;
    let mut url = format!("{}/api/v1/veco/events?", base_url.trim_end_matches('/'));
    if let Some(r) = repo {
        url.push_str(&format!("repo={}&", crate::cli::client::url_encode(r)));
    }
    if let Some(t) = event_type {
        url.push_str(&format!("type={}&", crate::cli::client::url_encode(t)));
    }
    let url = url.trim_end_matches(['?', '&']).to_string();

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    let mut req = client.get(&url).header("accept", "text/event-stream");
    if let Some(tok) = token {
        req = req.bearer_auth(tok);
    }
    let mut resp = req
        .send()
        .await
        .map_err(|e| VecoError::Internal(format!("SSE connection failed: {e}")))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err(VecoError::Internal(format!("HTTP {status}: {text}")));
    }

    let mut buf = String::new();
    let mut received = 0usize;
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| VecoError::Internal(format!("SSE stream read error: {e}")))?
    {
        buf.push_str(&String::from_utf8_lossy(&chunk));
        while let Some(pos) = buf.find('\n') {
            let line = buf[..pos].trim_end_matches('\r').to_string();
            buf.drain(..=pos);
            if let Some(data) = line.strip_prefix("data:") {
                let payload = data.trim();
                if payload.is_empty() {
                    continue;
                }
                if json {
                    println!("{payload}");
                } else if let Ok(v) = serde_json::from_str::<serde_json::Value>(payload) {
                    let kind = v.get("type").and_then(|x| x.as_str()).unwrap_or("event");
                    println!("[{kind}] {payload}");
                } else {
                    println!("{payload}");
                }
                received += 1;
                if *count > 0 && received >= *count {
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

/// Prints recent local push log entries when `veco events tail` runs in `--local` mode.
pub fn handle_events_local(cmd: &EventsCmd, cfg: &VecoConfig, json: bool) -> Result<()> {
    let EventsAction::Tail { repo, count, .. } = &cmd.action;
    let log_path = cfg.state_dir.join("logs").join("push.jsonl");
    if !log_path.exists() {
        if json {
            println!("[]");
        }
        return Ok(());
    }
    let text = std::fs::read_to_string(&log_path)?;
    let mut lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if let Some(rf) = repo {
        let lower = rf.to_ascii_lowercase();
        lines.retain(|l| l.to_ascii_lowercase().contains(&lower));
    }
    let limit = if *count > 0 { *count } else { 20 };
    let start = lines.len().saturating_sub(limit);
    for line in &lines[start..] {
        if json {
            println!("{line}");
        } else {
            println!("[push] {line}");
        }
    }
    Ok(())
}
