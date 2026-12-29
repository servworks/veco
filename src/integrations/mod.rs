//! Native ecosystem integrations for Cast, Bank, Gate, Radicle, and unified commit traceability.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::str::FromStr;
use std::time::Duration;

use chrono::{DateTime, TimeZone, Utc};
use gix::bstr::ByteSlice;
use radicle::identity::RepoId;
use radicle::storage::ReadStorage as _;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::acl::{AclEngine, AuthzRequest, Policy};
use crate::auth::Principal;
use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::git::read::{CommitInfo, commit_to_info, list_tags, open_gix, resolve_commit_oid};
use crate::git::write::validate_release_link_url;
use crate::path::RepoPath;
use crate::radicle::RadicleEngine;
use crate::radicle::node::ensure_profile;
use crate::store::{CiStatusRecord, DeploymentRecord, StateStore, UserRecord};

const INTEGRATION_TIMEOUT_SECS: u64 = 10;
const MAX_DEPLOYMENTS_PER_REPO: usize = 500;
const MAX_RUNS_PER_COMMIT: usize = 10;
const MAX_GATE_SUBJECT_BYTES: usize = 256;

// -----------------------------------------------------------------------------
// Shared Graceful-Degradation Status
// -----------------------------------------------------------------------------

/// Explicit availability and evidence status reported by every ecosystem integration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrationStatus {
    /// Integration is configured, reachable, and returned matching evidence.
    Ok,
    /// Integration is disabled or has no configured upstream endpoint.
    NotConfigured,
    /// Integration was checked cleanly, but no matching evidence exists for the query.
    NoEvidence,
    /// Upstream service or local daemon could not be reached (timeout, offline, or HTTP 5xx).
    Unavailable,
    /// Upstream returned an explicit failure condition (failed build/check or HTTP 4xx error).
    Failed,
}

fn build_http_client() -> Client {
    Client::builder()
        .timeout(Duration::from_secs(INTEGRATION_TIMEOUT_SECS))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_else(|_| Client::new())
}

fn resolve_cast_token(cfg: &VecoConfig) -> Result<Option<String>> {
    if let Some(tok) = cfg.ci.load_effective_token()? {
        return Ok(Some(tok));
    }
    Ok(std::env::var("CAST_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty()))
}

fn resolve_bank_token(cfg: &VecoConfig) -> Result<Option<String>> {
    if let Some(tok) = cfg.load_lfs_token()? {
        return Ok(Some(tok));
    }
    if let Some(tok) = cfg.ci.load_bank_token()? {
        return Ok(Some(tok));
    }
    Ok(std::env::var("BANK_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty()))
}

fn validate_path_id(label: &str, raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(VecoError::InvalidInput(format!("invalid {label}: '{raw}'")));
    }
    Ok(trimmed.to_string())
}

fn commit_matches(candidate: &str, target: &str) -> bool {
    !target.trim().is_empty() && candidate.trim().eq_ignore_ascii_case(target.trim())
}

fn parse_json_timestamp(val: Option<&Value>) -> Option<DateTime<Utc>> {
    let v = val?;
    if let Some(secs) = v.as_i64() {
        return Utc.timestamp_opt(secs, 0).single();
    }
    if let Some(s) = v.as_str() {
        if let Ok(dt) = DateTime::parse_from_rfc3339(s.trim()) {
            return Some(dt.with_timezone(&Utc));
        }
        if let Ok(secs) = s.trim().parse::<i64>() {
            return Utc.timestamp_opt(secs, 0).single();
        }
    }
    None
}

// -----------------------------------------------------------------------------
// 1. Cast Integration (Runs, Jobs, Logs, Rebuild, Deployments)
// -----------------------------------------------------------------------------

/// Single test or build failure surfaced from a Cast job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CastTestFailure {
    /// Test or job attribute name that failed.
    pub name: String,
    /// Optional test suite or system label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suite: Option<String>,
    /// Failure message or diagnostic excerpt.
    pub message: String,
}

/// Inline job summary returned inside a `CastRunInfo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CastJobInfo {
    /// Cast job identifier.
    pub id: String,
    /// Job display name or Nix attribute path.
    pub name: String,
    /// Target architecture/system (e.g. `x86_64-linux`), if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<String>,
    /// Job execution state (`queued`, `building`, `succeeded`, `cached`, `failed`, `cancelled`, etc.).
    pub status: String,
    /// Optional cache status (`hit`, `miss`, `built`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_status: Option<String>,
    /// Optional builder host name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder: Option<String>,
    /// Optional Cast log identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_id: Option<String>,
    /// Optional failure error message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Job start timestamp, if started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<DateTime<Utc>>,
    /// Job finish timestamp, if completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    /// Extracted test failures associated with this job.
    #[serde(default)]
    pub test_failures: Vec<CastTestFailure>,
}

/// Cast build run enriched with inline jobs and test failures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CastRunInfo {
    /// Cast run identifier.
    pub id: String,
    /// Repository canonical path associated with the run.
    pub repo_path: String,
    /// Branch or ref name built by this run.
    pub branch: String,
    /// Commit SHA built by this run.
    pub commit_oid: String,
    /// Run status (`queued`, `evaluating`, `building`, `succeeded`, `failed`, `cancelled`).
    pub status: String,
    /// Deep link to the run on the Cast server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Optional run-level evaluation or execution error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Creation timestamp, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<DateTime<Utc>>,
    /// Execution start timestamp, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<DateTime<Utc>>,
    /// Execution finish timestamp, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    /// Jobs belonging to this run.
    #[serde(default)]
    pub jobs: Vec<CastJobInfo>,
    /// Aggregated test failures across all jobs in this run.
    #[serde(default)]
    pub test_failures: Vec<CastTestFailure>,
}

/// Combined Cast run query result merged with locally recorded `ci_statuses`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CastCommitRunsReport {
    /// Explicit integration status distinguishing unconfigured/no-evidence/unavailable from failure.
    pub status: IntegrationStatus,
    /// Human-readable status explanation.
    pub detail: String,
    /// Canonical repository path.
    pub repo_path: String,
    /// Target commit SHA.
    pub commit_oid: String,
    /// Matching Cast runs with inline jobs and test failures.
    pub runs: Vec<CastRunInfo>,
    /// Locally recorded `CiStatusRecord` entries matching `commit_oid`.
    pub ci_statuses: Vec<CiStatusRecord>,
}

/// Inline Cast job log proxy response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CastJobLogReport {
    /// Explicit integration status.
    pub status: IntegrationStatus,
    /// Human-readable status explanation.
    pub detail: String,
    /// Requested Cast job identifier.
    pub job_id: String,
    /// Plain-text build log output when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<String>,
}

/// Cast run rebuild (`POST /api/v1/runs/{id}/restart`) response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CastRebuildReport {
    /// Explicit integration status.
    pub status: IntegrationStatus,
    /// Human-readable status explanation.
    pub detail: String,
    /// Original Cast run identifier requested for restart.
    pub run_id: String,
    /// New or restarted Cast run identifier if returned by Cast.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_run_id: Option<String>,
}

/// Cast CI server and deployment history integration.
#[derive(Debug, Clone, Default)]
pub struct CastIntegration;

impl CastIntegration {
    /// Fetches matching Cast runs, inline jobs, test failures, and locally recorded `ci_statuses` for a commit.
    pub async fn fetch_commit_runs(
        cfg: &VecoConfig,
        repo_path: &RepoPath,
        commit_oid: &str,
    ) -> Result<CastCommitRunsReport> {
        let store = StateStore::open(&cfg.state_dir)?;
        Self::fetch_commit_runs_with_store(cfg, &store, repo_path, commit_oid).await
    }

    /// Fetches matching Cast runs using an already-opened `StateStore` and merges local `ci_statuses`.
    pub async fn fetch_commit_runs_with_store(
        cfg: &VecoConfig,
        store: &StateStore,
        repo_path: &RepoPath,
        commit_oid: &str,
    ) -> Result<CastCommitRunsReport> {
        let parent = repo_path.parent_repo();
        let canonical = parent.canonical();
        let commit_clean = commit_oid.trim().to_string();

        let local_statuses: Vec<CiStatusRecord> = store
            .get_repo_by_path(&parent)?
            .map(|rec| {
                let mut list: Vec<CiStatusRecord> = rec
                    .ci_statuses
                    .into_iter()
                    .filter(|s| commit_matches(&s.commit, &commit_clean))
                    .collect();
                list.sort_by_key(|a| std::cmp::Reverse(a.updated_at));
                list
            })
            .unwrap_or_default();

        let Some(raw_url) = cfg
            .ci
            .effective_url()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            let (status, detail) = if local_statuses.is_empty() {
                (
                    IntegrationStatus::NotConfigured,
                    "ci.cast_url is not configured".to_string(),
                )
            } else if has_failed_ci_status(&local_statuses) {
                (
                    IntegrationStatus::Failed,
                    "ci.cast_url is not configured; local CI status reports failure".to_string(),
                )
            } else {
                (
                    IntegrationStatus::Ok,
                    "ci.cast_url is not configured; showing locally recorded CI statuses"
                        .to_string(),
                )
            };
            return Ok(CastCommitRunsReport {
                status,
                detail,
                repo_path: canonical,
                commit_oid: commit_clean,
                runs: Vec::new(),
                ci_statuses: local_statuses,
            });
        };

        let token = match resolve_cast_token(cfg) {
            Ok(tok) => tok,
            Err(err) => {
                return Ok(CastCommitRunsReport {
                    status: IntegrationStatus::Failed,
                    detail: format!("failed to load Cast token: {err}"),
                    repo_path: canonical,
                    commit_oid: commit_clean,
                    runs: Vec::new(),
                    ci_statuses: local_statuses,
                });
            }
        };

        let base = raw_url.trim_end_matches('/');
        let client = build_http_client();
        let runs_url = format!("{base}/api/v1/runs");
        let mut req = client.get(&runs_url);
        if let Some(ref tok) = token {
            req = req.bearer_auth(tok);
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(err) => {
                return Ok(CastCommitRunsReport {
                    status: IntegrationStatus::Unavailable,
                    detail: format!("cast unreachable: {err}"),
                    repo_path: canonical,
                    commit_oid: commit_clean,
                    runs: Vec::new(),
                    ci_statuses: local_statuses,
                });
            }
        };

        let http_status = resp.status();
        if http_status.is_server_error() {
            return Ok(CastCommitRunsReport {
                status: IntegrationStatus::Unavailable,
                detail: format!("cast server error: HTTP {}", http_status.as_u16()),
                repo_path: canonical,
                commit_oid: commit_clean,
                runs: Vec::new(),
                ci_statuses: local_statuses,
            });
        }
        if !http_status.is_success() {
            return Ok(CastCommitRunsReport {
                status: IntegrationStatus::Failed,
                detail: format!("cast request rejected: HTTP {}", http_status.as_u16()),
                repo_path: canonical,
                commit_oid: commit_clean,
                runs: Vec::new(),
                ci_statuses: local_statuses,
            });
        }

        let payload: Value = match resp.json().await {
            Ok(v) => v,
            Err(err) => {
                return Ok(CastCommitRunsReport {
                    status: IntegrationStatus::Failed,
                    detail: format!("invalid JSON from cast /api/v1/runs: {err}"),
                    repo_path: canonical,
                    commit_oid: commit_clean,
                    runs: Vec::new(),
                    ci_statuses: local_statuses,
                });
            }
        };

        let raw_runs: Vec<Value> = if let Some(arr) = payload.as_array() {
            arr.clone()
        } else if let Some(arr) = payload.get("runs").and_then(|v| v.as_array()) {
            arr.clone()
        } else {
            Vec::new()
        };

        let needs_repo_map = raw_runs.iter().any(|r| {
            extract_run_commit(r).is_some_and(|c| commit_matches(c, &commit_clean))
                && extract_run_repo_path(r).is_none()
                && r.get("repo_id").and_then(|v| v.as_str()).is_some()
        });
        let repo_id_map = if needs_repo_map {
            fetch_cast_repo_map(&client, base, token.as_deref()).await
        } else {
            HashMap::new()
        };

        let mut matched_runs = Vec::new();
        for run_val in raw_runs {
            if matched_runs.len() >= MAX_RUNS_PER_COMMIT {
                break;
            }
            let Some(run_commit) = extract_run_commit(&run_val) else {
                continue;
            };
            if !commit_matches(run_commit, &commit_clean) {
                continue;
            }

            let resolved_repo = extract_run_repo_path(&run_val).or_else(|| {
                run_val
                    .get("repo_id")
                    .and_then(|v| v.as_str())
                    .and_then(|id| repo_id_map.get(id).cloned())
            });
            if !resolved_repo
                .as_deref()
                .is_some_and(|rpath| rpath.eq_ignore_ascii_case(&canonical))
            {
                continue;
            }

            let run_id = run_val
                .get("id")
                .or_else(|| run_val.get("run_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if run_id.is_empty() {
                continue;
            }

            let mut jobs = parse_cast_jobs_from_value(run_val.get("jobs"));
            if jobs.is_empty() {
                jobs = fetch_cast_run_jobs(&client, base, token.as_deref(), &run_id).await;
            }
            let mut test_failures: Vec<CastTestFailure> = jobs
                .iter()
                .flat_map(|j| j.test_failures.iter().cloned())
                .collect();
            if let Some(top_failures) = run_val.get("test_failures").and_then(|v| v.as_array()) {
                for tf in top_failures {
                    if let Some(parsed) = parse_test_failure(tf) {
                        test_failures.push(parsed);
                    }
                }
            }

            let status_str = run_val
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            let branch = run_val
                .get("branch")
                .or_else(|| run_val.get("ref"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let url = run_val
                .get("url")
                .and_then(|v| v.as_str())
                .map(ToString::to_string)
                .or_else(|| Some(format!("{base}/runs/{run_id}")));

            matched_runs.push(CastRunInfo {
                id: run_id,
                repo_path: resolved_repo.unwrap_or_else(|| canonical.clone()),
                branch,
                commit_oid: run_commit.to_string(),
                status: status_str,
                url,
                error: run_val
                    .get("error")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string),
                created_at: parse_json_timestamp(run_val.get("created_at")),
                started_at: parse_json_timestamp(run_val.get("started_at")),
                finished_at: parse_json_timestamp(run_val.get("finished_at")),
                jobs,
                test_failures,
            });
        }

        let (status, detail) = if matched_runs.is_empty() && local_statuses.is_empty() {
            (
                IntegrationStatus::NoEvidence,
                "no Cast runs or CI statuses recorded for this commit".to_string(),
            )
        } else if matched_runs
            .iter()
            .any(|r| is_failed_run_status(&r.status) || !r.test_failures.is_empty())
            || (matched_runs.is_empty() && has_failed_ci_status(&local_statuses))
        {
            (
                IntegrationStatus::Failed,
                format!(
                    "found {} Cast run(s) and {} local status(es) with failures",
                    matched_runs.len(),
                    local_statuses.len()
                ),
            )
        } else {
            (
                IntegrationStatus::Ok,
                format!(
                    "found {} Cast run(s) and {} local status(es)",
                    matched_runs.len(),
                    local_statuses.len()
                ),
            )
        };

        Ok(CastCommitRunsReport {
            status,
            detail,
            repo_path: canonical,
            commit_oid: commit_clean,
            runs: matched_runs,
            ci_statuses: local_statuses,
        })
    }

    pub(crate) async fn verify_run(
        cfg: &VecoConfig,
        repo: &RepoPath,
        run_id: &str,
        job: Option<&str>,
    ) -> Result<()> {
        let id = validate_path_id("Cast run", run_id)?;
        let base = cfg
            .ci
            .effective_url()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| VecoError::ServiceUnavailable("Cast is not configured".into()))?
            .trim_end_matches('/');
        let token = resolve_cast_token(cfg)?;
        let client = build_http_client();
        let mut req = client.get(format!("{base}/api/v1/runs/{id}"));
        if let Some(tok) = &token {
            req = req.bearer_auth(tok);
        }
        let unavailable = |_| VecoError::ServiceUnavailable("unable to verify Cast run".into());
        let run = req
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(unavailable)?
            .json::<Value>()
            .await
            .map_err(unavailable)?;
        let path = if let Some(repo_id) = run["repo_id"].as_str() {
            fetch_cast_repo_map(&client, base, token.as_deref())
                .await
                .remove(repo_id)
        } else {
            extract_run_repo_path(&run)
        };
        if run["id"].as_str() != Some(&id) || path.as_deref() != Some(&repo.canonical()) {
            return Err(VecoError::Forbidden(
                "Cast run is not associated with this repository".into(),
            ));
        }
        if let Some(job_id) = job {
            let job_id = validate_path_id("Cast job", job_id)?;
            if !fetch_cast_run_jobs(&client, base, token.as_deref(), &id)
                .await
                .iter()
                .any(|j| j.id == job_id)
            {
                return Err(VecoError::Forbidden(
                    "Cast job does not belong to this run".into(),
                ));
            }
        }
        Ok(())
    }

    /// Lists recent Cast runs of a repository, newest first.
    pub async fn list_runs(
        cfg: &VecoConfig,
        repo: &RepoPath,
        branch: Option<&str>,
        status: Option<&str>,
        limit: usize,
    ) -> Result<Vec<CastRunInfo>> {
        let canonical = repo.parent_repo().canonical();
        let mut query = vec![("repo", canonical.clone()), ("limit", limit.to_string())];
        query.extend(branch.map(|b| ("branch", b.to_string())));
        query.extend(status.map(|s| ("status", s.to_string())));
        let query = query
            .iter()
            .map(|(k, v)| format!("{k}={}", crate::cli::client::url_encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        let path = format!("/api/v1/runs?{query}");
        let (base, payload) = cast_request(cfg, reqwest::Method::GET, &path).await?;
        let runs = payload
            .as_array()
            .or_else(|| payload.get("runs").and_then(Value::as_array))
            .cloned()
            .unwrap_or_default();
        Ok(runs
            .iter()
            .map(|run| parse_run_info(run, &base, &canonical))
            .collect())
    }

    /// Fetches one Cast run with its jobs after verifying that it belongs to `repo`.
    pub async fn get_run(cfg: &VecoConfig, repo: &RepoPath, run_id: &str) -> Result<CastRunInfo> {
        let id = validate_path_id("Cast run", run_id)?;
        Self::verify_run(cfg, repo, &id, None).await?;
        let path = format!("/api/v1/runs/{id}");
        let (base, run) = cast_request(cfg, reqwest::Method::GET, &path).await?;
        let mut info = parse_run_info(&run, &base, &repo.parent_repo().canonical());
        if info.jobs.is_empty() {
            let token = resolve_cast_token(cfg)?;
            info.jobs =
                fetch_cast_run_jobs(&build_http_client(), &base, token.as_deref(), &id).await;
        }
        Ok(info)
    }

    /// Cancels a queued or running Cast run after verifying that it belongs to `repo`.
    pub async fn cancel_run(cfg: &VecoConfig, repo: &RepoPath, run_id: &str) -> Result<()> {
        let id = validate_path_id("Cast run", run_id)?;
        Self::verify_run(cfg, repo, &id, None).await?;
        let path = format!("/api/v1/runs/{id}/cancel");
        cast_request(cfg, reqwest::Method::POST, &path).await?;
        Ok(())
    }

    /// Proxies inline plain-text build log output from Cast (`GET /api/v1/jobs/{id}/log`).
    pub async fn fetch_job_log(cfg: &VecoConfig, job_id: &str) -> Result<CastJobLogReport> {
        let clean_id = validate_path_id("job_id", job_id)?;
        let Some(raw_url) = cfg
            .ci
            .effective_url()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(CastJobLogReport {
                status: IntegrationStatus::NotConfigured,
                detail: "ci.cast_url is not configured".to_string(),
                job_id: clean_id,
                log: None,
            });
        };

        let token = match resolve_cast_token(cfg) {
            Ok(tok) => tok,
            Err(err) => {
                return Ok(CastJobLogReport {
                    status: IntegrationStatus::Failed,
                    detail: format!("failed to load Cast token: {err}"),
                    job_id: clean_id,
                    log: None,
                });
            }
        };

        let base = raw_url.trim_end_matches('/');
        let url = format!("{base}/api/v1/jobs/{clean_id}/log");
        let client = build_http_client();
        let mut req = client.get(&url);
        if let Some(ref tok) = token {
            req = req.bearer_auth(tok);
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(err) => {
                return Ok(CastJobLogReport {
                    status: IntegrationStatus::Unavailable,
                    detail: format!("cast unreachable: {err}"),
                    job_id: clean_id,
                    log: None,
                });
            }
        };

        let code = resp.status();
        if code == reqwest::StatusCode::NOT_FOUND {
            return Ok(CastJobLogReport {
                status: IntegrationStatus::NoEvidence,
                detail: format!("no build log found for job '{clean_id}'"),
                job_id: clean_id,
                log: None,
            });
        }
        if code.is_server_error() {
            return Ok(CastJobLogReport {
                status: IntegrationStatus::Unavailable,
                detail: format!("cast server error: HTTP {}", code.as_u16()),
                job_id: clean_id,
                log: None,
            });
        }
        if !code.is_success() {
            return Ok(CastJobLogReport {
                status: IntegrationStatus::Failed,
                detail: format!("cast rejected log request: HTTP {}", code.as_u16()),
                job_id: clean_id,
                log: None,
            });
        }

        match resp.text().await {
            Ok(text) => Ok(CastJobLogReport {
                status: IntegrationStatus::Ok,
                detail: "ok".to_string(),
                job_id: clean_id,
                log: Some(text),
            }),
            Err(err) => Ok(CastJobLogReport {
                status: IntegrationStatus::Unavailable,
                detail: format!("failed reading Cast log body: {err}"),
                job_id: clean_id,
                log: None,
            }),
        }
    }

    /// Triggers an authorized Cast run rebuild (`POST /api/v1/runs/{id}/restart`).
    pub async fn trigger_rebuild(cfg: &VecoConfig, run_id: &str) -> Result<CastRebuildReport> {
        let clean_id = validate_path_id("run_id", run_id)?;
        let Some(raw_url) = cfg
            .ci
            .effective_url()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(CastRebuildReport {
                status: IntegrationStatus::NotConfigured,
                detail: "ci.cast_url is not configured".to_string(),
                run_id: clean_id,
                new_run_id: None,
            });
        };

        let token = match resolve_cast_token(cfg) {
            Ok(tok) => tok,
            Err(err) => {
                return Ok(CastRebuildReport {
                    status: IntegrationStatus::Failed,
                    detail: format!("failed to load Cast token: {err}"),
                    run_id: clean_id,
                    new_run_id: None,
                });
            }
        };

        let base = raw_url.trim_end_matches('/');
        let url = format!("{base}/api/v1/runs/{clean_id}/restart");
        let client = build_http_client();
        let mut req = client.post(&url);
        if let Some(ref tok) = token {
            req = req.bearer_auth(tok);
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(err) => {
                return Ok(CastRebuildReport {
                    status: IntegrationStatus::Unavailable,
                    detail: format!("cast unreachable: {err}"),
                    run_id: clean_id,
                    new_run_id: None,
                });
            }
        };

        let code = resp.status();
        if code.is_server_error() {
            return Ok(CastRebuildReport {
                status: IntegrationStatus::Unavailable,
                detail: format!("cast server error: HTTP {}", code.as_u16()),
                run_id: clean_id,
                new_run_id: None,
            });
        }
        if !code.is_success() {
            return Ok(CastRebuildReport {
                status: IntegrationStatus::Failed,
                detail: format!("cast rejected rebuild: HTTP {}", code.as_u16()),
                run_id: clean_id,
                new_run_id: None,
            });
        }

        let new_run_id = resp.json::<Value>().await.ok().and_then(|v| {
            v.get("run_id")
                .or_else(|| v.get("id"))
                .and_then(|x| x.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(ToString::to_string)
        });

        Ok(CastRebuildReport {
            status: IntegrationStatus::Ok,
            detail: format!("rebuild accepted: HTTP {}", code.as_u16()),
            run_id: clean_id,
            new_run_id,
        })
    }

    /// Persists a validated deployment event on `RepoRecord.deployments`.
    pub fn record_deployment(
        store: &StateStore,
        repo_path: &RepoPath,
        mut deployment: DeploymentRecord,
    ) -> Result<DeploymentRecord> {
        let env_clean = deployment.environment.trim().to_string();
        if env_clean.is_empty() || env_clean.len() > 64 || env_clean.chars().any(char::is_control) {
            return Err(VecoError::InvalidInput(
                "deployment environment must be 1..=64 printable characters".to_string(),
            ));
        }
        let commit_clean = deployment.commit_oid.trim().to_ascii_lowercase();
        if !(7..=64).contains(&commit_clean.len())
            || !commit_clean.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(VecoError::InvalidInput(format!(
                "invalid deployment commit SHA '{}'",
                deployment.commit_oid
            )));
        }
        let status_clean = deployment.status.trim().to_ascii_lowercase();
        if !matches!(
            status_clean.as_str(),
            "pending" | "in_progress" | "success" | "failure" | "rolled_back"
        ) {
            return Err(VecoError::InvalidInput(format!(
                "invalid deployment status '{}' (expected pending|in_progress|success|failure|rolled_back)",
                deployment.status
            )));
        }
        let normalized_url = match deployment.url.take() {
            Some(u) if !u.trim().is_empty() => {
                validate_release_link_url(&u)?;
                Some(u.trim().to_string())
            }
            _ => None,
        };

        if deployment.id.trim().is_empty() {
            deployment.id = Uuid::new_v4().to_string();
        } else {
            deployment.id = deployment.id.trim().to_string();
        }
        deployment.environment = env_clean;
        deployment.commit_oid = commit_clean;
        deployment.status = status_clean;
        deployment.url = normalized_url;
        deployment.actor = deployment.actor.trim().to_string();

        let parent = repo_path.parent_repo();
        let rec = store
            .get_repo_by_path(&parent)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;

        let saved = deployment.clone();
        store.update_repo(rec.uuid, |r| {
            if let Some(existing) = r.deployments.iter_mut().find(|d| d.id == saved.id) {
                *existing = saved.clone();
            } else {
                r.deployments.push(saved.clone());
                if r.deployments.len() > MAX_DEPLOYMENTS_PER_REPO {
                    r.deployments.sort_by_key(|d| d.deployed_at);
                    let excess = r.deployments.len() - MAX_DEPLOYMENTS_PER_REPO;
                    r.deployments.drain(0..excess);
                }
            }
            Ok(())
        })?;

        Ok(saved)
    }

    /// Lists recorded deployments for a repository, optionally filtered by commit SHA, newest first.
    pub fn list_deployments(
        store: &StateStore,
        repo_path: &RepoPath,
        commit_filter: Option<&str>,
    ) -> Result<Vec<DeploymentRecord>> {
        let parent = repo_path.parent_repo();
        let rec = store
            .get_repo_by_path(&parent)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;

        let mut list = rec.deployments;
        if let Some(sha) = commit_filter.map(str::trim).filter(|s| !s.is_empty()) {
            list.retain(|d| commit_matches(&d.commit_oid, sha));
        }
        list.sort_by_key(|d| std::cmp::Reverse(d.deployed_at));
        Ok(list)
    }
}

fn has_failed_ci_status(statuses: &[CiStatusRecord]) -> bool {
    let mut latest_by_ctx: HashMap<String, &CiStatusRecord> = HashMap::new();
    for st in statuses {
        let key = st.context.to_ascii_lowercase();
        if latest_by_ctx
            .get(&key)
            .is_none_or(|prev| st.updated_at >= prev.updated_at)
        {
            latest_by_ctx.insert(key, st);
        }
    }
    latest_by_ctx
        .values()
        .any(|s| matches!(s.state.to_ascii_lowercase().as_str(), "failure" | "error"))
}

fn is_failed_run_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "failed" | "failure" | "error"
    )
}

fn extract_run_commit(val: &Value) -> Option<&str> {
    val.get("commit")
        .or_else(|| val.get("commit_oid"))
        .or_else(|| val.get("sha"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn extract_run_repo_path(val: &Value) -> Option<String> {
    if let Some(direct) = val
        .get("repo_path")
        .or_else(|| val.get("repo"))
        .or_else(|| val.get("full_name"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(direct.to_string());
    }
    if let (Some(owner), Some(name)) = (
        val.get("owner").and_then(|v| v.as_str()),
        val.get("name").and_then(|v| v.as_str()),
    ) {
        return Some(format!("{owner}/{name}"));
    }
    None
}

async fn cast_request(
    cfg: &VecoConfig,
    method: reqwest::Method,
    path: &str,
) -> Result<(String, Value)> {
    let base = cfg
        .ci
        .effective_url()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| VecoError::ServiceUnavailable("Cast is not configured".into()))?
        .trim_end_matches('/')
        .to_string();
    let mut req = build_http_client().request(method, format!("{base}{path}"));
    if let Some(tok) = resolve_cast_token(cfg)? {
        req = req.bearer_auth(tok);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| VecoError::ServiceUnavailable(format!("Cast unreachable: {e}")))?;
    let status = resp.status();
    match status.as_u16() {
        200..=299 => {}
        404 => return Err(VecoError::NotFound("not found on Cast".into())),
        409 => return Err(VecoError::Conflict("Cast run is not active".into())),
        code => {
            return Err(VecoError::ServiceUnavailable(format!(
                "Cast request failed: HTTP {code}"
            )));
        }
    }
    let text = resp
        .text()
        .await
        .map_err(|e| VecoError::ServiceUnavailable(format!("Cast response failed: {e}")))?;
    let value = if text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text)?
    };
    Ok((base, value))
}

fn parse_run_info(run: &Value, base: &str, repo_path: &str) -> CastRunInfo {
    let text = |key: &str| {
        run.get(key)
            .and_then(Value::as_str)
            .map(ToString::to_string)
    };
    let id = text("id").or_else(|| text("run_id")).unwrap_or_default();
    let jobs = parse_cast_jobs_from_value(run.get("jobs"));
    CastRunInfo {
        repo_path: repo_path.to_string(),
        branch: text("branch").or_else(|| text("ref")).unwrap_or_default(),
        commit_oid: extract_run_commit(run).unwrap_or_default().to_string(),
        status: text("status").unwrap_or_else(|| "unknown".into()),
        url: text("url").or_else(|| Some(format!("{base}/runs/{id}"))),
        error: text("error"),
        created_at: parse_json_timestamp(run.get("created_at")),
        started_at: parse_json_timestamp(run.get("started_at")),
        finished_at: parse_json_timestamp(run.get("finished_at")),
        test_failures: jobs
            .iter()
            .flat_map(|j| j.test_failures.iter().cloned())
            .collect(),
        jobs,
        id,
    }
}

async fn fetch_cast_repo_map(
    client: &Client,
    base: &str,
    token: Option<&str>,
) -> HashMap<String, String> {
    let url = format!("{base}/api/v1/repos");
    let mut req = client.get(&url);
    if let Some(tok) = token {
        req = req.bearer_auth(tok);
    }
    let Ok(resp) = req.send().await else {
        return HashMap::new();
    };
    if !resp.status().is_success() {
        return HashMap::new();
    }
    let Ok(Value::Array(items)) = resp.json::<Value>().await else {
        return HashMap::new();
    };
    let mut map = HashMap::new();
    for item in items {
        let Some(id) = item.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        if let Some(path) = extract_run_repo_path(&item) {
            map.insert(id.to_string(), path);
        }
    }
    map
}

async fn fetch_cast_run_jobs(
    client: &Client,
    base: &str,
    token: Option<&str>,
    run_id: &str,
) -> Vec<CastJobInfo> {
    let url = format!("{base}/api/v1/runs/{run_id}/jobs");
    let mut req = client.get(&url);
    if let Some(tok) = token {
        req = req.bearer_auth(tok);
    }
    let Ok(resp) = req.send().await else {
        return Vec::new();
    };
    if !resp.status().is_success() {
        return Vec::new();
    }
    let Ok(val) = resp.json::<Value>().await else {
        return Vec::new();
    };
    parse_cast_jobs_from_value(Some(&val))
}

fn parse_cast_jobs_from_value(val: Option<&Value>) -> Vec<CastJobInfo> {
    let Some(v) = val else {
        return Vec::new();
    };
    let arr = if let Some(a) = v.as_array() {
        a
    } else if let Some(a) = v.get("jobs").and_then(|j| j.as_array()) {
        a
    } else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for item in arr {
        let id = item
            .get("id")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let name = item
            .get("name")
            .or_else(|| item.get("attr"))
            .and_then(|x| x.as_str())
            .unwrap_or("job")
            .to_string();
        let system = item
            .get("system")
            .and_then(|x| x.as_str())
            .map(ToString::to_string);
        let status = item
            .get("status")
            .and_then(|x| x.as_str())
            .unwrap_or("unknown")
            .to_string();
        let error = item
            .get("error")
            .and_then(|x| x.as_str())
            .map(ToString::to_string);

        let mut test_failures = Vec::new();
        if let Some(tf_arr) = item
            .get("test_failures")
            .or_else(|| item.get("failures"))
            .and_then(|x| x.as_array())
        {
            for tf in tf_arr {
                if let Some(parsed) = parse_test_failure(tf) {
                    test_failures.push(parsed);
                }
            }
        }
        if test_failures.is_empty()
            && is_failed_run_status(&status)
            && let Some(ref err_msg) = error
            && !err_msg.trim().is_empty()
        {
            test_failures.push(CastTestFailure {
                name: name.clone(),
                suite: system.clone(),
                message: err_msg.clone(),
            });
        }

        out.push(CastJobInfo {
            id,
            name,
            system,
            status,
            cache_status: item
                .get("cache_status")
                .and_then(|x| x.as_str())
                .map(ToString::to_string),
            builder: item
                .get("builder")
                .and_then(|x| x.as_str())
                .map(ToString::to_string),
            log_id: item
                .get("log_id")
                .and_then(|x| x.as_str())
                .map(ToString::to_string),
            error,
            started_at: parse_json_timestamp(item.get("started_at")),
            finished_at: parse_json_timestamp(item.get("finished_at")),
            test_failures,
        });
    }
    out
}

fn parse_test_failure(val: &Value) -> Option<CastTestFailure> {
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return None;
        }
        return Some(CastTestFailure {
            name: "test".to_string(),
            suite: None,
            message: trimmed.to_string(),
        });
    }
    let name = val
        .get("name")
        .or_else(|| val.get("test"))
        .and_then(|x| x.as_str())
        .unwrap_or("test")
        .to_string();
    let suite = val
        .get("suite")
        .and_then(|x| x.as_str())
        .map(ToString::to_string);
    let message = val
        .get("message")
        .or_else(|| val.get("error"))
        .or_else(|| val.get("reason"))
        .and_then(|x| x.as_str())
        .unwrap_or("failed")
        .to_string();
    Some(CastTestFailure {
        name,
        suite,
        message,
    })
}

// -----------------------------------------------------------------------------
// 2. Bank Integration (Published Artifacts & Release Links)
// -----------------------------------------------------------------------------

/// Single published binary or package artifact from Bank or manual release links.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedArtifact {
    /// Artifact filename or display name.
    pub name: String,
    /// Associated release tag or version label, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Direct download URL.
    pub url: String,
    /// Optional lowercase hex SHA-256 checksum.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Optional artifact size in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Optional target platform/architecture (e.g. `x86_64-linux`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// Artifact source (`"bank"` or `"manual"`).
    pub source: String,
}

/// Artifact discovery report returned by `BankIntegration::fetch_commit_artifacts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BankArtifactsReport {
    /// Explicit integration status (`Ok`, `NotConfigured`, `NoEvidence`, `Unavailable`, `Failed`).
    pub status: IntegrationStatus,
    /// Human-readable status explanation.
    pub detail: String,
    /// Published artifacts matching the target commit or release tag.
    pub artifacts: Vec<PublishedArtifact>,
}

/// Bank binary cache and artifact store integration.
#[derive(Debug, Clone, Default)]
pub struct BankIntegration;

impl BankIntegration {
    /// Combines manual `repo.release_links` with an optional live Bank artifact query.
    pub async fn fetch_commit_artifacts(
        cfg: &VecoConfig,
        store: &StateStore,
        repo_path: &RepoPath,
        commit_oid: &str,
        tag: Option<&str>,
    ) -> Result<BankArtifactsReport> {
        let parent = repo_path.parent_repo();
        let canonical = parent.canonical();
        let commit_clean = commit_oid.trim().to_string();

        let rec = store
            .get_repo_by_path(&parent)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;

        let mut matching_tags: BTreeSet<String> = BTreeSet::new();
        let bare_dir = parent.bare_disk_path(&cfg.repos_dir);
        if bare_dir.exists() {
            for t in list_tags(&bare_dir).unwrap_or_default() {
                if commit_matches(&t.target_commit_oid, &commit_clean) {
                    matching_tags.insert(t.name);
                }
            }
        }

        let mut artifacts = Vec::new();
        let mut seen_urls: HashSet<String> = HashSet::new();
        for link in &rec.release_links {
            if matching_tags.contains(&link.tag) && seen_urls.insert(link.url.clone()) {
                artifacts.push(PublishedArtifact {
                    name: link.name.clone(),
                    version: Some(link.tag.clone()),
                    url: link.url.clone(),
                    sha256: link.sha256.clone(),
                    size: link.size,
                    platform: link.platform.clone(),
                    source: "manual".to_string(),
                });
            }
        }

        let Some(raw_bank_url) = cfg
            .ci
            .bank_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            let (status, detail) = if !artifacts.is_empty() {
                (
                    IntegrationStatus::Ok,
                    "loaded manual release links (ci.bank_url is not configured)".to_string(),
                )
            } else {
                (
                    IntegrationStatus::NotConfigured,
                    "ci.bank_url is not configured".to_string(),
                )
            };
            return Ok(BankArtifactsReport {
                status,
                detail,
                artifacts,
            });
        };

        let token = match resolve_bank_token(cfg) {
            Ok(tok) => tok,
            Err(err) => {
                return Ok(BankArtifactsReport {
                    status: IntegrationStatus::Failed,
                    detail: format!("failed to load Bank token: {err}"),
                    artifacts,
                });
            }
        };

        let base = raw_bank_url.trim_end_matches('/');
        let primary_tag = tag
            .map(str::trim)
            .filter(|s| matching_tags.contains(*s))
            .or_else(|| matching_tags.iter().next().map(String::as_str));

        let client = build_http_client();
        let query_res = query_bank_artifacts(
            &client,
            base,
            cfg.ci.bank_lfs_cache.as_deref(),
            token.as_deref(),
            &canonical,
            &commit_clean,
            primary_tag,
        )
        .await;

        match query_res {
            BankQueryOutcome::Ok(remote_items) => {
                for item in remote_items {
                    if seen_urls.insert(item.url.clone()) {
                        artifacts.push(item);
                    }
                }
                let (status, detail) = if artifacts.is_empty() {
                    (
                        IntegrationStatus::NoEvidence,
                        "no published artifacts found in Bank for this commit".to_string(),
                    )
                } else {
                    (
                        IntegrationStatus::Ok,
                        format!("found {} published artifact(s)", artifacts.len()),
                    )
                };
                Ok(BankArtifactsReport {
                    status,
                    detail,
                    artifacts,
                })
            }
            BankQueryOutcome::Unavailable(msg) => Ok(BankArtifactsReport {
                status: IntegrationStatus::Unavailable,
                detail: msg,
                artifacts,
            }),
            BankQueryOutcome::Failed(msg) => Ok(BankArtifactsReport {
                status: IntegrationStatus::Failed,
                detail: msg,
                artifacts,
            }),
        }
    }
}

enum BankQueryOutcome {
    Ok(Vec<PublishedArtifact>),
    Unavailable(String),
    Failed(String),
}

async fn query_bank_artifacts(
    client: &Client,
    base: &str,
    cache_opt: Option<&str>,
    token: Option<&str>,
    repo_path: &str,
    commit_oid: &str,
    tag: Option<&str>,
) -> BankQueryOutcome {
    let mut urls = Vec::new();
    if let Ok(mut u) = url::Url::parse(&format!("{base}/api/v1/artifacts")) {
        {
            let mut pairs = u.query_pairs_mut();
            pairs.append_pair("repo", repo_path);
            if !commit_oid.is_empty() {
                pairs.append_pair("commit", commit_oid);
            }
            if let Some(t) = tag {
                pairs.append_pair("tag", t);
            }
        }
        urls.push(u.to_string());
    }

    let cache_seg = cache_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("releases");
    if let Ok(mut u) = url::Url::parse(&format!("{base}/{cache_seg}/artifacts")) {
        {
            let mut pairs = u.query_pairs_mut();
            pairs.append_pair("repo", repo_path);
            if let Some(ref_val) = tag.or_else(|| (!commit_oid.is_empty()).then_some(commit_oid)) {
                pairs.append_pair("ref", ref_val);
            }
        }
        urls.push(u.to_string());
    }

    for (idx, endpoint) in urls.iter().enumerate() {
        let mut req = client.get(endpoint);
        if let Some(tok) = token {
            req = req.bearer_auth(tok);
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(err) => {
                return BankQueryOutcome::Unavailable(format!("bank unreachable: {err}"));
            }
        };
        let code = resp.status();
        if code == reqwest::StatusCode::NOT_FOUND && idx + 1 < urls.len() {
            continue;
        }
        if code == reqwest::StatusCode::NOT_FOUND {
            return BankQueryOutcome::Ok(Vec::new());
        }
        if code.is_server_error() {
            return BankQueryOutcome::Unavailable(format!(
                "bank server error: HTTP {}",
                code.as_u16()
            ));
        }
        if !code.is_success() {
            return BankQueryOutcome::Failed(format!(
                "bank rejected request: HTTP {}",
                code.as_u16()
            ));
        }
        let Ok(payload) = resp.json::<Value>().await else {
            return BankQueryOutcome::Failed(
                "invalid JSON from bank artifacts endpoint".to_string(),
            );
        };
        return BankQueryOutcome::Ok(parse_bank_artifacts_json(
            &payload, base, repo_path, commit_oid, tag,
        ));
    }

    BankQueryOutcome::Ok(Vec::new())
}

fn parse_bank_artifacts_json(
    payload: &Value,
    base: &str,
    repo_path: &str,
    commit_oid: &str,
    fallback_tag: Option<&str>,
) -> Vec<PublishedArtifact> {
    let items = if let Some(arr) = payload.as_array() {
        arr
    } else if let Some(arr) = payload
        .get("artifacts")
        .or_else(|| payload.get("items"))
        .and_then(|v| v.as_array())
    {
        arr
    } else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for item in items {
        if item
            .get("repo")
            .and_then(Value::as_str)
            .is_some_and(|p| p != repo_path)
            || item
                .get("commit")
                .or_else(|| item.get("commit_oid"))
                .and_then(Value::as_str)
                .is_some_and(|oid| !commit_matches(oid, commit_oid))
            || item
                .get("ref")
                .and_then(Value::as_str)
                .is_some_and(|r| Some(r) != fallback_tag && !commit_matches(r, commit_oid))
        {
            continue;
        }
        let path_or_name = item
            .get("name")
            .or_else(|| item.get("path"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if path_or_name.is_empty() {
            continue;
        }
        let name = path_or_name
            .rsplit('/')
            .next()
            .unwrap_or(path_or_name)
            .to_string();
        let url = item
            .get("url")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|u| {
                if u.starts_with("http://") || u.starts_with("https://") {
                    u.to_string()
                } else {
                    format!("{base}/{}", u.trim_start_matches('/'))
                }
            })
            .unwrap_or_else(|| format!("{base}/{}", path_or_name.trim_start_matches('/')));

        let version = item
            .get("version")
            .or_else(|| item.get("tag"))
            .or_else(|| item.get("ref"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| fallback_tag.map(ToString::to_string));

        let size = item.get("size").and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_i64().and_then(|n| u64::try_from(n).ok()))
        });

        out.push(PublishedArtifact {
            name,
            version,
            url,
            sha256: item
                .get("sha256")
                .and_then(|v| v.as_str())
                .map(ToString::to_string),
            size,
            platform: item
                .get("platform")
                .and_then(|v| v.as_str())
                .map(ToString::to_string),
            source: "bank".to_string(),
        });
    }
    out
}

// -----------------------------------------------------------------------------
// 3. Gate Identity & Profile Linking
// -----------------------------------------------------------------------------

/// Profile linking status summary for Gate / external OIDC identity metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateProfileStatus {
    /// Explicit integration status (`Ok`, `NotConfigured`, `NoEvidence`).
    pub status: IntegrationStatus,
    /// Human-readable status detail.
    pub detail: String,
    /// Whether the user has a linked Gate / OIDC subject identifier.
    pub linked: bool,
    /// Linked external Gate / OIDC subject identifier, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_subject: Option<String>,
    /// Configured external identity provider URL, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_url: Option<String>,
}

/// Gate identity and profile metadata synchronization (does not introduce any new auth flow).
#[derive(Debug, Clone, Default)]
pub struct GateIntegration;

impl GateIntegration {
    /// Links an existing Gate/OIDC subject and syncs profile metadata on an existing `UserRecord`.
    pub fn link_gate_profile(
        store: &StateStore,
        username: &str,
        gate_subject: &str,
        display_name: Option<&str>,
        email: Option<&str>,
        avatar_url: Option<&str>,
    ) -> Result<UserRecord> {
        let subject = gate_subject.trim();
        if subject.is_empty()
            || subject.len() > MAX_GATE_SUBJECT_BYTES
            || subject.chars().any(char::is_control)
        {
            return Err(VecoError::InvalidInput(
                "gate_subject must be 1..=256 printable characters".to_string(),
            ));
        }

        if let Some(dn) = display_name
            && dn.chars().any(char::is_control)
        {
            return Err(VecoError::InvalidInput(
                "display_name must not contain control characters".to_string(),
            ));
        }
        if let Some(em) = email
            && em.chars().any(char::is_control)
        {
            return Err(VecoError::InvalidInput(
                "email must not contain control characters".to_string(),
            ));
        }
        let validated_avatar = match avatar_url {
            Some(u) if !u.trim().is_empty() => {
                validate_release_link_url(u)?;
                Some(u.trim().to_string())
            }
            _ => None,
        };

        let target_user_lower = username.trim().to_ascii_lowercase();
        for existing in store.list_users()? {
            if !existing.username.eq_ignore_ascii_case(&target_user_lower)
                && existing
                    .gate_subject
                    .as_deref()
                    .is_some_and(|s| s == subject)
            {
                return Err(VecoError::Conflict(format!(
                    "gate_subject '{subject}' is already linked to another user"
                )));
            }
        }

        store.update_user(&target_user_lower, |u| {
            u.gate_subject = Some(subject.to_string());
            if let Some(dn) = display_name.map(str::trim).filter(|s| !s.is_empty()) {
                u.display_name = dn.to_string();
            }
            if let Some(em) = email.map(str::trim).filter(|s| !s.is_empty()) {
                u.email = em.to_string();
            }
            if let Some(ref av) = validated_avatar {
                u.avatar_url = Some(av.clone());
            }
            Ok(())
        })
    }

    /// Reports Gate configuration and profile linking status without failing when unconfigured.
    pub fn profile_status(cfg: &VecoConfig, user: Option<&UserRecord>) -> GateProfileStatus {
        let provider_url = cfg
            .auth
            .token
            .as_ref()
            .and_then(|t| t.issuer.clone())
            .or_else(|| cfg.auth.kanidm_url.clone());
        let configured =
            cfg.auth.proxy_enabled() || cfg.auth.token.is_some() || provider_url.is_some();

        let gate_subject = user.and_then(|u| u.gate_subject.clone());
        let linked = gate_subject.is_some();

        let (status, detail) = if !configured && !linked {
            (
                IntegrationStatus::NotConfigured,
                "Gate / external OIDC integration is not configured".to_string(),
            )
        } else if linked {
            (
                IntegrationStatus::Ok,
                "user profile is linked to a Gate subject".to_string(),
            )
        } else {
            (
                IntegrationStatus::NoEvidence,
                "no Gate subject linked on this user profile".to_string(),
            )
        };

        GateProfileStatus {
            status,
            detail,
            linked,
            gate_subject,
            provider_url,
        }
    }
}

// -----------------------------------------------------------------------------
// 4. Radicle Replication & Peer Availability
// -----------------------------------------------------------------------------

/// Peer or seed node entry associated with a published Radicle repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadiclePeerInfo {
    /// Radicle node identifier (`z6Mk...`).
    pub nid: String,
    /// Optional peer address (`host:port`) when configured as a seed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Peer role (`"seed"`, `"replica"`, or `"local"`).
    pub role: String,
    /// Whether the peer is currently connected to the local node.
    pub connected: bool,
    /// Whether refs for this peer exist in local Radicle storage or are synced.
    pub replicated: bool,
    /// Per-seed sync state reported by `radicle-node` (`synced`, `out_of_sync`, or `unknown`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_status: Option<String>,
}

/// Live Radicle replication and peer availability report for a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadicleAvailabilityReport {
    /// Explicit integration status (`Ok`, `NotConfigured`, `NoEvidence`, `Unavailable`, `Failed`).
    pub status: IntegrationStatus,
    /// Human-readable status explanation.
    pub detail: String,
    /// Radicle repository identifier (`rad:...`), omitted for private repositories.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rid: Option<String>,
    /// Whether the repository is published to the Radicle P2P network.
    pub published: bool,
    /// Whether the local `radicle-node` control socket is reachable.
    pub node_online: bool,
    /// Local Radicle node identifier (`z6Mk...`), if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_nid: Option<String>,
    /// Total number of discovered peers and configured seeds.
    pub peer_count: usize,
    /// Peer and seed details.
    pub peers: Vec<RadiclePeerInfo>,
    /// Registered Radicle delegate DIDs.
    pub delegates: Vec<String>,
    /// Synchronized refs observed in local Radicle storage.
    pub synced_refs: Vec<String>,
    /// Last synchronization timestamp with `radicle-node`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_at: Option<DateTime<Utc>>,
}

/// Inspects Radicle publication, local storage replication, and peer/seed availability while preserving private-repo isolation.
pub fn radicle_availability(
    cfg: &VecoConfig,
    store: &StateStore,
    repo_path: &RepoPath,
) -> Result<RadicleAvailabilityReport> {
    let parent = repo_path.parent_repo();
    let rec = store
        .get_repo_by_path(&parent)?
        .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;

    if !cfg.radicle.enabled {
        return Ok(RadicleAvailabilityReport {
            status: IntegrationStatus::NotConfigured,
            detail: "radicle integration is disabled".to_string(),
            rid: None,
            published: false,
            node_online: false,
            local_nid: None,
            peer_count: 0,
            peers: Vec::new(),
            delegates: Vec::new(),
            synced_refs: Vec::new(),
            last_sync_at: None,
        });
    }

    if rec.private && !(cfg.radicle.allow_private_publish && rec.radicle.private_federation) {
        return Ok(RadicleAvailabilityReport {
            status: IntegrationStatus::NoEvidence,
            detail: "private repository is local-only and never published to Radicle P2P"
                .to_string(),
            rid: None,
            published: false,
            node_online: false,
            local_nid: None,
            peer_count: 0,
            peers: Vec::new(),
            delegates: Vec::new(),
            synced_refs: Vec::new(),
            last_sync_at: None,
        });
    }

    let engine = RadicleEngine::new(cfg.clone(), store.clone());
    let node_online = engine.node_online();
    let local_nid = engine.nid().ok().filter(|s| !s.is_empty());
    let rid_opt = rec.rid.clone().or_else(|| rec.radicle.rid.clone());

    if !rec.radicle.published {
        return Ok(RadicleAvailabilityReport {
            status: IntegrationStatus::NoEvidence,
            detail: "repository is not published to Radicle P2P".to_string(),
            rid: rid_opt,
            published: false,
            node_online,
            local_nid,
            peer_count: 0,
            peers: Vec::new(),
            delegates: rec.radicle.delegates,
            synced_refs: Vec::new(),
            last_sync_at: rec.radicle.last_sync_at,
        });
    }

    let connected_sessions: HashSet<String> = engine
        .list_sessions()
        .unwrap_or_default()
        .into_iter()
        .filter(|s| s.connected)
        .map(|s| s.nid)
        .collect();

    let mut peers_by_nid: BTreeMap<String, RadiclePeerInfo> = BTreeMap::new();
    for raw_seed in &cfg.radicle.default_seeds {
        let trimmed = raw_seed.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (nid, addr) = match trimmed.split_once('@') {
            Some((n, a)) => (n.trim().to_string(), Some(a.trim().to_string())),
            None => (trimmed.to_string(), None),
        };
        if !nid.is_empty() {
            let is_conn = node_online && connected_sessions.contains(&nid);
            peers_by_nid.insert(
                nid.clone(),
                RadiclePeerInfo {
                    nid,
                    address: addr,
                    role: "seed".to_string(),
                    connected: is_conn,
                    replicated: false,
                    sync_status: Some("unknown".to_string()),
                },
            );
        }
    }

    if node_online
        && let Some(ref rid_str) = rid_opt
        && let Ok(rid) = RepoId::from_str(rid_str)
    {
        let sock = cfg.radicle.rad_home.join("node").join("control.sock");
        let mut node = radicle::node::Node::new(sock);
        if let Ok(our_nid) = radicle::node::Handle::nid(&node)
            && let Ok(seeds) = radicle::node::Handle::seeds_for(&mut node, rid, [our_nid])
        {
            for seed in seeds.iter() {
                let nid = seed.nid.to_string();
                let addr = seed.addrs.first().map(|a| a.addr.to_string());
                let is_conn = seed.is_connected();
                let (sync_lbl, is_synced) = match &seed.sync {
                    Some(radicle::node::SyncStatus::Synced { .. }) => ("synced", true),
                    Some(radicle::node::SyncStatus::OutOfSync { .. }) => ("out_of_sync", false),
                    None => ("unknown", false),
                };
                peers_by_nid
                    .entry(nid.clone())
                    .and_modify(|p| {
                        p.connected = is_conn;
                        if is_synced {
                            p.replicated = true;
                        }
                        if p.address.is_none() {
                            p.address = addr.clone();
                        }
                        p.sync_status = Some(sync_lbl.to_string());
                    })
                    .or_insert_with(|| RadiclePeerInfo {
                        nid,
                        address: addr,
                        role: "seed".to_string(),
                        connected: is_conn,
                        replicated: is_synced,
                        sync_status: Some(sync_lbl.to_string()),
                    });
            }
        }
    }

    let mut synced_refs_set: BTreeSet<String> = BTreeSet::new();
    if let Some(ref rid_str) = rid_opt
        && let Ok(rid) = RepoId::from_str(rid_str)
        && let Ok(profile) = ensure_profile(cfg)
    {
        let storage_path = profile.storage.path_of(&rid);
        if storage_path.exists()
            && let Ok(gix_repo) = open_gix(&storage_path)
            && let Ok(refs) = gix_repo.references()
            && let Ok(iter) = refs.prefixed("refs/namespaces/")
        {
            for item in iter {
                let Ok(r) = item else { continue };
                let full = r.name().as_bstr().to_str_lossy().into_owned();
                let Some(rest) = full.strip_prefix("refs/namespaces/") else {
                    continue;
                };
                let Some((ns_nid, inner_ref)) = rest.split_once('/') else {
                    continue;
                };
                let is_local = local_nid.as_deref() == Some(ns_nid);
                if is_local {
                    synced_refs_set.insert(inner_ref.to_string());
                } else {
                    let is_conn = node_online && connected_sessions.contains(ns_nid);
                    peers_by_nid
                        .entry(ns_nid.to_string())
                        .and_modify(|p| {
                            if p.sync_status.as_deref() != Some("out_of_sync") {
                                p.replicated = true;
                            }
                        })
                        .or_insert_with(|| RadiclePeerInfo {
                            nid: ns_nid.to_string(),
                            address: None,
                            role: "replica".to_string(),
                            connected: is_conn,
                            replicated: node_online,
                            sync_status: Some(
                                if node_online { "synced" } else { "unknown" }.to_string(),
                            ),
                        });
                }
            }
        }
    }

    let peers: Vec<RadiclePeerInfo> = peers_by_nid.into_values().collect();
    let peer_count = peers.len();
    let synced_refs: Vec<String> = synced_refs_set.into_iter().collect();

    let (status, detail) = if !node_online {
        (
            IntegrationStatus::Unavailable,
            "published in Radicle storage, but radicle-node is offline".to_string(),
        )
    } else {
        (
            IntegrationStatus::Ok,
            format!(
                "published on Radicle node with {peer_count} peer(s) and {} synced ref(s)",
                synced_refs.len()
            ),
        )
    };

    Ok(RadicleAvailabilityReport {
        status,
        detail,
        rid: rid_opt,
        published: true,
        node_online,
        local_nid,
        peer_count,
        peers,
        delegates: rec.radicle.delegates,
        synced_refs,
        last_sync_at: rec.radicle.last_sync_at,
    })
}

// -----------------------------------------------------------------------------
// 5. Unified Commit Traceability
// -----------------------------------------------------------------------------

/// End-to-end commit traceability report uniting Git metadata, Cast CI, Bank artifacts, Deployments, and Radicle availability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitTraceReport {
    /// Canonical repository path.
    pub repo_path: String,
    /// Requested revision specifier.
    pub rev: String,
    /// Exact resolved 40-character commit SHA.
    pub commit_oid: String,
    /// Git commit metadata.
    pub commit: CommitInfo,
    /// Git tags pointing at this commit.
    pub tags: Vec<String>,
    /// Explicit Cast CI integration status.
    pub cast_status: IntegrationStatus,
    /// Human-readable Cast integration status detail.
    pub cast_detail: String,
    /// Matching Cast runs (including jobs and test failures).
    pub cast_runs: Vec<CastRunInfo>,
    /// Locally recorded CI statuses matching this commit.
    pub ci_statuses: Vec<CiStatusRecord>,
    /// Explicit Bank artifact integration status.
    pub bank_status: IntegrationStatus,
    /// Human-readable Bank integration status detail.
    pub bank_detail: String,
    /// Published artifacts matching this commit or its tags.
    pub artifacts: Vec<PublishedArtifact>,
    /// Explicit deployment history status (`Ok` if deployments exist, `NoEvidence` otherwise).
    pub deployments_status: IntegrationStatus,
    /// Recorded deployments targeting this commit.
    pub deployments: Vec<DeploymentRecord>,
    /// Radicle replication and peer availability report.
    pub radicle: RadicleAvailabilityReport,
}

/// Resolves a commit and aggregates ACL-checked traceability across Cast, Bank, Deployments, and Radicle without failing on disabled/offline services.
pub async fn trace_commit(
    cfg: &VecoConfig,
    store: &StateStore,
    principal: &Principal,
    repo_path: &RepoPath,
    rev: Option<&str>,
) -> Result<CommitTraceReport> {
    let parent = repo_path.parent_repo();
    let rec = store
        .get_repo_by_path(&parent)?
        .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;

    let policy = Policy::load_or_default(&cfg.policy_path())?;
    let acl = AclEngine::new(policy, store.clone());
    let decision = acl.evaluate(&AuthzRequest {
        principal: principal.clone(),
        action: "repo:read".to_string(),
        path: parent.clone(),
        ref_name: None,
        repo: Some(rec.clone()),
    })?;
    if !decision.allowed {
        return Err(VecoError::Forbidden(format!(
            "read access denied for {parent}"
        )));
    }

    let bare_dir = parent.bare_disk_path(&cfg.repos_dir);
    let gix_repo = open_gix(&bare_dir)?;
    let requested_rev = rev
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("HEAD")
        .to_string();
    let oid = resolve_commit_oid(&gix_repo, Some(&requested_rev))?
        .ok_or_else(|| VecoError::NotFound(format!("commit not found: {requested_rev}")))?;
    let commit_oid = oid.to_string();
    let gix_commit = gix_repo
        .find_commit(oid)
        .map_err(|e| VecoError::NotFound(format!("commit not found: {e}")))?;
    let commit = commit_to_info(&gix_commit)?;

    let tags: Vec<String> = list_tags(&bare_dir)
        .unwrap_or_default()
        .into_iter()
        .filter(|t| commit_matches(&t.target_commit_oid, &commit_oid))
        .map(|t| t.name)
        .collect();
    let primary_tag = tags.first().map(String::as_str);

    let cast_report =
        CastIntegration::fetch_commit_runs_with_store(cfg, store, &parent, &commit_oid).await?;
    let bank_report =
        BankIntegration::fetch_commit_artifacts(cfg, store, &parent, &commit_oid, primary_tag)
            .await?;
    let deployments = CastIntegration::list_deployments(store, &parent, Some(&commit_oid))?;
    let deployments_status = if deployments.is_empty() {
        IntegrationStatus::NoEvidence
    } else {
        IntegrationStatus::Ok
    };
    let radicle = radicle_availability(cfg, store, &parent)?;

    Ok(CommitTraceReport {
        repo_path: rec.path,
        rev: requested_rev,
        commit_oid,
        commit,
        tags,
        cast_status: cast_report.status,
        cast_detail: cast_report.detail,
        cast_runs: cast_report.runs,
        ci_statuses: cast_report.ci_statuses,
        bank_status: bank_report.status,
        bank_detail: bank_report.detail,
        artifacts: bank_report.artifacts,
        deployments_status,
        deployments,
        radicle,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::EventBus;
    use crate::git::RepoManager;
    use crate::git::write::{CommitAuthor, FileWriteRequest, create_tag, write_file_in_bare_repo};
    use crate::store::ReleaseAssetLink;
    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::{get, post};
    use serde_json::json;
    use tempfile::tempdir;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn graceful_degradation_when_integrations_unconfigured_or_offline() {
        let tmp = tempdir().unwrap();
        let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
        cfg.radicle.enabled = false;
        let store = StateStore::open(&cfg.state_dir).unwrap();
        store.create_user("alice", None, None, true, false).unwrap();
        let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());
        let rp = RepoPath::parse("alice/demo").unwrap();
        mgr.create_repo(&rp, Some(false), None, None).unwrap();
        let bare = rp.bare_disk_path(&cfg.repos_dir);
        let commit = write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "README.md".into(),
                content: b"# Demo\n".to_vec(),
                message: "init".into(),
                author: CommitAuthor {
                    name: "Alice".into(),
                    email: "alice@example.com".into(),
                },
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();

        let trace = trace_commit(&cfg, &store, &Principal::Anonymous, &rp, Some("HEAD"))
            .await
            .unwrap();
        assert_eq!(trace.commit_oid, commit.commit_oid);
        assert_eq!(trace.cast_status, IntegrationStatus::NotConfigured);
        assert_eq!(trace.bank_status, IntegrationStatus::NotConfigured);
        assert_eq!(trace.deployments_status, IntegrationStatus::NoEvidence);
        assert_eq!(trace.radicle.status, IntegrationStatus::NotConfigured);

        let log_rep = CastIntegration::fetch_job_log(&cfg, "job-1").await.unwrap();
        assert_eq!(log_rep.status, IntegrationStatus::NotConfigured);
        let rebuild_rep = CastIntegration::trigger_rebuild(&cfg, "run-1")
            .await
            .unwrap();
        assert_eq!(rebuild_rep.status, IntegrationStatus::NotConfigured);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cast_bank_gate_deployments_and_trace_commit_work_end_to_end() {
        let tmp = tempdir().unwrap();
        let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
        cfg.radicle.enabled = true;
        let store = StateStore::open(&cfg.state_dir).unwrap();
        store.create_user("alice", None, None, true, false).unwrap();
        let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());
        let rp = RepoPath::parse("alice/service").unwrap();
        let rec = mgr.create_repo(&rp, Some(true), None, None).unwrap();
        let bare = rp.bare_disk_path(&cfg.repos_dir);
        let alice = CommitAuthor {
            name: "Alice".into(),
            email: "alice@example.com".into(),
        };
        let c1 = write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "main.rs".into(),
                content: b"fn main() {}\n".to_vec(),
                message: "feat: initial service".into(),
                author: alice.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
        create_tag(&bare, "v1.0.0", &c1.commit_oid, Some("v1.0.0"), &alice).unwrap();

        let commit_sha = c1.commit_oid.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sha_for_mock = commit_sha.clone();
        let app = Router::new()
            .route(
                "/api/v1/runs",
                get(move || {
                    let sha = sha_for_mock.clone();
                    async move {
                        axum::Json(json!([{
                            "id": "run-100",
                            "repo": "alice/service",
                            "branch": "main",
                            "commit": sha,
                            "status": "succeeded",
                            "created_at": 1_700_000_000i64
                        }]))
                    }
                }),
            )
            .route(
                "/api/v1/runs/run-100/jobs",
                get(|| async {
                    axum::Json(json!([{
                        "id": "job-1",
                        "attr": "packages.x86_64-linux.default",
                        "system": "x86_64-linux",
                        "status": "succeeded",
                        "cache_status": "built"
                    }]))
                }),
            )
            .route(
                "/api/v1/jobs/job-1/log",
                get(|| async { "build succeeded cleanly\n" }),
            )
            .route(
                "/api/v1/runs/run-100/restart",
                post(|| async {
                    (StatusCode::ACCEPTED, axum::Json(json!({ "run_id": "run-101" })))
                }),
            )
            .route(
                "/api/v1/artifacts",
                get(|| async {
                    axum::Json(json!([{
                        "name": "service-linux-x86_64.tar.gz",
                        "version": "v1.0.0",
                        "url": "https://bank.example.com/releases/service-linux-x86_64.tar.gz",
                        "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "size": 1024,
                        "platform": "x86_64-linux"
                    }]))
                }),
            );
        let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        cfg.ci.cast_url = Some(format!("http://{addr}"));
        cfg.ci.bank_url = Some(format!("http://{addr}"));

        store
            .update_repo(rec.uuid, |r| {
                r.release_links.push(ReleaseAssetLink {
                    tag: "v1.0.0".into(),
                    name: "manual-notes.txt".into(),
                    url: "https://files.example.com/manual-notes.txt".into(),
                    sha256: None,
                    size: Some(42),
                    content_type: None,
                    platform: None,
                    created_at: Utc::now(),
                });
                Ok(())
            })
            .unwrap();

        let dep = CastIntegration::record_deployment(
            &store,
            &rp,
            DeploymentRecord {
                id: String::new(),
                environment: "production".into(),
                commit_oid: commit_sha.clone(),
                ref_name: Some("refs/tags/v1.0.0".into()),
                status: "success".into(),
                url: Some("https://deploy.example.com/1".into()),
                actor: "alice".into(),
                cast_run_id: Some("run-100".into()),
                deployed_at: Utc::now(),
            },
        )
        .unwrap();
        assert!(!dep.id.is_empty());

        let linked = GateIntegration::link_gate_profile(
            &store,
            "alice",
            "oidc:gate:alice-123",
            Some("Alice Smith"),
            Some("alice@example.com"),
            Some("https://gate.example.com/avatars/alice.png"),
        )
        .unwrap();
        assert_eq!(linked.gate_subject.as_deref(), Some("oidc:gate:alice-123"));
        assert_eq!(linked.display_name, "Alice Smith");

        let log_rep = CastIntegration::fetch_job_log(&cfg, "job-1").await.unwrap();
        assert_eq!(log_rep.status, IntegrationStatus::Ok);
        assert_eq!(log_rep.log.as_deref(), Some("build succeeded cleanly\n"));

        let rebuild_rep = CastIntegration::trigger_rebuild(&cfg, "run-100")
            .await
            .unwrap();
        assert_eq!(rebuild_rep.status, IntegrationStatus::Ok);
        assert_eq!(rebuild_rep.new_run_id.as_deref(), Some("run-101"));

        let alice_principal = Principal::User {
            username: "alice".into(),
            is_admin: true,
            token_scopes: None,
            repo_grants: None,
        };
        let trace = trace_commit(&cfg, &store, &alice_principal, &rp, Some("v1.0.0"))
            .await
            .unwrap();
        assert_eq!(trace.commit_oid, commit_sha);
        assert_eq!(trace.cast_status, IntegrationStatus::Ok);
        assert_eq!(trace.cast_runs.len(), 1);
        assert_eq!(trace.cast_runs[0].jobs.len(), 1);
        assert_eq!(trace.bank_status, IntegrationStatus::Ok);
        assert_eq!(trace.artifacts.len(), 2);
        assert_eq!(trace.deployments_status, IntegrationStatus::Ok);
        assert_eq!(trace.deployments.len(), 1);
        // Private repo stays strictly isolated in Radicle.
        assert_eq!(trace.radicle.status, IntegrationStatus::NoEvidence);
        assert!(!trace.radicle.published);
        assert!(trace.radicle.rid.is_none());

        // Anonymous cannot trace a private repo.
        let denied = trace_commit(&cfg, &store, &Principal::Anonymous, &rp, Some("HEAD")).await;
        assert!(matches!(denied, Err(VecoError::Forbidden(_))));

        srv.abort();
    }
}
