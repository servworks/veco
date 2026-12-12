//! `cast` CI push trigger and commit check status hydration (`ci_statuses`).

use std::time::Duration;

use chrono::Utc;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::events::{EventBus, VecoEvent};
use crate::path::RepoPath;
use crate::store::{CiStatusRecord, StateStore};

/// Result of triggering a `cast` CI run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiTriggerReport {
    /// Repository canonical path.
    pub repo_path: String,
    /// Commit SHA triggered.
    pub commit: String,
    /// Git ref name triggered.
    pub ref_name: String,
    /// Whether `cast` accepted the trigger.
    pub triggered: bool,
    /// HTTP status or detail message.
    pub detail: String,
}

const MAX_CI_STATUSES_PER_REPO: usize = 500;

/// CI integration engine bridging veco pushes with `cast`.
#[derive(Debug, Clone)]
pub struct CiEngine {
    config: VecoConfig,
    store: StateStore,
    bus: EventBus,
    http: Client,
}

impl CiEngine {
    /// Creates a new CI engine.
    pub fn new(config: VecoConfig, store: StateStore, bus: EventBus) -> Self {
        let http = Client::builder()
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| Client::new());
        Self {
            config,
            store,
            bus,
            http,
        }
    }

    /// Records or updates a CI check status for `(repo_path, commit, context)`.
    pub fn record_status(
        &self,
        repo_path: &RepoPath,
        commit: &str,
        context: &str,
        state: &str,
        target_url: Option<String>,
        description: &str,
    ) -> Result<CiStatusRecord> {
        let commit_norm = commit.trim();
        if !(7..=64).contains(&commit_norm.len())
            || !commit_norm.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(VecoError::InvalidInput(format!(
                "invalid commit SHA '{commit}' (expected 7..=64 hex characters)"
            )));
        }
        let state_norm = state.trim().to_ascii_lowercase();
        if !matches!(
            state_norm.as_str(),
            "pending" | "success" | "failure" | "error" | "warning"
        ) {
            return Err(VecoError::InvalidInput(format!(
                "invalid CI state '{state}' (expected pending|success|failure|error|warning)"
            )));
        }
        let normalized_url = match target_url {
            Some(u) if !u.trim().is_empty() => {
                crate::git::write::validate_release_link_url(&u)?;
                Some(u.trim().to_string())
            }
            _ => None,
        };

        let rec = self
            .store
            .get_repo_by_path(repo_path)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {repo_path}")))?;

        let status = CiStatusRecord {
            commit: commit_norm.to_ascii_lowercase(),
            context: context.trim().to_string(),
            state: state_norm.clone(),
            target_url: normalized_url,
            description: description.to_string(),
            updated_at: Utc::now(),
        };

        self.store.update_repo(rec.uuid, |r| {
            if let Some(existing) = r
                .ci_statuses
                .iter_mut()
                .find(|s| s.commit == status.commit && s.context == status.context)
            {
                *existing = status.clone();
            } else {
                r.ci_statuses.push(status.clone());
                if r.ci_statuses.len() > MAX_CI_STATUSES_PER_REPO {
                    r.ci_statuses.sort_by_key(|s| s.updated_at);
                    let excess = r.ci_statuses.len() - MAX_CI_STATUSES_PER_REPO;
                    r.ci_statuses.drain(0..excess);
                }
            }
            Ok(())
        })?;

        self.bus.publish(VecoEvent::CiStatusUpdated {
            repo_uuid: rec.uuid,
            commit: status.commit.clone(),
            context: status.context.clone(),
            state: state_norm,
        });
        Ok(status)
    }

    /// Lists recorded CI statuses for a repository, optionally filtered by commit SHA.
    pub fn list_statuses(
        &self,
        repo_path: &RepoPath,
        commit_filter: Option<&str>,
    ) -> Result<Vec<CiStatusRecord>> {
        let rec = self
            .store
            .get_repo_by_path(repo_path)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {repo_path}")))?;
        let mut statuses = rec.ci_statuses;
        if let Some(sha) = commit_filter {
            statuses.retain(|s| s.commit == sha || s.commit.starts_with(sha));
        }
        statuses.sort_by_key(|a| std::cmp::Reverse(a.updated_at));
        Ok(statuses)
    }

    /// Triggers a `cast` (or legacy `muros`) build for a repository commit and records an initial `pending` status.
    pub async fn trigger(
        &self,
        repo_path: &RepoPath,
        commit: &str,
        ref_name: &str,
        actor: &str,
    ) -> Result<CiTriggerReport> {
        let Some(build_url) = self.config.ci.effective_url() else {
            return Ok(CiTriggerReport {
                repo_path: repo_path.canonical(),
                commit: commit.to_string(),
                ref_name: ref_name.to_string(),
                triggered: false,
                detail: "ci.cast_url not configured".to_string(),
            });
        };

        let base = build_url.trim_end_matches('/');
        let trigger_format = self
            .config
            .ci
            .trigger_format
            .as_deref()
            .unwrap_or("cast_v1")
            .trim()
            .to_ascii_lowercase();
        let token = self.config.ci.load_effective_token()?;

        let (endpoint, body) = if trigger_format == "legacy" {
            (
                format!("{base}/api/v1/trigger"),
                json!({
                    "repo": repo_path.canonical(),
                    "commit": commit,
                    "ref": ref_name,
                    "actor": actor,
                    "clone_url": format!("https://{}/{}.git", self.config.domain, repo_path.canonical()),
                }),
            )
        } else {
            let kind = if ref_name.starts_with("refs/tags/") {
                "tag"
            } else {
                "push"
            };
            (
                format!("{base}/api/v1/repos/{}/triggers", repo_path.canonical()),
                json!({
                    "kind": kind,
                    "ref": ref_name,
                    "commit": commit,
                }),
            )
        };

        let mut req = self.http.post(&endpoint).json(&body);
        if let Some(ref tok) = token {
            req = req.bearer_auth(tok);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| VecoError::Internal(format!("cast trigger failed: {e}")))?;
        let status = resp.status();
        let ok = status.is_success();
        let run_id = if ok {
            resp.json::<serde_json::Value>().await.ok().and_then(|v| {
                v.get("run_id")
                    .or_else(|| v.get("id"))
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(ToOwned::to_owned)
            })
        } else {
            None
        };
        if ok {
            let run_ref = run_id.as_deref().unwrap_or(commit);
            let _ = self.record_status(
                repo_path,
                commit,
                "cast",
                "pending",
                Some(format!("{base}/runs/{run_ref}")),
                "triggered by veco",
            );
        }
        Ok(CiTriggerReport {
            repo_path: repo_path.canonical(),
            commit: commit.to_string(),
            ref_name: ref_name.to_string(),
            triggered: ok,
            detail: format!("HTTP {}", status.as_u16()),
        })
    }

    /// Spawns the in-process event listener that triggers `cast` on pushes and patch updates.
    pub fn spawn_event_listener(self, bus: EventBus) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut rx = bus.subscribe();
            while let Ok(ev) = rx.recv().await {
                if self.config.ci.effective_url().is_none() {
                    continue;
                }
                match ev {
                    VecoEvent::Push {
                        repo_path,
                        actor,
                        updates,
                        ci_skip,
                        ..
                    } if !ci_skip => {
                        if let Ok(rp) = RepoPath::parse(&repo_path) {
                            for upd in updates {
                                if upd.new_oid != "0000000000000000000000000000000000000000" {
                                    let _ = self
                                        .trigger(&rp, &upd.new_oid, &upd.ref_name, &actor)
                                        .await;
                                }
                            }
                        }
                    }
                    VecoEvent::CobChanged {
                        repo_uuid,
                        kind,
                        object_id,
                        action,
                        actor,
                    } if kind == "patch" && matches!(action.as_str(), "create" | "synchronize") => {
                        if let Ok(Some(rec)) = self.store.get_repo_by_uuid(repo_uuid)
                            && let Ok(rp) = RepoPath::parse(&rec.path)
                        {
                            let bare = rp.bare_disk_path(&self.config.repos_dir);
                            if let Ok(patch) =
                                crate::radicle::CobStore::get_patch(&bare, &object_id)
                            {
                                let pull_ref = format!("refs/pull/{}/head", patch.number);
                                let _ = self.trigger(&rp, &patch.head_oid, &pull_ref, &actor).await;
                            }
                        }
                    }
                    _ => {}
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::RepoManager;
    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::post;
    use tempfile::tempdir;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cast_trigger_and_ci_status_updates() {
        let tmp = tempdir().unwrap();
        let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
        let token_path = tmp.path().join("cast.token");
        std::fs::write(&token_path, "secret-ci-token\n").unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route(
                "/api/v1/repos/alice/app/triggers",
                post(
                    |headers: axum::http::HeaderMap,
                     axum::Json(body): axum::Json<serde_json::Value>| async move {
                        assert_eq!(
                            headers
                                .get(axum::http::header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok()),
                            Some("Bearer secret-ci-token")
                        );
                        assert_eq!(body["kind"], "push");
                        assert_eq!(body["ref"], "refs/heads/main");
                        assert_eq!(body["commit"], "deadbeef");
                        (
                            StatusCode::ACCEPTED,
                            axum::Json(json!({ "run_id": "run-uuid-42" })),
                        )
                    },
                ),
            )
            .route("/api/v1/trigger", post(|| async { StatusCode::ACCEPTED }));
        let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        cfg.ci.cast_url = Some(format!("http://{addr}"));
        cfg.ci.cast_token_file = Some(token_path);
        let store = StateStore::open(&cfg.state_dir).unwrap();
        store.create_user("alice", None, None, true, false).unwrap();
        let bus = EventBus::default();
        let mgr = RepoManager::new(cfg.clone(), store.clone(), bus.clone());
        let rp = RepoPath::parse("alice/app").unwrap();
        mgr.create_repo(&rp, Some(false), None, None).unwrap();

        let ci = CiEngine::new(cfg.clone(), store.clone(), bus.clone());
        let rep = ci
            .trigger(&rp, "deadbeef", "refs/heads/main", "alice")
            .await
            .unwrap();
        assert!(rep.triggered);
        let statuses = ci.list_statuses(&rp, Some("deadbeef")).unwrap();
        assert_eq!(statuses[0].state, "pending");
        assert_eq!(
            statuses[0].target_url.as_deref(),
            Some(format!("http://{addr}/runs/run-uuid-42").as_str())
        );

        let mut legacy_cfg = cfg;
        legacy_cfg.ci.trigger_format = Some("legacy".to_string());
        let legacy_ci = CiEngine::new(legacy_cfg, store, bus);
        let legacy_rep = legacy_ci
            .trigger(&rp, "cafebabe", "refs/heads/main", "alice")
            .await
            .unwrap();
        assert!(legacy_rep.triggered);

        ci.record_status(&rp, "deadbeef", "cast", "success", None, "passed")
            .unwrap();
        assert_eq!(
            ci.list_statuses(&rp, Some("deadbeef")).unwrap()[0].state,
            "success"
        );

        srv.abort();
    }
}
