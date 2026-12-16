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

/// Optional change/patch metadata attached to a pull-request/patch CI trigger.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiTriggerChange {
    /// Change or patch numeric/string identifier (e.g. `"42"`).
    pub id: String,
    /// Target base branch full ref (e.g. `"refs/heads/main"`).
    pub base_ref: String,
    /// Optional source head branch full ref (e.g. `"refs/heads/feat/foo"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_ref: Option<String>,
}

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

        self.persist_status(rec.uuid, status)
    }

    fn persist_status(
        &self,
        repo_uuid: uuid::Uuid,
        status: CiStatusRecord,
    ) -> Result<CiStatusRecord> {
        let mut current = None;
        self.store.update_repo(repo_uuid, |r| {
            if let Some(existing) = r
                .ci_statuses
                .iter_mut()
                .find(|s| s.commit == status.commit && s.context == status.context)
            {
                if existing.updated_at > status.updated_at {
                    current = Some(existing.clone());
                    return Ok(());
                }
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

        if let Some(newer) = current {
            return Ok(newer);
        }
        self.bus.publish(VecoEvent::CiStatusUpdated {
            repo_uuid,
            commit: status.commit.clone(),
            context: status.context.clone(),
            state: status.state.clone(),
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

    /// Triggers a CI build for a repository commit (auto-detecting `refs/pull/<n>/head` change triggers) and records an initial `pending` status.
    pub async fn trigger(
        &self,
        repo_path: &RepoPath,
        commit: &str,
        ref_name: &str,
        actor: &str,
    ) -> Result<CiTriggerReport> {
        let inferred_change = infer_change_for_ref(&self.config, &self.store, repo_path, ref_name);
        self.trigger_with_change(repo_path, commit, ref_name, actor, inferred_change.as_ref())
            .await
    }

    /// Triggers a CI build for a repository commit with optional explicit change/patch metadata.
    pub async fn trigger_with_change(
        &self,
        repo_path: &RepoPath,
        commit: &str,
        ref_name: &str,
        actor: &str,
        change: Option<&CiTriggerChange>,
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

        if !(7..=64).contains(&commit.trim().len())
            || !commit.trim().bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(VecoError::InvalidInput("invalid commit SHA".into()));
        }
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

        let started = Utc::now();
        let resp = if trigger_format == "gitea_webhook" {
            let repo_canonical = repo_path.canonical();
            let mut parts = repo_canonical.split('/');
            let owner = parts.next().unwrap_or("");
            let repo_name = repo_canonical.rsplit('/').next().unwrap_or(&repo_canonical);
            let default_branch = self
                .store
                .get_repo_by_path(repo_path)
                .ok()
                .flatten()
                .map(|r| r.default_branch)
                .unwrap_or_else(|| self.config.default_branch.clone());
            let clone_url = format!("https://{}/{repo_canonical}.git", self.config.domain);
            let html_url = format!("https://{}/{repo_canonical}", self.config.domain);
            let repo_obj = json!({
                "name": repo_name,
                "full_name": repo_canonical,
                "default_branch": default_branch,
                "owner": { "login": owner, "username": owner },
                "clone_url": clone_url,
                "html_url": html_url,
            });
            let (event_name, body) = if let Some(ch) = change {
                let pr_num = ch.id.parse::<u64>().unwrap_or(0);
                let head_branch = ch
                    .head_ref
                    .as_deref()
                    .map(|r| r.trim_start_matches("refs/heads/"))
                    .unwrap_or(ref_name);
                let base_branch = ch.base_ref.trim_start_matches("refs/heads/");
                (
                    "pull_request",
                    json!({
                        "action": "synchronize",
                        "number": pr_num,
                        "pull_request": {
                            "id": pr_num,
                            "number": pr_num,
                            "state": "open",
                            "head": { "sha": commit, "ref": head_branch, "repo": repo_obj },
                            "base": { "ref": base_branch, "repo": repo_obj },
                        },
                        "repository": repo_obj,
                        "sender": { "login": actor, "username": actor },
                    }),
                )
            } else {
                (
                    "push",
                    json!({
                        "ref": ref_name,
                        "after": commit,
                        "repository": repo_obj,
                        "pusher": { "username": actor },
                        "sender": { "login": actor, "username": actor },
                    }),
                )
            };
            let payload_str = serde_json::to_string(&body)?;
            let delivery_id = uuid::Uuid::new_v4().to_string();
            let mut req = self
                .http
                .post(base)
                .header("Content-Type", "application/json")
                .header("X-Gitea-Event", event_name)
                .header("X-Veco-Event", event_name)
                .header("X-Gitea-Delivery", &delivery_id)
                .header("X-Veco-Delivery", &delivery_id)
                .body(payload_str.clone());
            if let Some(ref secret) = token {
                let sig = crate::webhooks::sign_hmac_sha256(secret, payload_str.as_bytes());
                req = req
                    .header("X-Gitea-Signature", &sig)
                    .header("X-Veco-Signature-256", format!("sha256={sig}"));
            }
            req.send()
                .await
                .map_err(|e| VecoError::Internal(format!("gitea webhook trigger failed: {e}")))?
        } else {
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
            } else if let Some(ch) = change {
                let mut ch_obj = serde_json::Map::new();
                ch_obj.insert("id".to_string(), json!(ch.id));
                ch_obj.insert("base_ref".to_string(), json!(ch.base_ref));
                if let Some(ref hr) = ch.head_ref {
                    ch_obj.insert("head_ref".to_string(), json!(hr));
                }
                (
                    format!("{base}/api/v1/repos/{}/triggers", repo_path.canonical()),
                    json!({
                        "kind": "change",
                        "ref": ref_name,
                        "commit": commit,
                        "change": ch_obj,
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

            req.send()
                .await
                .map_err(|e| VecoError::Internal(format!("cast trigger failed: {e}")))?
        };

        let status = resp.status();
        let mut ok = status.is_success();
        let (run_id, runs_url) = if ok {
            resp.json::<serde_json::Value>()
                .await
                .ok()
                .map(|v| {
                    if v["ignored"] == true {
                        ok = false;
                    }
                    let rid = v
                        .get("run_id")
                        .or_else(|| v.get("id"))
                        .and_then(|x| x.as_str())
                        .filter(|s| !s.trim().is_empty())
                        .map(ToOwned::to_owned);
                    let rurl = v
                        .get("runs_url")
                        .and_then(|x| x.as_str())
                        .filter(|s| !s.trim().is_empty())
                        .map(ToOwned::to_owned);
                    (rid, rurl)
                })
                .unwrap_or((None, None))
        } else {
            (None, None)
        };
        if ok {
            let target_url = match (run_id, runs_url) {
                (Some(rid), _) => format!("{base}/runs/{rid}"),
                (None, Some(url)) => url,
                (None, None) => format!("{base}/repos/{}/runs", repo_path.canonical()),
            };
            if let Some(repo) = self.store.get_repo_by_path(repo_path)? {
                crate::git::write::validate_release_link_url(&target_url)?;
                self.persist_status(
                    repo.uuid,
                    CiStatusRecord {
                        commit: commit.trim().to_ascii_lowercase(),
                        context: "cast".into(),
                        state: "pending".into(),
                        target_url: Some(target_url),
                        description: "triggered by veco".into(),
                        updated_at: started,
                    },
                )?;
            }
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
                                let change = CiTriggerChange {
                                    id: patch.number.to_string(),
                                    base_ref: format!("refs/heads/{}", patch.base_branch),
                                    head_ref: Some(format!("refs/heads/{}", patch.head_branch)),
                                };
                                let _ = self
                                    .trigger_with_change(
                                        &rp,
                                        &patch.head_oid,
                                        &pull_ref,
                                        &actor,
                                        Some(&change),
                                    )
                                    .await;
                            }
                        }
                    }
                    _ => {}
                }
            }
        })
    }
}

fn infer_change_for_ref(
    config: &VecoConfig,
    store: &StateStore,
    repo_path: &RepoPath,
    ref_name: &str,
) -> Option<CiTriggerChange> {
    let num = ref_name
        .strip_prefix("refs/pull/")
        .and_then(|rest| rest.strip_suffix("/head"))
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))?;
    let bare = repo_path.bare_disk_path(&config.repos_dir);
    if let Ok(patch) = crate::radicle::CobStore::get_patch(&bare, num) {
        return Some(CiTriggerChange {
            id: patch.number.to_string(),
            base_ref: format!("refs/heads/{}", patch.base_branch),
            head_ref: Some(format!("refs/heads/{}", patch.head_branch)),
        });
    }
    let default_branch = store
        .get_repo_by_path(repo_path)
        .ok()
        .flatten()
        .map(|r| r.default_branch)
        .unwrap_or_else(|| config.default_branch.clone());
    Some(CiTriggerChange {
        id: num.to_string(),
        base_ref: format!("refs/heads/{default_branch}"),
        head_ref: None,
    })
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
