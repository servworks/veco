//! Async HMAC-SHA256 webhook dispatcher with SSRF IP/DNS guard, retries, delivery log, and replay.

use std::fs;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use ipnet::IpNet;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use uuid::Uuid;

use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::events::{EventBus, VecoEvent};
use crate::path::RepoPath;
use crate::store::{StateStore, WebhookConfig, append_jsonl, lock_file};

type HmacSha256 = Hmac<Sha256>;

/// Delivery attempt record stored in `state_dir/logs/webhook-deliveries.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookDelivery {
    /// Unique delivery UUID (used for `X-Veco-Delivery` and `veco webhook replay`).
    pub id: Uuid,
    /// Repository UUID.
    pub repo_uuid: Uuid,
    /// Webhook configuration ID.
    pub webhook_id: Uuid,
    /// Target URL.
    pub url: String,
    /// Event type (`push`, `issue`, `patch`, `ping`).
    pub event: String,
    /// Serialized JSON payload body.
    pub payload: String,
    /// HTTP response status code (if connected).
    #[serde(default)]
    pub status_code: Option<u16>,
    /// Whether delivery succeeded (`2xx`).
    pub success: bool,
    /// Number of attempts executed.
    pub attempts: u32,
    /// Optional error message.
    #[serde(default)]
    pub error: Option<String>,
    /// Delivery timestamp.
    pub timestamp: DateTime<Utc>,
}

/// Computes lowercase hex HMAC-SHA256 over `payload` using `secret`.
pub fn sign_hmac_sha256(secret: &str, payload: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
    mac.update(payload);
    hex::encode(mac.finalize().into_bytes())
}

/// Returns true if `ip` belongs to a loopback, private, link-local, metadata, CGNAT, or multicast range.
pub fn is_blocked_ssrf_ip(ip: IpAddr) -> bool {
    let blocked_cidrs = [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/96",
        "::/128",
        "::1/128",
        "64:ff9b::/96",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ];
    for cidr in blocked_cidrs {
        if let Ok(net) = cidr.parse::<IpNet>()
            && net.contains(&ip)
        {
            return true;
        }
    }
    if let IpAddr::V6(v6) = ip
        && let Some(mapped) = v6.to_ipv4_mapped()
    {
        return is_blocked_ssrf_ip(IpAddr::V4(mapped));
    }
    false
}

/// Returns true if `ip` is blocked by the SSRF guard after honoring explicit `allowed_cidrs`.
pub fn is_blocked_ssrf_ip_with_allowlist(ip: IpAddr, allowed_cidrs: &[IpNet]) -> bool {
    let canon = ip.to_canonical();
    if allowed_cidrs.iter().any(|net| net.contains(&canon)) {
        return false;
    }
    is_blocked_ssrf_ip(canon)
}

/// Validates a webhook target URL against SSRF (scheme + resolved IP check).
pub fn validate_webhook_url(raw_url: &str) -> Result<()> {
    validate_webhook_url_with_allowlist(raw_url, &[])
}

/// Validates a webhook target URL against SSRF while permitting explicitly whitelisted CIDRs.
pub fn validate_webhook_url_with_allowlist(raw_url: &str, allowed_cidrs: &[IpNet]) -> Result<()> {
    validate_webhook_url_inner(raw_url, false, allowed_cidrs).map(|_| ())
}

/// Parses configured `webhooks.allowed_cidrs` entries (bare IPs or CIDRs) into `IpNet`s.
pub(crate) fn parse_allowed_cidrs(entries: &[String]) -> Vec<IpNet> {
    entries
        .iter()
        .filter_map(|raw| oath::config::parse_ip_or_cidr(raw).ok())
        .collect()
}

/// Resolves and validates `raw_url` off-thread (failing closed on DNS errors) and returns a
/// redirect-disabled `reqwest::Client` pinned to the validated `SocketAddr`s against DNS rebinding.
pub(crate) async fn build_pinned_http_client(
    raw_url: &str,
    allowed_cidrs: Vec<IpNet>,
    timeout: Duration,
) -> Result<Client> {
    let url_owned = raw_url.to_string();
    let (bare_host, validated_addrs) = tokio::task::spawn_blocking(move || {
        validate_webhook_url_inner(&url_owned, true, &allowed_cidrs)
    })
    .await
    .map_err(|e| VecoError::Internal(format!("SSRF DNS resolution join error: {e}")))??;
    let mut builder = Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none());
    if bare_host.parse::<IpAddr>().is_err() {
        builder = builder.resolve_to_addrs(&bare_host, &validated_addrs);
    }
    builder
        .build()
        .map_err(|e| VecoError::Internal(format!("HTTP client build failed: {e}")))
}

fn validate_webhook_url_inner(
    raw_url: &str,
    require_dns_resolution: bool,
    allowed_cidrs: &[IpNet],
) -> Result<(String, Vec<SocketAddr>)> {
    let parsed = reqwest::Url::parse(raw_url)
        .map_err(|e| VecoError::InvalidInput(format!("invalid webhook URL: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(VecoError::InvalidInput(
            "webhook URL scheme must be http or https".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| VecoError::InvalidInput("webhook URL missing host".into()))?;
    let bare_host = host.trim_start_matches('[').trim_end_matches(']');
    if (bare_host.eq_ignore_ascii_case("localhost") || bare_host.ends_with(".localhost"))
        && allowed_cidrs.is_empty()
    {
        return Err(VecoError::Forbidden(format!(
            "SSRF guard blocked localhost webhook target: {host}"
        )));
    }
    let port = parsed.port_or_known_default().unwrap_or(80);
    if let Ok(ip) = bare_host.parse::<IpAddr>() {
        if is_blocked_ssrf_ip_with_allowlist(ip, allowed_cidrs) {
            return Err(VecoError::Forbidden(format!(
                "SSRF guard blocked private/internal IP: {ip}"
            )));
        }
        return Ok((bare_host.to_string(), vec![SocketAddr::new(ip, port)]));
    }
    // Resolve hostname via system DNS and verify every resolved IP is allowed.
    match (bare_host, port).to_socket_addrs() {
        Ok(addrs) => {
            let mut validated = Vec::new();
            for addr in addrs {
                if is_blocked_ssrf_ip_with_allowlist(addr.ip(), allowed_cidrs) {
                    return Err(VecoError::Forbidden(format!(
                        "SSRF guard blocked resolved private IP {} for host {}",
                        addr.ip(),
                        host
                    )));
                }
                validated.push(addr);
            }
            if require_dns_resolution && validated.is_empty() {
                return Err(VecoError::Forbidden(format!(
                    "SSRF guard: DNS returned no addresses for {host}"
                )));
            }
            Ok((bare_host.to_string(), validated))
        }
        Err(_) if require_dns_resolution => Err(VecoError::Forbidden(format!(
            "SSRF guard: failed to resolve webhook host {host}"
        ))),
        Err(_) => Ok((bare_host.to_string(), Vec::new())),
    }
}

/// Webhook management and asynchronous delivery engine.
#[derive(Debug, Clone)]
pub struct WebhookEngine {
    config: VecoConfig,
    store: StateStore,
    http: Client,
    enforce_ssrf: bool,
}

impl WebhookEngine {
    /// Creates a production webhook engine with strict SSRF enforcement.
    pub fn new(config: VecoConfig, store: StateStore) -> Self {
        let http = Client::builder()
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| Client::new());
        Self {
            config,
            store,
            http,
            enforce_ssrf: true,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_ssrf_bypass_for_tests(mut self) -> Self {
        self.enforce_ssrf = false;
        self
    }

    fn allowed_cidrs(&self) -> Vec<IpNet> {
        self.config
            .webhooks
            .allowed_cidrs
            .iter()
            .filter_map(|raw| oath::config::parse_ip_or_cidr(raw).ok())
            .collect()
    }

    /// Registers a webhook on a repository, storing its signing secret in `webhook_secrets.json` (0600).
    pub fn add_webhook(
        &self,
        repo_path: &RepoPath,
        url: &str,
        events: Vec<String>,
        secret: Option<String>,
    ) -> Result<WebhookConfig> {
        if self.enforce_ssrf {
            validate_webhook_url_with_allowlist(url, &self.allowed_cidrs())?;
        }
        let rec = self
            .store
            .get_repo_by_path(repo_path)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {repo_path}")))?;
        let wh = WebhookConfig {
            id: Uuid::new_v4(),
            url: url.trim().to_string(),
            events: if events.is_empty() {
                vec!["push".to_string()]
            } else {
                events
            },
            active: true,
            content_type: "application/json".to_string(),
            created_at: Utc::now(),
        };
        if let Some(sec) = secret
            && !sec.is_empty()
        {
            self.store.set_webhook_secret(wh.id, sec)?;
        }
        self.store.update_repo(rec.uuid, |r| {
            r.webhooks.push(wh.clone());
            Ok(())
        })?;
        Ok(wh)
    }

    /// Removes a webhook and its secret from a repository.
    pub fn remove_webhook(&self, repo_path: &RepoPath, webhook_id: Uuid) -> Result<WebhookConfig> {
        let rec = self
            .store
            .get_repo_by_path(repo_path)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {repo_path}")))?;
        let mut removed = None;
        self.store.update_repo(rec.uuid, |r| {
            let pos = r
                .webhooks
                .iter()
                .position(|w| w.id == webhook_id)
                .ok_or_else(|| VecoError::NotFound(format!("webhook not found: {webhook_id}")))?;
            removed = Some(r.webhooks.remove(pos));
            Ok(())
        })?;
        self.store.remove_webhook_secret(webhook_id)?;
        Ok(removed.expect("removed webhook"))
    }

    /// Lists webhooks configured on a repository.
    pub fn list_webhooks(&self, repo_path: &RepoPath) -> Result<Vec<WebhookConfig>> {
        let rec = self
            .store
            .get_repo_by_path(repo_path)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {repo_path}")))?;
        Ok(rec.webhooks)
    }

    /// Sends a test `ping` event to a specific webhook and logs the delivery attempt.
    pub async fn test_webhook(
        &self,
        repo_path: &RepoPath,
        webhook_id: Uuid,
    ) -> Result<WebhookDelivery> {
        let rec = self
            .store
            .get_repo_by_path(repo_path)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {repo_path}")))?;
        let wh = rec
            .webhooks
            .iter()
            .find(|w| w.id == webhook_id)
            .ok_or_else(|| VecoError::NotFound(format!("webhook not found: {webhook_id}")))?
            .clone();
        let payload = serde_json::to_string(&json!({
            "event": "ping",
            "repository": { "uuid": rec.uuid, "full_name": rec.path },
            "timestamp": Utc::now(),
        }))?;
        Ok(self
            .deliver_once_with_retries(rec.uuid, &wh, "ping", &payload)
            .await)
    }

    /// Dispatches an event payload to all matching active webhooks on a repository.
    pub async fn dispatch_event(
        &self,
        repo_uuid: Uuid,
        event_name: &str,
        payload_val: &Value,
    ) -> Result<Vec<WebhookDelivery>> {
        let Some(rec) = self.store.get_repo_by_uuid(repo_uuid)? else {
            return Ok(Vec::new());
        };
        let payload = serde_json::to_string(payload_val)?;
        let mut results = Vec::new();
        for wh in &rec.webhooks {
            if !wh.active {
                continue;
            }
            let subscribed = wh
                .events
                .iter()
                .any(|e| e == "*" || e.eq_ignore_ascii_case(event_name));
            if !subscribed {
                continue;
            }
            results.push(
                self.deliver_once_with_retries(rec.uuid, wh, event_name, &payload)
                    .await,
            );
        }
        Ok(results)
    }

    /// Lists recent webhook deliveries from `logs/webhook-deliveries.jsonl`.
    pub fn list_deliveries(
        &self,
        repo_uuid: Option<Uuid>,
        limit: usize,
    ) -> Result<Vec<WebhookDelivery>> {
        let path = self.deliveries_log_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let text = fs::read_to_string(&path)?;
        let mut out = Vec::new();
        for line in text.lines().rev() {
            let Ok(entry) = serde_json::from_str::<WebhookDelivery>(line) else {
                continue;
            };
            if let Some(id) = repo_uuid
                && entry.repo_uuid != id
            {
                continue;
            }
            out.push(entry);
            if limit > 0 && out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    /// Replays a previously logged webhook delivery scoped strictly to `repo_uuid` and an active webhook.
    pub async fn replay_delivery(
        &self,
        repo_uuid: Uuid,
        delivery_id: Uuid,
    ) -> Result<WebhookDelivery> {
        let orig = self
            .list_deliveries(Some(repo_uuid), 0)?
            .into_iter()
            .find(|d| d.id == delivery_id && d.repo_uuid == repo_uuid)
            .ok_or_else(|| VecoError::NotFound(format!("delivery not found: {delivery_id}")))?;
        let repo = self
            .store
            .get_repo_by_uuid(repo_uuid)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {repo_uuid}")))?;
        let wh = repo
            .webhooks
            .iter()
            .find(|w| w.id == orig.webhook_id && w.active)
            .ok_or_else(|| {
                VecoError::NotFound(format!(
                    "webhook not found or inactive: {}",
                    orig.webhook_id
                ))
            })?;
        Ok(self
            .deliver_once_with_retries(repo_uuid, wh, &orig.event, &orig.payload)
            .await)
    }

    /// Spawns the in-process Tokio listener dispatching webhooks on `EventBus` events.
    pub fn spawn_event_listener(self, bus: EventBus) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut rx = bus.subscribe();
            while let Ok(ev) = rx.recv().await {
                match &ev {
                    VecoEvent::Push {
                        repo_uuid,
                        repo_path,
                        actor,
                        updates,
                        ci_skip,
                        push_options,
                    } => {
                        let primary = updates.first();
                        let default_branch = self
                            .store
                            .get_repo_by_uuid(*repo_uuid)
                            .ok()
                            .flatten()
                            .map(|r| r.default_branch)
                            .unwrap_or_else(|| self.config.default_branch.clone());
                        let (owner, repo_name) = split_repo_owner_name(repo_path);
                        let payload = json!({
                            "event": "push",
                            "ref": primary.map(|u| u.ref_name.as_str()).unwrap_or(""),
                            "before": primary.map(|u| u.old_oid.as_str()).unwrap_or(""),
                            "after": primary.map(|u| u.new_oid.as_str()).unwrap_or(""),
                            "repository": {
                                "uuid": repo_uuid,
                                "name": repo_name,
                                "full_name": repo_path,
                                "default_branch": default_branch,
                                "owner": { "login": owner, "username": owner },
                                "clone_url": format!("https://{}/{repo_path}.git", self.config.domain),
                                "html_url": format!("https://{}/{repo_path}", self.config.domain),
                            },
                            "pusher": { "username": actor },
                            "updates": updates,
                            "ci_skip": ci_skip,
                            "push_options": push_options,
                        });
                        let _ = self.dispatch_event(*repo_uuid, "push", &payload).await;
                    }
                    VecoEvent::CobChanged {
                        repo_uuid,
                        kind,
                        object_id,
                        action,
                        actor,
                    } => {
                        let repo_rec = self.store.get_repo_by_uuid(*repo_uuid).ok().flatten();
                        let repo_path = repo_rec
                            .as_ref()
                            .map(|r| r.path.clone())
                            .unwrap_or_default();
                        let default_branch = repo_rec
                            .as_ref()
                            .map(|r| r.default_branch.clone())
                            .unwrap_or_else(|| self.config.default_branch.clone());
                        let payload = json!({
                            "event": kind,
                            "action": action,
                            "object_id": object_id,
                            "actor": actor,
                            "repository": {
                                "uuid": repo_uuid,
                                "full_name": repo_path,
                                "html_url": format!("https://{}/{repo_path}", self.config.domain),
                            },
                        });
                        let _ = self
                            .dispatch_event(*repo_uuid, kind.as_str(), &payload)
                            .await;

                        if kind == "patch"
                            && let Some(pr_action) = map_patch_action_to_pr_action(action)
                            && let Ok(rp) = RepoPath::parse(&repo_path)
                        {
                            let bare = rp.bare_disk_path(&self.config.repos_dir);
                            if let Ok(patch) = crate::radicle::CobStore::get_patch(&bare, object_id)
                            {
                                let pr_payload = build_pull_request_payload(
                                    *repo_uuid,
                                    &repo_path,
                                    &default_branch,
                                    &self.config.domain,
                                    pr_action,
                                    actor,
                                    &patch,
                                );
                                let _ = self
                                    .dispatch_event(*repo_uuid, "pull_request", &pr_payload)
                                    .await;
                            }
                        }
                    }
                    _ => continue,
                }
            }
        })
    }

    async fn deliver_once_with_retries(
        &self,
        repo_uuid: Uuid,
        wh: &WebhookConfig,
        event_name: &str,
        payload: &str,
    ) -> WebhookDelivery {
        let delivery_id = Uuid::new_v4();
        let allowed_cidrs = self.allowed_cidrs();

        let pinned_client = if self.enforce_ssrf {
            match validate_webhook_url_inner(&wh.url, true, &allowed_cidrs) {
                Ok((bare_host, validated_addrs)) => {
                    let mut builder = Client::builder()
                        .timeout(Duration::from_secs(15))
                        .redirect(reqwest::redirect::Policy::none());
                    if bare_host.parse::<IpAddr>().is_err() {
                        builder = builder.resolve_to_addrs(&bare_host, &validated_addrs);
                    }
                    match builder.build() {
                        Ok(c) => Some(c),
                        Err(e) => {
                            let rec = WebhookDelivery {
                                id: delivery_id,
                                repo_uuid,
                                webhook_id: wh.id,
                                url: wh.url.clone(),
                                event: event_name.to_string(),
                                payload: payload.to_string(),
                                status_code: None,
                                success: false,
                                attempts: 0,
                                error: Some(e.to_string()),
                                timestamp: Utc::now(),
                            };
                            let _ = self.log_delivery(&rec);
                            return rec;
                        }
                    }
                }
                Err(e) => {
                    let rec = WebhookDelivery {
                        id: delivery_id,
                        repo_uuid,
                        webhook_id: wh.id,
                        url: wh.url.clone(),
                        event: event_name.to_string(),
                        payload: payload.to_string(),
                        status_code: None,
                        success: false,
                        attempts: 0,
                        error: Some(e.to_string()),
                        timestamp: Utc::now(),
                    };
                    let _ = self.log_delivery(&rec);
                    return rec;
                }
            }
        } else {
            None
        };
        let delivery_http = pinned_client.as_ref().unwrap_or(&self.http);

        let secret = self
            .store
            .get_webhook_secret(wh.id)
            .ok()
            .flatten()
            .unwrap_or_default();
        let sig_hex = if secret.is_empty() {
            None
        } else {
            Some(sign_hmac_sha256(&secret, payload.as_bytes()))
        };

        let mut last_status = None;
        let mut last_err = None;
        let mut success = false;
        let mut attempts = 0u32;

        for attempt in 1..=3u32 {
            attempts = attempt;
            let mut req = delivery_http
                .post(&wh.url)
                .header("Content-Type", &wh.content_type)
                .header("X-Veco-Event", event_name)
                .header("X-Gitea-Event", event_name)
                .header("X-Veco-Delivery", delivery_id.to_string())
                .header("X-Gitea-Delivery", delivery_id.to_string())
                .body(payload.to_string());

            if let Some(ref sig) = sig_hex {
                req = req
                    .header("X-Veco-Signature-256", format!("sha256={sig}"))
                    .header("X-Gitea-Signature", sig);
            }

            match req.send().await {
                Ok(resp) => {
                    let code = resp.status().as_u16();
                    last_status = Some(code);
                    if resp.status().is_success() {
                        success = true;
                        last_err = None;
                        break;
                    }
                    last_err = Some(format!("HTTP {code}"));
                    if code < 500 {
                        break;
                    }
                }
                Err(e) => {
                    last_err = Some(e.to_string());
                }
            }
            if attempt < 3 {
                tokio::time::sleep(Duration::from_millis(50 * u64::from(attempt))).await;
            }
        }

        let rec = WebhookDelivery {
            id: delivery_id,
            repo_uuid,
            webhook_id: wh.id,
            url: wh.url.clone(),
            event: event_name.to_string(),
            payload: payload.to_string(),
            status_code: last_status,
            success,
            attempts,
            error: last_err,
            timestamp: Utc::now(),
        };
        let _ = self.log_delivery(&rec);
        rec
    }

    fn deliveries_log_path(&self) -> std::path::PathBuf {
        self.config
            .state_dir
            .join("logs")
            .join("webhook-deliveries.jsonl")
    }

    fn log_delivery(&self, rec: &WebhookDelivery) -> Result<()> {
        append_jsonl(
            &self.deliveries_log_path(),
            &lock_file(&self.config.state_dir, "webhook_deliveries"),
            rec,
        )
    }
}

fn split_repo_owner_name(repo_path: &str) -> (&str, &str) {
    let mut parts = repo_path.split('/');
    let owner = parts.next().unwrap_or("");
    let name = repo_path.rsplit('/').next().unwrap_or(repo_path);
    (owner, name)
}

/// Maps a Radicle patch COB action (`create`, `synchronize`, `merge`, `close`, `archive`, `reopen`)
/// into a standard Gitea/Forgejo `pull_request` webhook action.
pub fn map_patch_action_to_pr_action(action: &str) -> Option<&'static str> {
    match action.trim().to_ascii_lowercase().as_str() {
        "create" => Some("opened"),
        "synchronize" => Some("synchronize"),
        "merge" | "close" | "archive" => Some("closed"),
        "reopen" => Some("reopened"),
        _ => None,
    }
}

/// Builds a standard Gitea/Forgejo `pull_request` webhook JSON payload from a Radicle patch COB.
pub fn build_pull_request_payload(
    repo_uuid: Uuid,
    repo_path: &str,
    default_branch: &str,
    domain: &str,
    pr_action: &str,
    actor: &str,
    patch: &crate::radicle::Patch,
) -> Value {
    let (owner, repo_name) = split_repo_owner_name(repo_path);
    let is_merged = patch.state == crate::radicle::PatchState::Merged;
    let state = if is_merged || patch.state == crate::radicle::PatchState::Archived {
        "closed"
    } else {
        "open"
    };
    let clone_url = format!("https://{domain}/{repo_path}.git");
    let html_url = format!("https://{domain}/{repo_path}");
    let repo_obj = json!({
        "uuid": repo_uuid,
        "name": repo_name,
        "full_name": repo_path,
        "default_branch": default_branch,
        "owner": { "login": owner, "username": owner },
        "clone_url": clone_url,
        "html_url": html_url,
    });
    json!({
        "action": pr_action,
        "number": patch.number,
        "pull_request": {
            "id": patch.number,
            "number": patch.number,
            "title": patch.title,
            "body": patch.description,
            "state": state,
            "merged": is_merged,
            "head": {
                "sha": patch.head_oid,
                "ref": patch.head_branch,
                "repo": repo_obj,
            },
            "base": {
                "sha": patch.base_oid,
                "ref": patch.base_branch,
                "repo": repo_obj,
            },
            "user": { "login": patch.author, "username": patch.author },
        },
        "repository": repo_obj,
        "sender": { "login": actor, "username": actor },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::RepoManager;
    use axum::Router;
    use axum::http::HeaderMap;
    use axum::routing::post;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::tempdir;

    #[test]
    fn ssrf_guard_blocks_loopback_private_and_metadata_ips() {
        for bad in [
            "http://127.0.0.1/hook",
            "http://localhost:8080/hook",
            "http://10.0.0.1/hook",
            "http://172.16.5.4/hook",
            "http://192.168.1.1/hook",
            "http://169.254.169.254/latest/meta-data",
            "http://[::1]/hook",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_webhook_url(bad).is_err(),
                "expected SSRF block for {bad}"
            );
        }
        assert!(validate_webhook_url("https://93.184.216.34/webhook").is_ok());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn webhook_hmac_signature_retry_and_replay() {
        let tmp = tempdir().unwrap();
        let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
        let store = StateStore::open(&cfg.state_dir).unwrap();
        store.create_user("alice", None, None, true, false).unwrap();
        let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());
        let rp = RepoPath::parse("alice/app").unwrap();
        mgr.create_repo(&rp, Some(false), None, None).unwrap();

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let secret = "super-secret-key".to_string();
        let sec_clone = secret.clone();

        let app = Router::new().route(
            "/hook",
            post(move |headers: HeaderMap, body: String| {
                let h = Arc::clone(&hits_clone);
                let sec = sec_clone.clone();
                async move {
                    let count = h.fetch_add(1, Ordering::SeqCst) + 1;
                    let expected = sign_hmac_sha256(&sec, body.as_bytes());
                    let got_veco = headers
                        .get("x-veco-signature-256")
                        .unwrap()
                        .to_str()
                        .unwrap();
                    let got_gitea = headers.get("x-gitea-signature").unwrap().to_str().unwrap();
                    assert_eq!(got_veco, format!("sha256={expected}"));
                    assert_eq!(got_gitea, expected);
                    // Fail first attempt with 500 to verify retry succeeds on attempt 2.
                    if count == 1 {
                        axum::http::StatusCode::INTERNAL_SERVER_ERROR
                    } else {
                        axum::http::StatusCode::OK
                    }
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let engine = WebhookEngine::new(cfg, store).with_ssrf_bypass_for_tests();
        let wh = engine
            .add_webhook(
                &rp,
                &format!("http://{addr}/hook"),
                vec!["push".into()],
                Some(secret),
            )
            .unwrap();

        let delivery = engine.test_webhook(&rp, wh.id).await.unwrap();
        assert!(delivery.success);
        assert_eq!(delivery.attempts, 2);
        assert_eq!(delivery.status_code, Some(200));

        let replayed = engine
            .replay_delivery(delivery.repo_uuid, delivery.id)
            .await
            .unwrap();
        assert!(replayed.success);
        assert_eq!(replayed.attempts, 1);

        srv.abort();
    }
}
