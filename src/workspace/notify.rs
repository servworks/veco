//! Outbound notification dispatcher subscribing to `EventBus` (webhooks, `ntfy`, Matrix).

use std::time::Duration;

use hmac::{Hmac, KeyInit as _, Mac as _};
use reqwest::Client;
use serde_json::json;
use sha2::Sha256;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::config::VecoConfig;
use crate::events::{EventBus, VecoEvent};

/// Spawns a background task forwarding matching `EventBus` events to configured outbound sinks.
pub fn spawn_notification_dispatcher(cfg: VecoConfig, bus: EventBus) -> Option<JoinHandle<()>> {
    if !cfg.notifications.enabled {
        return None;
    }
    let has_sink = cfg.notifications.webhook_url.is_some()
        || (cfg.notifications.ntfy_url.is_some() && cfg.notifications.ntfy_topic.is_some())
        || (cfg.notifications.matrix_homeserver.is_some()
            && cfg.notifications.matrix_room_id.is_some()
            && cfg.notifications.matrix_token.is_some());
    if !has_sink {
        return None;
    }

    let mut rx = bus.subscribe();
    Some(tokio::spawn(async move {
        let http = Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| Client::new());
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    if let Err(err) = dispatch_notification(&cfg, &http, &ev).await {
                        tracing::debug!(error = %err, "outbound notification dispatch skipped");
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    }))
}

/// Dispatches a single `VecoEvent` to all enabled SSRF-validated, DNS-pinned notification sinks.
pub async fn dispatch_notification(
    cfg: &VecoConfig,
    _http: &Client,
    ev: &VecoEvent,
) -> crate::error::Result<usize> {
    let ncfg = &cfg.notifications;
    if !ncfg.enabled {
        return Ok(0);
    }
    let (kind, title, body) = match format_event_notification(ev) {
        Some(parts) => parts,
        None => return Ok(0),
    };
    if !ncfg.events.is_empty()
        && !ncfg
            .events
            .iter()
            .any(|e| e == "*" || e.eq_ignore_ascii_case(kind))
    {
        return Ok(0);
    }

    let allowed_cidrs = crate::webhooks::parse_allowed_cidrs(&cfg.webhooks.allowed_cidrs);
    let timeout = Duration::from_secs(10);
    let mut delivered = 0usize;

    if let Some(ref url) = ncfg.webhook_url
        && let Ok(pinned) =
            crate::webhooks::build_pinned_http_client(url, allowed_cidrs.clone(), timeout).await
    {
        let payload = serde_json::to_vec(&json!({
            "kind": kind,
            "title": title,
            "body": body,
            "event": ev,
        }))?;
        let mut req = pinned
            .post(url)
            .header("content-type", "application/json")
            .header("x-veco-event", kind);
        if let Some(ref secret) = ncfg.webhook_secret
            && let Ok(mut mac) = <Hmac<Sha256>>::new_from_slice(secret.as_bytes())
        {
            mac.update(&payload);
            let sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
            req = req.header("x-veco-signature-256", sig);
        }
        if req
            .body(payload)
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
        {
            delivered += 1;
        }
    }

    if let (Some(base), Some(topic)) = (&ncfg.ntfy_url, &ncfg.ntfy_topic) {
        let encoded_topic = percent_encode_path_segment(topic.trim().trim_matches('/'));
        let target = format!("{}/{encoded_topic}", base.trim_end_matches('/'));
        if let Ok(pinned) =
            crate::webhooks::build_pinned_http_client(&target, allowed_cidrs.clone(), timeout).await
        {
            let safe_title = sanitize_header_ascii(&title);
            let mut req = pinned
                .post(&target)
                .header("Title", safe_title)
                .header("Tags", format!("veco,{kind}"))
                .body(body.clone());
            if let Some(ref tok) = ncfg.ntfy_token {
                req = req.bearer_auth(tok);
            }
            if req.send().await.is_ok_and(|r| r.status().is_success()) {
                delivered += 1;
            }
        }
    }

    if let (Some(hs), Some(room), Some(tok)) = (
        &ncfg.matrix_homeserver,
        &ncfg.matrix_room_id,
        &ncfg.matrix_token,
    ) {
        let txn = Uuid::new_v4().simple().to_string();
        let encoded_room = percent_encode_path_segment(room.trim());
        let target = format!(
            "{}/_matrix/client/v3/rooms/{encoded_room}/send/m.room.message/{txn}",
            hs.trim_end_matches('/')
        );
        if let Ok(pinned) =
            crate::webhooks::build_pinned_http_client(&target, allowed_cidrs, timeout).await
        {
            let res = pinned
                .put(&target)
                .bearer_auth(tok)
                .json(&json!({
                    "msgtype": "m.notice",
                    "body": format!("[veco] {title}: {body}"),
                }))
                .send()
                .await;
            if res.is_ok_and(|r| r.status().is_success()) {
                delivered += 1;
            }
        }
    }

    Ok(delivered)
}

fn percent_encode_path_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn sanitize_header_ascii(input: &str) -> String {
    let cleaned: String = input
        .chars()
        .map(|c| {
            if c.is_ascii() && !c.is_ascii_control() {
                c
            } else {
                ' '
            }
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "veco".to_string()
    } else {
        trimmed.chars().take(200).collect()
    }
}

fn format_event_notification(ev: &VecoEvent) -> Option<(&'static str, String, String)> {
    match ev {
        VecoEvent::CobChanged {
            kind,
            object_id,
            action,
            actor,
            ..
        } => Some((
            "cob",
            format!("{kind} {action} by @{actor}"),
            format!("@{actor} performed '{action}' on {kind} {object_id}"),
        )),
        VecoEvent::CiStatusUpdated {
            repo_uuid,
            commit,
            context,
            state,
        } if matches!(state.as_str(), "failure" | "error") => Some((
            "ci",
            format!("CI {state} on {repo_uuid} ({context})"),
            format!("CI check '{context}' reported {state} for commit {commit}"),
        )),
        VecoEvent::Push {
            repo_path,
            actor,
            updates,
            ..
        } => {
            let refs: Vec<&str> = updates.iter().map(|u| u.ref_name.as_str()).collect();
            Some((
                "push",
                format!("Push to {repo_path} by @{actor}"),
                format!("@{actor} updated {}", refs.join(", ")),
            ))
        }
        _ => None,
    }
}
