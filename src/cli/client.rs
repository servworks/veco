//! Remote HTTP JSON API client used by the CLI when `VECO_URL` is configured (and `--local` is unset).

use reqwest::Client;
use serde_json::{Value, json};

use crate::error::{Result, VecoError};

/// Typed HTTP client talking to a remote `veco` server's `/api/v1/veco/*` endpoints.
#[derive(Debug, Clone)]
pub struct RemoteClient {
    base_url: String,
    token: Option<String>,
    http: Client,
}

impl RemoteClient {
    /// Creates a new remote client targeting `base_url` with an optional PAT.
    pub fn new(base_url: &str, token: Option<String>) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            token,
            http: Client::new(),
        }
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(ref tok) = self.token {
            req.bearer_auth(tok)
        } else {
            req
        }
    }

    /// Performs a `GET` request against `path` (relative to `base_url`) and returns JSON.
    pub async fn get_json(&self, path: &str) -> Result<Value> {
        let url = format!("{}{path}", self.base_url);
        let resp = self
            .apply_auth(self.http.get(&url))
            .send()
            .await
            .map_err(|e| VecoError::Internal(format!("HTTP GET {url} failed: {e}")))?;
        parse_response(resp).await
    }

    /// Performs a `POST` request with a JSON body and returns JSON.
    pub async fn post_json(&self, path: &str, body: &Value) -> Result<Value> {
        let url = format!("{}{path}", self.base_url);
        let resp = self
            .apply_auth(self.http.post(&url).json(body))
            .send()
            .await
            .map_err(|e| VecoError::Internal(format!("HTTP POST {url} failed: {e}")))?;
        parse_response(resp).await
    }

    /// Performs a `DELETE` request and returns JSON.
    pub async fn delete_json(&self, path: &str) -> Result<Value> {
        let url = format!("{}{path}", self.base_url);
        let resp = self
            .apply_auth(self.http.delete(&url))
            .send()
            .await
            .map_err(|e| VecoError::Internal(format!("HTTP DELETE {url} failed: {e}")))?;
        parse_response(resp).await
    }

    /// Lists repositories from the remote server.
    pub async fn list_repos(&self, namespace: Option<&str>) -> Result<Value> {
        let path = match namespace {
            Some(ns) => format!("/api/v1/veco/repos?namespace={ns}"),
            None => "/api/v1/veco/repos".to_string(),
        };
        self.get_json(&path).await
    }

    /// Creates a repository on the remote server.
    pub async fn create_repo(
        &self,
        path: &str,
        private: Option<bool>,
        description: Option<&str>,
        default_branch: Option<&str>,
    ) -> Result<Value> {
        self.post_json(
            "/api/v1/veco/repos",
            &json!({
                "path": path,
                "private": private,
                "description": description,
                "default_branch": default_branch,
            }),
        )
        .await
    }

    /// Fetches repository metadata from the remote server.
    pub async fn repo_info(&self, path: &str) -> Result<Value> {
        self.get_json(&format!("/api/v1/veco/repo/{path}/-/info"))
            .await
    }

    /// Searches code or commits on the remote server.
    pub async fn search(
        &self,
        query: &str,
        repo: Option<&str>,
        commits: bool,
        regex: bool,
        limit: usize,
    ) -> Result<Value> {
        let mut qs = format!(
            "/api/v1/veco/search?q={}&commits={commits}&regex={regex}&limit={limit}",
            url_encode(query)
        );
        if let Some(r) = repo {
            qs.push_str(&format!("&repo={}", url_encode(r)));
        }
        self.get_json(&qs).await
    }
}

async fn parse_response(resp: reqwest::Response) -> Result<Value> {
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| VecoError::Internal(format!("failed to read HTTP response: {e}")))?;
    if status.is_success() {
        if text.trim().is_empty() {
            return Ok(json!({ "ok": true }));
        }
        return Ok(serde_json::from_str(&text)?);
    }

    let msg = serde_json::from_str::<Value>(&text)
        .ok()
        .and_then(|v| {
            v.get("error")
                .and_then(Value::as_str)
                .map(ToString::to_string)
        })
        .unwrap_or(text);
    Err(match status.as_u16() {
        400 => VecoError::InvalidInput(msg),
        401 => VecoError::Unauthorized(msg),
        403 => VecoError::Forbidden(msg),
        404 => VecoError::NotFound(msg),
        409 => VecoError::Conflict(msg),
        423 => VecoError::Locked(msg),
        _ => VecoError::Internal(format!("HTTP {status}: {msg}")),
    })
}

fn url_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
