//! Remote HTTP JSON API client used by the CLI for all non-admin remote operations.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::PathBuf;

use chrono::{Duration, Utc};
use reqwest::Client;
use serde_json::{Value, json};

use crate::cli::acl::{AclAction, PolicyFileAction};
use crate::cli::git::{
    BranchAction, ReleaseAction, ReleaseLinkAction, RepoFileAction, RepoGitAction, TagAction,
    WikiAction,
};
use crate::cli::ops::{CiAction, MaintAction, MirrorAction, WebhookAction};
use crate::cli::radicle::{
    IssueAction, PatchAction, PatchQueueAction, PatchReviewAction, PatchStackAction,
    PendingReviewAction, RadAction, parse_conflict_resolutions,
};
use crate::cli::{
    AuthAction, AuthSshKeyAction, AuthTokenAction, Command, DeployKeyAction, FolderAction,
    OrgAction, OrgMemberAction, OrgTeamAction, OrgTeamMemberAction, RepoAction, RepoTrashAction,
    SystemAction, UserAction, UserGpgAction, UserKeyAction, parse_duration_secs,
    parse_repo_grant_spec, read_key_material,
};
use crate::error::{Result, VecoError};

/// Typed HTTP client talking to a remote `veco` server's `/api/v1/*` endpoints.
#[derive(Debug, Clone)]
pub struct RemoteClient {
    base_url: String,
    token: Option<String>,
    http: Client,
}

impl RemoteClient {
    /// Creates a new remote client targeting `base_url` with an optional bearer token and `redirect::Policy::none()`.
    pub fn new(base_url: &str, token: Option<String>) -> Self {
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| Client::new());
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            token,
            http,
        }
    }

    /// Creates a validated remote client enforcing HTTPS for non-loopback hosts unless `insecure_http` is set.
    pub fn try_new(base_url: &str, token: Option<String>, insecure_http: bool) -> Result<Self> {
        let normalized = crate::cli::config::validate_server_url(base_url, insecure_http)?;
        Ok(Self::new(&normalized, token))
    }

    /// Returns the normalized server base URL.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns the configured bearer token, if any.
    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    /// Returns the underlying `reqwest::Client`.
    pub fn http(&self) -> &Client {
        &self.http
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

    /// Performs a `GET` request and returns raw response bytes.
    pub async fn get_bytes(&self, path: &str) -> Result<Vec<u8>> {
        let url = format!("{}{path}", self.base_url);
        let resp = self
            .apply_auth(self.http.get(&url))
            .send()
            .await
            .map_err(|e| VecoError::Internal(format!("HTTP GET {url} failed: {e}")))?;
        let status = resp.status();
        if status.is_success() {
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| VecoError::Internal(format!("failed to read HTTP bytes: {e}")))?;
            return Ok(bytes.to_vec());
        }
        match parse_response(resp).await {
            Err(err) => Err(err),
            Ok(_) => Err(VecoError::Internal(format!(
                "unexpected HTTP error status {status}"
            ))),
        }
    }

    /// Performs a `GET` request and returns plain text.
    pub async fn get_text(&self, path: &str) -> Result<String> {
        let bytes = self.get_bytes(path).await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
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

    /// Performs a `PUT` request with a JSON body and returns JSON.
    pub async fn put_json(&self, path: &str, body: &Value) -> Result<Value> {
        let url = format!("{}{path}", self.base_url);
        let resp = self
            .apply_auth(self.http.put(&url).json(body))
            .send()
            .await
            .map_err(|e| VecoError::Internal(format!("HTTP PUT {url} failed: {e}")))?;
        parse_response(resp).await
    }

    /// Performs a `PATCH` request with a JSON body and returns JSON.
    pub async fn patch_json(&self, path: &str, body: &Value) -> Result<Value> {
        let url = format!("{}{path}", self.base_url);
        let resp = self
            .apply_auth(self.http.patch(&url).json(body))
            .send()
            .await
            .map_err(|e| VecoError::Internal(format!("HTTP PATCH {url} failed: {e}")))?;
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

    /// Performs a `DELETE` request with a JSON body and returns JSON.
    pub async fn delete_json_with_body(&self, path: &str, body: &Value) -> Result<Value> {
        let url = format!("{}{path}", self.base_url);
        let resp = self
            .apply_auth(self.http.delete(&url).json(body))
            .send()
            .await
            .map_err(|e| VecoError::Internal(format!("HTTP DELETE {url} failed: {e}")))?;
        parse_response(resp).await
    }

    /// Lists repositories from the remote server.
    pub async fn list_repos(&self, namespace: Option<&str>) -> Result<Value> {
        let path = match namespace {
            Some(ns) => format!("/api/v1/veco/repos?namespace={}", url_encode(ns)),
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

    /// Fetches aggregated repository summary from the remote server.
    pub async fn repo_summary(&self, path: &str) -> Result<Value> {
        self.get_json(&format!("/api/v1/veco/repo/{path}/-/summary"))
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

    /// Executes a remote CLI command against the server HTTP API. Never falls back to local storage.
    pub async fn execute_remote(&self, command: &Command) -> Result<Value> {
        match command {
            Command::Auth(cmd) => match &cmd.action {
                AuthAction::Whoami => self.get_json("/api/v1/auth/whoami").await,
                AuthAction::SshKey(sk) => self.exec_auth_ssh_key(&sk.action).await,
                AuthAction::Token(tok) => self.exec_auth_token(&tok.action).await,
                _ => Err(VecoError::InvalidInput(
                    "auth subcommand is handled locally".into(),
                )),
            },
            Command::Whoami => self.get_json("/api/v1/auth/whoami").await,
            Command::SshKey(sk) => self.exec_auth_ssh_key(&sk.action).await,
            Command::Repo(cmd) => self.exec_repo(&cmd.action).await,
            Command::Issue(cmd) => self.exec_issue(&cmd.action).await,
            Command::Patch(cmd) => self.exec_patch(&cmd.action).await,
            Command::User(cmd) => self.exec_user(&cmd.action).await,
            Command::Workspace(cmd) => {
                crate::cli::workspace::remote_workspace(self, &cmd.action).await
            }
            Command::Org(cmd) => self.exec_org(&cmd.action).await,
            Command::System(cmd) => self.exec_system(&cmd.action).await,
            _ => Err(VecoError::InvalidInput(
                "command is not supported over remote HTTP API; use `veco admin` or `--local`"
                    .into(),
            )),
        }
    }

    async fn exec_auth_ssh_key(&self, action: &AuthSshKeyAction) -> Result<Value> {
        match action {
            AuthSshKeyAction::Ls { subject } => {
                let path = match subject {
                    Some(s) => format!("/api/v1/auth/ssh-keys?subject={}", url_encode(s)),
                    None => "/api/v1/auth/ssh-keys".to_string(),
                };
                self.get_json(&path).await
            }
            AuthSshKeyAction::Add {
                name,
                pubkey,
                claims_json,
                scopes,
                repos,
                expires_days,
            } => {
                let material = if pubkey == "-" {
                    let mut buf = String::new();
                    std::io::stdin().read_to_string(&mut buf)?;
                    buf.trim().to_string()
                } else {
                    read_key_material(pubkey)?
                };
                let mut body = serde_json::Map::new();
                body.insert("name".into(), json!(name));
                body.insert("public_key".into(), json!(material));
                if let Some(raw) = claims_json {
                    let claims: Value = serde_json::from_str(raw).map_err(|e| {
                        VecoError::InvalidInput(format!("invalid --claims-json: {e}"))
                    })?;
                    body.insert("claims".into(), claims);
                }
                if !scopes.is_empty() {
                    let mut flat = Vec::new();
                    for s in scopes {
                        for item in s.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                            flat.push(item.to_string());
                        }
                    }
                    body.insert("scopes".into(), json!(flat));
                }
                if !repos.is_empty() {
                    let mut repo_map = BTreeMap::new();
                    for spec in repos {
                        let (pattern, perm) = parse_repo_grant_spec(spec)?;
                        repo_map
                            .entry(pattern)
                            .and_modify(|existing: &mut crate::auth::VecoRepoPerm| {
                                existing.merge_or(&perm);
                            })
                            .or_insert(perm);
                    }
                    body.insert("repos".into(), serde_json::to_value(repo_map)?);
                }
                if let Some(days) = expires_days {
                    if *days <= 0 {
                        return Err(VecoError::InvalidInput(
                            "--expires-days must be positive".into(),
                        ));
                    }
                    body.insert(
                        "expires_at".into(),
                        json!((Utc::now() + Duration::days(*days)).to_rfc3339()),
                    );
                }
                self.post_json("/api/v1/auth/ssh-keys", &Value::Object(body))
                    .await
            }
            AuthSshKeyAction::Rm { id } => {
                let _ = self
                    .delete_json(&format!("/api/v1/auth/ssh-keys/{}", url_encode(id)))
                    .await?;
                Ok(json!({ "revoked": id }))
            }
        }
    }

    async fn exec_auth_token(&self, action: &AuthTokenAction) -> Result<Value> {
        match action {
            AuthTokenAction::Ls { pat, .. } => {
                if *pat {
                    self.get_json("/api/v1/veco/tokens").await
                } else {
                    self.get_json("/api/v1/tokens").await
                }
            }
            AuthTokenAction::Show { jti } => {
                self.get_json(&format!("/api/v1/tokens/{}", url_encode(jti)))
                    .await
            }
            AuthTokenAction::Create {
                sub,
                name,
                alg,
                validity,
                admin,
                scopes,
                repos,
                aud,
                iss,
                pat,
                expires_days,
            } => {
                let mut flat_scopes = Vec::new();
                for s in scopes {
                    for item in s.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                        flat_scopes.push(item.to_string());
                    }
                }
                if *pat {
                    if flat_scopes.is_empty() {
                        flat_scopes.push("read".to_string());
                    }
                    let exp = expires_days.map(|d| (Utc::now() + Duration::days(d)).to_rfc3339());
                    return self
                        .post_json(
                            "/api/v1/veco/tokens",
                            &json!({
                                "name": name,
                                "scopes": flat_scopes,
                                "expires_at": exp,
                            }),
                        )
                        .await;
                }
                let ttl_seconds = if let Some(days) = expires_days {
                    days.saturating_mul(86_400)
                } else {
                    parse_duration_secs(validity)?
                };
                let mut repo_map = BTreeMap::new();
                for spec in repos {
                    let (pattern, perm) = parse_repo_grant_spec(spec)?;
                    repo_map
                        .entry(pattern)
                        .and_modify(|existing: &mut crate::auth::VecoRepoPerm| {
                            existing.merge_or(&perm);
                        })
                        .or_insert(perm);
                }
                self.post_json(
                    "/api/v1/tokens",
                    &json!({
                        "sub": sub,
                        "name": name,
                        "alg": alg,
                        "ttl_seconds": ttl_seconds,
                        "admin": admin,
                        "scopes": flat_scopes,
                        "repos": repo_map,
                        "audiences": aud,
                        "iss": iss,
                    }),
                )
                .await
            }
            AuthTokenAction::Rotate { jti, validity } => {
                let ttl_seconds = validity.as_deref().map(parse_duration_secs).transpose()?;
                self.post_json(
                    &format!("/api/v1/tokens/{}/rotate", url_encode(jti)),
                    &json!({ "ttl_seconds": ttl_seconds }),
                )
                .await
            }
            AuthTokenAction::Revoke { id, pat } => {
                if *pat {
                    self.delete_json(&format!("/api/v1/veco/tokens/{}", url_encode(id)))
                        .await
                } else {
                    self.delete_json(&format!("/api/v1/tokens/{}", url_encode(id)))
                        .await
                }
            }
        }
    }

    async fn exec_system(&self, action: &SystemAction) -> Result<Value> {
        match action {
            SystemAction::Health => self.get_json("/api/v1/veco/health").await,
            SystemAction::Doctor => self.get_json("/api/v1/veco/doctor").await,
            SystemAction::Maint(cmd) => self.exec_maint(&cmd.action).await,
            SystemAction::Schema => self.get_json("/api/v1/schema").await,
            SystemAction::Lang(cmd) => match &cmd.action {
                crate::cli::git::LangAction::Ls => self.get_json("/api/v1/veco/languages").await,
                _ => Err(VecoError::InvalidInput(
                    "lang detect/highlight runs locally".into(),
                )),
            },
            SystemAction::Events(_) | SystemAction::Completions { .. } => Err(
                VecoError::InvalidInput("subcommand handled before execute_remote".into()),
            ),
        }
    }

    async fn exec_maint(&self, action: &MaintAction) -> Result<Value> {
        match action {
            MaintAction::Gc { repo } => {
                self.post_json("/api/v1/veco/maint/gc", &json!({ "repo": repo }))
                    .await
            }
            MaintAction::Fsck { repo } => {
                self.post_json("/api/v1/veco/maint/fsck", &json!({ "repo": repo }))
                    .await
            }
            MaintAction::CommitGraph { repo } => {
                self.post_json("/api/v1/veco/maint/commit-graph", &json!({ "repo": repo }))
                    .await
            }
            MaintAction::Stats => self.get_json("/api/v1/veco/maint/stats").await,
            MaintAction::TrashPrune { days } => {
                self.post_json("/api/v1/veco/maint/trash-prune", &json!({ "days": days }))
                    .await
            }
            MaintAction::Backup {
                output,
                s3_endpoint,
                s3_bucket,
                ..
            } => {
                let filename = output
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(ToOwned::to_owned);
                let upload_s3 = s3_endpoint.is_some() || s3_bucket.is_some();
                self.post_json(
                    "/api/v1/veco/maint/backup",
                    &json!({ "filename": filename, "upload_s3": upload_s3 }),
                )
                .await
            }
            MaintAction::ImportLegacy { .. } => Err(VecoError::InvalidInput(
                "import-legacy requires local disk access; use `veco admin maint import-legacy`"
                    .into(),
            )),
        }
    }

    async fn exec_user(&self, action: &UserAction) -> Result<Value> {
        match action {
            UserAction::Ls => self.get_json("/api/v1/veco/users").await,
            UserAction::Create {
                username,
                name,
                email,
                admin,
            } => {
                self.post_json(
                    "/api/v1/veco/users",
                    &json!({
                        "username": username,
                        "display_name": name,
                        "email": email,
                        "is_admin": admin,
                    }),
                )
                .await
            }
            UserAction::Rm { username } => {
                self.delete_json(&format!("/api/v1/veco/users/{}", url_encode(username)))
                    .await
            }
            UserAction::Show { username } => {
                self.get_json(&format!("/api/v1/veco/users/{}", url_encode(username)))
                    .await
            }
            UserAction::Key { action } => match action {
                UserKeyAction::Ls { username: Some(u) } => {
                    self.get_json(&format!("/api/v1/veco/users/{}/keys", url_encode(u)))
                        .await
                }
                UserKeyAction::Ls { username: None } => {
                    self.get_json("/api/v1/auth/ssh-keys").await
                }
                UserKeyAction::Add {
                    username,
                    title,
                    key,
                } => {
                    let material = read_key_material(key)?;
                    self.post_json(
                        &format!("/api/v1/veco/users/{}/keys", url_encode(username)),
                        &json!({ "title": title, "key": material }),
                    )
                    .await
                }
                UserKeyAction::Rm { id_or_fingerprint } => {
                    self.delete_json(&format!(
                        "/api/v1/veco/ssh-keys/{}",
                        url_encode(id_or_fingerprint)
                    ))
                    .await
                }
            },
            UserAction::Gpg { action } => match action {
                UserGpgAction::Ls { username } => {
                    self.get_json(&format!("/api/v1/veco/users/{}/gpg", url_encode(username)))
                        .await
                }
                UserGpgAction::Add {
                    username,
                    key_id,
                    key,
                } => {
                    let material = read_key_material(key)?;
                    self.post_json(
                        &format!("/api/v1/veco/users/{}/gpg", url_encode(username)),
                        &json!({ "key_id": key_id, "key": material }),
                    )
                    .await
                }
                UserGpgAction::Rm {
                    username,
                    id_or_key_id,
                } => {
                    self.delete_json(&format!(
                        "/api/v1/veco/users/{}/gpg/{}",
                        url_encode(username),
                        url_encode(id_or_key_id)
                    ))
                    .await
                }
            },
            UserAction::Acl(cmd) => self.exec_acl(&cmd.action).await,
        }
    }

    /// Executes organization subcommands over HTTP.
    pub async fn exec_org(&self, action: &OrgAction) -> Result<Value> {
        match action {
            OrgAction::Ls => self.get_json("/api/v1/veco/orgs").await,
            OrgAction::Create {
                name,
                display_name,
                description,
                visibility,
                ..
            } => {
                self.post_json(
                    "/api/v1/veco/orgs",
                    &json!({
                        "name": name,
                        "display_name": display_name,
                        "description": description,
                        "visibility": visibility.to_ascii_lowercase(),
                    }),
                )
                .await
            }
            OrgAction::Show { name } => {
                self.get_json(&format!("/api/v1/veco/orgs/{}", url_encode(name)))
                    .await
            }
            OrgAction::Edit {
                name,
                display_name,
                description,
                visibility,
            } => {
                let mut payload = serde_json::Map::new();
                if let Some(dn) = display_name {
                    payload.insert("display_name".into(), json!(dn));
                }
                if let Some(desc) = description {
                    payload.insert("description".into(), json!(desc));
                }
                if let Some(vis) = visibility {
                    payload.insert("visibility".into(), json!(vis.to_ascii_lowercase()));
                }
                self.patch_json(
                    &format!("/api/v1/veco/orgs/{}", url_encode(name)),
                    &Value::Object(payload),
                )
                .await
            }
            OrgAction::Rm { name } => {
                self.delete_json(&format!("/api/v1/veco/orgs/{}", url_encode(name)))
                    .await
            }
            OrgAction::Member { action } => match action {
                OrgMemberAction::Add {
                    org,
                    username,
                    role,
                } => {
                    self.post_json(
                        &format!("/api/v1/veco/orgs/{}/members", url_encode(org)),
                        &json!({ "username": username, "role": role.to_ascii_lowercase() }),
                    )
                    .await
                }
                OrgMemberAction::Rm { org, username } => {
                    self.delete_json(&format!(
                        "/api/v1/veco/orgs/{}/members/{}",
                        url_encode(org),
                        url_encode(username)
                    ))
                    .await
                }
            },
            OrgAction::Team { action } => match action {
                OrgTeamAction::Create {
                    org,
                    team,
                    description,
                    permission,
                } => {
                    self.post_json(
                        &format!("/api/v1/veco/orgs/{}/teams", url_encode(org)),
                        &json!({
                            "name": team,
                            "description": description,
                            "permission": permission.to_ascii_lowercase(),
                        }),
                    )
                    .await
                }
                OrgTeamAction::Rm { org, team } => {
                    self.delete_json(&format!(
                        "/api/v1/veco/orgs/{}/teams/{}",
                        url_encode(org),
                        url_encode(team)
                    ))
                    .await
                }
                OrgTeamAction::Member { action } => match action {
                    OrgTeamMemberAction::Add {
                        org,
                        team,
                        username,
                    } => {
                        self.post_json(
                            &format!(
                                "/api/v1/veco/orgs/{}/teams/{}/members",
                                url_encode(org),
                                url_encode(team)
                            ),
                            &json!({ "username": username }),
                        )
                        .await
                    }
                    OrgTeamMemberAction::Rm {
                        org,
                        team,
                        username,
                    } => {
                        self.delete_json(&format!(
                            "/api/v1/veco/orgs/{}/teams/{}/members/{}",
                            url_encode(org),
                            url_encode(team),
                            url_encode(username)
                        ))
                        .await
                    }
                },
                OrgTeamAction::Add {
                    org,
                    team,
                    username,
                } => {
                    self.post_json(
                        &format!(
                            "/api/v1/veco/orgs/{}/teams/{}/members",
                            url_encode(org),
                            url_encode(team)
                        ),
                        &json!({ "username": username }),
                    )
                    .await
                }
                OrgTeamAction::Remove {
                    org,
                    team,
                    username,
                } => {
                    self.delete_json(&format!(
                        "/api/v1/veco/orgs/{}/teams/{}/members/{}",
                        url_encode(org),
                        url_encode(team),
                        url_encode(username)
                    ))
                    .await
                }
            },
        }
    }

    async fn exec_repo(&self, action: &RepoAction) -> Result<Value> {
        match action {
            RepoAction::Ls { namespace } => self.list_repos(namespace.as_deref()).await,
            RepoAction::Create {
                path,
                private,
                public,
                description,
                default_branch,
                template,
            } => {
                let priv_opt = if *private {
                    Some(true)
                } else if *public {
                    Some(false)
                } else {
                    None
                };
                self.post_json(
                    "/api/v1/veco/repos",
                    &json!({
                        "path": path,
                        "private": priv_opt,
                        "description": description,
                        "default_branch": default_branch,
                        "template": template,
                    }),
                )
                .await
            }
            RepoAction::Show { path } => self.repo_info(path).await,
            RepoAction::Summary { path } => self.repo_summary(path).await,
            RepoAction::Edit {
                path,
                description,
                private,
                public,
                default_branch,
                topics,
            } => {
                let mut payload = serde_json::Map::new();
                if let Some(d) = description {
                    payload.insert("description".into(), json!(d));
                }
                if *private {
                    payload.insert("private".into(), json!(true));
                } else if *public {
                    payload.insert("private".into(), json!(false));
                }
                if let Some(br) = default_branch {
                    payload.insert("default_branch".into(), json!(br));
                }
                if let Some(t) = topics {
                    let list: Vec<&str> = t
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    payload.insert("topics".into(), json!(list));
                }
                self.post_json(
                    &format!("/api/v1/veco/repo/{path}/-/settings"),
                    &Value::Object(payload),
                )
                .await
            }
            RepoAction::Mv { src, dst } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{src}/-/mv"),
                    &json!({ "dst": dst }),
                )
                .await
            }
            RepoAction::Rm { path } => {
                self.post_json(&format!("/api/v1/veco/repo/{path}/-/trash"), &json!({}))
                    .await
            }
            RepoAction::Archive { path, unarchive } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{path}/-/archive-toggle"),
                    &json!({ "archived": !unarchive }),
                )
                .await
            }
            RepoAction::Star { path, unstar } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{path}/-/star"),
                    &json!({ "starred": !unstar }),
                )
                .await
            }
            RepoAction::Watch {
                path,
                unwatch,
                preset,
            } => {
                if let Some(p) = preset {
                    self.post_json(
                        &format!("/api/v1/veco/repo/{path}/-/watch/preset"),
                        &json!({ "preset": p }),
                    )
                    .await
                } else {
                    self.post_json(
                        &format!("/api/v1/veco/repo/{path}/-/watch"),
                        &json!({ "watching": !unwatch }),
                    )
                    .await
                }
            }
            RepoAction::Fork { src, dst, private } => {
                let priv_opt = if *private { Some(true) } else { None };
                self.post_json(
                    &format!("/api/v1/veco/repo/{src}/-/fork"),
                    &json!({ "dst": dst, "private": priv_opt }),
                )
                .await
            }
            RepoAction::SyncFork { path } => {
                self.post_json(&format!("/api/v1/veco/repo/{path}/-/sync-fork"), &json!({}))
                    .await
            }
            RepoAction::Clone { path, dest } => {
                let rp = crate::path::RepoPath::parse(path)?;
                let remote_url = format!("{}/{}.git", self.base_url, rp.canonical());
                let target_dir = dest
                    .clone()
                    .unwrap_or_else(|| PathBuf::from(rp.name().as_str()));
                let mut cmd = std::process::Command::new("git");
                if let Some(ref tok) = self.token {
                    let idx = std::env::var("GIT_CONFIG_COUNT")
                        .ok()
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(0);
                    cmd.env("GIT_CONFIG_COUNT", (idx + 1).to_string())
                        .env(format!("GIT_CONFIG_KEY_{idx}"), "http.extraHeader")
                        .env(
                            format!("GIT_CONFIG_VALUE_{idx}"),
                            format!("Authorization: Bearer {tok}"),
                        );
                }
                let out = cmd
                    .arg("clone")
                    .arg(&remote_url)
                    .arg(&target_dir)
                    .output()?;
                if !out.status.success() {
                    return Err(VecoError::Git(format!(
                        "git clone failed: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    )));
                }
                Ok(json!({
                    "repo": rp.canonical(),
                    "remote": remote_url,
                    "dest": target_dir,
                }))
            }
            RepoAction::Compare { repos } => {
                self.post_json("/api/v1/veco/repos/compare", &json!({ "repos": repos }))
                    .await
            }
            RepoAction::Bulk {
                action,
                value,
                apply,
                repos,
            } => {
                crate::cli::workspace::remote_workspace(
                    self,
                    &crate::cli::workspace::WorkspaceAction::Bulk {
                        action: action.clone(),
                        value: value.clone(),
                        apply: *apply,
                        repos: repos.clone(),
                    },
                )
                .await
            }
            RepoAction::Commands { repo, rev, patch } => {
                let mut qs = format!("/api/v1/veco/repo/{repo}/-/commands?");
                if let Some(r) = rev {
                    qs.push_str(&format!("rev={}&", url_encode(r)));
                }
                if let Some(p) = patch {
                    qs.push_str(&format!("patch_number={p}&"));
                }
                self.get_json(qs.trim_end_matches(['?', '&'])).await
            }
            RepoAction::Git(cmd) => self.exec_repo_git(&cmd.action).await,
            RepoAction::File(cmd) => self.exec_repo_file(&cmd.action).await,
            RepoAction::Branch(cmd) => match &cmd.action {
                BranchAction::Ls { repo } => {
                    self.get_json(&format!("/api/v1/veco/repo/{repo}/-/branches"))
                        .await
                }
                BranchAction::Create { repo, name, target } => {
                    self.post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/branch"),
                        &json!({ "name": name, "target": target }),
                    )
                    .await
                }
                BranchAction::Rm { repo, name } => {
                    self.delete_json(&format!(
                        "/api/v1/veco/repo/{repo}/-/branch?rev={}",
                        url_encode(name)
                    ))
                    .await
                }
            },
            RepoAction::Tag(cmd) => match &cmd.action {
                TagAction::Ls { repo } => {
                    self.get_json(&format!("/api/v1/veco/repo/{repo}/-/tags"))
                        .await
                }
                TagAction::Create {
                    repo,
                    name,
                    target,
                    message,
                } => {
                    self.post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/tag"),
                        &json!({ "name": name, "target": target, "message": message }),
                    )
                    .await
                }
                TagAction::Rm { repo, name } => {
                    self.delete_json(&format!(
                        "/api/v1/veco/repo/{repo}/-/tag?rev={}",
                        url_encode(name)
                    ))
                    .await
                }
            },
            RepoAction::Release(cmd) => match &cmd.action {
                ReleaseAction::Ls { repo } => {
                    self.get_json(&format!("/api/v1/veco/repo/{repo}/-/releases"))
                        .await
                }
                ReleaseAction::Create {
                    repo,
                    tag,
                    target,
                    title,
                    body,
                } => {
                    self.post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/release"),
                        &json!({ "tag": tag, "target": target, "title": title, "body": body }),
                    )
                    .await
                }
                ReleaseAction::Edit {
                    repo,
                    tag,
                    title,
                    body,
                } => {
                    self.post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/release/edit"),
                        &json!({ "tag": tag, "title": title, "body": body }),
                    )
                    .await
                }
                ReleaseAction::Rm { repo, tag } => {
                    self.delete_json(&format!(
                        "/api/v1/veco/repo/{repo}/-/release?rev={}",
                        url_encode(tag)
                    ))
                    .await
                }
                ReleaseAction::Link { action } => match action {
                    ReleaseLinkAction::Ls { repo, tag } => {
                        let mut qs = format!("/api/v1/veco/repo/{repo}/-/releases/links");
                        if let Some(t) = tag {
                            qs.push_str(&format!("?tag={}", url_encode(t)));
                        }
                        self.get_json(&qs).await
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
                        self.post_json(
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
                        self.delete_json(&format!(
                            "/api/v1/veco/repo/{repo}/-/releases/links?tag={}&name={}",
                            url_encode(tag),
                            url_encode(name)
                        ))
                        .await
                    }
                },
            },
            RepoAction::Wiki(cmd) => match &cmd.action {
                WikiAction::Ls { repo } => {
                    self.get_json(&format!("/api/v1/veco/repo/{repo}/-/wiki"))
                        .await
                }
                WikiAction::Get { repo, slug } => {
                    self.get_json(&format!(
                        "/api/v1/veco/repo/{repo}/-/wiki?path={}",
                        url_encode(slug)
                    ))
                    .await
                }
                WikiAction::Save {
                    repo,
                    slug,
                    content,
                    message,
                } => {
                    let body_text = if let Some(path) = content.strip_prefix('@') {
                        fs::read_to_string(path)?
                    } else {
                        content.clone()
                    };
                    self.post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/wiki"),
                        &json!({ "slug": slug, "content": body_text, "message": message }),
                    )
                    .await
                }
                WikiAction::Rm { repo, slug } => {
                    self.delete_json(&format!(
                        "/api/v1/veco/repo/{repo}/-/wiki?path={}",
                        url_encode(slug)
                    ))
                    .await
                }
            },
            RepoAction::Folder(cmd) => self.exec_folder(&cmd.action).await,
            RepoAction::Trash(cmd) => match &cmd.action {
                RepoTrashAction::Ls => self.get_json("/api/v1/veco/trash").await,
                RepoTrashAction::Restore { id, to } => {
                    self.post_json(
                        &format!("/api/v1/veco/trash/{}/restore", url_encode(id)),
                        &json!({ "to": to }),
                    )
                    .await
                }
                RepoTrashAction::Purge { id, confirm } => {
                    if !confirm {
                        return Err(VecoError::InvalidInput(
                            "permanent purge requires --confirm".into(),
                        ));
                    }
                    self.delete_json(&format!("/api/v1/veco/trash/{}/purge", url_encode(id)))
                        .await
                }
            },
            RepoAction::DeployKey(cmd) => self.exec_deploy_key(&cmd.action).await,
            RepoAction::Mirror(cmd) => self.exec_mirror(&cmd.action).await,
            RepoAction::Webhook(cmd) => self.exec_webhook(&cmd.action).await,
            RepoAction::Ci(cmd) => self.exec_ci(&cmd.action).await,
            RepoAction::Rad(cmd) => self.exec_rad(&cmd.action).await,
        }
    }

    async fn exec_repo_git(&self, action: &RepoGitAction) -> Result<Value> {
        match action {
            RepoGitAction::Tree(args) => {
                let mut qs = format!("/api/v1/veco/repo/{}/-/tree?", args.repo);
                if let Some(ref rev) = args.rev {
                    qs.push_str(&format!("rev={}&", url_encode(rev)));
                }
                if let Some(ref p) = args.path {
                    qs.push_str(&format!("path={}&", url_encode(p)));
                }
                self.get_json(qs.trim_end_matches(['?', '&'])).await
            }
            RepoGitAction::Blob(args) => {
                let mut qs = format!(
                    "/api/v1/veco/repo/{}/-/blob?path={}",
                    args.repo,
                    url_encode(&args.file)
                );
                if let Some(ref rev) = args.rev {
                    qs.push_str(&format!("&rev={}", url_encode(rev)));
                }
                if args.highlight {
                    qs.push_str("&highlight=tokens");
                }
                self.get_json(&qs).await
            }
            RepoGitAction::Log(args) => {
                let mut qs = format!(
                    "/api/v1/veco/repo/{}/-/commits?limit={}&skip={}",
                    args.repo, args.limit, args.skip
                );
                if let Some(ref rev) = args.rev {
                    qs.push_str(&format!("&rev={}", url_encode(rev)));
                }
                if let Some(ref p) = args.path {
                    qs.push_str(&format!("&path={}", url_encode(p)));
                }
                self.get_json(&qs).await
            }
            RepoGitAction::Commit(args) => {
                self.get_json(&format!(
                    "/api/v1/veco/repo/{}/-/commit?rev={}",
                    args.repo,
                    url_encode(&args.rev)
                ))
                .await
            }
            RepoGitAction::Diff(args) => {
                self.get_json(&format!(
                    "/api/v1/veco/repo/{}/-/diff?base={}&head={}",
                    args.repo,
                    url_encode(&args.base),
                    url_encode(&args.head)
                ))
                .await
            }
            RepoGitAction::Compare(args) => {
                self.get_json(&format!(
                    "/api/v1/veco/repo/{}/-/compare?base={}&head={}",
                    args.repo,
                    url_encode(&args.base),
                    url_encode(&args.head)
                ))
                .await
            }
            RepoGitAction::Blame(args) => {
                let mut qs = format!(
                    "/api/v1/veco/repo/{}/-/blame?path={}",
                    args.repo,
                    url_encode(&args.file)
                );
                if let Some(ref rev) = args.rev {
                    qs.push_str(&format!("&rev={}", url_encode(rev)));
                }
                self.get_json(&qs).await
            }
            RepoGitAction::Archive(args) => {
                let mut qs = format!(
                    "/api/v1/veco/repo/{}/-/archive?format={}",
                    args.repo,
                    url_encode(&args.archive_format)
                );
                if let Some(ref rev) = args.rev {
                    qs.push_str(&format!("&rev={}", url_encode(rev)));
                }
                let bytes = self.get_bytes(&qs).await?;
                fs::write(&args.output, &bytes)?;
                Ok(json!({
                    "repo": args.repo,
                    "output": args.output,
                    "bytes": bytes.len(),
                }))
            }
            RepoGitAction::Verify { repo, rev } => {
                let mut qs = format!("/api/v1/veco/repo/{repo}/-/verify");
                if let Some(r) = rev {
                    qs.push_str(&format!("?rev={}", url_encode(r)));
                }
                self.get_json(&qs).await
            }
            RepoGitAction::Graph {
                repo,
                rev,
                limit,
                revset,
            } => {
                let mut qs = format!("/api/v1/veco/repo/{repo}/-/graph?limit={limit}");
                if let Some(r) = rev {
                    qs.push_str(&format!("&rev={}", url_encode(r)));
                }
                if let Some(rs) = revset {
                    qs.push_str(&format!("&revset={}", url_encode(rs)));
                }
                self.get_json(&qs).await
            }
            RepoGitAction::Treemap { repo, rev } => {
                let mut qs = format!("/api/v1/veco/repo/{repo}/-/treemap");
                if let Some(r) = rev {
                    qs.push_str(&format!("?rev={}", url_encode(r)));
                }
                self.get_json(&qs).await
            }
            RepoGitAction::Pulse { repo, rev, days } => {
                let mut qs = format!("/api/v1/veco/repo/{repo}/-/pulse?days={days}");
                if let Some(r) = rev {
                    qs.push_str(&format!("&rev={}", url_encode(r)));
                }
                self.get_json(&qs).await
            }
        }
    }

    async fn exec_repo_file(&self, action: &RepoFileAction) -> Result<Value> {
        match action {
            RepoFileAction::Set {
                repo,
                branch,
                path,
                content,
                message,
                expected_old_oid,
                mode,
            } => {
                let body_text = if let Some(local_path) = content.strip_prefix('@') {
                    fs::read_to_string(local_path)?
                } else {
                    content.clone()
                };
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/file"),
                    &json!({
                        "branch": branch,
                        "path": path,
                        "content": body_text,
                        "message": message,
                        "expected_old_oid": expected_old_oid,
                        "mode": mode,
                    }),
                )
                .await
            }
            RepoFileAction::Rm {
                repo,
                branch,
                path,
                message,
            } => {
                self.delete_json_with_body(
                    &format!(
                        "/api/v1/veco/repo/{repo}/-/file?rev={}&path={}",
                        url_encode(branch),
                        url_encode(path)
                    ),
                    &json!({ "message": message }),
                )
                .await
            }
        }
    }

    async fn exec_deploy_key(&self, action: &DeployKeyAction) -> Result<Value> {
        match action {
            DeployKeyAction::Ls { repo } => {
                self.get_json(&format!("/api/v1/veco/repo/{repo}/-/deploy-keys"))
                    .await
            }
            DeployKeyAction::Add {
                repo,
                title,
                writable,
                key,
            } => {
                let material = read_key_material(key)?;
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/deploy-keys"),
                    &json!({ "title": title, "writable": writable, "key": material }),
                )
                .await
            }
            DeployKeyAction::Rm { id_or_fingerprint } => {
                self.delete_json(&format!(
                    "/api/v1/veco/deploy-keys/{}",
                    url_encode(id_or_fingerprint)
                ))
                .await
            }
        }
    }

    async fn exec_folder(&self, action: &FolderAction) -> Result<Value> {
        match action {
            FolderAction::Ls { path } => {
                let qs = match path {
                    Some(p) => format!("/api/v1/veco/folders?path={}", url_encode(p)),
                    None => "/api/v1/veco/folders".to_string(),
                };
                self.get_json(&qs).await
            }
            FolderAction::Mkdir { path } => {
                self.post_json("/api/v1/veco/folders", &json!({ "path": path }))
                    .await
            }
            FolderAction::Mv { src, dst } => {
                self.post_json(
                    "/api/v1/veco/folders/mv",
                    &json!({ "src": src, "dst": dst }),
                )
                .await
            }
            FolderAction::Rm { path } => {
                self.delete_json(&format!("/api/v1/veco/folders?path={}", url_encode(path)))
                    .await
            }
        }
    }

    async fn exec_acl(&self, action: &AclAction) -> Result<Value> {
        match action {
            AclAction::Check {
                principal,
                action,
                path,
                ref_name,
            } => {
                let dec = self
                    .post_json(
                        "/api/v1/veco/acl/check",
                        &json!({
                            "principal": principal,
                            "action": action,
                            "path": path,
                            "ref_name": ref_name,
                        }),
                    )
                    .await?;
                if dec.get("allowed").and_then(Value::as_bool) == Some(false) {
                    return Err(VecoError::Forbidden(format!(
                        "denied ({})",
                        dec.get("reason")
                            .and_then(Value::as_str)
                            .unwrap_or("default_deny")
                    )));
                }
                Ok(dec)
            }
            AclAction::Explain {
                principal,
                action,
                path,
                ref_name,
            } => {
                self.post_json(
                    "/api/v1/veco/acl/check",
                    &json!({
                        "principal": principal,
                        "action": action,
                        "path": path,
                        "ref_name": ref_name,
                    }),
                )
                .await
            }
            AclAction::Effective {
                principal,
                path,
                ref_name,
            } => {
                self.post_json(
                    "/api/v1/veco/acl/effective",
                    &json!({
                        "principal": principal,
                        "path": path,
                        "ref_name": ref_name,
                    }),
                )
                .await
            }
            AclAction::Grant {
                id,
                principals,
                paths,
                actions,
                refs,
                deny,
                bypass,
            } => {
                self.post_json(
                    "/api/v1/veco/acl/grant",
                    &json!({
                        "id": id,
                        "principals": csv_vec(&Some(principals.clone())),
                        "paths": csv_vec(&Some(paths.clone())),
                        "actions": csv_vec(&Some(actions.clone())),
                        "refs": csv_vec(refs),
                        "deny": deny,
                        "bypass": csv_vec(bypass),
                    }),
                )
                .await
            }
            AclAction::Revoke { id } => {
                self.post_json("/api/v1/veco/acl/revoke", &json!({ "id": id }))
                    .await
            }
            AclAction::Policy { action } => match action {
                PolicyFileAction::Show => self.get_json("/api/v1/veco/acl/policy").await,
                PolicyFileAction::Validate { file } => {
                    let toml = match file {
                        Some(p) => Some(fs::read_to_string(p)?),
                        None => None,
                    };
                    self.post_json("/api/v1/veco/acl/policy/validate", &json!({ "toml": toml }))
                        .await
                }
                PolicyFileAction::Diff { file } => {
                    let toml = fs::read_to_string(file)?;
                    self.post_json("/api/v1/veco/acl/policy/diff", &json!({ "toml": toml }))
                        .await
                }
                PolicyFileAction::Apply { file } => {
                    let toml = fs::read_to_string(file)?;
                    self.put_json("/api/v1/veco/acl/policy", &json!({ "toml": toml }))
                        .await
                }
            },
            AclAction::Audit {
                principal,
                path,
                action,
                denied_only,
                limit,
            } => {
                let mut qs =
                    format!("/api/v1/veco/acl/audit?denied_only={denied_only}&limit={limit}");
                if let Some(p) = principal {
                    qs.push_str(&format!("&principal={}", url_encode(p)));
                }
                if let Some(p) = path {
                    qs.push_str(&format!("&path={}", url_encode(p)));
                }
                if let Some(a) = action {
                    qs.push_str(&format!("&action={}", url_encode(a)));
                }
                self.get_json(&qs).await
            }
        }
    }

    async fn exec_issue(&self, action: &IssueAction) -> Result<Value> {
        match action {
            IssueAction::Ls { repo, state } => {
                self.get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/issues?state={}",
                    url_encode(state)
                ))
                .await
            }
            IssueAction::Create {
                repo,
                title,
                body,
                labels,
                assignees,
            } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/issues"),
                    &json!({
                        "title": title,
                        "body": body,
                        "labels": csv_vec(labels),
                        "assignees": csv_vec(assignees),
                    }),
                )
                .await
            }
            IssueAction::Show { repo, id } => {
                self.get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/issues?id={}",
                    url_encode(id)
                ))
                .await
            }
            IssueAction::Edit {
                repo,
                id,
                title,
                body,
            } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/issues/edit"),
                    &json!({ "id": id, "title": title, "body": body }),
                )
                .await
            }
            IssueAction::Comment { repo, id, body } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/issues/comment"),
                    &json!({ "id": id, "body": body }),
                )
                .await
            }
            IssueAction::Label {
                repo,
                id,
                add,
                remove,
            } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/issues/label"),
                    &json!({ "id": id, "add": csv_vec(add), "remove": csv_vec(remove) }),
                )
                .await
            }
            IssueAction::Assign {
                repo,
                id,
                add,
                remove,
            } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/issues/assign"),
                    &json!({ "id": id, "add": csv_vec(add), "remove": csv_vec(remove) }),
                )
                .await
            }
            IssueAction::Close { repo, id } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/issues/state"),
                    &json!({ "id": id, "state": "closed" }),
                )
                .await
            }
            IssueAction::Reopen { repo, id } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/issues/state"),
                    &json!({ "id": id, "state": "open" }),
                )
                .await
            }
        }
    }

    async fn exec_patch(&self, action: &PatchAction) -> Result<Value> {
        match action {
            PatchAction::Ls { repo, state } => {
                self.get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/patches?state={}",
                    url_encode(state)
                ))
                .await
            }
            PatchAction::Create {
                repo,
                title,
                body,
                base,
                head,
                labels,
                draft,
            } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches"),
                    &json!({
                        "title": title,
                        "body": body,
                        "base": base,
                        "head": head,
                        "labels": csv_vec(labels),
                        "draft": draft,
                    }),
                )
                .await
            }
            PatchAction::Show { repo, id } => {
                self.get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/patches?id={}",
                    url_encode(id)
                ))
                .await
            }
            PatchAction::Diff { repo, id } => {
                self.get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/patches/diff?id={}",
                    url_encode(id)
                ))
                .await
            }
            PatchAction::Mergeable { repo, id } => {
                self.get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/patches/mergeable?id={}",
                    url_encode(id)
                ))
                .await
            }
            PatchAction::Update {
                repo,
                id,
                head,
                description,
            } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/update"),
                    &json!({ "id": id, "head": head, "description": description }),
                )
                .await
            }
            PatchAction::Comment {
                repo,
                id,
                body,
                file,
                line,
                side,
                commit,
            } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/comment"),
                    &json!({
                        "id": id,
                        "body": body,
                        "file_path": file,
                        "line": line,
                        "side": side,
                        "commit_oid": commit,
                    }),
                )
                .await
            }
            PatchAction::Review(cmd) => self.exec_patch_review(&cmd.action).await,
            PatchAction::Stack(cmd) => match &cmd.action {
                PatchStackAction::Show { repo, id } => {
                    let mut qs = format!("/api/v1/veco/repo/{repo}/-/patches/stack");
                    if let Some(pid) = id {
                        qs.push_str(&format!("?id={}", url_encode(pid)));
                    }
                    self.get_json(&qs).await
                }
                PatchStackAction::Create {
                    repo,
                    id,
                    change_id,
                    stack_id,
                    parent_change_id,
                } => {
                    self.post_json(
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
            },
            PatchAction::Queue(cmd) => match &cmd.action {
                PatchQueueAction::Add { repo, id, strategy } => {
                    self.post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/patches/queue"),
                        &json!({ "id": id, "strategy": strategy }),
                    )
                    .await
                }
                PatchQueueAction::Process { repo, id } => {
                    self.post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/patches/queue/process"),
                        &json!({ "id": id }),
                    )
                    .await
                }
                PatchQueueAction::Rm { repo, id } => {
                    self.post_json(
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
            } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/merge"),
                    &json!({
                        "id": id,
                        "strategy": strategy,
                        "delete_branch": delete_branch,
                    }),
                )
                .await
            }
            PatchAction::Close { repo, id } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/state"),
                    &json!({ "id": id, "state": "archived" }),
                )
                .await
            }
            PatchAction::Reopen { repo, id } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/state"),
                    &json!({ "id": id, "state": "open" }),
                )
                .await
            }
        }
    }

    async fn exec_patch_review(&self, action: &PatchReviewAction) -> Result<Value> {
        match action {
            PatchReviewAction::Submit {
                repo,
                id,
                verdict,
                summary,
            } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/review"),
                    &json!({ "id": id, "verdict": verdict, "summary": summary }),
                )
                .await
            }
            PatchReviewAction::ResolveConflicts {
                repo,
                id,
                resolutions,
                resolutions_json,
                base_oid,
                head_oid,
            } => {
                let res_map = parse_conflict_resolutions(resolutions, resolutions_json.as_deref())?;
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/resolve-conflicts"),
                    &json!({
                        "id": id,
                        "resolutions": res_map,
                        "base_oid": base_oid,
                        "head_oid": head_oid,
                    }),
                )
                .await
            }
            PatchReviewAction::Changes { repo, id } => {
                self.get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/patches/changes?id={}",
                    url_encode(id)
                ))
                .await
            }
            PatchReviewAction::File {
                repo,
                id,
                file,
                unmark,
            } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/review-file"),
                    &json!({ "id": id, "file_path": file, "reviewed": !unmark }),
                )
                .await
            }
            PatchReviewAction::Timeline { repo, id } => {
                self.get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/patches/timeline?id={}",
                    url_encode(id)
                ))
                .await
            }
            PatchReviewAction::Readiness { repo, id } => {
                self.get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/patches/readiness?id={}",
                    url_encode(id)
                ))
                .await
            }
            PatchReviewAction::Conflicts { repo, id } => {
                self.get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/patches/conflicts?id={}",
                    url_encode(id)
                ))
                .await
            }
            PatchReviewAction::SuggestReviewers { repo, id } => {
                self.get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/patches/reviewers/suggest?id={}",
                    url_encode(id)
                ))
                .await
            }
            PatchReviewAction::RequestReviewers {
                repo,
                id,
                add,
                remove,
            } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/reviewers"),
                    &json!({ "id": id, "add": add, "remove": remove }),
                )
                .await
            }
            PatchReviewAction::ResolveThread {
                repo,
                id,
                comment_id,
                reopen,
            } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/resolve-thread"),
                    &json!({ "id": id, "comment_id": comment_id, "resolved": !reopen }),
                )
                .await
            }
            PatchReviewAction::ApplySuggestion {
                repo,
                id,
                comment_id,
            } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/apply-suggestion"),
                    &json!({ "id": id, "comment_id": comment_id }),
                )
                .await
            }
            PatchReviewAction::AutoMerge {
                repo,
                id,
                disable,
                strategy,
            } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/auto-merge"),
                    &json!({ "id": id, "enabled": !disable, "strategy": strategy }),
                )
                .await
            }
            PatchReviewAction::Pending { action } => match action {
                PendingReviewAction::Ls { repo, id } => {
                    self.get_json(&format!(
                        "/api/v1/veco/repo/{repo}/-/patches/pending?id={}",
                        url_encode(id)
                    ))
                    .await
                }
                PendingReviewAction::Add {
                    repo,
                    id,
                    body,
                    file,
                    line,
                    end_line,
                    suggestion,
                } => {
                    self.post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/patches/pending"),
                        &json!({
                            "id": id,
                            "body": body,
                            "file_path": file,
                            "line": line,
                            "end_line": end_line,
                            "suggestion": suggestion,
                        }),
                    )
                    .await
                }
                PendingReviewAction::Submit {
                    repo,
                    id,
                    verdict,
                    summary,
                } => {
                    self.post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/patches/pending/submit"),
                        &json!({
                            "id": id,
                            "verdict": verdict,
                            "summary": summary.as_deref().unwrap_or(""),
                        }),
                    )
                    .await
                }
                PendingReviewAction::Discard { repo, id } => {
                    self.post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/patches/pending/discard"),
                        &json!({ "id": id }),
                    )
                    .await
                }
            },
        }
    }

    async fn exec_rad(&self, action: &RadAction) -> Result<Value> {
        match action {
            RadAction::Status { repo: Some(r) } => {
                self.get_json(&format!("/api/v1/veco/repo/{r}/-/rad")).await
            }
            RadAction::Status { repo: None } => self.get_json("/api/v1/veco/rad/status").await,
            RadAction::Publish { repo } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/rad/publish"),
                    &json!({}),
                )
                .await
            }
            RadAction::Unpublish { repo } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/rad/unpublish"),
                    &json!({}),
                )
                .await
            }
            RadAction::Sync { repo } => {
                self.post_json(&format!("/api/v1/veco/repo/{repo}/-/rad/sync"), &json!({}))
                    .await
            }
            RadAction::Seeds => self.get_json("/api/v1/veco/rad/seeds").await,
            RadAction::Nid => self.get_json("/api/v1/veco/rad/nid").await,
            RadAction::Delegates { repo, add, remove } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/rad/delegates"),
                    &json!({ "add": add, "remove": remove }),
                )
                .await
            }
        }
    }

    async fn exec_mirror(&self, action: &MirrorAction) -> Result<Value> {
        match action {
            MirrorAction::Ls { repo } | MirrorAction::Status { repo } => match repo {
                Some(r) => {
                    self.get_json(&format!("/api/v1/veco/repo/{r}/-/mirrors"))
                        .await
                }
                None => self.get_json("/api/v1/veco/mirrors").await,
            },
            MirrorAction::Probe { mirror_url, repo } => match repo {
                Some(r) => {
                    self.post_json(
                        &format!("/api/v1/veco/repo/{r}/-/mirrors/probe"),
                        &json!({ "url": mirror_url }),
                    )
                    .await
                }
                None => {
                    self.post_json("/api/v1/veco/mirrors/probe", &json!({ "url": mirror_url }))
                        .await
                }
            },
            MirrorAction::Add {
                repo,
                name,
                mirror_url,
                direction,
            } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/mirrors"),
                    &json!({ "name": name, "url": mirror_url, "direction": direction }),
                )
                .await
            }
            MirrorAction::Rm { repo, name_or_id } => {
                self.delete_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/mirrors?id={}",
                    url_encode(name_or_id)
                ))
                .await
            }
            MirrorAction::Sync { repo } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/mirrors/sync"),
                    &json!({}),
                )
                .await
            }
            MirrorAction::TrustHostkey { .. } | MirrorAction::Namespace { .. } => {
                Err(VecoError::InvalidInput(
                    "mirror trust-hostkey/namespace requires server filesystem access; use `--local`"
                        .into(),
                ))
            }
        }
    }

    async fn exec_webhook(&self, action: &WebhookAction) -> Result<Value> {
        match action {
            WebhookAction::Ls { repo } => {
                self.get_json(&format!("/api/v1/veco/repo/{repo}/-/webhooks"))
                    .await
            }
            WebhookAction::Add {
                repo,
                target_url,
                events,
                secret,
            } => {
                let evs: Vec<&str> = events
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/webhooks"),
                    &json!({ "url": target_url, "events": evs, "secret": secret }),
                )
                .await
            }
            WebhookAction::Rm { repo, id } => {
                self.delete_json(&format!("/api/v1/veco/repo/{repo}/-/webhooks?id={id}"))
                    .await
            }
            WebhookAction::Test { repo, id } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/webhooks/test"),
                    &json!({ "id": id }),
                )
                .await
            }
            WebhookAction::Deliveries {
                repo: Some(r),
                limit,
            } => {
                self.get_json(&format!(
                    "/api/v1/veco/repo/{r}/-/webhooks/deliveries?limit={limit}"
                ))
                .await
            }
            WebhookAction::Deliveries { repo: None, .. } => Err(VecoError::InvalidInput(
                "remote webhook deliveries requires --repo <owner/repo>".into(),
            )),
            WebhookAction::Replay { delivery_id, repo } => match repo {
                Some(r) => {
                    self.post_json(
                        &format!("/api/v1/veco/repo/{r}/-/webhooks/replay"),
                        &json!({ "delivery_id": delivery_id }),
                    )
                    .await
                }
                None => {
                    self.post_json(
                        "/api/v1/veco/webhooks/replay",
                        &json!({ "delivery_id": delivery_id }),
                    )
                    .await
                }
            },
        }
    }

    async fn exec_ci(&self, action: &CiAction) -> Result<Value> {
        match action {
            CiAction::Status { repo, commit } => {
                let mut qs = format!("/api/v1/veco/repo/{repo}/-/ci");
                if let Some(c) = commit {
                    qs.push_str(&format!("?rev={}", url_encode(c)));
                }
                self.get_json(&qs).await
            }
            CiAction::Trigger {
                repo,
                commit,
                ref_name,
            } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/ci/trigger"),
                    &json!({ "commit": commit, "ref_name": ref_name }),
                )
                .await
            }
            CiAction::Set {
                repo,
                commit,
                context,
                state,
                target_url,
                description,
            } => {
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/ci/status"),
                    &json!({
                        "commit": commit,
                        "context": context,
                        "state": state,
                        "target_url": target_url,
                        "description": description,
                    }),
                )
                .await
            }
            CiAction::JobLog { id } => {
                let text = self
                    .get_text(&format!("/api/v1/veco/cast/jobs/{}/log", url_encode(id)))
                    .await?;
                Ok(json!({ "id": id, "log": text }))
            }
            CiAction::Rebuild { id } => {
                self.post_json(
                    &format!("/api/v1/veco/cast/runs/{}/rebuild", url_encode(id)),
                    &json!({}),
                )
                .await
            }
        }
    }
}

fn csv_vec(raw: &Option<String>) -> Vec<String> {
    raw.as_deref()
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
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
            v.get("message")
                .or_else(|| v.get("error"))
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

/// Percent-encodes a query/path parameter component.
pub fn url_encode(raw: &str) -> String {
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
