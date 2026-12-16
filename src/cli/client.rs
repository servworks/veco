//! Remote HTTP JSON API client used by the CLI when `VECO_URL` is configured (and `--local` is unset).

use std::fs;

use reqwest::Client;
use serde_json::{Value, json};

use crate::cli::acl::{AclAction, PolicyFileAction};
use crate::cli::git::{BranchAction, ReleaseAction, ReleaseLinkAction, TagAction, WikiAction};
use crate::cli::ops::{CiAction, MaintAction, MirrorAction, WebhookAction};
use crate::cli::radicle::{IssueAction, PatchAction, RadAction};
use crate::cli::{
    Command, DeployKeyAction, FolderAction, OrgAction, OrgMemberAction, OrgTeamAction, RepoAction,
    TokenAction, UserAction, UserKeyAction, read_key_material,
};
use crate::error::{Result, VecoError};

/// Typed HTTP client talking to a remote `veco` server's `/api/v1/veco/*` endpoints.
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

    /// Performs a `GET` request and returns raw response bytes (for archives).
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
        Err(parse_response(resp).await.unwrap_err())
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

    /// Dispatches a CLI `Command` against the remote server when an HTTP endpoint exists.
    pub async fn execute_remote(&self, command: &Command) -> Result<Option<Value>> {
        match command {
            Command::User(cmd) => self.exec_user(&cmd.action).await,
            Command::Token(cmd) => self.exec_token(&cmd.action).await,
            Command::DeployKey(cmd) => self.exec_deploy_key(&cmd.action).await,
            Command::Org(cmd) => self.exec_org(&cmd.action).await,
            Command::Repo(cmd) => self.exec_repo(&cmd.action).await,
            Command::Folder(cmd) => self.exec_folder(&cmd.action).await,
            Command::Acl(cmd) => self.exec_acl(&cmd.action).await,
            Command::Tree(args) => {
                let mut qs = format!("/api/v1/veco/repo/{}/-/tree?", args.repo);
                if let Some(ref rev) = args.rev {
                    qs.push_str(&format!("rev={}&", url_encode(rev)));
                }
                if let Some(ref p) = args.path {
                    qs.push_str(&format!("path={}&", url_encode(p)));
                }
                Ok(Some(self.get_json(qs.trim_end_matches(['?', '&'])).await?))
            }
            Command::Blob(args) => {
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
                Ok(Some(self.get_json(&qs).await?))
            }
            Command::Log(args) => {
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
                Ok(Some(self.get_json(&qs).await?))
            }
            Command::Commit(args) => {
                let qs = format!(
                    "/api/v1/veco/repo/{}/-/commit?rev={}",
                    args.repo,
                    url_encode(&args.rev)
                );
                Ok(Some(self.get_json(&qs).await?))
            }
            Command::Diff(args) => {
                let qs = format!(
                    "/api/v1/veco/repo/{}/-/diff?base={}&head={}",
                    args.repo,
                    url_encode(&args.base),
                    url_encode(&args.head)
                );
                Ok(Some(self.get_json(&qs).await?))
            }
            Command::Compare(args) => {
                let qs = format!(
                    "/api/v1/veco/repo/{}/-/compare?base={}&head={}",
                    args.repo,
                    url_encode(&args.base),
                    url_encode(&args.head)
                );
                Ok(Some(self.get_json(&qs).await?))
            }
            Command::Blame(args) => {
                let mut qs = format!(
                    "/api/v1/veco/repo/{}/-/blame?path={}",
                    args.repo,
                    url_encode(&args.file)
                );
                if let Some(ref rev) = args.rev {
                    qs.push_str(&format!("&rev={}", url_encode(rev)));
                }
                Ok(Some(self.get_json(&qs).await?))
            }
            Command::Branch(cmd) => match &cmd.action {
                BranchAction::Ls { repo } => Ok(Some(
                    self.get_json(&format!("/api/v1/veco/repo/{repo}/-/branches"))
                        .await?,
                )),
                BranchAction::Create { repo, name, target } => Ok(Some(
                    self.post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/branch"),
                        &json!({ "name": name, "target": target }),
                    )
                    .await?,
                )),
                BranchAction::Delete { repo, name } => Ok(Some(
                    self.delete_json(&format!(
                        "/api/v1/veco/repo/{repo}/-/branch?rev={}",
                        url_encode(name)
                    ))
                    .await?,
                )),
            },
            Command::Tag(cmd) => match &cmd.action {
                TagAction::Ls { repo } => Ok(Some(
                    self.get_json(&format!("/api/v1/veco/repo/{repo}/-/tags"))
                        .await?,
                )),
                TagAction::Create {
                    repo,
                    name,
                    target,
                    message,
                } => Ok(Some(
                    self.post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/tag"),
                        &json!({ "name": name, "target": target, "message": message }),
                    )
                    .await?,
                )),
                TagAction::Delete { repo, name } => Ok(Some(
                    self.delete_json(&format!(
                        "/api/v1/veco/repo/{repo}/-/tag?rev={}",
                        url_encode(name)
                    ))
                    .await?,
                )),
            },
            Command::Archive(args) => {
                let mut qs = format!(
                    "/api/v1/veco/repo/{}/-/archive?format={}",
                    args.repo,
                    url_encode(&args.format)
                );
                if let Some(ref rev) = args.rev {
                    qs.push_str(&format!("&rev={}", url_encode(rev)));
                }
                let bytes = self.get_bytes(&qs).await?;
                fs::write(&args.output, &bytes)?;
                Ok(Some(json!({
                    "repo": args.repo,
                    "output": args.output,
                    "bytes": bytes.len(),
                })))
            }
            Command::Search(args) => Ok(Some(
                self.search(
                    &args.query,
                    args.repo.as_deref(),
                    args.commits,
                    args.regex,
                    args.limit,
                )
                .await?,
            )),
            Command::Release(cmd) => match &cmd.action {
                ReleaseAction::Ls { repo } => Ok(Some(
                    self.get_json(&format!("/api/v1/veco/repo/{repo}/-/releases"))
                        .await?,
                )),
                ReleaseAction::Create {
                    repo,
                    tag,
                    target,
                    title,
                    body,
                } => Ok(Some(
                    self.post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/release"),
                        &json!({ "tag": tag, "target": target, "title": title, "body": body }),
                    )
                    .await?,
                )),
                ReleaseAction::Rm { repo, tag } => Ok(Some(
                    self.delete_json(&format!(
                        "/api/v1/veco/repo/{repo}/-/release?rev={}",
                        url_encode(tag)
                    ))
                    .await?,
                )),
                ReleaseAction::Edit { .. } => Ok(None),
                ReleaseAction::Link { action } => match action {
                    ReleaseLinkAction::Ls { repo, tag } => {
                        let mut qs = format!("/api/v1/veco/repo/{repo}/-/releases/links");
                        if let Some(t) = tag {
                            qs.push_str(&format!("?tag={}", url_encode(t)));
                        }
                        Ok(Some(self.get_json(&qs).await?))
                    }
                    ReleaseLinkAction::Add {
                        repo,
                        tag,
                        name,
                        url,
                        sha256,
                        size,
                        content_type,
                        platform,
                    } => Ok(Some(
                        self.post_json(
                            &format!("/api/v1/veco/repo/{repo}/-/releases/links"),
                            &json!({
                                "tag": tag,
                                "name": name,
                                "url": url,
                                "sha256": sha256,
                                "size": size,
                                "content_type": content_type,
                                "platform": platform,
                            }),
                        )
                        .await?,
                    )),
                    ReleaseLinkAction::Rm { repo, tag, name } => Ok(Some(
                        self.delete_json(&format!(
                            "/api/v1/veco/repo/{repo}/-/releases/links?tag={}&name={}",
                            url_encode(tag),
                            url_encode(name)
                        ))
                        .await?,
                    )),
                },
            },
            Command::Wiki(cmd) => match &cmd.action {
                WikiAction::Ls { repo } => Ok(Some(
                    self.get_json(&format!("/api/v1/veco/repo/{repo}/-/wiki"))
                        .await?,
                )),
                WikiAction::Get { repo, slug } => Ok(Some(
                    self.get_json(&format!(
                        "/api/v1/veco/repo/{repo}/-/wiki?path={}",
                        url_encode(slug)
                    ))
                    .await?,
                )),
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
                    Ok(Some(
                        self.post_json(
                            &format!("/api/v1/veco/repo/{repo}/-/wiki"),
                            &json!({ "slug": slug, "content": body_text, "message": message }),
                        )
                        .await?,
                    ))
                }
                WikiAction::Rm { repo, slug } => Ok(Some(
                    self.delete_json(&format!(
                        "/api/v1/veco/repo/{repo}/-/wiki?path={}",
                        url_encode(slug)
                    ))
                    .await?,
                )),
            },
            Command::Issue(cmd) => self.exec_issue(&cmd.action).await,
            Command::Patch(cmd) => self.exec_patch(&cmd.action).await,
            Command::Rad(cmd) => self.exec_rad(&cmd.action).await,
            Command::Mirror(cmd) => self.exec_mirror(&cmd.action).await,
            Command::Webhook(cmd) => self.exec_webhook(&cmd.action).await,
            Command::Ci(cmd) => self.exec_ci(&cmd.action).await,
            Command::Doctor => Ok(Some(self.get_json("/api/v1/veco/doctor").await?)),
            Command::Maint(cmd) => match &cmd.action {
                MaintAction::Stats => Ok(Some(self.get_json("/api/v1/veco/stats").await?)),
                _ => Ok(None),
            },
            Command::Api(cmd) => match &cmd.action {
                crate::cli::ApiAction::Schema => {
                    Ok(Some(self.get_json("/api/v1/veco/schema").await?))
                }
            },
            Command::Lang(cmd) => match &cmd.action {
                crate::cli::git::LangAction::Ls => {
                    Ok(Some(self.get_json("/api/v1/veco/languages").await?))
                }
                _ => Ok(None),
            },
            Command::Dashboard => Ok(Some(crate::cli::workspace::remote_dashboard(self).await?)),
            Command::Feed(args) => Ok(Some(crate::cli::workspace::remote_feed(self, args).await?)),
            Command::Inbox(cmd) => Ok(Some(
                crate::cli::workspace::remote_inbox(self, &cmd.action).await?,
            )),
            Command::Workspace(cmd) => Ok(Some(
                crate::cli::workspace::remote_workspace(self, &cmd.action).await?,
            )),
            Command::Social(cmd) => Ok(Some(
                crate::cli::workspace::remote_social(self, &cmd.action).await?,
            )),
            Command::Snippet(cmd) => Ok(Some(
                crate::cli::workspace::remote_snippet(self, &cmd.action).await?,
            )),
            Command::Review(cmd) => Ok(Some(
                crate::cli::workspace::remote_review(self, &cmd.action).await?,
            )),
            Command::Intel(cmd) => Ok(Some(
                crate::cli::workspace::remote_intel(self, &cmd.action).await?,
            )),
            _ => Ok(None),
        }
    }

    async fn exec_user(&self, action: &UserAction) -> Result<Option<Value>> {
        match action {
            UserAction::Ls => Ok(Some(self.get_json("/api/v1/veco/users").await?)),
            UserAction::Add {
                username,
                name,
                email,
                admin,
            } => Ok(Some(
                self.post_json(
                    "/api/v1/veco/users",
                    &json!({
                        "username": username,
                        "display_name": name,
                        "email": email,
                        "is_admin": admin,
                    }),
                )
                .await?,
            )),
            UserAction::Rm { username } => Ok(Some(
                self.delete_json(&format!("/api/v1/veco/users/{}", url_encode(username)))
                    .await?,
            )),
            UserAction::Info { username } => Ok(Some(
                self.get_json(&format!("/api/v1/veco/users/{}", url_encode(username)))
                    .await?,
            )),
            UserAction::Key { action } => match action {
                UserKeyAction::Ls { username: Some(u) } => Ok(Some(
                    self.get_json(&format!("/api/v1/veco/users/{}/keys", url_encode(u)))
                        .await?,
                )),
                UserKeyAction::Add {
                    username,
                    title,
                    key,
                } => {
                    let material = read_key_material(key)?;
                    Ok(Some(
                        self.post_json(
                            &format!("/api/v1/veco/users/{}/keys", url_encode(username)),
                            &json!({ "title": title, "key": material }),
                        )
                        .await?,
                    ))
                }
                UserKeyAction::Rm { id_or_fingerprint } => Ok(Some(
                    self.delete_json(&format!(
                        "/api/v1/veco/ssh-keys/{}",
                        url_encode(id_or_fingerprint)
                    ))
                    .await?,
                )),
                _ => Ok(None),
            },
            UserAction::Gpg { .. } => Ok(None),
        }
    }

    async fn exec_token(&self, action: &TokenAction) -> Result<Option<Value>> {
        match action {
            TokenAction::Ls { .. } => Ok(Some(self.get_json("/api/v1/veco/tokens").await?)),
            TokenAction::Create { name, scopes, .. } => {
                let list: Vec<&str> = scopes
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                Ok(Some(
                    self.post_json(
                        "/api/v1/veco/tokens",
                        &json!({ "name": name, "scopes": list }),
                    )
                    .await?,
                ))
            }
            TokenAction::Revoke { id_or_prefix } => Ok(Some(
                self.delete_json(&format!("/api/v1/veco/tokens/{}", url_encode(id_or_prefix)))
                    .await?,
            )),
        }
    }

    async fn exec_deploy_key(&self, action: &DeployKeyAction) -> Result<Option<Value>> {
        match action {
            DeployKeyAction::Ls { repo } => Ok(Some(
                self.get_json(&format!("/api/v1/veco/repo/{repo}/-/deploy-keys"))
                    .await?,
            )),
            DeployKeyAction::Add {
                repo,
                title,
                writable,
                key,
            } => {
                let material = read_key_material(key)?;
                Ok(Some(
                    self.post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/deploy-keys"),
                        &json!({ "title": title, "writable": writable, "key": material }),
                    )
                    .await?,
                ))
            }
            DeployKeyAction::Rm { id_or_fingerprint } => Ok(Some(
                self.delete_json(&format!(
                    "/api/v1/veco/deploy-keys/{}",
                    url_encode(id_or_fingerprint)
                ))
                .await?,
            )),
        }
    }

    async fn exec_org(&self, action: &OrgAction) -> Result<Option<Value>> {
        match action {
            OrgAction::Ls => Ok(Some(self.get_json("/api/v1/veco/orgs").await?)),
            OrgAction::Create {
                name,
                display_name,
                description,
                visibility,
                ..
            } => Ok(Some(
                self.post_json(
                    "/api/v1/veco/orgs",
                    &json!({
                        "name": name,
                        "display_name": display_name,
                        "description": description,
                        "visibility": visibility.to_ascii_lowercase(),
                    }),
                )
                .await?,
            )),
            OrgAction::Info { name } => Ok(Some(
                self.get_json(&format!("/api/v1/veco/orgs/{}", url_encode(name)))
                    .await?,
            )),
            OrgAction::Rm { name } => Ok(Some(
                self.delete_json(&format!("/api/v1/veco/orgs/{}", url_encode(name)))
                    .await?,
            )),
            OrgAction::Member { action } => match action {
                OrgMemberAction::Add {
                    org,
                    username,
                    role,
                } => Ok(Some(
                    self.post_json(
                        &format!("/api/v1/veco/orgs/{}/members", url_encode(org)),
                        &json!({ "username": username, "role": role.to_ascii_lowercase() }),
                    )
                    .await?,
                )),
                OrgMemberAction::Rm { org, username } => Ok(Some(
                    self.delete_json(&format!(
                        "/api/v1/veco/orgs/{}/members/{}",
                        url_encode(org),
                        url_encode(username)
                    ))
                    .await?,
                )),
            },
            OrgAction::Team { action } => match action {
                OrgTeamAction::Create {
                    org,
                    team,
                    description,
                    permission,
                } => Ok(Some(
                    self.post_json(
                        &format!("/api/v1/veco/orgs/{}/teams", url_encode(org)),
                        &json!({
                            "name": team,
                            "description": description,
                            "permission": permission.to_ascii_lowercase(),
                        }),
                    )
                    .await?,
                )),
                OrgTeamAction::Rm { org, team } => Ok(Some(
                    self.delete_json(&format!(
                        "/api/v1/veco/orgs/{}/teams/{}",
                        url_encode(org),
                        url_encode(team)
                    ))
                    .await?,
                )),
                OrgTeamAction::Add {
                    org,
                    team,
                    username,
                } => Ok(Some(
                    self.post_json(
                        &format!(
                            "/api/v1/veco/orgs/{}/teams/{}/members",
                            url_encode(org),
                            url_encode(team)
                        ),
                        &json!({ "username": username }),
                    )
                    .await?,
                )),
                OrgTeamAction::Remove {
                    org,
                    team,
                    username,
                } => Ok(Some(
                    self.delete_json(&format!(
                        "/api/v1/veco/orgs/{}/teams/{}/members/{}",
                        url_encode(org),
                        url_encode(team),
                        url_encode(username)
                    ))
                    .await?,
                )),
            },
        }
    }

    async fn exec_repo(&self, action: &RepoAction) -> Result<Option<Value>> {
        match action {
            RepoAction::Ls { namespace } => Ok(Some(self.list_repos(namespace.as_deref()).await?)),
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
                Ok(Some(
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
                    .await?,
                ))
            }
            RepoAction::Info { path } => Ok(Some(self.repo_info(path).await?)),
            RepoAction::Summary { path } => Ok(Some(self.repo_summary(path).await?)),
            RepoAction::Settings {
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
                Ok(Some(
                    self.post_json(
                        &format!("/api/v1/veco/repo/{path}/-/settings"),
                        &Value::Object(payload),
                    )
                    .await?,
                ))
            }
            RepoAction::Mv { src, dst } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{src}/-/mv"),
                    &json!({ "dst": dst }),
                )
                .await?,
            )),
            RepoAction::Trash { path } => Ok(Some(
                self.post_json(&format!("/api/v1/veco/repo/{path}/-/trash"), &json!({}))
                    .await?,
            )),
            RepoAction::TrashLs => Ok(Some(self.get_json("/api/v1/veco/trash").await?)),
            RepoAction::Restore { id, to } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/trash/{}/restore", url_encode(id)),
                    &json!({ "to": to }),
                )
                .await?,
            )),
            RepoAction::Purge { id, confirm } => {
                if !confirm {
                    return Err(VecoError::InvalidInput(
                        "permanent purge requires --confirm".into(),
                    ));
                }
                Ok(Some(
                    self.delete_json(&format!("/api/v1/veco/trash/{}/purge", url_encode(id)))
                        .await?,
                ))
            }
            RepoAction::Archive { path, unarchive } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{path}/-/archive-toggle"),
                    &json!({ "archived": !unarchive }),
                )
                .await?,
            )),
            RepoAction::Star { path, unstar } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{path}/-/star"),
                    &json!({ "starred": !unstar }),
                )
                .await?,
            )),
            RepoAction::Watch { path, unwatch } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{path}/-/watch"),
                    &json!({ "watching": !unwatch }),
                )
                .await?,
            )),
            RepoAction::Fork { src, dst, private } => {
                let priv_opt = if *private { Some(true) } else { None };
                Ok(Some(
                    self.post_json(
                        &format!("/api/v1/veco/repo/{src}/-/fork"),
                        &json!({ "dst": dst, "private": priv_opt }),
                    )
                    .await?,
                ))
            }
            RepoAction::SyncFork { path } => Ok(Some(
                self.post_json(&format!("/api/v1/veco/repo/{path}/-/sync-fork"), &json!({}))
                    .await?,
            )),
            RepoAction::Clone { .. } => Ok(None),
        }
    }

    async fn exec_folder(&self, action: &FolderAction) -> Result<Option<Value>> {
        match action {
            FolderAction::Ls { path } => {
                let qs = match path {
                    Some(p) => format!("/api/v1/veco/folders?path={}", url_encode(p)),
                    None => "/api/v1/veco/folders".to_string(),
                };
                Ok(Some(self.get_json(&qs).await?))
            }
            FolderAction::Mkdir { path } => Ok(Some(
                self.post_json("/api/v1/veco/folders", &json!({ "path": path }))
                    .await?,
            )),
            FolderAction::Mv { src, dst } => Ok(Some(
                self.post_json(
                    "/api/v1/veco/folders/mv",
                    &json!({ "src": src, "dst": dst }),
                )
                .await?,
            )),
            FolderAction::Rm { path } => Ok(Some(
                self.delete_json(&format!("/api/v1/veco/folders?path={}", url_encode(path)))
                    .await?,
            )),
        }
    }

    async fn exec_acl(&self, action: &AclAction) -> Result<Option<Value>> {
        match action {
            AclAction::Check {
                principal,
                action,
                path,
                ref_name,
            }
            | AclAction::Explain {
                principal,
                action,
                path,
                ref_name,
            } => Ok(Some(
                self.post_json(
                    "/api/v1/veco/acl/check",
                    &json!({
                        "principal": principal,
                        "action": action,
                        "path": path,
                        "ref_name": ref_name,
                    }),
                )
                .await?,
            )),
            AclAction::Policy { action } => match action {
                PolicyFileAction::Show => Ok(Some(self.get_json("/api/v1/veco/acl/policy").await?)),
                PolicyFileAction::Apply { file } => {
                    let toml = fs::read_to_string(file)?;
                    Ok(Some(
                        self.put_json("/api/v1/veco/acl/policy", &json!({ "toml": toml }))
                            .await?,
                    ))
                }
                _ => Ok(None),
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
                Ok(Some(self.get_json(&qs).await?))
            }
            _ => Ok(None),
        }
    }

    async fn exec_issue(&self, action: &IssueAction) -> Result<Option<Value>> {
        match action {
            IssueAction::Ls { repo, state } => Ok(Some(
                self.get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/issues?state={}",
                    url_encode(state)
                ))
                .await?,
            )),
            IssueAction::New {
                repo,
                title,
                body,
                labels,
                assignees,
            } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/issues"),
                    &json!({
                        "title": title,
                        "body": body,
                        "labels": csv_vec(labels),
                        "assignees": csv_vec(assignees),
                    }),
                )
                .await?,
            )),
            IssueAction::View { repo, id } => Ok(Some(
                self.get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/issues?id={}",
                    url_encode(id)
                ))
                .await?,
            )),
            IssueAction::Edit {
                repo,
                id,
                title,
                body,
            } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/issues/edit"),
                    &json!({ "id": id, "title": title, "body": body }),
                )
                .await?,
            )),
            IssueAction::Comment { repo, id, body } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/issues/comment"),
                    &json!({ "id": id, "body": body }),
                )
                .await?,
            )),
            IssueAction::Label {
                repo,
                id,
                add,
                remove,
            } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/issues/label"),
                    &json!({ "id": id, "add": csv_vec(add), "remove": csv_vec(remove) }),
                )
                .await?,
            )),
            IssueAction::Assign {
                repo,
                id,
                add,
                remove,
            } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/issues/assign"),
                    &json!({ "id": id, "add": csv_vec(add), "remove": csv_vec(remove) }),
                )
                .await?,
            )),
            IssueAction::Close { repo, id } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/issues/state"),
                    &json!({ "id": id, "state": "closed" }),
                )
                .await?,
            )),
            IssueAction::Reopen { repo, id } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/issues/state"),
                    &json!({ "id": id, "state": "open" }),
                )
                .await?,
            )),
        }
    }

    async fn exec_patch(&self, action: &PatchAction) -> Result<Option<Value>> {
        match action {
            PatchAction::Ls { repo, state } => Ok(Some(
                self.get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/patches?state={}",
                    url_encode(state)
                ))
                .await?,
            )),
            PatchAction::New {
                repo,
                title,
                body,
                base,
                head,
                labels,
                draft,
            } => Ok(Some(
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
                .await?,
            )),
            PatchAction::View { repo, id } => Ok(Some(
                self.get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/patches?id={}",
                    url_encode(id)
                ))
                .await?,
            )),
            PatchAction::Diff { repo, id } => Ok(Some(
                self.get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/patches/diff?id={}",
                    url_encode(id)
                ))
                .await?,
            )),
            PatchAction::Mergeable { repo, id } => Ok(Some(
                self.get_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/patches/mergeable?id={}",
                    url_encode(id)
                ))
                .await?,
            )),
            PatchAction::Update {
                repo,
                id,
                head,
                description,
            } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/update"),
                    &json!({ "id": id, "head": head, "description": description }),
                )
                .await?,
            )),
            PatchAction::Comment {
                repo,
                id,
                body,
                file,
                line,
                side,
                commit,
            } => Ok(Some(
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
                .await?,
            )),
            PatchAction::Review {
                repo,
                id,
                verdict,
                summary,
            } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/review"),
                    &json!({ "id": id, "verdict": verdict, "summary": summary }),
                )
                .await?,
            )),
            PatchAction::Merge {
                repo,
                id,
                strategy,
                delete_branch,
            } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/merge"),
                    &json!({
                        "id": id,
                        "strategy": strategy,
                        "delete_branch": delete_branch,
                    }),
                )
                .await?,
            )),
            PatchAction::Close { repo, id } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/state"),
                    &json!({ "id": id, "state": "archived" }),
                )
                .await?,
            )),
            PatchAction::Reopen { repo, id } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/patches/state"),
                    &json!({ "id": id, "state": "open" }),
                )
                .await?,
            )),
        }
    }

    async fn exec_rad(&self, action: &RadAction) -> Result<Option<Value>> {
        match action {
            RadAction::Status { repo: Some(r) } => Ok(Some(
                self.get_json(&format!("/api/v1/veco/repo/{r}/-/rad"))
                    .await?,
            )),
            RadAction::Status { repo: None } => {
                Ok(Some(self.get_json("/api/v1/veco/rad/status").await?))
            }
            RadAction::Publish { repo } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/rad/publish"),
                    &json!({}),
                )
                .await?,
            )),
            RadAction::Unpublish { repo } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/rad/unpublish"),
                    &json!({}),
                )
                .await?,
            )),
            RadAction::Sync { repo } => Ok(Some(
                self.post_json(&format!("/api/v1/veco/repo/{repo}/-/rad/sync"), &json!({}))
                    .await?,
            )),
            RadAction::Seeds => Ok(Some(self.get_json("/api/v1/veco/rad/seeds").await?)),
            RadAction::Nid => Ok(Some(self.get_json("/api/v1/veco/rad/nid").await?)),
            RadAction::Delegates { repo, add, remove } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/rad/delegates"),
                    &json!({ "add": add, "remove": remove }),
                )
                .await?,
            )),
        }
    }

    async fn exec_mirror(&self, action: &MirrorAction) -> Result<Option<Value>> {
        match action {
            MirrorAction::Ls { repo } | MirrorAction::Status { repo } => match repo {
                Some(r) => Ok(Some(
                    self.get_json(&format!("/api/v1/veco/repo/{r}/-/mirrors"))
                        .await?,
                )),
                None => Ok(Some(self.get_json("/api/v1/veco/mirrors").await?)),
            },
            MirrorAction::Add {
                repo,
                name,
                url,
                direction,
            } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/mirrors"),
                    &json!({ "name": name, "url": url, "direction": direction }),
                )
                .await?,
            )),
            MirrorAction::Rm { repo, name_or_id } => Ok(Some(
                self.delete_json(&format!(
                    "/api/v1/veco/repo/{repo}/-/mirrors?id={}",
                    url_encode(name_or_id)
                ))
                .await?,
            )),
            MirrorAction::Sync { repo } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/mirrors/sync"),
                    &json!({}),
                )
                .await?,
            )),
            _ => Ok(None),
        }
    }

    async fn exec_webhook(&self, action: &WebhookAction) -> Result<Option<Value>> {
        match action {
            WebhookAction::Ls { repo } => Ok(Some(
                self.get_json(&format!("/api/v1/veco/repo/{repo}/-/webhooks"))
                    .await?,
            )),
            WebhookAction::Add {
                repo,
                url,
                events,
                secret,
            } => {
                let evs: Vec<&str> = events
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                Ok(Some(
                    self.post_json(
                        &format!("/api/v1/veco/repo/{repo}/-/webhooks"),
                        &json!({ "url": url, "events": evs, "secret": secret }),
                    )
                    .await?,
                ))
            }
            WebhookAction::Rm { repo, id } => Ok(Some(
                self.delete_json(&format!("/api/v1/veco/repo/{repo}/-/webhooks?id={id}"))
                    .await?,
            )),
            WebhookAction::Test { repo, id } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/webhooks/test"),
                    &json!({ "id": id }),
                )
                .await?,
            )),
            WebhookAction::Deliveries {
                repo: Some(r),
                limit,
            } => Ok(Some(
                self.get_json(&format!(
                    "/api/v1/veco/repo/{r}/-/webhooks/deliveries?limit={limit}"
                ))
                .await?,
            )),
            _ => Ok(None),
        }
    }

    async fn exec_ci(&self, action: &CiAction) -> Result<Option<Value>> {
        match action {
            CiAction::Status { repo, commit } => {
                let mut qs = format!("/api/v1/veco/repo/{repo}/-/ci");
                if let Some(c) = commit {
                    qs.push_str(&format!("?rev={}", url_encode(c)));
                }
                Ok(Some(self.get_json(&qs).await?))
            }
            CiAction::Trigger {
                repo,
                commit,
                ref_name,
            } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/ci/trigger"),
                    &json!({ "commit": commit, "ref_name": ref_name }),
                )
                .await?,
            )),
            CiAction::Set {
                repo,
                commit,
                context,
                state,
                url,
                description,
            } => Ok(Some(
                self.post_json(
                    &format!("/api/v1/veco/repo/{repo}/-/ci/status"),
                    &json!({
                        "commit": commit,
                        "context": context,
                        "state": state,
                        "target_url": url,
                        "description": description,
                    }),
                )
                .await?,
            )),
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
