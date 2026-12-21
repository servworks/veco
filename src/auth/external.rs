//! Trusted reverse-proxy login adapter delegating trust evaluation to `oath::proxy`.

use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use axum::http::header::HeaderName;
use axum::http::{HeaderMap, HeaderValue};
use ipnet::IpNet;
use oath::config::{LoadedProxyAuth, parse_ip_or_cidr};
use oath::proxy::{ProxyAuthError, SingleHeaderError, extract_proxy_identity, get_single_header};

use crate::auth::Principal;
use crate::config::AuthConfig;
use crate::error::{Result, VecoError};
use crate::store::StateStore;

pub(crate) const MAX_GROUPS_HEADER_BYTES: usize = 8192;

/// Identity headers forwarded by an authenticating reverse proxy.
#[derive(Debug, Clone)]
pub struct ExternalLoginHeaders {
    /// Preferred username header value (default `X-Forwarded-Preferred-Username`).
    pub username: String,
    /// Optional email (`X-Forwarded-Email`).
    pub email: Option<String>,
    /// Optional display name (`X-Forwarded-User` or display header).
    pub display_name: Option<String>,
    /// External groups list (default `X-Forwarded-Groups`, comma- or whitespace-separated).
    pub groups: Vec<String>,
    /// Shared proxy secret header (`X-Proxy-Secret` or legacy `X-Veco-Proxy-Secret`).
    pub proxy_secret: Option<String>,
    /// Whether this request arrived over the local trusted Unix domain socket.
    pub via_unix_socket: bool,
    /// Peer IP address from `ConnectInfo<SocketAddr>` when arriving over TCP.
    pub peer_ip: Option<IpAddr>,
}

#[derive(Debug, Clone)]
struct CachedProxySecret {
    modified: Option<SystemTime>,
    len: u64,
    value: String,
}

/// Adapter for reverse-proxy authentication backed by `[auth.proxy]` or legacy `external_login`.
#[derive(Debug, Clone)]
pub struct ExternalAuthAdapter {
    config: AuthConfig,
    store: StateStore,
    secret_cache: Arc<Mutex<Option<CachedProxySecret>>>,
}

impl ExternalAuthAdapter {
    /// Creates a new external login adapter.
    pub fn new(config: AuthConfig, store: StateStore) -> Self {
        Self {
            config,
            store,
            secret_cache: Arc::new(Mutex::new(None)),
        }
    }

    /// Returns whether the transport channel and optional proxy secret satisfy the configured trust anchor.
    pub fn is_trusted_channel(
        &self,
        via_unix_socket: bool,
        peer_ip: Option<IpAddr>,
        proxy_secret: Option<&str>,
    ) -> Result<bool> {
        if !self.config.proxy_enabled() {
            return Ok(false);
        }
        let loaded = self.build_loaded_policy(via_unix_socket)?;
        let mut probe = HeaderMap::new();
        let user_hdr = HeaderName::from_bytes(loaded.header.as_bytes())
            .map_err(|_| VecoError::Internal("invalid configured proxy user header".into()))?;
        probe.insert(user_hdr, HeaderValue::from_static("__probe__"));
        if let Some(sec) = proxy_secret
            && let Ok(val) = HeaderValue::from_str(sec)
        {
            probe.insert("x-proxy-secret", val);
        }
        Ok(matches!(
            extract_proxy_identity(&loaded, &probe, peer_ip, via_unix_socket),
            Ok(Some(_))
        ))
    }

    /// Extracts and authenticates a reverse-proxy principal directly from HTTP request headers.
    pub fn extract_from_headers(
        &self,
        headers: &HeaderMap,
        via_unix_socket: bool,
        peer_ip: Option<IpAddr>,
    ) -> Result<Option<Principal>> {
        Ok(self
            .extract_from_headers_with_groups(headers, via_unix_socket, peer_ip)?
            .map(|(p, _)| p))
    }

    /// Extracts a reverse-proxy principal and forwarded group list from HTTP request headers.
    pub fn extract_from_headers_with_groups(
        &self,
        headers: &HeaderMap,
        via_unix_socket: bool,
        peer_ip: Option<IpAddr>,
    ) -> Result<Option<(Principal, Vec<String>)>> {
        if !self.config.proxy_enabled() {
            return Ok(None);
        }
        let loaded = self.build_loaded_policy(via_unix_socket)?;

        let fwd_user = single_header(headers, &loaded.header)?;
        let raw_groups = single_header(headers, &loaded.groups_header)?;
        let email = single_header(headers, "x-forwarded-email")?;
        let display_name = single_header(headers, "x-forwarded-user")?;
        let primary_secret = single_header(headers, "x-proxy-secret")?;
        let legacy_secret = single_header(headers, "x-veco-proxy-secret")?;
        if primary_secret.is_some() && legacy_secret.is_some() {
            return Err(VecoError::Unauthorized(
                "conflicting proxy secret headers rejected".into(),
            ));
        }
        let proxy_secret = primary_secret.or(legacy_secret);

        let Some(fwd_user) = fwd_user else {
            return Ok(None);
        };

        let mut normalized = HeaderMap::new();
        let user_hdr = HeaderName::from_bytes(loaded.header.as_bytes())
            .map_err(|_| VecoError::Internal("invalid configured proxy user header".into()))?;
        if let Ok(val) = HeaderValue::from_str(&fwd_user) {
            normalized.insert(user_hdr, val);
        }
        if let Some(ref g) = raw_groups
            && let Ok(val) = HeaderValue::from_str(g)
            && let Ok(g_hdr) = HeaderName::from_bytes(loaded.groups_header.as_bytes())
        {
            normalized.insert(g_hdr, val);
        }
        if let Some(ref sec) = proxy_secret
            && let Ok(val) = HeaderValue::from_str(sec)
        {
            normalized.insert("x-proxy-secret", val);
        }

        let extracted = match extract_proxy_identity(&loaded, &normalized, peer_ip, via_unix_socket)
        {
            Ok(opt) => opt,
            Err(ProxyAuthError::DuplicateHeader) => {
                return Err(VecoError::Unauthorized(
                    "duplicate proxy header rejected".into(),
                ));
            }
            Err(ProxyAuthError::MalformedHeader) => {
                return Err(VecoError::Unauthorized("malformed proxy header".into()));
            }
        };

        let Some(proxy_id) = extracted else {
            if self.is_trusted_channel(via_unix_socket, peer_ip, proxy_secret.as_deref())? {
                return Err(VecoError::Unauthorized(
                    "invalid or missing forwarded username".into(),
                ));
            }
            return Ok(None);
        };

        if let Some(ref g) = raw_groups
            && (g.len() > MAX_GROUPS_HEADER_BYTES || g.chars().any(char::is_control))
        {
            return Err(VecoError::Unauthorized(
                "malformed forwarded groups header from trusted proxy".into(),
            ));
        }
        if let Some(ref e) = email
            && e.chars().any(char::is_control)
        {
            return Err(VecoError::Unauthorized(
                "malformed forwarded email header from trusted proxy".into(),
            ));
        }
        if let Some(ref d) = display_name
            && d.chars().any(char::is_control)
        {
            return Err(VecoError::Unauthorized(
                "malformed forwarded user header from trusted proxy".into(),
            ));
        }

        let groups = raw_groups
            .as_deref()
            .map(parse_forwarded_groups)
            .unwrap_or(proxy_id.groups);
        let is_admin = proxy_id.admin
            || (!loaded.admin_group.is_empty()
                && groups
                    .iter()
                    .any(|g| g.trim().eq_ignore_ascii_case(&loaded.admin_group)));

        let principal = self.provision_or_sync(
            &proxy_id.sub,
            email.as_deref(),
            display_name.as_deref(),
            is_admin,
        )?;
        Ok(Some((principal, groups)))
    }

    /// Authenticates and auto-provisions or syncs a user from structured reverse-proxy headers.
    pub fn authenticate(&self, headers: &ExternalLoginHeaders) -> Result<Principal> {
        if !self.config.proxy_enabled() {
            return Err(VecoError::Unauthorized(
                "external login is disabled".to_string(),
            ));
        }

        let loaded = self.build_loaded_policy(headers.via_unix_socket)?;
        let mut hmap = HeaderMap::new();
        let user_hdr = HeaderName::from_bytes(loaded.header.as_bytes())
            .map_err(|_| VecoError::Internal("invalid configured proxy user header".into()))?;
        if let Ok(val) = HeaderValue::from_str(&headers.username) {
            hmap.insert(user_hdr, val);
        }
        if let Some(ref sec) = headers.proxy_secret
            && let Ok(val) = HeaderValue::from_str(sec)
        {
            hmap.insert("x-proxy-secret", val);
        }

        let Some(proxy_id) =
            extract_proxy_identity(&loaded, &hmap, headers.peer_ip, headers.via_unix_socket)
                .map_err(|_| VecoError::Unauthorized("malformed proxy headers".into()))?
        else {
            if self.is_trusted_channel(
                headers.via_unix_socket,
                headers.peer_ip,
                headers.proxy_secret.as_deref(),
            )? {
                return Err(VecoError::Unauthorized(
                    "invalid or missing forwarded username".to_string(),
                ));
            }
            return Err(VecoError::Unauthorized(
                "untrusted external login proxy channel".to_string(),
            ));
        };

        let is_admin = !loaded.admin_group.is_empty()
            && headers
                .groups
                .iter()
                .any(|g| g.trim().eq_ignore_ascii_case(&loaded.admin_group));

        self.provision_or_sync(
            &proxy_id.sub,
            headers.email.as_deref(),
            headers.display_name.as_deref(),
            is_admin,
        )
    }

    fn provision_or_sync(
        &self,
        raw_sub: &str,
        email: Option<&str>,
        display_name: Option<&str>,
        is_admin: bool,
    ) -> Result<Principal> {
        let username = raw_sub.trim().to_ascii_lowercase();
        let user = if let Some(existing) = self.store.get_user(&username)? {
            if existing.is_admin != is_admin
                || email.is_some_and(|e| !e.is_empty() && e != existing.email)
            {
                self.store.update_user(&username, |u| {
                    u.is_admin = is_admin;
                    if let Some(e) = email
                        && !e.is_empty()
                    {
                        u.email = e.to_string();
                    }
                    if let Some(name) = display_name
                        && !name.is_empty()
                    {
                        u.display_name = name.to_string();
                    }
                    Ok(())
                })?
            } else {
                existing
            }
        } else {
            self.store
                .create_user(&username, display_name, email, is_admin, true)?
        };

        Ok(Principal::User {
            username: user.username,
            is_admin: user.is_admin,
            token_scopes: None,
            repo_grants: None,
        })
    }

    fn read_cached_secret_file(&self, path: &Path) -> Result<String> {
        let resolved = oath::config::resolve_credential_path(path);
        let meta = fs::metadata(&resolved)?;
        let modified = meta.modified().ok();
        let len = meta.len();
        if let Ok(guard) = self.secret_cache.lock()
            && let Some(ref cached) = *guard
            && cached.modified == modified
            && cached.len == len
        {
            return Ok(cached.value.clone());
        }
        let value = fs::read_to_string(&resolved)?.trim().to_string();
        if let Ok(mut guard) = self.secret_cache.lock() {
            *guard = Some(CachedProxySecret {
                modified,
                len,
                value: value.clone(),
            });
        }
        Ok(value)
    }

    fn build_loaded_policy(&self, via_unix_socket: bool) -> Result<LoadedProxyAuth> {
        let (raw_proxies, trusted_unix, secret, header, groups_header, admin_group) =
            if let Some(ref proxy) = self.config.proxy {
                let file_secret = match proxy.proxy_secret_file.as_deref() {
                    Some(path) => Some(self.read_cached_secret_file(path)?),
                    None => None,
                };
                let secret = file_secret.or_else(|| self.config.proxy_secret.clone());
                (
                    proxy.trusted_proxies.as_slice(),
                    proxy.trusted_unix_socket,
                    secret,
                    self.config.proxy_user_header().to_string(),
                    self.config.proxy_groups_header().to_string(),
                    proxy.admin_group.clone(),
                )
            } else {
                (
                    &[][..],
                    self.config.trusted_unix_socket,
                    self.config.proxy_secret.clone(),
                    "X-Forwarded-Preferred-Username".to_string(),
                    "X-Forwarded-Groups".to_string(),
                    self.config.admin_group.clone(),
                )
            };

        let mut trusted_nets: Vec<IpNet> = Vec::with_capacity(raw_proxies.len());
        for entry in raw_proxies {
            if let Ok(net) = parse_ip_or_cidr(entry) {
                trusted_nets.push(net);
            }
        }

        let effective_secret = if via_unix_socket && trusted_unix {
            None
        } else {
            secret.filter(|s| !s.is_empty()).map(Into::into)
        };

        Ok(LoadedProxyAuth {
            trusted_nets,
            trusted_unix_socket: via_unix_socket && trusted_unix,
            proxy_secret: effective_secret,
            header,
            groups_header,
            admin_group,
        })
    }
}

fn single_header(headers: &HeaderMap, name: &str) -> Result<Option<String>> {
    match get_single_header(headers, name) {
        Ok(opt) => Ok(opt.map(ToOwned::to_owned)),
        Err(SingleHeaderError::Duplicate) => Err(VecoError::Unauthorized(format!(
            "duplicate {name} header rejected"
        ))),
        Err(SingleHeaderError::InvalidUtf8) => {
            Err(VecoError::Unauthorized(format!("malformed {name} header")))
        }
    }
}

pub(crate) fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

/// Splits a forwarded groups header value (capped at 8,192 bytes) into normalized group names.
pub fn parse_forwarded_groups(header: &str) -> Vec<String> {
    if header.len() > MAX_GROUPS_HEADER_BYTES {
        return Vec::new();
    }
    header
        .split([',', ';', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
        .map(ToString::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProxyAuthConfig;
    use tempfile::tempdir;

    #[test]
    fn external_login_auto_provisions_and_syncs_admin_demotion() {
        let tmp = tempdir().unwrap();
        let store = StateStore::open(tmp.path()).unwrap();
        let cfg = AuthConfig {
            external_login: true,
            proxy_secret: Some("s3cr3t".to_string()),
            admin_group: "git_admins".to_string(),
            trusted_unix_socket: true,
            kanidm_url: Some("https://id.bresilla.com".to_string()),
            token: None,
            proxy: None,
        };
        let adapter = ExternalAuthAdapter::new(cfg, store.clone());

        let bad = ExternalLoginHeaders {
            username: "bresilla".to_string(),
            email: Some("b@example.com".to_string()),
            display_name: None,
            groups: vec!["git_admins".to_string()],
            proxy_secret: Some("wrong".to_string()),
            via_unix_socket: false,
            peer_ip: Some("127.0.0.1".parse().unwrap()),
        };
        assert!(adapter.authenticate(&bad).is_err());

        let non_admin = ExternalLoginHeaders {
            username: "firstuser".to_string(),
            email: None,
            display_name: None,
            groups: vec![],
            proxy_secret: Some("s3cr3t".to_string()),
            via_unix_socket: false,
            peer_ip: Some("127.0.0.1".parse().unwrap()),
        };
        let p0 = adapter.authenticate(&non_admin).unwrap();
        assert!(!p0.is_admin());

        let admin_login = ExternalLoginHeaders {
            username: "bresilla".to_string(),
            email: Some("b@example.com".to_string()),
            display_name: Some("Trim".to_string()),
            groups: vec!["git_admins".to_string()],
            proxy_secret: None,
            via_unix_socket: true,
            peer_ip: None,
        };
        let p1 = adapter.authenticate(&admin_login).unwrap();
        assert!(p1.is_admin());

        let demoted = ExternalLoginHeaders {
            groups: vec!["users".to_string()],
            ..admin_login
        };
        let p2 = adapter.authenticate(&demoted).unwrap();
        assert!(!p2.is_admin());
        assert!(!store.get_user("bresilla").unwrap().unwrap().is_admin);
    }

    #[test]
    fn unified_proxy_trust_anchors_and_validation() {
        let tmp = tempdir().unwrap();
        let store = StateStore::open(tmp.path()).unwrap();

        let bad_cfg = AuthConfig {
            proxy: Some(ProxyAuthConfig::default()),
            ..AuthConfig::default()
        };
        assert!(bad_cfg.validate().is_err());

        let secret_file = tmp.path().join("proxy-secret");
        fs::write(&secret_file, "topsecret\n").unwrap();
        let cfg = AuthConfig {
            proxy: Some(ProxyAuthConfig {
                trusted_proxies: vec!["127.0.0.1".to_string(), "::1".to_string()],
                trusted_unix_socket: false,
                proxy_secret_file: Some(secret_file),
                header: "X-Forwarded-Preferred-Username".to_string(),
                groups_header: "X-Forwarded-Groups".to_string(),
                admin_group: "servworks_admins".to_string(),
            }),
            ..AuthConfig::default()
        };
        cfg.validate().unwrap();
        let adapter = ExternalAuthAdapter::new(cfg, store);

        let ok = ExternalLoginHeaders {
            username: "alice".to_string(),
            email: None,
            display_name: None,
            groups: vec!["servworks_admins".to_string()],
            proxy_secret: Some("topsecret".to_string()),
            via_unix_socket: false,
            peer_ip: Some("::ffff:127.0.0.1".parse().unwrap()),
        };
        let p = adapter.authenticate(&ok).unwrap();
        assert_eq!(p.username(), Some("alice"));
        assert!(p.is_admin());

        let wrong_ip = ExternalLoginHeaders {
            peer_ip: Some("203.0.113.5".parse().unwrap()),
            ..ok
        };
        assert!(adapter.authenticate(&wrong_ip).is_err());
    }
}
