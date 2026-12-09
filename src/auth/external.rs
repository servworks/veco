//! Optional external OIDC / Kanidm reverse-proxy login adapter (users and login only).

use crate::auth::{Principal, constant_time_eq};
use crate::config::AuthConfig;
use crate::error::{Result, VecoError};
use crate::store::StateStore;

/// Identity headers forwarded by an authenticating reverse proxy (e.g. oauth2-proxy / Kanidm).
#[derive(Debug, Clone)]
pub struct ExternalLoginHeaders {
    /// Preferred username (`X-Forwarded-Preferred-Username`).
    pub username: String,
    /// Optional email (`X-Forwarded-Email`).
    pub email: Option<String>,
    /// Optional display name (`X-Forwarded-User` or display header).
    pub display_name: Option<String>,
    /// External groups list (`X-Forwarded-Groups`, comma- or whitespace-separated).
    pub groups: Vec<String>,
    /// Shared proxy secret header (`X-Veco-Proxy-Secret`), required over TCP.
    pub proxy_secret: Option<String>,
    /// Whether this request arrived over the local trusted Unix domain socket.
    pub via_unix_socket: bool,
}

/// Optional adapter for external OIDC/Kanidm authentication.
#[derive(Debug, Clone)]
pub struct ExternalAuthAdapter {
    config: AuthConfig,
    store: StateStore,
}

impl ExternalAuthAdapter {
    /// Creates a new external login adapter.
    pub fn new(config: AuthConfig, store: StateStore) -> Self {
        Self { config, store }
    }

    /// Authenticates and auto-provisions or syncs a user from trusted external login headers.
    pub fn authenticate(&self, headers: &ExternalLoginHeaders) -> Result<Principal> {
        if !self.config.external_login {
            return Err(VecoError::Unauthorized(
                "external login is disabled".to_string(),
            ));
        }

        // Verify the request came over a trusted local Unix socket or carries the shared secret.
        let trusted = if headers.via_unix_socket && self.config.trusted_unix_socket {
            true
        } else if let (Some(expected), Some(actual)) = (
            self.config.proxy_secret.as_deref(),
            headers.proxy_secret.as_deref(),
        ) {
            !expected.is_empty() && constant_time_eq(expected.as_bytes(), actual.as_bytes())
        } else {
            false
        };

        if !trusted {
            return Err(VecoError::Unauthorized(
                "untrusted external login proxy channel".to_string(),
            ));
        }

        let username = headers.username.trim().to_ascii_lowercase();
        if username.is_empty() {
            return Err(VecoError::Unauthorized(
                "missing forwarded username".to_string(),
            ));
        }

        let is_admin = !self.config.admin_group.is_empty()
            && headers
                .groups
                .iter()
                .any(|g| g.trim().eq_ignore_ascii_case(&self.config.admin_group));

        let user = if let Some(existing) = self.store.get_user(&username)? {
            // Dynamically sync admin status on every sign-in, including demotion.
            if existing.is_admin != is_admin
                || headers
                    .email
                    .as_deref()
                    .is_some_and(|e| !e.is_empty() && e != existing.email)
            {
                self.store.update_user(&username, |u| {
                    u.is_admin = is_admin;
                    if let Some(email) = headers.email.as_deref()
                        && !email.is_empty()
                    {
                        u.email = email.to_string();
                    }
                    if let Some(name) = headers.display_name.as_deref()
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
            self.store.create_user(
                &username,
                headers.display_name.as_deref(),
                headers.email.as_deref(),
                is_admin,
                true,
            )?
        };

        Ok(Principal::User {
            username: user.username,
            is_admin: user.is_admin,
            token_scopes: None,
        })
    }
}

/// Splits an `X-Forwarded-Groups` header value into normalized group names.
pub fn parse_forwarded_groups(header: &str) -> Vec<String> {
    header
        .split([',', ';', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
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
        };
        let adapter = ExternalAuthAdapter::new(cfg, store.clone());

        // Rejects wrong proxy secret over TCP.
        let bad = ExternalLoginHeaders {
            username: "bresilla".to_string(),
            email: Some("b@example.com".to_string()),
            display_name: None,
            groups: vec!["git_admins".to_string()],
            proxy_secret: Some("wrong".to_string()),
            via_unix_socket: false,
        };
        assert!(adapter.authenticate(&bad).is_err());

        // First login without admin group never auto-admins even on empty store.
        let non_admin = ExternalLoginHeaders {
            username: "firstuser".to_string(),
            email: None,
            display_name: None,
            groups: vec![],
            proxy_secret: Some("s3cr3t".to_string()),
            via_unix_socket: false,
        };
        let p0 = adapter.authenticate(&non_admin).unwrap();
        assert!(!p0.is_admin());

        // Login with admin group grants admin.
        let admin_login = ExternalLoginHeaders {
            username: "bresilla".to_string(),
            email: Some("b@example.com".to_string()),
            display_name: Some("Trim".to_string()),
            groups: vec!["git_admins".to_string()],
            proxy_secret: None,
            via_unix_socket: true,
        };
        let p1 = adapter.authenticate(&admin_login).unwrap();
        assert!(p1.is_admin());

        // Removal from admin group demotes on next login.
        let demoted = ExternalLoginHeaders {
            groups: vec!["users".to_string()],
            ..admin_login
        };
        let p2 = adapter.authenticate(&demoted).unwrap();
        assert!(!p2.is_admin());
        assert!(!store.get_user("bresilla").unwrap().unwrap().is_admin);
    }
}
