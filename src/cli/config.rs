//! Unified XDG client configuration (`config.toml`), URL validation, and `--web`/`--ssh` login helpers delegating to `oath::client`.

use std::path::{Path, PathBuf};

use oath::client::ClientApp;
use url::Url;

use crate::error::{Result, VecoError};

pub use oath::client::{ClientConfig, OathSessionStore, ServerProfile};

/// Application metadata for `veco` client configuration (`VECO_*` env vars and XDG config path).
pub const VECO_APP: ClientApp = ClientApp::new("veco", "VECO");

/// Maps an `anyhow::Error` from `oath::cli` into a typed `VecoError` preserving standard exit codes.
pub fn from_oath_error(err: anyhow::Error) -> VecoError {
    match oath::cli::exit_code_for_error(&err) {
        oath::cli::EXIT_USAGE => VecoError::InvalidInput(err.to_string()),
        oath::cli::EXIT_UNAUTHORIZED => VecoError::Unauthorized(err.to_string()),
        oath::cli::EXIT_FORBIDDEN => VecoError::Forbidden(err.to_string()),
        oath::cli::EXIT_NOT_FOUND => VecoError::NotFound(err.to_string()),
        oath::cli::EXIT_CONFLICT => VecoError::Conflict(err.to_string()),
        _ => VecoError::Internal(err.to_string()),
    }
}

/// Resolves the client config file path (`override_path` -> `VECO_CONFIG` -> `$XDG_CONFIG_HOME/veco/config.toml` -> `$HOME/.config/veco/config.toml`).
pub fn resolve_config_path(override_path: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = override_path {
        return Ok(p.to_path_buf());
    }
    VECO_APP
        .default_config_path()
        .map_err(|e| VecoError::InvalidInput(e.to_string()))
}

/// Loads the client configuration from `path`, returning an empty config if absent.
pub fn load_client_config(path: &Path) -> Result<ClientConfig> {
    ClientConfig::load(path).map_err(|e| VecoError::InvalidInput(e.to_string()))
}

/// Saves the client configuration atomically (`0600` in a `0700` dir), preserving symlinks.
pub fn save_client_config(cfg: &ClientConfig, path: &Path) -> Result<()> {
    cfg.save_for(VECO_APP, path)
        .map_err(|e| VecoError::Internal(e.to_string()))
}

/// Selects a named server profile or the default server.
pub fn select_server_profile<'a>(
    cfg: &'a ClientConfig,
    requested: Option<&str>,
) -> Result<(String, &'a ServerProfile)> {
    let name = match requested {
        Some(n) => n,
        None => cfg.default_server.as_deref().ok_or_else(|| {
            VecoError::InvalidInput(
                "no default server configured; run `veco login` or pass --url / --server".into(),
            )
        })?,
    };
    let profile = cfg.servers.get(name).ok_or_else(|| {
        VecoError::NotFound(format!("server profile not found in config: {name}"))
    })?;
    Ok((name.to_string(), profile))
}

/// Validates a server URL via `oath::client::validate_server_url`.
pub fn validate_server_url(raw: &str, insecure_http: bool) -> Result<String> {
    let parsed = Url::parse(raw.trim())
        .map_err(|e| VecoError::InvalidInput(format!("invalid server URL '{raw}': {e}")))?;
    oath::client::validate_server_url(&parsed, insecure_http)
        .map_err(|e| VecoError::InvalidInput(e.to_string()))?;
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

/// Resolves a direct token argument using unified `oath::client::resolve_direct_token` precedence (`-`, positional, env, hidden TTY prompt).
pub fn resolve_direct_login_token(
    positional: Option<&str>,
    env_token: Option<&str>,
) -> Result<Option<String>> {
    if positional.is_none()
        && let Some(tok) = env_token
        && !tok.trim().is_empty()
    {
        return Ok(Some(tok.trim().to_string()));
    }
    oath::client::resolve_direct_token(VECO_APP, positional)
        .map_err(|e| VecoError::InvalidInput(e.to_string()))
}

/// Executes the browser `--web` login flow against `base_url` via `oath::client::run_web_login`, returning the minted bearer token.
pub async fn run_web_login(base_url: &str, insecure_http: bool) -> Result<String> {
    let normalized = validate_server_url(base_url, insecure_http)?;
    let parsed = Url::parse(&normalized)
        .map_err(|e| VecoError::InvalidInput(format!("invalid server URL: {e}")))?;
    oath::client::run_web_login(&parsed)
        .await
        .map_err(|e| VecoError::Unauthorized(e.to_string()))
}

/// Executes the OpenSSH `SSHSIG` `--ssh` login flow against `base_url` via `oath::client::run_ssh_login`, returning the minted bearer token.
pub async fn run_ssh_login(
    base_url: &str,
    identity: Option<&Path>,
    insecure_http: bool,
) -> Result<String> {
    let normalized = validate_server_url(base_url, insecure_http)?;
    let parsed = Url::parse(&normalized)
        .map_err(|e| VecoError::InvalidInput(format!("invalid server URL: {e}")))?;
    oath::client::run_ssh_login(
        &parsed,
        crate::auth::ssh_login::SSH_LOGIN_NAMESPACE,
        identity,
    )
    .await
    .map_err(|e| VecoError::Unauthorized(e.to_string()))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn url_validation_rejects_remote_http_allows_loopback() {
        assert!(validate_server_url("https://git.example.com/", false).is_ok());
        assert!(validate_server_url("http://127.0.0.1:3000", false).is_ok());
        assert!(validate_server_url("http://localhost:3000", false).is_ok());
        assert!(validate_server_url("http://[::1]:3000", false).is_ok());
        assert!(validate_server_url("http://git.example.com:3000", false).is_err());
        assert!(validate_server_url("http://git.example.com:3000", true).is_ok());
    }

    #[test]
    fn client_config_atomic_0600_and_symlink_preservation() {
        let tmp = tempdir().unwrap();
        let real_dir = tmp.path().join("real");
        let link_dir = tmp.path().join("link");
        fs::create_dir_all(&real_dir).unwrap();
        fs::create_dir_all(&link_dir).unwrap();

        let real_cfg = real_dir.join("config.toml");
        fs::write(&real_cfg, "").unwrap();
        let link_cfg = link_dir.join("config.toml");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_cfg, &link_cfg).unwrap();

        let mut cfg = ClientConfig {
            default_server: Some("prod".to_string()),
            ..ClientConfig::default()
        };
        cfg.servers.insert(
            "prod".to_string(),
            ServerProfile::new(
                Url::parse("https://git.example.com").unwrap(),
                Some("tok123".to_string()),
                false,
            )
            .unwrap(),
        );
        save_client_config(&cfg, &link_cfg).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert!(
                fs::symlink_metadata(&link_cfg)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            let mode = fs::metadata(&real_cfg).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = load_client_config(&link_cfg).unwrap();
        assert_eq!(loaded.default_server.as_deref(), Some("prod"));
        assert!(
            loaded.servers["prod"].token.is_none(),
            "inline tokens must never be persisted to config.toml"
        );
        let raw = fs::read_to_string(&real_cfg).unwrap();
        assert!(!raw.contains("tok123"));
    }
}
