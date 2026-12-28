//! Raw API requests, command aliases, CLI settings, and Git credentials.

use std::io::Read;
use std::path::PathBuf;

use clap::{Args, CommandFactory, Subcommand};
use oath::cli::GlobalArgs;
use reqwest::Method;
use serde_json::{Map, Value, json};
use url::Url;

use crate::cli::client::{RemoteClient, url_encode};
use crate::cli::settings::{KEYS, Settings, check_key};
use crate::cli::{Cli, config, connect, input, workdir};
use crate::error::{Result, VecoError};

/// Arguments for `veco system api`.
#[derive(Debug, Args)]
pub struct ApiArgs {
    /// Endpoint path such as `veco/repo/{repo}/-/issues` (`{repo}` is the current repository).
    pub endpoint: String,
    /// HTTP method (defaults to `GET`, or `POST` with fields or input).
    #[arg(short = 'X', long)]
    pub method: Option<String>,
    /// Typed field `key=value`: numbers, booleans, and null are converted, `@file` is read.
    #[arg(short = 'F', long = "field", value_name = "KEY=VALUE")]
    pub fields: Vec<String>,
    /// String field `key=value`.
    #[arg(long, value_name = "KEY=VALUE")]
    pub raw_field: Vec<String>,
    /// Request header `Name: value`.
    #[arg(short = 'H', long, value_name = "HEADER")]
    pub header: Vec<String>,
    /// Request body from a file (`-` for standard input).
    #[arg(long, value_name = "FILE", conflicts_with_all = ["fields", "raw_field"])]
    pub input: Option<PathBuf>,
    /// Print the response status and headers.
    #[arg(short, long)]
    pub include: bool,
}

/// Command alias actions.
#[derive(Debug, Subcommand)]
pub enum AliasAction {
    /// List aliases.
    #[command(alias = "list")]
    Ls,
    /// Define an alias; `$1` takes an argument and a leading `!` runs a shell command.
    Set {
        /// Alias name.
        name: String,
        /// Command the alias expands to.
        #[arg(allow_hyphen_values = true)]
        expansion: String,
    },
    /// Remove an alias.
    #[command(alias = "delete")]
    Rm {
        /// Alias name.
        name: String,
    },
    /// Import aliases from a TOML file (`-` for standard input).
    Import {
        /// File with `name = "expansion"` lines.
        file: PathBuf,
    },
}

/// CLI settings actions.
#[derive(Debug, Subcommand)]
pub enum ConfigAction {
    /// List settings and their values.
    #[command(alias = "list")]
    Ls,
    /// Print a setting.
    Get {
        /// Setting name.
        key: String,
    },
    /// Change a setting.
    Set {
        /// Setting name.
        key: String,
        /// New value.
        value: String,
    },
    /// Reset a setting to its default.
    Unset {
        /// Setting name.
        key: String,
    },
}

/// Git credential actions.
#[derive(Debug, Subcommand)]
pub enum AuthGitAction {
    /// Configure Git to use veco credentials for the selected server.
    Setup,
    /// Git credential helper protocol (`get`, `store`, `erase`).
    Credential {
        /// Operation requested by Git.
        operation: String,
    },
}

// -----------------------------------------------------------------------------
// API requests
// -----------------------------------------------------------------------------

/// Sends a request to the server API and prints the response.
pub async fn api(
    client: &RemoteClient,
    args: &ApiArgs,
    repository: Option<&str>,
    global: &GlobalArgs,
) -> Result<()> {
    let invalid = |what: &str| VecoError::InvalidInput(what.to_string());
    let mut path = api_path(&args.endpoint)?;
    if path.contains("{repo}") {
        let env = std::env::var("VECO_REPO").ok();
        let repo = match repository.map(ToString::to_string).or(env) {
            Some(repo) => repo,
            None => workdir::infer_repo(
                global.url.as_deref(),
                global.server.as_deref(),
                global.config.as_deref(),
            )?,
        };
        path = path.replace("{repo}", &repo);
    }

    let mut fields = Map::new();
    for field in &args.raw_field {
        let (key, value) = split_field(field)?;
        fields.insert(key.into(), json!(value));
    }
    for field in &args.fields {
        let (key, value) = split_field(field)?;
        fields.insert(key.into(), typed_value(value)?);
    }
    let has_body = !fields.is_empty() || args.input.is_some();
    let method = match &args.method {
        Some(name) => Method::from_bytes(name.to_ascii_uppercase().as_bytes())
            .map_err(|_| invalid("invalid HTTP method"))?,
        None if has_body => Method::POST,
        None => Method::GET,
    };
    if method == Method::GET {
        for (key, value) in std::mem::take(&mut fields) {
            let value = value.as_str().map_or(value.to_string(), Into::into);
            let sep = if path.contains('?') { '&' } else { '?' };
            path.push_str(&format!("{sep}{}={}", url_encode(&key), url_encode(&value)));
        }
    }

    let url = format!("{}{path}", client.base_url());
    let mut req = client.http().request(method, &url);
    if let Some(token) = client.token() {
        req = req.bearer_auth(token);
    }
    if let Some(file) = &args.input {
        let body = input::read_file_or_stdin(file)?;
        req = req.header("content-type", "application/json").body(body);
    } else if !fields.is_empty() {
        req = req.json(&fields);
    }
    for header in &args.header {
        let (name, value) = header
            .split_once(':')
            .ok_or_else(|| invalid("headers must look like 'Name: value'"))?;
        req = req.header(name.trim(), value.trim());
    }
    let resp = req
        .send()
        .await
        .map_err(|e| VecoError::Internal(format!("request to {url} failed: {e}")))?;

    let status = resp.status();
    if args.include {
        println!("{status}");
        for (name, value) in resp.headers() {
            println!("{name}: {}", String::from_utf8_lossy(value.as_bytes()));
        }
        println!();
    }
    let body = resp
        .bytes()
        .await
        .map_err(|e| VecoError::Internal(format!("failed to read response: {e}")))?;
    match serde_json::from_slice::<Value>(&body) {
        Ok(value) => println!("{}", serde_json::to_string_pretty(&value)?),
        Err(_) => std::io::Write::write_all(&mut std::io::stdout(), &body)?,
    }
    if !status.is_success() {
        eprintln!("error: HTTP {status}");
        std::process::exit(1);
    }
    Ok(())
}

/// Normalizes an endpoint to a server path under `/api/v1/`.
fn api_path(endpoint: &str) -> Result<String> {
    if endpoint.contains("://") || endpoint.starts_with("//") {
        return Err(VecoError::InvalidInput(
            "endpoint must be a path on the selected server".into(),
        ));
    }
    let path = endpoint.trim_start_matches('/');
    Ok(if path.starts_with("api/") {
        format!("/{path}")
    } else {
        format!("/api/v1/{path}")
    })
}

fn split_field(field: &str) -> Result<(&str, &str)> {
    let parts = field.split_once('=').filter(|(key, _)| !key.is_empty());
    parts.ok_or_else(|| VecoError::InvalidInput(format!("fields must be key=value: {field}")))
}

fn typed_value(raw: &str) -> Result<Value> {
    if let Some(file) = raw.strip_prefix('@') {
        return Ok(json!(input::read_file_or_stdin(file.as_ref())?));
    }
    Ok(match serde_json::from_str(raw) {
        Ok(value @ (Value::Null | Value::Bool(_) | Value::Number(_))) => value,
        _ => json!(raw),
    })
}

// -----------------------------------------------------------------------------
// Aliases and settings
// -----------------------------------------------------------------------------

/// Executes `veco system alias ...`.
pub fn alias(action: &AliasAction) -> Result<Value> {
    let mut settings = Settings::load()?;
    match action {
        AliasAction::Ls => {
            let rows = settings.aliases.iter();
            return Ok(rows
                .map(|(name, to)| json!({ "name": name, "expansion": to }))
                .collect());
        }
        AliasAction::Set { name, expansion } => {
            add_alias(&mut settings, name, expansion)?;
        }
        AliasAction::Rm { name } => {
            settings
                .aliases
                .remove(name)
                .ok_or_else(|| VecoError::NotFound(format!("alias: {name}")))?;
        }
        AliasAction::Import { file } => {
            let text = input::read_file_or_stdin(file)?;
            let entries: std::collections::BTreeMap<String, String> = toml::from_str(&text)?;
            for (name, expansion) in &entries {
                add_alias(&mut settings, name, expansion)?;
            }
        }
    }
    settings.save()?;
    Ok(json!({ "aliases": settings.aliases.len() }))
}

fn add_alias(settings: &mut Settings, name: &str, expansion: &str) -> Result<()> {
    let invalid = |why: String| Err(VecoError::InvalidInput(why));
    if name.is_empty() || name.starts_with('-') || name.contains(char::is_whitespace) {
        return invalid(format!("invalid alias name: '{name}'"));
    }
    if name == "help" || Cli::command().find_subcommand(name).is_some() {
        return invalid(format!("'{name}' is already a veco command"));
    }
    if !expansion.starts_with('!') && shell_words::split(expansion).map_or(0, |w| w.len()) == 0 {
        return invalid(format!("invalid alias expansion: '{expansion}'"));
    }
    settings.aliases.insert(name.into(), expansion.into());
    Ok(())
}

/// Executes `veco system config ...`.
pub fn config(action: &ConfigAction) -> Result<Value> {
    let mut settings = Settings::load()?;
    match action {
        ConfigAction::Ls => {
            let rows = KEYS.iter().map(|(key, about)| {
                json!({ "name": key, "value": settings.get(key), "description": about })
            });
            Ok(rows.collect())
        }
        ConfigAction::Get { key } => {
            check_key(key)?;
            Ok(json!(settings.get(key)))
        }
        ConfigAction::Set { key, value } => {
            settings.set(key, value)?;
            settings.save()?;
            Ok(json!({ "name": key, "value": value }))
        }
        ConfigAction::Unset { key } => {
            check_key(key)?;
            settings.preferences.remove(key);
            settings.save()?;
            Ok(json!({ "name": key, "value": null }))
        }
    }
}

// -----------------------------------------------------------------------------
// Git credentials
// -----------------------------------------------------------------------------

/// Executes `veco auth git ...`.
pub async fn auth_git(action: &AuthGitAction, global: &GlobalArgs) -> Result<()> {
    match action {
        AuthGitAction::Setup => {
            let (name, profile, _) = global
                .load_selected(config::VECO_APP)
                .map_err(config::from_oath_error)?;
            let url = profile.url.to_string();
            let key = format!("credential.{}.helper", url.trim_end_matches('/'));
            let helper = format!(
                "!veco --server {} auth git credential",
                shell_words::quote(&name)
            );
            workdir::git(&["config", "--global", "--replace-all", &key, ""])?;
            workdir::git(&["config", "--global", "--add", &key, &helper])?;
            if !global.is_json() && !global.quiet {
                println!("Git now uses veco credentials for {url}");
            }
            Ok(())
        }
        AuthGitAction::Credential { operation } => {
            let mut request = String::new();
            std::io::stdin().read_to_string(&mut request)?;
            if operation != "get" {
                return Ok(());
            }
            let client = connect(global).await?;
            if let Some(token) = client.token()
                && credential_matches(&request, client.base_url())
            {
                println!("username=veco\npassword={token}");
            }
            Ok(())
        }
    }
}

/// Checks that Git asks for the scheme, host, and port of the selected server.
fn credential_matches(request: &str, base_url: &str) -> bool {
    let field = |key: &str| {
        let mut lines = request.lines().filter_map(|l| l.split_once('='));
        lines.find(|(k, _)| *k == key).map(|(_, v)| v)
    };
    let Ok(base) = Url::parse(base_url) else {
        return false;
    };
    let host = base.host_str().unwrap_or_default();
    let host = match base.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    field("protocol") == Some(base.scheme()) && field("host") == Some(&host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_stay_on_the_server() {
        assert_eq!(api_path("veco/repos").unwrap(), "/api/v1/veco/repos");
        assert_eq!(api_path("/api/v1/user").unwrap(), "/api/v1/user");
        assert!(api_path("https://evil.example/x").is_err());
        assert!(api_path("//evil.example/x").is_err());
    }

    #[test]
    fn fields_are_typed() {
        assert_eq!(typed_value("3").unwrap(), json!(3));
        assert_eq!(typed_value("true").unwrap(), json!(true));
        assert_eq!(typed_value("null").unwrap(), Value::Null);
        assert_eq!(typed_value("[1]").unwrap(), json!("[1]"));
        assert!(split_field("=x").is_err());
    }

    #[test]
    fn credentials_are_only_given_to_the_selected_server() {
        let base = "https://git.example.com:8443";
        let request = |host: &str, scheme: &str| format!("protocol={scheme}\nhost={host}\n");
        assert!(credential_matches(
            &request("git.example.com:8443", "https"),
            base
        ));
        assert!(!credential_matches(
            &request("git.example.com", "https"),
            base
        ));
        assert!(!credential_matches(
            &request("git.example.com:8443", "http"),
            base
        ));
        assert!(!credential_matches(
            &request("evil.example.com:8443", "https"),
            base
        ));
    }

    #[test]
    fn aliases_cannot_shadow_commands() {
        let mut settings = Settings::default();
        assert!(add_alias(&mut settings, "issue", "repo ls").is_err());
        assert!(add_alias(&mut settings, "pr", "repo ls").is_err());
        assert!(add_alias(&mut settings, "bugs", "").is_err());
        assert!(add_alias(&mut settings, "bugs", "issue ls --label bug").is_ok());
    }
}
