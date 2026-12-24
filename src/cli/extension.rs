//! CLI extensions: executables named `veco-<name>` that add `veco <name>` commands.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use clap::{CommandFactory, Subcommand};
use oath::cli::GlobalArgs;
use serde_json::{Value, json};

use crate::cli::{Cli, connect, input, workdir};
use crate::error::{Result, VecoError};
use crate::path::RepoPath;

const PREFIX: &str = "veco-";

/// Extension management actions.
#[derive(Debug, Subcommand)]
pub enum ExtensionAction {
    /// List installed extensions.
    #[command(alias = "list")]
    Ls,
    /// Install an extension from a repository, Git URL, or local directory.
    Install {
        /// `OWNER/veco-NAME`, Git URL, or local directory.
        source: String,
    },
    /// Update one or all installed extensions.
    Upgrade {
        /// Extension name (all when omitted).
        name: Option<String>,
    },
    /// Remove an installed extension.
    #[command(alias = "remove")]
    Rm {
        /// Extension name.
        name: String,
        /// Skip the confirmation prompt.
        #[arg(short, long)]
        yes: bool,
    },
    /// Create a new extension in the current directory.
    #[command(alias = "new")]
    Create {
        /// Extension name.
        name: String,
    },
}

/// Finds the executable that implements an extension command.
pub fn find(name: &str) -> Option<PathBuf> {
    let program = program_name(name).ok()?;
    let installed = root().ok().map(|dir| dir.join(&program).join(&program));
    let path = std::env::var_os("PATH").unwrap_or_default();
    let on_path = std::env::split_paths(&path).map(|dir| dir.join(&program));
    installed
        .into_iter()
        .chain(on_path)
        .find(|p| is_executable(p))
}

/// Executes `veco system extension ...`.
pub async fn handle(action: &ExtensionAction, global: &GlobalArgs) -> Result<Value> {
    match action {
        ExtensionAction::Ls => {
            let rows = installed()?.into_iter().map(|name| {
                let dir = root().unwrap_or_default().join(format!("{PREFIX}{name}"));
                json!({ "name": name, "path": dir, "linked": dir.is_symlink() })
            });
            Ok(rows.collect())
        }
        ExtensionAction::Install { source } => install(source, global).await,
        ExtensionAction::Upgrade { name } => {
            let names = match name {
                Some(name) => vec![name.clone()],
                None => installed()?,
            };
            let mut updated = Vec::new();
            for name in names {
                let dir = installed_dir(&name)?;
                if dir.is_symlink() {
                    continue;
                }
                let url =
                    workdir::git(&["-C", &dir.to_string_lossy(), "remote", "get-url", "origin"])?;
                let args = ["pull", "--quiet", "--ff-only"];
                fetch(&url, global, Some(&dir), &args).await?;
                updated.push(name);
            }
            Ok(json!({ "upgraded": updated }))
        }
        ExtensionAction::Rm { name, yes } => {
            let dir = installed_dir(name)?;
            input::confirm(&format!("remove extension '{name}'"), *yes)?;
            if dir.is_symlink() {
                std::fs::remove_file(&dir)?;
            } else {
                std::fs::remove_dir_all(&dir)?;
            }
            Ok(json!({ "removed": name }))
        }
        ExtensionAction::Create { name } => {
            let program = program_name(name)?;
            let dir = PathBuf::from(&program);
            std::fs::create_dir(&dir)
                .map_err(|e| VecoError::Conflict(format!("cannot create {program}: {e}")))?;
            let script = dir.join(&program);
            let text = format!("#!/bin/sh\nset -eu\n\necho \"Hello from {program}\"\n");
            std::fs::write(&script, text)?;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))?;
            workdir::git(&["init", "--quiet", &program])?;
            Ok(
                json!({ "created": program, "install": format!("veco system extension install ./{program}") }),
            )
        }
    }
}

async fn install(source: &str, global: &GlobalArgs) -> Result<Value> {
    let local = Path::new(source);
    let is_local = local.is_dir() && (local.is_absolute() || source.starts_with('.'));
    let base = if is_local {
        let full = local.canonicalize()?;
        full.file_name().map(|n| n.to_string_lossy().into_owned())
    } else {
        source
            .trim_end_matches('/')
            .rsplit(['/', ':'])
            .next()
            .map(|n| n.trim_end_matches(".git").to_string())
    };
    let program = base.unwrap_or_default();
    let name = program.strip_prefix(PREFIX).ok_or_else(|| {
        VecoError::InvalidInput(format!("extension names start with '{PREFIX}': {program}"))
    })?;
    program_name(name)?;
    let dir = root()?.join(&program);
    if dir.exists() || dir.is_symlink() {
        return Err(VecoError::Conflict(format!(
            "extension already installed: {name}"
        )));
    }
    std::fs::create_dir_all(root()?)?;

    if is_local {
        let full = local.canonicalize()?;
        check_program(&full, &program)?;
        std::os::unix::fs::symlink(&full, &dir)?;
        return Ok(json!({ "installed": name, "path": full }));
    }
    let url = if source.contains(':') {
        source.to_string()
    } else {
        let repo = RepoPath::parse(source)?.canonical();
        workdir::http_url(&connect(global).await?, &repo)
    };
    let staging = tempfile::tempdir_in(root()?)?;
    let clone = staging.path().join(&program);
    let target = clone.to_string_lossy();
    fetch(
        &url,
        global,
        None,
        &["clone", "--quiet", "--", &url, &target],
    )
    .await?;
    check_program(&clone, &program)?;
    std::fs::rename(&clone, &dir)?;
    Ok(json!({ "installed": name, "path": dir }))
}

/// Runs Git, authenticating when the URL is on the selected server.
async fn fetch(url: &str, global: &GlobalArgs, dir: Option<&Path>, args: &[&str]) -> Result<()> {
    if let Ok(client) = connect(global).await
        && url.starts_with(&format!("{}/", client.base_url()))
    {
        return workdir::git_remote(&client, dir, args);
    }
    let dir = dir.map(|d| d.to_string_lossy().into_owned());
    let mut full: Vec<&str> = Vec::new();
    if let Some(dir) = &dir {
        full.extend(["-C", dir]);
    }
    full.extend(args);
    workdir::git(&full).map(|_| ())
}

fn check_program(dir: &Path, program: &str) -> Result<()> {
    if is_executable(&dir.join(program)) {
        return Ok(());
    }
    Err(VecoError::InvalidInput(format!(
        "no executable '{program}' at the top of the extension"
    )))
}

fn is_executable(path: &Path) -> bool {
    path.metadata()
        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// Returns `veco-<name>` after rejecting unsafe names and core commands.
fn program_name(name: &str) -> Result<String> {
    let valid = !name.is_empty()
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    if !valid {
        return Err(VecoError::InvalidInput(format!(
            "invalid extension name: '{name}'"
        )));
    }
    if Cli::command().find_subcommand(name).is_some() {
        return Err(VecoError::Conflict(format!(
            "'{name}' is already a veco command"
        )));
    }
    Ok(format!("{PREFIX}{name}"))
}

fn root() -> Result<PathBuf> {
    let dir = |key: &str| {
        std::env::var_os(key)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let data = dir("XDG_DATA_HOME").or_else(|| Some(dir("HOME")?.join(".local/share")));
    let data = data.ok_or_else(|| VecoError::InvalidInput("HOME is not set".into()))?;
    Ok(data.join("veco/extensions"))
}

fn installed() -> Result<Vec<String>> {
    let Ok(entries) = std::fs::read_dir(root()?) else {
        return Ok(Vec::new());
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| Some(e.file_name().to_str()?.strip_prefix(PREFIX)?.to_string()))
        .collect();
    names.sort();
    Ok(names)
}

fn installed_dir(name: &str) -> Result<PathBuf> {
    let dir = root()?.join(program_name(name.trim_start_matches(PREFIX))?);
    if dir.exists() || dir.is_symlink() {
        return Ok(dir);
    }
    Err(VecoError::NotFound(format!(
        "extension not installed: {name}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_names_are_checked() {
        assert_eq!(program_name("stats").unwrap(), "veco-stats");
        assert!(program_name("../x").is_err());
        assert!(program_name("repo").is_err());
        assert!(program_name("").is_err());
    }
}
