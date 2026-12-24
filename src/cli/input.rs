//! Text input for CLI commands: files, standard input, editors, and prompts.

use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::Path;
use std::process::Command;

use crate::cli::settings::Settings;
use crate::error::{Result, VecoError};

/// Text body options shared by commands that compose issues, patches, comments, and releases.
#[derive(Debug, Clone, Default, clap::Args)]
pub struct BodyArgs {
    /// Body markdown.
    #[arg(short, long)]
    pub body: Option<String>,
    /// Read the body from a file (`-` for standard input).
    #[arg(long, value_name = "FILE", conflicts_with = "body")]
    pub body_file: Option<std::path::PathBuf>,
    /// Compose the body in an editor.
    #[arg(short, long)]
    pub editor: bool,
}

impl BodyArgs {
    /// Resolves the body, opening an editor on `initial` when requested.
    pub fn resolve(&self, initial: &str) -> Result<Option<String>> {
        let given = match (&self.body, &self.body_file) {
            (Some(text), _) => Some(text.clone()),
            (None, Some(path)) => Some(read_file_or_stdin(path)?),
            (None, None) => None,
        };
        if self.editor {
            return edit_text(given.as_deref().unwrap_or(initial)).map(Some);
        }
        Ok(given)
    }

    /// Resolves a mandatory body, falling back to an editor on a terminal.
    pub fn require(&self, positional: Option<&str>) -> Result<String> {
        let text = match positional {
            Some(text) => Some(text.to_string()),
            None => self.resolve("")?,
        };
        let text = match text {
            Some(text) => text,
            None if can_prompt() => edit_text("")?,
            None => {
                return Err(VecoError::InvalidInput(
                    "a body is required: pass text, --body-file, or --editor".into(),
                ));
            }
        };
        if text.trim().is_empty() {
            return Err(VecoError::InvalidInput("body must not be empty".into()));
        }
        Ok(text)
    }
}

/// Reads a text file, or standard input for `-`.
pub fn read_file_or_stdin(path: &Path) -> Result<String> {
    if path == Path::new("-") {
        let mut text = String::new();
        std::io::stdin().read_to_string(&mut text)?;
        return Ok(text);
    }
    std::fs::read_to_string(path)
        .map_err(|e| VecoError::InvalidInput(format!("{}: {e}", path.display())))
}

/// Returns whether interactive prompts are possible and enabled.
pub fn can_prompt() -> bool {
    std::io::stdin().is_terminal()
        && std::io::stderr().is_terminal()
        && std::env::var_os("CI").is_none()
        && Settings::load().is_ok_and(|s| s.get("prompt") != Some("disabled"))
}

/// Prompts for one line, returning `default` on empty input.
pub fn prompt(label: &str, default: &str) -> Result<String> {
    if default.is_empty() {
        eprint!("{label}: ");
    } else {
        eprint!("{label} [{default}]: ");
    }
    std::io::stderr().flush()?;
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line)? == 0 {
        return Err(VecoError::InvalidInput("input cancelled".into()));
    }
    let line = line.trim();
    Ok(if line.is_empty() { default } else { line }.to_string())
}

/// Requires `--yes` or an interactive confirmation before a destructive action.
pub fn confirm(action: &str, yes: bool) -> Result<()> {
    if yes {
        return Ok(());
    }
    if !can_prompt() {
        return Err(VecoError::InvalidInput(format!(
            "refusing to {action} without --yes"
        )));
    }
    match prompt(&format!("{action}? (y/N)"), "")?
        .to_ascii_lowercase()
        .as_str()
    {
        "y" | "yes" => Ok(()),
        _ => Err(VecoError::InvalidInput("cancelled".into())),
    }
}

/// Opens `initial` in the configured editor and returns the saved text.
pub fn edit_text(initial: &str) -> Result<String> {
    let env = |key: &str| std::env::var(key).ok().filter(|v| !v.trim().is_empty());
    let editor = env("VECO_EDITOR")
        .or_else(|| Settings::load().ok()?.get("editor").map(Into::into))
        .or_else(|| env("VISUAL"))
        .or_else(|| env("EDITOR"))
        .unwrap_or_else(|| "vi".into());
    let mut file = tempfile::Builder::new().suffix(".md").tempfile()?;
    file.write_all(initial.as_bytes())?;
    file.flush()?;
    let status = Command::new("sh")
        .args(["-c", &format!("{editor} \"$1\""), "sh"])
        .arg(file.path())
        .status()?;
    if !status.success() {
        return Err(VecoError::InvalidInput(format!("editor failed: {editor}")));
    }
    Ok(std::fs::read_to_string(file.path())?)
}

/// Opens a URL in the configured browser.
pub fn open_url(url: &str) -> Result<()> {
    let env = |key: &str| std::env::var(key).ok().filter(|v| !v.trim().is_empty());
    let browser = Settings::load()?
        .get("browser")
        .map(Into::into)
        .or_else(|| env("BROWSER"))
        .unwrap_or_else(|| "xdg-open".into());
    let status = Command::new("sh")
        .args(["-c", &format!("{browser} \"$1\""), "sh", url])
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(VecoError::Internal(format!("failed to open {url}")))
    }
}
