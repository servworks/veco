//! CLI preferences and command aliases stored in `$XDG_CONFIG_HOME/veco/cli.toml`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::cli::config::resolve_config_path;
use crate::error::{Result, VecoError};

/// Preference names with their descriptions.
pub const KEYS: &[(&str, &str)] = &[
    ("editor", "editor for composing text"),
    ("pager", "pager for long output"),
    ("browser", "command that opens URLs"),
    ("git-protocol", "clone protocol: https or ssh"),
    ("prompt", "interactive prompts: enabled or disabled"),
    (
        "web-url",
        "web interface base URL when it differs from the server URL",
    ),
];

/// Persisted CLI preferences.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Settings {
    /// Preference values by key.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub preferences: BTreeMap<String, String>,
    /// Command aliases by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub aliases: BTreeMap<String, String>,
}

impl Settings {
    /// Returns the settings file path next to the client configuration.
    pub fn path() -> Result<PathBuf> {
        Ok(resolve_config_path(None)?.with_file_name("cli.toml"))
    }

    /// Loads settings, returning defaults when the file does not exist.
    pub fn load() -> Result<Self> {
        let path = Self::path()?;
        match std::fs::read_to_string(&path) {
            Ok(text) => toml::from_str(&text)
                .map_err(|e| VecoError::InvalidInput(format!("{}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Writes settings atomically.
    pub fn save(&self) -> Result<()> {
        let text = toml::to_string_pretty(self)
            .map_err(|e| VecoError::Internal(format!("failed to encode settings: {e}")))?;
        crate::store::write_atomic(&Self::path()?, text.as_bytes(), true)
    }

    /// Returns a non-empty preference value.
    pub fn get(&self, key: &str) -> Option<&str> {
        let value = self.preferences.get(key).map(|v| v.trim());
        value.filter(|v| !v.is_empty())
    }

    /// Validates and stores a preference.
    pub fn set(&mut self, key: &str, value: &str) -> Result<()> {
        check_key(key)?;
        let allowed: &[&str] = match key {
            "git-protocol" => &["https", "ssh"],
            "prompt" => &["enabled", "disabled"],
            _ => &[],
        };
        if !allowed.is_empty() && !allowed.contains(&value) {
            return Err(VecoError::InvalidInput(format!(
                "invalid value for {key}: {value} (expected {})",
                allowed.join(" or ")
            )));
        }
        self.preferences.insert(key.into(), value.into());
        Ok(())
    }
}

/// Rejects unknown preference names.
pub fn check_key(key: &str) -> Result<()> {
    if KEYS.iter().any(|(k, _)| *k == key) {
        return Ok(());
    }
    let known: Vec<&str> = KEYS.iter().map(|(k, _)| *k).collect();
    Err(VecoError::InvalidInput(format!(
        "unknown setting: {key} (known: {})",
        known.join(", ")
    )))
}
