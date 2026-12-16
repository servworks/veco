//! Standalone code snippets (gists) stored as atomic JSON records with visibility controls.

use std::fs;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::Principal;
use crate::error::{Result, VecoError};
use crate::store::{FileLock, StateStore, ensure_private_dir, lock_file, write_json_atomic};

/// Visibility level of a standalone code snippet.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnippetVisibility {
    /// Visible to everyone including anonymous visitors.
    Public,
    /// Visible only to the snippet owner and global administrators.
    #[default]
    Private,
}

impl SnippetVisibility {
    /// Parses a snippet visibility token (`public` or `private`).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "public" => Ok(Self::Public),
            "private" => Ok(Self::Private),
            other => Err(VecoError::InvalidInput(format!(
                "invalid snippet visibility: {other}"
            ))),
        }
    }
}

/// Single named file inside a code snippet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnippetFile {
    /// File name (e.g. `main.rs`).
    pub filename: String,
    /// Optional syntax language identifier (e.g. `rust`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// File text content.
    pub content: String,
}

/// Persistent code snippet (gist) record stored at `<state_dir>/snippets/<uuid>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snippet {
    /// Unique snippet UUID.
    pub id: Uuid,
    /// Owning username (canonical lowercase).
    pub owner: String,
    /// Snippet title.
    pub title: String,
    /// Optional description markdown.
    #[serde(default)]
    pub description: String,
    /// Visibility setting (`public` or `private`).
    #[serde(default)]
    pub visibility: SnippetVisibility,
    /// One or more files belonging to this snippet.
    pub files: Vec<SnippetFile>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Concurrent-safe JSON store for code snippets under `<state_dir>/snippets/`.
pub struct SnippetStore;

impl SnippetStore {
    fn snippets_dir(store: &StateStore) -> PathBuf {
        store.state_dir().join("snippets")
    }

    fn snippet_path(store: &StateStore, id: Uuid) -> PathBuf {
        Self::snippets_dir(store).join(format!("{id}.json"))
    }

    fn snippets_lock(store: &StateStore) -> PathBuf {
        lock_file(store.state_dir(), "snippets")
    }

    /// Returns whether `principal` is permitted to view `snippet`.
    pub fn can_view(snippet: &Snippet, principal: &Principal) -> bool {
        match snippet.visibility {
            SnippetVisibility::Public => true,
            SnippetVisibility::Private => Self::can_modify(snippet, principal),
        }
    }

    /// Returns whether `principal` is permitted to mutate or delete `snippet`.
    pub fn can_modify(snippet: &Snippet, principal: &Principal) -> bool {
        principal.is_admin()
            || principal
                .username()
                .is_some_and(|u| u.eq_ignore_ascii_case(&snippet.owner))
    }

    /// Lists all snippets visible to `principal`, optionally filtered by `owner_filter`.
    pub fn list_visible(
        store: &StateStore,
        principal: &Principal,
        owner_filter: Option<&str>,
    ) -> Result<Vec<Snippet>> {
        let _lock = FileLock::shared(&Self::snippets_lock(store))?;
        let dir = Self::snippets_dir(store);
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let owner_needle = owner_filter
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        let mut out = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let bytes = fs::read(&path)?;
            let snippet: Snippet = serde_json::from_slice(&bytes)?;
            if !Self::can_view(&snippet, principal) {
                continue;
            }
            if let Some(ref owner) = owner_needle
                && !snippet.owner.eq_ignore_ascii_case(owner)
            {
                continue;
            }
            out.push(snippet);
        }

        out.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(out)
    }

    /// Loads a single snippet by `id` if visible to `principal`.
    pub fn get_visible(store: &StateStore, principal: &Principal, id: Uuid) -> Result<Snippet> {
        let _lock = FileLock::shared(&Self::snippets_lock(store))?;
        let path = Self::snippet_path(store, id);
        if !path.exists() {
            return Err(VecoError::NotFound(format!("snippet not found: {id}")));
        }
        let snippet: Snippet = serde_json::from_slice(&fs::read(&path)?)?;
        if !Self::can_view(&snippet, principal) {
            return Err(VecoError::Forbidden(format!(
                "private snippet access denied: {id}"
            )));
        }
        Ok(snippet)
    }

    /// Creates a new snippet owned by the authenticated `principal`.
    pub fn create(
        store: &StateStore,
        principal: &Principal,
        title: String,
        description: String,
        visibility: SnippetVisibility,
        files: Vec<SnippetFile>,
    ) -> Result<Snippet> {
        let owner = principal
            .username()
            .ok_or_else(|| {
                VecoError::Unauthorized("authentication required to create snippets".into())
            })?
            .to_ascii_lowercase();
        let title = title.trim().to_string();
        if title.is_empty() {
            return Err(VecoError::InvalidInput(
                "snippet title must not be empty".into(),
            ));
        }
        let validated_files = validate_snippet_files(files)?;

        let _lock = FileLock::exclusive(&Self::snippets_lock(store))?;
        ensure_private_dir(&Self::snippets_dir(store))?;

        let now = Utc::now();
        let snippet = Snippet {
            id: Uuid::new_v4(),
            owner,
            title,
            description,
            visibility,
            files: validated_files,
            created_at: now,
            updated_at: now,
        };
        let secret = snippet.visibility == SnippetVisibility::Private;
        write_json_atomic(&Self::snippet_path(store, snippet.id), &snippet, secret)?;
        Ok(snippet)
    }

    /// Updates an existing snippet (permitted only for the owner or a global administrator).
    pub fn update(
        store: &StateStore,
        principal: &Principal,
        id: Uuid,
        title: Option<String>,
        description: Option<String>,
        visibility: Option<SnippetVisibility>,
        files: Option<Vec<SnippetFile>>,
    ) -> Result<Snippet> {
        let _lock = FileLock::exclusive(&Self::snippets_lock(store))?;
        let path = Self::snippet_path(store, id);
        if !path.exists() {
            return Err(VecoError::NotFound(format!("snippet not found: {id}")));
        }
        let mut snippet: Snippet = serde_json::from_slice(&fs::read(&path)?)?;
        if !Self::can_modify(&snippet, principal) {
            return Err(VecoError::Forbidden(format!(
                "not permitted to modify snippet: {id}"
            )));
        }

        if let Some(new_title) = title {
            let trimmed = new_title.trim().to_string();
            if trimmed.is_empty() {
                return Err(VecoError::InvalidInput(
                    "snippet title must not be empty".into(),
                ));
            }
            snippet.title = trimmed;
        }
        if let Some(new_desc) = description {
            snippet.description = new_desc;
        }
        if let Some(new_vis) = visibility {
            snippet.visibility = new_vis;
        }
        if let Some(new_files) = files {
            snippet.files = validate_snippet_files(new_files)?;
        }
        snippet.updated_at = Utc::now();

        let secret = snippet.visibility == SnippetVisibility::Private;
        write_json_atomic(&path, &snippet, secret)?;
        Ok(snippet)
    }

    /// Deletes a snippet by `id` (permitted only for the owner or a global administrator).
    pub fn delete(store: &StateStore, principal: &Principal, id: Uuid) -> Result<Snippet> {
        let _lock = FileLock::exclusive(&Self::snippets_lock(store))?;
        let path = Self::snippet_path(store, id);
        if !path.exists() {
            return Err(VecoError::NotFound(format!("snippet not found: {id}")));
        }
        let snippet: Snippet = serde_json::from_slice(&fs::read(&path)?)?;
        if !Self::can_modify(&snippet, principal) {
            return Err(VecoError::Forbidden(format!(
                "not permitted to delete snippet: {id}"
            )));
        }
        fs::remove_file(&path)?;
        Ok(snippet)
    }
}

fn validate_snippet_files(files: Vec<SnippetFile>) -> Result<Vec<SnippetFile>> {
    if files.is_empty() {
        return Err(VecoError::InvalidInput(
            "snippet must contain at least one file".into(),
        ));
    }
    let mut out = Vec::with_capacity(files.len());
    for file in files {
        let name = file.filename.trim().to_string();
        if name.is_empty() || name.starts_with('/') || name.contains("..") || name.contains('\0') {
            return Err(VecoError::InvalidInput(format!(
                "invalid snippet filename: {}",
                file.filename
            )));
        }
        out.push(SnippetFile {
            filename: name,
            language: file.language,
            content: file.content,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn user(name: &str, is_admin: bool) -> Principal {
        Principal::User {
            username: name.to_string(),
            is_admin,
            token_scopes: None,
            repo_grants: None,
        }
    }

    #[test]
    fn snippet_visibility_and_ownership_are_enforced() {
        let tmp = tempdir().unwrap();
        let store = StateStore::open(tmp.path()).unwrap();

        let alice = user("alice", false);
        let bob = user("bob", false);
        let admin = user("root", true);

        let pub_snip = SnippetStore::create(
            &store,
            &alice,
            "Public helper".into(),
            "Shared script".into(),
            SnippetVisibility::Public,
            vec![SnippetFile {
                filename: "hello.rs".into(),
                language: Some("rust".into()),
                content: "fn main() {}\n".into(),
            }],
        )
        .unwrap();

        let priv_snip = SnippetStore::create(
            &store,
            &alice,
            "Secret note".into(),
            String::new(),
            SnippetVisibility::Private,
            vec![SnippetFile {
                filename: "secret.txt".into(),
                language: None,
                content: "top secret\n".into(),
            }],
        )
        .unwrap();

        assert_eq!(
            SnippetStore::list_visible(&store, &Principal::Anonymous, None)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            SnippetStore::list_visible(&store, &bob, None)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            SnippetStore::list_visible(&store, &alice, None)
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            SnippetStore::list_visible(&store, &admin, None)
                .unwrap()
                .len(),
            2
        );

        assert!(matches!(
            SnippetStore::get_visible(&store, &bob, priv_snip.id),
            Err(VecoError::Forbidden(_))
        ));
        assert!(matches!(
            SnippetStore::update(
                &store,
                &bob,
                pub_snip.id,
                Some("Hijack".into()),
                None,
                None,
                None
            ),
            Err(VecoError::Forbidden(_))
        ));
        assert!(matches!(
            SnippetStore::delete(&store, &bob, pub_snip.id),
            Err(VecoError::Forbidden(_))
        ));

        let updated = SnippetStore::update(
            &store,
            &admin,
            priv_snip.id,
            Some("Updated by admin".into()),
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(updated.title, "Updated by admin");

        SnippetStore::delete(&store, &alice, priv_snip.id).unwrap();
        assert!(matches!(
            SnippetStore::get_visible(&store, &alice, priv_snip.id),
            Err(VecoError::NotFound(_))
        ));
    }
}
