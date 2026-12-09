//! Atomic filesystem storage, locking primitives, and persistent state models.

pub mod import;
pub mod state;

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use fs2::FileExt;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tempfile::NamedTempFile;

use crate::error::Result;

pub use state::*;

/// Advisory file lock guard backed by `fs2`.
pub struct FileLock {
    file: File,
}

impl FileLock {
    /// Acquires an exclusive advisory lock on `path`.
    pub fn exclusive(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)?;
        file.lock_exclusive()?;
        Ok(Self { file })
    }

    /// Acquires a shared advisory lock on `path`.
    pub fn shared(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)?;
        file.lock_shared()?;
        Ok(Self { file })
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

/// Atomically writes raw bytes to `path` via temp file, fsync, and rename.
pub fn write_atomic(path: &Path, bytes: &[u8], secret: bool) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;

    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }

    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

/// Atomically serializes `value` as pretty JSON to `path`.
pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T, secret: bool) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    write_atomic(path, &bytes, secret)
}

/// Reads and deserializes JSON from `path`, returning `T::default()` if the file is absent.
pub fn read_json_or_default<T: DeserializeOwned + Default>(path: &Path) -> Result<T> {
    if !path.exists() {
        return Ok(T::default());
    }
    let bytes = fs::read(path)?;
    if bytes.is_empty() {
        return Ok(T::default());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

/// Appends a single JSON line atomically under a lock file.
pub fn append_jsonl<T: Serialize>(path: &Path, lock_path: &Path, value: &T) -> Result<()> {
    let _lock = FileLock::exclusive(lock_path)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut line = serde_json::to_string(value)?;
    line.push('\n');
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(line.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

/// Ensures `dir` exists with mode `0750` on Unix.
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o750));
    }
    Ok(())
}

/// Joins a lock filename inside `<state_dir>/.locks/`.
pub(crate) fn lock_file(state_dir: &Path, name: &str) -> PathBuf {
    state_dir.join(".locks").join(format!("{name}.lock"))
}
