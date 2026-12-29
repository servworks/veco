//! Pure-Rust `.tar.gz` and `.zip` repository archive generation with ref pre-validation.

use std::io::{Cursor, Write};
use std::path::Path;

use flate2::Compression;
use flate2::write::GzEncoder;
use gix::bstr::ByteSlice;
use gix::object::tree::EntryKind;
use zip::write::SimpleFileOptions;

use crate::error::{Result, VecoError};
use crate::git::read::{open_gix, resolve_commit_oid};

/// Default maximum total uncompressed bytes permitted in a generated archive (256 MiB).
pub const DEFAULT_MAX_ARCHIVE_UNCOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;

/// Default maximum number of entries permitted in a generated archive.
pub const DEFAULT_MAX_ARCHIVE_ENTRIES: usize = 50_000;

/// Supported archive formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormat {
    /// Gzip-compressed POSIX tar archive (`.tar.gz`).
    TarGz,
    /// Deflate-compressed ZIP archive (`.zip`).
    Zip,
}

impl ArchiveFormat {
    /// Parses a format string (`tar.gz`, `tgz`, `zip`).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tar.gz" | "tgz" | "targz" => Ok(Self::TarGz),
            "zip" => Ok(Self::Zip),
            other => Err(VecoError::InvalidInput(format!(
                "unsupported archive format: {other}"
            ))),
        }
    }

    /// Returns the HTTP `Content-Type` header for this format.
    pub fn content_type(&self) -> &'static str {
        match self {
            Self::TarGz => "application/gzip",
            Self::Zip => "application/zip",
        }
    }

    /// Returns the file extension for this format.
    pub fn extension(&self) -> &'static str {
        match self {
            Self::TarGz => "tar.gz",
            Self::Zip => "zip",
        }
    }
}

/// Pre-validates that `rev` resolves to an existing commit before streaming archive bytes.
pub fn validate_archive_ref(bare_dir: &Path, rev: Option<&str>) -> Result<String> {
    let repo = open_gix(bare_dir)?;
    let oid = resolve_commit_oid(&repo, rev)?
        .ok_or_else(|| VecoError::NotFound("cannot archive empty repository".to_string()))?;
    Ok(oid.to_string())
}

/// Builds a `.tar.gz` or `.zip` archive in memory from `gix` tree objects using default size and entry limits.
pub fn build_archive_bytes(
    bare_dir: &Path,
    rev: Option<&str>,
    prefix: &str,
    format: ArchiveFormat,
) -> Result<Vec<u8>> {
    build_archive_bytes_with_limits(
        bare_dir,
        rev,
        prefix,
        format,
        DEFAULT_MAX_ARCHIVE_UNCOMPRESSED_BYTES,
        DEFAULT_MAX_ARCHIVE_ENTRIES,
    )
}

/// Builds a `.tar.gz` or `.zip` archive in memory while enforcing hard uncompressed byte and entry caps.
pub fn build_archive_bytes_with_limits(
    bare_dir: &Path,
    rev: Option<&str>,
    prefix: &str,
    format: ArchiveFormat,
    max_uncompressed_bytes: u64,
    max_entries: usize,
) -> Result<Vec<u8>> {
    let repo = open_gix(bare_dir)?;
    let oid = resolve_commit_oid(&repo, rev)?
        .ok_or_else(|| VecoError::NotFound("cannot archive empty repository".to_string()))?;
    let commit = repo
        .find_commit(oid)
        .map_err(|e| VecoError::Git(e.to_string()))?;
    let root_tree = commit.tree().map_err(|e| VecoError::Git(e.to_string()))?;

    let mut files = Vec::new();
    let mut total_bytes: u64 = 0;
    collect_archive_files(
        &repo,
        &root_tree,
        prefix.trim_matches('/'),
        &mut files,
        &mut total_bytes,
        max_uncompressed_bytes,
        max_entries,
    )?;

    match format {
        ArchiveFormat::TarGz => {
            let mut buf = Vec::new();
            {
                let encoder = GzEncoder::new(&mut buf, Compression::default());
                let mut builder = tar::Builder::new(encoder);
                for item in files {
                    let mut header = tar::Header::new_gnu();
                    header.set_size(item.data.len() as u64);
                    header.set_mode(item.unix_mode);
                    header.set_entry_type(if item.is_symlink {
                        tar::EntryType::Symlink
                    } else {
                        tar::EntryType::Regular
                    });
                    if item.is_symlink {
                        let target = String::from_utf8_lossy(&item.data).into_owned();
                        header.set_size(0);
                        builder.append_link(&mut header, &item.path, target)?;
                    } else {
                        header.set_cksum();
                        builder.append_data(&mut header, &item.path, item.data.as_slice())?;
                    }
                }
                let encoder = builder.into_inner()?;
                encoder.finish()?;
            }
            Ok(buf)
        }
        ArchiveFormat::Zip => {
            let cursor = Cursor::new(Vec::new());
            let mut zw = zip::ZipWriter::new(cursor);
            for item in files {
                let opts = SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated)
                    .unix_permissions(item.unix_mode);
                zw.start_file(&item.path, opts)
                    .map_err(|e| VecoError::Internal(format!("zip write error: {e}")))?;
                zw.write_all(&item.data)?;
            }
            let finished = zw
                .finish()
                .map_err(|e| VecoError::Internal(format!("zip finish error: {e}")))?;
            Ok(finished.into_inner())
        }
    }
}

struct ArchiveEntry {
    path: String,
    unix_mode: u32,
    is_symlink: bool,
    data: Vec<u8>,
}

fn collect_archive_files(
    repo: &gix::Repository,
    tree: &gix::Tree<'_>,
    prefix: &str,
    out: &mut Vec<ArchiveEntry>,
    total_bytes: &mut u64,
    max_uncompressed_bytes: u64,
    max_entries: usize,
) -> Result<()> {
    for item in tree.iter() {
        let entry = item.map_err(|e| VecoError::Git(e.to_string()))?;
        let name = entry.filename().to_str_lossy();
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || name.contains('\0')
        {
            return Err(VecoError::InvalidInput(format!(
                "archive contains unsafe tree entry name: {name:?}"
            )));
        }
        let full = if prefix.is_empty() {
            name.into_owned()
        } else {
            format!("{prefix}/{name}")
        };
        match entry.mode().kind() {
            EntryKind::Tree => {
                let sub = repo
                    .find_tree(entry.oid())
                    .map_err(|e| VecoError::Git(e.to_string()))?;
                collect_archive_files(
                    repo,
                    &sub,
                    &full,
                    out,
                    total_bytes,
                    max_uncompressed_bytes,
                    max_entries,
                )?;
            }
            EntryKind::Blob | EntryKind::BlobExecutable | EntryKind::Link => {
                if out.len() >= max_entries {
                    return Err(VecoError::InvalidInput(format!(
                        "archive exceeds maximum entry limit of {max_entries}"
                    )));
                }
                let header = repo
                    .find_header(entry.oid())
                    .map_err(|e| VecoError::Git(e.to_string()))?;
                let next_total = total_bytes.saturating_add(header.size());
                if next_total > max_uncompressed_bytes {
                    return Err(VecoError::InvalidInput(format!(
                        "archive exceeds maximum uncompressed size limit of {max_uncompressed_bytes} bytes"
                    )));
                }
                let data = repo
                    .find_blob(entry.oid())
                    .map_err(|e| VecoError::Git(e.to_string()))?
                    .data
                    .clone();
                let actual_total = total_bytes.saturating_add(data.len() as u64);
                if actual_total > max_uncompressed_bytes {
                    return Err(VecoError::InvalidInput(format!(
                        "archive exceeds maximum uncompressed size limit of {max_uncompressed_bytes} bytes"
                    )));
                }
                *total_bytes = actual_total;
                let (unix_mode, is_symlink) = match entry.mode().kind() {
                    EntryKind::BlobExecutable => (0o755, false),
                    EntryKind::Link => (0o777, true),
                    _ => (0o644, false),
                };
                out.push(ArchiveEntry {
                    path: full,
                    unix_mode,
                    is_symlink,
                    data,
                });
            }
            EntryKind::Commit => {}
        }
    }
    Ok(())
}
