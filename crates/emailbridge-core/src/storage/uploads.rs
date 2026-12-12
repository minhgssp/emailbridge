use crate::domain::types::{AppError, StorageError};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

pub const MAX_UPLOAD_FILES_PER_DRAFT: usize = 5;
pub const MAX_UPLOAD_BYTES_PER_DRAFT: usize = 10 * 1024 * 1024;
pub const MAX_TOTAL_UPLOAD_DISK_BYTES: u64 = 100 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct SavedUploadArtifact {
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub storage_relpath: String,
}

#[derive(Debug, Clone)]
pub struct DraftUploadDiskStore {
    base_dir: PathBuf,
}

impl DraftUploadDiskStore {
    pub fn new(base_dir: PathBuf) -> Result<Self, AppError> {
        fs::create_dir_all(&base_dir).map_err(|e| {
            AppError::Storage(StorageError::Sqlite(format!(
                "create draft uploads dir {}: {e}",
                base_dir.display()
            )))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&base_dir, fs::Permissions::from_mode(0o700));
        }
        Ok(Self { base_dir })
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    pub fn current_disk_usage(&self) -> Result<u64, AppError> {
        let mut total = 0u64;
        let entries = fs::read_dir(&self.base_dir).map_err(|e| {
            AppError::Storage(StorageError::Sqlite(format!(
                "read draft uploads dir {}: {e}",
                self.base_dir.display()
            )))
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| {
                AppError::Storage(StorageError::Sqlite(format!(
                    "read draft upload entry: {e}"
                )))
            })?;
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    total = total.saturating_add(meta.len());
                }
            }
        }
        Ok(total)
    }

    /// Validates limits (`<= 10 MiB` per file, `<= 100 MiB` staging total), atomically writes
    /// the staging blob (`temp + sync_all + rename`), and returns metadata + relative path.
    pub fn write_staging_file(
        &self,
        upload_id: &str,
        raw_filename: &str,
        mime_type: &str,
        bytes: &[u8],
    ) -> Result<SavedUploadArtifact, AppError> {
        if bytes.is_empty() {
            return Err(AppError::Validation(
                "attachment upload cannot be empty".to_string(),
            ));
        }
        if bytes.len() > MAX_UPLOAD_BYTES_PER_DRAFT {
            return Err(AppError::Validation(format!(
                "attachment {} bytes exceeds per-draft cap {} bytes",
                bytes.len(),
                MAX_UPLOAD_BYTES_PER_DRAFT
            )));
        }

        let used = self.current_disk_usage()?;
        if used.saturating_add(bytes.len() as u64) > MAX_TOTAL_UPLOAD_DISK_BYTES {
            return Err(AppError::Validation(format!(
                "staging storage limit {} bytes exceeded (current={used})",
                MAX_TOTAL_UPLOAD_DISK_BYTES
            )));
        }

        let safe_name = sanitize_upload_filename(raw_filename);
        let safe_id: String = upload_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if safe_id.is_empty() {
            return Err(AppError::Validation("invalid upload_id".to_string()));
        }

        let storage_relpath = format!("{safe_id}_{safe_name}");
        let final_path = self.resolve_relpath(&storage_relpath)?;
        let temp_path = self.base_dir.join(format!(".tmp_{safe_id}.part"));

        let sha256 = hex::encode(Sha256::digest(bytes));
        {
            let mut f = File::create(&temp_path).map_err(|e| {
                AppError::Storage(StorageError::Sqlite(format!(
                    "create staging temp {}: {e}",
                    temp_path.display()
                )))
            })?;
            f.write_all(bytes).map_err(|e| {
                AppError::Storage(StorageError::Sqlite(format!("write staging bytes: {e}")))
            })?;
            f.sync_all().map_err(|e| {
                AppError::Storage(StorageError::Sqlite(format!("fsync staging bytes: {e}")))
            })?;
        }

        fs::rename(&temp_path, &final_path).map_err(|e| {
            let _ = fs::remove_file(&temp_path);
            AppError::Storage(StorageError::Sqlite(format!(
                "rename staging file {}: {e}",
                final_path.display()
            )))
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&final_path, fs::Permissions::from_mode(0o600));
        }

        Ok(SavedUploadArtifact {
            filename: safe_name,
            mime_type: sanitize_mime_type(mime_type),
            size_bytes: bytes.len() as i64,
            sha256,
            storage_relpath,
        })
    }

    pub fn read_staging_file(&self, storage_relpath: &str) -> Result<Vec<u8>, AppError> {
        let target = self.resolve_relpath(storage_relpath)?;
        fs::read(&target).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                AppError::Storage(StorageError::NotFound(format!(
                    "staging upload {storage_relpath}"
                )))
            } else {
                AppError::Storage(StorageError::Sqlite(format!(
                    "read staging upload {storage_relpath}: {e}"
                )))
            }
        })
    }

    pub fn delete_staging_files(&self, relpaths: &[String]) -> usize {
        let mut deleted = 0usize;
        for rel in relpaths {
            if let Ok(path) = self.resolve_relpath(rel) {
                if fs::remove_file(path).is_ok() {
                    deleted += 1;
                }
            }
        }
        deleted
    }

    fn resolve_relpath(&self, storage_relpath: &str) -> Result<PathBuf, AppError> {
        let rel = Path::new(storage_relpath);
        let mut comps = rel.components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(seg)), None) if !seg.is_empty() => Ok(self.base_dir.join(seg)),
            _ => Err(AppError::Validation(format!(
                "invalid staging storage_relpath: {storage_relpath}"
            ))),
        }
    }
}

pub fn sanitize_upload_filename(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("attachment.bin")
        .trim();
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('.').trim();
    if trimmed.is_empty() {
        "attachment.bin".to_string()
    } else if trimmed.len() > 120 {
        trimmed[trimmed.len() - 120..].to_string()
    } else {
        trimmed.to_string()
    }
}

fn sanitize_mime_type(raw: &str) -> String {
    let trimmed = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if trimmed.contains('/') && !trimmed.contains('\r') && !trimmed.contains('\n') {
        trimmed
    } else {
        "application/octet-stream".to_string()
    }
}
