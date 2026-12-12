use crate::domain::types::{AppError, StorageError};
use crate::domain::vault::encrypt_stream_reader_writer;
use rusqlite::{Connection, OpenFlags};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupArtifactPaths {
    pub db_enc_path: PathBuf,
    pub vault_enc_path: PathBuf,
    pub timestamp: String,
}

struct StageFileGuard {
    path: PathBuf,
    active: bool,
}

impl StageFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for StageFileGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Encrypted streaming backup manager using a dedicated WAL read-only SQLite connection.
pub struct BackupManager;

impl BackupManager {
    /// Removes stale `*.tmp` and `*.part` files inside `stage_dir`, ensuring `0700` on Unix.
    pub fn purge_stage_dir(stage_dir: &Path) -> Result<usize, AppError> {
        fs::create_dir_all(stage_dir).map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!(
                "create stage dir {}: {e}",
                stage_dir.display()
            )))
        })?;

        #[cfg(unix)]
        fs::set_permissions(stage_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!(
                "chmod 0700 stage dir {}: {e}",
                stage_dir.display()
            )))
        })?;

        let entries = fs::read_dir(stage_dir).map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!(
                "read stage dir {}: {e}",
                stage_dir.display()
            )))
        })?;

        let mut removed = 0usize;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                AppError::Storage(StorageError::VaultIo(format!("read stage entry: {e}")))
            })?;
            let path = entry.path();
            if path.is_file() {
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if name.ends_with(".tmp") || name.ends_with(".part") {
                    fs::remove_file(&path).map_err(|e| {
                        AppError::Storage(StorageError::VaultIo(format!(
                            "remove stale stage file {}: {e}",
                            path.display()
                        )))
                    })?;
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }

    /// Creates a consistent WAL hot backup of `db_path` in `stage_dir`, encrypts it via
    /// 64 KiB AEAD STREAM (`EBK1`) into `backup_dir`, copies `vault_path`, and prunes older sets.
    pub fn run_encrypted_backup(
        db_path: &Path,
        stage_dir: &Path,
        vault_path: &Path,
        backup_dir: &Path,
        master_key: &[u8; 32],
        keep_count: usize,
    ) -> Result<BackupArtifactPaths, AppError> {
        Self::purge_stage_dir(stage_dir)?;
        fs::create_dir_all(backup_dir).map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!(
                "create backup dir {}: {e}",
                backup_dir.display()
            )))
        })?;

        let ts = unique_timestamp();
        let stage_tmp_path = stage_dir.join(format!("stage_{ts}.db.tmp"));
        create_empty_0600(&stage_tmp_path)?;
        let _stage_guard = StageFileGuard::new(stage_tmp_path.clone());

        // 1. Hot-backup SQLite DB using a dedicated read-only WAL connection.
        {
            let src_conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(|e| {
                    AppError::Storage(StorageError::Sqlite(format!(
                        "open db for backup {}: {e}",
                        db_path.display()
                    )))
                })?;
            src_conn
                .busy_timeout(Duration::from_millis(5000))
                .map_err(|e| {
                    AppError::Storage(StorageError::Sqlite(format!("set busy_timeout: {e}")))
                })?;

            let mut dst_conn = Connection::open(&stage_tmp_path).map_err(|e| {
                AppError::Storage(StorageError::Sqlite(format!(
                    "open stage db {}: {e}",
                    stage_tmp_path.display()
                )))
            })?;
            let backup = rusqlite::backup::Backup::new(&src_conn, &mut dst_conn).map_err(|e| {
                AppError::Storage(StorageError::Sqlite(format!("init sqlite backup: {e}")))
            })?;
            backup
                .run_to_completion(1000, Duration::from_millis(5), None)
                .map_err(|e| {
                    AppError::Storage(StorageError::Sqlite(format!("run sqlite backup: {e}")))
                })?;
        }

        // Ensure stage temp file stays 0600 before streaming.
        #[cfg(unix)]
        fs::set_permissions(&stage_tmp_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!(
                "chmod 0600 stage file {}: {e}",
                stage_tmp_path.display()
            )))
        })?;

        // 2. Stream-encrypt staged DB (`<= 4 MiB` RAM) to `.db.enc.part` -> fsync -> rename `.db.enc`.
        let db_part_path = backup_dir.join(format!("email_vault_{ts}.db.enc.part"));
        let db_enc_path = backup_dir.join(format!("email_vault_{ts}.db.enc"));
        let mut db_part_guard = StageFileGuard::new(db_part_path.clone());

        {
            let stage_file = File::open(&stage_tmp_path).map_err(|e| {
                AppError::Storage(StorageError::VaultIo(format!(
                    "open stage db {}: {e}",
                    stage_tmp_path.display()
                )))
            })?;
            let mut reader = BufReader::with_capacity(64 * 1024, stage_file);
            let out_file = create_empty_0600(&db_part_path)?;
            let mut writer = BufWriter::with_capacity(64 * 1024, out_file);
            encrypt_stream_reader_writer(master_key, &mut reader, &mut writer)?;
            let out_file = writer.into_inner().map_err(|e| {
                AppError::Storage(StorageError::VaultIo(format!(
                    "flush encrypted backup buffer: {e}"
                )))
            })?;
            out_file.sync_all().map_err(|e| {
                AppError::Storage(StorageError::VaultIo(format!(
                    "fsync encrypted backup {}: {e}",
                    db_part_path.display()
                )))
            })?;
        }

        #[cfg(unix)]
        fs::set_permissions(&db_part_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!(
                "chmod 0600 {}: {e}",
                db_part_path.display()
            )))
        })?;
        fs::rename(&db_part_path, &db_enc_path).map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!(
                "rename {} -> {}: {e}",
                db_part_path.display(),
                db_enc_path.display()
            )))
        })?;
        db_part_guard.disarm();

        // Remove staged plaintext DB immediately after encrypted backup lands.
        drop(_stage_guard);

        // 3. Atomically copy already-encrypted `credential_vault.enc` (`0600`).
        let vault_part_path = backup_dir.join(format!("credential_vault_{ts}.enc.part"));
        let vault_enc_path = backup_dir.join(format!("credential_vault_{ts}.enc"));
        let mut vault_part_guard = StageFileGuard::new(vault_part_path.clone());
        {
            let mut src_vault = File::open(vault_path).map_err(|e| {
                AppError::Storage(StorageError::VaultIo(format!(
                    "open vault {}: {e}",
                    vault_path.display()
                )))
            })?;
            let mut dst_vault = create_empty_0600(&vault_part_path)?;
            std::io::copy(&mut src_vault, &mut dst_vault).map_err(|e| {
                AppError::Storage(StorageError::VaultIo(format!(
                    "copy vault to {}: {e}",
                    vault_part_path.display()
                )))
            })?;
            dst_vault.flush().and_then(|_| dst_vault.sync_all()).map_err(|e| {
                AppError::Storage(StorageError::VaultIo(format!(
                    "fsync vault copy {}: {e}",
                    vault_part_path.display()
                )))
            })?;
        }
        #[cfg(unix)]
        fs::set_permissions(&vault_part_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!(
                "chmod 0600 {}: {e}",
                vault_part_path.display()
            )))
        })?;
        fs::rename(&vault_part_path, &vault_enc_path).map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!(
                "rename {} -> {}: {e}",
                vault_part_path.display(),
                vault_enc_path.display()
            )))
        })?;
        vault_part_guard.disarm();

        // 4. Prune older encrypted backups beyond `keep_count`.
        if keep_count > 0 {
            prune_old_files(backup_dir, "email_vault_", ".db.enc", keep_count)?;
            prune_old_files(backup_dir, "credential_vault_", ".enc", keep_count)?;
        }

        Ok(BackupArtifactPaths {
            db_enc_path,
            vault_enc_path,
            timestamp: ts,
        })
    }
}

fn unique_timestamp() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format!("{:013}_{:09}", dur.as_secs(), dur.subsec_nanos())
}

fn create_empty_0600(path: &Path) -> Result<File, AppError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    opts.open(path).map_err(|e| {
        AppError::Storage(StorageError::VaultIo(format!(
            "create file {}: {e}",
            path.display()
        )))
    })
}

fn prune_old_files(
    dir: &Path,
    prefix: &str,
    suffix: &str,
    keep_count: usize,
) -> Result<(), AppError> {
    let mut matches: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!(
                "read backup dir {}: {e}",
                dir.display()
            )))
        })?
        .filter_map(|res| res.ok().map(|e| e.path()))
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|name| name.starts_with(prefix) && name.ends_with(suffix))
                    .unwrap_or(false)
        })
        .collect();

    matches.sort();
    if matches.len() > keep_count {
        let remove_count = matches.len() - keep_count;
        for old in matches.into_iter().take(remove_count) {
            fs::remove_file(&old).map_err(|e| {
                AppError::Storage(StorageError::VaultIo(format!(
                    "prune old backup {}: {e}",
                    old.display()
                )))
            })?;
        }
    }
    Ok(())
}
