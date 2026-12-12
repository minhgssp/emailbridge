use crate::domain::types::{AppError, OAuthMode, StorageError};
use crate::domain::vault::{derive_csrf_key, VaultCipher};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthTokenBundle {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_at: i64,
    pub oauth_mode: OAuthMode,
}

impl fmt::Debug for OAuthTokenBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthTokenBundle")
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("oauth_mode", &self.oauth_mode)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct VaultData {
    pub tailscale_allowlist: Vec<String>,
    pub allowed_origin: String,
    pub trusted_internal_emails: Vec<String>,
    #[serde(default)]
    pub ai_agent_token_sha256: String,
    #[serde(default)]
    pub ai_interactive_token_sha256: String,
    #[serde(default)]
    pub ai_background_token_sha256: String,
    pub ceo_passphrase_argon2: String,
    pub google_client_id: String,
    pub google_client_secret: String,
    pub accounts: BTreeMap<String, OAuthTokenBundle>,
}

impl fmt::Debug for VaultData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultData")
            .field("tailscale_allowlist", &self.tailscale_allowlist)
            .field("allowed_origin", &self.allowed_origin)
            .field("trusted_internal_emails", &self.trusted_internal_emails)
            .field("ai_agent_token_sha256", &"[REDACTED]")
            .field("ai_interactive_token_sha256", &"[REDACTED]")
            .field("ai_background_token_sha256", &"[REDACTED]")
            .field("ceo_passphrase_argon2", &"[REDACTED]")
            .field("google_client_id", &self.google_client_id)
            .field("google_client_secret", &"[REDACTED]")
            .field("accounts_count", &self.accounts.len())
            .finish()
    }
}

/// Thread-safe encrypted file store for `credential_vault.enc` (`0600`, atomic temp+fsync+rename).
pub struct VaultFileStore {
    path: PathBuf,
    cipher: VaultCipher,
    data: RwLock<VaultData>,
}

impl VaultFileStore {
    /// Initializes a brand-new encrypted vault file on disk with `0600` permissions.
    pub fn init_new(
        path: &Path,
        master_key: [u8; 32],
        initial_data: VaultData,
    ) -> Result<Self, AppError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    AppError::Storage(StorageError::VaultIo(format!(
                        "create vault parent dir {}: {e}",
                        parent.display()
                    )))
                })?;
            }
        }
        let cipher = VaultCipher::new(master_key);
        let serialized = serde_json::to_vec(&initial_data).map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!("serialize vault data: {e}")))
        })?;
        let encrypted = cipher.encrypt_bytes(&serialized)?;
        atomic_write_0600(path, &encrypted)?;
        Ok(Self {
            path: path.to_path_buf(),
            cipher,
            data: RwLock::new(initial_data),
        })
    }

    /// Opens and decrypts an existing `credential_vault.enc` file from disk.
    pub fn open(path: &Path, master_key: [u8; 32]) -> Result<Self, AppError> {
        let encrypted = fs::read(path).map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!(
                "read vault file {}: {e}",
                path.display()
            )))
        })?;
        let cipher = VaultCipher::new(master_key);
        let plaintext = cipher.decrypt_bytes(&encrypted)?;
        let decoded: VaultData = serde_json::from_slice(&plaintext).map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!(
                "deserialize vault json: {e}"
            )))
        })?;
        Ok(Self {
            path: path.to_path_buf(),
            cipher,
            data: RwLock::new(decoded),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Derives the HMAC-SHA256 key used for stateless CSRF token verification.
    pub fn csrf_key(&self) -> [u8; 32] {
        derive_csrf_key(self.cipher.key_bytes())
    }

    pub fn snapshot(&self) -> VaultData {
        let guard = self.data.read().expect("vault rwlock poisoned");
        guard.clone()
    }

    /// Mutates `VaultData` and persists the updated ciphertext atomically before committing in RAM.
    pub fn update<F, R>(&self, mutator: F) -> Result<R, AppError>
    where
        F: FnOnce(&mut VaultData) -> Result<R, AppError>,
    {
        let mut guard = self.data.write().expect("vault rwlock poisoned");
        let mut candidate = guard.clone();
        let outcome = mutator(&mut candidate)?;
        let serialized = serde_json::to_vec(&candidate).map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!("serialize vault data: {e}")))
        })?;
        let encrypted = self.cipher.encrypt_bytes(&serialized)?;
        atomic_write_0600(&self.path, &encrypted)?;
        *guard = candidate;
        Ok(outcome)
    }

    pub fn upsert_account_tokens(
        &self,
        account_id: &str,
        bundle: OAuthTokenBundle,
    ) -> Result<(), AppError> {
        self.update(|data| {
            data.accounts.insert(account_id.to_string(), bundle);
            Ok(())
        })
    }

    pub fn get_account_tokens(&self, account_id: &str) -> Option<OAuthTokenBundle> {
        let guard = self.data.read().expect("vault rwlock poisoned");
        guard.accounts.get(account_id).cloned()
    }
}

pub(crate) fn atomic_write_0600(target: &Path, bytes: &[u8]) -> Result<(), AppError> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.enc");
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{}", std::process::id(), seq));

    let mut file = {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        opts.open(&tmp_path).map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!(
                "create vault temp {}: {e}",
                tmp_path.display()
            )))
        })?
    };

    if let Err(err) = write_sync_close(&mut file, &tmp_path, bytes) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(file);

    #[cfg(unix)]
    if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
        let _ = fs::remove_file(&tmp_path);
        return Err(AppError::Storage(StorageError::VaultIo(format!(
            "chmod 0600 {}: {err}",
            tmp_path.display()
        ))));
    }

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(AppError::Storage(StorageError::VaultIo(format!(
            "rename {} -> {}: {err}",
            tmp_path.display(),
            target.display()
        ))));
    }

    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

fn write_sync_close(file: &mut fs::File, path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    file.write_all(bytes).map_err(|e| {
        AppError::Storage(StorageError::VaultIo(format!(
            "write {}: {e}",
            path.display()
        )))
    })?;
    file.sync_all().map_err(|e| {
        AppError::Storage(StorageError::VaultIo(format!(
            "fsync {}: {e}",
            path.display()
        )))
    })?;
    Ok(())
}
