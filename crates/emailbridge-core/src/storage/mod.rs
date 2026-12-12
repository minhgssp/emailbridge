pub mod backup;
pub mod db_reader;
pub mod db_writer;
pub mod migrations;
pub mod vault_store;

pub use backup::{BackupArtifactPaths, BackupManager};
pub use db_reader::{AuthSessionRecord, StorageReader};
pub use db_writer::{spawn_single_writer, DbWriteCommand, DbWriterHandle};
pub use migrations::run_migrations;
pub use vault_store::{OAuthTokenBundle, VaultData, VaultFileStore};

use std::time::{SystemTime, UNIX_EPOCH};

/// Returns the current UNIX epoch timestamp in seconds.
pub(crate) fn current_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
