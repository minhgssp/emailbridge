use clap::{Parser, Subcommand, ValueEnum};
use emailbridge_core::domain::types::{AppError, KillSwitchMode, StorageError};
use emailbridge_core::domain::vault::hash_passphrase;
use emailbridge_core::storage::{
    spawn_single_writer, BackupManager, DbWriteCommand, DraftUploadDiskStore, StorageReader,
    VaultData, VaultFileStore,
};
use emailbridge_core::sync::{
    AccountSyncActor, DraftApprovalEngine, GmailHttp2Config, GmailHttp2Transport, OAuthConfig,
    OAuthManager,
};
use emailbridge_server::{
    init_redacted_tracing, now_epoch_secs, serve_unix_listener, AppState,
};
use rand::RngCore;
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UnixListener;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

const DEFAULT_KEY_FILE: &str = "/etc/emailbridge/master.key";
const DEFAULT_DATA_DIR: &str = "/var/lib/emailbridge";
const DEFAULT_BACKUP_DIR: &str = "/mnt/acer_data/backups/email";
const DEFAULT_SOCKET_PATH: &str = "/run/emailbridge/http.sock";

#[derive(Parser)]
#[command(
    name = "emailbridge",
    version,
    about = "EmailBridge v4.3.0 Zero-Trust Server & Vault CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
enum TokenRotateRole {
    Interactive,
    Background,
    Both,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize master key (0400), credential_vault.enc (0600), AI_AGENT_TOKEN, and SQLite DB.
    InitVault {
        #[arg(long = "tailscale-user", required = true)]
        tailscale_user: Vec<String>,
        #[arg(long = "allowed-origin", required = true)]
        allowed_origin: String,
        #[arg(long = "key-file", env = "EMAILBRIDGE_KEY_FILE")]
        key_file: Option<PathBuf>,
        #[arg(long = "data-dir", env = "EMAILBRIDGE_DATA_DIR", default_value = DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
        #[arg(long = "ceo-passphrase")]
        ceo_passphrase: Option<String>,
        #[arg(long = "ceo-passphrase-env")]
        ceo_passphrase_env: Option<String>,
        #[arg(long = "google-client-id", env = "GOOGLE_CLIENT_ID", default_value = "")]
        google_client_id: String,
        #[arg(long = "google-client-secret", env = "GOOGLE_CLIENT_SECRET", default_value = "")]
        google_client_secret: String,
        #[arg(long = "trusted-internal")]
        trusted_internal: Vec<String>,
        #[arg(long = "force", default_value_t = false)]
        force: bool,
    },
    /// Run a streaming AES-256-GCM (EBK1) hot backup of SQLite DB + credential_vault.enc.
    Backup {
        #[arg(long = "key-file", env = "EMAILBRIDGE_KEY_FILE")]
        key_file: Option<PathBuf>,
        #[arg(long = "data-dir", env = "EMAILBRIDGE_DATA_DIR", default_value = DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
        #[arg(long = "backup-dir", env = "EMAILBRIDGE_BACKUP_DIR", default_value = DEFAULT_BACKUP_DIR)]
        backup_dir: PathBuf,
        #[arg(long = "keep", default_value_t = 14)]
        keep: usize,
    },
    /// Rotate AI interactive and/or background tokens without touching OAuth credentials or master.key.
    RotateAiTokens {
        #[arg(long = "key-file", env = "EMAILBRIDGE_KEY_FILE")]
        key_file: Option<PathBuf>,
        #[arg(long = "data-dir", env = "EMAILBRIDGE_DATA_DIR", default_value = DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
        #[arg(long = "role", value_enum, default_value_t = TokenRotateRole::Both)]
        role: TokenRotateRole,
    },
    /// Boot-reconcile approvals and serve HTTP API + embedded Preact UI over a Unix socket.
    Serve {
        #[arg(long = "socket", env = "EMAILBRIDGE_SOCKET", default_value = DEFAULT_SOCKET_PATH)]
        socket: PathBuf,
        #[arg(long = "key-file", env = "EMAILBRIDGE_KEY_FILE")]
        key_file: Option<PathBuf>,
        #[arg(long = "data-dir", env = "EMAILBRIDGE_DATA_DIR", default_value = DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
        #[arg(long = "backup-dir", env = "EMAILBRIDGE_BACKUP_DIR", default_value = DEFAULT_BACKUP_DIR)]
        backup_dir: PathBuf,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::InitVault {
            tailscale_user,
            allowed_origin,
            key_file,
            data_dir,
            ceo_passphrase,
            ceo_passphrase_env,
            google_client_id,
            google_client_secret,
            trusted_internal,
            force,
        } => {
            let key_path = key_file.unwrap_or_else(|| PathBuf::from(DEFAULT_KEY_FILE));
            cmd_init_vault(
                tailscale_user,
                allowed_origin,
                &key_path,
                &data_dir,
                ceo_passphrase,
                ceo_passphrase_env,
                google_client_id,
                google_client_secret,
                trusted_internal,
                force,
            )?;
        }
        Commands::Backup {
            key_file,
            data_dir,
            backup_dir,
            keep,
        } => {
            cmd_backup(key_file.as_deref(), &data_dir, &backup_dir, keep)?;
        }
        Commands::RotateAiTokens {
            key_file,
            data_dir,
            role,
        } => {
            cmd_rotate_ai_tokens(key_file.as_deref(), &data_dir, role)?;
        }
        Commands::Serve {
            socket,
            key_file,
            data_dir,
            backup_dir,
        } => {
            init_redacted_tracing();
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(cmd_serve(&socket, key_file.as_deref(), &data_dir, &backup_dir))?;
        }
    }
    Ok(())
}

fn resolve_passphrase(
    direct: Option<String>,
    env_var_name: Option<String>,
) -> Result<SecretString, AppError> {
    if let Some(p) = direct {
        if p.is_empty() {
            return Err(AppError::Validation(
                "--ceo-passphrase must not be empty".to_string(),
            ));
        }
        return Ok(SecretString::from(p));
    }
    if let Some(var_name) = env_var_name {
        let val = std::env::var(&var_name).map_err(|_| {
            AppError::Validation(format!(
                "environment variable '{var_name}' for --ceo-passphrase-env is not set"
            ))
        })?;
        if val.is_empty() {
            return Err(AppError::Validation(format!(
                "environment variable '{var_name}' must not be empty"
            )));
        }
        return Ok(SecretString::from(val));
    }
    if let Ok(val) = std::env::var("EMAILBRIDGE_CEO_PASSPHRASE") {
        if !val.is_empty() {
            return Ok(SecretString::from(val));
        }
    }

    eprint!("Enter CEO passphrase: ");
    let _ = io::stderr().flush();
    let mut line = String::new();
    let bytes = io::stdin().lock().read_line(&mut line).map_err(|e| {
        AppError::Validation(format!("failed to read passphrase from stdin: {e}"))
    })?;
    if bytes == 0 {
        return Err(AppError::Validation(
            "CEO passphrase required via --ceo-passphrase or --ceo-passphrase-env".to_string(),
        ));
    }
    let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
    if trimmed.is_empty() {
        return Err(AppError::Validation(
            "CEO passphrase must not be empty".to_string(),
        ));
    }
    Ok(SecretString::from(trimmed))
}

fn write_master_key_0400(path: &Path, key: &[u8; 32], force: bool) -> Result<(), AppError> {
    if path.exists() && !force {
        return Err(AppError::Conflict(format!(
            "master key already exists at {} (pass --force to overwrite)",
            path.display()
        )));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                AppError::Storage(StorageError::VaultIo(format!(
                    "create key dir {}: {e}",
                    parent.display()
                )))
            })?;
        }
    }
    if path.exists() && force {
        #[cfg(unix)]
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        fs::remove_file(path).map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!(
                "remove existing key {}: {e}",
                path.display()
            )))
        })?;
    }

    let mut file = {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o400);
        opts.open(path).map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!(
                "create key file {}: {e}",
                path.display()
            )))
        })?
    };
    file.write_all(key)
        .and_then(|_| file.sync_all())
        .map_err(|e| {
            AppError::Storage(StorageError::VaultIo(format!(
                "write key file {}: {e}",
                path.display()
            )))
        })?;
    drop(file);
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o400)).map_err(|e| {
        AppError::Storage(StorageError::VaultIo(format!(
            "chmod 0400 {}: {e}",
            path.display()
        )))
    })?;
    Ok(())
}

fn resolve_master_key_path(cli_key_file: Option<&Path>) -> PathBuf {
    if let Some(p) = cli_key_file {
        return p.to_path_buf();
    }
    if let Ok(env_p) = std::env::var("EMAILBRIDGE_KEY_FILE") {
        let trimmed = env_p.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(cred_dir) = std::env::var("CREDENTIALS_DIRECTORY") {
        let trimmed = cred_dir.trim();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(trimmed).join("vault_key");
            if candidate.exists() {
                return candidate;
            }
        }
    }
    PathBuf::from(DEFAULT_KEY_FILE)
}

fn load_master_key(cli_key_file: Option<&Path>) -> Result<[u8; 32], AppError> {
    let key_path = resolve_master_key_path(cli_key_file);
    let raw = fs::read(&key_path).map_err(|e| {
        AppError::Storage(StorageError::VaultIo(format!(
            "read master key {}: {e}",
            key_path.display()
        )))
    })?;
    if raw.len() == 32 {
        let mut key = [0u8; 32];
        key.copy_from_slice(&raw);
        return Ok(key);
    }
    if let Ok(text) = std::str::from_utf8(&raw) {
        let trimmed = text.trim();
        if trimmed.len() == 64 {
            if let Ok(decoded) = hex::decode(trimmed) {
                if decoded.len() == 32 {
                    let mut key = [0u8; 32];
                    key.copy_from_slice(&decoded);
                    return Ok(key);
                }
            }
        }
    }
    Err(AppError::Storage(StorageError::VaultIo(format!(
        "invalid master key length in {} (expected 32 raw bytes)",
        key_path.display()
    ))))
}

#[allow(clippy::too_many_arguments)]
fn cmd_init_vault(
    tailscale_users: Vec<String>,
    allowed_origin: String,
    key_path: &Path,
    data_dir: &Path,
    ceo_passphrase: Option<String>,
    ceo_passphrase_env: Option<String>,
    google_client_id: String,
    google_client_secret: String,
    trusted_internal: Vec<String>,
    force: bool,
) -> Result<(), AppError> {
    let allowlist: Vec<String> = tailscale_users
        .into_iter()
        .flat_map(|s| s.split(',').map(str::trim).map(str::to_string).collect::<Vec<_>>())
        .filter(|s| !s.is_empty())
        .collect();
    if allowlist.is_empty() {
        return Err(AppError::Validation(
            "at least one --tailscale-user is required".to_string(),
        ));
    }

    let passphrase = resolve_passphrase(ceo_passphrase, ceo_passphrase_env)?;
    let ceo_passphrase_argon2 = hash_passphrase(&passphrase)?;

    let mut master_key = [0u8; 32];
    let mut ai_int_bytes = [0u8; 32];
    let mut ai_bg_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut master_key);
    rand::rngs::OsRng.fill_bytes(&mut ai_int_bytes);
    rand::rngs::OsRng.fill_bytes(&mut ai_bg_bytes);
    let ai_interactive_token = format!("eb_ai_int_{}", hex::encode(ai_int_bytes));
    let ai_background_token = format!("eb_ai_bg_{}", hex::encode(ai_bg_bytes));
    let ai_interactive_token_sha256 =
        hex::encode(Sha256::digest(ai_interactive_token.as_bytes()));
    let ai_background_token_sha256 =
        hex::encode(Sha256::digest(ai_background_token.as_bytes()));

    write_master_key_0400(key_path, &master_key, force)?;

    fs::create_dir_all(data_dir).map_err(|e| {
        AppError::Storage(StorageError::VaultIo(format!(
            "create data dir {}: {e}",
            data_dir.display()
        )))
    })?;
    let stage_dir = data_dir.join(".backup_stage");
    BackupManager::purge_stage_dir(&stage_dir)?;

    let vault_path = data_dir.join("credential_vault.enc");
    if vault_path.exists() && !force {
        return Err(AppError::Conflict(format!(
            "vault already exists at {} (pass --force to overwrite)",
            vault_path.display()
        )));
    }

    let vault_data = VaultData {
        tailscale_allowlist: allowlist.clone(),
        allowed_origin: allowed_origin.trim().trim_end_matches('/').to_string(),
        trusted_internal_emails: trusted_internal,
        ai_agent_token_sha256: ai_background_token_sha256.clone(),
        ai_interactive_token_sha256,
        ai_background_token_sha256,
        ceo_passphrase_argon2,
        google_client_id,
        google_client_secret,
        accounts: BTreeMap::new(),
    };
    let _store = VaultFileStore::init_new(&vault_path, master_key, vault_data)?;
    master_key.fill(0);

    let db_path = data_dir.join("email_vault.db");
    let (writer, jh) = spawn_single_writer(&db_path)?;
    drop(writer);
    let _ = jh.join();

    let summary = serde_json::json!({
        "ai_agent_token": ai_background_token,
        "ai_background_token": ai_background_token,
        "ai_interactive_token": ai_interactive_token,
        "key_file": key_path.display().to_string(),
        "vault_file": vault_path.display().to_string(),
        "db_file": db_path.display().to_string(),
        "tailscale_allowlist": allowlist,
        "allowed_origin": allowed_origin
    });
    println!("{}", serde_json::to_string_pretty(&summary).unwrap());
    Ok(())
}

fn gen_prefixed_token(prefix: &str) -> (String, String) {
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let token = format!("{prefix}{}", hex::encode(raw));
    let hash = hex::encode(Sha256::digest(token.as_bytes()));
    (token, hash)
}

fn cmd_rotate_ai_tokens(
    cli_key_file: Option<&Path>,
    data_dir: &Path,
    role: TokenRotateRole,
) -> Result<(), AppError> {
    let mut master_key = load_master_key(cli_key_file)?;
    let vault_path = data_dir.join("credential_vault.enc");
    let store_res = VaultFileStore::open(&vault_path, master_key);
    master_key.fill(0);
    let store = store_res?;

    let mut out = serde_json::Map::new();
    let new_int = if matches!(role, TokenRotateRole::Interactive | TokenRotateRole::Both) {
        Some(gen_prefixed_token("eb_ai_int_"))
    } else {
        None
    };
    let new_bg = if matches!(role, TokenRotateRole::Background | TokenRotateRole::Both) {
        Some(gen_prefixed_token("eb_ai_bg_"))
    } else {
        None
    };

    store.update(|data| {
        if let Some((_, ref hash)) = new_int {
            data.ai_interactive_token_sha256 = hash.clone();
        }
        if let Some((_, ref hash)) = new_bg {
            data.ai_background_token_sha256 = hash.clone();
            data.ai_agent_token_sha256.clear();
        }
        Ok(())
    })?;

    if let Some((tok, _)) = new_int {
        out.insert("ai_interactive_token".into(), serde_json::Value::String(tok));
    }
    if let Some((tok, _)) = new_bg {
        out.insert("ai_background_token".into(), serde_json::Value::String(tok));
    }
    out.insert(
        "accounts_preserved".into(),
        serde_json::json!(store.snapshot().accounts.len()),
    );
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    Ok(())
}

fn cmd_backup(
    cli_key_file: Option<&Path>,
    data_dir: &Path,
    backup_dir: &Path,
    keep: usize,
) -> Result<(), AppError> {
    let mut master_key = load_master_key(cli_key_file)?;
    let db_path = data_dir.join("email_vault.db");
    let stage_dir = data_dir.join(".backup_stage");
    let vault_path = data_dir.join("credential_vault.enc");

    BackupManager::purge_stage_dir(&stage_dir)?;
    let res = BackupManager::run_encrypted_backup(
        &db_path,
        &stage_dir,
        &vault_path,
        backup_dir,
        &master_key,
        keep,
    );
    master_key.fill(0);
    let artifacts = res?;

    let out = serde_json::json!({
        "db_enc_path": artifacts.db_enc_path.display().to_string(),
        "vault_enc_path": artifacts.vault_enc_path.display().to_string(),
        "timestamp": artifacts.timestamp
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
    Ok(())
}

async fn cmd_serve(
    socket_path: &Path,
    cli_key_file: Option<&Path>,
    data_dir: &Path,
    backup_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut master_key = load_master_key(cli_key_file)?;
    let vault_path = data_dir.join("credential_vault.enc");
    let db_path = data_dir.join("email_vault.db");
    let stage_dir = data_dir.join(".backup_stage");

    let vault = Arc::new(VaultFileStore::open(&vault_path, master_key)?);
    master_key.fill(0);

    BackupManager::purge_stage_dir(&stage_dir)?;

    let (writer, writer_join) = spawn_single_writer(&db_path)?;
    let reader = StorageReader::new(&db_path)?;

    let persisted_ks = reader.get_kill_switch()?;
    let kill_switch_cache = Arc::new(AtomicU8::new(persisted_ks.as_u8()));

    let mut gmail_cfg = GmailHttp2Config::default();
    if let Ok(base) = std::env::var("EMAILBRIDGE_GMAIL_BASE_URL") {
        let trimmed = base.trim();
        if !trimmed.is_empty() {
            gmail_cfg.api_base_url = trimmed.to_string();
        }
    }
    if let Ok(raw_q) = std::env::var("EMAILBRIDGE_GMAIL_QUOTA_PER_MIN") {
        if let Ok(q) = raw_q.trim().parse::<u32>() {
            if q > 0 {
                gmail_cfg.quota_units_per_min = q;
            }
        }
    }
    let transport = Arc::new(GmailHttp2Transport::new(gmail_cfg)?);

    let mut oauth_cfg = OAuthConfig::default();
    if let Ok(auth_url) = std::env::var("EMAILBRIDGE_OAUTH_AUTH_URL") {
        let trimmed = auth_url.trim();
        if !trimmed.is_empty() {
            oauth_cfg.auth_url = trimmed.to_string();
        }
    }
    if let Ok(token_url) = std::env::var("EMAILBRIDGE_OAUTH_TOKEN_URL") {
        let trimmed = token_url.trim();
        if !trimmed.is_empty() {
            oauth_cfg.token_url = trimmed.to_string();
        }
    }
    if let Ok(redir) = std::env::var("EMAILBRIDGE_OAUTH_REDIRECT_URI") {
        let trimmed = redir.trim();
        if !trimmed.is_empty() {
            oauth_cfg.default_redirect_uri = trimmed.to_string();
        }
    }
    let oauth = Arc::new(OAuthManager::new(oauth_cfg, vault.clone(), writer.clone())?);

    let sync_actor = Arc::new(AccountSyncActor::new(
        transport.clone(),
        oauth.clone(),
        reader.clone(),
        writer.clone(),
        kill_switch_cache.clone(),
    ));
    let uploads_store = DraftUploadDiskStore::new(data_dir.join(".draft_uploads"))?;
    let draft_engine = Arc::new(
        DraftApprovalEngine::new(
            transport.clone(),
            oauth.clone(),
            reader.clone(),
            writer.clone(),
            vault.clone(),
            kill_switch_cache.clone(),
        )
        .with_uploads_store(uploads_store.clone()),
    );

    // BOOT_INIT: reconcile all stuck `approved_sending` records BEFORE binding HTTP socket.
    let boot_reconciled = draft_engine.reconcile_stuck_approvals(None).await?;
    tracing::info!(reconciled = boot_reconciled, "boot_reconcile_completed");

    // 5-minute reconciliation timer (`cutoff = Some(now - 600)`).
    let engine_bg = draft_engine.clone();
    let reconcile_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(300));
        interval.tick().await; // skip immediate first tick since boot_reconcile just ran
        loop {
            interval.tick().await;
            let cutoff = now_epoch_secs() - 600;
            if let Err(err) = engine_bg.reconcile_stuck_approvals(Some(cutoff)).await {
                tracing::warn!(error = %err, "periodic reconcile_stuck_approvals failed");
            }
        }
    });

    // 15-minute Single-Writer maintenance GC + WAL checkpoint + 24h orphan upload sweep timer.
    let writer_bg = writer.clone();
    let uploads_bg = uploads_store.clone();
    let gc_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(900));
        interval.tick().await;
        loop {
            interval.tick().await;
            let now = now_epoch_secs();
            if let Err(err) = writer_bg
                .call(|reply| DbWriteCommand::RunMaintenanceGc {
                    now_epoch: now,
                    reply,
                })
                .await
            {
                tracing::warn!(error = %err, "periodic maintenance gc failed");
            }
            match writer_bg
                .call(|reply| DbWriteCommand::SweepOrphanDraftUploads {
                    older_than_epoch: now - 86_400,
                    reply,
                })
                .await
            {
                Ok(relpaths) if !relpaths.is_empty() => {
                    let removed = uploads_bg.delete_staging_files(&relpaths);
                    tracing::info!(removed, "swept expired unlinked draft uploads");
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!(error = %err, "sweep orphan draft uploads failed");
                }
            }
        }
    });

    // 60-second background resume loop for backoff & checkpointed reconciles.
    let reader_resume = reader.clone();
    let sync_actor_resume = sync_actor.clone();
    let ks_resume = kill_switch_cache.clone();
    let sync_resume_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.tick().await;
        loop {
            interval.tick().await;
            if KillSwitchMode::from_u8(ks_resume.load(Ordering::Acquire)) == KillSwitchMode::FullFreeze
            {
                continue;
            }
            let now = now_epoch_secs();
            match reader_resume.list_accounts_needing_resume(now) {
                Ok(ids) => {
                    for acc_id in ids {
                        let actor = sync_actor_resume.clone();
                        tokio::spawn(async move {
                            match actor.sync_account_if_idle(&acc_id).await {
                                Ok(Some(outcome)) => {
                                    tracing::info!(account_id = %acc_id, ?outcome, "background sync_resume tick completed");
                                }
                                Ok(None) => {}
                                Err(err) => {
                                    tracing::warn!(account_id = %acc_id, error = %err, "background sync_resume failed");
                                }
                            }
                        });
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "list_accounts_needing_resume failed");
                }
            }
        }
    });

    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    if socket_path.exists() {
        fs::remove_file(socket_path)?;
    }

    let listener = UnixListener::bind(socket_path)?;
    #[cfg(unix)]
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o660))?;

    let state = Arc::new(
        AppState::new(
            reader,
            writer.clone(),
            vault,
            transport,
            oauth,
            sync_actor,
            draft_engine,
            kill_switch_cache,
            backup_dir.to_path_buf(),
        )
        .with_uploads_store(uploads_store),
    );

    tracing::info!(socket = %socket_path.display(), "emailbridge server listening");
    serve_unix_listener(listener, state, shutdown_signal()).await?;

    reconcile_task.abort();
    gc_task.abort();
    sync_resume_task.abort();
    drop(writer);
    let _ = writer_join.join();
    if socket_path.exists() {
        let _ = fs::remove_file(socket_path);
    }
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
