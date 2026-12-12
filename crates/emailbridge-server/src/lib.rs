pub mod http;

use axum::Router;
use emailbridge_core::domain::types::KillSwitchMode;
use emailbridge_core::storage::{
    DbWriterHandle, DraftUploadDiskStore, StorageReader, VaultFileStore,
};
use emailbridge_core::sync::{
    AccountSyncActor, DraftApprovalEngine, MailTransport, OAuthManager, SendPolicyEngine,
};
use http::auth_mw::{LoginFailureLimiter, SlidingWindowLimiter};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use hyper_util::service::TowerToHyperService;
use regex::Regex;
use std::future::Future;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::UnixListener;
use tokio::sync::Semaphore;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::EnvFilter;

pub const AI_DRAFTS_PER_HOUR_LIMIT: usize = 20;
pub const AI_UPLOADS_PER_HOUR_LIMIT: usize = 30;
pub const AI_PATCHES_PER_HOUR_LIMIT: usize = 60;
pub const AI_DOWNLOADS_PER_HOUR_LIMIT: usize = 20;
pub const AI_DRAFTS_WINDOW_SECS: i64 = 3600;
const ARGON2_CONCURRENCY: usize = 2;

static FORBIDDEN_LOG_KV_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(authorization|cookie|set-cookie|x-csrf-token|passphrase|code|verifier|token|body_text|body_html|ceo_feedback_note)\b(\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;]+)"#,
    )
    .expect("valid log redaction kv regex")
});
static FORBIDDEN_BEARER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*").expect("valid bearer log regex")
});

/// Redacts sensitive headers and fields (`Authorization`, `Cookie`, `Set-Cookie`,
/// `X-CSRF-Token`, `passphrase`, `code`, `verifier`, `token`, `body_text`) from log output.
pub fn redact_log_text(raw: &str) -> String {
    let step1 = FORBIDDEN_BEARER_RE.replace_all(raw, "Bearer [REDACTED]");
    let step2 = FORBIDDEN_LOG_KV_RE.replace_all(&step1, "$1$2[REDACTED]");
    step2.into_owned()
}

#[derive(Clone, Default)]
pub struct RedactingStderrMakeWriter;

pub struct RedactingStderrWriter {
    buf: Vec<u8>,
}

impl<'a> MakeWriter<'a> for RedactingStderrMakeWriter {
    type Writer = RedactingStderrWriter;

    fn make_writer(&'a self) -> Self::Writer {
        RedactingStderrWriter { buf: Vec::new() }
    }
}

impl Write for RedactingStderrWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let raw = String::from_utf8_lossy(&self.buf);
        let scrubbed = redact_log_text(&raw);
        let mut stderr = io::stderr().lock();
        stderr.write_all(scrubbed.as_bytes())?;
        stderr.flush()?;
        self.buf.clear();
        Ok(())
    }
}

impl Drop for RedactingStderrWriter {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

pub fn init_redacted_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(RedactingStderrMakeWriter)
        .with_target(false)
        .try_init();
}

/// Zeroize-on-drop wrapper for the RAM-derived HMAC-SHA256 CSRF key.
pub struct CsrfKey([u8; 32]);

impl CsrfKey {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for CsrfKey {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&mut self.0);
    }
}

pub struct AppState {
    pub reader: StorageReader,
    pub writer: DbWriterHandle,
    pub vault: Arc<VaultFileStore>,
    pub transport: Arc<dyn MailTransport>,
    pub oauth: Arc<OAuthManager>,
    pub sync_actor: Arc<AccountSyncActor>,
    pub draft_engine: Arc<DraftApprovalEngine>,
    pub send_policy_engine: Arc<SendPolicyEngine>,
    pub kill_switch_cache: Arc<AtomicU8>,
    pub csrf_hmac_key: CsrfKey,
    pub argon2_semaphore: Arc<Semaphore>,
    pub login_limiter: Arc<LoginFailureLimiter>,
    pub bearer_limiter: Arc<LoginFailureLimiter>,
    pub ai_draft_limiter: Arc<SlidingWindowLimiter>,
    pub ai_upload_limiter: Arc<SlidingWindowLimiter>,
    pub ai_patch_limiter: Arc<SlidingWindowLimiter>,
    pub ai_download_limiter: Arc<SlidingWindowLimiter>,
    pub uploads_store: DraftUploadDiskStore,
    pub backup_dir: PathBuf,
    pub clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl AppState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        reader: StorageReader,
        writer: DbWriterHandle,
        vault: Arc<VaultFileStore>,
        transport: Arc<dyn MailTransport>,
        oauth: Arc<OAuthManager>,
        sync_actor: Arc<AccountSyncActor>,
        draft_engine: Arc<DraftApprovalEngine>,
        kill_switch_cache: Arc<AtomicU8>,
        backup_dir: PathBuf,
    ) -> Self {
        Self::with_clock(
            reader,
            writer,
            vault,
            transport,
            oauth,
            sync_actor,
            draft_engine,
            kill_switch_cache,
            backup_dir,
            Arc::new(now_epoch_secs),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_clock(
        reader: StorageReader,
        writer: DbWriterHandle,
        vault: Arc<VaultFileStore>,
        transport: Arc<dyn MailTransport>,
        oauth: Arc<OAuthManager>,
        sync_actor: Arc<AccountSyncActor>,
        draft_engine: Arc<DraftApprovalEngine>,
        kill_switch_cache: Arc<AtomicU8>,
        backup_dir: PathBuf,
        clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Self {
        let csrf_hmac_key = CsrfKey::new(vault.csrf_key());
        let default_uploads_dir = backup_dir.join(".draft_uploads");
        let uploads_store = DraftUploadDiskStore::new(default_uploads_dir)
            .expect("create default draft uploads dir");
        let send_policy_engine = Arc::new(SendPolicyEngine::with_clock(
            reader.clone(),
            writer.clone(),
            draft_engine.clone(),
            kill_switch_cache.clone(),
            clock.clone(),
        ));
        Self {
            reader,
            writer,
            vault,
            transport,
            oauth,
            sync_actor,
            draft_engine,
            send_policy_engine,
            kill_switch_cache,
            csrf_hmac_key,
            argon2_semaphore: Arc::new(Semaphore::new(ARGON2_CONCURRENCY)),
            login_limiter: Arc::new(LoginFailureLimiter::new()),
            bearer_limiter: Arc::new(LoginFailureLimiter::new()),
            ai_draft_limiter: Arc::new(SlidingWindowLimiter::new(
                AI_DRAFTS_PER_HOUR_LIMIT,
                AI_DRAFTS_WINDOW_SECS,
            )),
            ai_upload_limiter: Arc::new(SlidingWindowLimiter::new(
                AI_UPLOADS_PER_HOUR_LIMIT,
                AI_DRAFTS_WINDOW_SECS,
            )),
            ai_patch_limiter: Arc::new(SlidingWindowLimiter::new(
                AI_PATCHES_PER_HOUR_LIMIT,
                AI_DRAFTS_WINDOW_SECS,
            )),
            ai_download_limiter: Arc::new(SlidingWindowLimiter::new(
                AI_DOWNLOADS_PER_HOUR_LIMIT,
                AI_DRAFTS_WINDOW_SECS,
            )),
            uploads_store,
            backup_dir,
            clock,
        }
    }

    pub fn with_uploads_store(mut self, store: DraftUploadDiskStore) -> Self {
        self.uploads_store = store;
        self
    }

    pub fn kill_switch(&self) -> KillSwitchMode {
        KillSwitchMode::from_u8(self.kill_switch_cache.load(Ordering::Acquire))
    }
}

pub fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn build_router(state: Arc<AppState>) -> Router {
    http::router::build_router(state)
}

/// Serves the Axum router over a bound Unix domain socket until `shutdown` resolves.
pub async fn serve_unix_listener<F>(
    listener: UnixListener,
    state: Arc<AppState>,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let app = build_router(state);
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _addr)) => {
                        let svc = TowerToHyperService::new(app.clone());
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let builder = AutoConnBuilder::new(TokioExecutor::new());
                            if let Err(err) = builder.serve_connection_with_upgrades(io, svc).await {
                                tracing::debug!(error = %err, "unix http connection closed");
                            }
                        });
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "unix listener accept error");
                    }
                }
            }
        }
    }
    Ok(())
}
