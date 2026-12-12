use crate::http::auth_mw::{
    auth_and_csrf_middleware, build_session_cookie, extract_client_ip, extract_tailscale_user,
    is_tailscale_user_allowed, sha256_hex, AuthContext, SESSION_TTL_SECS,
};
use crate::http::csrf::{compute_session_csrf, verify_login_origin_headers};
use crate::http::embed_assets::{serve_index, serve_static_fallback};
use crate::http::HttpAppError;
use crate::AppState;
use axum::body::Body;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use emailbridge_core::domain::mime_text::{has_external_recipient, validate_draft_headers};
use emailbridge_core::domain::scrubber::SecretScrubber;
use emailbridge_core::domain::types::{
    AppError, ApproveSendReq, AuthLoginReq, AuthSessionRes, BatchDismissReq, BatchTriageReq,
    CreateDraftReq, DraftPayload, DraftStatus, FieldKey, KillSwitchMode, KillSwitchReq, LabelOpReq,
    LabelType, NewDraftApproval, NewPendingOp, OAuthCompleteReq, OAuthMode, OAuthStartReq,
    PatchAiNoteReq, PatchDraftReq, PendingOpKind, SecDigestRes, StorageError, SyncStatus,
    SyncTriggerRes, ThreadListQuery, TransportError, VaultStatsRes,
};
use emailbridge_core::domain::vault::verify_passphrase;
use emailbridge_core::storage::DbWriteCommand;
use emailbridge_core::sync::SyncOutcome;
use rand::RngCore;
use serde::Deserialize;
use std::path::Path as FsPath;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

const MAX_BATCH_TRIAGE_ITEMS: usize = 200;
const STATS_REFRESH_COOLDOWN_SECS: i64 = 60;
const STATS_REFRESH_CONCURRENCY: usize = 4;
const STATS_REFRESH_TIMEOUT_SECS: u64 = 15;

#[derive(Debug, Deserialize)]
struct DraftListQuery {
    status: Option<DraftStatus>,
    account_id: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct SecDigestQuery {
    max_lines: Option<usize>,
}

async fn run_blocking<T, F>(f: F) -> Result<T, AppError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, AppError> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("blocking task panic: {e}"))))?
}

#[derive(Debug, Deserialize)]
struct FlexibleKillSwitchReq {
    mode: String,
}

impl FlexibleKillSwitchReq {
    fn parse_mode(&self) -> Result<KillSwitchMode, AppError> {
        match self.mode.trim().to_ascii_lowercase().as_str() {
            "normal" => Ok(KillSwitchMode::Normal),
            "read_only" => Ok(KillSwitchMode::ReadOnly),
            "full_freeze" => Ok(KillSwitchMode::FullFreeze),
            other => Err(AppError::Validation(format!(
                "invalid kill_switch_mode: {other}"
            ))),
        }
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/health", get(health_handler))
        .route(
            "/api/v1/auth/session",
            get(get_session_handler)
                .post(post_session_handler)
                .delete(delete_session_handler),
        )
        .route("/api/v1/ops/kill-switch", post(set_kill_switch_handler))
        .route("/api/v1/ops/sec-digest", get(sec_digest_handler))
        .route("/api/v1/ops/stats", get(vault_stats_handler))
        .route("/api/v1/ops/stats/refresh", post(refresh_vault_stats_handler))
        .route("/api/v1/accounts", get(list_accounts_handler))
        .route("/api/v1/accounts/:id/sync", post(sync_account_handler))
        .route(
            "/api/v1/accounts/oauth/start",
            post(oauth_start_handler),
        )
        .route(
            "/api/v1/accounts/:id/oauth/complete",
            post(oauth_complete_handler),
        )
        .route("/api/v1/threads", get(list_threads_handler))
        .route("/api/v1/threads/:pk", get(get_thread_detail_handler))
        .route("/api/v1/threads/:pk/ai-note", patch(patch_ai_note_handler))
        .route("/api/v1/threads/:pk/labels", post(post_thread_label_handler))
        .route("/api/v1/threads/batch-triage", post(batch_triage_handler))
        .route(
            "/api/v1/drafts",
            get(list_drafts_handler).post(create_draft_handler),
        )
        .route("/api/v1/drafts/:id", patch(patch_draft_handler))
        .route(
            "/api/v1/drafts/batch-dismiss",
            post(batch_dismiss_handler),
        )
        .route(
            "/api/v1/drafts/:id/approve-send",
            post(approve_send_handler),
        )
        .fallback(serve_static_fallback)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth_and_csrf_middleware,
        ))
        .layer(axum::middleware::from_fn(http_tracing_middleware))
        .with_state(state)
}

async fn http_tracing_middleware(req: Request<Body>, next: Next) -> Response {
    let start = Instant::now();
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let resp = next.run(req).await;
    let status = resp.status().as_u16();
    let latency_ms = start.elapsed().as_millis();
    tracing::info!(
        method = %method,
        path = %path,
        status = status,
        latency_ms = latency_ms,
        "http_request"
    );
    resp
}

fn require_authenticated(auth: &AuthContext) -> Result<(), HttpAppError> {
    if matches!(auth, AuthContext::Anon) {
        return Err(HttpAppError(AppError::Unauthenticated(
            "authentication required".to_string(),
        )));
    }
    Ok(())
}

fn require_ceo(auth: &AuthContext) -> Result<(&str, &str, &str, i64), HttpAppError> {
    match auth {
        AuthContext::Anon => Err(HttpAppError(AppError::Unauthenticated(
            "CEO session required".to_string(),
        ))),
        AuthContext::AiAgent => Err(HttpAppError(AppError::Forbidden(
            "AI agent token is not permitted on CEO endpoint".to_string(),
        ))),
        AuthContext::Ceo {
            session_hash,
            csrf_nonce,
            tailscale_user,
            expires_at,
            ..
        } => Ok((
            session_hash.as_str(),
            csrf_nonce.as_str(),
            tailscale_user.as_str(),
            *expires_at,
        )),
    }
}

fn forbid_ai_in_full_freeze(state: &AppState, auth: &AuthContext) -> Result<(), HttpAppError> {
    if matches!(auth, AuthContext::AiAgent) && state.kill_switch() == KillSwitchMode::FullFreeze {
        return Err(HttpAppError(AppError::KillSwitchLocked(
            KillSwitchMode::FullFreeze,
        )));
    }
    Ok(())
}

fn require_normal_kill_switch(state: &AppState) -> Result<(), HttpAppError> {
    let ks = state.kill_switch();
    if ks != KillSwitchMode::Normal {
        return Err(HttpAppError(AppError::KillSwitchLocked(ks)));
    }
    Ok(())
}

fn compute_last_backup_age_secs(backup_dir: &FsPath, now_epoch: i64) -> Option<i64> {
    let entries = std::fs::read_dir(backup_dir).ok()?;
    let mut latest_mtime: Option<i64> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_file() && name.starts_with("email_vault_") && name.ends_with(".db.enc") {
            if let Ok(meta) = entry.metadata() {
                if let Ok(mtime) = meta.modified() {
                    let secs = mtime
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    latest_mtime = Some(match latest_mtime {
                        Some(cur) => cur.max(secs),
                        None => secs,
                    });
                }
            }
        }
    }
    latest_mtime.map(|ts| (now_epoch - ts).max(0))
}

async fn health_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Response, HttpAppError> {
    if matches!(auth, AuthContext::Anon) {
        return Ok(Json(serde_json::json!({ "status": "ok" })).into_response());
    }
    let now = (state.clock)();
    let backup_dir = state.backup_dir.clone();
    let reader = state.reader.clone();
    let detail = run_blocking(move || {
        let last_backup_age = compute_last_backup_age_secs(&backup_dir, now);
        reader.health_snapshot(now, last_backup_age)
    })
    .await?;
    Ok(Json(detail).into_response())
}

async fn get_session_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
) -> Result<Json<AuthSessionRes>, HttpAppError> {
    let (session_hash, csrf_nonce, tailscale_user, expires_at) = require_ceo(&auth)?;

    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        if !sfs.trim().eq_ignore_ascii_case("same-origin") {
            return Err(HttpAppError(AppError::Forbidden(
                "sec-fetch-site must be same-origin".to_string(),
            )));
        }
    }

    let csrf_token =
        compute_session_csrf(state.csrf_hmac_key.as_bytes(), session_hash, csrf_nonce);
    Ok(Json(AuthSessionRes {
        authenticated: true,
        tailscale_user: tailscale_user.to_string(),
        csrf_token,
        expires_at,
    }))
}

async fn post_session_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
    Json(req): Json<AuthLoginReq>,
) -> Result<Response, HttpAppError> {
    if matches!(auth, AuthContext::AiAgent) {
        return Err(HttpAppError(AppError::Forbidden(
            "AI agent token cannot open CEO session".to_string(),
        )));
    }

    let vault_snap = state.vault.snapshot();
    verify_login_origin_headers(&headers, &vault_snap.allowed_origin)?;

    let ts_user = extract_tailscale_user(&headers).ok_or_else(|| {
        HttpAppError(AppError::Unauthenticated(
            "missing Tailscale-User-Login header".to_string(),
        ))
    })?;
    if !is_tailscale_user_allowed(&ts_user, &vault_snap.tailscale_allowlist) {
        return Err(HttpAppError(AppError::Forbidden(
            "Tailscale-User-Login is not allowlisted".to_string(),
        )));
    }

    let now = (state.clock)();
    let rl_key = format!("{}|{}", ts_user, extract_client_ip(&headers));
    state.login_limiter.check_allowed(&rl_key, now)?;

    let _argon2_permit = state
        .argon2_semaphore
        .acquire()
        .await
        .map_err(|_| HttpAppError(AppError::Unauthenticated("auth service unavailable".into())))?;

    let expected_phc = vault_snap.ceo_passphrase_argon2.clone();
    let candidate = req.passphrase;
    let verified = tokio::task::spawn_blocking(move || verify_passphrase(&candidate, &expected_phc))
        .await
        .map_err(|e| {
            HttpAppError(AppError::Unauthenticated(format!(
                "passphrase verification task failed: {e}"
            )))
        })??;

    if !verified {
        state.login_limiter.record_failure(&rl_key, now)?;
        return Err(HttpAppError(AppError::Unauthenticated(
            "invalid CEO passphrase".to_string(),
        )));
    }

    state.login_limiter.reset(&rl_key);

    let mut raw_token_bytes = [0u8; 32];
    let mut nonce_bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut raw_token_bytes);
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);

    let raw_session_token = hex::encode(raw_token_bytes);
    let session_hash = sha256_hex(&raw_session_token);
    let csrf_nonce = hex::encode(nonce_bytes);
    let expires_at = now + SESSION_TTL_SECS;

    let sh_for_db = session_hash.clone();
    let nonce_for_db = csrf_nonce.clone();
    let user_for_db = ts_user.clone();
    state
        .writer
        .call(|reply| DbWriteCommand::UpsertSession {
            session_hash: sh_for_db,
            csrf_nonce: nonce_for_db,
            tailscale_user: user_for_db,
            expires_at,
            last_seen_at: now,
            reply,
        })
        .await?;

    let csrf_token =
        compute_session_csrf(state.csrf_hmac_key.as_bytes(), &session_hash, &csrf_nonce);
    let cookie_val = build_session_cookie(&raw_session_token, SESSION_TTL_SECS);
    let mut resp = Json(AuthSessionRes {
        authenticated: true,
        tailscale_user: ts_user,
        csrf_token,
        expires_at,
    })
    .into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie_val) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    Ok(resp)
}

async fn delete_session_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Response, HttpAppError> {
    let (session_hash, _, _, _) = require_ceo(&auth)?;
    let sh = session_hash.to_string();
    state
        .writer
        .call(|reply| DbWriteCommand::RevokeSession {
            session_hash: sh,
            reply,
        })
        .await?;

    let mut resp = StatusCode::NO_CONTENT.into_response();
    if let Ok(hv) = HeaderValue::from_str(&build_session_cookie("", 0)) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    Ok(resp)
}

async fn set_kill_switch_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<FlexibleKillSwitchReq>,
) -> Result<Json<KillSwitchReq>, HttpAppError> {
    let _ = require_ceo(&auth)?;
    let mode = req.parse_mode()?;
    state
        .writer
        .call(|reply| DbWriteCommand::SetKillSwitch { mode, reply })
        .await?;
    state
        .kill_switch_cache
        .store(mode.as_u8(), Ordering::Release);
    Ok(Json(KillSwitchReq { mode }))
}

async fn sec_digest_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Query(q): Query<SecDigestQuery>,
) -> Result<Json<SecDigestRes>, HttpAppError> {
    require_authenticated(&auth)?;
    forbid_ai_in_full_freeze(&state, &auth)?;

    let max_lines = q.max_lines.unwrap_or(30).clamp(1, 30);
    let now = (state.clock)();
    let last_backup_age = compute_last_backup_age_secs(&state.backup_dir, now);
    let reader = state.reader.clone();
    let (health, accounts, pending_drafts, recent_threads) = run_blocking(move || {
        let health = reader.health_snapshot(now, last_backup_age)?;
        let accounts = reader.list_accounts_basic()?;
        let pending_drafts = reader.list_drafts(Some(DraftStatus::PendingCeo), None, Some(200))?;
        let recent_threads = reader.list_threads(&ThreadListQuery {
            limit: Some(50),
            ..Default::default()
        })?;
        Ok((health, accounts, pending_drafts, recent_threads))
    })
    .await?;

    let mut lines = Vec::new();
    let mut reauth_alerts = Vec::new();

    let backup_str = match health.last_backup_age_secs {
        Some(secs) => format!("{secs}s ago"),
        None => "none".to_string(),
    };
    lines.push(format!(
        "EmailBridge mode={} accounts={} pending_ops={} pending_drafts={} threads~={} backup={}",
        health.kill_switch_mode.as_str(),
        health.accounts_total,
        health.pending_ops_count,
        pending_drafts.len(),
        recent_threads.total_approx,
        backup_str
    ));

    for acc in &accounts {
        let sync_str = match acc.last_sync_at {
            Some(ts) => format!("{}s ago", (now - ts).max(0)),
            None => "never".to_string(),
        };
        lines.push(format!(
            "account {} ({}) status={} oauth={} last_sync={}",
            acc.email,
            acc.account_id,
            acc.sync_status.as_str(),
            acc.oauth_mode.as_str(),
            sync_str
        ));
        if acc.sync_status == SyncStatus::NeedsReauth {
            reauth_alerts.push(format!(
                "{} needs_reauth ({})",
                acc.email,
                acc.last_error_code.as_deref().unwrap_or("oauth")
            ));
        } else if acc.oauth_mode == OAuthMode::Testing7d {
            reauth_alerts.push(format!(
                "{} oauth_mode=testing_7d (weekly re-auth window)",
                acc.email
            ));
        }
    }

    for thr in recent_threads
        .items
        .iter()
        .filter(|t| t.ai_priority.is_some() || t.proposed_action.as_str() != "none")
        .take(10)
    {
        lines.push(format!(
            "thread#{} [{}] prio={} proposed={} subj={}",
            thr.thread_pk,
            thr.email,
            thr.ai_priority.map(|p| p.as_str()).unwrap_or("-"),
            thr.proposed_action.as_str(),
            thr.subject
        ));
    }

    if matches!(auth, AuthContext::AiAgent) {
        for line in &mut lines {
            *line = SecretScrubber::scrub_text(line);
        }
        for alert in &mut reauth_alerts {
            *alert = SecretScrubber::scrub_text(alert);
        }
    }

    lines.truncate(max_lines);
    Ok(Json(SecDigestRes {
        lines,
        reauth_alerts,
    }))
}

async fn vault_stats_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<VaultStatsRes>, HttpAppError> {
    require_authenticated(&auth)?;
    forbid_ai_in_full_freeze(&state, &auth)?;
    let reader = state.reader.clone();
    let stats = run_blocking(move || reader.vault_stats()).await?;
    Ok(Json(stats))
}

async fn mark_stats_account_status(
    state: &AppState,
    account_id: &str,
    status: SyncStatus,
    backoff_until: Option<i64>,
    err_code: &str,
) {
    let acc_id = account_id.to_string();
    let code = err_code.to_string();
    if let Err(err) = state
        .writer
        .call(|reply| DbWriteCommand::UpdateAccountStatus {
            account_id: acc_id,
            status,
            backoff_until,
            last_error: Some(code),
            reply,
        })
        .await
    {
        tracing::warn!(account_id, error = %err, "update account status during stats refresh failed");
    }
}

async fn refresh_single_account_profile(state: &AppState, account_id: &str, now: i64) {
    let mut tok = match state.oauth.ensure_fresh_token_at(account_id, now).await {
        Ok(t) => t,
        Err(AppError::Transport(TransportError::InvalidGrant)) => {
            mark_stats_account_status(state, account_id, SyncStatus::NeedsReauth, None, "invalid_grant").await;
            return;
        }
        Err(AppError::Transport(TransportError::RateLimited429 { retry_after_secs })) => {
            let until = now + retry_after_secs.unwrap_or(65).clamp(1, 900) as i64;
            mark_stats_account_status(state, account_id, SyncStatus::Backoff, Some(until), "oauth_429").await;
            return;
        }
        Err(err) => {
            tracing::warn!(account_id, error = %err, "stats refresh token skipped");
            return;
        }
    };

    let prof_res = match state.transport.fetch_profile(account_id, &tok).await {
        Err(TransportError::Unauthorized401) => {
            match state.oauth.force_refresh_once_at(account_id, now).await {
                Ok(new_tok) => {
                    tok = new_tok;
                    state.transport.fetch_profile(account_id, &tok).await
                }
                Err(AppError::Transport(TransportError::InvalidGrant)) => {
                    mark_stats_account_status(
                        state,
                        account_id,
                        SyncStatus::NeedsReauth,
                        None,
                        "invalid_grant",
                    )
                    .await;
                    return;
                }
                Err(AppError::Transport(TransportError::RateLimited429 { retry_after_secs })) => {
                    let until = now + retry_after_secs.unwrap_or(65).clamp(1, 900) as i64;
                    mark_stats_account_status(
                        state,
                        account_id,
                        SyncStatus::Backoff,
                        Some(until),
                        "oauth_429",
                    )
                    .await;
                    return;
                }
                Err(err) => {
                    tracing::warn!(account_id, error = %err, "stats refresh 401 retry skipped");
                    return;
                }
            }
        }
        other => other,
    };

    match prof_res {
        Ok(profile) => {
            if profile.messages_total.is_some() || profile.threads_total.is_some() {
                if let Err(err) = state
                    .writer
                    .call(|reply| DbWriteCommand::UpdateAccountRemoteProfile {
                        account_id: account_id.to_string(),
                        remote_messages_total: profile.messages_total,
                        remote_threads_total: profile.threads_total,
                        updated_at: now,
                        reply,
                    })
                    .await
                {
                    tracing::warn!(account_id, error = %err, "save remote profile totals failed");
                }
            }
        }
        Err(TransportError::Unauthorized401) => {
            mark_stats_account_status(
                state,
                account_id,
                SyncStatus::NeedsReauth,
                None,
                "unauthorized_401",
            )
            .await;
        }
        Err(TransportError::InvalidGrant) => {
            mark_stats_account_status(state, account_id, SyncStatus::NeedsReauth, None, "invalid_grant").await;
        }
        Err(TransportError::RateLimited429 { retry_after_secs }) => {
            let until = now + retry_after_secs.unwrap_or(65).clamp(1, 900) as i64;
            mark_stats_account_status(state, account_id, SyncStatus::Backoff, Some(until), "profile_429").await;
        }
        Err(err) => {
            tracing::warn!(account_id, error = %err, "stats refresh profile skipped");
        }
    }
}

async fn refresh_vault_stats_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<VaultStatsRes>, HttpAppError> {
    require_authenticated(&auth)?;
    if state.kill_switch() == KillSwitchMode::FullFreeze {
        return Err(HttpAppError(AppError::KillSwitchLocked(
            KillSwitchMode::FullFreeze,
        )));
    }

    let now = (state.clock)();
    let reader = state.reader.clone();
    let candidates = run_blocking(move || reader.list_accounts_refresh_candidates()).await?;

    let sem = Arc::new(Semaphore::new(STATS_REFRESH_CONCURRENCY));
    let mut set = JoinSet::new();
    for (acc_id, status, backoff_until, updated_at) in candidates {
        if matches!(status, SyncStatus::Paused | SyncStatus::NeedsReauth) {
            continue;
        }
        if status == SyncStatus::Backoff && backoff_until.unwrap_or(0) > now {
            continue;
        }
        if updated_at
            .map(|ts| now.saturating_sub(ts) < STATS_REFRESH_COOLDOWN_SECS)
            .unwrap_or(false)
        {
            continue;
        }
        let st = state.clone();
        let sem_cl = sem.clone();
        set.spawn(async move {
            let Ok(_permit) = sem_cl.acquire_owned().await else {
                return;
            };
            refresh_single_account_profile(&st, &acc_id, now).await;
        });
    }

    let _ = tokio::time::timeout(Duration::from_secs(STATS_REFRESH_TIMEOUT_SECS), async {
        while let Some(joined) = set.join_next().await {
            if let Err(err) = joined {
                tracing::warn!(error = %err, "stats refresh task panicked");
            }
        }
    })
    .await;

    let reader_out = state.reader.clone();
    let stats = run_blocking(move || reader_out.vault_stats()).await?;
    Ok(Json(stats))
}

async fn list_accounts_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<Vec<emailbridge_core::domain::types::AccountSummaryDto>>, HttpAppError> {
    require_authenticated(&auth)?;
    forbid_ai_in_full_freeze(&state, &auth)?;
    let reader = state.reader.clone();
    let accounts = run_blocking(move || reader.list_accounts()).await?;
    Ok(Json(accounts))
}

async fn sync_account_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> Result<Json<SyncTriggerRes>, HttpAppError> {
    require_authenticated(&auth)?;
    if state.kill_switch() == KillSwitchMode::FullFreeze {
        return Err(HttpAppError(AppError::KillSwitchLocked(
            KillSwitchMode::FullFreeze,
        )));
    }

    let reader = state.reader.clone();
    let account_ids: Vec<String> = run_blocking(move || {
        if id == "all" {
            Ok(reader
                .list_accounts_basic()?
                .into_iter()
                .filter(|a| a.sync_status != SyncStatus::Paused)
                .map(|a| a.account_id)
                .collect())
        } else {
            let _ = reader.get_account_email(&id)?;
            Ok(vec![id])
        }
    })
    .await?;

    let accounts_queued = account_ids.len();
    let sync_actor = state.sync_actor.clone();
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<(), AppError>>();
    tokio::spawn(async move {
        let mut set: JoinSet<Result<SyncOutcome, AppError>> = JoinSet::new();
        for acc_id in account_ids {
            let actor = sync_actor.clone();
            set.spawn(async move { actor.sync_account(&acc_id).await });
        }
        let mut first_err: Option<AppError> = None;
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(Ok(_outcome)) => {}
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, "account sync finished with error");
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Err(join_err) => {
                    tracing::warn!(error = %join_err, "sync task panicked");
                    if first_err.is_none() {
                        first_err = Some(AppError::Transport(TransportError::Unavailable503(
                            format!("sync task panicked: {join_err}"),
                        )));
                    }
                }
            }
        }
        let _ = tx.send(match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        });
    });

    match tokio::time::timeout(Duration::from_secs(10), rx).await {
        Ok(Ok(Ok(()))) => Ok(Json(SyncTriggerRes {
            started: true,
            accounts_queued,
        })),
        Ok(Ok(Err(e))) => Err(HttpAppError(e)),
        Ok(Err(_closed)) => Err(HttpAppError(AppError::Transport(
            TransportError::Unavailable503("sync task aborted".to_string()),
        ))),
        Err(_elapsed) => {
            tracing::info!(
                accounts_queued,
                "sync continuing in background after 10s foreground window"
            );
            Ok(Json(SyncTriggerRes {
                started: true,
                accounts_queued,
            }))
        }
    }
}

async fn list_threads_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<ThreadListQuery>,
) -> Result<Json<emailbridge_core::domain::types::PagedThreadsRes>, HttpAppError> {
    require_authenticated(&auth)?;
    forbid_ai_in_full_freeze(&state, &auth)?;
    let reader = state.reader.clone();
    let mut res = run_blocking(move || reader.list_threads(&query)).await?;
    if matches!(auth, AuthContext::AiAgent) {
        for item in &mut res.items {
            SecretScrubber::scrub_thread_summary(item);
        }
    }
    Ok(Json(res))
}

async fn get_thread_detail_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(pk): Path<i64>,
) -> Result<Json<emailbridge_core::domain::types::ThreadDetailRes>, HttpAppError> {
    require_authenticated(&auth)?;
    forbid_ai_in_full_freeze(&state, &auth)?;
    let reader = state.reader.clone();
    let mut detail = run_blocking(move || reader.get_thread_detail(pk)).await?;
    if matches!(auth, AuthContext::AiAgent) {
        SecretScrubber::scrub_thread_detail(&mut detail);
    }
    Ok(Json(detail))
}

async fn patch_ai_note_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(pk): Path<i64>,
    Json(req): Json<PatchAiNoteReq>,
) -> Result<Json<serde_json::Value>, HttpAppError> {
    require_authenticated(&auth)?;
    require_normal_kill_switch(&state)?;
    state
        .writer
        .call(|reply| DbWriteCommand::UpdateThreadAiNote {
            thread_pk: pk,
            ai_priority: req.ai_priority,
            proposed_action: req.proposed_action,
            ai_triage_note: req.ai_triage_note,
            reply,
        })
        .await?;
    Ok(Json(serde_json::json!({
        "updated": true,
        "thread_pk": pk
    })))
}

async fn post_thread_label_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(pk): Path<i64>,
    Json(req): Json<LabelOpReq>,
) -> Result<Json<serde_json::Value>, HttpAppError> {
    require_authenticated(&auth)?;
    require_normal_kill_switch(&state)?;

    let account_id = state.reader.get_thread_account_id(pk)?;
    let cleaned_label = req
        .gmail_label_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if matches!(auth, AuthContext::AiAgent) {
        if !matches!(
            req.op_kind,
            PendingOpKind::AddLabel | PendingOpKind::RemoveLabel
        ) {
            return Err(HttpAppError(AppError::Forbidden(
                "AI agent may only execute add_label or remove_label".to_string(),
            )));
        }
        let Some(ref lbl_id) = cleaned_label else {
            return Err(HttpAppError(AppError::Forbidden(
                "AI agent requires non-empty gmail_label_id".to_string(),
            )));
        };
        let label_type = state.reader.get_label_type(&account_id, lbl_id)?;
        if label_type != Some(LabelType::User) {
            return Err(HttpAppError(AppError::Forbidden(format!(
                "AI agent may only mutate existing label_type='user' labels (got {lbl_id})"
            ))));
        }
    }

    let field_key = match req.op_kind {
        PendingOpKind::MarkRead | PendingOpKind::MarkUnread => FieldKey::Unread,
        PendingOpKind::Star | PendingOpKind::Unstar => FieldKey::Starred,
        PendingOpKind::Archive => FieldKey::Archived,
        PendingOpKind::Trash | PendingOpKind::Untrash => FieldKey::Trashed,
        PendingOpKind::AddLabel | PendingOpKind::RemoveLabel => {
            let lbl_id = cleaned_label.clone().ok_or_else(|| {
                HttpAppError(AppError::Validation(
                    "gmail_label_id is required for add_label/remove_label".to_string(),
                ))
            })?;
            FieldKey::Label(lbl_id)
        }
    };

    let now_epoch = (state.clock)();
    let op = NewPendingOp {
        account_id,
        thread_pk: pk,
        field_key,
        op_kind: req.op_kind,
        gmail_label_id: cleaned_label,
        now_epoch,
    };
    let op_id = state
        .writer
        .call(|reply| DbWriteCommand::QueuePendingOp { op, reply })
        .await?;

    Ok(Json(serde_json::json!({
        "op_id": op_id,
        "queued": true
    })))
}

async fn batch_triage_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<BatchTriageReq>,
) -> Result<Json<serde_json::Value>, HttpAppError> {
    let _ = require_ceo(&auth)?;
    require_normal_kill_switch(&state)?;
    if req.items.len() > MAX_BATCH_TRIAGE_ITEMS {
        return Err(HttpAppError(AppError::Validation(format!(
            "batch-triage supports at most {MAX_BATCH_TRIAGE_ITEMS} items"
        ))));
    }
    let op_ids = state
        .writer
        .call(|reply| DbWriteCommand::BatchApplyTriage {
            items: req.items,
            reply,
        })
        .await?;
    Ok(Json(serde_json::json!({ "updated": op_ids })))
}

async fn list_drafts_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Query(q): Query<DraftListQuery>,
) -> Result<Json<Vec<emailbridge_core::domain::types::DraftApprovalDto>>, HttpAppError> {
    require_authenticated(&auth)?;
    forbid_ai_in_full_freeze(&state, &auth)?;
    let mut drafts = state
        .reader
        .list_drafts(q.status, q.account_id.as_deref(), q.limit)?;
    if matches!(auth, AuthContext::AiAgent) {
        for d in &mut drafts {
            SecretScrubber::scrub_draft(d);
        }
    }
    Ok(Json(drafts))
}

async fn create_draft_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<CreateDraftReq>,
) -> Result<Json<emailbridge_core::domain::types::DraftApprovalDto>, HttpAppError> {
    require_authenticated(&auth)?;
    require_normal_kill_switch(&state)?;

    let cc_addrs = req.cc_addrs.unwrap_or_default();
    if req.to_addrs.is_empty() {
        return Err(HttpAppError(AppError::Validation(
            "to_addrs must contain at least one recipient".to_string(),
        )));
    }
    validate_draft_headers(&req.subject, &req.to_addrs, &cc_addrs)?;

    let account_email = state.reader.get_account_email(&req.account_id)?;
    let (thread_id, in_reply_to, participants) = match req.thread_pk {
        Some(tpk) => {
            let thread_acc = state.reader.get_thread_account_id(tpk)?;
            if thread_acc != req.account_id {
                return Err(HttpAppError(AppError::Validation(format!(
                    "thread {tpk} does not belong to account {}",
                    req.account_id
                ))));
            }
            let reply_target = state.reader.get_last_thread_reply_target(tpk).ok();
            let parts = state.reader.get_thread_participant_emails(tpk)?;
            match reply_target {
                Some(rt) => (Some(rt.gmail_thread_id), rt.rfc_message_id, Some(parts)),
                None => (None, None, Some(parts)),
            }
        }
        None => (None, None, None),
    };

    let now = (state.clock)();
    let is_ai = matches!(auth, AuthContext::AiAgent);
    if is_ai {
        state.ai_draft_limiter.check_and_record(now)?;
    }

    let trusted = state.vault.snapshot().trusted_internal_emails;
    let has_external = has_external_recipient(
        &account_email,
        &trusted,
        participants.as_deref(),
        &req.to_addrs,
        &cc_addrs,
    );

    let payload = DraftPayload {
        thread_id,
        in_reply_to,
        subject: req.subject.clone(),
        to_addrs: req.to_addrs.clone(),
        cc_addrs: cc_addrs.clone(),
        body_text: req.body_text.clone(),
    };

    let mut token = state.oauth.ensure_fresh_token(&req.account_id).await?;
    let remote = match state
        .transport
        .create_draft(&req.account_id, &token, &payload)
        .await
    {
        Ok(r) => r,
        Err(TransportError::Unauthorized401) => {
            token = state.oauth.force_refresh_once(&req.account_id).await?;
            state
                .transport
                .create_draft(&req.account_id, &token, &payload)
                .await
                .map_err(AppError::Transport)?
        }
        Err(te) => return Err(HttpAppError(AppError::Transport(te))),
    };

    let draft = NewDraftApproval {
        account_id: req.account_id,
        thread_pk: req.thread_pk,
        gmail_draft_id: remote.gmail_draft_id,
        gmail_draft_message_id: remote.gmail_draft_message_id,
        subject: req.subject,
        to_addrs: req.to_addrs,
        cc_addrs,
        body_text: req.body_text,
        has_external_recipient: has_external,
        created_by: if is_ai {
            "ai_agent".to_string()
        } else {
            "ceo".to_string()
        },
        now_epoch: now,
    };

    let dto = state
        .writer
        .call(|reply| DbWriteCommand::UpsertDraftApproval { draft, reply })
        .await?;

    Ok(Json(dto))
}

async fn patch_draft_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(patch): Json<PatchDraftReq>,
) -> Result<Json<emailbridge_core::domain::types::DraftApprovalDto>, HttpAppError> {
    let _ = require_ceo(&auth)?;
    require_normal_kill_switch(&state)?;

    let current = state.reader.get_draft_approval(&id)?;
    if current.status != DraftStatus::PendingCeo {
        return Err(HttpAppError(AppError::Conflict(format!(
            "draft approval {id} has status '{}', expected 'pending_ceo'",
            current.status.as_str()
        ))));
    }

    let merged_subject = patch
        .subject
        .as_deref()
        .unwrap_or(&current.subject);
    let merged_to = patch.to_addrs.as_ref().unwrap_or(&current.to_addrs);
    let merged_cc = patch.cc_addrs.as_ref().unwrap_or(&current.cc_addrs);
    if merged_to.is_empty() {
        return Err(HttpAppError(AppError::Validation(
            "to_addrs must contain at least one recipient".to_string(),
        )));
    }
    validate_draft_headers(merged_subject, merged_to, merged_cc)?;

    let account_email = state.reader.get_account_email(&current.account_id)?;
    let trusted = state.vault.snapshot().trusted_internal_emails;
    let participants = match current.thread_pk {
        Some(tpk) => Some(state.reader.get_thread_participant_emails(tpk)?),
        None => None,
    };
    let has_external = has_external_recipient(
        &account_email,
        &trusted,
        participants.as_deref(),
        merged_to,
        merged_cc,
    );

    let updated = state
        .writer
        .call(|reply| DbWriteCommand::PatchDraftApproval {
            approval_id: id,
            patch,
            has_external,
            reply,
        })
        .await?;

    Ok(Json(updated))
}

async fn batch_dismiss_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<BatchDismissReq>,
) -> Result<Json<serde_json::Value>, HttpAppError> {
    let _ = require_ceo(&auth)?;
    require_normal_kill_switch(&state)?;
    let dismissed = state
        .writer
        .call(|reply| DbWriteCommand::BatchDismissDrafts {
            approval_ids: req.approval_ids,
            reply,
        })
        .await?;
    Ok(Json(serde_json::json!({ "dismissed": dismissed })))
}

async fn approve_send_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(req): Json<ApproveSendReq>,
) -> Result<Json<emailbridge_core::domain::types::SendReceiptDto>, HttpAppError> {
    let _ = require_ceo(&auth)?;
    require_normal_kill_switch(&state)?;
    let receipt = state.draft_engine.approve_and_send(&id, req).await?;
    Ok(Json(receipt))
}

async fn oauth_start_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<OAuthStartReq>,
) -> Result<Json<emailbridge_core::domain::types::OAuthStartRes>, HttpAppError> {
    let _ = require_ceo(&auth)?;
    require_normal_kill_switch(&state)?;
    let res = state.oauth.start_oauth(req).await?;
    Ok(Json(res))
}

async fn oauth_complete_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(req): Json<OAuthCompleteReq>,
) -> Result<Json<serde_json::Value>, HttpAppError> {
    let _ = require_ceo(&auth)?;
    require_normal_kill_switch(&state)?;
    let email = state
        .oauth
        .complete_oauth(&id, req, state.transport.as_ref())
        .await?;
    Ok(Json(serde_json::json!({
        "account_id": id,
        "email": email
    })))
}
