use crate::http::auth_mw::{
    auth_and_csrf_middleware, build_session_cookie, extract_client_ip, extract_tailscale_user,
    is_tailscale_user_allowed, sha256_hex, AuthContext, SESSION_TTL_SECS,
};
use crate::http::csrf::{compute_session_csrf, verify_login_origin_headers};
use crate::http::embed_assets::{serve_index, serve_static_fallback};
use crate::http::HttpAppError;
use crate::AppState;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Extension, Multipart, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post, put};
use axum::{Json, Router};
use emailbridge_core::domain::mime_text::parse_gmail_web_url;
use emailbridge_core::domain::scrubber::SecretScrubber;
use emailbridge_core::domain::types::{
    ActiveSendPoliciesRes, AgentActionLogDto, AppError, ApproveSendReq, AuthLoginReq,
    AuthSessionRes, BatchAiTriageReq, BatchDismissReq, BatchTriageReq, CapabilitiesRes,
    CeoReviewReq, ChatConfirmToggleReq, CreateDraftReq, CreateLabelReq, CreateSendPolicyRuleReq,
    DismissDraftReq, DraftApprovalDto, DraftStatus, DraftUploadDto, FeedbackItemDto, FieldKey,
    KillSwitchMode, KillSwitchReq, LabelDto, LabelOpReq, LabelType, NewAgentActionLog,
    NewPendingOp, OAuthCompleteReq, OAuthMode, OAuthStartReq, PatchAiNoteReq, PatchDraftReq,
    PendingOpKind, PolicyAuditStatus, PolicyCheckRes, PolicySendReq, RenameLabelReq,
    ResolveUrlQuery, SecDigestRes, SendPolicyRuleDto, SendReceiptDto, SenderProfileDto,
    StorageError, SyncStatus, SyncTriggerRes, ThreadListQuery, TopSenderStatDto, TransportError,
    UpdateSendPolicyRuleReq, UpsertSenderProfileReq, VaultStatsRes,
};
use emailbridge_core::domain::vault::verify_passphrase;
use emailbridge_core::storage::{DbWriteCommand, MAX_UPLOAD_BYTES_PER_DRAFT};
use emailbridge_core::sync::{
    SyncOutcome, ACCOUNT_POLICY_MAX_PER_HOUR, CHAT_CONFIRM_MAX_PER_HOUR,
};
use rand::RngCore;
use serde::Deserialize;
use std::path::Path as FsPath;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

const MAX_BATCH_TRIAGE_ITEMS: usize = 200;
const MAX_ATTACHMENT_DOWNLOAD_BYTES: usize = 15 * 1024 * 1024;
const DRAFT_ATTACHMENT_MULTIPART_LIMIT: usize = 12 * 1024 * 1024;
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
struct TopSendersQuery {
    account_id: Option<String>,
    domain: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct AccountScopeQuery {
    account_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AuditLogQuery {
    actor_role: Option<String>,
    status: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct FeedbackListQuery {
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
        .route("/api/v1/ops/capabilities", get(capabilities_handler))
        .route("/api/v1/ops/sec-digest", get(sec_digest_handler))
        .route("/api/v1/ops/stats", get(vault_stats_handler))
        .route("/api/v1/ops/stats/refresh", post(refresh_vault_stats_handler))
        .route("/api/v1/ops/senders/top", get(top_senders_handler))
        .route("/api/v1/ops/audit-log", get(audit_log_handler))
        .route("/api/v1/ops/feedback", get(feedback_list_handler))
        .route(
            "/api/v1/ops/send-policies/active",
            get(list_active_send_policies_handler),
        )
        .route(
            "/api/v1/ops/send-policies",
            get(list_send_policies_handler).post(create_send_policy_handler),
        )
        .route(
            "/api/v1/ops/send-policies/chat-confirm",
            put(set_chat_confirm_handler),
        )
        .route(
            "/api/v1/ops/send-policies/:rule_id",
            patch(update_send_policy_handler).delete(delete_send_policy_handler),
        )
        .route(
            "/api/v1/senders/profiles",
            get(list_sender_profiles_handler).put(put_sender_profile_handler),
        )
        .route("/api/v1/accounts", get(list_accounts_handler))
        .route(
            "/api/v1/accounts/:id/labels",
            get(list_account_labels_handler).post(create_user_label_handler),
        )
        .route(
            "/api/v1/accounts/:id/labels/:label_id",
            patch(rename_user_label_handler),
        )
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
        .route("/api/v1/threads/by-gmail-url", get(resolve_gmail_url_handler))
        .route("/api/v1/threads/:pk", get(get_thread_detail_handler))
        .route("/api/v1/threads/:pk/ai-note", patch(patch_ai_note_handler))
        .route("/api/v1/threads/ai-triage-batch", post(ai_triage_batch_handler))
        .route("/api/v1/threads/:pk/ceo-review", post(ceo_review_thread_handler))
        .route("/api/v1/threads/:pk/labels", post(post_thread_label_handler))
        .route("/api/v1/threads/batch-triage", post(batch_triage_handler))
        .route(
            "/api/v1/attachments/:id/download",
            get(download_attachment_handler),
        )
        .route(
            "/api/v1/drafts/attachments",
            post(upload_draft_attachment_handler)
                .layer(DefaultBodyLimit::max(DRAFT_ATTACHMENT_MULTIPART_LIMIT)),
        )
        .route(
            "/api/v1/drafts",
            get(list_drafts_handler).post(create_draft_handler),
        )
        .route(
            "/api/v1/drafts/:id",
            get(get_draft_handler).patch(patch_draft_handler),
        )
        .route(
            "/api/v1/drafts/:id/dismiss",
            post(dismiss_single_draft_handler),
        )
        .route(
            "/api/v1/drafts/batch-dismiss",
            post(batch_dismiss_handler),
        )
        .route(
            "/api/v1/drafts/:id/approve-send",
            post(approve_send_handler),
        )
        .route(
            "/api/v1/drafts/:id/policy-check",
            post(policy_check_draft_handler),
        )
        .route(
            "/api/v1/drafts/:id/policy-send",
            post(policy_send_draft_handler),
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
        AuthContext::AiInteractive | AuthContext::AiBackground => {
            Err(HttpAppError(AppError::Forbidden(
                "AI agent token is not permitted on CEO endpoint".to_string(),
            )))
        }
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

fn require_ai(auth: &AuthContext) -> Result<bool, HttpAppError> {
    match auth {
        AuthContext::Anon => Err(HttpAppError(AppError::Unauthenticated(
            "AI agent token required".to_string(),
        ))),
        AuthContext::Ceo { .. } => Err(HttpAppError(AppError::Forbidden(
            "CEO session should use /approve-send instead of /policy-send".to_string(),
        ))),
        AuthContext::AiInteractive => Ok(true),
        AuthContext::AiBackground => Ok(false),
    }
}

fn forbid_ai_in_full_freeze(state: &AppState, auth: &AuthContext) -> Result<(), HttpAppError> {
    if auth.is_ai() && state.kill_switch() == KillSwitchMode::FullFreeze {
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
    if auth.is_ai() {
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
    let (health, accounts, pending_drafts, recent_threads, recent_auto_sent) =
        run_blocking(move || {
            let health = reader.health_snapshot(now, last_backup_age)?;
            let accounts = reader.list_accounts_basic()?;
            let pending_drafts = reader.list_drafts(Some(DraftStatus::PendingCeo), None, Some(200))?;
            let recent_threads = reader.list_threads(&ThreadListQuery {
                limit: Some(50),
                ..Default::default()
            })?;
            let recent_auto_sent = reader.list_recent_auto_sent_for_digest(now - 86_400, 10)?;
            Ok((
                health,
                accounts,
                pending_drafts,
                recent_threads,
                recent_auto_sent,
            ))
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

    for ev in &recent_auto_sent {
        let tag = match ev.status {
            PolicyAuditStatus::Sent => "[AUTO_SENT]",
            PolicyAuditStatus::Uncertain => "[AUTO_UNCERTAIN]",
            PolicyAuditStatus::Denied => "[AUTO_DENIED]",
            PolicyAuditStatus::InFlight => "[AUTO_IN_FLIGHT]",
        };
        let recips = if ev.recipients.is_empty() {
            "-".to_string()
        } else {
            ev.recipients.join(",")
        };
        lines.push(format!(
            "{tag} route={} acc={} draft={} to={} msg={}",
            ev.policy_route.as_str(),
            ev.account_id,
            ev.approval_id,
            recips,
            ev.gmail_sent_msg_id.as_deref().unwrap_or("-")
        ));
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

    if auth.is_ai() {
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
    if auth.is_ai() {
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
    if auth.is_ai() {
        SecretScrubber::scrub_thread_detail(&mut detail);
    }
    Ok(Json(detail))
}

fn actor_role_str(auth: &AuthContext) -> &'static str {
    auth.role_label()
}

#[allow(clippy::too_many_arguments)]
async fn log_agent_action(
    state: &AppState,
    auth: &AuthContext,
    command: &str,
    account_id: Option<String>,
    target_type: &str,
    target_id: &str,
    summary: &str,
    rationale: &str,
    diff_json: serde_json::Value,
    status: &str,
) {
    let entry = NewAgentActionLog {
        actor_role: actor_role_str(auth).to_string(),
        command: command.to_string(),
        account_id,
        target_type: target_type.to_string(),
        target_id: target_id.to_string(),
        summary: summary.to_string(),
        rationale: rationale.to_string(),
        diff_json,
        status: status.to_string(),
        created_at: (state.clock)(),
    };
    let _ = state
        .writer
        .call(|reply| DbWriteCommand::AppendAgentActionLog { entry, reply })
        .await;
}

fn is_reserved_gmail_label_name(name: &str) -> bool {
    let upper = name.trim().to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "INBOX"
            | "SENT"
            | "TRASH"
            | "SPAM"
            | "DRAFT"
            | "DRAFTS"
            | "STARRED"
            | "UNREAD"
            | "IMPORTANT"
            | "CHAT"
            | "ALL"
            | "ARCHIVE"
    ) || upper.starts_with("CATEGORY_")
}

async fn capabilities_handler(
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<CapabilitiesRes>, HttpAppError> {
    require_authenticated(&auth)?;
    Ok(Json(CapabilitiesRes {
        api_version: "v1".to_string(),
        schema_version: emailbridge_core::storage::migrations::CURRENT_SCHEMA_VERSION,
        phase: "v4.3b".to_string(),
        commands: vec![
            "capabilities",
            "doctor",
            "accounts",
            "stats",
            "sec-digest",
            "sync",
            "search",
            "triage",
            "thread-read",
            "resolve-url",
            "attachment-list",
            "attachment-get",
            "sender-stats",
            "sender-profile-list",
            "sender-profile-set",
            "ai-triage",
            "ai-triage-batch",
            "label-list",
            "label-create",
            "label-rename",
            "label",
            "draft-list",
            "draft-get",
            "draft-attach",
            "draft-create",
            "draft-update",
            "draft-dismiss",
            "policy-list",
            "policy-check",
            "draft-send",
            "audit-log",
            "feedback-list",
        ]
        .into_iter()
        .map(str::to_string)
        .collect(),
        limits: serde_json::json!({
            "max_draft_attachments": 5,
            "max_draft_attachment_bytes": MAX_UPLOAD_BYTES_PER_DRAFT,
            "max_attachment_download_bytes": MAX_ATTACHMENT_DOWNLOAD_BYTES,
            "max_batch_ai_triage_items": 50,
            "ai_drafts_per_hour": crate::AI_DRAFTS_PER_HOUR_LIMIT,
            "ai_uploads_per_hour": crate::AI_UPLOADS_PER_HOUR_LIMIT,
            "ai_patches_per_hour": crate::AI_PATCHES_PER_HOUR_LIMIT,
            "ai_downloads_per_hour": crate::AI_DOWNLOADS_PER_HOUR_LIMIT,
            "bcc_forbidden": true,
            "send_policy_enabled": true,
            "account_policy_max_per_hour": ACCOUNT_POLICY_MAX_PER_HOUR,
            "chat_confirm_max_per_hour": CHAT_CONFIRM_MAX_PER_HOUR
        }),
    }))
}

async fn patch_ai_note_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(pk): Path<i64>,
    Json(req): Json<PatchAiNoteReq>,
) -> Result<Json<serde_json::Value>, HttpAppError> {
    require_authenticated(&auth)?;
    require_normal_kill_switch(&state)?;
    let reader = state.reader.clone();
    let acc_id = run_blocking(move || reader.get_thread_account_id(pk)).await?;
    let summary_log = req
        .ai_summary
        .clone()
        .or_else(|| req.ai_triage_note.clone())
        .unwrap_or_else(|| format!("ai-triage {}", req.proposed_action.as_str()));
    let rationale_log = req.ai_rationale.clone().unwrap_or_default();
    state
        .writer
        .call(|reply| DbWriteCommand::UpdateThreadAiNote {
            thread_pk: pk,
            ai_priority: req.ai_priority,
            proposed_action: req.proposed_action,
            ai_triage_note: req.ai_triage_note,
            triage_category: req.triage_category,
            ai_summary: req.ai_summary,
            ai_rationale: req.ai_rationale,
            ai_confidence: req.ai_confidence,
            action_due_at: req.action_due_at,
            reply,
        })
        .await?;
    log_agent_action(
        &state,
        &auth,
        "ai-triage",
        Some(acc_id),
        "thread",
        &pk.to_string(),
        &summary_log,
        &rationale_log,
        serde_json::json!({"priority": req.ai_priority.map(|p| p.as_str()), "proposed": req.proposed_action.as_str()}),
        "ok",
    )
    .await;
    Ok(Json(serde_json::json!({
        "updated": true,
        "thread_pk": pk
    })))
}

async fn ai_triage_batch_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<BatchAiTriageReq>,
) -> Result<Json<serde_json::Value>, HttpAppError> {
    require_authenticated(&auth)?;
    require_normal_kill_switch(&state)?;
    let now = (state.clock)();
    let role = actor_role_str(&auth).to_string();
    let updated = state
        .writer
        .call(|reply| DbWriteCommand::UpsertAiTriageBatch {
            items: req.items,
            actor_role: role,
            now_epoch: now,
            reply,
        })
        .await?;
    Ok(Json(serde_json::json!({ "updated": updated })))
}

async fn ceo_review_thread_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(pk): Path<i64>,
    Json(req): Json<CeoReviewReq>,
) -> Result<Json<serde_json::Value>, HttpAppError> {
    let _ = require_ceo(&auth)?;
    require_normal_kill_switch(&state)?;
    let now = (state.clock)();
    let note = req
        .feedback_note
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    state
        .writer
        .call(|reply| DbWriteCommand::SetThreadCeoReview {
            thread_pk: pk,
            status: req.status,
            feedback_note: note,
            now_epoch: now,
            reply,
        })
        .await?;
    Ok(Json(serde_json::json!({
        "thread_pk": pk,
        "ceo_review_status": req.status.as_str()
    })))
}

async fn resolve_gmail_url_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Query(q): Query<ResolveUrlQuery>,
) -> Result<Json<emailbridge_core::domain::types::ThreadDetailRes>, HttpAppError> {
    require_authenticated(&auth)?;
    forbid_ai_in_full_freeze(&state, &auth)?;
    let parsed = parse_gmail_web_url(&q.url)?;

    let token = parsed.thread_or_msg_token.clone();
    let acc_override = q.account_id.clone();
    let email_hint = parsed.account_hint.clone();

    let mut found_pk = if !parsed.is_web_token {
        let reader = state.reader.clone();
        let tok_c = token.clone();
        let acc_c = acc_override.clone();
        let hint_c = email_hint.clone();
        run_blocking(move || {
            reader.resolve_thread_pk_by_gmail_id(&tok_c, acc_c.as_deref(), hint_c.as_deref())
        })
        .await?
    } else {
        None
    };

    if found_pk.is_none() {
        let reader = state.reader.clone();
        let acc_c = acc_override.clone();
        let hint_c = email_hint.clone();
        let candidate_accounts: Vec<String> = run_blocking(move || {
            let accounts = reader.list_accounts_basic()?;
            if let Some(acc) = acc_c.as_deref().map(str::trim).filter(|s| !s.is_empty() && *s != "all") {
                return Ok(vec![acc.to_string()]);
            }
            if let Some(hint) = hint_c.as_deref() {
                let matched: Vec<String> = accounts
                    .iter()
                    .filter(|a| a.email.eq_ignore_ascii_case(hint))
                    .map(|a| a.account_id.clone())
                    .collect();
                if !matched.is_empty() {
                    return Ok(matched);
                }
            }
            Ok(accounts
                .into_iter()
                .filter(|a| a.sync_status != SyncStatus::Paused)
                .map(|a| a.account_id)
                .collect())
        })
        .await?;

        for acc_id in candidate_accounts {
            let Ok(mut tok) = state.oauth.ensure_fresh_token(&acc_id).await else {
                continue;
            };
            let lookup_res = match state
                .transport
                .lookup_thread_by_web_token(&acc_id, &tok, &token)
                .await
            {
                Err(TransportError::Unauthorized401) => {
                    if let Ok(new_tok) = state.oauth.force_refresh_once(&acc_id).await {
                        tok = new_tok;
                        state
                            .transport
                            .lookup_thread_by_web_token(&acc_id, &tok, &token)
                            .await
                            .ok()
                            .flatten()
                    } else {
                        None
                    }
                }
                Ok(v) => v,
                Err(_) => None,
            };
            if let Some(gmail_tid) = lookup_res {
                let reader2 = state.reader.clone();
                let acc_l = acc_id.clone();
                found_pk = run_blocking(move || {
                    reader2.resolve_thread_pk_by_gmail_id(&gmail_tid, Some(&acc_l), None)
                })
                .await?;
                if found_pk.is_some() {
                    break;
                }
            }
        }
    }

    let Some(tpk) = found_pk else {
        return Err(HttpAppError(AppError::Storage(StorageError::NotFound(
            format!("thread for gmail url token {token}"),
        ))));
    };

    let reader = state.reader.clone();
    let mut detail = run_blocking(move || reader.get_thread_detail(tpk)).await?;
    if auth.is_ai() {
        SecretScrubber::scrub_thread_detail(&mut detail);
    }
    Ok(Json(detail))
}

async fn download_attachment_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(attachment_id): Path<i64>,
) -> Result<Response, HttpAppError> {
    require_authenticated(&auth)?;
    forbid_ai_in_full_freeze(&state, &auth)?;
    let now = (state.clock)();
    if auth.is_ai() {
        state.ai_download_limiter.check_and_record(now)?;
    }

    let reader = state.reader.clone();
    let meta = run_blocking(move || reader.get_attachment_download_meta(attachment_id)).await?;
    if meta.size_bytes > MAX_ATTACHMENT_DOWNLOAD_BYTES as i64 {
        return Err(HttpAppError(AppError::Validation(format!(
            "attachment {} bytes exceeds download cap {} bytes",
            meta.size_bytes, MAX_ATTACHMENT_DOWNLOAD_BYTES
        ))));
    }

    let mut tok = state.oauth.ensure_fresh_token(&meta.account_id).await?;
    let bytes = match state
        .transport
        .fetch_attachment_bytes(
            &meta.account_id,
            &tok,
            &meta.gmail_msg_id,
            &meta.gmail_att_id,
            MAX_ATTACHMENT_DOWNLOAD_BYTES,
        )
        .await
    {
        Ok(b) => b,
        Err(TransportError::Unauthorized401) => {
            tok = state.oauth.force_refresh_once(&meta.account_id).await?;
            state
                .transport
                .fetch_attachment_bytes(
                    &meta.account_id,
                    &tok,
                    &meta.gmail_msg_id,
                    &meta.gmail_att_id,
                    MAX_ATTACHMENT_DOWNLOAD_BYTES,
                )
                .await
                .map_err(AppError::Transport)?
        }
        Err(te) => return Err(HttpAppError(AppError::Transport(te))),
    };

    let safe_filename: String = meta
        .filename
        .chars()
        .filter(|c| !matches!(c, '"' | '\r' | '\n' | '\0' | '\\' | '/'))
        .collect();
    let disp_name = if safe_filename.is_empty() {
        "attachment.bin".to_string()
    } else {
        safe_filename
    };

    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    if let Ok(ct) = HeaderValue::from_str(&meta.mime_type) {
        resp.headers_mut().insert(header::CONTENT_TYPE, ct);
    }
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{disp_name}\""))
            .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
    );
    resp.headers_mut()
        .insert("x-untrusted-content", HeaderValue::from_static("true"));
    Ok(resp)
}

async fn list_account_labels_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(account_id): Path<String>,
) -> Result<Json<Vec<LabelDto>>, HttpAppError> {
    require_authenticated(&auth)?;
    forbid_ai_in_full_freeze(&state, &auth)?;
    let reader = state.reader.clone();
    let labels = run_blocking(move || reader.list_labels_for_account(&account_id)).await?;
    Ok(Json(labels))
}

async fn create_user_label_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(account_id): Path<String>,
    Json(req): Json<CreateLabelReq>,
) -> Result<Json<LabelDto>, HttpAppError> {
    require_authenticated(&auth)?;
    require_normal_kill_switch(&state)?;
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 225 || is_reserved_gmail_label_name(&name) {
        return Err(HttpAppError(AppError::Validation(format!(
            "invalid or reserved Gmail label name '{name}'"
        ))));
    }
    let reader = state.reader.clone();
    let acc_chk = account_id.clone();
    let _ = run_blocking(move || reader.get_account_email(&acc_chk)).await?;

    let mut tok = state.oauth.ensure_fresh_token(&account_id).await?;
    let remote = match state
        .transport
        .create_user_label(&account_id, &tok, &name)
        .await
    {
        Ok(l) => l,
        Err(TransportError::Unauthorized401) => {
            tok = state.oauth.force_refresh_once(&account_id).await?;
            state
                .transport
                .create_user_label(&account_id, &tok, &name)
                .await
                .map_err(AppError::Transport)?
        }
        Err(te) => return Err(HttpAppError(AppError::Transport(te))),
    };

    let dto = LabelDto {
        gmail_label_id: remote.gmail_label_id.clone(),
        name: remote.name.clone(),
        label_type: LabelType::User,
    };
    let acc_db = account_id.clone();
    state
        .writer
        .call(|reply| DbWriteCommand::UpsertUserLabel {
            account_id: acc_db,
            label: remote,
            reply,
        })
        .await?;

    log_agent_action(
        &state,
        &auth,
        "label-create",
        Some(account_id),
        "label",
        &dto.gmail_label_id,
        &format!("Created user label '{}'", dto.name),
        "",
        serde_json::json!({"name": dto.name}),
        "ok",
    )
    .await;
    Ok(Json(dto))
}

async fn rename_user_label_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path((account_id, label_id)): Path<(String, String)>,
    Json(req): Json<RenameLabelReq>,
) -> Result<Json<LabelDto>, HttpAppError> {
    require_authenticated(&auth)?;
    require_normal_kill_switch(&state)?;
    let new_name = req.name.trim().to_string();
    if new_name.is_empty() || new_name.len() > 225 || is_reserved_gmail_label_name(&new_name) {
        return Err(HttpAppError(AppError::Validation(format!(
            "invalid or reserved Gmail label name '{new_name}'"
        ))));
    }

    let reader = state.reader.clone();
    let acc_chk = account_id.clone();
    let lbl_chk = label_id.clone();
    let label_type = run_blocking(move || reader.get_label_type(&acc_chk, &lbl_chk)).await?;
    match label_type {
        None => {
            return Err(HttpAppError(AppError::Storage(StorageError::NotFound(
                format!("label {label_id} on account {account_id}"),
            ))));
        }
        Some(LabelType::System) => {
            return Err(HttpAppError(AppError::Forbidden(format!(
                "cannot rename system label '{label_id}'"
            ))));
        }
        Some(LabelType::User) => {}
    }

    let mut tok = state.oauth.ensure_fresh_token(&account_id).await?;
    let remote = match state
        .transport
        .rename_user_label(&account_id, &tok, &label_id, &new_name)
        .await
    {
        Ok(l) => l,
        Err(TransportError::Unauthorized401) => {
            tok = state.oauth.force_refresh_once(&account_id).await?;
            state
                .transport
                .rename_user_label(&account_id, &tok, &label_id, &new_name)
                .await
                .map_err(AppError::Transport)?
        }
        Err(te) => return Err(HttpAppError(AppError::Transport(te))),
    };

    let dto = state
        .writer
        .call(|reply| DbWriteCommand::RenameUserLabelLocal {
            account_id: account_id.clone(),
            gmail_label_id: label_id.clone(),
            new_name: remote.name,
            reply,
        })
        .await?;

    log_agent_action(
        &state,
        &auth,
        "label-rename",
        Some(account_id),
        "label",
        &label_id,
        &format!("Renamed user label to '{}'", dto.name),
        "",
        serde_json::json!({"name": dto.name}),
        "ok",
    )
    .await;
    Ok(Json(dto))
}

async fn top_senders_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Query(q): Query<TopSendersQuery>,
) -> Result<Json<Vec<TopSenderStatDto>>, HttpAppError> {
    require_authenticated(&auth)?;
    forbid_ai_in_full_freeze(&state, &auth)?;
    let reader = state.reader.clone();
    let list = run_blocking(move || {
        reader.list_top_senders(
            q.account_id.as_deref(),
            q.domain.as_deref(),
            q.limit.unwrap_or(30),
        )
    })
    .await?;
    Ok(Json(list))
}

async fn list_sender_profiles_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Query(q): Query<AccountScopeQuery>,
) -> Result<Json<Vec<SenderProfileDto>>, HttpAppError> {
    require_authenticated(&auth)?;
    forbid_ai_in_full_freeze(&state, &auth)?;
    let reader = state.reader.clone();
    let mut list =
        run_blocking(move || reader.list_sender_profiles(q.account_id.as_deref())).await?;
    if auth.is_ai() {
        for p in &mut list {
            SecretScrubber::scrub_sender_profile(p);
        }
    }
    Ok(Json(list))
}

async fn put_sender_profile_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<UpsertSenderProfileReq>,
) -> Result<Json<SenderProfileDto>, HttpAppError> {
    require_authenticated(&auth)?;
    require_normal_kill_switch(&state)?;
    let now = (state.clock)();
    let updated_by = actor_role_str(&auth).to_string();
    let acc_id = req.account_id.clone();
    let dto = state
        .writer
        .call(|reply| DbWriteCommand::UpsertSenderProfile {
            req,
            updated_by,
            now_epoch: now,
            reply,
        })
        .await?;
    log_agent_action(
        &state,
        &auth,
        "sender-profile-set",
        Some(acc_id),
        "sender_profile",
        &dto.profile_id,
        &format!(
            "Profile {}={} ({})",
            dto.match_kind,
            dto.match_value,
            dto.classification.as_str()
        ),
        "",
        serde_json::json!({"classification": dto.classification.as_str()}),
        "ok",
    )
    .await;
    Ok(Json(dto))
}

async fn audit_log_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Query(q): Query<AuditLogQuery>,
) -> Result<Json<Vec<AgentActionLogDto>>, HttpAppError> {
    require_authenticated(&auth)?;
    forbid_ai_in_full_freeze(&state, &auth)?;
    let reader = state.reader.clone();
    let mut entries = run_blocking(move || {
        reader.list_agent_action_log(
            q.actor_role.as_deref(),
            q.status.as_deref(),
            q.limit.unwrap_or(50),
        )
    })
    .await?;
    if auth.is_ai() {
        for e in &mut entries {
            SecretScrubber::scrub_agent_action_log(e);
        }
    }
    Ok(Json(entries))
}

async fn feedback_list_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Query(q): Query<FeedbackListQuery>,
) -> Result<Json<Vec<FeedbackItemDto>>, HttpAppError> {
    require_authenticated(&auth)?;
    forbid_ai_in_full_freeze(&state, &auth)?;
    let reader = state.reader.clone();
    let mut items =
        run_blocking(move || reader.list_ceo_feedback(q.limit.unwrap_or(50))).await?;
    if auth.is_ai() {
        for item in &mut items {
            SecretScrubber::scrub_feedback_item(item);
        }
    }
    Ok(Json(items))
}

async fn list_active_send_policies_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Query(q): Query<AccountScopeQuery>,
) -> Result<Json<ActiveSendPoliciesRes>, HttpAppError> {
    require_authenticated(&auth)?;
    forbid_ai_in_full_freeze(&state, &auth)?;
    let reader = state.reader.clone();
    let res = run_blocking(move || {
        let chat_confirm_enabled = reader.get_chat_confirm_enabled()?;
        let rules = reader.list_send_policy_rules(q.account_id.as_deref(), true)?;
        Ok(ActiveSendPoliciesRes {
            chat_confirm_enabled,
            account_max_per_hour: ACCOUNT_POLICY_MAX_PER_HOUR,
            chat_confirm_max_per_hour: CHAT_CONFIRM_MAX_PER_HOUR,
            rules,
        })
    })
    .await?;
    Ok(Json(res))
}

async fn list_send_policies_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Query(q): Query<AccountScopeQuery>,
) -> Result<Json<ActiveSendPoliciesRes>, HttpAppError> {
    let _ = require_ceo(&auth)?;
    let reader = state.reader.clone();
    let res = run_blocking(move || {
        let chat_confirm_enabled = reader.get_chat_confirm_enabled()?;
        let rules = reader.list_send_policy_rules(q.account_id.as_deref(), false)?;
        Ok(ActiveSendPoliciesRes {
            chat_confirm_enabled,
            account_max_per_hour: ACCOUNT_POLICY_MAX_PER_HOUR,
            chat_confirm_max_per_hour: CHAT_CONFIRM_MAX_PER_HOUR,
            rules,
        })
    })
    .await?;
    Ok(Json(res))
}

async fn create_send_policy_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<CreateSendPolicyRuleReq>,
) -> Result<Json<SendPolicyRuleDto>, HttpAppError> {
    let (_, _, ts_user, _) = require_ceo(&auth)?;
    require_normal_kill_switch(&state)?;
    let created_by = ts_user.to_string();
    let now = (state.clock)();
    let dto = state
        .writer
        .call(|reply| DbWriteCommand::CreateSendPolicyRule {
            req,
            created_by_ceo: created_by,
            now_epoch: now,
            reply,
        })
        .await?;
    log_agent_action(
        &state,
        &auth,
        "send-policy-create",
        Some(dto.account_id.clone()),
        "send_policy_rule",
        &dto.rule_id,
        &format!("Created {} rule '{}'", dto.rule_kind.as_str(), dto.pattern_or_slug),
        "",
        serde_json::json!({
            "rule_kind": dto.rule_kind.as_str(),
            "max_per_hour": dto.max_per_hour,
            "enabled": dto.enabled
        }),
        "ok",
    )
    .await;
    Ok(Json(dto))
}

async fn update_send_policy_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(rule_id): Path<String>,
    Json(req): Json<UpdateSendPolicyRuleReq>,
) -> Result<Json<SendPolicyRuleDto>, HttpAppError> {
    let _ = require_ceo(&auth)?;
    require_normal_kill_switch(&state)?;
    let now = (state.clock)();
    let rid = rule_id.clone();
    let dto = state
        .writer
        .call(|reply| DbWriteCommand::UpdateSendPolicyRule {
            rule_id: rid,
            req,
            now_epoch: now,
            reply,
        })
        .await?;
    log_agent_action(
        &state,
        &auth,
        "send-policy-update",
        Some(dto.account_id.clone()),
        "send_policy_rule",
        &dto.rule_id,
        &format!("Updated rule '{}' enabled={}", dto.pattern_or_slug, dto.enabled),
        "",
        serde_json::json!({"enabled": dto.enabled, "max_per_hour": dto.max_per_hour}),
        "ok",
    )
    .await;
    Ok(Json(dto))
}

async fn delete_send_policy_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(rule_id): Path<String>,
) -> Result<Json<serde_json::Value>, HttpAppError> {
    let _ = require_ceo(&auth)?;
    require_normal_kill_switch(&state)?;
    let rid = rule_id.clone();
    let deleted = state
        .writer
        .call(|reply| DbWriteCommand::DeleteSendPolicyRule {
            rule_id: rid,
            reply,
        })
        .await?;
    if !deleted {
        return Err(HttpAppError(AppError::Storage(StorageError::NotFound(
            format!("send policy rule {rule_id}"),
        ))));
    }
    log_agent_action(
        &state,
        &auth,
        "send-policy-delete",
        None,
        "send_policy_rule",
        &rule_id,
        "Deleted send policy rule",
        "",
        serde_json::json!({"deleted": true}),
        "ok",
    )
    .await;
    Ok(Json(serde_json::json!({ "deleted": true, "rule_id": rule_id })))
}

async fn set_chat_confirm_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<ChatConfirmToggleReq>,
) -> Result<Json<ChatConfirmToggleReq>, HttpAppError> {
    let _ = require_ceo(&auth)?;
    require_normal_kill_switch(&state)?;
    let enabled = req.enabled;
    let now_epoch = (state.clock)();
    state
        .writer
        .call(|reply| DbWriteCommand::SetChatConfirmEnabled {
            enabled,
            now_epoch,
            reply,
        })
        .await?;
    log_agent_action(
        &state,
        &auth,
        "send-policy-chat-confirm",
        None,
        "system_kv",
        "send_policy:chat_confirm_enabled",
        &format!("Set chat_confirm_enabled={enabled}"),
        "",
        serde_json::json!({"enabled": enabled}),
        "ok",
    )
    .await;
    Ok(Json(ChatConfirmToggleReq { enabled }))
}

async fn post_thread_label_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(pk): Path<i64>,
    Json(req): Json<LabelOpReq>,
) -> Result<Json<serde_json::Value>, HttpAppError> {
    require_authenticated(&auth)?;
    require_normal_kill_switch(&state)?;

    let reader = state.reader.clone();
    let cleaned_label = req
        .gmail_label_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let (account_id, label_type) = {
        let lbl_c = cleaned_label.clone();
        run_blocking(move || {
            let acc_id = reader.get_thread_account_id(pk)?;
            let lt = match lbl_c.as_deref() {
                Some(lid) => reader.get_label_type(&acc_id, lid)?,
                None => None,
            };
            Ok((acc_id, lt))
        })
        .await?
    };

    if auth.is_ai() {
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
        account_id: account_id.clone(),
        thread_pk: pk,
        field_key,
        op_kind: req.op_kind,
        gmail_label_id: cleaned_label.clone(),
        now_epoch,
    };
    let op_id = state
        .writer
        .call(|reply| DbWriteCommand::QueuePendingOp { op, reply })
        .await?;

    log_agent_action(
        &state,
        &auth,
        "label",
        Some(account_id),
        "thread",
        &pk.to_string(),
        &format!("Queued {} ({})", req.op_kind.as_str(), cleaned_label.as_deref().unwrap_or("-")),
        "",
        serde_json::json!({"op_kind": req.op_kind.as_str(), "label_id": cleaned_label}),
        "ok",
    )
    .await;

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
) -> Result<Json<Vec<DraftApprovalDto>>, HttpAppError> {
    require_authenticated(&auth)?;
    forbid_ai_in_full_freeze(&state, &auth)?;
    let reader = state.reader.clone();
    let engine = state.send_policy_engine.clone();
    let mut drafts = run_blocking(move || {
        let mut rows = reader.list_drafts(q.status, q.account_id.as_deref(), q.limit)?;
        for d in &mut rows {
            if d.status == DraftStatus::PendingCeo {
                if let Ok(elig) = engine.evaluate_eligibility_now(d) {
                    d.policy_eligibility = Some(elig);
                }
            }
        }
        Ok(rows)
    })
    .await?;
    if auth.is_ai() {
        for d in &mut drafts {
            SecretScrubber::scrub_draft(d);
        }
    }
    Ok(Json(drafts))
}

async fn get_draft_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> Result<Json<DraftApprovalDto>, HttpAppError> {
    require_authenticated(&auth)?;
    forbid_ai_in_full_freeze(&state, &auth)?;
    let reader = state.reader.clone();
    let engine = state.send_policy_engine.clone();
    let mut draft = run_blocking(move || {
        let mut d = reader.get_draft_approval(&id)?;
        d.policy_eligibility = Some(engine.evaluate_eligibility_now(&d)?);
        Ok(d)
    })
    .await?;
    if auth.is_ai() {
        SecretScrubber::scrub_draft(&mut draft);
    }
    Ok(Json(draft))
}

async fn upload_draft_attachment_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    mut multipart: Multipart,
) -> Result<Json<DraftUploadDto>, HttpAppError> {
    require_authenticated(&auth)?;
    require_normal_kill_switch(&state)?;
    let now = (state.clock)();
    if auth.is_ai() {
        state.ai_upload_limiter.check_and_record(now)?;
    }

    let mut account_id: Option<String> = None;
    let mut filename = "attachment.bin".to_string();
    let mut mime_type = "application/octet-stream".to_string();
    let mut file_bytes: Option<Vec<u8>> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| HttpAppError(AppError::Validation(format!("multipart error: {e}"))))?
    {
        let name = field.name().unwrap_or("").to_string();
        if name == "account_id" {
            let txt = field.text().await.map_err(|e| {
                HttpAppError(AppError::Validation(format!("read account_id field: {e}")))
            })?;
            account_id = Some(txt.trim().to_string());
        } else if name == "file" {
            if let Some(fname) = field.file_name() {
                if !fname.trim().is_empty() {
                    filename = fname.to_string();
                }
            }
            if let Some(ct) = field.content_type() {
                if !ct.trim().is_empty() {
                    mime_type = ct.to_string();
                }
            }
            let data = field.bytes().await.map_err(|e| {
                HttpAppError(AppError::Validation(format!("read file field bytes: {e}")))
            })?;
            if data.len() > MAX_UPLOAD_BYTES_PER_DRAFT {
                return Err(HttpAppError(AppError::Validation(format!(
                    "attachment {} bytes exceeds limit {} bytes",
                    data.len(),
                    MAX_UPLOAD_BYTES_PER_DRAFT
                ))));
            }
            file_bytes = Some(data.to_vec());
        }
    }

    let acc_id = account_id
        .filter(|s| !s.is_empty())
        .ok_or_else(|| HttpAppError(AppError::Validation("missing account_id field".into())))?;
    let bytes = file_bytes
        .ok_or_else(|| HttpAppError(AppError::Validation("missing file multipart field".into())))?;

    let reader = state.reader.clone();
    let acc_chk = acc_id.clone();
    let _ = run_blocking(move || reader.get_account_email(&acc_chk)).await?;

    let upload_id = uuid::Uuid::new_v4().to_string();
    let saved = state
        .uploads_store
        .write_staging_file(&upload_id, &filename, &mime_type, &bytes)?;

    let upload_dto = DraftUploadDto {
        upload_id: upload_id.clone(),
        account_id: acc_id.clone(),
        uploaded_by: actor_role_str(&auth).to_string(),
        filename: saved.filename,
        mime_type: saved.mime_type,
        size_bytes: saved.size_bytes,
        sha256: saved.sha256,
        storage_relpath: saved.storage_relpath,
        linked_approval_id: None,
        created_at: now,
    };

    let persisted = state
        .writer
        .call(|reply| DbWriteCommand::RegisterDraftUpload {
            upload: upload_dto,
            reply,
        })
        .await?;

    log_agent_action(
        &state,
        &auth,
        "draft-attach",
        Some(acc_id),
        "draft_upload",
        &upload_id,
        &format!("Uploaded staging file '{}' ({} bytes)", persisted.filename, persisted.size_bytes),
        "",
        serde_json::json!({"sha256": persisted.sha256}),
        "ok",
    )
    .await;

    Ok(Json(persisted))
}

async fn create_draft_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<CreateDraftReq>,
) -> Result<Json<DraftApprovalDto>, HttpAppError> {
    require_authenticated(&auth)?;
    require_normal_kill_switch(&state)?;
    let now = (state.clock)();
    if auth.is_ai() {
        state.ai_draft_limiter.check_and_record(now)?;
    }

    let role = actor_role_str(&auth);
    let acc_id = req.account_id.clone();
    let mut dto = state.draft_engine.create_draft(req, role).await?;
    let engine = state.send_policy_engine.clone();
    let dto_for_elig = dto.clone();
    dto.policy_eligibility =
        Some(run_blocking(move || engine.evaluate_eligibility_now(&dto_for_elig)).await?);

    log_agent_action(
        &state,
        &auth,
        "draft-create",
        Some(acc_id),
        "draft",
        &dto.approval_id,
        &format!("Created {} draft '{}'", dto.draft_kind.as_str(), dto.subject),
        "",
        serde_json::json!({"body_format": dto.body_format.as_str(), "attachments": dto.attachments.len()}),
        "ok",
    )
    .await;

    let mut out = dto;
    if auth.is_ai() {
        SecretScrubber::scrub_draft(&mut out);
    }
    Ok(Json(out))
}

async fn patch_draft_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(patch): Json<PatchDraftReq>,
) -> Result<Json<DraftApprovalDto>, HttpAppError> {
    require_authenticated(&auth)?;
    require_normal_kill_switch(&state)?;
    let now = (state.clock)();
    if auth.is_ai() {
        state.ai_patch_limiter.check_and_record(now)?;
    }

    let role = actor_role_str(&auth);
    let mut updated = state.draft_engine.patch_draft(&id, patch, role).await?;
    let engine = state.send_policy_engine.clone();
    let upd_for_elig = updated.clone();
    updated.policy_eligibility =
        Some(run_blocking(move || engine.evaluate_eligibility_now(&upd_for_elig)).await?);

    log_agent_action(
        &state,
        &auth,
        "draft-update",
        Some(updated.account_id.clone()),
        "draft",
        &updated.approval_id,
        &format!("Updated draft '{}'", updated.subject),
        "",
        serde_json::json!({"body_format": updated.body_format.as_str(), "attachments": updated.attachments.len()}),
        "ok",
    )
    .await;

    let mut out = updated;
    if auth.is_ai() {
        SecretScrubber::scrub_draft(&mut out);
    }
    Ok(Json(out))
}

async fn dismiss_single_draft_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    req: Option<Json<DismissDraftReq>>,
) -> Result<Json<serde_json::Value>, HttpAppError> {
    require_authenticated(&auth)?;
    require_normal_kill_switch(&state)?;
    let feedback_note = req
        .and_then(|Json(r)| r.ceo_feedback_note)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let reader = state.reader.clone();
    let id_chk = id.clone();
    let current = run_blocking(move || reader.get_draft_approval(&id_chk)).await?;
    if current.status != DraftStatus::PendingCeo {
        return Err(HttpAppError(AppError::Conflict(format!(
            "draft approval {id} has status '{}', expected 'pending_ceo'",
            current.status.as_str()
        ))));
    }
    if auth.is_ai() && current.created_by != "ai_agent" {
        return Err(HttpAppError(AppError::Forbidden(format!(
            "AI agent cannot dismiss draft owned by '{}'",
            current.created_by
        ))));
    }

    let dismissed = state
        .writer
        .call(|reply| DbWriteCommand::BatchDismissDrafts {
            approval_ids: vec![id.clone()],
            ceo_feedback_note: feedback_note.clone(),
            reply,
        })
        .await?;

    log_agent_action(
        &state,
        &auth,
        "draft-dismiss",
        Some(current.account_id),
        "draft",
        &id,
        &format!("Dismissed draft '{}'", current.subject),
        feedback_note.as_deref().unwrap_or(""),
        serde_json::json!({"dismissed": dismissed}),
        "ok",
    )
    .await;

    Ok(Json(serde_json::json!({ "dismissed": dismissed })))
}

async fn batch_dismiss_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<BatchDismissReq>,
) -> Result<Json<serde_json::Value>, HttpAppError> {
    let _ = require_ceo(&auth)?;
    require_normal_kill_switch(&state)?;
    let note = req
        .ceo_feedback_note
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let ids_len = req.approval_ids.len();
    let dismissed = state
        .writer
        .call(|reply| DbWriteCommand::BatchDismissDrafts {
            approval_ids: req.approval_ids,
            ceo_feedback_note: note.clone(),
            reply,
        })
        .await?;
    log_agent_action(
        &state,
        &auth,
        "batch-dismiss",
        None,
        "draft",
        "batch",
        &format!("Batch dismissed {dismissed}/{ids_len} drafts"),
        note.as_deref().unwrap_or(""),
        serde_json::json!({"dismissed": dismissed}),
        "ok",
    )
    .await;
    Ok(Json(serde_json::json!({ "dismissed": dismissed })))
}

async fn approve_send_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(req): Json<ApproveSendReq>,
) -> Result<Json<SendReceiptDto>, HttpAppError> {
    let _ = require_ceo(&auth)?;
    require_normal_kill_switch(&state)?;
    let receipt = state.draft_engine.approve_and_send(&id, req).await?;
    Ok(Json(receipt))
}

async fn policy_check_draft_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> Result<Json<PolicyCheckRes>, HttpAppError> {
    require_authenticated(&auth)?;
    forbid_ai_in_full_freeze(&state, &auth)?;
    let reader = state.reader.clone();
    let engine = state.send_policy_engine.clone();
    let res = run_blocking(move || {
        let draft = reader.get_draft_approval(&id)?;
        let eligibility = engine.evaluate_eligibility_now(&draft)?;
        Ok(PolicyCheckRes {
            approval_id: draft.approval_id,
            account_id: draft.account_id,
            status: draft.status,
            content_sha256: draft.content_sha256,
            updated_at: draft.updated_at,
            eligibility,
        })
    })
    .await?;
    Ok(Json(res))
}

async fn policy_send_draft_handler(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(req): Json<PolicySendReq>,
) -> Result<Json<SendReceiptDto>, HttpAppError> {
    let is_interactive = require_ai(&auth)?;
    require_normal_kill_switch(&state)?;
    let route_str = req.policy_route.as_str().to_string();
    let rule_id = req.rule_id.clone();
    let receipt = state
        .send_policy_engine
        .execute_policy_send(&id, req, is_interactive)
        .await?;
    log_agent_action(
        &state,
        &auth,
        "draft-policy-send",
        None,
        "draft",
        &id,
        &format!("[AUTO_SENT] Policy send via {route_str}"),
        "",
        serde_json::json!({
            "policy_route": route_str,
            "rule_id": rule_id,
            "interactive": is_interactive,
            "gmail_sent_msg_id": receipt.gmail_sent_msg_id
        }),
        "ok",
    )
    .await;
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
