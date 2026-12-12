use crate::http::csrf::verify_ceo_csrf;
use crate::http::HttpAppError;
use crate::AppState;
use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, Method, Request};
use axum::middleware::Next;
use axum::response::Response;
use emailbridge_core::domain::types::AppError;
use emailbridge_core::storage::DbWriteCommand;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;

pub const SESSION_COOKIE_NAME: &str = "eb_session";
pub const SESSION_TTL_SECS: i64 = 7 * 86_400; // 604800s (7 days)
pub const SESSION_TOUCH_INTERVAL_SECS: i64 = 3600; // 1h
const LOGIN_MAX_FAILURES: u32 = 5;
const LOGIN_LOCKOUT_SECS: i64 = 900;

#[derive(Debug, Clone)]
pub enum AuthContext {
    Anon,
    AiInteractive,
    AiBackground,
    Ceo {
        session_hash: String,
        csrf_nonce: String,
        tailscale_user: String,
        expires_at: i64,
        touched_cookie: Option<String>,
    },
}

impl AuthContext {
    pub fn is_ai(&self) -> bool {
        matches!(self, AuthContext::AiInteractive | AuthContext::AiBackground)
    }

    pub fn is_interactive_ai(&self) -> bool {
        matches!(self, AuthContext::AiInteractive)
    }

    pub fn role_label(&self) -> &'static str {
        match self {
            AuthContext::Anon => "anon",
            AuthContext::AiInteractive | AuthContext::AiBackground => "ai_agent",
            AuthContext::Ceo { .. } => "ceo",
        }
    }
}

#[derive(Debug, Default)]
struct LoginFailureEntry {
    failures: u32,
    window_start: i64,
    locked_until: Option<i64>,
}

/// Independent rate limiter for CEO passphrase failures keyed by Tailscale user + client IP.
#[derive(Debug, Default)]
pub struct LoginFailureLimiter {
    entries: Mutex<HashMap<String, LoginFailureEntry>>,
}

impl LoginFailureLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check_allowed(&self, key: &str, now_epoch: i64) -> Result<(), AppError> {
        let mut map = self.entries.lock().expect("login_limiter poisoned");
        if let Some(entry) = map.get(key) {
            if let Some(until) = entry.locked_until {
                if now_epoch < until {
                    return Err(AppError::RateLimited {
                        retry_after_secs: (until - now_epoch).max(1) as u64,
                    });
                }
            } else {
                return Ok(());
            }
        }
        map.remove(key);
        Ok(())
    }

    pub fn record_failure(&self, key: &str, now_epoch: i64) -> Result<(), AppError> {
        let mut map = self.entries.lock().expect("login_limiter poisoned");
        let entry = map.entry(key.to_string()).or_insert(LoginFailureEntry {
            failures: 0,
            window_start: now_epoch,
            locked_until: None,
        });
        if now_epoch - entry.window_start > LOGIN_LOCKOUT_SECS {
            entry.failures = 0;
            entry.window_start = now_epoch;
            entry.locked_until = None;
        }
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= LOGIN_MAX_FAILURES {
            entry.locked_until = Some(now_epoch + LOGIN_LOCKOUT_SECS);
            return Err(AppError::RateLimited {
                retry_after_secs: LOGIN_LOCKOUT_SECS as u64,
            });
        }
        Ok(())
    }

    pub fn reset(&self, key: &str) {
        let mut map = self.entries.lock().expect("login_limiter poisoned");
        map.remove(key);
    }
}

/// Sliding-window rate limiter used exclusively for `AI_AGENT_TOKEN` draft creation (`20/hour`).
#[derive(Debug)]
pub struct SlidingWindowLimiter {
    max_requests: usize,
    window_secs: i64,
    timestamps: Mutex<VecDeque<i64>>,
}

impl SlidingWindowLimiter {
    pub fn new(max_requests: usize, window_secs: i64) -> Self {
        Self {
            max_requests,
            window_secs,
            timestamps: Mutex::new(VecDeque::new()),
        }
    }

    pub fn check_and_record(&self, now_epoch: i64) -> Result<(), AppError> {
        let mut q = self.timestamps.lock().expect("sliding_limiter poisoned");
        let cutoff = now_epoch - self.window_secs;
        while let Some(&front) = q.front() {
            if front <= cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= self.max_requests {
            let oldest = *q.front().unwrap_or(&now_epoch);
            let retry_after = (oldest + self.window_secs - now_epoch).max(1) as u64;
            return Err(AppError::RateLimited {
                retry_after_secs: retry_after,
            });
        }
        q.push_back(now_epoch);
        Ok(())
    }
}

pub fn sha256_hex(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

pub fn build_session_cookie(raw_token: &str, max_age_secs: i64) -> String {
    format!(
        "{SESSION_COOKIE_NAME}={raw_token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={max_age_secs}"
    )
}

pub fn extract_cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(header::COOKIE).iter() {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let Some((k, v)) = pair.trim().split_once('=') else {
                continue;
            };
            if k.trim() == name {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

pub fn extract_tailscale_user(headers: &HeaderMap) -> Option<String> {
    headers
        .get("tailscale-user-login")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
}

pub fn extract_client_ip(headers: &HeaderMap) -> &str {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unix")
}

pub fn is_tailscale_user_allowed(user: &str, allowlist: &[String]) -> bool {
    let norm = user.trim().to_ascii_lowercase();
    !norm.is_empty()
        && allowlist
            .iter()
            .any(|allowed| allowed.trim().to_ascii_lowercase() == norm)
}

fn extract_bearer_token(headers: &HeaderMap) -> Result<Option<String>, AppError> {
    let Some(val) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let raw = val
        .to_str()
        .map_err(|_| AppError::Unauthenticated("invalid authorization header encoding".into()))?;
    let mut parts = raw.trim().splitn(2, char::is_whitespace);
    let scheme = parts.next().unwrap_or("");
    let token = parts.next().unwrap_or("").trim();
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
        return Err(AppError::Unauthenticated(
            "invalid Bearer authorization header".into(),
        ));
    }
    Ok(Some(token.to_string()))
}

fn is_state_changing_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

fn constant_time_hash_eq(candidate_hex: &str, expected_hex: &str) -> bool {
    let expected = expected_hex.trim().to_ascii_lowercase();
    !expected.is_empty()
        && candidate_hex.len() == expected.len()
        && bool::from(candidate_hex.as_bytes().ct_eq(expected.as_bytes()))
}

/// Axum authentication + CSRF middleware enforcing strict role separation:
/// - `Bearer <AI_INTERACTIVE_TOKEN>` -> `AuthContext::AiInteractive` (independent of Tailscale headers)
/// - `Bearer <AI_BACKGROUND_TOKEN>` or legacy `<AI_AGENT_TOKEN>` -> `AuthContext::AiBackground` (fail-closed for chat_confirm_standard)
/// - `eb_session` cookie + `Tailscale-User-Login` -> `AuthContext::Ceo` (+ `TouchSession` + CSRF)
/// - Otherwise -> `AuthContext::Anon` (only permitted on `/health`, static assets, `POST /api/v1/auth/session`)
pub async fn auth_and_csrf_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request<Body>,
    next: Next,
) -> Result<Response, HttpAppError> {
    let now = (state.clock)();
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let headers = req.headers();

    let vault_snap = state.vault.snapshot();

    let auth_ctx = if headers.contains_key(header::AUTHORIZATION) {
        let bearer_key = format!("bearer:{}", extract_client_ip(headers));
        state.bearer_limiter.check_allowed(&bearer_key, now)?;
        let bearer = match extract_bearer_token(headers) {
            Ok(Some(tok)) => tok,
            Ok(None) => {
                state.bearer_limiter.record_failure(&bearer_key, now)?;
                return Err(HttpAppError(AppError::Unauthenticated(
                    "invalid Bearer authorization header".to_string(),
                )));
            }
            Err(err) => {
                state.bearer_limiter.record_failure(&bearer_key, now)?;
                return Err(HttpAppError(err));
            }
        };
        let candidate_hash = sha256_hex(&bearer);
        let is_interactive =
            constant_time_hash_eq(&candidate_hash, &vault_snap.ai_interactive_token_sha256);
        let is_background = constant_time_hash_eq(&candidate_hash, &vault_snap.ai_background_token_sha256)
            || constant_time_hash_eq(&candidate_hash, &vault_snap.ai_agent_token_sha256);
        if is_interactive {
            state.bearer_limiter.reset(&bearer_key);
            AuthContext::AiInteractive
        } else if is_background {
            state.bearer_limiter.reset(&bearer_key);
            AuthContext::AiBackground
        } else {
            state.bearer_limiter.record_failure(&bearer_key, now)?;
            return Err(HttpAppError(AppError::Unauthenticated(
                "invalid AI token".to_string(),
            )));
        }
    } else if let Some(raw_cookie) = extract_cookie_value(headers, SESSION_COOKIE_NAME) {
        let ts_user = extract_tailscale_user(headers).ok_or_else(|| {
            HttpAppError(AppError::Unauthenticated(
                "missing Tailscale-User-Login header".to_string(),
            ))
        })?;
        if !is_tailscale_user_allowed(&ts_user, &vault_snap.tailscale_allowlist) {
            return Err(HttpAppError(AppError::Forbidden(
                "Tailscale-User-Login is not allowlisted".to_string(),
            )));
        }
        let session_hash = sha256_hex(&raw_cookie);
        let Some(rec) = state.reader.verify_session(&session_hash, now)? else {
            return Err(HttpAppError(AppError::Unauthenticated(
                "session expired or not found".to_string(),
            )));
        };
        if !rec.tailscale_user.trim().eq_ignore_ascii_case(&ts_user) {
            return Err(HttpAppError(AppError::Forbidden(
                "session Tailscale user mismatch".to_string(),
            )));
        }

        let (expires_at, touched_cookie) = if rec.last_seen_at <= now - SESSION_TOUCH_INTERVAL_SECS {
            let new_exp = now + SESSION_TTL_SECS;
            let sh = session_hash.clone();
            state
                .writer
                .call(|reply| DbWriteCommand::TouchSession {
                    session_hash: sh,
                    new_expires_at: new_exp,
                    last_seen_at: now,
                    reply,
                })
                .await?;
            (new_exp, Some(build_session_cookie(&raw_cookie, SESSION_TTL_SECS)))
        } else {
            (rec.expires_at, None)
        };

        AuthContext::Ceo {
            session_hash,
            csrf_nonce: rec.csrf_nonce,
            tailscale_user: rec.tailscale_user,
            expires_at,
            touched_cookie,
        }
    } else {
        AuthContext::Anon
    };

    // Enforce CSRF on all CEO state-changing requests except POST /api/v1/auth/session.
    if let AuthContext::Ceo {
        ref session_hash,
        ref csrf_nonce,
        ..
    } = auth_ctx
    {
        if is_state_changing_method(&method) && path != "/api/v1/auth/session" {
            verify_ceo_csrf(
                req.headers(),
                state.csrf_hmac_key.as_bytes(),
                session_hash,
                csrf_nonce,
                &vault_snap.allowed_origin,
            )?;
        }
    }

    let touched_cookie = match &auth_ctx {
        AuthContext::Ceo { touched_cookie, .. } => touched_cookie.clone(),
        _ => None,
    };

    req.extensions_mut().insert(auth_ctx);
    let mut response = next.run(req).await;

    if let Some(cookie_val) = touched_cookie {
        if !response.headers().contains_key(header::SET_COOKIE) {
            if let Ok(hv) = HeaderValue::from_str(&cookie_val) {
                response.headers_mut().insert(header::SET_COOKIE, hv);
            }
        }
    }

    Ok(response)
}
