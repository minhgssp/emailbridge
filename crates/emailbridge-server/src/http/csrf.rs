use axum::http::HeaderMap;
use emailbridge_core::domain::types::AppError;
use emailbridge_core::domain::vault::{derive_csrf_token, verify_csrf_token};

pub const CSRF_HEADER_NAME: &str = "x-csrf-token";

/// Derives the stateless HMAC-SHA256 CSRF token for a CEO session (`0` DB writes).
pub fn compute_session_csrf(
    csrf_hmac_key: &[u8; 32],
    session_id_hash: &str,
    csrf_nonce: &str,
) -> String {
    derive_csrf_token(csrf_hmac_key, session_id_hash, csrf_nonce)
}

/// Validates `X-CSRF-Token` (constant-time HMAC check) plus optional `Origin`/`Sec-Fetch-Site`
/// for authenticated CEO state-changing requests.
pub fn verify_ceo_csrf(
    headers: &HeaderMap,
    csrf_hmac_key: &[u8; 32],
    session_id_hash: &str,
    csrf_nonce: &str,
    allowed_origin: &str,
) -> Result<(), AppError> {
    if let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) {
        if !origin_matches(origin, allowed_origin) {
            return Err(AppError::Forbidden("origin mismatch".to_string()));
        }
    }
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        if !sfs.trim().eq_ignore_ascii_case("same-origin") {
            return Err(AppError::Forbidden("sec-fetch-site mismatch".to_string()));
        }
    }

    let candidate = headers
        .get(CSRF_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::Forbidden("missing X-CSRF-Token header".to_string()))?;

    if !verify_csrf_token(csrf_hmac_key, session_id_hash, csrf_nonce, candidate) {
        return Err(AppError::Forbidden("invalid X-CSRF-Token".to_string()));
    }
    Ok(())
}

/// Validates `Origin` and `Sec-Fetch-Site` on login (`POST /api/v1/auth/session`) where
/// `X-CSRF-Token` is not yet issued. Requires at least one matching header.
pub fn verify_login_origin_headers(
    headers: &HeaderMap,
    allowed_origin: &str,
) -> Result<(), AppError> {
    let origin_hdr = headers.get("origin").and_then(|v| v.to_str().ok());
    let sfs_hdr = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok());

    if origin_hdr.is_none() && sfs_hdr.is_none() {
        return Err(AppError::Forbidden(
            "missing Origin or Sec-Fetch-Site header".to_string(),
        ));
    }
    if let Some(origin) = origin_hdr {
        if !origin_matches(origin, allowed_origin) {
            return Err(AppError::Forbidden("origin not allowed".to_string()));
        }
    }
    if let Some(sfs) = sfs_hdr {
        if !sfs.trim().eq_ignore_ascii_case("same-origin") {
            return Err(AppError::Forbidden(
                "sec-fetch-site must be same-origin".to_string(),
            ));
        }
    }
    Ok(())
}

pub fn origin_matches(candidate: &str, allowed_origin: &str) -> bool {
    let cand = candidate.trim().trim_end_matches('/');
    let allow = allowed_origin.trim().trim_end_matches('/');
    !cand.is_empty() && cand.eq_ignore_ascii_case(allow)
}
