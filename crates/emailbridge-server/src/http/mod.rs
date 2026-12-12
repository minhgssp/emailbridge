pub mod auth_mw;
pub mod csrf;
pub mod embed_assets;
pub mod router;

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use emailbridge_core::domain::types::{AppError, ApprovalError, StorageError, TransportError};
use serde::Serialize;

#[derive(Debug)]
pub struct HttpAppError(pub AppError);

impl From<AppError> for HttpAppError {
    fn from(err: AppError) -> Self {
        Self(err)
    }
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: String,
    code: &'a str,
    status: u16,
}

fn error_code(err: &AppError) -> &'static str {
    match err {
        AppError::Unauthenticated(_) => "unauthenticated",
        AppError::Forbidden(_) => "forbidden",
        AppError::Storage(StorageError::NotFound(_)) => "not_found",
        AppError::Storage(StorageError::Sqlite(_)) => "sqlite_error",
        AppError::Storage(StorageError::VaultIo(_)) => "vault_io_error",
        AppError::Storage(StorageError::WriterClosed) => "writer_closed",
        AppError::Approval(ApprovalError::SyncedExternally) => "synced_externally",
        AppError::Approval(ApprovalError::DuplicateWindow600s) => "duplicate_window_600s",
        AppError::Approval(ApprovalError::ExternalRecipientConfirmRequired) => {
            "external_recipient_confirm_required"
        }
        AppError::Conflict(_) => "conflict",
        AppError::Validation(_) => "validation_error",
        AppError::KillSwitchLocked(_) => "kill_switch_locked",
        AppError::RateLimited { .. } | AppError::Transport(TransportError::RateLimited429 { .. }) => {
            "rate_limited"
        }
        AppError::Transport(TransportError::BadRequest400(_)) => "upstream_bad_request",
        AppError::Transport(TransportError::Unavailable503(_)) => "upstream_unavailable",
        AppError::Transport(TransportError::Unauthorized401) => "upstream_unauthorized",
        AppError::Transport(TransportError::InvalidGrant) => "upstream_invalid_grant",
        AppError::Transport(TransportError::HistoryExpired404) => "upstream_history_expired",
        AppError::Transport(TransportError::RemoteDeleted404) => "remote_deleted",
    }
}

impl IntoResponse for HttpAppError {
    fn into_response(self) -> Response {
        let code_u16 = self.0.http_status_code();
        let status = StatusCode::from_u16(code_u16).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let code = error_code(&self.0);
        let retry_after = match &self.0 {
            AppError::RateLimited { retry_after_secs } => Some(*retry_after_secs),
            AppError::Transport(TransportError::RateLimited429 { retry_after_secs }) => {
                *retry_after_secs
            }
            _ => None,
        };
        let body = ErrorBody {
            error: self.0.to_string(),
            code,
            status: code_u16,
        };
        let mut resp = (status, Json(body)).into_response();
        if let Some(secs) = retry_after {
            if let Ok(val) = HeaderValue::from_str(&secs.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, val);
            }
        }
        resp
    }
}
