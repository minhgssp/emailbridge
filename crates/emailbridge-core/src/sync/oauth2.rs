use crate::domain::types::{
    AppError, OAuthCompleteReq, OAuthMode, OAuthStartReq, OAuthStartRes, PkceStateRecord,
    StorageError, SyncStatus, TransportError,
};
use crate::storage::{DbWriteCommand, DbWriterHandle, OAuthTokenBundle, VaultFileStore};
use crate::sync::now_epoch_secs;
use crate::sync::transport::MailTransport;
use aes_gcm::aead::rand_core::RngCore;
use aes_gcm::aead::OsRng;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use reqwest::{Client, StatusCode};
use secrecy::SecretString;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const EXPIRY_SKEW_SECS: i64 = 60;
pub const PKCE_TTL_SECS: i64 = 600;
const DEFAULT_GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const DEFAULT_GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const DEFAULT_REDIRECT_URI: &str = "http://127.0.0.1:7840/oauth/callback";
const DEFAULT_SCOPE: &str = "https://www.googleapis.com/auth/gmail.modify";

#[derive(Debug, Clone)]
pub struct OAuthConfig {
    pub auth_url: String,
    pub token_url: String,
    pub default_redirect_uri: String,
    pub scope: String,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
}

impl Default for OAuthConfig {
    fn default() -> Self {
        Self {
            auth_url: DEFAULT_GOOGLE_AUTH_URL.to_string(),
            token_url: DEFAULT_GOOGLE_TOKEN_URL.to_string(),
            default_redirect_uri: DEFAULT_REDIRECT_URI.to_string(),
            scope: DEFAULT_SCOPE.to_string(),
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
        }
    }
}

/// Manages PKCE `S256` authorization, per-account mutex-serialized token refresh (`< 60s` skew),
/// atomic `VaultFileStore` persistence (`0600`), and `invalid_grant -> needs_reauth`.
pub struct OAuthManager {
    config: OAuthConfig,
    client: Client,
    vault: Arc<VaultFileStore>,
    writer: DbWriterHandle,
    refresh_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl OAuthManager {
    pub fn new(
        config: OAuthConfig,
        vault: Arc<VaultFileStore>,
        writer: DbWriterHandle,
    ) -> Result<Self, AppError> {
        Self::with_clock(config, vault, writer, Arc::new(now_epoch_secs))
    }

    pub fn with_clock(
        config: OAuthConfig,
        vault: Arc<VaultFileStore>,
        writer: DbWriterHandle,
        clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Result<Self, AppError> {
        let client = Client::builder()
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout)
            .build()
            .map_err(|e| {
                AppError::Transport(TransportError::Unavailable503(format!(
                    "build oauth http client: {e}"
                )))
            })?;
        Ok(Self {
            config,
            client,
            vault,
            writer,
            refresh_locks: Mutex::new(HashMap::new()),
            clock,
        })
    }

    pub fn now(&self) -> i64 {
        (self.clock)()
    }

    fn refresh_lock_for(&self, account_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self
            .refresh_locks
            .lock()
            .expect("oauth refresh_locks poisoned");
        map.entry(account_id.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// Starts PKCE `S256` OAuth authorization, persisting `PkceStateRecord` (`10m` TTL) via `DbWriterHandle`.
    pub async fn start_oauth(&self, req: OAuthStartReq) -> Result<OAuthStartRes, AppError> {
        let now = self.now();
        self.start_oauth_at(req, now).await
    }

    pub async fn start_oauth_at(
        &self,
        req: OAuthStartReq,
        now_epoch: i64,
    ) -> Result<OAuthStartRes, AppError> {
        let account_id = req
            .account_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

        let redirect_uri = req
            .redirect_uri
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.config.default_redirect_uri.clone());

        let state = random_b64url(24);
        let verifier = random_b64url(32);
        let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

        let vault_snap = self.vault.snapshot();
        if vault_snap.google_client_id.trim().is_empty() {
            return Err(AppError::Validation(
                "google_client_id is not configured in vault".to_string(),
            ));
        }

        let record = PkceStateRecord {
            verifier,
            account_id: account_id.clone(),
            oauth_mode: req.oauth_mode,
            redirect_uri: redirect_uri.clone(),
            expires_at: now_epoch + PKCE_TTL_SECS,
        };

        let state_for_db = state.clone();
        self.writer
            .call(|reply| DbWriteCommand::SavePkceState {
                state: state_for_db,
                record,
                reply,
            })
            .await?;

        let mut url = url::Url::parse(&self.config.auth_url)
            .map_err(|e| AppError::Validation(format!("invalid oauth auth_url: {e}")))?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("client_id", &vault_snap.google_client_id);
            pairs.append_pair("redirect_uri", &redirect_uri);
            pairs.append_pair("response_type", "code");
            pairs.append_pair("scope", &self.config.scope);
            pairs.append_pair("access_type", "offline");
            pairs.append_pair("prompt", "consent");
            pairs.append_pair("state", &state);
            pairs.append_pair("code_challenge", &code_challenge);
            pairs.append_pair("code_challenge_method", "S256");
        }

        Ok(OAuthStartRes {
            account_id,
            auth_url: url.to_string(),
            state,
            redirect_uri,
        })
    }

    /// Completes PKCE authorization: consumes state, exchanges code, fetches profile email,
    /// stores tokens atomically (`0600`), and upserts account auth in SQLite.
    pub async fn complete_oauth(
        &self,
        account_id: &str,
        req: OAuthCompleteReq,
        transport: &dyn MailTransport,
    ) -> Result<String, AppError> {
        let now = self.now();
        self.complete_oauth_at(account_id, req, transport, now).await
    }

    pub async fn complete_oauth_at(
        &self,
        account_id: &str,
        req: OAuthCompleteReq,
        transport: &dyn MailTransport,
        now_epoch: i64,
    ) -> Result<String, AppError> {
        let state = req.state;
        let consumed = self
            .writer
            .call(|reply| DbWriteCommand::ConsumePkceState {
                state,
                now_epoch,
                reply,
            })
            .await?;

        let Some(record) = consumed else {
            return Err(AppError::Validation(
                "invalid or expired oauth pkce state".to_string(),
            ));
        };

        if record.account_id != account_id {
            return Err(AppError::Validation(format!(
                "oauth state account_id mismatch: expected '{}', got '{}'",
                record.account_id, account_id
            )));
        }

        let vault_snap = self.vault.snapshot();
        let form = [
            ("grant_type", "authorization_code"),
            ("code", req.code.as_str()),
            ("redirect_uri", record.redirect_uri.as_str()),
            ("client_id", vault_snap.google_client_id.as_str()),
            ("client_secret", vault_snap.google_client_secret.as_str()),
            ("code_verifier", record.verifier.as_str()),
        ];

        let token_resp = self
            .exchange_token_form(account_id, &form, false)
            .await?;
        let refresh_token = token_resp
            .refresh_token
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                AppError::Transport(TransportError::BadRequest400(
                    "oauth authorization_code response missing refresh_token".to_string(),
                ))
            })?;

        let access_secret = SecretString::from(token_resp.access_token.clone());
        let profile = transport
            .fetch_profile(account_id, &access_secret)
            .await?;

        let expires_at = now_epoch + token_resp.expires_in.unwrap_or(3600).max(1);
        let bundle = OAuthTokenBundle {
            access_token: token_resp.access_token,
            refresh_token,
            expires_at,
            oauth_mode: record.oauth_mode,
        };
        self.vault.upsert_account_tokens(account_id, bundle)?;

        let email = profile.email;
        let email_clone = email.clone();
        let acc_id = account_id.to_string();
        let oauth_mode: OAuthMode = record.oauth_mode;
        self.writer
            .call(|reply| DbWriteCommand::UpsertAccountAuth {
                account_id: acc_id.clone(),
                email: email_clone,
                vault_ref: acc_id.clone(),
                oauth_mode,
                token_issued_at: now_epoch,
                sync_status: SyncStatus::Active,
                reply,
            })
            .await?;

        if profile.messages_total.is_some() || profile.threads_total.is_some() {
            self.writer
                .call(|reply| DbWriteCommand::UpdateAccountRemoteProfile {
                    account_id: acc_id,
                    remote_messages_total: profile.messages_total,
                    remote_threads_total: profile.threads_total,
                    updated_at: now_epoch,
                    reply,
                })
                .await?;
        }

        Ok(email)
    }

    /// Returns a valid access token, proactively refreshing under per-account mutex if `< 60s` remains.
    pub async fn ensure_fresh_token(&self, account_id: &str) -> Result<SecretString, AppError> {
        let now = self.now();
        self.ensure_fresh_token_at(account_id, now).await
    }

    pub async fn ensure_fresh_token_at(
        &self,
        account_id: &str,
        now_epoch: i64,
    ) -> Result<SecretString, AppError> {
        let bundle = self
            .vault
            .get_account_tokens(account_id)
            .ok_or_else(|| {
                AppError::Storage(StorageError::NotFound(format!(
                    "vault tokens for account {account_id}"
                )))
            })?;

        if bundle.expires_at - now_epoch >= EXPIRY_SKEW_SECS {
            return Ok(SecretString::from(bundle.access_token));
        }

        let lock = self.refresh_lock_for(account_id);
        let _guard = lock.lock().await;

        let latest = self
            .vault
            .get_account_tokens(account_id)
            .ok_or_else(|| {
                AppError::Storage(StorageError::NotFound(format!(
                    "vault tokens for account {account_id}"
                )))
            })?;

        if latest.expires_at - now_epoch >= EXPIRY_SKEW_SECS {
            return Ok(SecretString::from(latest.access_token));
        }

        self.do_refresh_locked(account_id, &latest, now_epoch).await
    }

    /// Unconditionally refreshes the access token once under the per-account mutex (used after HTTP `401`).
    pub async fn force_refresh_once(&self, account_id: &str) -> Result<SecretString, AppError> {
        let now = self.now();
        self.force_refresh_once_at(account_id, now).await
    }

    pub async fn force_refresh_once_at(
        &self,
        account_id: &str,
        now_epoch: i64,
    ) -> Result<SecretString, AppError> {
        let lock = self.refresh_lock_for(account_id);
        let _guard = lock.lock().await;

        let current = self
            .vault
            .get_account_tokens(account_id)
            .ok_or_else(|| {
                AppError::Storage(StorageError::NotFound(format!(
                    "vault tokens for account {account_id}"
                )))
            })?;

        self.do_refresh_locked(account_id, &current, now_epoch).await
    }

    async fn do_refresh_locked(
        &self,
        account_id: &str,
        current: &OAuthTokenBundle,
        now_epoch: i64,
    ) -> Result<SecretString, AppError> {
        let vault_snap = self.vault.snapshot();
        let form = [
            ("grant_type", "refresh_token"),
            ("refresh_token", current.refresh_token.as_str()),
            ("client_id", vault_snap.google_client_id.as_str()),
            ("client_secret", vault_snap.google_client_secret.as_str()),
        ];

        let resp = self.exchange_token_form(account_id, &form, true).await?;
        let next_refresh = resp
            .refresh_token
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| current.refresh_token.clone());

        let expires_at = now_epoch + resp.expires_in.unwrap_or(3600).max(1);
        let updated = OAuthTokenBundle {
            access_token: resp.access_token.clone(),
            refresh_token: next_refresh,
            expires_at,
            oauth_mode: current.oauth_mode,
        };
        self.vault.upsert_account_tokens(account_id, updated)?;
        Ok(SecretString::from(resp.access_token))
    }

    async fn exchange_token_form(
        &self,
        account_id: &str,
        form: &[(&str, &str)],
        mark_reauth_on_invalid_grant: bool,
    ) -> Result<TokenEndpointResponse, AppError> {
        let resp = self
            .client
            .post(&self.config.token_url)
            .form(form)
            .send()
            .await
            .map_err(|e| {
                AppError::Transport(TransportError::Unavailable503(format!(
                    "oauth token endpoint error: {e}"
                )))
            })?;

        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|e| {
            AppError::Transport(TransportError::Unavailable503(format!(
                "read oauth token response: {e}"
            )))
        })?;

        if status.is_success() {
            let parsed: TokenEndpointResponse = serde_json::from_slice(&bytes).map_err(|e| {
                AppError::Transport(TransportError::BadRequest400(format!(
                    "parse token response json: {e}"
                )))
            })?;
            return Ok(parsed);
        }

        if status == StatusCode::TOO_MANY_REQUESTS {
            return Err(AppError::Transport(TransportError::RateLimited429 {
                retry_after_secs: None,
            }));
        }

        if status.is_server_error() {
            return Err(AppError::Transport(TransportError::Unavailable503(
                format!("oauth token endpoint returned {status}"),
            )));
        }

        if let Ok(err_body) = serde_json::from_slice::<TokenEndpointError>(&bytes) {
            if err_body.error == "invalid_grant" {
                if mark_reauth_on_invalid_grant {
                    let _ = self
                        .writer
                        .call(|reply| DbWriteCommand::UpdateAccountStatus {
                            account_id: account_id.to_string(),
                            status: SyncStatus::NeedsReauth,
                            backoff_until: None,
                            last_error: Some("invalid_grant".to_string()),
                            reply,
                        })
                        .await;
                }
                return Err(AppError::Transport(TransportError::InvalidGrant));
            }
            return Err(AppError::Transport(TransportError::BadRequest400(format!(
                "{}: {}",
                err_body.error,
                err_body.error_description.unwrap_or_default()
            ))));
        }

        Err(AppError::Transport(TransportError::BadRequest400(format!(
            "oauth token endpoint returned {status}"
        ))))
    }
}

fn random_b64url(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(&buf)
}

#[derive(Debug, Deserialize)]
struct TokenEndpointResponse {
    access_token: String,
    expires_in: Option<i64>,
    refresh_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenEndpointError {
    error: String,
    error_description: Option<String>,
}
