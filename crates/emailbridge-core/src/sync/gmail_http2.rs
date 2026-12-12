use crate::domain::mime_text::{
    build_rich_rfc2822_message, parse_gmail_full_json, parse_gmail_metadata_json,
    MAX_GMAIL_FULL_JSON_BYTES,
};
use crate::domain::types::{
    AccountProfile, DraftBodyFormat, DraftPayload, HistoryPage, LabelType, MessageIdPage,
    MsgLabelDelta, ParsedTextMessage, PendingOpKind, PendingOperation, RemoteDraft, RemoteLabel,
    TransportError,
};
use crate::sync::transport::MailTransport;
use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use governor::clock::DefaultClock;
use governor::state::{InMemoryState, NotKeyed};
use governor::{Quota, RateLimiter};
use reqwest::{Client, Method, Response, StatusCode};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

type DirectRateLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

const DEFAULT_API_BASE_URL: &str = "https://gmail.googleapis.com";
const DEFAULT_GLOBAL_FETCH_CONCURRENCY: usize = 8;
const DEFAULT_PER_ACCOUNT_CONCURRENCY: usize = 4;
const DEFAULT_QUOTA_UNITS_PER_SEC: u32 = 360;
const DEFAULT_QUOTA_UNITS_PER_MIN: u32 = 4_800;
const DEFAULT_QUOTA_BURST_UNITS: u32 = 360;
const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 10;
const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;
const CIRCUIT_BREAKER_THRESHOLD: u32 = 5;
const DEFAULT_CB_MIN_BACKOFF_SECS: u64 = 60;
const DEFAULT_CB_MAX_BACKOFF_SECS: u64 = 900;
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct GmailHttp2Config {
    pub api_base_url: String,
    pub global_fetch_concurrency: usize,
    pub per_account_concurrency: usize,
    pub quota_units_per_sec: u32,
    pub quota_units_per_min: u32,
    pub quota_burst_units: u32,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub circuit_breaker_min_backoff: Duration,
    pub circuit_breaker_max_backoff: Duration,
}

impl Default for GmailHttp2Config {
    fn default() -> Self {
        Self {
            api_base_url: DEFAULT_API_BASE_URL.to_string(),
            global_fetch_concurrency: DEFAULT_GLOBAL_FETCH_CONCURRENCY,
            per_account_concurrency: DEFAULT_PER_ACCOUNT_CONCURRENCY,
            quota_units_per_sec: DEFAULT_QUOTA_UNITS_PER_SEC,
            quota_units_per_min: DEFAULT_QUOTA_UNITS_PER_MIN,
            quota_burst_units: DEFAULT_QUOTA_BURST_UNITS,
            connect_timeout: Duration::from_secs(DEFAULT_CONNECT_TIMEOUT_SECS),
            request_timeout: Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
            circuit_breaker_min_backoff: Duration::from_secs(DEFAULT_CB_MIN_BACKOFF_SECS),
            circuit_breaker_max_backoff: Duration::from_secs(DEFAULT_CB_MAX_BACKOFF_SECS),
        }
    }
}

#[derive(Debug, Default)]
struct CircuitState {
    consecutive_5xx: u32,
    trips: u32,
    open_until: Option<Instant>,
}

/// Gmail REST API transport over `reqwest` HTTP/2 (`10s` connect, `30s` request) with
/// bounded streaming (`<= 4 MiB` + `format=metadata` fallback), semaphores, per-account dual
/// `governor` quota rate limiters, and a per-account circuit breaker.
pub struct GmailHttp2Transport {
    client: Client,
    api_base_url: String,
    global_fetch_semaphore: Arc<Semaphore>,
    per_account_concurrency: usize,
    per_account_semaphores: Mutex<HashMap<String, Arc<Semaphore>>>,
    per_account_limiters: Mutex<HashMap<String, Arc<(DirectRateLimiter, DirectRateLimiter)>>>,
    quota_units_per_sec: u32,
    quota_units_per_min: u32,
    quota_burst_units: u32,
    circuits: Mutex<HashMap<String, CircuitState>>,
    cb_min_backoff: Duration,
    cb_max_backoff: Duration,
}

impl GmailHttp2Transport {
    pub fn new(config: GmailHttp2Config) -> Result<Self, TransportError> {
        let client = Client::builder()
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout)
            .build()
            .map_err(|e| TransportError::Unavailable503(format!("build reqwest client: {e}")))?;

        let sec_units = config.quota_units_per_sec.max(1);
        let min_units = config.quota_units_per_min.max(1);
        let burst_units = config.quota_burst_units.clamp(1, min_units);

        Ok(Self {
            client,
            api_base_url: config.api_base_url.trim_end_matches('/').to_string(),
            global_fetch_semaphore: Arc::new(Semaphore::new(
                config.global_fetch_concurrency.max(1),
            )),
            per_account_concurrency: config.per_account_concurrency.max(1),
            per_account_semaphores: Mutex::new(HashMap::new()),
            per_account_limiters: Mutex::new(HashMap::new()),
            quota_units_per_sec: sec_units,
            quota_units_per_min: min_units,
            quota_burst_units: burst_units,
            circuits: Mutex::new(HashMap::new()),
            cb_min_backoff: config.circuit_breaker_min_backoff,
            cb_max_backoff: config.circuit_breaker_max_backoff,
        })
    }

    pub fn with_base_url(api_base_url: impl Into<String>) -> Result<Self, TransportError> {
        Self::new(GmailHttp2Config {
            api_base_url: api_base_url.into(),
            ..Default::default()
        })
    }

    fn account_semaphore(&self, account_id: &str) -> Arc<Semaphore> {
        let mut map = self
            .per_account_semaphores
            .lock()
            .expect("per_account_semaphores lock poisoned");
        map.entry(account_id.to_string())
            .or_insert_with(|| Arc::new(Semaphore::new(self.per_account_concurrency)))
            .clone()
    }

    fn account_limiters(&self, account_id: &str) -> Arc<(DirectRateLimiter, DirectRateLimiter)> {
        let mut map = self
            .per_account_limiters
            .lock()
            .expect("per_account_limiters lock poisoned");
        map.entry(account_id.to_string())
            .or_insert_with(|| {
                let sec_nz = NonZeroU32::new(self.quota_units_per_sec.max(1))
                    .expect("non-zero sec units");
                let min_nz = NonZeroU32::new(self.quota_units_per_min.max(1))
                    .expect("non-zero min units");
                let min_burst = self
                    .quota_burst_units
                    .clamp(1, self.quota_units_per_min.max(1));
                let min_burst_nz = NonZeroU32::new(min_burst).expect("non-zero min burst");
                Arc::new((
                    RateLimiter::direct(Quota::per_second(sec_nz)),
                    RateLimiter::direct(Quota::per_minute(min_nz).allow_burst(min_burst_nz)),
                ))
            })
            .clone()
    }

    fn check_circuit(&self, account_id: &str) -> Result<(), TransportError> {
        let mut map = self.circuits.lock().expect("circuits lock poisoned");
        if let Some(st) = map.get_mut(account_id) {
            if let Some(until) = st.open_until {
                if Instant::now() < until {
                    return Err(TransportError::Unavailable503(format!(
                        "circuit breaker open for account {account_id}"
                    )));
                }
                // Half-open probe allowed; clear open_until so one request can test recovery.
                st.open_until = None;
            }
        }
        Ok(())
    }

    fn record_success(&self, account_id: &str) {
        let mut map = self.circuits.lock().expect("circuits lock poisoned");
        if let Some(st) = map.get_mut(account_id) {
            st.consecutive_5xx = 0;
            st.trips = 0;
            st.open_until = None;
        }
    }

    fn record_5xx(&self, account_id: &str) {
        let mut map = self.circuits.lock().expect("circuits lock poisoned");
        let st = map.entry(account_id.to_string()).or_default();
        st.consecutive_5xx = st.consecutive_5xx.saturating_add(1);
        if st.consecutive_5xx >= CIRCUIT_BREAKER_THRESHOLD {
            st.trips = st.trips.saturating_add(1);
            let exp = st.trips.saturating_sub(1).min(10);
            let factor = 1u64 << exp;
            let raw_secs = self.cb_min_backoff.as_secs().saturating_mul(factor);
            let capped_secs = raw_secs.min(self.cb_max_backoff.as_secs()).max(1);
            st.open_until = Some(Instant::now() + Duration::from_secs(capped_secs));
            st.consecutive_5xx = 0;
        }
    }

    async fn acquire_quota(&self, account_id: &str, units: u32) {
        let limiters = self.account_limiters(account_id);
        let sec_cost =
            NonZeroU32::new(units.clamp(1, self.quota_units_per_sec)).expect("non-zero");
        let min_cost =
            NonZeroU32::new(units.clamp(1, self.quota_burst_units)).expect("non-zero");
        let _ = limiters.0.until_n_ready(sec_cost).await;
        let _ = limiters.1.until_n_ready(min_cost).await;
    }

    async fn send_request(
        &self,
        account_id: &str,
        token: &SecretString,
        method: Method,
        url: &str,
        body: Option<serde_json::Value>,
        quota_units: u32,
    ) -> Result<Response, TransportError> {
        self.send_request_inner(account_id, token, method, url, body, None, quota_units)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_request_inner(
        &self,
        account_id: &str,
        token: &SecretString,
        method: Method,
        url: &str,
        json_body: Option<serde_json::Value>,
        raw_mime_body: Option<Vec<u8>>,
        quota_units: u32,
    ) -> Result<Response, TransportError> {
        self.check_circuit(account_id)?;

        let acc_sem = self.account_semaphore(account_id);
        let _acc_permit = acc_sem
            .acquire()
            .await
            .map_err(|_| TransportError::Unavailable503("account semaphore closed".into()))?;
        let _global_permit = self
            .global_fetch_semaphore
            .acquire()
            .await
            .map_err(|_| TransportError::Unavailable503("global fetch semaphore closed".into()))?;

        self.acquire_quota(account_id, quota_units).await;

        let mut req = self
            .client
            .request(method, url)
            .bearer_auth(token.expose_secret());
        if let Some(raw_bytes) = raw_mime_body {
            req = req
                .header(reqwest::header::CONTENT_TYPE, "message/rfc822")
                .body(raw_bytes);
        } else if let Some(json_val) = json_body {
            req = req.json(&json_val);
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                self.record_5xx(account_id);
                return Err(TransportError::Unavailable503(format!(
                    "http request error: {e}"
                )));
            }
        };

        let status = resp.status();
        if status.is_server_error() {
            self.record_5xx(account_id);
            let msg = read_bounded_bytes(resp, MAX_ERROR_BODY_BYTES)
                .await
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            return Err(TransportError::Unavailable503(format!(
                "upstream {status}: {msg}"
            )));
        }

        self.record_success(account_id);
        Ok(resp)
    }

    async fn check_error_status(
        &self,
        resp: Response,
        not_found_is_history_expired: bool,
    ) -> Result<Response, TransportError> {
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        match status {
            StatusCode::UNAUTHORIZED => Err(TransportError::Unauthorized401),
            StatusCode::TOO_MANY_REQUESTS => {
                let retry_after_secs = parse_retry_after_secs(&resp);
                Err(TransportError::RateLimited429 { retry_after_secs })
            }
            StatusCode::FORBIDDEN => {
                let retry_after_secs = parse_retry_after_secs(&resp);
                let body = read_bounded_bytes(resp, MAX_ERROR_BODY_BYTES)
                    .await
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_default();
                if is_google_rate_limit_403(&body) {
                    Err(TransportError::RateLimited429 { retry_after_secs })
                } else {
                    Err(TransportError::BadRequest400(format!("{status}: {body}")))
                }
            }
            StatusCode::NOT_FOUND => {
                if not_found_is_history_expired {
                    Err(TransportError::HistoryExpired404)
                } else {
                    Err(TransportError::RemoteDeleted404)
                }
            }
            StatusCode::BAD_REQUEST => {
                let body = read_bounded_bytes(resp, MAX_ERROR_BODY_BYTES)
                    .await
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_default();
                Err(TransportError::BadRequest400(body))
            }
            _ if status.is_client_error() => {
                let body = read_bounded_bytes(resp, MAX_ERROR_BODY_BYTES)
                    .await
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_default();
                Err(TransportError::BadRequest400(format!("{status}: {body}")))
            }
            _ => Err(TransportError::Unavailable503(format!(
                "unexpected status {status}"
            ))),
        }
    }

    async fn fetch_message_metadata_fallback(
        &self,
        account_id: &str,
        token: &SecretString,
        gmail_msg_id: &str,
        actual_raw_size_bytes: i64,
    ) -> Result<ParsedTextMessage, TransportError> {
        let encoded_id = encode_path_segment(gmail_msg_id);
        let url = format!(
            "{}/gmail/v1/users/me/messages/{}?format=metadata&metadataHeaders=Subject&metadataHeaders=From&metadataHeaders=Reply-To&metadataHeaders=To&metadataHeaders=Cc&metadataHeaders=Date&metadataHeaders=Message-ID",
            self.api_base_url, encoded_id
        );
        let resp = self
            .send_request(account_id, token, Method::GET, &url, None, 20)
            .await?;
        let resp = self.check_error_status(resp, false).await?;
        let bytes = read_bounded_bytes_strict(resp, MAX_GMAIL_FULL_JSON_BYTES)
            .await
            .map_err(|e| TransportError::BadRequest400(format!("metadata body error: {e}")))?;
        parse_gmail_metadata_json(&bytes, actual_raw_size_bytes)
            .map_err(|e| TransportError::BadRequest400(e.to_string()))
    }
}

#[async_trait]
impl MailTransport for GmailHttp2Transport {
    async fn fetch_profile(
        &self,
        account_id: &str,
        token: &SecretString,
    ) -> Result<AccountProfile, TransportError> {
        let url = format!("{}/gmail/v1/users/me/profile", self.api_base_url);
        let resp = self
            .send_request(account_id, token, Method::GET, &url, None, 1)
            .await?;
        let resp = self.check_error_status(resp, false).await?;
        let bytes = read_bounded_bytes_strict(resp, MAX_GMAIL_FULL_JSON_BYTES).await?;
        let parsed: GmailProfileJson = serde_json::from_slice(&bytes)
            .map_err(|e| TransportError::BadRequest400(format!("parse profile json: {e}")))?;
        Ok(AccountProfile {
            email: parsed.email_address,
            history_id: parsed.history_id,
            messages_total: parsed.messages_total,
            threads_total: parsed.threads_total,
        })
    }

    async fn list_labels(
        &self,
        account_id: &str,
        token: &SecretString,
    ) -> Result<Vec<RemoteLabel>, TransportError> {
        let url = format!("{}/gmail/v1/users/me/labels", self.api_base_url);
        let resp = self
            .send_request(account_id, token, Method::GET, &url, None, 1)
            .await?;
        let resp = self.check_error_status(resp, false).await?;
        let bytes = read_bounded_bytes_strict(resp, MAX_GMAIL_FULL_JSON_BYTES).await?;
        let parsed: GmailLabelsListJson = serde_json::from_slice(&bytes)
            .map_err(|e| TransportError::BadRequest400(format!("parse labels json: {e}")))?;
        Ok(parsed
            .labels
            .into_iter()
            .map(|l| RemoteLabel {
                gmail_label_id: l.id,
                name: l.name,
                label_type: if l.label_type.eq_ignore_ascii_case("system") {
                    LabelType::System
                } else {
                    LabelType::User
                },
            })
            .collect())
    }

    async fn list_history(
        &self,
        account_id: &str,
        token: &SecretString,
        start_history_id: &str,
        page_token: Option<&str>,
    ) -> Result<HistoryPage, TransportError> {
        let mut parsed_url =
            url::Url::parse(&format!("{}/gmail/v1/users/me/history", self.api_base_url))
                .map_err(|e| TransportError::BadRequest400(format!("invalid base url: {e}")))?;
        {
            let mut pairs = parsed_url.query_pairs_mut();
            pairs.append_pair("startHistoryId", start_history_id);
            pairs.append_pair("maxResults", "500");
            if let Some(pt) = page_token {
                pairs.append_pair("pageToken", pt);
            }
        }
        let resp = self
            .send_request(account_id, token, Method::GET, parsed_url.as_str(), None, 2)
            .await?;
        let resp = self.check_error_status(resp, true).await?;
        let bytes = read_bounded_bytes_strict(resp, MAX_GMAIL_FULL_JSON_BYTES).await?;
        let raw: GmailHistoryListJson = serde_json::from_slice(&bytes)
            .map_err(|e| TransportError::BadRequest400(format!("parse history json: {e}")))?;

        let mut added_set = HashSet::new();
        let mut added_msg_ids = Vec::new();
        let mut deleted_set = HashSet::new();
        let mut deleted_msg_ids = Vec::new();
        let mut delta_map: BTreeMap<String, (Vec<String>, Vec<String>)> = BTreeMap::new();

        for rec in raw.history {
            for item in rec.messages_added {
                if added_set.insert(item.message.id.clone()) {
                    added_msg_ids.push(item.message.id);
                }
            }
            for item in rec.messages_deleted {
                if deleted_set.insert(item.message.id.clone()) {
                    deleted_msg_ids.push(item.message.id);
                }
            }
            for item in rec.labels_added {
                let entry = delta_map.entry(item.message.id).or_default();
                for lbl in item.label_ids {
                    if !entry.0.contains(&lbl) {
                        entry.0.push(lbl);
                    }
                }
            }
            for item in rec.labels_removed {
                let entry = delta_map.entry(item.message.id).or_default();
                for lbl in item.label_ids {
                    if !entry.1.contains(&lbl) {
                        entry.1.push(lbl);
                    }
                }
            }
        }

        let label_deltas = delta_map
            .into_iter()
            .map(
                |(gmail_msg_id, (added_label_ids, removed_label_ids))| MsgLabelDelta {
                    gmail_msg_id,
                    added_label_ids,
                    removed_label_ids,
                },
            )
            .collect();

        let latest_history_id = raw
            .history_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| start_history_id.to_string());

        Ok(HistoryPage {
            added_msg_ids,
            deleted_msg_ids,
            label_deltas,
            next_page_token: raw.next_page_token.filter(|s| !s.trim().is_empty()),
            latest_history_id,
        })
    }

    async fn list_all_message_ids(
        &self,
        account_id: &str,
        token: &SecretString,
        page_token: Option<&str>,
    ) -> Result<MessageIdPage, TransportError> {
        let mut parsed_url =
            url::Url::parse(&format!("{}/gmail/v1/users/me/messages", self.api_base_url))
                .map_err(|e| TransportError::BadRequest400(format!("invalid base url: {e}")))?;
        {
            let mut pairs = parsed_url.query_pairs_mut();
            pairs.append_pair("maxResults", "100");
            if let Some(pt) = page_token {
                pairs.append_pair("pageToken", pt);
            }
        }
        let resp = self
            .send_request(account_id, token, Method::GET, parsed_url.as_str(), None, 5)
            .await?;
        let resp = self.check_error_status(resp, false).await?;
        let bytes = read_bounded_bytes_strict(resp, MAX_GMAIL_FULL_JSON_BYTES).await?;
        let raw: GmailMessagesListJson = serde_json::from_slice(&bytes)
            .map_err(|e| TransportError::BadRequest400(format!("parse messages list: {e}")))?;

        Ok(MessageIdPage {
            gmail_msg_ids: raw.messages.into_iter().map(|m| m.id).collect(),
            next_page_token: raw.next_page_token.filter(|s| !s.trim().is_empty()),
        })
    }

    async fn fetch_message_text(
        &self,
        account_id: &str,
        token: &SecretString,
        gmail_msg_id: &str,
    ) -> Result<ParsedTextMessage, TransportError> {
        let encoded_id = encode_path_segment(gmail_msg_id);
        let url = format!(
            "{}/gmail/v1/users/me/messages/{}?format=full",
            self.api_base_url, encoded_id
        );
        let resp = self
            .send_request(account_id, token, Method::GET, &url, None, 60)
            .await?;
        let mut resp = self.check_error_status(resp, false).await?;

        if let Some(cl) = resp.content_length() {
            if cl > MAX_GMAIL_FULL_JSON_BYTES as u64 {
                drop(resp);
                return self
                    .fetch_message_metadata_fallback(account_id, token, gmail_msg_id, cl as i64)
                    .await;
            }
        }

        let mut buf = Vec::with_capacity(16 * 1024);
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    let next_len = buf.len().saturating_add(chunk.len());
                    if next_len > MAX_GMAIL_FULL_JSON_BYTES {
                        let actual_len = resp
                            .content_length()
                            .map(|c| c.max(next_len as u64))
                            .unwrap_or(next_len as u64) as i64;
                        drop(resp);
                        return self
                            .fetch_message_metadata_fallback(
                                account_id,
                                token,
                                gmail_msg_id,
                                actual_len,
                            )
                            .await;
                    }
                    buf.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(e) => {
                    self.record_5xx(account_id);
                    return Err(TransportError::Unavailable503(format!(
                        "stream message body: {e}"
                    )));
                }
            }
        }

        parse_gmail_full_json(&buf).map_err(|e| TransportError::BadRequest400(e.to_string()))
    }

    async fn apply_pending_op(
        &self,
        account_id: &str,
        token: &SecretString,
        op: &PendingOperation,
    ) -> Result<(), TransportError> {
        let encoded_thread = encode_path_segment(&op.gmail_thread_id);
        let (url, body) = match op.op_kind {
            PendingOpKind::MarkRead => (
                format!(
                    "{}/gmail/v1/users/me/threads/{}/modify",
                    self.api_base_url, encoded_thread
                ),
                Some(serde_json::json!({ "removeLabelIds": ["UNREAD"] })),
            ),
            PendingOpKind::MarkUnread => (
                format!(
                    "{}/gmail/v1/users/me/threads/{}/modify",
                    self.api_base_url, encoded_thread
                ),
                Some(serde_json::json!({ "addLabelIds": ["UNREAD"] })),
            ),
            PendingOpKind::Star => (
                format!(
                    "{}/gmail/v1/users/me/threads/{}/modify",
                    self.api_base_url, encoded_thread
                ),
                Some(serde_json::json!({ "addLabelIds": ["STARRED"] })),
            ),
            PendingOpKind::Unstar => (
                format!(
                    "{}/gmail/v1/users/me/threads/{}/modify",
                    self.api_base_url, encoded_thread
                ),
                Some(serde_json::json!({ "removeLabelIds": ["STARRED"] })),
            ),
            PendingOpKind::Archive => (
                format!(
                    "{}/gmail/v1/users/me/threads/{}/modify",
                    self.api_base_url, encoded_thread
                ),
                Some(serde_json::json!({ "removeLabelIds": ["INBOX"] })),
            ),
            PendingOpKind::Trash => (
                format!(
                    "{}/gmail/v1/users/me/threads/{}/trash",
                    self.api_base_url, encoded_thread
                ),
                None,
            ),
            PendingOpKind::Untrash => (
                format!(
                    "{}/gmail/v1/users/me/threads/{}/untrash",
                    self.api_base_url, encoded_thread
                ),
                None,
            ),
            PendingOpKind::AddLabel => {
                let lbl = op.gmail_label_id.as_deref().filter(|s| !s.is_empty()).ok_or_else(
                    || TransportError::BadRequest400("add_label missing gmail_label_id".into()),
                )?;
                (
                    format!(
                        "{}/gmail/v1/users/me/threads/{}/modify",
                        self.api_base_url, encoded_thread
                    ),
                    Some(serde_json::json!({ "addLabelIds": [lbl] })),
                )
            }
            PendingOpKind::RemoveLabel => {
                let lbl = op.gmail_label_id.as_deref().filter(|s| !s.is_empty()).ok_or_else(
                    || {
                        TransportError::BadRequest400(
                            "remove_label missing gmail_label_id".into(),
                        )
                    },
                )?;
                (
                    format!(
                        "{}/gmail/v1/users/me/threads/{}/modify",
                        self.api_base_url, encoded_thread
                    ),
                    Some(serde_json::json!({ "removeLabelIds": [lbl] })),
                )
            }
        };

        let resp = self
            .send_request(account_id, token, Method::POST, &url, body, 10)
            .await?;
        let _ = self.check_error_status(resp, false).await?;
        Ok(())
    }

    async fn get_draft(
        &self,
        account_id: &str,
        token: &SecretString,
        draft_id: &str,
    ) -> Result<Option<RemoteDraft>, TransportError> {
        let encoded_id = encode_path_segment(draft_id);
        let url = format!(
            "{}/gmail/v1/users/me/drafts/{}?format=full",
            self.api_base_url, encoded_id
        );
        let resp = self
            .send_request(account_id, token, Method::GET, &url, None, 60)
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let resp = self.check_error_status(resp, false).await?;
        let bytes = read_bounded_bytes_strict(resp, MAX_GMAIL_FULL_JSON_BYTES).await?;
        let parsed = parse_gmail_draft_json(&bytes)?;
        Ok(Some(parsed))
    }

    async fn get_draft_minimal(
        &self,
        account_id: &str,
        token: &SecretString,
        draft_id: &str,
    ) -> Result<Option<RemoteDraft>, TransportError> {
        let encoded_id = encode_path_segment(draft_id);
        let url = format!(
            "{}/gmail/v1/users/me/drafts/{}?format=minimal",
            self.api_base_url, encoded_id
        );
        let resp = self
            .send_request(account_id, token, Method::GET, &url, None, 20)
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let resp = self.check_error_status(resp, false).await?;
        let bytes = read_bounded_bytes_strict(resp, MAX_GMAIL_FULL_JSON_BYTES).await?;
        let parsed = parse_gmail_draft_json(&bytes)?;
        Ok(Some(parsed))
    }

    async fn create_draft(
        &self,
        account_id: &str,
        token: &SecretString,
        req: &DraftPayload,
    ) -> Result<RemoteDraft, TransportError> {
        let raw_mime = build_rich_rfc2822_message(req, &[])
            .map_err(|e| TransportError::BadRequest400(e.to_string()))?;
        self.create_draft_mime(account_id, token, req, &raw_mime).await
    }

    async fn create_draft_mime(
        &self,
        account_id: &str,
        token: &SecretString,
        req: &DraftPayload,
        raw_rfc2822: &[u8],
    ) -> Result<RemoteDraft, TransportError> {
        let use_media_upload = !req.attachments.is_empty() || raw_rfc2822.len() > 1_048_576;
        let resp = if use_media_upload {
            let url = format!(
                "{}/upload/gmail/v1/users/me/drafts?uploadType=media",
                self.api_base_url
            );
            self.send_request_inner(
                account_id,
                token,
                Method::POST,
                &url,
                None,
                Some(raw_rfc2822.to_vec()),
                10,
            )
            .await?
        } else {
            let encoded_raw = URL_SAFE_NO_PAD.encode(raw_rfc2822);
            let mut message_obj = serde_json::Map::new();
            message_obj.insert("raw".to_string(), serde_json::Value::String(encoded_raw));
            if let Some(ref tid) = req.thread_id {
                if !tid.trim().is_empty() {
                    message_obj
                        .insert("threadId".to_string(), serde_json::Value::String(tid.clone()));
                }
            }
            let body = serde_json::json!({ "message": message_obj });
            let url = format!("{}/gmail/v1/users/me/drafts", self.api_base_url);
            self.send_request(account_id, token, Method::POST, &url, Some(body), 10)
                .await?
        };
        let resp = self.check_error_status(resp, false).await?;
        let bytes = read_bounded_bytes_strict(resp, MAX_GMAIL_FULL_JSON_BYTES).await?;
        parse_created_or_updated_draft(&bytes, req)
    }

    async fn update_draft(
        &self,
        account_id: &str,
        token: &SecretString,
        draft_id: &str,
        req: &DraftPayload,
    ) -> Result<RemoteDraft, TransportError> {
        let raw_mime = build_rich_rfc2822_message(req, &[])
            .map_err(|e| TransportError::BadRequest400(e.to_string()))?;
        self.update_draft_mime(account_id, token, draft_id, req, &raw_mime)
            .await
    }

    async fn update_draft_mime(
        &self,
        account_id: &str,
        token: &SecretString,
        draft_id: &str,
        req: &DraftPayload,
        raw_rfc2822: &[u8],
    ) -> Result<RemoteDraft, TransportError> {
        let encoded_id = encode_path_segment(draft_id);
        let use_media_upload = !req.attachments.is_empty() || raw_rfc2822.len() > 1_048_576;
        let resp = if use_media_upload {
            let url = format!(
                "{}/upload/gmail/v1/users/me/drafts/{}?uploadType=media",
                self.api_base_url, encoded_id
            );
            self.send_request_inner(
                account_id,
                token,
                Method::PUT,
                &url,
                None,
                Some(raw_rfc2822.to_vec()),
                10,
            )
            .await?
        } else {
            let encoded_raw = URL_SAFE_NO_PAD.encode(raw_rfc2822);
            let mut message_obj = serde_json::Map::new();
            message_obj.insert("raw".to_string(), serde_json::Value::String(encoded_raw));
            if let Some(ref tid) = req.thread_id {
                if !tid.trim().is_empty() {
                    message_obj
                        .insert("threadId".to_string(), serde_json::Value::String(tid.clone()));
                }
            }
            let body = serde_json::json!({ "message": message_obj });
            let url = format!(
                "{}/gmail/v1/users/me/drafts/{}",
                self.api_base_url, encoded_id
            );
            self.send_request(account_id, token, Method::PUT, &url, Some(body), 10)
                .await?
        };
        let resp = self.check_error_status(resp, false).await?;
        let bytes = read_bounded_bytes_strict(resp, MAX_GMAIL_FULL_JSON_BYTES).await?;
        parse_created_or_updated_draft(&bytes, req)
    }

    async fn send_draft(
        &self,
        account_id: &str,
        token: &SecretString,
        draft_id: &str,
    ) -> Result<String, TransportError> {
        let url = format!("{}/gmail/v1/users/me/drafts/send", self.api_base_url);
        let body = serde_json::json!({ "id": draft_id });
        let resp = self
            .send_request(account_id, token, Method::POST, &url, Some(body), 100)
            .await?;
        let resp = self.check_error_status(resp, false).await?;
        let bytes = read_bounded_bytes_strict(resp, MAX_GMAIL_FULL_JSON_BYTES).await?;
        let parsed: GmailSentMessageJson = serde_json::from_slice(&bytes)
            .map_err(|e| TransportError::BadRequest400(format!("parse send_draft json: {e}")))?;
        if parsed.id.trim().is_empty() {
            return Err(TransportError::BadRequest400(
                "send_draft response missing message id".into(),
            ));
        }
        Ok(parsed.id)
    }

    async fn fetch_attachment_bytes(
        &self,
        account_id: &str,
        token: &SecretString,
        gmail_msg_id: &str,
        gmail_att_id: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, TransportError> {
        let enc_msg = encode_path_segment(gmail_msg_id);
        let enc_att = encode_path_segment(gmail_att_id);
        let url = format!(
            "{}/gmail/v1/users/me/messages/{}/attachments/{}",
            self.api_base_url, enc_msg, enc_att
        );
        let resp = self
            .send_request(account_id, token, Method::GET, &url, None, 20)
            .await?;
        let resp = self.check_error_status(resp, false).await?;
        // Base64 encoding adds ~34% overhead plus small JSON envelope.
        let json_cap = max_bytes.saturating_mul(2).saturating_add(4096);
        let bytes = read_bounded_bytes_strict(resp, json_cap).await?;
        let parsed: GmailAttachmentBodyJson = serde_json::from_slice(&bytes).map_err(|e| {
            TransportError::BadRequest400(format!("parse attachment json: {e}"))
        })?;
        let cleaned: String = parsed
            .data
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_ascii_whitespace() && *c != '=')
            .collect();
        let decoded = URL_SAFE_NO_PAD
            .decode(cleaned.as_bytes())
            .map_err(|e| TransportError::BadRequest400(format!("decode attachment base64: {e}")))?;
        if decoded.len() > max_bytes {
            return Err(TransportError::BadRequest400(format!(
                "attachment {} bytes exceeds limit {}",
                decoded.len(),
                max_bytes
            )));
        }
        Ok(decoded)
    }

    async fn create_user_label(
        &self,
        account_id: &str,
        token: &SecretString,
        name: &str,
    ) -> Result<RemoteLabel, TransportError> {
        let url = format!("{}/gmail/v1/users/me/labels", self.api_base_url);
        let body = serde_json::json!({
            "name": name,
            "labelListVisibility": "labelShow",
            "messageListVisibility": "show"
        });
        let resp = self
            .send_request(account_id, token, Method::POST, &url, Some(body), 10)
            .await?;
        let resp = self.check_error_status(resp, false).await?;
        let bytes = read_bounded_bytes_strict(resp, MAX_GMAIL_FULL_JSON_BYTES).await?;
        let parsed: GmailLabelJson = serde_json::from_slice(&bytes)
            .map_err(|e| TransportError::BadRequest400(format!("parse created label json: {e}")))?;
        Ok(RemoteLabel {
            gmail_label_id: parsed.id,
            name: parsed.name,
            label_type: LabelType::User,
        })
    }

    async fn rename_user_label(
        &self,
        account_id: &str,
        token: &SecretString,
        gmail_label_id: &str,
        new_name: &str,
    ) -> Result<RemoteLabel, TransportError> {
        let enc_id = encode_path_segment(gmail_label_id);
        let url = format!("{}/gmail/v1/users/me/labels/{}", self.api_base_url, enc_id);
        let body = serde_json::json!({ "name": new_name });
        let resp = self
            .send_request(account_id, token, Method::PATCH, &url, Some(body), 10)
            .await?;
        let resp = self.check_error_status(resp, false).await?;
        let bytes = read_bounded_bytes_strict(resp, MAX_GMAIL_FULL_JSON_BYTES).await?;
        let parsed: GmailLabelJson = serde_json::from_slice(&bytes)
            .map_err(|e| TransportError::BadRequest400(format!("parse renamed label json: {e}")))?;
        Ok(RemoteLabel {
            gmail_label_id: parsed.id,
            name: parsed.name,
            label_type: LabelType::User,
        })
    }

    async fn lookup_thread_by_web_token(
        &self,
        account_id: &str,
        token: &SecretString,
        web_token: &str,
    ) -> Result<Option<String>, TransportError> {
        let q_param: String = url::form_urlencoded::byte_serialize(web_token.as_bytes()).collect();
        let url = format!(
            "{}/gmail/v1/users/me/threads?q={}&maxResults=1",
            self.api_base_url, q_param
        );
        let resp = self
            .send_request(account_id, token, Method::GET, &url, None, 10)
            .await?;
        let resp = self.check_error_status(resp, false).await?;
        let bytes = read_bounded_bytes_strict(resp, MAX_GMAIL_FULL_JSON_BYTES).await?;
        let parsed: GmailThreadsListJson = serde_json::from_slice(&bytes)
            .map_err(|e| TransportError::BadRequest400(format!("parse thread search json: {e}")))?;
        Ok(parsed.threads.into_iter().next().map(|t| t.id))
    }
}

fn parse_retry_after_secs(resp: &Response) -> Option<u64> {
    resp.headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn is_google_rate_limit_403(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("ratelimitexceeded")
        || lower.contains("userratelimitexceeded")
        || lower.contains("rate_limit_exceeded")
        || lower.contains("quotaexceeded")
        || lower.contains("quota exceeded")
        || lower.contains("usagelimits")
}

fn encode_path_segment(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

async fn read_bounded_bytes(mut resp: Response, cap: usize) -> Result<Vec<u8>, TransportError> {
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| TransportError::Unavailable503(format!("read response chunk: {e}")))?
    {
        let remaining = cap.saturating_sub(out.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        out.extend_from_slice(&chunk[..take]);
        if out.len() >= cap {
            break;
        }
    }
    Ok(out)
}

async fn read_bounded_bytes_strict(
    mut resp: Response,
    cap: usize,
) -> Result<Vec<u8>, TransportError> {
    if let Some(cl) = resp.content_length() {
        if cl > cap as u64 {
            return Err(TransportError::BadRequest400(format!(
                "response content-length {cl} exceeds cap {cap}"
            )));
        }
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| TransportError::Unavailable503(format!("read response chunk: {e}")))?
    {
        if out.len().saturating_add(chunk.len()) > cap {
            return Err(TransportError::BadRequest400(format!(
                "response payload exceeded cap {cap}"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn parse_created_or_updated_draft(
    bytes: &[u8],
    req: &DraftPayload,
) -> Result<RemoteDraft, TransportError> {
    let raw: GmailDraftJson = serde_json::from_slice(bytes)
        .map_err(|e| TransportError::BadRequest400(format!("parse draft response json: {e}")))?;
    if raw.message.payload.is_some() {
        extract_remote_draft_from_struct(raw)
    } else {
        Ok(RemoteDraft {
            gmail_draft_id: raw.id,
            gmail_draft_message_id: raw.message.id,
            subject: req.subject.clone(),
            to_addrs: req.to_addrs.clone(),
            cc_addrs: req.cc_addrs.clone(),
            body_text: req.body_text.clone(),
            body_format: req.body_format,
            body_html: req.body_html.clone(),
        })
    }
}

fn parse_gmail_draft_json(bytes: &[u8]) -> Result<RemoteDraft, TransportError> {
    let raw: GmailDraftJson = serde_json::from_slice(bytes)
        .map_err(|e| TransportError::BadRequest400(format!("parse get_draft json: {e}")))?;
    extract_remote_draft_from_struct(raw)
}

fn extract_remote_draft_from_struct(raw: GmailDraftJson) -> Result<RemoteDraft, TransportError> {
    let mut subject = String::new();
    let mut to_addrs = Vec::new();
    let mut cc_addrs = Vec::new();
    let mut plain_parts = Vec::new();

    if let Some(ref root) = raw.message.payload {
        for h in &root.headers {
            if h.name.eq_ignore_ascii_case("Subject") {
                subject = h.value.trim().to_string();
            } else if h.name.eq_ignore_ascii_case("To") {
                to_addrs = split_addr_list(&h.value);
            } else if h.name.eq_ignore_ascii_case("Cc") {
                cc_addrs = split_addr_list(&h.value);
            }
        }
        collect_draft_plain_parts(root, &mut plain_parts);
    }

    Ok(RemoteDraft {
        gmail_draft_id: raw.id,
        gmail_draft_message_id: raw.message.id,
        subject,
        to_addrs,
        cc_addrs,
        body_text: plain_parts.join("\n"),
        body_format: DraftBodyFormat::Plain,
        body_html: None,
    })
}

fn collect_draft_plain_parts(part: &GmailDraftPart, out: &mut Vec<String>) {
    if part.mime_type.eq_ignore_ascii_case("text/plain") || part.mime_type.is_empty() {
        if let Some(data) = part.body.as_ref().and_then(|b| b.data.as_deref()) {
            let cleaned: String = data
                .chars()
                .filter(|c| !c.is_ascii_whitespace() && *c != '=')
                .collect();
            if let Ok(bytes) = URL_SAFE_NO_PAD.decode(cleaned.as_bytes()) {
                out.push(String::from_utf8_lossy(&bytes).into_owned());
            }
        }
    }
    for child in &part.parts {
        collect_draft_plain_parts(child, out);
    }
}

fn split_addr_list(raw: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in raw.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => {
                cur.push(ch);
                escaped = true;
            }
            '"' => {
                in_quotes = !in_quotes;
                cur.push(ch);
            }
            ',' if !in_quotes => {
                let t = cur.trim();
                if !t.is_empty() {
                    items.push(t.to_string());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let t = cur.trim();
    if !t.is_empty() {
        items.push(t.to_string());
    }
    items
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailProfileJson {
    email_address: String,
    history_id: String,
    #[serde(default)]
    messages_total: Option<i64>,
    #[serde(default)]
    threads_total: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct GmailLabelsListJson {
    #[serde(default)]
    labels: Vec<GmailLabelJson>,
}

#[derive(Debug, Deserialize)]
struct GmailLabelJson {
    id: String,
    name: String,
    #[serde(rename = "type", default)]
    label_type: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailHistoryListJson {
    #[serde(default)]
    history: Vec<GmailHistoryRecordJson>,
    next_page_token: Option<String>,
    history_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailHistoryRecordJson {
    #[serde(default)]
    messages_added: Vec<GmailHistoryMsgWrapJson>,
    #[serde(default)]
    messages_deleted: Vec<GmailHistoryMsgWrapJson>,
    #[serde(default)]
    labels_added: Vec<GmailHistoryLabelDeltaJson>,
    #[serde(default)]
    labels_removed: Vec<GmailHistoryLabelDeltaJson>,
}

#[derive(Debug, Deserialize)]
struct GmailHistoryMsgWrapJson {
    message: GmailMsgRefJson,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailHistoryLabelDeltaJson {
    message: GmailMsgRefJson,
    #[serde(default)]
    label_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct GmailMsgRefJson {
    id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailMessagesListJson {
    #[serde(default)]
    messages: Vec<GmailMsgRefJson>,
    next_page_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GmailDraftJson {
    id: String,
    message: GmailDraftMessageJson,
}

#[derive(Debug, Deserialize)]
struct GmailDraftMessageJson {
    id: String,
    payload: Option<GmailDraftPart>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailDraftPart {
    #[serde(default)]
    mime_type: String,
    #[serde(default)]
    headers: Vec<GmailDraftHeader>,
    body: Option<GmailDraftBody>,
    #[serde(default)]
    parts: Vec<GmailDraftPart>,
}

#[derive(Debug, Deserialize)]
struct GmailDraftHeader {
    name: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct GmailDraftBody {
    data: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GmailSentMessageJson {
    id: String,
}

#[derive(Debug, Deserialize)]
struct GmailAttachmentBodyJson {
    data: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GmailThreadsListJson {
    #[serde(default)]
    threads: Vec<GmailMsgRefJson>,
}
