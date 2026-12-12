use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use std::str::FromStr;

fn deserialize_secret_string<'de, D>(deserializer: D) -> Result<secrecy::SecretString, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    Ok(secrecy::SecretString::from(raw))
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StorageError {
    #[error("sqlite failure: {0}")]
    Sqlite(String),
    #[error("vault file io failure: {0}")]
    VaultIo(String),
    #[error("record not found: {0}")]
    NotFound(String),
    #[error("writer channel closed")]
    WriterClosed,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    #[error("unauthorized 401")]
    Unauthorized401,
    #[error("invalid_grant requires reauth")]
    InvalidGrant,
    #[error("rate limited 429 (retry_after={retry_after_secs:?})")]
    RateLimited429 { retry_after_secs: Option<u64> },
    #[error("upstream unavailable 503 / timeout: {0}")]
    Unavailable503(String),
    #[error("history expired 404")]
    HistoryExpired404,
    #[error("remote resource missing 404")]
    RemoteDeleted404,
    #[error("bad upstream payload 400: {0}")]
    BadRequest400(String),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalError {
    #[error("draft synced or altered externally")]
    SyncedExternally,
    #[error("duplicate send blocked within 600s window")]
    DuplicateWindow600s,
    #[error("external recipient confirmation required")]
    ExternalRecipientConfirmRequired,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AppError {
    #[error(transparent)]
    Approval(#[from] ApprovalError),
    #[error("kill switch active: {0:?}")]
    KillSwitchLocked(KillSwitchMode),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("rate limited internally")]
    RateLimited { retry_after_secs: u64 },
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error("unauthenticated: {0}")]
    Unauthenticated(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("validation error: {0}")]
    Validation(String),
}

impl AppError {
    /// Maps domain and boundary errors to canonical HTTP status codes.
    pub fn http_status_code(&self) -> u16 {
        match self {
            AppError::Unauthenticated(_) => 401,
            AppError::Forbidden(_) => 403,
            AppError::Storage(StorageError::NotFound(_)) => 404,
            AppError::Storage(
                StorageError::Sqlite(_) | StorageError::VaultIo(_) | StorageError::WriterClosed,
            ) => 500,
            AppError::Approval(
                ApprovalError::SyncedExternally | ApprovalError::DuplicateWindow600s,
            ) => 409,
            AppError::Conflict(_) => 409,
            AppError::Approval(ApprovalError::ExternalRecipientConfirmRequired) => 422,
            AppError::Validation(_) => 422,
            AppError::KillSwitchLocked(_) => 423,
            AppError::RateLimited { .. } => 429,
            AppError::Transport(TransportError::RateLimited429 { .. }) => 429,
            AppError::Transport(TransportError::BadRequest400(_)) => 502,
            AppError::Transport(TransportError::Unavailable503(_)) => 503,
            AppError::Transport(
                TransportError::Unauthorized401
                | TransportError::InvalidGrant
                | TransportError::HistoryExpired404,
            ) => 502,
            AppError::Transport(TransportError::RemoteDeleted404) => 404,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum KillSwitchMode {
    #[default]
    Normal,
    ReadOnly,
    FullFreeze,
}

impl KillSwitchMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            KillSwitchMode::Normal => "normal",
            KillSwitchMode::ReadOnly => "read_only",
            KillSwitchMode::FullFreeze => "full_freeze",
        }
    }

    pub fn as_u8(&self) -> u8 {
        match self {
            KillSwitchMode::Normal => 0,
            KillSwitchMode::ReadOnly => 1,
            KillSwitchMode::FullFreeze => 2,
        }
    }

    pub fn from_u8(val: u8) -> Self {
        match val {
            1 => KillSwitchMode::ReadOnly,
            2 => KillSwitchMode::FullFreeze,
            _ => KillSwitchMode::Normal,
        }
    }
}

impl FromStr for KillSwitchMode {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "normal" => Ok(KillSwitchMode::Normal),
            "read_only" => Ok(KillSwitchMode::ReadOnly),
            "full_freeze" => Ok(KillSwitchMode::FullFreeze),
            other => Err(AppError::Validation(format!(
                "invalid kill_switch_mode: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthMode {
    WorkspaceInternal,
    #[serde(rename = "testing_7d")]
    Testing7d,
}

impl OAuthMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            OAuthMode::WorkspaceInternal => "workspace_internal",
            OAuthMode::Testing7d => "testing_7d",
        }
    }
}

impl FromStr for OAuthMode {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "workspace_internal" => Ok(OAuthMode::WorkspaceInternal),
            "testing_7d" => Ok(OAuthMode::Testing7d),
            other => Err(AppError::Validation(format!("invalid oauth_mode: {other}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncStatus {
    Active,
    Backoff,
    NeedsReauth,
    Paused,
}

impl SyncStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            SyncStatus::Active => "active",
            SyncStatus::Backoff => "backoff",
            SyncStatus::NeedsReauth => "needs_reauth",
            SyncStatus::Paused => "paused",
        }
    }
}

impl FromStr for SyncStatus {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "active" => Ok(SyncStatus::Active),
            "backoff" => Ok(SyncStatus::Backoff),
            "needs_reauth" => Ok(SyncStatus::NeedsReauth),
            "paused" => Ok(SyncStatus::Paused),
            other => Err(AppError::Validation(format!("invalid sync_status: {other}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LabelType {
    System,
    User,
}

impl LabelType {
    pub fn as_str(&self) -> &'static str {
        match self {
            LabelType::System => "system",
            LabelType::User => "user",
        }
    }
}

impl FromStr for LabelType {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "system" => Ok(LabelType::System),
            "user" => Ok(LabelType::User),
            other => Err(AppError::Validation(format!("invalid label_type: {other}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AiPriority {
    P0,
    P1,
    P2,
    P3,
}

impl AiPriority {
    pub fn as_str(&self) -> &'static str {
        match self {
            AiPriority::P0 => "P0",
            AiPriority::P1 => "P1",
            AiPriority::P2 => "P2",
            AiPriority::P3 => "P3",
        }
    }
}

impl FromStr for AiPriority {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_uppercase().as_str() {
            "P0" => Ok(AiPriority::P0),
            "P1" => Ok(AiPriority::P1),
            "P2" => Ok(AiPriority::P2),
            "P3" => Ok(AiPriority::P3),
            _ => Err(AppError::Validation(format!("invalid ai_priority: {s}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProposedAction {
    #[default]
    None,
    Archive,
    Trash,
}

impl ProposedAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProposedAction::None => "none",
            ProposedAction::Archive => "archive",
            ProposedAction::Trash => "trash",
        }
    }
}

impl FromStr for ProposedAction {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "none" => Ok(ProposedAction::None),
            "archive" => Ok(ProposedAction::Archive),
            "trash" => Ok(ProposedAction::Trash),
            other => Err(AppError::Validation(format!(
                "invalid proposed_action: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageCategory {
    Knowledge,
    Newsletter,
    Action,
    Trash,
    Archive,
    Other,
}

impl TriageCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            TriageCategory::Knowledge => "knowledge",
            TriageCategory::Newsletter => "newsletter",
            TriageCategory::Action => "action",
            TriageCategory::Trash => "trash",
            TriageCategory::Archive => "archive",
            TriageCategory::Other => "other",
        }
    }
}

impl FromStr for TriageCategory {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "knowledge" => Ok(TriageCategory::Knowledge),
            "newsletter" => Ok(TriageCategory::Newsletter),
            "action" => Ok(TriageCategory::Action),
            "trash" => Ok(TriageCategory::Trash),
            "archive" => Ok(TriageCategory::Archive),
            "other" => Ok(TriageCategory::Other),
            other => Err(AppError::Validation(format!(
                "invalid triage_category: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DraftBodyFormat {
    #[default]
    Plain,
    Markdown,
    Html,
}

impl DraftBodyFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            DraftBodyFormat::Plain => "plain",
            DraftBodyFormat::Markdown => "markdown",
            DraftBodyFormat::Html => "html",
        }
    }
}

impl FromStr for DraftBodyFormat {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "plain" => Ok(DraftBodyFormat::Plain),
            "markdown" => Ok(DraftBodyFormat::Markdown),
            "html" => Ok(DraftBodyFormat::Html),
            other => Err(AppError::Validation(format!(
                "invalid body_format: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DraftKind {
    #[default]
    NewOrReply,
    ReplyAll,
    Forward,
}

impl DraftKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            DraftKind::NewOrReply => "new_or_reply",
            DraftKind::ReplyAll => "reply_all",
            DraftKind::Forward => "forward",
        }
    }
}

impl FromStr for DraftKind {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "new_or_reply" => Ok(DraftKind::NewOrReply),
            "reply_all" => Ok(DraftKind::ReplyAll),
            "forward" => Ok(DraftKind::Forward),
            other => Err(AppError::Validation(format!("invalid draft_kind: {other}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CeoReviewStatus {
    #[default]
    Unreviewed,
    Approved,
    Rejected,
}

impl CeoReviewStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            CeoReviewStatus::Unreviewed => "unreviewed",
            CeoReviewStatus::Approved => "approved",
            CeoReviewStatus::Rejected => "rejected",
        }
    }
}

impl FromStr for CeoReviewStatus {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "unreviewed" => Ok(CeoReviewStatus::Unreviewed),
            "approved" => Ok(CeoReviewStatus::Approved),
            "rejected" => Ok(CeoReviewStatus::Rejected),
            other => Err(AppError::Validation(format!(
                "invalid ceo_review_status: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SenderClassification {
    Vip,
    Colleague,
    Vendor,
    Newsletter,
    PromoSpam,
    Automated,
}

impl SenderClassification {
    pub fn as_str(&self) -> &'static str {
        match self {
            SenderClassification::Vip => "vip",
            SenderClassification::Colleague => "colleague",
            SenderClassification::Vendor => "vendor",
            SenderClassification::Newsletter => "newsletter",
            SenderClassification::PromoSpam => "promo_spam",
            SenderClassification::Automated => "automated",
        }
    }
}

impl FromStr for SenderClassification {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "vip" => Ok(SenderClassification::Vip),
            "colleague" => Ok(SenderClassification::Colleague),
            "vendor" => Ok(SenderClassification::Vendor),
            "newsletter" => Ok(SenderClassification::Newsletter),
            "promo_spam" => Ok(SenderClassification::PromoSpam),
            "automated" => Ok(SenderClassification::Automated),
            other => Err(AppError::Validation(format!(
                "invalid sender classification: {other}"
            ))),
        }
    }
}

/// Validates that forbidden `bcc` / `bcc_addrs` fields were not supplied on draft requests (`422`).
pub fn validate_no_bcc(
    bcc: &Option<serde_json::Value>,
    bcc_addrs: &Option<serde_json::Value>,
) -> Result<(), AppError> {
    if matches!(bcc, Some(v) if !v.is_null()) || matches!(bcc_addrs, Some(v) if !v.is_null()) {
        return Err(AppError::Validation(
            "bcc recipients are prohibited by EmailBridge security policy".to_string(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftAttachmentRef {
    pub upload_id: String,
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: i64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftUploadDto {
    pub upload_id: String,
    pub account_id: String,
    pub uploaded_by: String,
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub storage_relpath: String,
    pub linked_approval_id: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageAction {
    Archive,
    Trash,
    DismissProposal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingOpKind {
    MarkRead,
    MarkUnread,
    Star,
    Unstar,
    Archive,
    Trash,
    Untrash,
    AddLabel,
    RemoveLabel,
}

impl PendingOpKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            PendingOpKind::MarkRead => "mark_read",
            PendingOpKind::MarkUnread => "mark_unread",
            PendingOpKind::Star => "star",
            PendingOpKind::Unstar => "unstar",
            PendingOpKind::Archive => "archive",
            PendingOpKind::Trash => "trash",
            PendingOpKind::Untrash => "untrash",
            PendingOpKind::AddLabel => "add_label",
            PendingOpKind::RemoveLabel => "remove_label",
        }
    }
}

impl FromStr for PendingOpKind {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "mark_read" => Ok(PendingOpKind::MarkRead),
            "mark_unread" => Ok(PendingOpKind::MarkUnread),
            "star" => Ok(PendingOpKind::Star),
            "unstar" => Ok(PendingOpKind::Unstar),
            "archive" => Ok(PendingOpKind::Archive),
            "trash" => Ok(PendingOpKind::Trash),
            "untrash" => Ok(PendingOpKind::Untrash),
            "add_label" => Ok(PendingOpKind::AddLabel),
            "remove_label" => Ok(PendingOpKind::RemoveLabel),
            other => Err(AppError::Validation(format!(
                "invalid pending_op_kind: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingOpStatus {
    Pending,
    InFlight,
    Acked,
    FailedPermanent,
    AbortedRemoteDeleted,
}

impl PendingOpStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            PendingOpStatus::Pending => "pending",
            PendingOpStatus::InFlight => "in_flight",
            PendingOpStatus::Acked => "acked",
            PendingOpStatus::FailedPermanent => "failed_permanent",
            PendingOpStatus::AbortedRemoteDeleted => "aborted_remote_deleted",
        }
    }
}

impl FromStr for PendingOpStatus {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(PendingOpStatus::Pending),
            "in_flight" => Ok(PendingOpStatus::InFlight),
            "acked" => Ok(PendingOpStatus::Acked),
            "failed_permanent" => Ok(PendingOpStatus::FailedPermanent),
            "aborted_remote_deleted" => Ok(PendingOpStatus::AbortedRemoteDeleted),
            other => Err(AppError::Validation(format!(
                "invalid pending_op_status: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DraftStatus {
    PendingCeo,
    ApprovedSending,
    Sent,
    Dismissed,
    SyncedExternally,
}

impl DraftStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            DraftStatus::PendingCeo => "pending_ceo",
            DraftStatus::ApprovedSending => "approved_sending",
            DraftStatus::Sent => "sent",
            DraftStatus::Dismissed => "dismissed",
            DraftStatus::SyncedExternally => "synced_externally",
        }
    }
}

impl FromStr for DraftStatus {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending_ceo" => Ok(DraftStatus::PendingCeo),
            "approved_sending" => Ok(DraftStatus::ApprovedSending),
            "sent" => Ok(DraftStatus::Sent),
            "dismissed" => Ok(DraftStatus::Dismissed),
            "synced_externally" => Ok(DraftStatus::SyncedExternally),
            other => Err(AppError::Validation(format!(
                "invalid draft_status: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKey {
    Unread,
    Starred,
    Archived,
    Trashed,
    Label(String),
}

impl FieldKey {
    pub fn to_db_string(&self) -> String {
        match self {
            FieldKey::Unread => "unread".to_string(),
            FieldKey::Starred => "starred".to_string(),
            FieldKey::Archived => "archived".to_string(),
            FieldKey::Trashed => "trashed".to_string(),
            FieldKey::Label(id) => format!("label:{id}"),
        }
    }
}

impl fmt::Display for FieldKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_db_string())
    }
}

impl FromStr for FieldKey {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "unread" => Ok(FieldKey::Unread),
            "starred" => Ok(FieldKey::Starred),
            "archived" => Ok(FieldKey::Archived),
            "trashed" => Ok(FieldKey::Trashed),
            other => {
                if let Some(id) = other.strip_prefix("label:") {
                    if id.is_empty() {
                        return Err(AppError::Validation(
                            "empty label id in field_key".to_string(),
                        ));
                    }
                    Ok(FieldKey::Label(id.to_string()))
                } else {
                    Err(AppError::Validation(format!("invalid field_key: {other}")))
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageItem {
    pub thread_pk: i64,
    pub action: TriageAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsgLabelDelta {
    pub gmail_msg_id: String,
    pub added_label_ids: Vec<String>,
    pub removed_label_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMetaInput {
    pub gmail_att_id: String,
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: i64,
    pub is_inline: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingOperation {
    pub op_id: i64,
    pub account_id: String,
    pub thread_pk: i64,
    pub gmail_thread_id: String,
    pub field_key: FieldKey,
    pub op_kind: PendingOpKind,
    pub gmail_label_id: Option<String>,
    pub attempts: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewPendingOp {
    pub account_id: String,
    pub thread_pk: i64,
    pub field_key: FieldKey,
    pub op_kind: PendingOpKind,
    pub gmail_label_id: Option<String>,
    pub now_epoch: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewDraftApproval {
    pub account_id: String,
    pub thread_pk: Option<i64>,
    pub gmail_draft_id: String,
    pub gmail_draft_message_id: String,
    pub subject: String,
    pub to_addrs: Vec<String>,
    pub cc_addrs: Vec<String>,
    pub body_text: String,
    #[serde(default)]
    pub body_format: DraftBodyFormat,
    #[serde(default)]
    pub body_html: Option<String>,
    #[serde(default)]
    pub attachments: Vec<DraftAttachmentRef>,
    #[serde(default)]
    pub draft_kind: DraftKind,
    #[serde(default)]
    pub source_message_pk: Option<i64>,
    #[serde(default)]
    pub content_sha256: String,
    pub has_external_recipient: bool,
    pub created_by: String,
    pub now_epoch: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdempotencyAcquireReq {
    pub approval_id: String,
    pub idempotency_key: String,
    pub account_id: String,
    pub request_sha256: String,
    pub now_epoch: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileCheckpoint {
    pub start_history_id: String,
    pub next_page_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StuckApprovalRecord {
    pub approval_id: String,
    pub account_id: String,
    pub thread_pk: Option<i64>,
    pub gmail_draft_id: String,
    pub gmail_draft_message_id: String,
    pub active_idempotency_key: String,
    pub expected_request_sha256: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountProfile {
    pub email: String,
    pub history_id: String,
    #[serde(default)]
    pub messages_total: Option<i64>,
    #[serde(default)]
    pub threads_total: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteLabel {
    pub gmail_label_id: String,
    pub name: String,
    pub label_type: LabelType,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryPage {
    pub added_msg_ids: Vec<String>,
    pub deleted_msg_ids: Vec<String>,
    pub label_deltas: Vec<MsgLabelDelta>,
    pub next_page_token: Option<String>,
    pub latest_history_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageIdPage {
    pub gmail_msg_ids: Vec<String>,
    pub next_page_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedTextMessage {
    pub gmail_msg_id: String,
    pub gmail_thread_id: String,
    pub rfc_message_id: Option<String>,
    pub subject: String,
    pub snippet: String,
    pub from_addr: String,
    pub reply_to_addr: Option<String>,
    pub to_addrs: Vec<String>,
    pub cc_addrs: Vec<String>,
    pub sent_at: i64,
    pub latest_text: String,
    pub quoted_text: String,
    pub raw_size_bytes: i64,
    pub label_ids: Vec<String>,
    pub attachments: Vec<AttachmentMetaInput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteDraft {
    pub gmail_draft_id: String,
    pub gmail_draft_message_id: String,
    pub subject: String,
    pub to_addrs: Vec<String>,
    pub cc_addrs: Vec<String>,
    pub body_text: String,
    #[serde(default)]
    pub body_format: DraftBodyFormat,
    #[serde(default)]
    pub body_html: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftPayload {
    pub thread_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub subject: String,
    pub to_addrs: Vec<String>,
    pub cc_addrs: Vec<String>,
    pub body_text: String,
    #[serde(default)]
    pub body_format: DraftBodyFormat,
    #[serde(default)]
    pub body_html: Option<String>,
    #[serde(default)]
    pub attachments: Vec<DraftAttachmentRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftFinalContent {
    pub subject: String,
    pub to_addrs: Vec<String>,
    pub cc_addrs: Vec<String>,
    pub body_text: String,
    #[serde(default)]
    pub body_format: DraftBodyFormat,
    #[serde(default)]
    pub body_html: Option<String>,
    #[serde(default)]
    pub attachments: Vec<DraftAttachmentRef>,
    #[serde(default)]
    pub content_sha256: String,
    pub has_external_recipient: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkceStateRecord {
    pub verifier: String,
    pub account_id: String,
    pub oauth_mode: OAuthMode,
    pub redirect_uri: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplyTargetDto {
    pub reply_addr: String,
    pub rfc_message_id: Option<String>,
    pub gmail_thread_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncChanges {
    pub upsert_messages: Vec<ParsedTextMessage>,
    pub deleted_msg_ids: Vec<String>,
    pub label_deltas: Vec<MsgLabelDelta>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcStats {
    pub purged_idem: usize,
    pub purged_sessions: usize,
    pub purged_ops: usize,
    pub checkpointed_truncate: bool,
}

// ---------------------------------------------------------------------------
// HTTP / CLI DTOs (API_AND_DB_CONTRACT.md §3.1)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct AuthLoginReq {
    #[serde(deserialize_with = "deserialize_secret_string")]
    pub passphrase: secrecy::SecretString,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthSessionRes {
    pub authenticated: bool,
    pub tailscale_user: String,
    pub csrf_token: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthDetailRes {
    pub status: String,
    pub kill_switch_mode: KillSwitchMode,
    pub accounts_total: usize,
    pub needs_reauth_accounts: Vec<String>,
    pub oldest_sync_age_secs: Option<i64>,
    pub last_backup_age_secs: Option<i64>,
    pub pending_ops_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSummaryDto {
    pub account_id: String,
    pub email: String,
    pub oauth_mode: OAuthMode,
    pub sync_status: SyncStatus,
    pub last_sync_at: Option<i64>,
    pub last_error_code: Option<String>,
    #[serde(default)]
    pub synced_messages_count: i64,
    #[serde(default)]
    pub synced_threads_count: i64,
    #[serde(default)]
    pub unread_threads_count: i64,
    #[serde(default)]
    pub synced_raw_size_bytes: i64,
    #[serde(default)]
    pub synced_text_size_bytes: i64,
    #[serde(default)]
    pub remote_messages_total: Option<i64>,
    #[serde(default)]
    pub remote_threads_total: Option<i64>,
    #[serde(default)]
    pub remote_profile_updated_at: Option<i64>,
    #[serde(default)]
    pub has_reconcile_checkpoint: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct LocalStorageStatsDto {
    pub db_file_bytes: u64,
    pub wal_file_bytes: u64,
    pub shm_file_bytes: u64,
    pub total_sqlite_bytes: u64,
    pub sqlite_logical_bytes: u64,
    pub sqlite_freelist_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct VaultTotalsDto {
    pub synced_messages_count: i64,
    pub synced_threads_count: i64,
    pub unread_threads_count: i64,
    pub remote_messages_total: Option<i64>,
    pub remote_threads_total: Option<i64>,
    pub remote_accounts_known: usize,
    pub synced_raw_size_bytes: i64,
    pub synced_text_size_bytes: i64,
    pub trash_proposed_threads: i64,
    pub trash_proposed_raw_size_bytes: i64,
    pub knowledge_labeled_threads: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultStatsRes {
    pub accounts: Vec<AccountSummaryDto>,
    pub totals: VaultTotalsDto,
    pub storage: LocalStorageStatsDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthStartReq {
    pub account_id: Option<String>,
    pub oauth_mode: OAuthMode,
    pub redirect_uri: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthStartRes {
    pub account_id: String,
    pub auth_url: String,
    pub state: String,
    pub redirect_uri: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthCompleteReq {
    pub state: String,
    pub code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ThreadListQuery {
    pub account_id: Option<String>,
    pub label: Option<String>,
    pub ai_priority: Option<AiPriority>,
    pub proposed_action: Option<ProposedAction>,
    pub q: Option<String>,
    pub since: Option<i64>,
    #[serde(default)]
    pub note_prefix: Option<String>,
    #[serde(default)]
    pub needs_triage: Option<bool>,
    #[serde(default)]
    pub triage_category: Option<TriageCategory>,
    #[serde(default)]
    pub sender_domain: Option<String>,
    #[serde(default)]
    pub ceo_review_status: Option<CeoReviewStatus>,
    #[serde(default)]
    pub due_before: Option<i64>,
    pub cursor: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagedThreadsRes {
    pub items: Vec<ThreadSummaryDto>,
    pub next_cursor: Option<String>,
    pub total_approx: usize,
    #[serde(default)]
    pub total_size_bytes: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadSummaryDto {
    pub thread_pk: i64,
    pub account_id: String,
    pub email: String,
    pub gmail_thread_id: String,
    pub gmail_web_url: String,
    pub subject: String,
    pub snippet: String,
    pub last_message_at: i64,
    pub message_count: i64,
    pub is_unread: bool,
    pub is_starred: bool,
    pub is_trashed: bool,
    pub ai_priority: Option<AiPriority>,
    pub proposed_action: ProposedAction,
    pub ai_triage_note: Option<String>,
    #[serde(default)]
    pub triage_category: Option<TriageCategory>,
    #[serde(default)]
    pub ai_summary: Option<String>,
    #[serde(default)]
    pub ai_rationale: Option<String>,
    #[serde(default)]
    pub ai_confidence: Option<i64>,
    #[serde(default)]
    pub action_due_at: Option<i64>,
    #[serde(default)]
    pub ai_triaged_msg_at: Option<i64>,
    #[serde(default)]
    pub last_sender_email: String,
    #[serde(default)]
    pub last_sender_domain: String,
    #[serde(default)]
    pub ceo_review_status: CeoReviewStatus,
    #[serde(default)]
    pub ceo_feedback_note: Option<String>,
    #[serde(default)]
    pub total_size_bytes: i64,
    pub labels: Vec<LabelDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelDto {
    pub gmail_label_id: String,
    pub name: String,
    pub label_type: LabelType,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadDetailRes {
    pub thread: ThreadSummaryDto,
    pub messages: Vec<MessageTextDto>,
    pub attachments: Vec<AttachmentMetaDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageTextDto {
    pub message_pk: i64,
    pub gmail_msg_id: String,
    pub subject: String,
    pub from_addr: String,
    pub reply_to_addr: Option<String>,
    pub to_addrs: Vec<String>,
    pub cc_addrs: Vec<String>,
    pub sent_at: i64,
    pub latest_text: String,
    pub quoted_text: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMetaDto {
    pub attachment_id: i64,
    pub message_pk: i64,
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: i64,
    pub is_inline: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchAiNoteReq {
    pub ai_priority: Option<AiPriority>,
    pub proposed_action: ProposedAction,
    pub ai_triage_note: Option<String>,
    #[serde(default)]
    pub triage_category: Option<TriageCategory>,
    #[serde(default)]
    pub ai_summary: Option<String>,
    #[serde(default)]
    pub ai_rationale: Option<String>,
    #[serde(default)]
    pub ai_confidence: Option<i64>,
    #[serde(default)]
    pub action_due_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchAiTriageItem {
    pub thread_pk: i64,
    pub ai_priority: Option<AiPriority>,
    pub proposed_action: ProposedAction,
    pub ai_triage_note: Option<String>,
    #[serde(default)]
    pub triage_category: Option<TriageCategory>,
    #[serde(default)]
    pub ai_summary: Option<String>,
    #[serde(default)]
    pub ai_rationale: Option<String>,
    #[serde(default)]
    pub ai_confidence: Option<i64>,
    #[serde(default)]
    pub action_due_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchAiTriageReq {
    pub items: Vec<BatchAiTriageItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CeoReviewReq {
    pub status: CeoReviewStatus,
    #[serde(default)]
    pub feedback_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateLabelReq {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenameLabelReq {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveUrlQuery {
    pub url: String,
    #[serde(default)]
    pub account_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitiesRes {
    pub api_version: String,
    pub schema_version: i64,
    pub phase: String,
    pub commands: Vec<String>,
    pub limits: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderProfileDto {
    pub profile_id: String,
    pub account_id: String,
    pub match_kind: String,
    pub match_value: String,
    pub classification: SenderClassification,
    pub default_priority: Option<AiPriority>,
    pub default_proposed_action: Option<ProposedAction>,
    pub notes: String,
    pub updated_by: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertSenderProfileReq {
    pub account_id: String,
    pub match_kind: String,
    pub match_value: String,
    pub classification: SenderClassification,
    #[serde(default)]
    pub default_priority: Option<AiPriority>,
    #[serde(default)]
    pub default_proposed_action: Option<ProposedAction>,
    #[serde(default)]
    pub notes: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopSenderStatDto {
    pub account_id: String,
    pub sender_email: String,
    pub sender_domain: String,
    pub message_count: i64,
    pub thread_count: i64,
    pub total_raw_bytes: i64,
    pub last_sent_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentActionLogDto {
    pub action_id: i64,
    pub actor_role: String,
    pub command: String,
    pub account_id: Option<String>,
    pub target_type: String,
    pub target_id: String,
    pub summary: String,
    pub rationale: String,
    pub diff_json: serde_json::Value,
    pub status: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewAgentActionLog {
    pub actor_role: String,
    pub command: String,
    pub account_id: Option<String>,
    pub target_type: String,
    pub target_id: String,
    pub summary: String,
    pub rationale: String,
    pub diff_json: serde_json::Value,
    pub status: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedbackItemDto {
    pub item_kind: String,
    pub id: String,
    pub account_id: String,
    pub title: String,
    pub ceo_review_status: String,
    pub ceo_feedback_note: Option<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchTriageReq {
    pub items: Vec<TriageItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelOpReq {
    pub op_kind: PendingOpKind,
    pub gmail_label_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateDraftReq {
    pub account_id: String,
    pub thread_pk: Option<i64>,
    pub subject: String,
    pub to_addrs: Vec<String>,
    pub cc_addrs: Option<Vec<String>>,
    pub body_text: String,
    #[serde(default)]
    pub body_format: DraftBodyFormat,
    #[serde(default)]
    pub attachment_upload_ids: Vec<String>,
    #[serde(default)]
    pub draft_kind: DraftKind,
    #[serde(default)]
    pub source_message_pk: Option<i64>,
    #[serde(default)]
    pub forward_attachment_ids: Vec<i64>,
    #[serde(default)]
    pub bcc: Option<serde_json::Value>,
    #[serde(default)]
    pub bcc_addrs: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PatchDraftReq {
    pub subject: Option<String>,
    pub to_addrs: Option<Vec<String>>,
    pub cc_addrs: Option<Vec<String>>,
    pub body_text: Option<String>,
    #[serde(default)]
    pub body_format: Option<DraftBodyFormat>,
    #[serde(default)]
    pub attachment_upload_ids: Option<Vec<String>>,
    #[serde(default)]
    pub bcc: Option<serde_json::Value>,
    #[serde(default)]
    pub bcc_addrs: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproveSendReq {
    pub idempotency_key: String,
    pub subject: Option<String>,
    pub to_addrs: Option<Vec<String>>,
    pub cc_addrs: Option<Vec<String>>,
    pub body_text: Option<String>,
    #[serde(default)]
    pub body_format: Option<DraftBodyFormat>,
    #[serde(default)]
    pub attachment_upload_ids: Option<Vec<String>>,
    #[serde(default)]
    pub bcc: Option<serde_json::Value>,
    #[serde(default)]
    pub bcc_addrs: Option<serde_json::Value>,
    #[serde(default)]
    pub confirm_external_recipient: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftApprovalDto {
    pub approval_id: String,
    pub account_id: String,
    pub thread_pk: Option<i64>,
    pub gmail_draft_id: String,
    pub gmail_draft_message_id: String,
    pub subject: String,
    pub to_addrs: Vec<String>,
    pub cc_addrs: Vec<String>,
    pub body_text: String,
    #[serde(default)]
    pub body_format: DraftBodyFormat,
    #[serde(default)]
    pub body_html: Option<String>,
    #[serde(default)]
    pub attachments: Vec<DraftAttachmentRef>,
    #[serde(default)]
    pub draft_kind: DraftKind,
    #[serde(default)]
    pub source_message_pk: Option<i64>,
    #[serde(default)]
    pub content_sha256: String,
    #[serde(default)]
    pub ceo_feedback_note: Option<String>,
    pub has_external_recipient: bool,
    pub status: DraftStatus,
    pub created_by: String,
    pub gmail_sent_msg_id: Option<String>,
    pub updated_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_policy_route: Option<SendPolicyRoute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_eligibility: Option<PolicyEligibilityDto>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendPolicyRoute {
    CeoWeb,
    ScheduledProfile,
    Whitelist,
    ChatConfirmStandard,
}

impl SendPolicyRoute {
    pub fn as_str(&self) -> &'static str {
        match self {
            SendPolicyRoute::CeoWeb => "ceo_web",
            SendPolicyRoute::ScheduledProfile => "scheduled_profile",
            SendPolicyRoute::Whitelist => "whitelist",
            SendPolicyRoute::ChatConfirmStandard => "chat_confirm_standard",
        }
    }
}

impl FromStr for SendPolicyRoute {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ceo_web" => Ok(SendPolicyRoute::CeoWeb),
            "scheduled_profile" => Ok(SendPolicyRoute::ScheduledProfile),
            "whitelist" => Ok(SendPolicyRoute::Whitelist),
            "chat_confirm_standard" => Ok(SendPolicyRoute::ChatConfirmStandard),
            other => Err(AppError::Validation(format!(
                "invalid send_policy_route: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendPolicyRuleKind {
    ScheduledProfile,
    WhitelistEmail,
    WhitelistDomain,
}

impl SendPolicyRuleKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            SendPolicyRuleKind::ScheduledProfile => "scheduled_profile",
            SendPolicyRuleKind::WhitelistEmail => "whitelist_email",
            SendPolicyRuleKind::WhitelistDomain => "whitelist_domain",
        }
    }
}

impl FromStr for SendPolicyRuleKind {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "scheduled_profile" => Ok(SendPolicyRuleKind::ScheduledProfile),
            "whitelist_email" => Ok(SendPolicyRuleKind::WhitelistEmail),
            "whitelist_domain" => Ok(SendPolicyRuleKind::WhitelistDomain),
            other => Err(AppError::Validation(format!(
                "invalid send_policy_rule_kind: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyExecutionContext {
    InteractiveChat,
    ScheduledRunner,
    WhitelistAuto,
}

impl PolicyExecutionContext {
    pub fn as_str(&self) -> &'static str {
        match self {
            PolicyExecutionContext::InteractiveChat => "interactive_chat",
            PolicyExecutionContext::ScheduledRunner => "scheduled_runner",
            PolicyExecutionContext::WhitelistAuto => "whitelist_auto",
        }
    }
}

impl FromStr for PolicyExecutionContext {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "interactive_chat" => Ok(PolicyExecutionContext::InteractiveChat),
            "scheduled_runner" => Ok(PolicyExecutionContext::ScheduledRunner),
            "whitelist_auto" => Ok(PolicyExecutionContext::WhitelistAuto),
            other => Err(AppError::Validation(format!(
                "invalid execution_context: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAuditStatus {
    InFlight,
    Sent,
    Uncertain,
    Denied,
}

impl PolicyAuditStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            PolicyAuditStatus::InFlight => "in_flight",
            PolicyAuditStatus::Sent => "sent",
            PolicyAuditStatus::Uncertain => "uncertain",
            PolicyAuditStatus::Denied => "denied",
        }
    }
}

impl FromStr for PolicyAuditStatus {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "in_flight" => Ok(PolicyAuditStatus::InFlight),
            "sent" => Ok(PolicyAuditStatus::Sent),
            "uncertain" => Ok(PolicyAuditStatus::Uncertain),
            "denied" => Ok(PolicyAuditStatus::Denied),
            other => Err(AppError::Validation(format!(
                "invalid policy audit status: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendPolicyRuleDto {
    pub rule_id: String,
    pub account_id: String,
    pub rule_kind: SendPolicyRuleKind,
    pub pattern_or_slug: String,
    pub locked_to: Vec<String>,
    pub max_per_hour: i64,
    pub max_per_day: i64,
    pub enabled: bool,
    pub created_by_ceo: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSendPolicyRuleReq {
    pub account_id: String,
    pub rule_kind: SendPolicyRuleKind,
    pub pattern_or_slug: String,
    #[serde(default)]
    pub locked_to: Vec<String>,
    pub max_per_hour: Option<i64>,
    pub max_per_day: Option<i64>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct UpdateSendPolicyRuleReq {
    pub pattern_or_slug: Option<String>,
    pub locked_to: Option<Vec<String>>,
    pub max_per_hour: Option<i64>,
    pub max_per_day: Option<i64>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatConfirmToggleReq {
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveSendPoliciesRes {
    pub chat_confirm_enabled: bool,
    pub account_max_per_hour: usize,
    pub chat_confirm_max_per_hour: usize,
    pub rules: Vec<SendPolicyRuleDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEligibilityDto {
    pub whitelist_eligible: bool,
    pub matching_rule_ids: Vec<String>,
    pub unmatched_recipients: Vec<String>,
    pub chat_confirm_eligible: bool,
    pub chat_confirm_blocked_reason: Option<String>,
    pub account_hourly_remaining: usize,
    pub chat_confirm_hourly_remaining: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyCheckRes {
    pub approval_id: String,
    pub account_id: String,
    pub status: DraftStatus,
    pub content_sha256: String,
    pub updated_at: i64,
    pub eligibility: PolicyEligibilityDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySendReq {
    pub policy_route: SendPolicyRoute,
    #[serde(default)]
    pub rule_id: Option<String>,
    #[serde(default)]
    pub cycle_key: Option<String>,
    #[serde(default)]
    pub expected_content_sha256: Option<String>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub bcc: Option<serde_json::Value>,
    #[serde(default)]
    pub bcc_addrs: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendPolicyAuditDto {
    pub audit_id: i64,
    pub approval_id: String,
    pub account_id: String,
    pub policy_route: SendPolicyRoute,
    pub rule_id: Option<String>,
    pub cycle_key: Option<String>,
    pub content_sha256: String,
    pub execution_context: PolicyExecutionContext,
    pub recipients: Vec<String>,
    pub gmail_sent_msg_id: Option<String>,
    pub status: PolicyAuditStatus,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewPolicyAuditAttempt {
    pub approval_id: String,
    pub account_id: String,
    pub policy_route: SendPolicyRoute,
    pub rule_id: Option<String>,
    pub cycle_key: Option<String>,
    pub content_sha256: String,
    pub execution_context: PolicyExecutionContext,
    pub recipients: Vec<String>,
    pub status: PolicyAuditStatus,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendReceiptDto {
    pub approval_id: String,
    pub gmail_sent_msg_id: Option<String>,
    pub sent_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DismissDraftReq {
    #[serde(default)]
    pub ceo_feedback_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchDismissReq {
    pub approval_ids: Vec<String>,
    #[serde(default)]
    pub ceo_feedback_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSwitchReq {
    pub mode: KillSwitchMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncTriggerRes {
    pub started: bool,
    pub accounts_queued: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecDigestRes {
    pub lines: Vec<String>,
    pub reauth_alerts: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    #[test]
    fn tdd_u11_app_error_http_status_mapping() {
        assert_eq!(AppError::Unauthenticated("bad cookie".into()).http_status_code(), 401);
        assert_eq!(AppError::Forbidden("ai cannot send".into()).http_status_code(), 403);
        assert_eq!(
            AppError::Storage(StorageError::NotFound("thread".into())).http_status_code(),
            404
        );
        assert_eq!(
            AppError::Approval(ApprovalError::SyncedExternally).http_status_code(),
            409
        );
        assert_eq!(
            AppError::Approval(ApprovalError::DuplicateWindow600s).http_status_code(),
            409
        );
        assert_eq!(AppError::Conflict("wrong state".into()).http_status_code(), 409);
        assert_eq!(
            AppError::Approval(ApprovalError::ExternalRecipientConfirmRequired).http_status_code(),
            422
        );
        assert_eq!(AppError::Validation("crlf".into()).http_status_code(), 422);
        assert_eq!(
            AppError::KillSwitchLocked(KillSwitchMode::ReadOnly).http_status_code(),
            423
        );
        assert_eq!(
            AppError::KillSwitchLocked(KillSwitchMode::FullFreeze).http_status_code(),
            423
        );
        assert_eq!(
            AppError::RateLimited { retry_after_secs: 60 }.http_status_code(),
            429
        );
        assert_eq!(
            AppError::Transport(TransportError::RateLimited429 {
                retry_after_secs: Some(30),
            })
            .http_status_code(),
            429
        );
        assert_eq!(
            AppError::Storage(StorageError::Sqlite("io".into())).http_status_code(),
            500
        );
        assert_eq!(
            AppError::Storage(StorageError::VaultIo("perm".into())).http_status_code(),
            500
        );
        assert_eq!(
            AppError::Storage(StorageError::WriterClosed).http_status_code(),
            500
        );
        assert_eq!(
            AppError::Transport(TransportError::BadRequest400("bad".into())).http_status_code(),
            502
        );
        assert_eq!(
            AppError::Transport(TransportError::Unavailable503("timeout".into())).http_status_code(),
            503
        );
    }

    #[test]
    fn enum_serde_matches_sqlite_contract() {
        assert_eq!(
            serde_json::to_string(&OAuthMode::Testing7d).unwrap(),
            "\"testing_7d\""
        );
        assert_eq!(
            serde_json::to_string(&AiPriority::P0).unwrap(),
            "\"P0\""
        );
        assert_eq!(
            serde_json::to_string(&DraftStatus::PendingCeo).unwrap(),
            "\"pending_ceo\""
        );
        assert_eq!(
            serde_json::to_string(&TriageAction::DismissProposal).unwrap(),
            "\"dismiss_proposal\""
        );
        let req: AuthLoginReq = serde_json::from_str(r#"{"passphrase":"secret-ceo-pass"}"#).unwrap();
        assert_eq!(req.passphrase.expose_secret(), "secret-ceo-pass");
    }
}
