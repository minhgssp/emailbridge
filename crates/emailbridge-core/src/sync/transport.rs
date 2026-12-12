use crate::domain::types::{
    AccountProfile, DraftPayload, HistoryPage, MessageIdPage, ParsedTextMessage, PendingOperation,
    RemoteDraft, RemoteLabel, TransportError,
};
use async_trait::async_trait;
use secrecy::SecretString;

/// L2 boundary trait for upstream mail transport (`GmailHttp2Transport` in prod, loopback HTTP in tests).
#[async_trait]
pub trait MailTransport: Send + Sync {
    async fn fetch_profile(
        &self,
        account_id: &str,
        token: &SecretString,
    ) -> Result<AccountProfile, TransportError>;

    async fn list_labels(
        &self,
        account_id: &str,
        token: &SecretString,
    ) -> Result<Vec<RemoteLabel>, TransportError>;

    async fn list_history(
        &self,
        account_id: &str,
        token: &SecretString,
        start_history_id: &str,
        page_token: Option<&str>,
    ) -> Result<HistoryPage, TransportError>;

    async fn list_all_message_ids(
        &self,
        account_id: &str,
        token: &SecretString,
        page_token: Option<&str>,
    ) -> Result<MessageIdPage, TransportError>;

    async fn fetch_message_text(
        &self,
        account_id: &str,
        token: &SecretString,
        gmail_msg_id: &str,
    ) -> Result<ParsedTextMessage, TransportError>;

    async fn apply_pending_op(
        &self,
        account_id: &str,
        token: &SecretString,
        op: &PendingOperation,
    ) -> Result<(), TransportError>;

    async fn get_draft(
        &self,
        account_id: &str,
        token: &SecretString,
        draft_id: &str,
    ) -> Result<Option<RemoteDraft>, TransportError>;

    async fn create_draft(
        &self,
        account_id: &str,
        token: &SecretString,
        req: &DraftPayload,
    ) -> Result<RemoteDraft, TransportError>;

    async fn update_draft(
        &self,
        account_id: &str,
        token: &SecretString,
        draft_id: &str,
        req: &DraftPayload,
    ) -> Result<RemoteDraft, TransportError>;

    async fn send_draft(
        &self,
        account_id: &str,
        token: &SecretString,
        draft_id: &str,
    ) -> Result<String, TransportError>;
}
