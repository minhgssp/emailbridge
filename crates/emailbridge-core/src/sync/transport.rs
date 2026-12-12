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

    async fn get_draft_minimal(
        &self,
        account_id: &str,
        token: &SecretString,
        draft_id: &str,
    ) -> Result<Option<RemoteDraft>, TransportError> {
        self.get_draft(account_id, token, draft_id).await
    }

    async fn create_draft(
        &self,
        account_id: &str,
        token: &SecretString,
        req: &DraftPayload,
    ) -> Result<RemoteDraft, TransportError>;

    async fn create_draft_mime(
        &self,
        account_id: &str,
        token: &SecretString,
        req: &DraftPayload,
        _raw_rfc2822: &[u8],
    ) -> Result<RemoteDraft, TransportError> {
        self.create_draft(account_id, token, req).await
    }

    async fn update_draft(
        &self,
        account_id: &str,
        token: &SecretString,
        draft_id: &str,
        req: &DraftPayload,
    ) -> Result<RemoteDraft, TransportError>;

    async fn update_draft_mime(
        &self,
        account_id: &str,
        token: &SecretString,
        draft_id: &str,
        req: &DraftPayload,
        _raw_rfc2822: &[u8],
    ) -> Result<RemoteDraft, TransportError> {
        self.update_draft(account_id, token, draft_id, req).await
    }

    async fn send_draft(
        &self,
        account_id: &str,
        token: &SecretString,
        draft_id: &str,
    ) -> Result<String, TransportError>;

    async fn fetch_attachment_bytes(
        &self,
        _account_id: &str,
        _token: &SecretString,
        _gmail_msg_id: &str,
        _gmail_att_id: &str,
        _max_bytes: usize,
    ) -> Result<Vec<u8>, TransportError> {
        Err(TransportError::RemoteDeleted404)
    }

    async fn create_user_label(
        &self,
        _account_id: &str,
        _token: &SecretString,
        _name: &str,
    ) -> Result<RemoteLabel, TransportError> {
        Err(TransportError::BadRequest400(
            "create_user_label not implemented on transport".to_string(),
        ))
    }

    async fn rename_user_label(
        &self,
        _account_id: &str,
        _token: &SecretString,
        _gmail_label_id: &str,
        _new_name: &str,
    ) -> Result<RemoteLabel, TransportError> {
        Err(TransportError::BadRequest400(
            "rename_user_label not implemented on transport".to_string(),
        ))
    }

    async fn lookup_thread_by_web_token(
        &self,
        _account_id: &str,
        _token: &SecretString,
        _web_token: &str,
    ) -> Result<Option<String>, TransportError> {
        Ok(None)
    }
}
