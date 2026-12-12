pub mod account_actor;
pub mod draft_approval;
pub mod gmail_http2;
pub mod oauth2;
pub mod send_policy;
pub mod transport;

pub use account_actor::{AccountSyncActor, SyncOutcome};
pub use draft_approval::DraftApprovalEngine;
pub use gmail_http2::{GmailHttp2Config, GmailHttp2Transport};
pub use oauth2::{OAuthConfig, OAuthManager};
pub use send_policy::{
    parse_strict_rfc5322_addr, SendPolicyEngine, ACCOUNT_POLICY_MAX_PER_HOUR,
    CHAT_CONFIRM_COOLDOWN_SECS, CHAT_CONFIRM_MAX_PER_HOUR,
};
pub use transport::MailTransport;

use std::time::{SystemTime, UNIX_EPOCH};

/// Returns the current UNIX epoch timestamp in seconds.
pub(crate) fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
