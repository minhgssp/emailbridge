use crate::domain::types::{
    AppError, KillSwitchMode, ParsedTextMessage, PendingOpStatus, ReconcileCheckpoint, SyncChanges,
    SyncStatus, TransportError,
};
use crate::storage::{DbWriteCommand, DbWriterHandle, StorageReader};
use crate::sync::now_epoch_secs;
use crate::sync::oauth2::OAuthManager;
use crate::sync::transport::MailTransport;
use secrecy::SecretString;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use tokio::task::JoinSet;

const MAX_PENDING_OPS_BATCH: usize = 100;
const MAX_PENDING_OP_ATTEMPTS: u32 = 5;
const RECON_CHUNK_SIZE: usize = 10;
const FETCH_CONCURRENCY_PER_ACCOUNT: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncOutcome {
    Completed,
    SkippedFullFreeze,
    InterruptedByFreeze,
    Backoff { backoff_until: i64 },
    NeedsReauth,
}

/// Per-account sync state machine (`EXP_CHECK -> REFRESH -> MODE_PUSH_GATE -> PUSH -> PULL / CHUNK_RECON -> FINALIZE_RECON`).
pub struct AccountSyncActor {
    transport: Arc<dyn MailTransport>,
    oauth: Arc<OAuthManager>,
    reader: StorageReader,
    writer: DbWriterHandle,
    kill_switch_cache: Arc<AtomicU8>,
    account_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl AccountSyncActor {
    pub fn new(
        transport: Arc<dyn MailTransport>,
        oauth: Arc<OAuthManager>,
        reader: StorageReader,
        writer: DbWriterHandle,
        kill_switch_cache: Arc<AtomicU8>,
    ) -> Self {
        Self::with_clock(
            transport,
            oauth,
            reader,
            writer,
            kill_switch_cache,
            Arc::new(now_epoch_secs),
        )
    }

    pub fn with_clock(
        transport: Arc<dyn MailTransport>,
        oauth: Arc<OAuthManager>,
        reader: StorageReader,
        writer: DbWriterHandle,
        kill_switch_cache: Arc<AtomicU8>,
        clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Self {
        Self {
            transport,
            oauth,
            reader,
            writer,
            kill_switch_cache,
            account_locks: Mutex::new(HashMap::new()),
            clock,
        }
    }

    fn now(&self) -> i64 {
        (self.clock)()
    }

    fn kill_switch_mode(&self) -> KillSwitchMode {
        KillSwitchMode::from_u8(self.kill_switch_cache.load(Ordering::Acquire))
    }

    fn is_full_freeze(&self) -> bool {
        self.kill_switch_mode() == KillSwitchMode::FullFreeze
    }

    fn account_lock(&self, account_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self
            .account_locks
            .lock()
            .expect("account_locks mutex poisoned");
        map.entry(account_id.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    async fn mark_needs_reauth(&self, account_id: &str, err_code: &str) -> Result<(), AppError> {
        self.writer
            .call(|reply| DbWriteCommand::UpdateAccountStatus {
                account_id: account_id.to_string(),
                status: SyncStatus::NeedsReauth,
                backoff_until: None,
                last_error: Some(err_code.to_string()),
                reply,
            })
            .await
    }

    async fn mark_backoff(
        &self,
        account_id: &str,
        retry_after_secs: Option<u64>,
        err_code: &str,
    ) -> Result<SyncOutcome, AppError> {
        let delay = retry_after_secs.unwrap_or(65).clamp(1, 900) as i64;
        let backoff_until = self.now() + delay;
        self.writer
            .call(|reply| DbWriteCommand::UpdateAccountStatus {
                account_id: account_id.to_string(),
                status: SyncStatus::Backoff,
                backoff_until: Some(backoff_until),
                last_error: Some(err_code.to_string()),
                reply,
            })
            .await?;
        Ok(SyncOutcome::Backoff { backoff_until })
    }

    async fn ensure_token_fresh_in_loop(
        &self,
        account_id: &str,
    ) -> Result<Result<Arc<SecretString>, SyncOutcome>, AppError> {
        match self.oauth.ensure_fresh_token_at(account_id, self.now()).await {
            Ok(tok) => Ok(Ok(Arc::new(tok))),
            Err(AppError::Transport(TransportError::InvalidGrant)) => {
                self.mark_needs_reauth(account_id, "invalid_grant").await?;
                Ok(Err(SyncOutcome::NeedsReauth))
            }
            Err(AppError::Transport(TransportError::RateLimited429 { retry_after_secs })) => {
                let outcome = self
                    .mark_backoff(account_id, retry_after_secs, "oauth_429")
                    .await?;
                Ok(Err(outcome))
            }
            Err(AppError::Transport(TransportError::Unavailable503(msg))) => {
                let outcome = self.mark_backoff(account_id, None, &msg).await?;
                Ok(Err(outcome))
            }
            Err(e) => Err(e),
        }
    }

    /// Handles `REFRESH_401` (`retry_count <= 1`): 1st `401` refreshes once and returns `Ok(Some(new_token))`;
    /// 2nd `401` (or `invalid_grant`) marks `needs_reauth` and returns `Ok(None)`.
    async fn handle_401(
        &self,
        account_id: &str,
        auth_retry_count: &mut u8,
    ) -> Result<Result<Arc<SecretString>, SyncOutcome>, AppError> {
        if *auth_retry_count >= 1 {
            self.mark_needs_reauth(account_id, "unauthorized_401")
                .await?;
            return Ok(Err(SyncOutcome::NeedsReauth));
        }
        *auth_retry_count += 1;
        match self.oauth.force_refresh_once_at(account_id, self.now()).await {
            Ok(tok) => Ok(Ok(Arc::new(tok))),
            Err(AppError::Transport(TransportError::InvalidGrant)) => {
                self.mark_needs_reauth(account_id, "invalid_grant").await?;
                Ok(Err(SyncOutcome::NeedsReauth))
            }
            Err(AppError::Transport(TransportError::RateLimited429 { retry_after_secs })) => {
                let outcome = self
                    .mark_backoff(account_id, retry_after_secs, "oauth_429")
                    .await?;
                Ok(Err(outcome))
            }
            Err(AppError::Transport(TransportError::Unavailable503(msg))) => {
                let outcome = self.mark_backoff(account_id, None, &msg).await?;
                Ok(Err(outcome))
            }
            Err(e) => Err(e),
        }
    }

    /// Runs one full sync cycle for `account_id` under its per-account mutex.
    pub async fn sync_account(&self, account_id: &str) -> Result<SyncOutcome, AppError> {
        let lock = self.account_lock(account_id);
        let _acc_guard = lock.lock().await;
        self.sync_account_locked(account_id).await
    }

    /// Runs a sync cycle only if `account_id` is not currently syncing (used by background resume).
    pub async fn sync_account_if_idle(
        &self,
        account_id: &str,
    ) -> Result<Option<SyncOutcome>, AppError> {
        let lock = self.account_lock(account_id);
        let Ok(_acc_guard) = lock.try_lock() else {
            return Ok(None);
        };
        self.sync_account_locked(account_id).await.map(Some)
    }

    async fn sync_account_locked(&self, account_id: &str) -> Result<SyncOutcome, AppError> {
        if self.is_full_freeze() {
            return Ok(SyncOutcome::SkippedFullFreeze);
        }

        // EXP_CHECK -> REFRESH
        let mut token: Arc<SecretString> = match self.ensure_token_fresh_in_loop(account_id).await? {
            Ok(tok) => tok,
            Err(outcome) => return Ok(outcome),
        };

        let mut auth_retry_count: u8 = 0;

        // MODE_PUSH_GATE -> PUSH
        if self.kill_switch_mode() == KillSwitchMode::Normal {
            if let Some(outcome) = self
                .run_push_phase(account_id, &mut token, &mut auth_retry_count)
                .await?
            {
                return Ok(outcome);
            }
        }

        if self.is_full_freeze() {
            return Ok(SyncOutcome::InterruptedByFreeze);
        }

        // Sync labels before PULL / CHUNK_RECON
        loop {
            if self.is_full_freeze() {
                return Ok(SyncOutcome::InterruptedByFreeze);
            }
            match self.transport.list_labels(account_id, &token).await {
                Ok(labels) => {
                    auth_retry_count = 0;
                    self.writer
                        .call(|reply| DbWriteCommand::UpsertAccountLabels {
                            account_id: account_id.to_string(),
                            labels,
                            reply,
                        })
                        .await?;
                    break;
                }
                Err(TransportError::Unauthorized401) => {
                    match self.handle_401(account_id, &mut auth_retry_count).await? {
                        Ok(new_tok) => token = new_tok,
                        Err(outcome) => return Ok(outcome),
                    }
                }
                Err(TransportError::RateLimited429 { retry_after_secs }) => {
                    return self
                        .mark_backoff(account_id, retry_after_secs, "labels_429")
                        .await;
                }
                Err(TransportError::Unavailable503(msg)) => {
                    return self.mark_backoff(account_id, None, &msg).await;
                }
                Err(TransportError::InvalidGrant) => {
                    self.mark_needs_reauth(account_id, "invalid_grant").await?;
                    return Ok(SyncOutcome::NeedsReauth);
                }
                Err(e) => return Err(AppError::Transport(e)),
            }
        }

        if self.is_full_freeze() {
            return Ok(SyncOutcome::InterruptedByFreeze);
        }

        // PULL_OR_RECON
        if let Some(checkpoint) = self.reader.get_reconcile_checkpoint(account_id)? {
            return self
                .run_chunk_reconcile(account_id, &mut token, &mut auth_retry_count, Some(checkpoint))
                .await;
        }

        let Some(history_id) = self.reader.get_account_history_id(account_id)? else {
            return self
                .run_chunk_reconcile(account_id, &mut token, &mut auth_retry_count, None)
                .await;
        };

        // PULL
        match self
            .run_pull_phase(account_id, &history_id, &mut token, &mut auth_retry_count)
            .await?
        {
            PullStepOutcome::Completed => {
                self.writer
                    .call(|reply| DbWriteCommand::UpdateAccountStatus {
                        account_id: account_id.to_string(),
                        status: SyncStatus::Active,
                        backoff_until: None,
                        last_error: None,
                        reply,
                    })
                    .await?;
                Ok(SyncOutcome::Completed)
            }
            PullStepOutcome::NeedFullReconcile => {
                self.run_chunk_reconcile(account_id, &mut token, &mut auth_retry_count, None)
                    .await
            }
            PullStepOutcome::Terminal(outcome) => Ok(outcome),
        }
    }

    async fn run_push_phase(
        &self,
        account_id: &str,
        token: &mut Arc<SecretString>,
        auth_retry_count: &mut u8,
    ) -> Result<Option<SyncOutcome>, AppError> {
        let now = self.now();
        let ops = self
            .reader
            .list_pending_ops(account_id, now, MAX_PENDING_OPS_BATCH)?;

        for op in ops {
            let mode = self.kill_switch_mode();
            if mode == KillSwitchMode::FullFreeze {
                return Ok(Some(SyncOutcome::InterruptedByFreeze));
            }
            if mode == KillSwitchMode::ReadOnly {
                break;
            }

            loop {
                match self.transport.apply_pending_op(account_id, token, &op).await {
                    Ok(()) => {
                        *auth_retry_count = 0;
                        self.writer
                            .call(|reply| DbWriteCommand::MarkPendingOpOutcome {
                                op_id: op.op_id,
                                outcome: PendingOpStatus::Acked,
                                attempts: op.attempts + 1,
                                next_retry_at: 0,
                                reply,
                            })
                            .await?;
                        break;
                    }
                    Err(TransportError::Unauthorized401) => {
                        match self.handle_401(account_id, auth_retry_count).await? {
                            Ok(new_tok) => *token = new_tok,
                            Err(outcome) => return Ok(Some(outcome)),
                        }
                    }
                    Err(TransportError::RemoteDeleted404) => {
                        *auth_retry_count = 0;
                        self.writer
                            .call(|reply| DbWriteCommand::MarkPendingOpOutcome {
                                op_id: op.op_id,
                                outcome: PendingOpStatus::AbortedRemoteDeleted,
                                attempts: op.attempts + 1,
                                next_retry_at: 0,
                                reply,
                            })
                            .await?;
                        break;
                    }
                    Err(TransportError::BadRequest400(_)) => {
                        *auth_retry_count = 0;
                        self.writer
                            .call(|reply| DbWriteCommand::MarkPendingOpOutcome {
                                op_id: op.op_id,
                                outcome: PendingOpStatus::FailedPermanent,
                                attempts: op.attempts + 1,
                                next_retry_at: 0,
                                reply,
                            })
                            .await?;
                        break;
                    }
                    Err(TransportError::RateLimited429 { retry_after_secs }) => {
                        let next_attempts = op.attempts + 1;
                        if next_attempts >= MAX_PENDING_OP_ATTEMPTS {
                            self.writer
                                .call(|reply| DbWriteCommand::MarkPendingOpOutcome {
                                    op_id: op.op_id,
                                    outcome: PendingOpStatus::FailedPermanent,
                                    attempts: next_attempts,
                                    next_retry_at: 0,
                                    reply,
                                })
                                .await?;
                            break;
                        }
                        let delay = retry_after_secs
                            .unwrap_or_else(|| (10u64 << op.attempts.min(6)).min(900))
                            as i64;
                        let next_retry = self.now() + delay;
                        self.writer
                            .call(|reply| DbWriteCommand::MarkPendingOpOutcome {
                                op_id: op.op_id,
                                outcome: PendingOpStatus::Pending,
                                attempts: next_attempts,
                                next_retry_at: next_retry,
                                reply,
                            })
                            .await?;
                        let outcome = self
                            .mark_backoff(account_id, retry_after_secs.or(Some(delay as u64)), "push_429")
                            .await?;
                        return Ok(Some(outcome));
                    }
                    Err(TransportError::Unavailable503(msg)) => {
                        let next_attempts = op.attempts + 1;
                        if next_attempts >= MAX_PENDING_OP_ATTEMPTS {
                            self.writer
                                .call(|reply| DbWriteCommand::MarkPendingOpOutcome {
                                    op_id: op.op_id,
                                    outcome: PendingOpStatus::FailedPermanent,
                                    attempts: next_attempts,
                                    next_retry_at: 0,
                                    reply,
                                })
                                .await?;
                            break;
                        }
                        let delay = (10u64 << op.attempts.min(6)).min(900) as i64;
                        let next_retry = self.now() + delay;
                        self.writer
                            .call(|reply| DbWriteCommand::MarkPendingOpOutcome {
                                op_id: op.op_id,
                                outcome: PendingOpStatus::Pending,
                                attempts: next_attempts,
                                next_retry_at: next_retry,
                                reply,
                            })
                            .await?;
                        let outcome = self
                            .mark_backoff(account_id, Some(delay as u64), &msg)
                            .await?;
                        return Ok(Some(outcome));
                    }
                    Err(TransportError::InvalidGrant) => {
                        self.mark_needs_reauth(account_id, "invalid_grant").await?;
                        return Ok(Some(SyncOutcome::NeedsReauth));
                    }
                    Err(TransportError::HistoryExpired404) => {
                        break;
                    }
                }
            }
        }

        Ok(None)
    }

    async fn run_pull_phase(
        &self,
        account_id: &str,
        start_history_id: &str,
        token: &mut Arc<SecretString>,
        auth_retry_count: &mut u8,
    ) -> Result<PullStepOutcome, AppError> {
        let mut page_token: Option<String> = None;

        loop {
            if self.is_full_freeze() {
                return Ok(PullStepOutcome::Terminal(SyncOutcome::InterruptedByFreeze));
            }
            match self.ensure_token_fresh_in_loop(account_id).await? {
                Ok(new_tok) => *token = new_tok,
                Err(outcome) => return Ok(PullStepOutcome::Terminal(outcome)),
            }

            let page = loop {
                if self.is_full_freeze() {
                    return Ok(PullStepOutcome::Terminal(SyncOutcome::InterruptedByFreeze));
                }
                match self
                    .transport
                    .list_history(account_id, token, start_history_id, page_token.as_deref())
                    .await
                {
                    Ok(p) => {
                        *auth_retry_count = 0;
                        break p;
                    }
                    Err(TransportError::Unauthorized401) => {
                        match self.handle_401(account_id, auth_retry_count).await? {
                            Ok(new_tok) => *token = new_tok,
                            Err(outcome) => return Ok(PullStepOutcome::Terminal(outcome)),
                        }
                    }
                    Err(TransportError::HistoryExpired404) => {
                        return Ok(PullStepOutcome::NeedFullReconcile);
                    }
                    Err(TransportError::RateLimited429 { retry_after_secs }) => {
                        let outcome = self
                            .mark_backoff(account_id, retry_after_secs, "history_429")
                            .await?;
                        return Ok(PullStepOutcome::Terminal(outcome));
                    }
                    Err(TransportError::Unavailable503(msg)) => {
                        let outcome = self.mark_backoff(account_id, None, &msg).await?;
                        return Ok(PullStepOutcome::Terminal(outcome));
                    }
                    Err(TransportError::InvalidGrant) => {
                        self.mark_needs_reauth(account_id, "invalid_grant").await?;
                        return Ok(PullStepOutcome::Terminal(SyncOutcome::NeedsReauth));
                    }
                    Err(e) => return Err(AppError::Transport(e)),
                }
            };

            let batch = self
                .fetch_messages_concurrent(account_id, &page.added_msg_ids, token, auth_retry_count)
                .await?;
            if let Some(outcome) = batch.interrupted {
                return Ok(PullStepOutcome::Terminal(outcome));
            }
            let upsert_messages = batch.messages;

            // Check FULL_FREEZE right before committing the page so partial pages never advance history_id.
            if self.is_full_freeze() {
                return Ok(PullStepOutcome::Terminal(SyncOutcome::InterruptedByFreeze));
            }

            let next_pt = page.next_page_token.clone();
            // Advance history_id only on the final page so mid-stream 429/503/FULL_FREEZE never skips trailing pages.
            let new_hid = if next_pt.is_none() {
                page.latest_history_id
            } else {
                start_history_id.to_string()
            };
            let changes = SyncChanges {
                upsert_messages,
                deleted_msg_ids: page.deleted_msg_ids,
                label_deltas: page.label_deltas,
            };

            self.writer
                .call(|reply| DbWriteCommand::ApplySyncDelta {
                    account_id: account_id.to_string(),
                    new_history_id: new_hid,
                    changes,
                    reply,
                })
                .await?;

            if next_pt.is_none() {
                return Ok(PullStepOutcome::Completed);
            }
            page_token = next_pt;
        }
    }

    async fn run_chunk_reconcile(
        &self,
        account_id: &str,
        token: &mut Arc<SecretString>,
        auth_retry_count: &mut u8,
        existing_checkpoint: Option<ReconcileCheckpoint>,
    ) -> Result<SyncOutcome, AppError> {
        let mut cleared_resumed_status = false;
        let mut checkpoint = match existing_checkpoint {
            Some(cp) => cp,
            None => {
                if self.is_full_freeze() {
                    return Ok(SyncOutcome::InterruptedByFreeze);
                }
                let profile = loop {
                    if self.is_full_freeze() {
                        return Ok(SyncOutcome::InterruptedByFreeze);
                    }
                    match self.transport.fetch_profile(account_id, token).await {
                        Ok(p) => {
                            *auth_retry_count = 0;
                            break p;
                        }
                        Err(TransportError::Unauthorized401) => {
                            match self.handle_401(account_id, auth_retry_count).await? {
                                Ok(new_tok) => *token = new_tok,
                                Err(outcome) => return Ok(outcome),
                            }
                        }
                        Err(TransportError::RateLimited429 { retry_after_secs }) => {
                            return self
                                .mark_backoff(account_id, retry_after_secs, "profile_429")
                                .await;
                        }
                        Err(TransportError::Unavailable503(msg)) => {
                            return self.mark_backoff(account_id, None, &msg).await;
                        }
                        Err(TransportError::InvalidGrant) => {
                            self.mark_needs_reauth(account_id, "invalid_grant").await?;
                            return Ok(SyncOutcome::NeedsReauth);
                        }
                        Err(e) => return Err(AppError::Transport(e)),
                    }
                };

                if profile.messages_total.is_some() || profile.threads_total.is_some() {
                    let updated_at = self.now();
                    self.writer
                        .call(|reply| DbWriteCommand::UpdateAccountRemoteProfile {
                            account_id: account_id.to_string(),
                            remote_messages_total: profile.messages_total,
                            remote_threads_total: profile.threads_total,
                            updated_at,
                            reply,
                        })
                        .await?;
                }

                let cp = ReconcileCheckpoint {
                    start_history_id: profile.history_id,
                    next_page_token: None,
                };
                let cp_clone = cp.clone();
                self.writer
                    .call(|reply| DbWriteCommand::SaveReconcileCheckpoint {
                        account_id: account_id.to_string(),
                        checkpoint: Some(cp_clone),
                        reply,
                    })
                    .await?;
                cp
            }
        };

        loop {
            if self.is_full_freeze() {
                return Ok(SyncOutcome::InterruptedByFreeze);
            }
            match self.ensure_token_fresh_in_loop(account_id).await? {
                Ok(new_tok) => *token = new_tok,
                Err(outcome) => return Ok(outcome),
            }

            let page = loop {
                if self.is_full_freeze() {
                    return Ok(SyncOutcome::InterruptedByFreeze);
                }
                match self
                    .transport
                    .list_all_message_ids(account_id, token, checkpoint.next_page_token.as_deref())
                    .await
                {
                    Ok(p) => {
                        *auth_retry_count = 0;
                        break p;
                    }
                    Err(TransportError::Unauthorized401) => {
                        match self.handle_401(account_id, auth_retry_count).await? {
                            Ok(new_tok) => *token = new_tok,
                            Err(outcome) => return Ok(outcome),
                        }
                    }
                    Err(TransportError::RateLimited429 { retry_after_secs }) => {
                        return self
                            .mark_backoff(account_id, retry_after_secs, "list_msgs_429")
                            .await;
                    }
                    Err(TransportError::Unavailable503(msg)) => {
                        return self.mark_backoff(account_id, None, &msg).await;
                    }
                    Err(TransportError::InvalidGrant) => {
                        self.mark_needs_reauth(account_id, "invalid_grant").await?;
                        return Ok(SyncOutcome::NeedsReauth);
                    }
                    Err(e) => return Err(AppError::Transport(e)),
                }
            };

            if !cleared_resumed_status {
                self.writer
                    .call(|reply| DbWriteCommand::UpdateAccountStatus {
                        account_id: account_id.to_string(),
                        status: SyncStatus::Active,
                        backoff_until: None,
                        last_error: None,
                        reply,
                    })
                    .await?;
                cleared_resumed_status = true;
            }

            let unseen_ids = self
                .reader
                .filter_unseen_recon_ids(account_id, &page.gmail_msg_ids)?;
            for id_chunk in unseen_ids.chunks(RECON_CHUNK_SIZE) {
                if self.is_full_freeze() {
                    return Ok(SyncOutcome::InterruptedByFreeze);
                }

                let batch = self
                    .fetch_messages_concurrent(account_id, id_chunk, token, auth_retry_count)
                    .await?;

                if !batch.messages.is_empty() && !self.is_full_freeze() {
                    let seen_ids_batch: Vec<String> =
                        batch.messages.iter().map(|m| m.gmail_msg_id.clone()).collect();
                    self.writer
                        .call(|reply| DbWriteCommand::ApplyFullReconcileChunk {
                            account_id: account_id.to_string(),
                            messages: batch.messages,
                            seen_ids_batch,
                            reply,
                        })
                        .await?;
                }

                if let Some(outcome) = batch.interrupted {
                    return Ok(outcome);
                }

                if self.is_full_freeze() {
                    return Ok(SyncOutcome::InterruptedByFreeze);
                }
            }

            if let Some(next_pt) = page.next_page_token {
                checkpoint.next_page_token = Some(next_pt);
                let cp_clone = checkpoint.clone();
                self.writer
                    .call(|reply| DbWriteCommand::SaveReconcileCheckpoint {
                        account_id: account_id.to_string(),
                        checkpoint: Some(cp_clone),
                        reply,
                    })
                    .await?;
            } else {
                break;
            }
        }

        if self.is_full_freeze() {
            return Ok(SyncOutcome::InterruptedByFreeze);
        }

        // FINALIZE_RECON
        let now = self.now();
        self.writer
            .call(|reply| DbWriteCommand::FinalizeFullReconcile {
                account_id: account_id.to_string(),
                new_history_id: checkpoint.start_history_id,
                now_epoch: now,
                reply,
            })
            .await?;

        self.writer
            .call(|reply| DbWriteCommand::UpdateAccountStatus {
                account_id: account_id.to_string(),
                status: SyncStatus::Active,
                backoff_until: None,
                last_error: None,
                reply,
            })
            .await?;

        Ok(SyncOutcome::Completed)
    }

    async fn fetch_messages_concurrent(
        &self,
        account_id: &str,
        msg_ids: &[String],
        token: &mut Arc<SecretString>,
        auth_retry_count: &mut u8,
    ) -> Result<FetchBatchOutcome, AppError> {
        let mut results = Vec::with_capacity(msg_ids.len());

        for batch in msg_ids.chunks(FETCH_CONCURRENCY_PER_ACCOUNT) {
            if self.is_full_freeze() {
                return Ok(FetchBatchOutcome {
                    messages: results,
                    interrupted: Some(SyncOutcome::InterruptedByFreeze),
                });
            }
            match self.ensure_token_fresh_in_loop(account_id).await? {
                Ok(new_tok) => *token = new_tok,
                Err(outcome) => {
                    return Ok(FetchBatchOutcome {
                        messages: results,
                        interrupted: Some(outcome),
                    });
                }
            }

            let mut pending_ids: Vec<String> = batch.to_vec();
            while !pending_ids.is_empty() {
                let mut set = JoinSet::new();
                for msg_id in &pending_ids {
                    let transport = self.transport.clone();
                    let acc = account_id.to_string();
                    let tok = token.clone();
                    let id = msg_id.clone();
                    set.spawn(async move {
                        let res = transport.fetch_message_text(&acc, &tok, &id).await;
                        (id, res)
                    });
                }

                let mut retry_401_ids = Vec::new();
                let mut fatal_err: Option<TransportError> = None;
                let mut any_succeeded = false;

                while let Some(joined) = set.join_next().await {
                    let (id, res) = joined.map_err(|e| {
                        AppError::Transport(TransportError::Unavailable503(format!(
                            "fetch task panic: {e}"
                        )))
                    })?;
                    match res {
                        Ok(parsed) => {
                            any_succeeded = true;
                            results.push(parsed);
                        }
                        Err(TransportError::RemoteDeleted404) => {
                            any_succeeded = true;
                            // Skip individually deleted messages cleanly.
                        }
                        Err(TransportError::Unauthorized401) => {
                            retry_401_ids.push(id);
                        }
                        Err(err) => {
                            if fatal_err.is_none() {
                                fatal_err = Some(err);
                            }
                        }
                    }
                }

                if any_succeeded {
                    *auth_retry_count = 0;
                }

                if let Some(err) = fatal_err {
                    match err {
                        TransportError::RateLimited429 { retry_after_secs } => {
                            let outcome = self
                                .mark_backoff(account_id, retry_after_secs, "fetch_429")
                                .await?;
                            return Ok(FetchBatchOutcome {
                                messages: results,
                                interrupted: Some(outcome),
                            });
                        }
                        TransportError::Unavailable503(msg) => {
                            let outcome = self.mark_backoff(account_id, None, &msg).await?;
                            return Ok(FetchBatchOutcome {
                                messages: results,
                                interrupted: Some(outcome),
                            });
                        }
                        TransportError::InvalidGrant => {
                            self.mark_needs_reauth(account_id, "invalid_grant").await?;
                            return Ok(FetchBatchOutcome {
                                messages: results,
                                interrupted: Some(SyncOutcome::NeedsReauth),
                            });
                        }
                        other => return Err(AppError::Transport(other)),
                    }
                }

                if !retry_401_ids.is_empty() {
                    match self.handle_401(account_id, auth_retry_count).await? {
                        Ok(new_tok) => {
                            *token = new_tok;
                            pending_ids = retry_401_ids;
                            continue;
                        }
                        Err(outcome) => {
                            return Ok(FetchBatchOutcome {
                                messages: results,
                                interrupted: Some(outcome),
                            });
                        }
                    }
                }

                pending_ids.clear();
            }
        }

        Ok(FetchBatchOutcome {
            messages: results,
            interrupted: None,
        })
    }
}

struct FetchBatchOutcome {
    messages: Vec<ParsedTextMessage>,
    interrupted: Option<SyncOutcome>,
}

enum PullStepOutcome {
    Completed,
    NeedFullReconcile,
    Terminal(SyncOutcome),
}
