use crate::domain::mime_text::{
    canonical_send_request_sha256, has_external_recipient, validate_draft_headers,
};
use crate::domain::types::{
    AppError, ApprovalError, ApproveSendReq, DraftApprovalDto, DraftFinalContent, DraftPayload,
    DraftStatus, IdempotencyAcquireReq, KillSwitchMode, RemoteDraft, SendReceiptDto, StorageError,
    SyncStatus, TransportError,
};
use crate::storage::{DbWriteCommand, DbWriterHandle, StorageReader, VaultFileStore};
use crate::sync::now_epoch_secs;
use crate::sync::oauth2::OAuthManager;
use crate::sync::transport::MailTransport;
use secrecy::SecretString;
use std::future::Future;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use tokio::sync::Semaphore;

const INTERACTIVE_SEND_CONCURRENCY: usize = 2;

/// Coordinates CEO draft approval, remote Gmail synchronization (`drafts.get -> drafts.update -> drafts.send`),
/// idempotency locking (`approved_sending`), and crash/timeout reconciliation (`BOOT_INIT` & 5m timer).
pub struct DraftApprovalEngine {
    transport: Arc<dyn MailTransport>,
    oauth: Arc<OAuthManager>,
    reader: StorageReader,
    writer: DbWriterHandle,
    vault: Arc<VaultFileStore>,
    kill_switch_cache: Arc<AtomicU8>,
    interactive_semaphore: Arc<Semaphore>,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl DraftApprovalEngine {
    pub fn new(
        transport: Arc<dyn MailTransport>,
        oauth: Arc<OAuthManager>,
        reader: StorageReader,
        writer: DbWriterHandle,
        vault: Arc<VaultFileStore>,
        kill_switch_cache: Arc<AtomicU8>,
    ) -> Self {
        Self::with_clock(
            transport,
            oauth,
            reader,
            writer,
            vault,
            kill_switch_cache,
            Arc::new(now_epoch_secs),
        )
    }

    pub fn with_clock(
        transport: Arc<dyn MailTransport>,
        oauth: Arc<OAuthManager>,
        reader: StorageReader,
        writer: DbWriterHandle,
        vault: Arc<VaultFileStore>,
        kill_switch_cache: Arc<AtomicU8>,
        clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Self {
        Self {
            transport,
            oauth,
            reader,
            writer,
            vault,
            kill_switch_cache,
            interactive_semaphore: Arc::new(Semaphore::new(INTERACTIVE_SEND_CONCURRENCY)),
            clock,
        }
    }

    fn now(&self) -> i64 {
        (self.clock)()
    }

    fn kill_switch_mode(&self) -> KillSwitchMode {
        KillSwitchMode::from_u8(self.kill_switch_cache.load(Ordering::Acquire))
    }

    async fn abort_idempotency(
        &self,
        approval_id: &str,
        idempotency_key: &str,
        restore_status: DraftStatus,
    ) -> Result<(), AppError> {
        self.writer
            .call(|reply| DbWriteCommand::AbortSendIdempotency {
                approval_id: approval_id.to_string(),
                idempotency_key: idempotency_key.to_string(),
                restore_status,
                reply,
            })
            .await
    }

    async fn call_with_401_retry<T, F, Fut>(
        &self,
        account_id: &str,
        token: &mut SecretString,
        auth_retry_count: &mut u8,
        now_epoch: i64,
        mut op: F,
    ) -> Result<T, TransportError>
    where
        F: FnMut(SecretString) -> Fut,
        Fut: Future<Output = Result<T, TransportError>>,
    {
        loop {
            match op(token.clone()).await {
                Ok(val) => return Ok(val),
                Err(TransportError::Unauthorized401) => {
                    if *auth_retry_count >= 1 {
                        let _ = self
                            .writer
                            .call(|reply| DbWriteCommand::UpdateAccountStatus {
                                account_id: account_id.to_string(),
                                status: SyncStatus::NeedsReauth,
                                backoff_until: None,
                                last_error: Some("unauthorized_401".to_string()),
                                reply,
                            })
                            .await;
                        return Err(TransportError::Unauthorized401);
                    }
                    *auth_retry_count += 1;
                    match self.oauth.force_refresh_once_at(account_id, now_epoch).await {
                        Ok(new_tok) => {
                            *token = new_tok;
                        }
                        Err(AppError::Transport(te)) => return Err(te),
                        Err(e) => return Err(TransportError::Unavailable503(e.to_string())),
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn compute_has_external(
        &self,
        account_id: &str,
        thread_pk: Option<i64>,
        to_addrs: &[String],
        cc_addrs: &[String],
    ) -> Result<bool, AppError> {
        let account_email = self.reader.get_account_email(account_id)?;
        let trusted = self.vault.snapshot().trusted_internal_emails;
        let participants = match thread_pk {
            Some(tpk) => Some(self.reader.get_thread_participant_emails(tpk)?),
            None => None,
        };
        Ok(has_external_recipient(
            &account_email,
            &trusted,
            participants.as_deref(),
            to_addrs,
            cc_addrs,
        ))
    }

    /// Executes CEO draft approval & send under `interactive_semaphore(2)` using the current clock.
    pub async fn approve_and_send(
        &self,
        approval_id: &str,
        req: ApproveSendReq,
    ) -> Result<SendReceiptDto, AppError> {
        let now = self.now();
        self.approve_and_send_at(approval_id, req, now).await
    }

    /// Executes CEO draft approval & send at an explicit UNIX timestamp (deterministic for 600s dedup tests).
    pub async fn approve_and_send_at(
        &self,
        approval_id: &str,
        req: ApproveSendReq,
        now_epoch: i64,
    ) -> Result<SendReceiptDto, AppError> {
        let ks = self.kill_switch_mode();
        if ks != KillSwitchMode::Normal {
            return Err(AppError::KillSwitchLocked(ks));
        }

        let _permit = self
            .interactive_semaphore
            .acquire()
            .await
            .map_err(|_| AppError::Storage(StorageError::WriterClosed))?;

        let draft: DraftApprovalDto = self.reader.get_draft_approval(approval_id)?;

        let final_subject = req.subject.clone().unwrap_or_else(|| draft.subject.clone());
        let final_to = req
            .to_addrs
            .clone()
            .unwrap_or_else(|| draft.to_addrs.clone());
        let final_cc = req
            .cc_addrs
            .clone()
            .unwrap_or_else(|| draft.cc_addrs.clone());
        let final_body = req
            .body_text
            .clone()
            .unwrap_or_else(|| draft.body_text.clone());

        let is_edited = final_subject != draft.subject
            || final_to != draft.to_addrs
            || final_cc != draft.cc_addrs
            || final_body != draft.body_text;

        let request_sha256 = canonical_send_request_sha256(
            &draft.account_id,
            draft.thread_pk,
            &final_subject,
            &final_to,
            &final_cc,
            &final_body,
        );

        let idempotency_key = req.idempotency_key.clone();
        self.writer
            .call(|reply| DbWriteCommand::AcquireSendIdempotency {
                req: IdempotencyAcquireReq {
                    approval_id: approval_id.to_string(),
                    idempotency_key: idempotency_key.clone(),
                    account_id: draft.account_id.clone(),
                    request_sha256: request_sha256.clone(),
                    now_epoch,
                },
                reply,
            })
            .await?;

        // Lock acquired (`approved_sending`). Every failure before `drafts.send` must abort cleanly.
        let mut token = match self
            .oauth
            .ensure_fresh_token_at(&draft.account_id, now_epoch)
            .await
        {
            Ok(t) => t,
            Err(e) => {
                let _ = self
                    .abort_idempotency(approval_id, &idempotency_key, DraftStatus::PendingCeo)
                    .await;
                return Err(e);
            }
        };

        let mut auth_retry_count: u8 = 0;

        // Step 1: Verify remote draft still exists and matches our expected gmail_draft_message_id.
        let remote_draft_opt: Option<RemoteDraft> = match self
            .call_with_401_retry(
                &draft.account_id,
                &mut token,
                &mut auth_retry_count,
                now_epoch,
                |tok| {
                    let t = self.transport.clone();
                    let acc = draft.account_id.clone();
                    let gid = draft.gmail_draft_id.clone();
                    async move { t.get_draft(&acc, &tok, &gid).await }
                },
            )
            .await
        {
            Ok(opt) => opt,
            Err(te) => {
                let _ = self
                    .abort_idempotency(approval_id, &idempotency_key, DraftStatus::PendingCeo)
                    .await;
                return Err(AppError::Transport(te));
            }
        };

        let Some(remote_draft) = remote_draft_opt else {
            self.abort_idempotency(approval_id, &idempotency_key, DraftStatus::SyncedExternally)
                .await?;
            return Err(AppError::Approval(ApprovalError::SyncedExternally));
        };

        if remote_draft.gmail_draft_message_id != draft.gmail_draft_message_id {
            self.abort_idempotency(approval_id, &idempotency_key, DraftStatus::SyncedExternally)
                .await?;
            return Err(AppError::Approval(ApprovalError::SyncedExternally));
        }

        // Step 2: Validate RFC 2822 headers + external recipient confirmation.
        if let Err(e) = validate_draft_headers(&final_subject, &final_to, &final_cc) {
            let _ = self
                .abort_idempotency(approval_id, &idempotency_key, DraftStatus::PendingCeo)
                .await;
            return Err(e);
        }

        let has_external = match self.compute_has_external(
            &draft.account_id,
            draft.thread_pk,
            &final_to,
            &final_cc,
        ) {
            Ok(ext) => ext,
            Err(e) => {
                let _ = self
                    .abort_idempotency(approval_id, &idempotency_key, DraftStatus::PendingCeo)
                    .await;
                return Err(e);
            }
        };

        if has_external && !req.confirm_external_recipient {
            self.abort_idempotency(approval_id, &idempotency_key, DraftStatus::PendingCeo)
                .await?;
            return Err(AppError::Approval(
                ApprovalError::ExternalRecipientConfirmRequired,
            ));
        }

        let final_content = DraftFinalContent {
            subject: final_subject.clone(),
            to_addrs: final_to.clone(),
            cc_addrs: final_cc.clone(),
            body_text: final_body.clone(),
            has_external_recipient: has_external,
        };

        // Step 3: If CEO edited the draft, patch remote draft and persist new gmail_draft_message_id.
        if is_edited {
            let (thread_id, in_reply_to) = match draft.thread_pk {
                Some(tpk) => match self.reader.get_last_thread_reply_target(tpk) {
                    Ok(rt) => (Some(rt.gmail_thread_id), rt.rfc_message_id),
                    Err(_) => (None, None),
                },
                None => (None, None),
            };
            let payload = DraftPayload {
                thread_id,
                in_reply_to,
                subject: final_subject.clone(),
                to_addrs: final_to.clone(),
                cc_addrs: final_cc.clone(),
                body_text: final_body.clone(),
            };

            match self
                .call_with_401_retry(
                    &draft.account_id,
                    &mut token,
                    &mut auth_retry_count,
                    now_epoch,
                    |tok| {
                        let t = self.transport.clone();
                        let acc = draft.account_id.clone();
                        let gid = draft.gmail_draft_id.clone();
                        let p = payload.clone();
                        async move { t.update_draft(&acc, &tok, &gid, &p).await }
                    },
                )
                .await
            {
                Ok(updated) => {
                    let fc = final_content.clone();
                    if let Err(e) = self
                        .writer
                        .call(|reply| DbWriteCommand::UpdateDraftAfterRemotePatch {
                            approval_id: approval_id.to_string(),
                            new_gmail_draft_msg_id: updated.gmail_draft_message_id,
                            content: fc,
                            reply,
                        })
                        .await
                    {
                        let _ = self
                            .abort_idempotency(
                                approval_id,
                                &idempotency_key,
                                DraftStatus::PendingCeo,
                            )
                            .await;
                        return Err(e);
                    }
                }
                Err(TransportError::Unavailable503(msg)) => {
                    // Probe drafts.get to see if update actually landed before timeout/503.
                    if let Ok(Some(probe)) = self
                        .call_with_401_retry(
                            &draft.account_id,
                            &mut token,
                            &mut auth_retry_count,
                            now_epoch,
                            |tok| {
                                let t = self.transport.clone();
                                let acc = draft.account_id.clone();
                                let gid = draft.gmail_draft_id.clone();
                                async move { t.get_draft(&acc, &tok, &gid).await }
                            },
                        )
                        .await
                    {
                        if probe.gmail_draft_message_id != draft.gmail_draft_message_id {
                            let remote_sha = canonical_send_request_sha256(
                                &draft.account_id,
                                draft.thread_pk,
                                &probe.subject,
                                &probe.to_addrs,
                                &probe.cc_addrs,
                                &probe.body_text,
                            );
                            if remote_sha == request_sha256 {
                                let fc = final_content.clone();
                                let _ = self
                                    .writer
                                    .call(|reply| DbWriteCommand::UpdateDraftAfterRemotePatch {
                                        approval_id: approval_id.to_string(),
                                        new_gmail_draft_msg_id: probe.gmail_draft_message_id,
                                        content: fc,
                                        reply,
                                    })
                                    .await;
                            }
                        }
                    }
                    self.abort_idempotency(approval_id, &idempotency_key, DraftStatus::PendingCeo)
                        .await?;
                    return Err(AppError::Transport(TransportError::Unavailable503(msg)));
                }
                Err(te) => {
                    let _ = self
                        .abort_idempotency(approval_id, &idempotency_key, DraftStatus::PendingCeo)
                        .await;
                    return Err(AppError::Transport(te));
                }
            }
        }

        // Step 4: Send draft via Gmail API.
        match self
            .call_with_401_retry(
                &draft.account_id,
                &mut token,
                &mut auth_retry_count,
                now_epoch,
                |tok| {
                    let t = self.transport.clone();
                    let acc = draft.account_id.clone();
                    let gid = draft.gmail_draft_id.clone();
                    async move { t.send_draft(&acc, &tok, &gid).await }
                },
            )
            .await
        {
            Ok(sent_msg_id) => {
                let sent_id_opt = Some(sent_msg_id.clone());
                self.writer
                    .call(|reply| DbWriteCommand::FinalizeDraftSent {
                        approval_id: approval_id.to_string(),
                        idempotency_key,
                        gmail_sent_msg_id: sent_id_opt,
                        sent_at: now_epoch,
                        final_content,
                        reply,
                    })
                    .await?;
                Ok(SendReceiptDto {
                    approval_id: approval_id.to_string(),
                    gmail_sent_msg_id: Some(sent_msg_id),
                    sent_at: now_epoch,
                })
            }
            Err(TransportError::BadRequest400(msg)) => {
                self.abort_idempotency(approval_id, &idempotency_key, DraftStatus::PendingCeo)
                    .await?;
                Err(AppError::Transport(TransportError::BadRequest400(msg)))
            }
            Err(TransportError::RateLimited429 { retry_after_secs }) => {
                self.abort_idempotency(approval_id, &idempotency_key, DraftStatus::PendingCeo)
                    .await?;
                Err(AppError::Transport(TransportError::RateLimited429 {
                    retry_after_secs,
                }))
            }
            Err(TransportError::Unavailable503(msg)) => {
                // Probe drafts.get immediately: 404 => sent, Some => unsent, 503 => leave approved_sending for reconciler.
                match self
                    .call_with_401_retry(
                        &draft.account_id,
                        &mut token,
                        &mut auth_retry_count,
                        now_epoch,
                        |tok| {
                            let t = self.transport.clone();
                            let acc = draft.account_id.clone();
                            let gid = draft.gmail_draft_id.clone();
                            async move { t.get_draft(&acc, &tok, &gid).await }
                        },
                    )
                    .await
                {
                    Ok(Some(_)) => {
                        self.abort_idempotency(
                            approval_id,
                            &idempotency_key,
                            DraftStatus::PendingCeo,
                        )
                        .await?;
                        Err(AppError::Transport(TransportError::Unavailable503(msg)))
                    }
                    Ok(None) => {
                        self.writer
                            .call(|reply| DbWriteCommand::FinalizeDraftSent {
                                approval_id: approval_id.to_string(),
                                idempotency_key,
                                gmail_sent_msg_id: None,
                                sent_at: now_epoch,
                                final_content,
                                reply,
                            })
                            .await?;
                        Ok(SendReceiptDto {
                            approval_id: approval_id.to_string(),
                            gmail_sent_msg_id: None,
                            sent_at: now_epoch,
                        })
                    }
                    Err(_) => {
                        // Leave `approved_sending` locked for `reconcile_stuck_approvals()`.
                        Err(AppError::Transport(TransportError::Unavailable503(msg)))
                    }
                }
            }
            Err(te) => {
                let _ = self
                    .abort_idempotency(approval_id, &idempotency_key, DraftStatus::PendingCeo)
                    .await;
                Err(AppError::Transport(te))
            }
        }
    }

    /// Reconciles stuck `approved_sending` approvals (`None` at `BOOT_INIT`, `Some(now - 600)` on 5m timer).
    pub async fn reconcile_stuck_approvals(
        &self,
        cutoff_epoch: Option<i64>,
    ) -> Result<usize, AppError> {
        let now = self.now();
        self.reconcile_stuck_approvals_at(cutoff_epoch, now).await
    }

    pub async fn reconcile_stuck_approvals_at(
        &self,
        cutoff_epoch: Option<i64>,
        now_epoch: i64,
    ) -> Result<usize, AppError> {
        if self.kill_switch_mode() == KillSwitchMode::FullFreeze {
            return Ok(0);
        }

        let stuck = self.reader.list_stuck_approvals(cutoff_epoch)?;
        let mut reconciled = 0usize;

        for rec in stuck {
            if self.kill_switch_mode() == KillSwitchMode::FullFreeze {
                break;
            }
            if rec.active_idempotency_key.is_empty() {
                continue;
            }

            let mut token = match self
                .oauth
                .ensure_fresh_token_at(&rec.account_id, now_epoch)
                .await
            {
                Ok(t) => t,
                Err(_) => continue,
            };
            let mut auth_retry_count = 0u8;

            let remote_opt = match self
                .call_with_401_retry(
                    &rec.account_id,
                    &mut token,
                    &mut auth_retry_count,
                    now_epoch,
                    |tok| {
                        let t = self.transport.clone();
                        let acc = rec.account_id.clone();
                        let gid = rec.gmail_draft_id.clone();
                        async move { t.get_draft(&acc, &tok, &gid).await }
                    },
                )
                .await
            {
                Ok(opt) => opt,
                Err(_) => continue,
            };

            match remote_opt {
                None => {
                    let draft = self.reader.get_draft_approval(&rec.approval_id)?;
                    let final_content = DraftFinalContent {
                        subject: draft.subject,
                        to_addrs: draft.to_addrs,
                        cc_addrs: draft.cc_addrs,
                        body_text: draft.body_text,
                        has_external_recipient: draft.has_external_recipient,
                    };
                    self.writer
                        .call(|reply| DbWriteCommand::FinalizeDraftSent {
                            approval_id: rec.approval_id,
                            idempotency_key: rec.active_idempotency_key,
                            gmail_sent_msg_id: None,
                            sent_at: now_epoch,
                            final_content,
                            reply,
                        })
                        .await?;
                    reconciled += 1;
                }
                Some(remote) => {
                    if remote.gmail_draft_message_id == rec.gmail_draft_message_id {
                        self.abort_idempotency(
                            &rec.approval_id,
                            &rec.active_idempotency_key,
                            DraftStatus::PendingCeo,
                        )
                        .await?;
                        reconciled += 1;
                    } else {
                        let remote_sha = canonical_send_request_sha256(
                            &rec.account_id,
                            rec.thread_pk,
                            &remote.subject,
                            &remote.to_addrs,
                            &remote.cc_addrs,
                            &remote.body_text,
                        );
                        if remote_sha == rec.expected_request_sha256 {
                            let has_external = self.compute_has_external(
                                &rec.account_id,
                                rec.thread_pk,
                                &remote.to_addrs,
                                &remote.cc_addrs,
                            )?;
                            let content = DraftFinalContent {
                                subject: remote.subject,
                                to_addrs: remote.to_addrs,
                                cc_addrs: remote.cc_addrs,
                                body_text: remote.body_text,
                                has_external_recipient: has_external,
                            };
                            let app_id = rec.approval_id.clone();
                            self.writer
                                .call(|reply| DbWriteCommand::UpdateDraftAfterRemotePatch {
                                    approval_id: app_id,
                                    new_gmail_draft_msg_id: remote.gmail_draft_message_id,
                                    content,
                                    reply,
                                })
                                .await?;
                            self.abort_idempotency(
                                &rec.approval_id,
                                &rec.active_idempotency_key,
                                DraftStatus::PendingCeo,
                            )
                            .await?;
                            reconciled += 1;
                        } else {
                            self.abort_idempotency(
                                &rec.approval_id,
                                &rec.active_idempotency_key,
                                DraftStatus::SyncedExternally,
                            )
                            .await?;
                            reconciled += 1;
                        }
                    }
                }
            }
        }

        Ok(reconciled)
    }
}
