use crate::domain::mime_text::{
    build_rich_rfc2822_message, canonical_send_request_sha256_rich, compile_markdown_safe_html,
    has_external_recipient, normalize_gmail_identity, validate_draft_headers,
    MAX_DRAFT_ATTACHMENTS_TOTAL_BYTES, MAX_DRAFT_ATTACHMENT_COUNT,
};
use crate::domain::types::{
    validate_no_bcc, AppError, ApprovalError, ApproveSendReq, CreateDraftReq, DraftApprovalDto,
    DraftAttachmentRef, DraftFinalContent, DraftKind, DraftPayload, DraftStatus, DraftUploadDto,
    IdempotencyAcquireReq, KillSwitchMode, NewDraftApproval, PatchDraftReq, RemoteDraft,
    SendReceiptDto, StorageError, SyncStatus, TransportError,
};
use crate::storage::{
    DbWriteCommand, DbWriterHandle, DraftUploadDiskStore, StorageReader, VaultFileStore,
};
use crate::sync::now_epoch_secs;
use crate::sync::oauth2::OAuthManager;
use crate::sync::transport::MailTransport;
use secrecy::SecretString;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::sync::{Mutex as AsyncMutex, Semaphore};

const INTERACTIVE_SEND_CONCURRENCY: usize = 2;

type ResolvedUploadData = (Vec<DraftAttachmentRef>, Vec<(String, String, Vec<u8>)>);

/// Coordinates CEO/AI draft creation, remote patch (`PATCH /drafts/:id`), CEO approval & send
/// (`drafts.get -> drafts.update -> drafts.send`), idempotency locking (`approved_sending`),
/// and crash/timeout reconciliation (`BOOT_INIT` & 5m timer).
pub struct DraftApprovalEngine {
    transport: Arc<dyn MailTransport>,
    oauth: Arc<OAuthManager>,
    reader: StorageReader,
    writer: DbWriterHandle,
    vault: Arc<VaultFileStore>,
    kill_switch_cache: Arc<AtomicU8>,
    uploads_store: Option<DraftUploadDiskStore>,
    draft_locks: StdMutex<HashMap<String, Arc<AsyncMutex<()>>>>,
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
            uploads_store: None,
            draft_locks: StdMutex::new(HashMap::new()),
            interactive_semaphore: Arc::new(Semaphore::new(INTERACTIVE_SEND_CONCURRENCY)),
            clock,
        }
    }

    pub fn with_uploads_store(mut self, store: DraftUploadDiskStore) -> Self {
        self.uploads_store = Some(store);
        self
    }

    fn lock_for_draft(&self, approval_id: &str) -> Arc<AsyncMutex<()>> {
        let mut map = self
            .draft_locks
            .lock()
            .expect("draft_locks mutex poisoned");
        map.entry(approval_id.to_string())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    fn resolve_and_load_uploads(
        &self,
        account_id: &str,
        upload_ids: &[String],
        expected_uploader: Option<&str>,
        allowed_existing_approval_id: Option<&str>,
    ) -> Result<ResolvedUploadData, AppError> {
        let mut unique_ids = Vec::new();
        let mut seen = HashSet::new();
        for id in upload_ids {
            let trimmed = id.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
                unique_ids.push(trimmed.to_string());
            }
        }
        if unique_ids.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        if unique_ids.len() > MAX_DRAFT_ATTACHMENT_COUNT {
            return Err(AppError::Validation(format!(
                "attachment count {} exceeds cap {}",
                unique_ids.len(),
                MAX_DRAFT_ATTACHMENT_COUNT
            )));
        }

        let rows = self
            .reader
            .get_draft_uploads_by_ids(account_id, &unique_ids)?;
        if rows.len() != unique_ids.len() {
            return Err(AppError::Storage(StorageError::NotFound(
                "one or more draft attachment uploads not found for account".to_string(),
            )));
        }

        let row_by_id: HashMap<String, DraftUploadDto> = rows
            .into_iter()
            .map(|r| (r.upload_id.clone(), r))
            .collect();

        let store = self.uploads_store.as_ref().ok_or_else(|| {
            AppError::Storage(StorageError::VaultIo(
                "draft uploads disk store not configured".to_string(),
            ))
        })?;

        let mut total_bytes = 0usize;
        let mut refs = Vec::with_capacity(unique_ids.len());
        let mut blobs = Vec::with_capacity(unique_ids.len());

        for uid in &unique_ids {
            let row = &row_by_id[uid];
            if let Some(exp) = expected_uploader {
                if row.uploaded_by != exp {
                    return Err(AppError::Forbidden(format!(
                        "upload {} belongs to '{}', not '{}'",
                        row.upload_id, row.uploaded_by, exp
                    )));
                }
            }
            if let Some(ref linked) = row.linked_approval_id {
                if allowed_existing_approval_id != Some(linked.as_str()) {
                    return Err(AppError::Conflict(format!(
                        "upload {} is already linked to draft {}",
                        row.upload_id, linked
                    )));
                }
            }
            let sz = row.size_bytes.max(0) as usize;
            total_bytes = total_bytes.saturating_add(sz);
            if total_bytes > MAX_DRAFT_ATTACHMENTS_TOTAL_BYTES {
                return Err(AppError::Validation(format!(
                    "combined draft attachment size {} exceeds cap {}",
                    total_bytes, MAX_DRAFT_ATTACHMENTS_TOTAL_BYTES
                )));
            }
            let bytes = store.read_staging_file(&row.storage_relpath)?;
            refs.push(DraftAttachmentRef {
                upload_id: row.upload_id.clone(),
                filename: row.filename.clone(),
                mime_type: row.mime_type.clone(),
                size_bytes: row.size_bytes,
                sha256: row.sha256.clone(),
            });
            blobs.push((row.filename.clone(), row.mime_type.clone(), bytes));
        }

        Ok((refs, blobs))
    }

    fn load_attachment_blobs_for_refs(
        &self,
        account_id: &str,
        refs: &[DraftAttachmentRef],
    ) -> Result<Vec<(String, String, Vec<u8>)>, AppError> {
        if refs.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<String> = refs.iter().map(|r| r.upload_id.clone()).collect();
        let rows = self.reader.get_draft_uploads_by_ids(account_id, &ids)?;
        if rows.len() != ids.len() {
            return Err(AppError::Storage(StorageError::NotFound(
                "missing staging blob for existing draft attachment".to_string(),
            )));
        }
        let store = self.uploads_store.as_ref().ok_or_else(|| {
            AppError::Storage(StorageError::VaultIo(
                "draft uploads disk store not configured".to_string(),
            ))
        })?;
        let map: HashMap<String, DraftUploadDto> = rows
            .into_iter()
            .map(|r| (r.upload_id.clone(), r))
            .collect();
        let mut out = Vec::with_capacity(refs.len());
        let mut total_bytes = 0usize;
        for r in refs {
            let row = &map[&r.upload_id];
            let bytes = store.read_staging_file(&row.storage_relpath)?;
            total_bytes = total_bytes.saturating_add(bytes.len());
            if total_bytes > MAX_DRAFT_ATTACHMENTS_TOTAL_BYTES {
                return Err(AppError::Validation(format!(
                    "combined draft attachment size exceeds cap {}",
                    MAX_DRAFT_ATTACHMENTS_TOTAL_BYTES
                )));
            }
            out.push((row.filename.clone(), row.mime_type.clone(), bytes));
        }
        Ok(out)
    }

    /// Creates a draft on Gmail (plain/Markdown/HTML, optional attachments, `reply_all`, `forward`)
    /// and persists the approval record in SQLite (`pending_ceo`).
    pub async fn create_draft(
        &self,
        req: CreateDraftReq,
        actor_role: &str,
    ) -> Result<DraftApprovalDto, AppError> {
        let ks = self.kill_switch_mode();
        if ks != KillSwitchMode::Normal {
            return Err(AppError::KillSwitchLocked(ks));
        }
        validate_no_bcc(&req.bcc, &req.bcc_addrs)?;
        let (compiled_text, compiled_html) =
            compile_markdown_safe_html(&req.body_text, req.body_format)?;

        let account_email = self.reader.get_account_email(&req.account_id)?;
        let self_identity = normalize_gmail_identity(&account_email);

        let effective_source_pk = match req.source_message_pk {
            Some(mpk) => Some(mpk),
            None if req.draft_kind != DraftKind::NewOrReply => match req.thread_pk {
                Some(tpk) => self
                    .reader
                    .get_thread_detail(tpk)
                    .ok()
                    .and_then(|d| d.messages.last().map(|m| m.message_pk)),
                None => None,
            },
            None => None,
        };

        let mut thread_pk = req.thread_pk;
        let mut to_addrs = req.to_addrs.clone();
        let mut cc_addrs = req.cc_addrs.clone().unwrap_or_default();

        if req.draft_kind == DraftKind::ReplyAll {
            let src_pk = effective_source_pk.ok_or_else(|| {
                AppError::Validation("reply_all requires thread_pk or source_message_pk".into())
            })?;
            let meta = self.reader.get_message_reply_meta(src_pk)?;
            if meta.account_id != req.account_id {
                return Err(AppError::Validation(format!(
                    "source_message_pk {src_pk} does not belong to account {}",
                    req.account_id
                )));
            }
            if thread_pk.is_none() {
                thread_pk = Some(meta.thread_pk);
            }

            let raw_to_candidates = if to_addrs.is_empty() {
                let mut list = Vec::new();
                if let Some(rt) = meta.reply_to_addr {
                    list.push(rt);
                } else if !meta.from_addr.trim().is_empty() {
                    list.push(meta.from_addr);
                }
                list.extend(meta.to_addrs);
                list
            } else {
                to_addrs
            };

            let raw_cc_candidates = if cc_addrs.is_empty() && req.cc_addrs.is_none() {
                meta.cc_addrs
            } else {
                cc_addrs
            };

            let mut seen_norm = HashSet::new();
            let mut filtered_to = Vec::new();
            for addr in raw_to_candidates {
                let norm = normalize_gmail_identity(&addr);
                if !norm.is_empty() && norm != self_identity && seen_norm.insert(norm) {
                    filtered_to.push(addr);
                }
            }
            let mut filtered_cc = Vec::new();
            for addr in raw_cc_candidates {
                let norm = normalize_gmail_identity(&addr);
                if !norm.is_empty() && norm != self_identity && seen_norm.insert(norm) {
                    filtered_cc.push(addr);
                }
            }

            if filtered_to.is_empty() && !filtered_cc.is_empty() {
                filtered_to.push(filtered_cc.remove(0));
            }
            if filtered_to.is_empty() {
                return Err(AppError::Validation(
                    "reply_all yielded no external/other recipients after stripping self address"
                        .to_string(),
                ));
            }
            to_addrs = filtered_to;
            cc_addrs = filtered_cc;
        } else if to_addrs.is_empty() {
            return Err(AppError::Validation(
                "to_addrs must contain at least one recipient".to_string(),
            ));
        }

        validate_draft_headers(&req.subject, &to_addrs, &cc_addrs)?;

        let (thread_id, in_reply_to, participants) = match thread_pk {
            Some(tpk) if req.draft_kind != DraftKind::Forward => {
                let thread_acc = self.reader.get_thread_account_id(tpk)?;
                if thread_acc != req.account_id {
                    return Err(AppError::Validation(format!(
                        "thread {tpk} does not belong to account {}",
                        req.account_id
                    )));
                }
                let reply_target = self.reader.get_last_thread_reply_target(tpk).ok();
                let parts = self.reader.get_thread_participant_emails(tpk)?;
                match reply_target {
                    Some(rt) => (Some(rt.gmail_thread_id), rt.rfc_message_id, Some(parts)),
                    None => (None, None, Some(parts)),
                }
            }
            _ => (None, None, None),
        };

        let now = self.now();
        let expected_uploader = if actor_role == "ceo" {
            None
        } else {
            Some(actor_role)
        };
        let (mut att_refs, mut att_blobs) = self.resolve_and_load_uploads(
            &req.account_id,
            &req.attachment_upload_ids,
            expected_uploader,
            None,
        )?;

        let mut token = self
            .oauth
            .ensure_fresh_token_at(&req.account_id, now)
            .await?;
        let mut auth_retry_count = 0u8;

        if !req.forward_attachment_ids.is_empty() {
            if req.draft_kind != DraftKind::Forward {
                return Err(AppError::Validation(
                    "forward_attachment_ids is only valid when draft_kind='forward'".to_string(),
                ));
            }
            let src_pk = effective_source_pk.ok_or_else(|| {
                AppError::Validation(
                    "forward_attachment_ids requires source_message_pk".to_string(),
                )
            })?;
            let mut unique_att_ids = Vec::new();
            let mut seen_aids = HashSet::new();
            for aid in &req.forward_attachment_ids {
                if seen_aids.insert(*aid) {
                    unique_att_ids.push(*aid);
                }
            }
            let metas = self
                .reader
                .get_message_attachments_by_ids(src_pk, &unique_att_ids)?;
            if metas.len() != unique_att_ids.len() {
                return Err(AppError::Validation(format!(
                    "one or more forward_attachment_ids do not belong to message {src_pk}"
                )));
            }
            if att_refs.len() + metas.len() > MAX_DRAFT_ATTACHMENT_COUNT {
                return Err(AppError::Validation(format!(
                    "combined attachment count exceeds cap {}",
                    MAX_DRAFT_ATTACHMENT_COUNT
                )));
            }
            let store = self.uploads_store.as_ref().ok_or_else(|| {
                AppError::Storage(StorageError::VaultIo(
                    "draft uploads disk store not configured".to_string(),
                ))
            })?;

            let mut running_bytes: usize = att_blobs.iter().map(|(_, _, b)| b.len()).sum();
            for meta in metas {
                if meta.account_id != req.account_id {
                    return Err(AppError::Validation(
                        "forward attachment account mismatch".to_string(),
                    ));
                }
                let msg_id = meta.gmail_msg_id.clone();
                let gatt_id = meta.gmail_att_id.clone();
                let acc = req.account_id.clone();
                let data = self
                    .call_with_401_retry(
                        &req.account_id,
                        &mut token,
                        &mut auth_retry_count,
                        now,
                        |tok| {
                            let t = self.transport.clone();
                            let a = acc.clone();
                            let m = msg_id.clone();
                            let g = gatt_id.clone();
                            async move {
                                t.fetch_attachment_bytes(
                                    &a,
                                    &tok,
                                    &m,
                                    &g,
                                    MAX_DRAFT_ATTACHMENTS_TOTAL_BYTES,
                                )
                                .await
                            }
                        },
                    )
                    .await
                    .map_err(AppError::Transport)?;

                running_bytes = running_bytes.saturating_add(data.len());
                if running_bytes > MAX_DRAFT_ATTACHMENTS_TOTAL_BYTES {
                    return Err(AppError::Validation(format!(
                        "combined forward attachment bytes {} exceeds cap {}",
                        running_bytes, MAX_DRAFT_ATTACHMENTS_TOTAL_BYTES
                    )));
                }
                let uid = uuid::Uuid::new_v4().to_string();
                let saved = store.write_staging_file(&uid, &meta.filename, &meta.mime_type, &data)?;
                let up_dto = DraftUploadDto {
                    upload_id: uid.clone(),
                    account_id: req.account_id.clone(),
                    uploaded_by: actor_role.to_string(),
                    filename: saved.filename.clone(),
                    mime_type: saved.mime_type.clone(),
                    size_bytes: saved.size_bytes,
                    sha256: saved.sha256.clone(),
                    storage_relpath: saved.storage_relpath,
                    linked_approval_id: None,
                    created_at: now,
                };
                self.writer
                    .call(|reply| DbWriteCommand::RegisterDraftUpload {
                        upload: up_dto,
                        reply,
                    })
                    .await?;
                att_refs.push(DraftAttachmentRef {
                    upload_id: uid,
                    filename: saved.filename.clone(),
                    mime_type: saved.mime_type.clone(),
                    size_bytes: saved.size_bytes,
                    sha256: saved.sha256,
                });
                att_blobs.push((saved.filename, saved.mime_type, data));
            }
        }

        let trusted = self.vault.snapshot().trusted_internal_emails;
        let has_external = has_external_recipient(
            &account_email,
            &trusted,
            participants.as_deref(),
            &to_addrs,
            &cc_addrs,
        );

        let payload = DraftPayload {
            thread_id,
            in_reply_to,
            subject: req.subject.clone(),
            to_addrs: to_addrs.clone(),
            cc_addrs: cc_addrs.clone(),
            body_text: compiled_text.clone(),
            body_format: req.body_format,
            body_html: compiled_html.clone(),
            attachments: att_refs.clone(),
        };
        let raw_mime = build_rich_rfc2822_message(&payload, &att_blobs)?;

        let remote = self
            .call_with_401_retry(
                &req.account_id,
                &mut token,
                &mut auth_retry_count,
                now,
                |tok| {
                    let t = self.transport.clone();
                    let acc = req.account_id.clone();
                    let p = payload.clone();
                    let m = raw_mime.clone();
                    async move { t.create_draft_mime(&acc, &tok, &p, &m).await }
                },
            )
            .await
            .map_err(AppError::Transport)?;

        let att_shas: Vec<String> = att_refs.iter().map(|a| a.sha256.clone()).collect();
        let content_sha256 = canonical_send_request_sha256_rich(
            &req.account_id,
            thread_pk,
            &req.subject,
            &to_addrs,
            &cc_addrs,
            &compiled_text,
            req.body_format,
            compiled_html.as_deref(),
            &att_shas,
        );

        let draft = NewDraftApproval {
            account_id: req.account_id,
            thread_pk,
            gmail_draft_id: remote.gmail_draft_id,
            gmail_draft_message_id: remote.gmail_draft_message_id,
            subject: req.subject,
            to_addrs,
            cc_addrs,
            body_text: compiled_text,
            body_format: req.body_format,
            body_html: compiled_html,
            attachments: att_refs,
            draft_kind: req.draft_kind,
            source_message_pk: effective_source_pk,
            content_sha256,
            has_external_recipient: has_external,
            created_by: actor_role.to_string(),
            now_epoch: now,
        };

        self.writer
            .call(|reply| DbWriteCommand::UpsertDraftApproval { draft, reply })
            .await
    }

    /// Atomically patches an existing `pending_ceo` draft in Gmail first and then SQLite.
    /// AI callers may only patch `created_by == 'ai_agent'` drafts; Gmail 404 transitions to `synced_externally` (409).
    pub async fn patch_draft(
        &self,
        approval_id: &str,
        patch: PatchDraftReq,
        caller_role: &str,
    ) -> Result<DraftApprovalDto, AppError> {
        let ks = self.kill_switch_mode();
        if ks != KillSwitchMode::Normal {
            return Err(AppError::KillSwitchLocked(ks));
        }
        validate_no_bcc(&patch.bcc, &patch.bcc_addrs)?;

        let draft_lock = self.lock_for_draft(approval_id);
        let _guard = draft_lock.lock().await;

        let current = self.reader.get_draft_approval(approval_id)?;
        if current.status != DraftStatus::PendingCeo {
            return Err(AppError::Conflict(format!(
                "draft approval {approval_id} has status '{}', expected 'pending_ceo'",
                current.status.as_str()
            )));
        }
        if caller_role != "ceo" && current.created_by != caller_role {
            return Err(AppError::Forbidden(format!(
                "caller '{caller_role}' cannot patch draft owned by '{}'",
                current.created_by
            )));
        }

        let merged_subject = patch
            .subject
            .clone()
            .unwrap_or_else(|| current.subject.clone());
        let merged_to = patch
            .to_addrs
            .clone()
            .unwrap_or_else(|| current.to_addrs.clone());
        let merged_cc = patch
            .cc_addrs
            .clone()
            .unwrap_or_else(|| current.cc_addrs.clone());
        if merged_to.is_empty() {
            return Err(AppError::Validation(
                "to_addrs must contain at least one recipient".to_string(),
            ));
        }
        validate_draft_headers(&merged_subject, &merged_to, &merged_cc)?;

        let merged_format = patch.body_format.unwrap_or(current.body_format);
        let raw_body_changed = patch.body_text.is_some() || patch.body_format.is_some();
        let (merged_body_text, merged_body_html) = if raw_body_changed {
            let input_body = patch
                .body_text
                .as_deref()
                .unwrap_or(&current.body_text);
            compile_markdown_safe_html(input_body, merged_format)?
        } else {
            (current.body_text.clone(), current.body_html.clone())
        };

        let expected_uploader = if caller_role == "ceo" {
            None
        } else {
            Some(caller_role)
        };
        let (merged_atts, att_blobs) = if let Some(ref ids) = patch.attachment_upload_ids {
            self.resolve_and_load_uploads(
                &current.account_id,
                ids,
                expected_uploader,
                Some(approval_id),
            )?
        } else {
            let blobs = self.load_attachment_blobs_for_refs(
                &current.account_id,
                &current.attachments,
            )?;
            (current.attachments.clone(), blobs)
        };

        let has_external = self.compute_has_external(
            &current.account_id,
            current.thread_pk,
            &merged_to,
            &merged_cc,
        )?;

        let (thread_id, in_reply_to) = match current.thread_pk {
            Some(tpk) => match self.reader.get_last_thread_reply_target(tpk) {
                Ok(rt) => (Some(rt.gmail_thread_id), rt.rfc_message_id),
                Err(_) => (None, None),
            },
            None => (None, None),
        };

        let payload = DraftPayload {
            thread_id,
            in_reply_to,
            subject: merged_subject.clone(),
            to_addrs: merged_to.clone(),
            cc_addrs: merged_cc.clone(),
            body_text: merged_body_text.clone(),
            body_format: merged_format,
            body_html: merged_body_html.clone(),
            attachments: merged_atts.clone(),
        };
        let raw_mime = build_rich_rfc2822_message(&payload, &att_blobs)?;

        let now = self.now();
        let mut token = self
            .oauth
            .ensure_fresh_token_at(&current.account_id, now)
            .await?;
        let mut auth_retry_count = 0u8;

        let remote = match self
            .call_with_401_retry(
                &current.account_id,
                &mut token,
                &mut auth_retry_count,
                now,
                |tok| {
                    let t = self.transport.clone();
                    let acc = current.account_id.clone();
                    let gid = current.gmail_draft_id.clone();
                    let p = payload.clone();
                    let m = raw_mime.clone();
                    async move { t.update_draft_mime(&acc, &tok, &gid, &p, &m).await }
                },
            )
            .await
        {
            Ok(r) => r,
            Err(TransportError::RemoteDeleted404) => {
                let _ = self
                    .writer
                    .call(|reply| DbWriteCommand::MarkDraftSyncedExternally {
                        approval_id: approval_id.to_string(),
                        reply,
                    })
                    .await;
                return Err(AppError::Approval(ApprovalError::SyncedExternally));
            }
            Err(te) => return Err(AppError::Transport(te)),
        };

        let att_shas: Vec<String> = merged_atts.iter().map(|a| a.sha256.clone()).collect();
        let content_sha256 = canonical_send_request_sha256_rich(
            &current.account_id,
            current.thread_pk,
            &merged_subject,
            &merged_to,
            &merged_cc,
            &merged_body_text,
            merged_format,
            merged_body_html.as_deref(),
            &att_shas,
        );

        self.writer
            .call(|reply| DbWriteCommand::UpdateDraftFull {
                approval_id: approval_id.to_string(),
                new_gmail_draft_msg_id: remote.gmail_draft_message_id,
                subject: merged_subject,
                to_addrs: merged_to,
                cc_addrs: merged_cc,
                body_text: merged_body_text,
                body_format: merged_format,
                body_html: merged_body_html,
                attachments: merged_atts,
                content_sha256,
                has_external_recipient: has_external,
                now_epoch: now,
                reply,
            })
            .await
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
        validate_no_bcc(&req.bcc, &req.bcc_addrs)?;

        let draft_lock = self.lock_for_draft(approval_id);
        let _draft_guard = draft_lock.lock().await;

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
        let final_format = req.body_format.unwrap_or(draft.body_format);
        let body_changed = req.body_text.is_some() || req.body_format.is_some();
        let (final_body, final_html) = if body_changed {
            let raw_b = req.body_text.as_deref().unwrap_or(&draft.body_text);
            compile_markdown_safe_html(raw_b, final_format)?
        } else {
            (draft.body_text.clone(), draft.body_html.clone())
        };

        let (final_atts, final_att_blobs) = if let Some(ref ids) = req.attachment_upload_ids {
            self.resolve_and_load_uploads(&draft.account_id, ids, None, Some(approval_id))?
        } else {
            let blobs = self.load_attachment_blobs_for_refs(&draft.account_id, &draft.attachments)?;
            (draft.attachments.clone(), blobs)
        };

        let is_edited = final_subject != draft.subject
            || final_to != draft.to_addrs
            || final_cc != draft.cc_addrs
            || final_body != draft.body_text
            || final_format != draft.body_format
            || final_html != draft.body_html
            || req.attachment_upload_ids.is_some();

        let att_shas: Vec<String> = final_atts.iter().map(|a| a.sha256.clone()).collect();
        let request_sha256 = canonical_send_request_sha256_rich(
            &draft.account_id,
            draft.thread_pk,
            &final_subject,
            &final_to,
            &final_cc,
            &final_body,
            final_format,
            final_html.as_deref(),
            &att_shas,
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

        // Step 1: Verify remote draft still exists via format=minimal and matches gmail_draft_message_id.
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
                    async move { t.get_draft_minimal(&acc, &tok, &gid).await }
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
            body_format: final_format,
            body_html: final_html.clone(),
            attachments: final_atts.clone(),
            content_sha256: request_sha256.clone(),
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
                body_format: final_format,
                body_html: final_html.clone(),
                attachments: final_atts.clone(),
            };
            let raw_mime = match build_rich_rfc2822_message(&payload, &final_att_blobs) {
                Ok(m) => m,
                Err(e) => {
                    let _ = self
                        .abort_idempotency(approval_id, &idempotency_key, DraftStatus::PendingCeo)
                        .await;
                    return Err(e);
                }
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
                        let m = raw_mime.clone();
                        async move { t.update_draft_mime(&acc, &tok, &gid, &p, &m).await }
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
                            let remote_sha = canonical_send_request_sha256_rich(
                                &draft.account_id,
                                draft.thread_pk,
                                &probe.subject,
                                &probe.to_addrs,
                                &probe.cc_addrs,
                                &probe.body_text,
                                final_format,
                                final_html.as_deref(),
                                &att_shas,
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
                        body_format: draft.body_format,
                        body_html: draft.body_html,
                        attachments: draft.attachments,
                        content_sha256: draft.content_sha256,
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
                        let existing_draft = self.reader.get_draft_approval(&rec.approval_id)?;
                        let att_shas: Vec<String> = existing_draft
                            .attachments
                            .iter()
                            .map(|a| a.sha256.clone())
                            .collect();
                        let remote_sha = canonical_send_request_sha256_rich(
                            &rec.account_id,
                            rec.thread_pk,
                            &remote.subject,
                            &remote.to_addrs,
                            &remote.cc_addrs,
                            &remote.body_text,
                            existing_draft.body_format,
                            existing_draft.body_html.as_deref(),
                            &att_shas,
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
                                body_format: existing_draft.body_format,
                                body_html: existing_draft.body_html,
                                attachments: existing_draft.attachments,
                                content_sha256: remote_sha,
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
