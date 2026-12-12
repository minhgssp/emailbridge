use crate::domain::mime_text::extract_email_and_domain;
use crate::domain::normalize;
use crate::domain::types::{
    AiPriority, AppError, BatchAiTriageItem, CeoReviewStatus, CreateSendPolicyRuleReq,
    DraftApprovalDto, DraftAttachmentRef, DraftBodyFormat, DraftFinalContent, DraftKind,
    DraftStatus, DraftUploadDto, GcStats, IdempotencyAcquireReq, KillSwitchMode, LabelDto,
    NewAgentActionLog, NewDraftApproval, NewPendingOp, NewPolicyAuditAttempt, OAuthMode,
    ParsedTextMessage, PatchDraftReq, PendingOpKind, PendingOpStatus, PkceStateRecord,
    PolicyAuditStatus, ProposedAction, ReconcileCheckpoint, RemoteLabel, SendPolicyRoute,
    SendPolicyRuleDto, SendPolicyRuleKind, SenderProfileDto, StorageError, SyncChanges, SyncStatus,
    TriageAction, TriageCategory, TriageItem, UpdateSendPolicyRuleReq, UpsertSenderProfileReq,
};
use crate::storage::current_epoch_secs;
use crate::storage::migrations::run_migrations;
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use std::collections::HashSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use tokio::sync::{mpsc, oneshot};

pub const HIGH_PRIO_CHANNEL_CAP: usize = 64;
pub const BULK_CHANNEL_CAP: usize = 256;
const WAL_TRUNCATE_THRESHOLD_BYTES: u64 = 64 * 1024 * 1024;
const PENDING_OP_RETENTION_SECS: i64 = 30 * 86_400;

/// Two-lane boundary enum for all SQLite mutations (`L2/L3 -> L1 Single-Writer`).
pub enum DbWriteCommand {
    UpsertAccountAuth {
        account_id: String,
        email: String,
        vault_ref: String,
        oauth_mode: OAuthMode,
        token_issued_at: i64,
        sync_status: SyncStatus,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    UpsertAccountLabels {
        account_id: String,
        labels: Vec<RemoteLabel>,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    ApplySyncDelta {
        account_id: String,
        new_history_id: String,
        changes: SyncChanges,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    SaveReconcileCheckpoint {
        account_id: String,
        checkpoint: Option<ReconcileCheckpoint>,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    ApplyFullReconcileChunk {
        account_id: String,
        messages: Vec<ParsedTextMessage>,
        seen_ids_batch: Vec<String>,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    FinalizeFullReconcile {
        account_id: String,
        new_history_id: String,
        now_epoch: i64,
        reply: oneshot::Sender<Result<usize, AppError>>,
    },
    UpdateAccountStatus {
        account_id: String,
        status: SyncStatus,
        backoff_until: Option<i64>,
        last_error: Option<String>,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    UpdateAccountRemoteProfile {
        account_id: String,
        remote_messages_total: Option<i64>,
        remote_threads_total: Option<i64>,
        updated_at: i64,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    SavePkceState {
        state: String,
        record: PkceStateRecord,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    ConsumePkceState {
        state: String,
        now_epoch: i64,
        reply: oneshot::Sender<Result<Option<PkceStateRecord>, AppError>>,
    },
    UpdateThreadAiNote {
        thread_pk: i64,
        ai_priority: Option<AiPriority>,
        proposed_action: ProposedAction,
        ai_triage_note: Option<String>,
        triage_category: Option<TriageCategory>,
        ai_summary: Option<String>,
        ai_rationale: Option<String>,
        ai_confidence: Option<i64>,
        action_due_at: Option<i64>,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    UpsertAiTriageBatch {
        items: Vec<BatchAiTriageItem>,
        actor_role: String,
        now_epoch: i64,
        reply: oneshot::Sender<Result<usize, AppError>>,
    },
    SetThreadCeoReview {
        thread_pk: i64,
        status: CeoReviewStatus,
        feedback_note: Option<String>,
        now_epoch: i64,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    UpsertSenderProfile {
        req: UpsertSenderProfileReq,
        updated_by: String,
        now_epoch: i64,
        reply: oneshot::Sender<Result<SenderProfileDto, AppError>>,
    },
    AppendAgentActionLog {
        entry: NewAgentActionLog,
        reply: oneshot::Sender<Result<i64, AppError>>,
    },
    RegisterDraftUpload {
        upload: DraftUploadDto,
        reply: oneshot::Sender<Result<DraftUploadDto, AppError>>,
    },
    DetachTerminalDraftUploads {
        approval_id: String,
        reply: oneshot::Sender<Result<usize, AppError>>,
    },
    SweepOrphanDraftUploads {
        older_than_epoch: i64,
        reply: oneshot::Sender<Result<Vec<String>, AppError>>,
    },
    UpsertUserLabel {
        account_id: String,
        label: RemoteLabel,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    RenameUserLabelLocal {
        account_id: String,
        gmail_label_id: String,
        new_name: String,
        reply: oneshot::Sender<Result<LabelDto, AppError>>,
    },
    UpdateDraftFull {
        approval_id: String,
        new_gmail_draft_msg_id: String,
        subject: String,
        to_addrs: Vec<String>,
        cc_addrs: Vec<String>,
        body_text: String,
        body_format: DraftBodyFormat,
        body_html: Option<String>,
        attachments: Vec<DraftAttachmentRef>,
        content_sha256: String,
        has_external_recipient: bool,
        now_epoch: i64,
        reply: oneshot::Sender<Result<DraftApprovalDto, AppError>>,
    },
    BatchApplyTriage {
        items: Vec<TriageItem>,
        reply: oneshot::Sender<Result<Vec<i64>, AppError>>,
    },
    QueuePendingOp {
        op: NewPendingOp,
        reply: oneshot::Sender<Result<i64, AppError>>,
    },
    MarkPendingOpOutcome {
        op_id: i64,
        outcome: PendingOpStatus,
        attempts: u32,
        next_retry_at: i64,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    UpsertDraftApproval {
        draft: NewDraftApproval,
        reply: oneshot::Sender<Result<DraftApprovalDto, AppError>>,
    },
    PatchDraftApproval {
        approval_id: String,
        patch: PatchDraftReq,
        has_external: bool,
        reply: oneshot::Sender<Result<DraftApprovalDto, AppError>>,
    },
    BatchDismissDrafts {
        approval_ids: Vec<String>,
        ceo_feedback_note: Option<String>,
        reply: oneshot::Sender<Result<usize, AppError>>,
    },
    MarkDraftSyncedExternally {
        approval_id: String,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    AcquireSendIdempotency {
        req: IdempotencyAcquireReq,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    UpdateDraftAfterRemotePatch {
        approval_id: String,
        new_gmail_draft_msg_id: String,
        content: DraftFinalContent,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    AbortSendIdempotency {
        approval_id: String,
        idempotency_key: String,
        restore_status: DraftStatus,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    FinalizeDraftSent {
        approval_id: String,
        idempotency_key: String,
        gmail_sent_msg_id: Option<String>,
        sent_at: i64,
        final_content: DraftFinalContent,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    UpsertSession {
        session_hash: String,
        csrf_nonce: String,
        tailscale_user: String,
        expires_at: i64,
        last_seen_at: i64,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    TouchSession {
        session_hash: String,
        new_expires_at: i64,
        last_seen_at: i64,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    RevokeSession {
        session_hash: String,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    SetKillSwitch {
        mode: KillSwitchMode,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    CreateSendPolicyRule {
        req: CreateSendPolicyRuleReq,
        created_by_ceo: String,
        now_epoch: i64,
        reply: oneshot::Sender<Result<SendPolicyRuleDto, AppError>>,
    },
    UpdateSendPolicyRule {
        rule_id: String,
        req: UpdateSendPolicyRuleReq,
        now_epoch: i64,
        reply: oneshot::Sender<Result<SendPolicyRuleDto, AppError>>,
    },
    DeleteSendPolicyRule {
        rule_id: String,
        reply: oneshot::Sender<Result<bool, AppError>>,
    },
    SetChatConfirmEnabled {
        enabled: bool,
        now_epoch: i64,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    InsertPolicyAuditAttempt {
        attempt: NewPolicyAuditAttempt,
        reply: oneshot::Sender<Result<i64, AppError>>,
    },
    FinalizePolicyAuditStatus {
        audit_id: i64,
        approval_id: String,
        status: PolicyAuditStatus,
        gmail_sent_msg_id: Option<String>,
        draft_route: Option<SendPolicyRoute>,
        reply: oneshot::Sender<Result<(), AppError>>,
    },
    RunMaintenanceGc {
        now_epoch: i64,
        reply: oneshot::Sender<Result<GcStats, AppError>>,
    },
}

impl DbWriteCommand {
    /// Returns `true` for interactive/security commands that must preempt bulk sync traffic.
    pub fn is_high_prio(&self) -> bool {
        matches!(
            self,
            DbWriteCommand::SetKillSwitch { .. }
                | DbWriteCommand::AcquireSendIdempotency { .. }
                | DbWriteCommand::AbortSendIdempotency { .. }
                | DbWriteCommand::UpdateDraftAfterRemotePatch { .. }
                | DbWriteCommand::FinalizeDraftSent { .. }
                | DbWriteCommand::BatchApplyTriage { .. }
                | DbWriteCommand::PatchDraftApproval { .. }
                | DbWriteCommand::BatchDismissDrafts { .. }
                | DbWriteCommand::MarkDraftSyncedExternally { .. }
                | DbWriteCommand::UpdateAccountRemoteProfile { .. }
                | DbWriteCommand::UpsertAiTriageBatch { .. }
                | DbWriteCommand::SetThreadCeoReview { .. }
                | DbWriteCommand::UpsertSenderProfile { .. }
                | DbWriteCommand::AppendAgentActionLog { .. }
                | DbWriteCommand::RegisterDraftUpload { .. }
                | DbWriteCommand::DetachTerminalDraftUploads { .. }
                | DbWriteCommand::UpsertUserLabel { .. }
                | DbWriteCommand::RenameUserLabelLocal { .. }
                | DbWriteCommand::UpdateDraftFull { .. }
                | DbWriteCommand::CreateSendPolicyRule { .. }
                | DbWriteCommand::UpdateSendPolicyRule { .. }
                | DbWriteCommand::DeleteSendPolicyRule { .. }
                | DbWriteCommand::SetChatConfirmEnabled { .. }
                | DbWriteCommand::InsertPolicyAuditAttempt { .. }
                | DbWriteCommand::FinalizePolicyAuditStatus { .. }
                | DbWriteCommand::UpsertSession { .. }
                | DbWriteCommand::TouchSession { .. }
                | DbWriteCommand::RevokeSession { .. }
        )
    }
}

#[derive(Clone)]
pub struct DbWriterHandle {
    pub high_prio_tx: mpsc::Sender<DbWriteCommand>,
    pub bulk_tx: mpsc::Sender<DbWriteCommand>,
}

impl DbWriterHandle {
    /// Dispatches a `DbWriteCommand` on its designated priority lane (`high_prio_tx` vs `bulk_tx`).
    pub async fn send(&self, cmd: DbWriteCommand) -> Result<(), AppError> {
        let tx = if cmd.is_high_prio() {
            &self.high_prio_tx
        } else {
            &self.bulk_tx
        };
        tx.send(cmd)
            .await
            .map_err(|_| AppError::Storage(StorageError::WriterClosed))
    }

    /// Sends a command constructed with a fresh `oneshot` reply channel and awaits the result.
    pub async fn call<T>(
        &self,
        build: impl FnOnce(oneshot::Sender<Result<T, AppError>>) -> DbWriteCommand,
    ) -> Result<T, AppError> {
        let (tx, rx) = oneshot::channel();
        let cmd = build(tx);
        self.send(cmd).await?;
        rx.await
            .map_err(|_| AppError::Storage(StorageError::WriterClosed))?
    }
}

/// Spawns the dedicated OS Single-Writer thread with WAL mode and `biased;` two-lane priority loop.
pub fn spawn_single_writer(
    db_path: &Path,
) -> Result<(DbWriterHandle, std::thread::JoinHandle<()>), AppError> {
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                AppError::Storage(StorageError::Sqlite(format!(
                    "create db parent dir {}: {e}",
                    parent.display()
                )))
            })?;
        }
    }

    let mut conn = Connection::open(db_path).map_err(|e| {
        AppError::Storage(StorageError::Sqlite(format!(
            "open sqlite writer {}: {e}",
            db_path.display()
        )))
    })?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;\
         PRAGMA synchronous = NORMAL;\
         PRAGMA foreign_keys = ON;\
         PRAGMA busy_timeout = 5000;\
         PRAGMA temp_store = MEMORY;",
    )
    .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("init writer pragmas: {e}"))))?;

    run_migrations(&conn)?;

    let wal_path = derive_wal_path(db_path);
    let (high_prio_tx, mut high_prio_rx) = mpsc::channel::<DbWriteCommand>(HIGH_PRIO_CHANNEL_CAP);
    let (bulk_tx, mut bulk_rx) = mpsc::channel::<DbWriteCommand>(BULK_CHANNEL_CAP);

    let join_handle = std::thread::Builder::new()
        .name("emailbridge-db-writer".to_string())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("single-writer current_thread tokio runtime");

            rt.block_on(async move {
                let mut high_closed = false;
                let mut bulk_closed = false;
                loop {
                    if high_closed && bulk_closed {
                        break;
                    }
                    tokio::select! {
                        biased;
                        maybe_cmd = high_prio_rx.recv(), if !high_closed => {
                            match maybe_cmd {
                                Some(cmd) => dispatch_command(&mut conn, &wal_path, cmd),
                                None => high_closed = true,
                            }
                        }
                        maybe_cmd = bulk_rx.recv(), if !bulk_closed => {
                            match maybe_cmd {
                                Some(cmd) => dispatch_command(&mut conn, &wal_path, cmd),
                                None => bulk_closed = true,
                            }
                        }
                    }
                }
            });
        })
        .map_err(|e| {
            AppError::Storage(StorageError::Sqlite(format!(
                "spawn db writer thread: {e}"
            )))
        })?;

    Ok((
        DbWriterHandle {
            high_prio_tx,
            bulk_tx,
        },
        join_handle,
    ))
}

fn derive_wal_path(db_path: &Path) -> PathBuf {
    let mut os = OsString::from(db_path.as_os_str());
    os.push("-wal");
    PathBuf::from(os)
}

fn map_sqlite_err(ctx: &str, err: rusqlite::Error) -> AppError {
    AppError::Storage(StorageError::Sqlite(format!("{ctx}: {err}")))
}

fn dispatch_command(conn: &mut Connection, wal_path: &Path, cmd: DbWriteCommand) {
    match cmd {
        DbWriteCommand::UpsertAccountAuth {
            account_id,
            email,
            vault_ref,
            oauth_mode,
            token_issued_at,
            sync_status,
            reply,
        } => {
            let res = exec_upsert_account_auth(
                conn,
                &account_id,
                &email,
                &vault_ref,
                oauth_mode,
                token_issued_at,
                sync_status,
            );
            let _ = reply.send(res);
        }
        DbWriteCommand::UpsertAccountLabels {
            account_id,
            labels,
            reply,
        } => {
            let res = exec_upsert_account_labels(conn, &account_id, &labels);
            let _ = reply.send(res);
        }
        DbWriteCommand::ApplySyncDelta {
            account_id,
            new_history_id,
            changes,
            reply,
        } => {
            let res = exec_apply_sync_delta(conn, &account_id, &new_history_id, changes);
            let _ = reply.send(res);
        }
        DbWriteCommand::SaveReconcileCheckpoint {
            account_id,
            checkpoint,
            reply,
        } => {
            let res = exec_save_reconcile_checkpoint(conn, &account_id, checkpoint.as_ref());
            let _ = reply.send(res);
        }
        DbWriteCommand::ApplyFullReconcileChunk {
            account_id,
            messages,
            seen_ids_batch,
            reply,
        } => {
            let res =
                exec_apply_full_reconcile_chunk(conn, &account_id, &messages, &seen_ids_batch);
            let _ = reply.send(res);
        }
        DbWriteCommand::FinalizeFullReconcile {
            account_id,
            new_history_id,
            now_epoch,
            reply,
        } => {
            let res =
                exec_finalize_full_reconcile(conn, &account_id, &new_history_id, now_epoch);
            let _ = reply.send(res);
        }
        DbWriteCommand::UpdateAccountStatus {
            account_id,
            status,
            backoff_until,
            last_error,
            reply,
        } => {
            let res = exec_update_account_status(
                conn,
                &account_id,
                status,
                backoff_until,
                last_error.as_deref(),
            );
            let _ = reply.send(res);
        }
        DbWriteCommand::UpdateAccountRemoteProfile {
            account_id,
            remote_messages_total,
            remote_threads_total,
            updated_at,
            reply,
        } => {
            let res = exec_update_account_remote_profile(
                conn,
                &account_id,
                remote_messages_total,
                remote_threads_total,
                updated_at,
            );
            let _ = reply.send(res);
        }
        DbWriteCommand::SavePkceState {
            state,
            record,
            reply,
        } => {
            let res = exec_save_pkce_state(conn, &state, &record);
            let _ = reply.send(res);
        }
        DbWriteCommand::ConsumePkceState {
            state,
            now_epoch,
            reply,
        } => {
            let res = exec_consume_pkce_state(conn, &state, now_epoch);
            let _ = reply.send(res);
        }
        DbWriteCommand::UpdateThreadAiNote {
            thread_pk,
            ai_priority,
            proposed_action,
            ai_triage_note,
            triage_category,
            ai_summary,
            ai_rationale,
            ai_confidence,
            action_due_at,
            reply,
        } => {
            let res = exec_update_thread_ai_note(
                conn,
                thread_pk,
                ai_priority,
                proposed_action,
                ai_triage_note.as_deref(),
                triage_category,
                ai_summary.as_deref(),
                ai_rationale.as_deref(),
                ai_confidence,
                action_due_at,
            );
            let _ = reply.send(res);
        }
        DbWriteCommand::UpsertAiTriageBatch {
            items,
            actor_role,
            now_epoch,
            reply,
        } => {
            let res = exec_upsert_ai_triage_batch(conn, &items, &actor_role, now_epoch);
            let _ = reply.send(res);
        }
        DbWriteCommand::SetThreadCeoReview {
            thread_pk,
            status,
            feedback_note,
            now_epoch,
            reply,
        } => {
            let res = exec_set_thread_ceo_review(
                conn,
                thread_pk,
                status,
                feedback_note.as_deref(),
                now_epoch,
            );
            let _ = reply.send(res);
        }
        DbWriteCommand::UpsertSenderProfile {
            req,
            updated_by,
            now_epoch,
            reply,
        } => {
            let res = exec_upsert_sender_profile(conn, &req, &updated_by, now_epoch);
            let _ = reply.send(res);
        }
        DbWriteCommand::AppendAgentActionLog { entry, reply } => {
            let res = exec_append_agent_action_log(conn, &entry);
            let _ = reply.send(res);
        }
        DbWriteCommand::RegisterDraftUpload { upload, reply } => {
            let res = exec_register_draft_upload(conn, &upload);
            let _ = reply.send(res);
        }
        DbWriteCommand::DetachTerminalDraftUploads { approval_id, reply } => {
            let res = exec_detach_terminal_draft_uploads(conn, &approval_id);
            let _ = reply.send(res);
        }
        DbWriteCommand::SweepOrphanDraftUploads {
            older_than_epoch,
            reply,
        } => {
            let res = exec_sweep_orphan_draft_uploads(conn, older_than_epoch);
            let _ = reply.send(res);
        }
        DbWriteCommand::UpsertUserLabel {
            account_id,
            label,
            reply,
        } => {
            let res = exec_upsert_account_labels(conn, &account_id, &[label]);
            let _ = reply.send(res);
        }
        DbWriteCommand::RenameUserLabelLocal {
            account_id,
            gmail_label_id,
            new_name,
            reply,
        } => {
            let res = exec_rename_user_label(conn, &account_id, &gmail_label_id, &new_name);
            let _ = reply.send(res);
        }
        DbWriteCommand::UpdateDraftFull {
            approval_id,
            new_gmail_draft_msg_id,
            subject,
            to_addrs,
            cc_addrs,
            body_text,
            body_format,
            body_html,
            attachments,
            content_sha256,
            has_external_recipient,
            now_epoch,
            reply,
        } => {
            let res = exec_update_draft_full(
                conn,
                &approval_id,
                &new_gmail_draft_msg_id,
                &subject,
                &to_addrs,
                &cc_addrs,
                &body_text,
                body_format,
                body_html.as_deref(),
                &attachments,
                &content_sha256,
                has_external_recipient,
                now_epoch,
            );
            let _ = reply.send(res);
        }
        DbWriteCommand::BatchApplyTriage { items, reply } => {
            let res = exec_batch_apply_triage(conn, &items);
            let _ = reply.send(res);
        }
        DbWriteCommand::QueuePendingOp { op, reply } => {
            let res = exec_queue_pending_op(conn, &op);
            let _ = reply.send(res);
        }
        DbWriteCommand::MarkPendingOpOutcome {
            op_id,
            outcome,
            attempts,
            next_retry_at,
            reply,
        } => {
            let res = exec_mark_pending_op_outcome(conn, op_id, outcome, attempts, next_retry_at);
            let _ = reply.send(res);
        }
        DbWriteCommand::UpsertDraftApproval { draft, reply } => {
            let res = exec_upsert_draft_approval(conn, &draft);
            let _ = reply.send(res);
        }
        DbWriteCommand::PatchDraftApproval {
            approval_id,
            patch,
            has_external,
            reply,
        } => {
            let res = exec_patch_draft_approval(conn, &approval_id, &patch, has_external);
            let _ = reply.send(res);
        }
        DbWriteCommand::BatchDismissDrafts {
            approval_ids,
            ceo_feedback_note,
            reply,
        } => {
            let res =
                exec_batch_dismiss_drafts(conn, &approval_ids, ceo_feedback_note.as_deref());
            let _ = reply.send(res);
        }
        DbWriteCommand::MarkDraftSyncedExternally { approval_id, reply } => {
            let res = exec_mark_draft_synced_externally(conn, &approval_id);
            let _ = reply.send(res);
        }
        DbWriteCommand::AcquireSendIdempotency { req, reply } => {
            let res = exec_acquire_send_idempotency(conn, &req);
            let _ = reply.send(res);
        }
        DbWriteCommand::UpdateDraftAfterRemotePatch {
            approval_id,
            new_gmail_draft_msg_id,
            content,
            reply,
        } => {
            let res = exec_update_draft_after_remote_patch(
                conn,
                &approval_id,
                &new_gmail_draft_msg_id,
                &content,
            );
            let _ = reply.send(res);
        }
        DbWriteCommand::AbortSendIdempotency {
            approval_id,
            idempotency_key,
            restore_status,
            reply,
        } => {
            let res = exec_abort_send_idempotency(
                conn,
                &approval_id,
                &idempotency_key,
                restore_status,
            );
            let _ = reply.send(res);
        }
        DbWriteCommand::FinalizeDraftSent {
            approval_id,
            idempotency_key,
            gmail_sent_msg_id,
            sent_at,
            final_content,
            reply,
        } => {
            let res = exec_finalize_draft_sent(
                conn,
                &approval_id,
                &idempotency_key,
                gmail_sent_msg_id.as_deref(),
                sent_at,
                &final_content,
            );
            let _ = reply.send(res);
        }
        DbWriteCommand::UpsertSession {
            session_hash,
            csrf_nonce,
            tailscale_user,
            expires_at,
            last_seen_at,
            reply,
        } => {
            let res = exec_upsert_session(
                conn,
                &session_hash,
                &csrf_nonce,
                &tailscale_user,
                expires_at,
                last_seen_at,
            );
            let _ = reply.send(res);
        }
        DbWriteCommand::TouchSession {
            session_hash,
            new_expires_at,
            last_seen_at,
            reply,
        } => {
            let res = exec_touch_session(conn, &session_hash, new_expires_at, last_seen_at);
            let _ = reply.send(res);
        }
        DbWriteCommand::RevokeSession {
            session_hash,
            reply,
        } => {
            let res = exec_revoke_session(conn, &session_hash);
            let _ = reply.send(res);
        }
        DbWriteCommand::SetKillSwitch { mode, reply } => {
            let res = exec_set_kill_switch(conn, mode);
            let _ = reply.send(res);
        }
        DbWriteCommand::CreateSendPolicyRule {
            req,
            created_by_ceo,
            now_epoch,
            reply,
        } => {
            let res = exec_create_send_policy_rule(conn, &req, &created_by_ceo, now_epoch);
            let _ = reply.send(res);
        }
        DbWriteCommand::UpdateSendPolicyRule {
            rule_id,
            req,
            now_epoch,
            reply,
        } => {
            let res = exec_update_send_policy_rule(conn, &rule_id, &req, now_epoch);
            let _ = reply.send(res);
        }
        DbWriteCommand::DeleteSendPolicyRule { rule_id, reply } => {
            let res = exec_delete_send_policy_rule(conn, &rule_id);
            let _ = reply.send(res);
        }
        DbWriteCommand::SetChatConfirmEnabled {
            enabled,
            now_epoch,
            reply,
        } => {
            let res = exec_set_chat_confirm_enabled(conn, enabled, now_epoch);
            let _ = reply.send(res);
        }
        DbWriteCommand::InsertPolicyAuditAttempt { attempt, reply } => {
            let res = exec_insert_policy_audit_attempt(conn, &attempt);
            let _ = reply.send(res);
        }
        DbWriteCommand::FinalizePolicyAuditStatus {
            audit_id,
            approval_id,
            status,
            gmail_sent_msg_id,
            draft_route,
            reply,
        } => {
            let res = exec_finalize_policy_audit_status(
                conn,
                audit_id,
                &approval_id,
                status,
                gmail_sent_msg_id.as_deref(),
                draft_route,
            );
            let _ = reply.send(res);
        }
        DbWriteCommand::RunMaintenanceGc { now_epoch, reply } => {
            let res = exec_run_maintenance_gc(conn, wal_path, now_epoch);
            let _ = reply.send(res);
        }
    }
}

fn exec_upsert_account_auth(
    conn: &mut Connection,
    account_id: &str,
    email: &str,
    vault_ref: &str,
    oauth_mode: OAuthMode,
    token_issued_at: i64,
    sync_status: SyncStatus,
) -> Result<(), AppError> {
    let now = current_epoch_secs();
    conn.execute(
        "INSERT INTO accounts (account_id, email, oauth_mode, token_issued_at, sync_status, vault_ref, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(account_id) DO UPDATE SET
            email = excluded.email,
            oauth_mode = excluded.oauth_mode,
            token_issued_at = excluded.token_issued_at,
            sync_status = excluded.sync_status,
            vault_ref = excluded.vault_ref,
            backoff_until = NULL,
            last_error_code = NULL",
        params![
            account_id,
            email,
            oauth_mode.as_str(),
            token_issued_at,
            sync_status.as_str(),
            vault_ref,
            now
        ],
    )
    .map_err(|e| map_sqlite_err("upsert account auth", e))?;
    Ok(())
}

fn exec_upsert_account_labels(
    conn: &mut Connection,
    account_id: &str,
    labels: &[RemoteLabel],
) -> Result<(), AppError> {
    let tx = conn
        .transaction()
        .map_err(|e| map_sqlite_err("begin upsert labels", e))?;
    {
        let mut stmt = tx
            .prepare(
                "INSERT INTO labels (account_id, gmail_label_id, name, label_type)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(account_id, gmail_label_id) DO UPDATE SET
                    name = excluded.name,
                    label_type = excluded.label_type",
            )
            .map_err(|e| map_sqlite_err("prepare upsert label", e))?;
        for lbl in labels {
            stmt.execute(params![
                account_id,
                lbl.gmail_label_id,
                lbl.name,
                lbl.label_type.as_str()
            ])
            .map_err(|e| map_sqlite_err("upsert label", e))?;
        }
    }
    tx.commit()
        .map_err(|e| map_sqlite_err("commit upsert labels", e))?;
    Ok(())
}

fn fts_delete_row(
    tx: &Transaction<'_>,
    message_pk: i64,
    subject_norm: &str,
    latest_text_norm: &str,
    subject: &str,
    latest_text: &str,
) -> Result<(), AppError> {
    tx.execute(
        "INSERT INTO messages_fts(messages_fts, rowid, subject_norm, latest_text_norm)
         VALUES('delete', ?1, ?2, ?3)",
        params![message_pk, subject_norm, latest_text_norm],
    )
    .map_err(|e| map_sqlite_err("fts5 delete", e))?;
    tx.execute(
        "INSERT INTO messages_trigram_fts(messages_trigram_fts, rowid, subject, latest_text)
         VALUES('delete', ?1, ?2, ?3)",
        params![message_pk, subject, latest_text],
    )
    .map_err(|e| map_sqlite_err("trigram fts5 delete", e))?;
    Ok(())
}

fn fts_insert_row(
    tx: &Transaction<'_>,
    message_pk: i64,
    subject_norm: &str,
    latest_text_norm: &str,
    subject: &str,
    latest_text: &str,
) -> Result<(), AppError> {
    tx.execute(
        "INSERT INTO messages_fts(rowid, subject_norm, latest_text_norm)
         VALUES(?1, ?2, ?3)",
        params![message_pk, subject_norm, latest_text_norm],
    )
    .map_err(|e| map_sqlite_err("fts5 insert", e))?;
    tx.execute(
        "INSERT INTO messages_trigram_fts(rowid, subject, latest_text)
         VALUES(?1, ?2, ?3)",
        params![message_pk, subject, latest_text],
    )
    .map_err(|e| map_sqlite_err("trigram fts5 insert", e))?;
    Ok(())
}

fn upsert_parsed_message(
    tx: &Transaction<'_>,
    account_id: &str,
    msg: &ParsedTextMessage,
) -> Result<i64, AppError> {
    let (sender_email, sender_domain) = extract_email_and_domain(&msg.from_addr);

    // 1. Ensure thread row exists and update summary metadata.
    let existing_thread: Option<(i64, i64, String)> = tx
        .query_row(
            "SELECT thread_pk, last_message_at, subject FROM threads
             WHERE account_id = ?1 AND gmail_thread_id = ?2",
            params![account_id, msg.gmail_thread_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|e| map_sqlite_err("lookup thread", e))?;

    let thread_pk = match existing_thread {
        Some((pk, prev_ts, prev_subject)) => {
            let new_subject = if prev_subject.is_empty()
                || (msg.sent_at >= prev_ts && !msg.subject.is_empty())
            {
                &msg.subject
            } else {
                &prev_subject
            };
            if msg.sent_at >= prev_ts {
                tx.execute(
                    "UPDATE threads SET subject = ?1, snippet = ?2, last_message_at = ?3,
                                         last_sender_email = ?4, last_sender_domain = ?5
                     WHERE thread_pk = ?6",
                    params![
                        new_subject,
                        msg.snippet,
                        msg.sent_at,
                        sender_email,
                        sender_domain,
                        pk
                    ],
                )
                .map_err(|e| map_sqlite_err("update thread summary", e))?;
            } else if prev_subject.is_empty() && !msg.subject.is_empty() {
                tx.execute(
                    "UPDATE threads SET subject = ?1 WHERE thread_pk = ?2",
                    params![msg.subject, pk],
                )
                .map_err(|e| map_sqlite_err("update thread subject", e))?;
            }
            pk
        }
        None => {
            tx.execute(
                "INSERT INTO threads (
                    account_id, gmail_thread_id, subject, snippet, last_message_at,
                    message_count, last_sender_email, last_sender_domain
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7)",
                params![
                    account_id,
                    msg.gmail_thread_id,
                    msg.subject,
                    msg.snippet,
                    msg.sent_at,
                    sender_email,
                    sender_domain
                ],
            )
            .map_err(|e| map_sqlite_err("insert thread", e))?;
            tx.last_insert_rowid()
        }
    };

    // 2. Upsert message and maintain external-content FTS5 tables.
    let subject_norm = normalize::vn_fold(&msg.subject);
    let latest_text_norm = normalize::vn_fold(&msg.latest_text);
    let to_addrs_json = serde_json::to_string(&msg.to_addrs)
        .map_err(|e| AppError::Validation(format!("serialize to_addrs: {e}")))?;
    let cc_addrs_json = serde_json::to_string(&msg.cc_addrs)
        .map_err(|e| AppError::Validation(format!("serialize cc_addrs: {e}")))?;

    let existing_msg: Option<(i64, String, String, String, String, Option<i64>)> = tx
        .query_row(
            "SELECT message_pk, subject, subject_norm, latest_text, latest_text_norm, deleted_remotely_at
             FROM messages WHERE account_id = ?1 AND gmail_msg_id = ?2",
            params![account_id, msg.gmail_msg_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()
        .map_err(|e| map_sqlite_err("lookup message", e))?;

    let text_size_bytes =
        (msg.subject.len() + msg.latest_text.len() + msg.quoted_text.len()) as i64;

    let message_pk = match existing_msg {
        Some((pk, old_subj, old_subj_norm, old_body, old_body_norm, deleted_at)) => {
            if deleted_at.is_none() {
                fts_delete_row(tx, pk, &old_subj_norm, &old_body_norm, &old_subj, &old_body)?;
            }
            tx.execute(
                "UPDATE messages SET
                    thread_pk = ?1,
                    rfc_message_id = ?2,
                    subject = ?3,
                    subject_norm = ?4,
                    from_addr = ?5,
                    sender_email = ?6,
                    sender_domain = ?7,
                    reply_to_addr = ?8,
                    to_addrs_json = ?9,
                    cc_addrs_json = ?10,
                    sent_at = ?11,
                    latest_text = ?12,
                    latest_text_norm = ?13,
                    quoted_text = ?14,
                    raw_size_bytes = ?15,
                    text_size_bytes = ?16,
                    deleted_remotely_at = NULL
                 WHERE message_pk = ?17",
                params![
                    thread_pk,
                    msg.rfc_message_id,
                    msg.subject,
                    subject_norm,
                    msg.from_addr,
                    sender_email,
                    sender_domain,
                    msg.reply_to_addr,
                    to_addrs_json,
                    cc_addrs_json,
                    msg.sent_at,
                    msg.latest_text,
                    latest_text_norm,
                    msg.quoted_text,
                    msg.raw_size_bytes,
                    text_size_bytes,
                    pk
                ],
            )
            .map_err(|e| map_sqlite_err("update message", e))?;
            fts_insert_row(
                tx,
                pk,
                &subject_norm,
                &latest_text_norm,
                &msg.subject,
                &msg.latest_text,
            )?;
            pk
        }
        None => {
            tx.execute(
                "INSERT INTO messages (
                    thread_pk, account_id, gmail_msg_id, rfc_message_id,
                    subject, subject_norm, from_addr, sender_email, sender_domain, reply_to_addr,
                    to_addrs_json, cc_addrs_json, sent_at,
                    latest_text, latest_text_norm, quoted_text, raw_size_bytes, text_size_bytes
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
                params![
                    thread_pk,
                    account_id,
                    msg.gmail_msg_id,
                    msg.rfc_message_id,
                    msg.subject,
                    subject_norm,
                    msg.from_addr,
                    sender_email,
                    sender_domain,
                    msg.reply_to_addr,
                    to_addrs_json,
                    cc_addrs_json,
                    msg.sent_at,
                    msg.latest_text,
                    latest_text_norm,
                    msg.quoted_text,
                    msg.raw_size_bytes,
                    text_size_bytes
                ],
            )
            .map_err(|e| map_sqlite_err("insert message", e))?;
            let pk = tx.last_insert_rowid();
            fts_insert_row(
                tx,
                pk,
                &subject_norm,
                &latest_text_norm,
                &msg.subject,
                &msg.latest_text,
            )?;
            pk
        }
    };

    // 3. Upsert attachments.
    if !msg.attachments.is_empty() {
        let mut att_stmt = tx
            .prepare_cached(
                "INSERT INTO attachments (message_pk, account_id, gmail_att_id, filename, mime_type, size_bytes, is_inline)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(message_pk, gmail_att_id) DO UPDATE SET
                    filename = excluded.filename,
                    mime_type = excluded.mime_type,
                    size_bytes = excluded.size_bytes,
                    is_inline = excluded.is_inline",
            )
            .map_err(|e| map_sqlite_err("prepare upsert attachment", e))?;
        for att in &msg.attachments {
            att_stmt
                .execute(params![
                    message_pk,
                    account_id,
                    att.gmail_att_id,
                    att.filename,
                    att.mime_type,
                    att.size_bytes,
                    i32::from(att.is_inline)
                ])
                .map_err(|e| map_sqlite_err("upsert attachment", e))?;
        }
    }

    // 4. Replace message_labels for this message.
    tx.execute(
        "DELETE FROM message_labels WHERE message_pk = ?1",
        params![message_pk],
    )
    .map_err(|e| map_sqlite_err("clear message_labels", e))?;
    if !msg.label_ids.is_empty() {
        let mut lbl_stmt = tx
            .prepare_cached(
                "INSERT OR IGNORE INTO message_labels (message_pk, account_id, gmail_label_id)
                 VALUES (?1, ?2, ?3)",
            )
            .map_err(|e| map_sqlite_err("prepare insert message_labels", e))?;
        for lbl in &msg.label_ids {
            lbl_stmt
                .execute(params![message_pk, account_id, lbl])
                .map_err(|e| map_sqlite_err("insert message_label", e))?;
        }
    }

    Ok(thread_pk)
}

fn soft_delete_message_if_active(
    tx: &Transaction<'_>,
    account_id: &str,
    gmail_msg_id: &str,
    now_epoch: i64,
) -> Result<Option<i64>, AppError> {
    let row: Option<(i64, i64, String, String, String, String)> = tx
        .query_row(
            "SELECT message_pk, thread_pk, subject, subject_norm, latest_text, latest_text_norm
             FROM messages
             WHERE account_id = ?1 AND gmail_msg_id = ?2 AND deleted_remotely_at IS NULL",
            params![account_id, gmail_msg_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .optional()
        .map_err(|e| map_sqlite_err("lookup message for soft delete", e))?;

    let Some((message_pk, thread_pk, subj, subj_norm, body, body_norm)) = row else {
        return Ok(None);
    };

    fts_delete_row(tx, message_pk, &subj_norm, &body_norm, &subj, &body)?;
    tx.execute(
        "DELETE FROM message_labels WHERE message_pk = ?1",
        params![message_pk],
    )
    .map_err(|e| map_sqlite_err("delete labels of removed msg", e))?;
    tx.execute(
        "UPDATE messages SET deleted_remotely_at = ?1 WHERE message_pk = ?2",
        params![now_epoch, message_pk],
    )
    .map_err(|e| map_sqlite_err("mark message deleted_remotely_at", e))?;
    Ok(Some(thread_pk))
}

fn field_key_for_label(label_id: &str) -> String {
    match label_id {
        "UNREAD" => "unread".to_string(),
        "STARRED" => "starred".to_string(),
        "INBOX" => "archived".to_string(),
        "TRASH" => "trashed".to_string(),
        other => format!("label:{other}"),
    }
}

/// Projects `message_labels -> thread_labels` and thread flags while respecting active
/// `pending_operations` (`status IN ('pending', 'in_flight')`).
fn recompute_thread_projection(
    tx: &Transaction<'_>,
    thread_pk: i64,
    account_id: &str,
) -> Result<(), AppError> {
    let (msg_count, max_sent_at, total_size_bytes): (i64, Option<i64>, i64) = tx
        .query_row(
            "SELECT COUNT(*), MAX(sent_at), COALESCE(SUM(raw_size_bytes), 0) FROM messages
             WHERE thread_pk = ?1 AND deleted_remotely_at IS NULL",
            params![thread_pk],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|e| map_sqlite_err("count active thread messages", e))?;

    let (cur_unread, cur_starred, cur_trashed): (i64, i64, i64) = tx
        .query_row(
            "SELECT is_unread, is_starred, is_trashed FROM threads WHERE thread_pk = ?1",
            params![thread_pk],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|e| map_sqlite_err("read current thread flags", e))?;

    let mut protected_keys = HashSet::new();
    {
        let mut stmt = tx
            .prepare_cached(
                "SELECT field_key FROM pending_operations
                 WHERE thread_pk = ?1 AND status IN ('pending', 'in_flight')",
            )
            .map_err(|e| map_sqlite_err("prepare protected keys query", e))?;
        let rows = stmt
            .query_map(params![thread_pk], |r| r.get::<_, String>(0))
            .map_err(|e| map_sqlite_err("query protected keys", e))?;
        for r in rows {
            protected_keys.insert(r.map_err(|e| map_sqlite_err("read protected key", e))?);
        }
    }

    let mut current_thread_labels = HashSet::new();
    {
        let mut stmt = tx
            .prepare_cached("SELECT gmail_label_id FROM thread_labels WHERE thread_pk = ?1")
            .map_err(|e| map_sqlite_err("prepare current thread labels", e))?;
        let rows = stmt
            .query_map(params![thread_pk], |r| r.get::<_, String>(0))
            .map_err(|e| map_sqlite_err("query current thread labels", e))?;
        for r in rows {
            current_thread_labels.insert(r.map_err(|e| map_sqlite_err("read thread label", e))?);
        }
    }

    let mut msg_union_labels = HashSet::new();
    {
        let mut stmt = tx
            .prepare_cached(
                "SELECT DISTINCT ml.gmail_label_id
                 FROM message_labels ml
                 JOIN messages m ON m.message_pk = ml.message_pk
                 WHERE m.thread_pk = ?1 AND m.deleted_remotely_at IS NULL",
            )
            .map_err(|e| map_sqlite_err("prepare msg union labels", e))?;
        let rows = stmt
            .query_map(params![thread_pk], |r| r.get::<_, String>(0))
            .map_err(|e| map_sqlite_err("query msg union labels", e))?;
        for r in rows {
            msg_union_labels.insert(r.map_err(|e| map_sqlite_err("read msg union label", e))?);
        }
    }

    let mut candidate_labels: HashSet<String> = HashSet::new();
    candidate_labels.extend(current_thread_labels.iter().cloned());
    candidate_labels.extend(msg_union_labels.iter().cloned());

    let mut final_labels = HashSet::new();
    for lbl in candidate_labels {
        let pkey = field_key_for_label(&lbl);
        let keep = if protected_keys.contains(&pkey) {
            current_thread_labels.contains(&lbl)
        } else {
            msg_union_labels.contains(&lbl)
        };
        if keep {
            final_labels.insert(lbl);
        }
    }

    tx.execute(
        "DELETE FROM thread_labels WHERE thread_pk = ?1",
        params![thread_pk],
    )
    .map_err(|e| map_sqlite_err("clear thread_labels", e))?;
    if !final_labels.is_empty() {
        let mut ins = tx
            .prepare_cached(
                "INSERT INTO thread_labels (thread_pk, account_id, gmail_label_id)
                 VALUES (?1, ?2, ?3)",
            )
            .map_err(|e| map_sqlite_err("prepare insert thread_labels", e))?;
        for lbl in &final_labels {
            ins.execute(params![thread_pk, account_id, lbl])
                .map_err(|e| map_sqlite_err("insert thread_label", e))?;
        }
    }

    let final_unread = if protected_keys.contains("unread") {
        cur_unread
    } else {
        i64::from(final_labels.contains("UNREAD"))
    };
    let final_starred = if protected_keys.contains("starred") {
        cur_starred
    } else {
        i64::from(final_labels.contains("STARRED"))
    };
    let final_trashed = if protected_keys.contains("trashed") {
        cur_trashed
    } else {
        i64::from(final_labels.contains("TRASH"))
    };

    tx.execute(
        "UPDATE threads SET
            message_count = ?1,
            last_message_at = COALESCE(?2, last_message_at),
            is_unread = ?3,
            is_starred = ?4,
            is_trashed = ?5,
            total_size_bytes = ?6
         WHERE thread_pk = ?7",
        params![
            msg_count,
            max_sent_at,
            final_unread,
            final_starred,
            final_trashed,
            total_size_bytes.max(0),
            thread_pk
        ],
    )
    .map_err(|e| map_sqlite_err("update thread projection", e))?;

    Ok(())
}

fn exec_apply_sync_delta(
    conn: &mut Connection,
    account_id: &str,
    new_history_id: &str,
    changes: SyncChanges,
) -> Result<(), AppError> {
    let now = current_epoch_secs();
    let tx = conn
        .transaction()
        .map_err(|e| map_sqlite_err("begin apply_sync_delta", e))?;

    let mut affected_threads = HashSet::new();

    for msg in &changes.upsert_messages {
        let tpk = upsert_parsed_message(&tx, account_id, msg)?;
        affected_threads.insert(tpk);
    }

    for del_id in &changes.deleted_msg_ids {
        if let Some(tpk) = soft_delete_message_if_active(&tx, account_id, del_id, now)? {
            affected_threads.insert(tpk);
        }
    }

    for delta in &changes.label_deltas {
        let row: Option<(i64, i64)> = tx
            .query_row(
                "SELECT message_pk, thread_pk FROM messages
                 WHERE account_id = ?1 AND gmail_msg_id = ?2 AND deleted_remotely_at IS NULL",
                params![account_id, delta.gmail_msg_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| map_sqlite_err("lookup msg for label delta", e))?;
        if let Some((message_pk, thread_pk)) = row {
            for added in &delta.added_label_ids {
                tx.execute(
                    "INSERT OR IGNORE INTO message_labels (message_pk, account_id, gmail_label_id)
                     VALUES (?1, ?2, ?3)",
                    params![message_pk, account_id, added],
                )
                .map_err(|e| map_sqlite_err("apply added label delta", e))?;
            }
            for removed in &delta.removed_label_ids {
                tx.execute(
                    "DELETE FROM message_labels WHERE message_pk = ?1 AND gmail_label_id = ?2",
                    params![message_pk, removed],
                )
                .map_err(|e| map_sqlite_err("apply removed label delta", e))?;
            }
            affected_threads.insert(thread_pk);
        }
    }

    for tpk in affected_threads {
        recompute_thread_projection(&tx, tpk, account_id)?;
    }

    let updated = tx
        .execute(
            "UPDATE accounts SET history_id = ?1, last_sync_at = ?2 WHERE account_id = ?3",
            params![new_history_id, now, account_id],
        )
        .map_err(|e| map_sqlite_err("update account history_id", e))?;
    if updated == 0 {
        return Err(AppError::Storage(StorageError::NotFound(format!(
            "account {account_id}"
        ))));
    }

    tx.commit()
        .map_err(|e| map_sqlite_err("commit apply_sync_delta", e))?;
    Ok(())
}

fn exec_save_reconcile_checkpoint(
    conn: &mut Connection,
    account_id: &str,
    checkpoint: Option<&ReconcileCheckpoint>,
) -> Result<(), AppError> {
    let key = format!("recon_checkpoint:{account_id}");
    match checkpoint {
        Some(cp) => {
            let val = serde_json::to_string(cp)
                .map_err(|e| AppError::Validation(format!("serialize checkpoint: {e}")))?;
            let now = current_epoch_secs();
            conn.execute(
                "INSERT INTO system_kv (key, value, expires_at, updated_at)
                 VALUES (?1, ?2, NULL, ?3)
                 ON CONFLICT(key) DO UPDATE SET
                    value = excluded.value,
                    expires_at = NULL,
                    updated_at = excluded.updated_at",
                params![key, val, now],
            )
            .map_err(|e| map_sqlite_err("save reconcile checkpoint", e))?;
        }
        None => {
            conn.execute("DELETE FROM system_kv WHERE key = ?1", params![key])
                .map_err(|e| map_sqlite_err("clear reconcile checkpoint", e))?;
        }
    }
    Ok(())
}

fn exec_apply_full_reconcile_chunk(
    conn: &mut Connection,
    account_id: &str,
    messages: &[ParsedTextMessage],
    seen_ids_batch: &[String],
) -> Result<(), AppError> {
    let tx = conn
        .transaction()
        .map_err(|e| map_sqlite_err("begin apply_full_reconcile_chunk", e))?;

    let mut affected_threads = HashSet::new();
    {
        let mut seen_stmt = tx
            .prepare_cached(
                "INSERT OR IGNORE INTO recon_seen_ids (account_id, gmail_msg_id) VALUES (?1, ?2)",
            )
            .map_err(|e| map_sqlite_err("prepare recon_seen_ids", e))?;

        for msg in messages {
            let tpk = upsert_parsed_message(&tx, account_id, msg)?;
            affected_threads.insert(tpk);
            seen_stmt
                .execute(params![account_id, msg.gmail_msg_id])
                .map_err(|e| map_sqlite_err("insert recon_seen_id from msg", e))?;
        }

        for id in seen_ids_batch {
            seen_stmt
                .execute(params![account_id, id])
                .map_err(|e| map_sqlite_err("insert recon_seen_id", e))?;
        }
    }

    for tpk in affected_threads {
        recompute_thread_projection(&tx, tpk, account_id)?;
    }

    tx.commit()
        .map_err(|e| map_sqlite_err("commit apply_full_reconcile_chunk", e))?;
    Ok(())
}

fn exec_finalize_full_reconcile(
    conn: &mut Connection,
    account_id: &str,
    new_history_id: &str,
    now_epoch: i64,
) -> Result<usize, AppError> {
    let tx = conn
        .transaction()
        .map_err(|e| map_sqlite_err("begin finalize_full_reconcile", e))?;

    let missing_ids: Vec<String> = {
        let mut stmt = tx
            .prepare(
                "SELECT m.gmail_msg_id
                 FROM messages m
                 WHERE m.account_id = ?1
                   AND m.deleted_remotely_at IS NULL
                   AND NOT EXISTS (
                       SELECT 1 FROM recon_seen_ids r
                       WHERE r.account_id = m.account_id AND r.gmail_msg_id = m.gmail_msg_id
                   )",
            )
            .map_err(|e| map_sqlite_err("prepare missing recon ids", e))?;
        let rows = stmt
            .query_map(params![account_id], |r| r.get::<_, String>(0))
            .map_err(|e| map_sqlite_err("query missing recon ids", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_sqlite_err("read missing recon id", e))?);
        }
        out
    };

    let mut affected_threads = HashSet::new();
    let mut marked_deleted = 0usize;
    for msg_id in &missing_ids {
        if let Some(tpk) = soft_delete_message_if_active(&tx, account_id, msg_id, now_epoch)? {
            affected_threads.insert(tpk);
            marked_deleted += 1;
        }
    }

    for tpk in affected_threads {
        recompute_thread_projection(&tx, tpk, account_id)?;
    }

    let updated = tx
        .execute(
            "UPDATE accounts SET history_id = ?1, last_sync_at = ?2 WHERE account_id = ?3",
            params![new_history_id, now_epoch, account_id],
        )
        .map_err(|e| map_sqlite_err("update account history on finalize recon", e))?;
    if updated == 0 {
        return Err(AppError::Storage(StorageError::NotFound(format!(
            "account {account_id}"
        ))));
    }

    tx.execute(
        "DELETE FROM recon_seen_ids WHERE account_id = ?1",
        params![account_id],
    )
    .map_err(|e| map_sqlite_err("clear recon_seen_ids", e))?;

    let checkpoint_key = format!("recon_checkpoint:{account_id}");
    tx.execute(
        "DELETE FROM system_kv WHERE key = ?1",
        params![checkpoint_key],
    )
    .map_err(|e| map_sqlite_err("delete recon checkpoint", e))?;

    tx.commit()
        .map_err(|e| map_sqlite_err("commit finalize_full_reconcile", e))?;
    Ok(marked_deleted)
}

fn exec_update_account_status(
    conn: &mut Connection,
    account_id: &str,
    status: SyncStatus,
    backoff_until: Option<i64>,
    last_error: Option<&str>,
) -> Result<(), AppError> {
    let rows = conn
        .execute(
            "UPDATE accounts SET sync_status = ?1, backoff_until = ?2, last_error_code = ?3 WHERE account_id = ?4",
            params![status.as_str(), backoff_until, last_error, account_id],
        )
        .map_err(|e| map_sqlite_err("update account status", e))?;
    if rows == 0 {
        return Err(AppError::Storage(StorageError::NotFound(format!(
            "account {account_id}"
        ))));
    }
    Ok(())
}

fn exec_update_account_remote_profile(
    conn: &mut Connection,
    account_id: &str,
    remote_messages_total: Option<i64>,
    remote_threads_total: Option<i64>,
    updated_at: i64,
) -> Result<(), AppError> {
    let rows = conn
        .execute(
            "UPDATE accounts
             SET remote_messages_total = COALESCE(?2, remote_messages_total),
                 remote_threads_total = COALESCE(?3, remote_threads_total),
                 remote_profile_updated_at = ?4
             WHERE account_id = ?1",
            params![account_id, remote_messages_total, remote_threads_total, updated_at],
        )
        .map_err(|e| map_sqlite_err("update account remote profile", e))?;
    if rows == 0 {
        return Err(AppError::Storage(StorageError::NotFound(format!(
            "account {account_id}"
        ))));
    }
    Ok(())
}

fn exec_save_pkce_state(
    conn: &mut Connection,
    state: &str,
    record: &PkceStateRecord,
) -> Result<(), AppError> {
    let key = format!("oauth_pkce_state:{state}");
    let val = serde_json::to_string(record)
        .map_err(|e| AppError::Validation(format!("serialize pkce state: {e}")))?;
    let now = current_epoch_secs();
    conn.execute(
        "INSERT INTO system_kv (key, value, expires_at, updated_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(key) DO UPDATE SET
            value = excluded.value,
            expires_at = excluded.expires_at,
            updated_at = excluded.updated_at",
        params![key, val, record.expires_at, now],
    )
    .map_err(|e| map_sqlite_err("save pkce state", e))?;
    Ok(())
}

fn exec_consume_pkce_state(
    conn: &mut Connection,
    state: &str,
    now_epoch: i64,
) -> Result<Option<PkceStateRecord>, AppError> {
    let key = format!("oauth_pkce_state:{state}");
    let tx = conn
        .transaction()
        .map_err(|e| map_sqlite_err("begin consume pkce", e))?;

    let row: Option<(String, Option<i64>)> = tx
        .query_row(
            "SELECT value, expires_at FROM system_kv WHERE key = ?1",
            params![key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| map_sqlite_err("read pkce state", e))?;

    tx.execute("DELETE FROM system_kv WHERE key = ?1", params![key])
        .map_err(|e| map_sqlite_err("delete pkce state", e))?;
    tx.commit()
        .map_err(|e| map_sqlite_err("commit consume pkce", e))?;

    let Some((raw_val, expires_at)) = row else {
        return Ok(None);
    };
    if let Some(exp) = expires_at {
        if exp <= now_epoch {
            return Ok(None);
        }
    }
    let parsed: PkceStateRecord = serde_json::from_str(&raw_val)
        .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("parse pkce json: {e}"))))?;
    if parsed.expires_at <= now_epoch {
        return Ok(None);
    }
    Ok(Some(parsed))
}

#[allow(clippy::too_many_arguments)]
fn exec_update_thread_ai_note(
    conn: &mut Connection,
    thread_pk: i64,
    ai_priority: Option<AiPriority>,
    proposed_action: ProposedAction,
    ai_triage_note: Option<&str>,
    triage_category: Option<TriageCategory>,
    ai_summary: Option<&str>,
    ai_rationale: Option<&str>,
    ai_confidence: Option<i64>,
    action_due_at: Option<i64>,
) -> Result<(), AppError> {
    if let Some(conf) = ai_confidence {
        if !(0..=100).contains(&conf) {
            return Err(AppError::Validation(
                "ai_confidence must be between 0 and 100".to_string(),
            ));
        }
    }
    let now = current_epoch_secs();
    let prio_str = ai_priority.map(|p| p.as_str().to_string());
    let cat_str = triage_category.map(|c| c.as_str().to_string());
    let rows = conn
        .execute(
            "UPDATE threads
             SET ai_priority = ?1,
                 proposed_action = ?2,
                 ai_triage_note = ?3,
                 ai_triaged_at = ?4,
                 ai_triaged_msg_at = last_message_at,
                 triage_category = COALESCE(?5, triage_category),
                 ai_summary = COALESCE(?6, ai_summary),
                 ai_rationale = COALESCE(?7, ai_rationale),
                 ai_confidence = COALESCE(?8, ai_confidence),
                 action_due_at = COALESCE(?9, action_due_at),
                 ceo_review_status = 'unreviewed'
             WHERE thread_pk = ?10",
            params![
                prio_str,
                proposed_action.as_str(),
                ai_triage_note,
                now,
                cat_str,
                ai_summary,
                ai_rationale,
                ai_confidence,
                action_due_at,
                thread_pk
            ],
        )
        .map_err(|e| map_sqlite_err("update thread ai note", e))?;
    if rows == 0 {
        return Err(AppError::Storage(StorageError::NotFound(format!(
            "thread {thread_pk}"
        ))));
    }
    Ok(())
}

fn exec_upsert_ai_triage_batch(
    conn: &mut Connection,
    items: &[BatchAiTriageItem],
    actor_role: &str,
    now_epoch: i64,
) -> Result<usize, AppError> {
    if items.is_empty() || items.len() > 50 {
        return Err(AppError::Validation(
            "ai-triage-batch requires 1..=50 items".to_string(),
        ));
    }
    let tx = conn
        .transaction()
        .map_err(|e| map_sqlite_err("begin upsert_ai_triage_batch", e))?;
    let mut updated_count = 0usize;
    for item in items {
        if let Some(conf) = item.ai_confidence {
            if !(0..=100).contains(&conf) {
                return Err(AppError::Validation(
                    "ai_confidence must be between 0 and 100".to_string(),
                ));
            }
        }
        let account_id: Option<String> = tx
            .query_row(
                "SELECT account_id FROM threads WHERE thread_pk = ?1",
                params![item.thread_pk],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_err("lookup thread for batch triage", e))?;
        let Some(account_id) = account_id else {
            return Err(AppError::Storage(StorageError::NotFound(format!(
                "thread {}",
                item.thread_pk
            ))));
        };

        let prio_str = item.ai_priority.map(|p| p.as_str().to_string());
        let cat_str = item.triage_category.map(|c| c.as_str().to_string());
        updated_count += tx
            .execute(
                "UPDATE threads
                 SET ai_priority = ?1,
                     proposed_action = ?2,
                     ai_triage_note = COALESCE(?3, ai_triage_note),
                     ai_triaged_at = ?4,
                     ai_triaged_msg_at = last_message_at,
                     triage_category = COALESCE(?5, triage_category),
                     ai_summary = COALESCE(?6, ai_summary),
                     ai_rationale = COALESCE(?7, ai_rationale),
                     ai_confidence = COALESCE(?8, ai_confidence),
                     action_due_at = COALESCE(?9, action_due_at),
                     ceo_review_status = 'unreviewed'
                 WHERE thread_pk = ?10",
                params![
                    prio_str,
                    item.proposed_action.as_str(),
                    item.ai_triage_note,
                    now_epoch,
                    cat_str,
                    item.ai_summary,
                    item.ai_rationale,
                    item.ai_confidence,
                    item.action_due_at,
                    item.thread_pk
                ],
            )
            .map_err(|e| map_sqlite_err("update thread in batch triage", e))?;

        let summary = item
            .ai_summary
            .as_deref()
            .or(item.ai_triage_note.as_deref())
            .unwrap_or("ai triage updated");
        let rationale = item.ai_rationale.as_deref().unwrap_or("");
        let diff_json = serde_json::json!({
            "ai_priority": prio_str,
            "proposed_action": item.proposed_action.as_str(),
            "triage_category": cat_str,
        })
        .to_string();
        tx.execute(
            "INSERT INTO agent_action_log (
                actor_role, command, account_id, target_type, target_id,
                summary, rationale, diff_json, status, created_at
             ) VALUES (?1, 'ai-triage-batch', ?2, 'thread', ?3, ?4, ?5, ?6, 'ok', ?7)",
            params![
                actor_role,
                account_id,
                item.thread_pk.to_string(),
                summary,
                rationale,
                diff_json,
                now_epoch
            ],
        )
        .map_err(|e| map_sqlite_err("log batch ai triage", e))?;
    }
    tx.commit()
        .map_err(|e| map_sqlite_err("commit upsert_ai_triage_batch", e))?;
    Ok(updated_count)
}

fn exec_set_thread_ceo_review(
    conn: &mut Connection,
    thread_pk: i64,
    status: CeoReviewStatus,
    feedback_note: Option<&str>,
    now_epoch: i64,
) -> Result<(), AppError> {
    let tx = conn
        .transaction()
        .map_err(|e| map_sqlite_err("begin set_thread_ceo_review", e))?;
    let account_id: Option<String> = tx
        .query_row(
            "SELECT account_id FROM threads WHERE thread_pk = ?1",
            params![thread_pk],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| map_sqlite_err("lookup thread for ceo review", e))?;
    let Some(account_id) = account_id else {
        return Err(AppError::Storage(StorageError::NotFound(format!(
            "thread {thread_pk}"
        ))));
    };

    tx.execute(
        "UPDATE threads
         SET ceo_review_status = ?1,
             ceo_feedback_note = COALESCE(?2, ceo_feedback_note)
         WHERE thread_pk = ?3",
        params![status.as_str(), feedback_note, thread_pk],
    )
    .map_err(|e| map_sqlite_err("update thread ceo review", e))?;

    let diff_json = serde_json::json!({
        "ceo_review_status": status.as_str(),
        "ceo_feedback_note": feedback_note
    })
    .to_string();
    tx.execute(
        "INSERT INTO agent_action_log (
            actor_role, command, account_id, target_type, target_id,
            summary, rationale, diff_json, status, created_at
         ) VALUES ('ceo', 'ceo-review', ?1, 'thread', ?2, ?3, '', ?4, 'ok', ?5)",
        params![
            account_id,
            thread_pk.to_string(),
            format!("CEO review: {}", status.as_str()),
            diff_json,
            now_epoch
        ],
    )
    .map_err(|e| map_sqlite_err("log thread ceo review", e))?;

    tx.commit()
        .map_err(|e| map_sqlite_err("commit set_thread_ceo_review", e))?;
    Ok(())
}

fn exec_upsert_sender_profile(
    conn: &mut Connection,
    req: &UpsertSenderProfileReq,
    updated_by: &str,
    now_epoch: i64,
) -> Result<SenderProfileDto, AppError> {
    if req.match_kind != "email" && req.match_kind != "domain" {
        return Err(AppError::Validation(
            "match_kind must be 'email' or 'domain'".to_string(),
        ));
    }
    let norm_val = req.match_value.trim().to_ascii_lowercase();
    if norm_val.is_empty() {
        return Err(AppError::Validation(
            "match_value cannot be empty".to_string(),
        ));
    }
    let profile_id = uuid::Uuid::new_v4().to_string();
    let prio_str = req.default_priority.map(|p| p.as_str().to_string());
    let pa_str = req.default_proposed_action.map(|a| a.as_str().to_string());

    conn.execute(
        "INSERT INTO sender_profiles (
            profile_id, account_id, match_kind, match_value, classification,
            default_priority, default_proposed_action, notes, updated_by, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(account_id, match_kind, match_value) DO UPDATE SET
            classification = excluded.classification,
            default_priority = excluded.default_priority,
            default_proposed_action = excluded.default_proposed_action,
            notes = excluded.notes,
            updated_by = excluded.updated_by,
            updated_at = excluded.updated_at",
        params![
            profile_id,
            req.account_id,
            req.match_kind,
            norm_val,
            req.classification.as_str(),
            prio_str,
            pa_str,
            req.notes,
            updated_by,
            now_epoch
        ],
    )
    .map_err(|e| map_sqlite_err("upsert sender profile", e))?;

    let stored_id: String = conn
        .query_row(
            "SELECT profile_id FROM sender_profiles
             WHERE account_id = ?1 AND match_kind = ?2 AND match_value = ?3",
            params![req.account_id, req.match_kind, norm_val],
            |r| r.get(0),
        )
        .map_err(|e| map_sqlite_err("reload sender profile id", e))?;

    Ok(SenderProfileDto {
        profile_id: stored_id,
        account_id: req.account_id.clone(),
        match_kind: req.match_kind.clone(),
        match_value: norm_val,
        classification: req.classification,
        default_priority: req.default_priority,
        default_proposed_action: req.default_proposed_action,
        notes: req.notes.clone(),
        updated_by: updated_by.to_string(),
        updated_at: now_epoch,
    })
}

fn exec_append_agent_action_log(
    conn: &mut Connection,
    entry: &NewAgentActionLog,
) -> Result<i64, AppError> {
    let diff_str = serde_json::to_string(&entry.diff_json)
        .map_err(|e| AppError::Validation(format!("serialize diff_json: {e}")))?;
    conn.execute(
        "INSERT INTO agent_action_log (
            actor_role, command, account_id, target_type, target_id,
            summary, rationale, diff_json, status, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            entry.actor_role,
            entry.command,
            entry.account_id,
            entry.target_type,
            entry.target_id,
            entry.summary,
            entry.rationale,
            diff_str,
            entry.status,
            entry.created_at
        ],
    )
    .map_err(|e| map_sqlite_err("insert agent_action_log", e))?;
    Ok(conn.last_insert_rowid())
}

fn exec_register_draft_upload(
    conn: &mut Connection,
    upload: &DraftUploadDto,
) -> Result<DraftUploadDto, AppError> {
    conn.execute(
        "INSERT INTO draft_uploads (
            upload_id, account_id, uploaded_by, filename, mime_type,
            size_bytes, sha256, storage_relpath, linked_approval_id, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            upload.upload_id,
            upload.account_id,
            upload.uploaded_by,
            upload.filename,
            upload.mime_type,
            upload.size_bytes,
            upload.sha256,
            upload.storage_relpath,
            upload.linked_approval_id,
            upload.created_at
        ],
    )
    .map_err(|e| map_sqlite_err("insert draft_upload", e))?;
    Ok(upload.clone())
}

fn exec_detach_terminal_draft_uploads(
    conn: &mut Connection,
    approval_id: &str,
) -> Result<usize, AppError> {
    let rows = conn
        .execute(
            "UPDATE draft_uploads SET linked_approval_id = NULL WHERE linked_approval_id = ?1",
            params![approval_id],
        )
        .map_err(|e| map_sqlite_err("detach terminal draft uploads", e))?;
    Ok(rows)
}

fn exec_sweep_orphan_draft_uploads(
    conn: &mut Connection,
    older_than_epoch: i64,
) -> Result<Vec<String>, AppError> {
    let tx = conn
        .transaction()
        .map_err(|e| map_sqlite_err("begin sweep_orphan_draft_uploads", e))?;
    let rows_to_delete: Vec<(String, String)> = {
        let mut stmt = tx
            .prepare(
                "SELECT upload_id, storage_relpath FROM draft_uploads
                 WHERE linked_approval_id IS NULL AND created_at < ?1",
            )
            .map_err(|e| map_sqlite_err("prepare sweep_orphan_draft_uploads", e))?;
        let mapped = stmt
            .query_map(params![older_than_epoch], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| map_sqlite_err("query sweep_orphan_draft_uploads", e))?;
        let mut out = Vec::new();
        for item in mapped {
            out.push(item.map_err(|e| map_sqlite_err("read orphan upload row", e))?);
        }
        out
    };
    let mut del_relpaths = Vec::with_capacity(rows_to_delete.len());
    if !rows_to_delete.is_empty() {
        let mut del = tx
            .prepare("DELETE FROM draft_uploads WHERE upload_id = ?1")
            .map_err(|e| map_sqlite_err("prepare delete orphan upload", e))?;
        for (uid, rel) in rows_to_delete {
            del.execute(params![uid])
                .map_err(|e| map_sqlite_err("delete orphan upload", e))?;
            del_relpaths.push(rel);
        }
    }
    tx.commit()
        .map_err(|e| map_sqlite_err("commit sweep_orphan_draft_uploads", e))?;
    Ok(del_relpaths)
}

fn exec_rename_user_label(
    conn: &mut Connection,
    account_id: &str,
    gmail_label_id: &str,
    new_name: &str,
) -> Result<LabelDto, AppError> {
    let rows = conn
        .execute(
            "UPDATE labels SET name = ?1
             WHERE account_id = ?2 AND gmail_label_id = ?3 AND label_type = 'user'",
            params![new_name, account_id, gmail_label_id],
        )
        .map_err(|e| map_sqlite_err("rename user label", e))?;
    if rows == 0 {
        return Err(AppError::Storage(StorageError::NotFound(format!(
            "user label {gmail_label_id} on {account_id}"
        ))));
    }
    Ok(LabelDto {
        gmail_label_id: gmail_label_id.to_string(),
        name: new_name.to_string(),
        label_type: crate::domain::types::LabelType::User,
    })
}

fn exec_batch_apply_triage(conn: &mut Connection, items: &[TriageItem]) -> Result<Vec<i64>, AppError> {
    if items.len() > 200 {
        return Err(AppError::Validation(
            "batch triage limit is 200 items".to_string(),
        ));
    }
    let now = current_epoch_secs();
    let tx = conn
        .transaction()
        .map_err(|e| map_sqlite_err("begin batch_apply_triage", e))?;
    let mut op_ids = Vec::new();

    for item in items {
        let account_id: Option<String> = tx
            .query_row(
                "SELECT account_id FROM threads WHERE thread_pk = ?1",
                params![item.thread_pk],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_err("lookup thread for triage", e))?;
        let Some(account_id) = account_id else {
            return Err(AppError::Storage(StorageError::NotFound(format!(
                "thread {}",
                item.thread_pk
            ))));
        };

        tx.execute(
            "UPDATE threads SET proposed_action = 'none' WHERE thread_pk = ?1",
            params![item.thread_pk],
        )
        .map_err(|e| map_sqlite_err("clear proposed_action", e))?;

        match item.action {
            TriageAction::DismissProposal => {}
            TriageAction::Archive => {
                tx.execute(
                    "DELETE FROM thread_labels WHERE thread_pk = ?1 AND gmail_label_id = 'INBOX'",
                    params![item.thread_pk],
                )
                .map_err(|e| map_sqlite_err("optimistic archive label", e))?;
                tx.execute(
                    "INSERT INTO pending_operations (
                        account_id, thread_pk, field_key, op_kind, payload_json,
                        status, attempts, next_retry_at, created_at, updated_at
                     ) VALUES (?1, ?2, 'archived', 'archive', '{\"gmail_label_id\":null}', 'pending', 0, 0, ?3, ?3)",
                    params![account_id, item.thread_pk, now],
                )
                .map_err(|e| map_sqlite_err("insert archive pending op", e))?;
                op_ids.push(tx.last_insert_rowid());
            }
            TriageAction::Trash => {
                tx.execute(
                    "UPDATE threads SET is_trashed = 1 WHERE thread_pk = ?1",
                    params![item.thread_pk],
                )
                .map_err(|e| map_sqlite_err("optimistic trash flag", e))?;
                tx.execute(
                    "DELETE FROM thread_labels WHERE thread_pk = ?1 AND gmail_label_id = 'INBOX'",
                    params![item.thread_pk],
                )
                .map_err(|e| map_sqlite_err("optimistic trash remove inbox", e))?;
                tx.execute(
                    "INSERT OR IGNORE INTO thread_labels (thread_pk, account_id, gmail_label_id)
                     VALUES (?1, ?2, 'TRASH')",
                    params![item.thread_pk, account_id],
                )
                .map_err(|e| map_sqlite_err("optimistic trash add label", e))?;
                tx.execute(
                    "INSERT INTO pending_operations (
                        account_id, thread_pk, field_key, op_kind, payload_json,
                        status, attempts, next_retry_at, created_at, updated_at
                     ) VALUES (?1, ?2, 'trashed', 'trash', '{\"gmail_label_id\":null}', 'pending', 0, 0, ?3, ?3)",
                    params![account_id, item.thread_pk, now],
                )
                .map_err(|e| map_sqlite_err("insert trash pending op", e))?;
                op_ids.push(tx.last_insert_rowid());
            }
        }
    }

    tx.commit()
        .map_err(|e| map_sqlite_err("commit batch_apply_triage", e))?;
    Ok(op_ids)
}

fn exec_queue_pending_op(conn: &mut Connection, op: &NewPendingOp) -> Result<i64, AppError> {
    let tx = conn
        .transaction()
        .map_err(|e| map_sqlite_err("begin queue_pending_op", e))?;

    let exists: Option<i64> = tx
        .query_row(
            "SELECT thread_pk FROM threads WHERE thread_pk = ?1 AND account_id = ?2",
            params![op.thread_pk, op.account_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| map_sqlite_err("verify thread for pending op", e))?;
    if exists.is_none() {
        return Err(AppError::Storage(StorageError::NotFound(format!(
            "thread {} on account {}",
            op.thread_pk, op.account_id
        ))));
    }

    match op.op_kind {
        PendingOpKind::MarkRead => {
            tx.execute(
                "UPDATE threads SET is_unread = 0 WHERE thread_pk = ?1",
                params![op.thread_pk],
            )
            .map_err(|e| map_sqlite_err("optimistic mark_read", e))?;
            tx.execute(
                "DELETE FROM thread_labels WHERE thread_pk = ?1 AND gmail_label_id = 'UNREAD'",
                params![op.thread_pk],
            )
            .map_err(|e| map_sqlite_err("optimistic remove UNREAD", e))?;
        }
        PendingOpKind::MarkUnread => {
            tx.execute(
                "UPDATE threads SET is_unread = 1 WHERE thread_pk = ?1",
                params![op.thread_pk],
            )
            .map_err(|e| map_sqlite_err("optimistic mark_unread", e))?;
            tx.execute(
                "INSERT OR IGNORE INTO thread_labels (thread_pk, account_id, gmail_label_id)
                 VALUES (?1, ?2, 'UNREAD')",
                params![op.thread_pk, op.account_id],
            )
            .map_err(|e| map_sqlite_err("optimistic add UNREAD", e))?;
        }
        PendingOpKind::Star => {
            tx.execute(
                "UPDATE threads SET is_starred = 1 WHERE thread_pk = ?1",
                params![op.thread_pk],
            )
            .map_err(|e| map_sqlite_err("optimistic star", e))?;
            tx.execute(
                "INSERT OR IGNORE INTO thread_labels (thread_pk, account_id, gmail_label_id)
                 VALUES (?1, ?2, 'STARRED')",
                params![op.thread_pk, op.account_id],
            )
            .map_err(|e| map_sqlite_err("optimistic add STARRED", e))?;
        }
        PendingOpKind::Unstar => {
            tx.execute(
                "UPDATE threads SET is_starred = 0 WHERE thread_pk = ?1",
                params![op.thread_pk],
            )
            .map_err(|e| map_sqlite_err("optimistic unstar", e))?;
            tx.execute(
                "DELETE FROM thread_labels WHERE thread_pk = ?1 AND gmail_label_id = 'STARRED'",
                params![op.thread_pk],
            )
            .map_err(|e| map_sqlite_err("optimistic remove STARRED", e))?;
        }
        PendingOpKind::Archive => {
            tx.execute(
                "DELETE FROM thread_labels WHERE thread_pk = ?1 AND gmail_label_id = 'INBOX'",
                params![op.thread_pk],
            )
            .map_err(|e| map_sqlite_err("optimistic archive", e))?;
        }
        PendingOpKind::Trash => {
            tx.execute(
                "UPDATE threads SET is_trashed = 1 WHERE thread_pk = ?1",
                params![op.thread_pk],
            )
            .map_err(|e| map_sqlite_err("optimistic trash", e))?;
            tx.execute(
                "DELETE FROM thread_labels WHERE thread_pk = ?1 AND gmail_label_id = 'INBOX'",
                params![op.thread_pk],
            )
            .map_err(|e| map_sqlite_err("optimistic trash rm INBOX", e))?;
            tx.execute(
                "INSERT OR IGNORE INTO thread_labels (thread_pk, account_id, gmail_label_id)
                 VALUES (?1, ?2, 'TRASH')",
                params![op.thread_pk, op.account_id],
            )
            .map_err(|e| map_sqlite_err("optimistic trash add TRASH", e))?;
        }
        PendingOpKind::Untrash => {
            tx.execute(
                "UPDATE threads SET is_trashed = 0 WHERE thread_pk = ?1",
                params![op.thread_pk],
            )
            .map_err(|e| map_sqlite_err("optimistic untrash", e))?;
            tx.execute(
                "DELETE FROM thread_labels WHERE thread_pk = ?1 AND gmail_label_id = 'TRASH'",
                params![op.thread_pk],
            )
            .map_err(|e| map_sqlite_err("optimistic untrash rm TRASH", e))?;
        }
        PendingOpKind::AddLabel => {
            if let Some(ref lbl) = op.gmail_label_id {
                tx.execute(
                    "INSERT OR IGNORE INTO thread_labels (thread_pk, account_id, gmail_label_id)
                     VALUES (?1, ?2, ?3)",
                    params![op.thread_pk, op.account_id, lbl],
                )
                .map_err(|e| map_sqlite_err("optimistic add_label", e))?;
            }
        }
        PendingOpKind::RemoveLabel => {
            if let Some(ref lbl) = op.gmail_label_id {
                tx.execute(
                    "DELETE FROM thread_labels WHERE thread_pk = ?1 AND gmail_label_id = ?2",
                    params![op.thread_pk, lbl],
                )
                .map_err(|e| map_sqlite_err("optimistic remove_label", e))?;
            }
        }
    }

    let payload_json = serde_json::json!({ "gmail_label_id": op.gmail_label_id }).to_string();
    tx.execute(
        "INSERT INTO pending_operations (
            account_id, thread_pk, field_key, op_kind, payload_json,
            status, attempts, next_retry_at, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, 'pending', 0, 0, ?6, ?6)",
        params![
            op.account_id,
            op.thread_pk,
            op.field_key.to_db_string(),
            op.op_kind.as_str(),
            payload_json,
            op.now_epoch
        ],
    )
    .map_err(|e| map_sqlite_err("insert pending_operation", e))?;
    let op_id = tx.last_insert_rowid();

    tx.commit()
        .map_err(|e| map_sqlite_err("commit queue_pending_op", e))?;
    Ok(op_id)
}

fn exec_mark_pending_op_outcome(
    conn: &mut Connection,
    op_id: i64,
    outcome: PendingOpStatus,
    attempts: u32,
    next_retry_at: i64,
) -> Result<(), AppError> {
    let now = current_epoch_secs();
    let rows = conn
        .execute(
            "UPDATE pending_operations
             SET status = ?1, attempts = ?2, next_retry_at = ?3, updated_at = ?4
             WHERE op_id = ?5",
            params![outcome.as_str(), attempts, next_retry_at, now, op_id],
        )
        .map_err(|e| map_sqlite_err("mark pending op outcome", e))?;
    if rows == 0 {
        return Err(AppError::Storage(StorageError::NotFound(format!(
            "pending_operation {op_id}"
        ))));
    }
    Ok(())
}

fn exec_upsert_draft_approval(
    conn: &mut Connection,
    draft: &NewDraftApproval,
) -> Result<DraftApprovalDto, AppError> {
    let approval_id = uuid::Uuid::new_v4().to_string();
    let to_json = serde_json::to_string(&draft.to_addrs)
        .map_err(|e| AppError::Validation(format!("serialize to_addrs: {e}")))?;
    let cc_json = serde_json::to_string(&draft.cc_addrs)
        .map_err(|e| AppError::Validation(format!("serialize cc_addrs: {e}")))?;
    let atts_json = serde_json::to_string(&draft.attachments)
        .map_err(|e| AppError::Validation(format!("serialize attachments: {e}")))?;

    let tx = conn
        .transaction()
        .map_err(|e| map_sqlite_err("begin upsert_draft_approval", e))?;

    tx.execute(
        "INSERT INTO draft_approvals (
            approval_id, account_id, thread_pk, gmail_draft_id, gmail_draft_message_id,
            active_idempotency_key, subject, to_addrs_json, cc_addrs_json, body_text,
            body_format, body_html, draft_attachments_json, draft_kind, source_message_pk,
            content_sha256, ceo_feedback_note,
            has_external_recipient, status, created_by, gmail_sent_msg_id,
            created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, NULL, ?16, 'pending_ceo', ?17, NULL, ?18, ?18)",
        params![
            approval_id,
            draft.account_id,
            draft.thread_pk,
            draft.gmail_draft_id,
            draft.gmail_draft_message_id,
            draft.subject,
            to_json,
            cc_json,
            draft.body_text,
            draft.body_format.as_str(),
            draft.body_html,
            atts_json,
            draft.draft_kind.as_str(),
            draft.source_message_pk,
            draft.content_sha256,
            i32::from(draft.has_external_recipient),
            draft.created_by,
            draft.now_epoch
        ],
    )
    .map_err(|e| map_sqlite_err("insert draft_approval", e))?;

    if !draft.attachments.is_empty() {
        let mut link_stmt = tx
            .prepare(
                "UPDATE draft_uploads SET linked_approval_id = ?1
                 WHERE upload_id = ?2 AND account_id = ?3",
            )
            .map_err(|e| map_sqlite_err("prepare link upload", e))?;
        for att in &draft.attachments {
            link_stmt
                .execute(params![approval_id, att.upload_id, draft.account_id])
                .map_err(|e| map_sqlite_err("link draft_upload", e))?;
        }
    }

    tx.commit()
        .map_err(|e| map_sqlite_err("commit upsert_draft_approval", e))?;

    Ok(DraftApprovalDto {
        approval_id,
        account_id: draft.account_id.clone(),
        thread_pk: draft.thread_pk,
        gmail_draft_id: draft.gmail_draft_id.clone(),
        gmail_draft_message_id: draft.gmail_draft_message_id.clone(),
        subject: draft.subject.clone(),
        to_addrs: draft.to_addrs.clone(),
        cc_addrs: draft.cc_addrs.clone(),
        body_text: draft.body_text.clone(),
        body_format: draft.body_format,
        body_html: draft.body_html.clone(),
        attachments: draft.attachments.clone(),
        draft_kind: draft.draft_kind,
        source_message_pk: draft.source_message_pk,
        content_sha256: draft.content_sha256.clone(),
        ceo_feedback_note: None,
        has_external_recipient: draft.has_external_recipient,
        status: DraftStatus::PendingCeo,
        created_by: draft.created_by.clone(),
        gmail_sent_msg_id: None,
        updated_at: draft.now_epoch,
        send_policy_route: None,
        policy_eligibility: None,
    })
}

struct RawDraftRow {
    approval_id: String,
    account_id: String,
    thread_pk: Option<i64>,
    gmail_draft_id: String,
    gmail_draft_message_id: String,
    subject: String,
    to_json: String,
    cc_json: String,
    body_text: String,
    body_format: String,
    body_html: Option<String>,
    atts_json: String,
    draft_kind: String,
    source_message_pk: Option<i64>,
    content_sha256: String,
    ceo_feedback_note: Option<String>,
    has_ext: i64,
    status_str: String,
    created_by: String,
    gmail_sent_msg_id: Option<String>,
    updated_at: i64,
    send_policy_route: Option<String>,
}

fn load_draft_row_in_tx(tx: &Transaction<'_>, approval_id: &str) -> Result<DraftApprovalDto, AppError> {
    let row: Option<RawDraftRow> = tx
        .query_row(
            "SELECT approval_id, account_id, thread_pk, gmail_draft_id, gmail_draft_message_id,
                    subject, to_addrs_json, cc_addrs_json, body_text,
                    body_format, body_html, draft_attachments_json, draft_kind, source_message_pk,
                    content_sha256, ceo_feedback_note,
                    has_external_recipient, status, created_by, gmail_sent_msg_id, updated_at,
                    send_policy_route
             FROM draft_approvals WHERE approval_id = ?1",
            params![approval_id],
            |r| {
                Ok(RawDraftRow {
                    approval_id: r.get(0)?,
                    account_id: r.get(1)?,
                    thread_pk: r.get(2)?,
                    gmail_draft_id: r.get(3)?,
                    gmail_draft_message_id: r.get(4)?,
                    subject: r.get(5)?,
                    to_json: r.get(6)?,
                    cc_json: r.get(7)?,
                    body_text: r.get(8)?,
                    body_format: r.get(9)?,
                    body_html: r.get(10)?,
                    atts_json: r.get(11)?,
                    draft_kind: r.get(12)?,
                    source_message_pk: r.get(13)?,
                    content_sha256: r.get(14)?,
                    ceo_feedback_note: r.get(15)?,
                    has_ext: r.get(16)?,
                    status_str: r.get(17)?,
                    created_by: r.get(18)?,
                    gmail_sent_msg_id: r.get(19)?,
                    updated_at: r.get(20)?,
                    send_policy_route: r.get(21)?,
                })
            },
        )
        .optional()
        .map_err(|e| map_sqlite_err("load draft approval", e))?;

    let Some(r) = row else {
        return Err(AppError::Storage(StorageError::NotFound(format!(
            "draft_approval {approval_id}"
        ))));
    };

    let to_addrs: Vec<String> = serde_json::from_str(&r.to_json)
        .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("parse to_addrs_json: {e}"))))?;
    let cc_addrs: Vec<String> = serde_json::from_str(&r.cc_json)
        .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("parse cc_addrs_json: {e}"))))?;
    let attachments: Vec<DraftAttachmentRef> = serde_json::from_str(&r.atts_json)
        .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("parse draft_attachments_json: {e}"))))?;
    let status = r.status_str.parse::<DraftStatus>()?;
    let body_format = r.body_format.parse::<DraftBodyFormat>()?;
    let draft_kind = r.draft_kind.parse::<DraftKind>()?;
    let send_policy_route = r
        .send_policy_route
        .as_deref()
        .map(str::parse::<SendPolicyRoute>)
        .transpose()?;

    Ok(DraftApprovalDto {
        approval_id: r.approval_id,
        account_id: r.account_id,
        thread_pk: r.thread_pk,
        gmail_draft_id: r.gmail_draft_id,
        gmail_draft_message_id: r.gmail_draft_message_id,
        subject: r.subject,
        to_addrs,
        cc_addrs,
        body_text: r.body_text,
        body_format,
        body_html: r.body_html,
        attachments,
        draft_kind,
        source_message_pk: r.source_message_pk,
        content_sha256: r.content_sha256,
        ceo_feedback_note: r.ceo_feedback_note,
        has_external_recipient: r.has_ext != 0,
        status,
        created_by: r.created_by,
        gmail_sent_msg_id: r.gmail_sent_msg_id,
        updated_at: r.updated_at,
        send_policy_route,
        policy_eligibility: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn exec_update_draft_full(
    conn: &mut Connection,
    approval_id: &str,
    new_gmail_draft_msg_id: &str,
    subject: &str,
    to_addrs: &[String],
    cc_addrs: &[String],
    body_text: &str,
    body_format: DraftBodyFormat,
    body_html: Option<&str>,
    attachments: &[DraftAttachmentRef],
    content_sha256: &str,
    has_external_recipient: bool,
    now_epoch: i64,
) -> Result<DraftApprovalDto, AppError> {
    let to_json = serde_json::to_string(to_addrs)
        .map_err(|e| AppError::Validation(format!("serialize to_addrs: {e}")))?;
    let cc_json = serde_json::to_string(cc_addrs)
        .map_err(|e| AppError::Validation(format!("serialize cc_addrs: {e}")))?;
    let atts_json = serde_json::to_string(attachments)
        .map_err(|e| AppError::Validation(format!("serialize attachments: {e}")))?;

    let tx = conn
        .transaction()
        .map_err(|e| map_sqlite_err("begin update_draft_full", e))?;
    let existing = load_draft_row_in_tx(&tx, approval_id)?;
    if existing.status != DraftStatus::PendingCeo {
        return Err(AppError::Conflict(format!(
            "draft approval {approval_id} has status '{}', expected 'pending_ceo'",
            existing.status.as_str()
        )));
    }

    let rows = tx
        .execute(
            "UPDATE draft_approvals SET
                gmail_draft_message_id = ?1,
                subject = ?2,
                to_addrs_json = ?3,
                cc_addrs_json = ?4,
                body_text = ?5,
                body_format = ?6,
                body_html = ?7,
                draft_attachments_json = ?8,
                content_sha256 = ?9,
                has_external_recipient = ?10,
                updated_at = ?11
             WHERE approval_id = ?12 AND status = 'pending_ceo'",
            params![
                new_gmail_draft_msg_id,
                subject,
                to_json,
                cc_json,
                body_text,
                body_format.as_str(),
                body_html,
                atts_json,
                content_sha256,
                i32::from(has_external_recipient),
                now_epoch,
                approval_id
            ],
        )
        .map_err(|e| map_sqlite_err("update draft_approval full", e))?;
    if rows == 0 {
        return Err(AppError::Conflict(format!(
            "draft approval {approval_id} changed concurrently"
        )));
    }

    // Detach previous upload links for this draft and re-link the active attachment set.
    tx.execute(
        "UPDATE draft_uploads SET linked_approval_id = NULL WHERE linked_approval_id = ?1",
        params![approval_id],
    )
    .map_err(|e| map_sqlite_err("clear old upload links", e))?;

    if !attachments.is_empty() {
        let mut link_stmt = tx
            .prepare(
                "UPDATE draft_uploads SET linked_approval_id = ?1
                 WHERE upload_id = ?2 AND account_id = ?3",
            )
            .map_err(|e| map_sqlite_err("prepare relink upload", e))?;
        for att in attachments {
            link_stmt
                .execute(params![approval_id, att.upload_id, existing.account_id])
                .map_err(|e| map_sqlite_err("relink draft_upload", e))?;
        }
    }

    let updated = load_draft_row_in_tx(&tx, approval_id)?;
    tx.commit()
        .map_err(|e| map_sqlite_err("commit update_draft_full", e))?;
    Ok(updated)
}

fn exec_patch_draft_approval(
    conn: &mut Connection,
    approval_id: &str,
    patch: &PatchDraftReq,
    has_external: bool,
) -> Result<DraftApprovalDto, AppError> {
    let tx = conn
        .transaction()
        .map_err(|e| map_sqlite_err("begin patch_draft_approval", e))?;
    let mut dto = load_draft_row_in_tx(&tx, approval_id)?;
    if dto.status != DraftStatus::PendingCeo {
        return Err(AppError::Conflict(format!(
            "draft approval {approval_id} has status '{}', expected 'pending_ceo'",
            dto.status.as_str()
        )));
    }

    if let Some(ref s) = patch.subject {
        dto.subject = s.clone();
    }
    if let Some(ref to) = patch.to_addrs {
        dto.to_addrs = to.clone();
    }
    if let Some(ref cc) = patch.cc_addrs {
        dto.cc_addrs = cc.clone();
    }
    if let Some(ref body) = patch.body_text {
        dto.body_text = body.clone();
    }
    dto.has_external_recipient = has_external;
    dto.updated_at = current_epoch_secs();

    let to_json = serde_json::to_string(&dto.to_addrs)
        .map_err(|e| AppError::Validation(format!("serialize to_addrs: {e}")))?;
    let cc_json = serde_json::to_string(&dto.cc_addrs)
        .map_err(|e| AppError::Validation(format!("serialize cc_addrs: {e}")))?;

    let rows = tx
        .execute(
            "UPDATE draft_approvals SET
                subject = ?1,
                to_addrs_json = ?2,
                cc_addrs_json = ?3,
                body_text = ?4,
                has_external_recipient = ?5,
                updated_at = ?6
             WHERE approval_id = ?7 AND status = 'pending_ceo'",
            params![
                dto.subject,
                to_json,
                cc_json,
                dto.body_text,
                i32::from(dto.has_external_recipient),
                dto.updated_at,
                approval_id
            ],
        )
        .map_err(|e| map_sqlite_err("update draft_approval", e))?;
    if rows == 0 {
        return Err(AppError::Conflict(format!(
            "draft approval {approval_id} changed concurrently"
        )));
    }

    tx.commit()
        .map_err(|e| map_sqlite_err("commit patch_draft_approval", e))?;
    Ok(dto)
}

fn exec_batch_dismiss_drafts(
    conn: &mut Connection,
    approval_ids: &[String],
    ceo_feedback_note: Option<&str>,
) -> Result<usize, AppError> {
    let now = current_epoch_secs();
    let tx = conn
        .transaction()
        .map_err(|e| map_sqlite_err("begin batch_dismiss_drafts", e))?;
    let mut dismissed = 0usize;
    {
        let mut stmt = tx
            .prepare(
                "UPDATE draft_approvals
                 SET status = 'dismissed',
                     ceo_feedback_note = COALESCE(?1, ceo_feedback_note),
                     updated_at = ?2
                 WHERE approval_id = ?3 AND status = 'pending_ceo'",
            )
            .map_err(|e| map_sqlite_err("prepare dismiss draft", e))?;
        let mut detach = tx
            .prepare(
                "UPDATE draft_uploads SET linked_approval_id = NULL WHERE linked_approval_id = ?1",
            )
            .map_err(|e| map_sqlite_err("prepare detach upload on dismiss", e))?;
        for id in approval_ids {
            let changed = stmt
                .execute(params![ceo_feedback_note, now, id])
                .map_err(|e| map_sqlite_err("dismiss draft", e))?;
            if changed > 0 {
                detach
                    .execute(params![id])
                    .map_err(|e| map_sqlite_err("detach upload on dismiss", e))?;
                dismissed += changed;
            }
        }
    }
    tx.commit()
        .map_err(|e| map_sqlite_err("commit batch_dismiss_drafts", e))?;
    Ok(dismissed)
}

fn exec_mark_draft_synced_externally(
    conn: &mut Connection,
    approval_id: &str,
) -> Result<(), AppError> {
    let now = current_epoch_secs();
    let tx = conn
        .transaction()
        .map_err(|e| map_sqlite_err("begin mark_draft_synced_externally", e))?;
    tx.execute(
        "UPDATE draft_approvals
         SET status = 'synced_externally', active_idempotency_key = NULL, updated_at = ?1
         WHERE approval_id = ?2",
        params![now, approval_id],
    )
    .map_err(|e| map_sqlite_err("mark draft synced_externally", e))?;
    tx.execute(
        "UPDATE draft_uploads SET linked_approval_id = NULL WHERE linked_approval_id = ?1",
        params![approval_id],
    )
    .map_err(|e| map_sqlite_err("detach uploads on synced_externally", e))?;
    tx.commit()
        .map_err(|e| map_sqlite_err("commit mark_draft_synced_externally", e))?;
    Ok(())
}

fn exec_acquire_send_idempotency(
    conn: &mut Connection,
    req: &IdempotencyAcquireReq,
) -> Result<(), AppError> {
    let tx = conn
        .transaction()
        .map_err(|e| map_sqlite_err("begin acquire_send_idempotency", e))?;

    // 1. Purge expired rows first so epoch >= 601s cleanly allows resending.
    tx.execute(
        "DELETE FROM send_idempotency WHERE expires_at <= ?1",
        params![req.now_epoch],
    )
    .map_err(|e| map_sqlite_err("delete expired send_idempotency", e))?;

    // 2. Check active 600s duplicate window (same key OR same account + request_sha256).
    let active_dup: Option<String> = tx
        .query_row(
            "SELECT idempotency_key FROM send_idempotency
             WHERE idempotency_key = ?1
                OR (account_id = ?2 AND request_sha256 = ?3 AND expires_at > ?4)
             LIMIT 1",
            params![
                req.idempotency_key,
                req.account_id,
                req.request_sha256,
                req.now_epoch
            ],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| map_sqlite_err("check send_idempotency window", e))?;
    if active_dup.is_some() {
        return Err(AppError::Approval(
            crate::domain::types::ApprovalError::DuplicateWindow600s,
        ));
    }

    // 3. Atomically transition draft_approvals from pending_ceo -> approved_sending.
    let updated = tx
        .execute(
            "UPDATE draft_approvals
             SET status = 'approved_sending', active_idempotency_key = ?1, updated_at = ?2
             WHERE approval_id = ?3 AND status = 'pending_ceo'",
            params![req.idempotency_key, req.now_epoch, req.approval_id],
        )
        .map_err(|e| map_sqlite_err("lock draft approved_sending", e))?;
    if updated == 0 {
        let cur_status: Option<String> = tx
            .query_row(
                "SELECT status FROM draft_approvals WHERE approval_id = ?1",
                params![req.approval_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_err("check draft status on acquire", e))?;
        return match cur_status.as_deref() {
            None => Err(AppError::Storage(StorageError::NotFound(format!(
                "draft_approval {}",
                req.approval_id
            )))),
            Some("synced_externally") => Err(AppError::Approval(
                crate::domain::types::ApprovalError::SyncedExternally,
            )),
            Some(other) => Err(AppError::Conflict(format!(
                "draft approval {} cannot transition from '{}'",
                req.approval_id, other
            ))),
        };
    }

    // 4. Insert in_flight idempotency record with 600s TTL.
    let expires_at = req.now_epoch + 600;
    tx.execute(
        "INSERT INTO send_idempotency (
            idempotency_key, account_id, approval_id, request_sha256, state, expires_at, created_at
         ) VALUES (?1, ?2, ?3, ?4, 'in_flight', ?5, ?6)",
        params![
            req.idempotency_key,
            req.account_id,
            req.approval_id,
            req.request_sha256,
            expires_at,
            req.now_epoch
        ],
    )
    .map_err(|e| map_sqlite_err("insert send_idempotency", e))?;

    tx.commit()
        .map_err(|e| map_sqlite_err("commit acquire_send_idempotency", e))?;
    Ok(())
}

fn exec_update_draft_after_remote_patch(
    conn: &mut Connection,
    approval_id: &str,
    new_gmail_draft_msg_id: &str,
    content: &DraftFinalContent,
) -> Result<(), AppError> {
    let now = current_epoch_secs();
    let to_json = serde_json::to_string(&content.to_addrs)
        .map_err(|e| AppError::Validation(format!("serialize to_addrs: {e}")))?;
    let cc_json = serde_json::to_string(&content.cc_addrs)
        .map_err(|e| AppError::Validation(format!("serialize cc_addrs: {e}")))?;
    let atts_json = serde_json::to_string(&content.attachments)
        .map_err(|e| AppError::Validation(format!("serialize attachments: {e}")))?;

    let rows = conn
        .execute(
            "UPDATE draft_approvals SET
                gmail_draft_message_id = ?1,
                subject = ?2,
                to_addrs_json = ?3,
                cc_addrs_json = ?4,
                body_text = ?5,
                body_format = ?6,
                body_html = ?7,
                draft_attachments_json = ?8,
                content_sha256 = ?9,
                has_external_recipient = ?10,
                updated_at = ?11
             WHERE approval_id = ?12",
            params![
                new_gmail_draft_msg_id,
                content.subject,
                to_json,
                cc_json,
                content.body_text,
                content.body_format.as_str(),
                content.body_html,
                atts_json,
                content.content_sha256,
                i32::from(content.has_external_recipient),
                now,
                approval_id
            ],
        )
        .map_err(|e| map_sqlite_err("update draft after remote patch", e))?;
    if rows == 0 {
        return Err(AppError::Storage(StorageError::NotFound(format!(
            "draft_approval {approval_id}"
        ))));
    }
    Ok(())
}

fn exec_abort_send_idempotency(
    conn: &mut Connection,
    approval_id: &str,
    idempotency_key: &str,
    restore_status: DraftStatus,
) -> Result<(), AppError> {
    if !matches!(
        restore_status,
        DraftStatus::PendingCeo | DraftStatus::SyncedExternally
    ) {
        return Err(AppError::Validation(format!(
            "invalid abort restore_status '{}': expected pending_ceo or synced_externally",
            restore_status.as_str()
        )));
    }
    let now = current_epoch_secs();
    let tx = conn
        .transaction()
        .map_err(|e| map_sqlite_err("begin abort_send_idempotency", e))?;

    let rows = tx
        .execute(
            "UPDATE draft_approvals
             SET status = ?1, active_idempotency_key = NULL, updated_at = ?2
             WHERE approval_id = ?3 AND active_idempotency_key = ?4",
            params![restore_status.as_str(), now, approval_id, idempotency_key],
        )
        .map_err(|e| map_sqlite_err("restore draft status on abort", e))?;
    if rows == 0 {
        let exists: Option<String> = tx
            .query_row(
                "SELECT status FROM draft_approvals WHERE approval_id = ?1",
                params![approval_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_err("check draft on abort", e))?;
        return match exists {
            None => Err(AppError::Storage(StorageError::NotFound(format!(
                "draft_approval {approval_id}"
            )))),
            Some(status) => Err(AppError::Conflict(format!(
                "draft approval {approval_id} active_idempotency_key mismatch (status={status})"
            ))),
        };
    }

    tx.execute(
        "DELETE FROM send_idempotency WHERE idempotency_key = ?1 AND state = 'in_flight'",
        params![idempotency_key],
    )
    .map_err(|e| map_sqlite_err("delete aborted in_flight idempotency", e))?;

    tx.commit()
        .map_err(|e| map_sqlite_err("commit abort_send_idempotency", e))?;
    Ok(())
}

fn exec_finalize_draft_sent(
    conn: &mut Connection,
    approval_id: &str,
    idempotency_key: &str,
    gmail_sent_msg_id: Option<&str>,
    sent_at: i64,
    final_content: &DraftFinalContent,
) -> Result<(), AppError> {
    let to_json = serde_json::to_string(&final_content.to_addrs)
        .map_err(|e| AppError::Validation(format!("serialize to_addrs: {e}")))?;
    let cc_json = serde_json::to_string(&final_content.cc_addrs)
        .map_err(|e| AppError::Validation(format!("serialize cc_addrs: {e}")))?;
    let atts_json = serde_json::to_string(&final_content.attachments)
        .map_err(|e| AppError::Validation(format!("serialize attachments: {e}")))?;

    let tx = conn
        .transaction()
        .map_err(|e| map_sqlite_err("begin finalize_draft_sent", e))?;

    let rows = tx
        .execute(
            "UPDATE draft_approvals SET
                status = 'sent',
                active_idempotency_key = NULL,
                gmail_sent_msg_id = ?1,
                subject = ?2,
                to_addrs_json = ?3,
                cc_addrs_json = ?4,
                body_text = ?5,
                body_format = ?6,
                body_html = ?7,
                draft_attachments_json = ?8,
                content_sha256 = ?9,
                has_external_recipient = ?10,
                send_policy_route = COALESCE(send_policy_route, 'ceo_web'),
                updated_at = ?11
             WHERE approval_id = ?12 AND active_idempotency_key = ?13",
            params![
                gmail_sent_msg_id,
                final_content.subject,
                to_json,
                cc_json,
                final_content.body_text,
                final_content.body_format.as_str(),
                final_content.body_html,
                atts_json,
                final_content.content_sha256,
                i32::from(final_content.has_external_recipient),
                sent_at,
                approval_id,
                idempotency_key
            ],
        )
        .map_err(|e| map_sqlite_err("finalize draft_approval sent", e))?;
    if rows == 0 {
        let exists: Option<String> = tx
            .query_row(
                "SELECT status FROM draft_approvals WHERE approval_id = ?1",
                params![approval_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_err("check draft on finalize", e))?;
        return match exists {
            None => Err(AppError::Storage(StorageError::NotFound(format!(
                "draft_approval {approval_id}"
            )))),
            Some(status) => Err(AppError::Conflict(format!(
                "draft approval {approval_id} active_idempotency_key mismatch on finalize (status={status})"
            ))),
        };
    }

    tx.execute(
        "UPDATE draft_uploads SET linked_approval_id = NULL WHERE linked_approval_id = ?1",
        params![approval_id],
    )
    .map_err(|e| map_sqlite_err("detach uploads on finalize_draft_sent", e))?;

    tx.execute(
        "UPDATE send_idempotency SET state = 'sent' WHERE idempotency_key = ?1",
        params![idempotency_key],
    )
    .map_err(|e| map_sqlite_err("mark send_idempotency sent", e))?;

    tx.commit()
        .map_err(|e| map_sqlite_err("commit finalize_draft_sent", e))?;
    Ok(())
}

fn exec_upsert_session(
    conn: &mut Connection,
    session_hash: &str,
    csrf_nonce: &str,
    tailscale_user: &str,
    expires_at: i64,
    last_seen_at: i64,
) -> Result<(), AppError> {
    conn.execute(
        "INSERT INTO auth_sessions (
            session_id_hash, csrf_nonce, tailscale_user, expires_at, created_at, last_seen_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?5)
         ON CONFLICT(session_id_hash) DO UPDATE SET
            csrf_nonce = excluded.csrf_nonce,
            tailscale_user = excluded.tailscale_user,
            expires_at = excluded.expires_at,
            last_seen_at = excluded.last_seen_at",
        params![
            session_hash,
            csrf_nonce,
            tailscale_user,
            expires_at,
            last_seen_at
        ],
    )
    .map_err(|e| map_sqlite_err("upsert auth_session", e))?;
    Ok(())
}

fn exec_touch_session(
    conn: &mut Connection,
    session_hash: &str,
    new_expires_at: i64,
    last_seen_at: i64,
) -> Result<(), AppError> {
    let rows = conn
        .execute(
            "UPDATE auth_sessions SET expires_at = ?1, last_seen_at = ?2 WHERE session_id_hash = ?3",
            params![new_expires_at, last_seen_at, session_hash],
        )
        .map_err(|e| map_sqlite_err("touch auth_session", e))?;
    if rows == 0 {
        return Err(AppError::Storage(StorageError::NotFound(format!(
            "auth_session {session_hash}"
        ))));
    }
    Ok(())
}

fn exec_revoke_session(conn: &mut Connection, session_hash: &str) -> Result<(), AppError> {
    conn.execute(
        "DELETE FROM auth_sessions WHERE session_id_hash = ?1",
        params![session_hash],
    )
    .map_err(|e| map_sqlite_err("revoke auth_session", e))?;
    Ok(())
}

fn exec_set_kill_switch(conn: &mut Connection, mode: KillSwitchMode) -> Result<(), AppError> {
    let now = current_epoch_secs();
    conn.execute(
        "INSERT INTO system_kv (key, value, expires_at, updated_at)
         VALUES ('kill_switch_mode', ?1, NULL, ?2)
         ON CONFLICT(key) DO UPDATE SET
            value = excluded.value,
            expires_at = NULL,
            updated_at = excluded.updated_at",
        params![mode.as_str(), now],
    )
    .map_err(|e| map_sqlite_err("set kill_switch_mode", e))?;
    Ok(())
}

fn exec_run_maintenance_gc(
    conn: &mut Connection,
    wal_path: &Path,
    now_epoch: i64,
) -> Result<GcStats, AppError> {
    let ops_cutoff = now_epoch - PENDING_OP_RETENTION_SECS;
    let tx = conn
        .transaction()
        .map_err(|e| map_sqlite_err("begin maintenance gc", e))?;

    let purged_idem = tx
        .execute(
            "DELETE FROM send_idempotency WHERE expires_at <= ?1",
            params![now_epoch],
        )
        .map_err(|e| map_sqlite_err("gc send_idempotency", e))?;
    let purged_sessions = tx
        .execute(
            "DELETE FROM auth_sessions WHERE expires_at <= ?1",
            params![now_epoch],
        )
        .map_err(|e| map_sqlite_err("gc auth_sessions", e))?;
    tx.execute(
        "DELETE FROM system_kv WHERE expires_at IS NOT NULL AND expires_at <= ?1",
        params![now_epoch],
    )
    .map_err(|e| map_sqlite_err("gc system_kv ttl", e))?;
    let purged_ops = tx
        .execute(
            "DELETE FROM pending_operations WHERE status = 'acked' AND updated_at <= ?1",
            params![ops_cutoff],
        )
        .map_err(|e| map_sqlite_err("gc acked pending_operations", e))?;

    tx.commit()
        .map_err(|e| map_sqlite_err("commit maintenance gc", e))?;

    let wal_bytes = std::fs::metadata(wal_path).map(|m| m.len()).unwrap_or(0);
    let checkpointed_truncate = wal_bytes > WAL_TRUNCATE_THRESHOLD_BYTES;
    let pragma = if checkpointed_truncate {
        "PRAGMA wal_checkpoint(TRUNCATE);"
    } else {
        "PRAGMA wal_checkpoint(PASSIVE);"
    };
    conn.execute_batch(pragma)
        .map_err(|e| map_sqlite_err("wal_checkpoint", e))?;

    tracing::debug!(
        purged_idem,
        purged_sessions,
        purged_ops,
        wal_bytes,
        checkpointed_truncate,
        "maintenance gc completed"
    );

    Ok(GcStats {
        purged_idem,
        purged_sessions,
        purged_ops,
        checkpointed_truncate,
    })
}

fn normalize_policy_pattern(kind: SendPolicyRuleKind, raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.contains(['\r', '\n', '\0']) {
        return Err(AppError::Validation("invalid pattern_or_slug".to_string()));
    }
    match kind {
        SendPolicyRuleKind::WhitelistEmail => {
            if !trimmed.contains('@') || trimmed.starts_with('@') || trimmed.ends_with('@') {
                return Err(AppError::Validation(format!(
                    "whitelist_email pattern must be user@domain (got '{trimmed}')"
                )));
            }
        }
        SendPolicyRuleKind::WhitelistDomain => {
            let cleaned = trimmed.strip_prefix('@').unwrap_or(&trimmed);
            if cleaned.is_empty() || cleaned.contains('@') || !cleaned.contains('.') {
                return Err(AppError::Validation(format!(
                    "whitelist_domain pattern must be valid domain (got '{trimmed}')"
                )));
            }
            return Ok(cleaned.to_string());
        }
        SendPolicyRuleKind::ScheduledProfile => {}
    }
    Ok(trimmed)
}

fn exec_create_send_policy_rule(
    conn: &mut Connection,
    req: &CreateSendPolicyRuleReq,
    created_by_ceo: &str,
    now_epoch: i64,
) -> Result<SendPolicyRuleDto, AppError> {
    let pattern = normalize_policy_pattern(req.rule_kind, &req.pattern_or_slug)?;
    let locked_to: Vec<String> = req
        .locked_to
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if req.rule_kind == SendPolicyRuleKind::ScheduledProfile && locked_to.is_empty() {
        return Err(AppError::Validation(
            "scheduled_profile rule requires non-empty locked_to recipient set".to_string(),
        ));
    }
    let max_per_hour = req.max_per_hour.unwrap_or(30).clamp(1, 200);
    let max_per_day = req.max_per_day.unwrap_or(50).clamp(1, 1000);
    let enabled = req.enabled.unwrap_or(true);
    let locked_json = serde_json::to_string(&locked_to)
        .map_err(|e| AppError::Validation(format!("serialize locked_to: {e}")))?;
    let rule_id = uuid::Uuid::new_v4().to_string();

    conn.execute(
        "INSERT INTO send_policy_rules
            (rule_id, account_id, rule_kind, pattern_or_slug, locked_to_json,
             max_per_hour, max_per_day, enabled, created_by_ceo, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
        params![
            rule_id,
            req.account_id,
            req.rule_kind.as_str(),
            pattern,
            locked_json,
            max_per_hour,
            max_per_day,
            i32::from(enabled),
            created_by_ceo,
            now_epoch,
        ],
    )
    .map_err(|e| {
        if let rusqlite::Error::SqliteFailure(err, _) = &e {
            if err.code == rusqlite::ErrorCode::ConstraintViolation {
                return AppError::Conflict(format!(
                    "duplicate send_policy_rule for account '{}' kind '{}' pattern '{}'",
                    req.account_id,
                    req.rule_kind.as_str(),
                    pattern
                ));
            }
        }
        map_sqlite_err("insert send_policy_rule", e)
    })?;

    Ok(SendPolicyRuleDto {
        rule_id,
        account_id: req.account_id.clone(),
        rule_kind: req.rule_kind,
        pattern_or_slug: pattern,
        locked_to,
        max_per_hour,
        max_per_day,
        enabled,
        created_by_ceo: created_by_ceo.to_string(),
        created_at: now_epoch,
        updated_at: now_epoch,
    })
}

type RawPolicyRuleRow = (String, String, String, String, i64, i64, i64, String, i64);

fn exec_update_send_policy_rule(
    conn: &mut Connection,
    rule_id: &str,
    req: &UpdateSendPolicyRuleReq,
    now_epoch: i64,
) -> Result<SendPolicyRuleDto, AppError> {
    let row: Option<RawPolicyRuleRow> = conn
        .query_row(
            "SELECT account_id, rule_kind, pattern_or_slug, locked_to_json,
                    max_per_hour, max_per_day, enabled, created_by_ceo, created_at
             FROM send_policy_rules WHERE rule_id = ?1",
            params![rule_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                ))
            },
        )
        .optional()
        .map_err(|e| map_sqlite_err("select send_policy_rule", e))?;
    let Some((
        account_id,
        kind_str,
        cur_pattern,
        cur_locked_json,
        cur_hour,
        cur_day,
        cur_enabled,
        created_by_ceo,
        created_at,
    )) = row
    else {
        return Err(AppError::Storage(StorageError::NotFound(format!(
            "send_policy_rule {rule_id}"
        ))));
    };

    let rule_kind = kind_str.parse::<SendPolicyRuleKind>()?;
    let pattern = match &req.pattern_or_slug {
        Some(p) => normalize_policy_pattern(rule_kind, p)?,
        None => cur_pattern,
    };
    let locked_to: Vec<String> = match &req.locked_to {
        Some(list) => list
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect(),
        None => serde_json::from_str(&cur_locked_json).unwrap_or_default(),
    };
    if rule_kind == SendPolicyRuleKind::ScheduledProfile && locked_to.is_empty() {
        return Err(AppError::Validation(
            "scheduled_profile rule requires non-empty locked_to recipient set".to_string(),
        ));
    }
    let max_per_hour = req.max_per_hour.unwrap_or(cur_hour).clamp(1, 200);
    let max_per_day = req.max_per_day.unwrap_or(cur_day).clamp(1, 1000);
    let enabled = req.enabled.unwrap_or(cur_enabled != 0);
    let locked_json = serde_json::to_string(&locked_to)
        .map_err(|e| AppError::Validation(format!("serialize locked_to: {e}")))?;

    conn.execute(
        "UPDATE send_policy_rules SET
            pattern_or_slug = ?1, locked_to_json = ?2,
            max_per_hour = ?3, max_per_day = ?4, enabled = ?5, updated_at = ?6
         WHERE rule_id = ?7",
        params![
            pattern,
            locked_json,
            max_per_hour,
            max_per_day,
            i32::from(enabled),
            now_epoch,
            rule_id,
        ],
    )
    .map_err(|e| {
        if let rusqlite::Error::SqliteFailure(err, _) = &e {
            if err.code == rusqlite::ErrorCode::ConstraintViolation {
                return AppError::Conflict("duplicate send_policy_rule pattern".to_string());
            }
        }
        map_sqlite_err("update send_policy_rule", e)
    })?;

    Ok(SendPolicyRuleDto {
        rule_id: rule_id.to_string(),
        account_id,
        rule_kind,
        pattern_or_slug: pattern,
        locked_to,
        max_per_hour,
        max_per_day,
        enabled,
        created_by_ceo,
        created_at,
        updated_at: now_epoch,
    })
}

fn exec_delete_send_policy_rule(conn: &mut Connection, rule_id: &str) -> Result<bool, AppError> {
    let deleted = conn
        .execute(
            "DELETE FROM send_policy_rules WHERE rule_id = ?1",
            params![rule_id],
        )
        .map_err(|e| map_sqlite_err("delete send_policy_rule", e))?;
    if deleted == 0 {
        return Err(AppError::Storage(StorageError::NotFound(format!(
            "send_policy_rule {rule_id}"
        ))));
    }
    Ok(true)
}

fn exec_set_chat_confirm_enabled(
    conn: &mut Connection,
    enabled: bool,
    now_epoch: i64,
) -> Result<(), AppError> {
    conn.execute(
        "INSERT INTO system_kv (key, value, expires_at, updated_at)
         VALUES ('send_policy:chat_confirm_enabled', ?1, NULL, ?2)
         ON CONFLICT(key) DO UPDATE SET
            value = excluded.value,
            expires_at = NULL,
            updated_at = excluded.updated_at",
        params![if enabled { "true" } else { "false" }, now_epoch],
    )
    .map_err(|e| map_sqlite_err("set chat_confirm_enabled", e))?;
    Ok(())
}

fn exec_insert_policy_audit_attempt(
    conn: &mut Connection,
    attempt: &NewPolicyAuditAttempt,
) -> Result<i64, AppError> {
    let rec_json = serde_json::to_string(&attempt.recipients)
        .map_err(|e| AppError::Validation(format!("serialize recipients: {e}")))?;
    conn.execute(
        "INSERT INTO send_policy_audit_log
            (approval_id, account_id, policy_route, rule_id, cycle_key,
             content_sha256, execution_context, recipients_json, gmail_sent_msg_id,
             status, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, ?10)",
        params![
            attempt.approval_id,
            attempt.account_id,
            attempt.policy_route.as_str(),
            attempt.rule_id,
            attempt.cycle_key,
            attempt.content_sha256,
            attempt.execution_context.as_str(),
            rec_json,
            attempt.status.as_str(),
            attempt.created_at,
        ],
    )
    .map_err(|e| {
        if let rusqlite::Error::SqliteFailure(err, _) = &e {
            if err.code == rusqlite::ErrorCode::ConstraintViolation {
                return AppError::Conflict(
                    "duplicate policy cycle execution (in_flight/sent/uncertain already exists)"
                        .to_string(),
                );
            }
        }
        map_sqlite_err("insert send_policy_audit_log", e)
    })?;
    Ok(conn.last_insert_rowid())
}

fn exec_finalize_policy_audit_status(
    conn: &mut Connection,
    audit_id: i64,
    approval_id: &str,
    status: PolicyAuditStatus,
    gmail_sent_msg_id: Option<&str>,
    draft_route: Option<SendPolicyRoute>,
) -> Result<(), AppError> {
    let tx = conn
        .transaction()
        .map_err(|e| map_sqlite_err("begin finalize_policy_audit", e))?;
    tx.execute(
        "UPDATE send_policy_audit_log
         SET status = ?1, gmail_sent_msg_id = COALESCE(?2, gmail_sent_msg_id)
         WHERE audit_id = ?3",
        params![status.as_str(), gmail_sent_msg_id, audit_id],
    )
    .map_err(|e| map_sqlite_err("update send_policy_audit_log", e))?;
    if let Some(route) = draft_route {
        tx.execute(
            "UPDATE draft_approvals SET send_policy_route = ?1 WHERE approval_id = ?2",
            params![route.as_str(), approval_id],
        )
        .map_err(|e| map_sqlite_err("set draft send_policy_route", e))?;
    }
    tx.commit()
        .map_err(|e| map_sqlite_err("commit finalize_policy_audit", e))?;
    Ok(())
}
