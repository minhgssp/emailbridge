use crate::domain::mime_text::{canonical_send_request_sha256_rich, extract_email_addr};
use crate::domain::normalize;
use crate::domain::types::{
    AccountSummaryDto, AgentActionLogDto, AiPriority, AppError, AttachmentMetaDto, CeoReviewStatus,
    DraftApprovalDto, DraftAttachmentRef, DraftBodyFormat, DraftKind, DraftStatus,
    DraftUploadDto, FeedbackItemDto, FieldKey, HealthDetailRes, KillSwitchMode, LabelDto,
    LabelType, LocalStorageStatsDto, MessageTextDto, OAuthMode, PagedThreadsRes, PendingOpKind,
    PendingOperation, PolicyAuditStatus, PolicyExecutionContext, ProposedAction,
    ReconcileCheckpoint, ReplyTargetDto, SendPolicyAuditDto, SendPolicyRoute, SendPolicyRuleDto,
    SendPolicyRuleKind, SenderClassification, SenderProfileDto, StorageError, StuckApprovalRecord,
    SyncStatus, ThreadDetailRes, ThreadListQuery, ThreadSummaryDto, TopSenderStatDto,
    TriageCategory, VaultStatsRes, VaultTotalsDto,
};
use r2d2::{Pool, PooledConnection};
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, params_from_iter, OpenFlags, OptionalExtension};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

pub const READER_POOL_SIZE: u32 = 8;

const THREAD_SUMMARY_COLS: &str = "
    t.thread_pk, t.account_id, a.email, t.gmail_thread_id, t.subject, t.snippet,
    t.last_message_at, t.message_count, t.is_unread, t.is_starred, t.is_trashed,
    t.ai_priority, t.proposed_action, t.ai_triage_note,
    t.triage_category, t.ai_summary, t.ai_rationale, t.ai_confidence, t.action_due_at,
    t.ai_triaged_msg_at, t.last_sender_email, t.last_sender_domain, t.ceo_review_status,
    t.ceo_feedback_note, t.total_size_bytes";

const DRAFT_SELECT_COLS: &str = "
    approval_id, account_id, thread_pk, gmail_draft_id, gmail_draft_message_id,
    subject, to_addrs_json, cc_addrs_json, body_text,
    body_format, body_html, draft_attachments_json, draft_kind, source_message_pk,
    content_sha256, ceo_feedback_note,
    has_external_recipient, status, created_by, gmail_sent_msg_id, updated_at,
    send_policy_route";

#[derive(Debug, Clone)]
pub struct AttachmentDownloadMeta {
    pub attachment_id: i64,
    pub message_pk: i64,
    pub account_id: String,
    pub gmail_msg_id: String,
    pub gmail_att_id: String,
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: i64,
}

#[derive(Debug, Clone)]
pub struct MessageReplyMeta {
    pub message_pk: i64,
    pub thread_pk: i64,
    pub account_id: String,
    pub gmail_thread_id: String,
    pub subject: String,
    pub rfc_message_id: Option<String>,
    pub from_addr: String,
    pub reply_to_addr: Option<String>,
    pub to_addrs: Vec<String>,
    pub cc_addrs: Vec<String>,
}

/// `(account_id, sync_status, backoff_until, remote_profile_updated_at)` tuple for stats refresh filtering.
pub type RefreshAccountCandidate = (String, SyncStatus, Option<i64>, Option<i64>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSessionRecord {
    pub session_id_hash: String,
    pub csrf_nonce: String,
    pub tailscale_user: String,
    pub expires_at: i64,
    pub last_seen_at: i64,
}

/// Read-only connection pool (`r2d2_sqlite`, size `8`, `query_only = ON`) for `L2`/`L3` queries.
#[derive(Clone)]
pub struct StorageReader {
    pool: Pool<SqliteConnectionManager>,
    db_path: PathBuf,
}

impl StorageReader {
    /// Opens an 8-connection read-only SQLite pool (`busy_timeout = 5000`, `query_only = ON`).
    pub fn new(db_path: &Path) -> Result<Self, AppError> {
        let manager = SqliteConnectionManager::file(db_path)
            .with_flags(OpenFlags::SQLITE_OPEN_READ_ONLY)
            .with_init(|conn| {
                conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA query_only = ON;")
            });
        let pool = Pool::builder()
            .max_size(READER_POOL_SIZE)
            .build(manager)
            .map_err(|e| {
                AppError::Storage(StorageError::Sqlite(format!(
                    "build reader pool {}: {e}",
                    db_path.display()
                )))
            })?;
        Ok(Self {
            pool,
            db_path: db_path.to_path_buf(),
        })
    }

    fn conn(&self) -> Result<PooledConnection<SqliteConnectionManager>, AppError> {
        self.pool
            .get()
            .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("checkout reader: {e}"))))
    }

    pub fn get_kill_switch(&self) -> Result<KillSwitchMode, AppError> {
        let conn = self.conn()?;
        let val: Option<String> = conn
            .query_row(
                "SELECT value FROM system_kv WHERE key = 'kill_switch_mode'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_err("read kill_switch_mode", e))?;
        match val {
            Some(s) => s.parse::<KillSwitchMode>(),
            None => Ok(KillSwitchMode::Normal),
        }
    }

    pub fn health_snapshot(
        &self,
        now_epoch: i64,
        last_backup_age_secs: Option<i64>,
    ) -> Result<HealthDetailRes, AppError> {
        let conn = self.conn()?;
        let ks_val: Option<String> = conn
            .query_row(
                "SELECT value FROM system_kv WHERE key = 'kill_switch_mode'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_err("health kill_switch", e))?;
        let kill_switch_mode = match ks_val {
            Some(s) => s.parse::<KillSwitchMode>()?,
            None => KillSwitchMode::Normal,
        };

        let mut accounts_total = 0usize;
        let mut needs_reauth_accounts = Vec::new();
        let mut min_sync_at: Option<i64> = None;

        {
            let mut stmt = conn
                .prepare("SELECT email, sync_status, last_sync_at FROM accounts ORDER BY created_at ASC")
                .map_err(|e| map_err("health accounts stmt", e))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<i64>>(2)?,
                    ))
                })
                .map_err(|e| map_err("health accounts query", e))?;
            for row in rows {
                let (email, status_str, last_sync_at) =
                    row.map_err(|e| map_err("health account row", e))?;
                accounts_total += 1;
                if status_str == "needs_reauth" {
                    needs_reauth_accounts.push(email);
                }
                if status_str != "paused" {
                    if let Some(ts) = last_sync_at {
                        min_sync_at = Some(match min_sync_at {
                            Some(cur) => cur.min(ts),
                            None => ts,
                        });
                    }
                }
            }
        }

        let oldest_sync_age_secs = min_sync_at.map(|ts| (now_epoch - ts).max(0));

        let pending_ops_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pending_operations WHERE status IN ('pending', 'in_flight')",
                [],
                |r| r.get(0),
            )
            .map_err(|e| map_err("health pending ops", e))?;

        Ok(HealthDetailRes {
            status: "ok".to_string(),
            kill_switch_mode,
            accounts_total,
            needs_reauth_accounts,
            oldest_sync_age_secs,
            last_backup_age_secs,
            pending_ops_count: pending_ops_count.max(0) as usize,
        })
    }

    /// Returns lightweight account rows without scanning `threads`/`messages` tables.
    pub fn list_accounts_basic(&self) -> Result<Vec<AccountSummaryDto>, AppError> {
        let conn = self.conn()?;
        let rows = query_account_rows(&conn)?;
        let mut out = Vec::with_capacity(rows.len());
        for (
            account_id,
            email,
            oauth_str,
            status_str,
            last_sync_at,
            last_error_code,
            remote_messages_total,
            remote_threads_total,
            remote_profile_updated_at,
            has_reconcile_checkpoint,
        ) in rows
        {
            out.push(AccountSummaryDto {
                account_id,
                email,
                oauth_mode: oauth_str.parse::<OAuthMode>()?,
                sync_status: status_str.parse::<SyncStatus>()?,
                last_sync_at,
                last_error_code,
                synced_messages_count: 0,
                synced_threads_count: 0,
                unread_threads_count: 0,
                synced_raw_size_bytes: 0,
                synced_text_size_bytes: 0,
                remote_messages_total,
                remote_threads_total,
                remote_profile_updated_at,
                has_reconcile_checkpoint,
            });
        }
        Ok(out)
    }

    /// Lists account IDs and cooldown/status fields needed by `POST /api/v1/ops/stats/refresh`.
    pub fn list_accounts_refresh_candidates(
        &self,
    ) -> Result<Vec<RefreshAccountCandidate>, AppError> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT account_id, sync_status, backoff_until, remote_profile_updated_at
                 FROM accounts ORDER BY created_at ASC, account_id ASC",
            )
            .map_err(|e| map_err("prepare refresh candidates", e))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                ))
            })
            .map_err(|e| map_err("query refresh candidates", e))?;
        let mut out = Vec::new();
        for row in rows {
            let (acc_id, status_str, backoff_until, updated_at) =
                row.map_err(|e| map_err("read refresh candidate", e))?;
            out.push((
                acc_id,
                status_str.parse::<SyncStatus>()?,
                backoff_until,
                updated_at,
            ));
        }
        Ok(out)
    }

    pub fn list_accounts(&self) -> Result<Vec<AccountSummaryDto>, AppError> {
        let conn = self.conn()?;
        let thread_counts = query_thread_counts_by_account(&conn)?;
        let msg_counts = query_msg_stats_by_account(&conn)?;
        let rows = query_account_rows(&conn)?;

        let mut out = Vec::with_capacity(rows.len());
        for (
            account_id,
            email,
            oauth_str,
            status_str,
            last_sync_at,
            last_error_code,
            remote_messages_total,
            remote_threads_total,
            remote_profile_updated_at,
            has_reconcile_checkpoint,
        ) in rows
        {
            let (synced_threads_count, unread_threads_count) =
                thread_counts.get(&account_id).copied().unwrap_or((0, 0));
            let (synced_messages_count, synced_raw_size_bytes, synced_text_size_bytes) =
                msg_counts.get(&account_id).copied().unwrap_or((0, 0, 0));
            out.push(AccountSummaryDto {
                account_id,
                email,
                oauth_mode: oauth_str.parse::<OAuthMode>()?,
                sync_status: status_str.parse::<SyncStatus>()?,
                last_sync_at,
                last_error_code,
                synced_messages_count: synced_messages_count.max(0),
                synced_threads_count: synced_threads_count.max(0),
                unread_threads_count: unread_threads_count.max(0),
                synced_raw_size_bytes: synced_raw_size_bytes.max(0),
                synced_text_size_bytes: synced_text_size_bytes.max(0),
                remote_messages_total,
                remote_threads_total,
                remote_profile_updated_at,
                has_reconcile_checkpoint,
            });
        }
        Ok(out)
    }

    /// Computes per-account sync progress, vault totals, and local SQLite disk footprint.
    pub fn vault_stats(&self) -> Result<VaultStatsRes, AppError> {
        let accounts = self.list_accounts()?;
        let mut totals = VaultTotalsDto::default();
        let mut remote_msgs_sum = 0i64;
        let mut remote_threads_sum = 0i64;
        let mut has_remote_msgs = false;
        let mut has_remote_threads = false;

        for acc in &accounts {
            totals.synced_messages_count += acc.synced_messages_count;
            totals.synced_threads_count += acc.synced_threads_count;
            totals.unread_threads_count += acc.unread_threads_count;
            totals.synced_raw_size_bytes += acc.synced_raw_size_bytes;
            totals.synced_text_size_bytes += acc.synced_text_size_bytes;
            if let Some(rm) = acc.remote_messages_total {
                has_remote_msgs = true;
                remote_msgs_sum += rm;
            }
            if let Some(rt) = acc.remote_threads_total {
                has_remote_threads = true;
                remote_threads_sum += rt;
            }
            if acc.remote_messages_total.is_some() || acc.remote_threads_total.is_some() {
                totals.remote_accounts_known += 1;
            }
        }
        if has_remote_msgs {
            totals.remote_messages_total = Some(remote_msgs_sum);
        }
        if has_remote_threads {
            totals.remote_threads_total = Some(remote_threads_sum);
        }

        let conn = self.conn()?;
        let (trash_cnt, trash_raw_bytes): (i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(total_size_bytes), 0)
                 FROM threads
                 WHERE proposed_action = 'trash'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| map_err("vault_stats trash", e))?;
        totals.trash_proposed_threads = trash_cnt.max(0);
        totals.trash_proposed_raw_size_bytes = trash_raw_bytes.max(0);

        let know_cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM threads
                 WHERE triage_category = 'knowledge'
                    OR (triage_category IS NULL AND (ai_triage_note LIKE '[Tri thức%' OR ai_triage_note LIKE '[Knowledge%'))",
                [],
                |r| r.get(0),
            )
            .map_err(|e| map_err("vault_stats knowledge", e))?;
        totals.knowledge_labeled_threads = know_cnt.max(0);

        let storage = measure_local_storage(&self.db_path, &conn);
        Ok(VaultStatsRes {
            accounts,
            totals,
            storage,
        })
    }

    /// Queries paginated threads across `"all"` or a single account with FTS5/trigram search and
    /// composite `(last_message_at, thread_pk)` cursor pagination.
    pub fn list_threads(&self, query: &ThreadListQuery) -> Result<PagedThreadsRes, AppError> {
        let conn = self.conn()?;
        let limit = query.limit.unwrap_or(50).clamp(1, 200);

        let mut where_clauses: Vec<String> = Vec::new();
        let mut base_params: Vec<SqlValue> = Vec::new();

        if let Some(ref acc) = query.account_id {
            let trimmed = acc.trim();
            if !trimmed.is_empty() && trimmed != "all" {
                where_clauses.push("t.account_id = ?".to_string());
                base_params.push(SqlValue::Text(trimmed.to_string()));
            }
        }

        if let Some(ref lbl) = query.label {
            let trimmed = lbl.trim();
            if !trimmed.is_empty() {
                where_clauses.push(
                    "EXISTS (SELECT 1 FROM thread_labels tl WHERE tl.thread_pk = t.thread_pk AND tl.gmail_label_id = ?)"
                        .to_string(),
                );
                base_params.push(SqlValue::Text(trimmed.to_string()));
            }
        }

        if let Some(prio) = query.ai_priority {
            where_clauses.push("t.ai_priority = ?".to_string());
            base_params.push(SqlValue::Text(prio.as_str().to_string()));
        }

        if let Some(pa) = query.proposed_action {
            where_clauses.push("t.proposed_action = ?".to_string());
            base_params.push(SqlValue::Text(pa.as_str().to_string()));
        }

        if let Some(since) = query.since {
            where_clauses.push("t.last_message_at >= ?".to_string());
            base_params.push(SqlValue::Integer(since));
        }

        if let Some(prefix) = query
            .note_prefix
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let escaped = escape_like_prefix(prefix);
            where_clauses.push("t.ai_triage_note LIKE ? ESCAPE '\\'".to_string());
            base_params.push(SqlValue::Text(format!("{escaped}%")));
        }

        if let Some(needs_triage) = query.needs_triage {
            if needs_triage {
                where_clauses.push(
                    "(t.ai_triaged_msg_at IS NULL OR t.last_message_at > t.ai_triaged_msg_at)"
                        .to_string(),
                );
            } else {
                where_clauses.push(
                    "(t.ai_triaged_msg_at IS NOT NULL AND t.last_message_at <= t.ai_triaged_msg_at)"
                        .to_string(),
                );
            }
        }

        if let Some(cat) = query.triage_category {
            where_clauses.push("t.triage_category = ?".to_string());
            base_params.push(SqlValue::Text(cat.as_str().to_string()));
        }

        if let Some(domain) = query
            .sender_domain
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            where_clauses.push("t.last_sender_domain = ?".to_string());
            base_params.push(SqlValue::Text(domain.to_ascii_lowercase()));
        }

        if let Some(rev) = query.ceo_review_status {
            where_clauses.push("t.ceo_review_status = ?".to_string());
            base_params.push(SqlValue::Text(rev.as_str().to_string()));
        }

        if let Some(due_before) = query.due_before {
            where_clauses.push("t.action_due_at IS NOT NULL AND t.action_due_at <= ?".to_string());
            base_params.push(SqlValue::Integer(due_before));
        }

        if let Some(ref raw_q) = query.q {
            let trimmed = raw_q.trim();
            if !trimmed.is_empty() {
                let folded = normalize::vn_fold(trimmed);
                let fts_clean = normalize::escape_fts5_query(&folded);
                let tri_clean = normalize::escape_fts5_query(trimmed);

                let fts_tokens: Vec<String> = fts_clean
                    .split_whitespace()
                    .map(|tok| format!("\"{tok}\""))
                    .collect();
                if fts_tokens.is_empty() {
                    return Ok(PagedThreadsRes {
                        items: Vec::new(),
                        next_cursor: None,
                        total_approx: 0,
                        total_size_bytes: 0,
                    });
                }
                let fts_match = fts_tokens.join(" ");

                let raw_tri_tokens: Vec<&str> = tri_clean.split_whitespace().collect();
                let all_ge_3 =
                    !raw_tri_tokens.is_empty() && raw_tri_tokens.iter().all(|t| t.chars().count() >= 3);

                if all_ge_3 {
                    let tri_match = raw_tri_tokens
                        .iter()
                        .map(|tok| format!("\"{tok}\""))
                        .collect::<Vec<_>>()
                        .join(" ");
                    where_clauses.push(
                        "t.thread_pk IN (
                            SELECT m.thread_pk FROM messages m
                            JOIN messages_fts f ON m.message_pk = f.rowid
                            WHERE m.deleted_remotely_at IS NULL AND messages_fts MATCH ?
                            UNION
                            SELECT m.thread_pk FROM messages m
                            JOIN messages_trigram_fts tg ON m.message_pk = tg.rowid
                            WHERE m.deleted_remotely_at IS NULL AND messages_trigram_fts MATCH ?
                        )"
                        .to_string(),
                    );
                    base_params.push(SqlValue::Text(fts_match));
                    base_params.push(SqlValue::Text(tri_match));
                } else {
                    where_clauses.push(
                        "t.thread_pk IN (
                            SELECT m.thread_pk FROM messages m
                            JOIN messages_fts f ON m.message_pk = f.rowid
                            WHERE m.deleted_remotely_at IS NULL AND messages_fts MATCH ?
                        )"
                        .to_string(),
                    );
                    base_params.push(SqlValue::Text(fts_match));
                }
            }
        }

        let base_where = if where_clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", where_clauses.join(" AND "))
        };

        let count_sql = format!(
            "SELECT COUNT(*), COALESCE(SUM(t.total_size_bytes), 0)
             FROM threads t
             JOIN accounts a ON a.account_id = t.account_id
             {base_where}"
        );
        let (total_approx, total_size_bytes): (i64, i64) = conn
            .query_row(&count_sql, params_from_iter(base_params.iter()), |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .map_err(|e| map_err("count threads", e))?;

        let mut page_clauses = where_clauses;
        let mut page_params = base_params;

        if let Some(ref cursor_str) = query.cursor {
            let trimmed = cursor_str.trim();
            if !trimmed.is_empty() {
                let (cur_ts, cur_pk) = parse_thread_cursor(trimmed)?;
                page_clauses.push(
                    "(t.last_message_at < ? OR (t.last_message_at = ? AND t.thread_pk < ?))"
                        .to_string(),
                );
                page_params.push(SqlValue::Integer(cur_ts));
                page_params.push(SqlValue::Integer(cur_ts));
                page_params.push(SqlValue::Integer(cur_pk));
            }
        }

        let page_where = if page_clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", page_clauses.join(" AND "))
        };

        let fetch_limit = (limit + 1) as i64;
        page_params.push(SqlValue::Integer(fetch_limit));

        let select_sql = format!(
            "SELECT {THREAD_SUMMARY_COLS}
             FROM threads t
             JOIN accounts a ON a.account_id = t.account_id
             {page_where}
             ORDER BY t.last_message_at DESC, t.thread_pk DESC
             LIMIT ?"
        );

        let mut items = {
            let mut stmt = conn
                .prepare(&select_sql)
                .map_err(|e| map_err("prepare list_threads", e))?;
            let rows = stmt
                .query_map(params_from_iter(page_params.iter()), map_thread_summary_row)
                .map_err(|e| map_err("query list_threads", e))?;
            let mut buf = Vec::with_capacity(limit + 1);
            for row in rows {
                let raw = row.map_err(|e| map_err("read thread summary row", e))?;
                buf.push(raw.into_dto()?);
            }
            buf
        };

        let has_more = items.len() > limit;
        if has_more {
            items.truncate(limit);
        }

        if !items.is_empty() {
            let pks: Vec<i64> = items.iter().map(|t| t.thread_pk).collect();
            let mut label_map = load_labels_for_threads(&conn, &pks)?;
            for item in &mut items {
                if let Some(lbls) = label_map.remove(&item.thread_pk) {
                    item.labels = lbls;
                }
            }
        }

        let next_cursor = if has_more {
            items
                .last()
                .map(|last| format!("{}:{}", last.last_message_at, last.thread_pk))
        } else {
            None
        };

        Ok(PagedThreadsRes {
            items,
            next_cursor,
            total_approx: total_approx.max(0) as usize,
            total_size_bytes: total_size_bytes.max(0),
        })
    }

    pub fn get_thread_detail(&self, thread_pk: i64) -> Result<ThreadDetailRes, AppError> {
        let conn = self.conn()?;
        let sql = format!(
            "SELECT {THREAD_SUMMARY_COLS}
             FROM threads t
             JOIN accounts a ON a.account_id = t.account_id
             WHERE t.thread_pk = ?1"
        );
        let thread_raw: Option<RawThreadRow> = conn
            .query_row(&sql, params![thread_pk], map_thread_summary_row)
            .optional()
            .map_err(|e| map_err("query thread detail", e))?;

        let Some(raw) = thread_raw else {
            return Err(AppError::Storage(StorageError::NotFound(format!(
                "thread {thread_pk}"
            ))));
        };
        let mut thread = raw.into_dto()?;
        let mut label_map = load_labels_for_threads(&conn, &[thread_pk])?;
        if let Some(lbls) = label_map.remove(&thread_pk) {
            thread.labels = lbls;
        }

        let mut messages = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT message_pk, gmail_msg_id, subject, from_addr, reply_to_addr,
                            to_addrs_json, cc_addrs_json, sent_at, latest_text, quoted_text
                     FROM messages
                     WHERE thread_pk = ?1 AND deleted_remotely_at IS NULL
                     ORDER BY sent_at ASC, message_pk ASC",
                )
                .map_err(|e| map_err("prepare thread messages", e))?;
            let rows = stmt
                .query_map(params![thread_pk], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                    ))
                })
                .map_err(|e| map_err("query thread messages", e))?;

            for row in rows {
                let (
                    message_pk,
                    gmail_msg_id,
                    subject,
                    from_addr,
                    reply_to_addr,
                    to_json,
                    cc_json,
                    sent_at,
                    latest_text,
                    quoted_raw,
                ) = row.map_err(|e| map_err("read message row", e))?;
                let to_addrs: Vec<String> = serde_json::from_str(&to_json)
                    .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("parse to_addrs: {e}"))))?;
                let cc_addrs: Vec<String> = serde_json::from_str(&cc_json)
                    .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("parse cc_addrs: {e}"))))?;
                let quoted_text = if quoted_raw.is_empty() {
                    None
                } else {
                    Some(quoted_raw)
                };
                messages.push(MessageTextDto {
                    message_pk,
                    gmail_msg_id,
                    subject,
                    from_addr,
                    reply_to_addr,
                    to_addrs,
                    cc_addrs,
                    sent_at,
                    latest_text,
                    quoted_text,
                });
            }
        }

        let mut attachments = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT a.attachment_id, a.message_pk, a.filename, a.mime_type, a.size_bytes, a.is_inline
                     FROM attachments a
                     JOIN messages m ON m.message_pk = a.message_pk
                     WHERE m.thread_pk = ?1 AND m.deleted_remotely_at IS NULL
                     ORDER BY a.attachment_id ASC",
                )
                .map_err(|e| map_err("prepare thread attachments", e))?;
            let rows = stmt
                .query_map(params![thread_pk], |r| {
                    Ok(AttachmentMetaDto {
                        attachment_id: r.get(0)?,
                        message_pk: r.get(1)?,
                        filename: r.get(2)?,
                        mime_type: r.get(3)?,
                        size_bytes: r.get(4)?,
                        is_inline: r.get::<_, i64>(5)? != 0,
                    })
                })
                .map_err(|e| map_err("query thread attachments", e))?;
            for row in rows {
                attachments.push(row.map_err(|e| map_err("read attachment row", e))?);
            }
        }

        Ok(ThreadDetailRes {
            thread,
            messages,
            attachments,
        })
    }

    pub fn list_drafts(
        &self,
        status: Option<DraftStatus>,
        account_id: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<DraftApprovalDto>, AppError> {
        let conn = self.conn()?;
        let limit = limit.unwrap_or(50).clamp(1, 200);
        let mut clauses: Vec<&'static str> = Vec::new();
        let mut sql_params: Vec<SqlValue> = Vec::new();

        if let Some(st) = status {
            clauses.push("status = ?");
            sql_params.push(SqlValue::Text(st.as_str().to_string()));
        }
        if let Some(acc) = account_id {
            let trimmed = acc.trim();
            if !trimmed.is_empty() && trimmed != "all" {
                clauses.push("account_id = ?");
                sql_params.push(SqlValue::Text(trimmed.to_string()));
            }
        }

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        sql_params.push(SqlValue::Integer(limit as i64));

        let sql = format!(
            "SELECT {DRAFT_SELECT_COLS}
             FROM draft_approvals
             {where_sql}
             ORDER BY updated_at DESC, approval_id ASC
             LIMIT ?"
        );

        let mut stmt = conn.prepare(&sql).map_err(|e| map_err("prepare list_drafts", e))?;
        let rows = stmt
            .query_map(params_from_iter(sql_params.iter()), map_draft_row)
            .map_err(|e| map_err("query list_drafts", e))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| map_err("read draft row", e))?.into_dto()?);
        }
        Ok(out)
    }

    pub fn verify_session(
        &self,
        session_hash: &str,
        now_epoch: i64,
    ) -> Result<Option<AuthSessionRecord>, AppError> {
        let conn = self.conn()?;
        let row: Option<AuthSessionRecord> = conn
            .query_row(
                "SELECT session_id_hash, csrf_nonce, tailscale_user, expires_at, last_seen_at
                 FROM auth_sessions
                 WHERE session_id_hash = ?1 AND expires_at > ?2",
                params![session_hash, now_epoch],
                |r| {
                    Ok(AuthSessionRecord {
                        session_id_hash: r.get(0)?,
                        csrf_nonce: r.get(1)?,
                        tailscale_user: r.get(2)?,
                        expires_at: r.get(3)?,
                        last_seen_at: r.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(|e| map_err("verify_session", e))?;
        Ok(row)
    }

    // -----------------------------------------------------------------------
    // L2 Sync / Approval / Policy Queries
    // -----------------------------------------------------------------------

    pub fn get_draft_approval(&self, approval_id: &str) -> Result<DraftApprovalDto, AppError> {
        let conn = self.conn()?;
        let sql = format!(
            "SELECT {DRAFT_SELECT_COLS} FROM draft_approvals WHERE approval_id = ?1"
        );
        let row: Option<RawDraftRow> = conn
            .query_row(&sql, params![approval_id], map_draft_row)
            .optional()
            .map_err(|e| map_err("get_draft_approval", e))?;
        match row {
            Some(raw) => raw.into_dto(),
            None => Err(AppError::Storage(StorageError::NotFound(format!(
                "draft_approval {approval_id}"
            )))),
        }
    }

    pub fn list_pending_ops(
        &self,
        account_id: &str,
        now_epoch: i64,
        limit: usize,
    ) -> Result<Vec<PendingOperation>, AppError> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT po.op_id, po.account_id, po.thread_pk, t.gmail_thread_id,
                        po.field_key, po.op_kind, po.payload_json, po.attempts
                 FROM pending_operations po
                 JOIN threads t ON t.thread_pk = po.thread_pk
                 WHERE po.account_id = ?1
                   AND po.status = 'pending'
                   AND po.next_retry_at <= ?2
                 ORDER BY po.op_id ASC
                 LIMIT ?3",
            )
            .map_err(|e| map_err("prepare list_pending_ops", e))?;

        let rows = stmt
            .query_map(params![account_id, now_epoch, limit.max(1) as i64], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, u32>(7)?,
                ))
            })
            .map_err(|e| map_err("query list_pending_ops", e))?;

        let mut out = Vec::new();
        for row in rows {
            let (
                op_id,
                account_id,
                thread_pk,
                gmail_thread_id,
                field_key_str,
                op_kind_str,
                payload_json,
                attempts,
            ) = row.map_err(|e| map_err("read pending op row", e))?;
            let field_key = field_key_str.parse::<FieldKey>()?;
            let op_kind = op_kind_str.parse::<PendingOpKind>()?;
            let payload: serde_json::Value = serde_json::from_str(&payload_json).map_err(|e| {
                AppError::Storage(StorageError::Sqlite(format!("parse payload_json: {e}")))
            })?;
            let gmail_label_id = payload
                .get("gmail_label_id")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            out.push(PendingOperation {
                op_id,
                account_id,
                thread_pk,
                gmail_thread_id,
                field_key,
                op_kind,
                gmail_label_id,
                attempts,
            });
        }
        Ok(out)
    }

    pub fn list_stuck_approvals(
        &self,
        cutoff_epoch: Option<i64>,
    ) -> Result<Vec<StuckApprovalRecord>, AppError> {
        let conn = self.conn()?;
        let sql = if cutoff_epoch.is_some() {
            "SELECT da.approval_id, da.account_id, da.thread_pk, da.gmail_draft_id,
                    da.gmail_draft_message_id, COALESCE(da.active_idempotency_key, ''),
                    da.subject, da.to_addrs_json, da.cc_addrs_json, da.body_text,
                    da.body_format, da.body_html, da.draft_attachments_json,
                    da.updated_at, si.request_sha256
             FROM draft_approvals da
             LEFT JOIN send_idempotency si ON si.idempotency_key = da.active_idempotency_key
             WHERE da.status = 'approved_sending' AND da.updated_at <= ?1
             ORDER BY da.updated_at ASC"
        } else {
            "SELECT da.approval_id, da.account_id, da.thread_pk, da.gmail_draft_id,
                    da.gmail_draft_message_id, COALESCE(da.active_idempotency_key, ''),
                    da.subject, da.to_addrs_json, da.cc_addrs_json, da.body_text,
                    da.body_format, da.body_html, da.draft_attachments_json,
                    da.updated_at, si.request_sha256
             FROM draft_approvals da
             LEFT JOIN send_idempotency si ON si.idempotency_key = da.active_idempotency_key
             WHERE da.status = 'approved_sending'
             ORDER BY da.updated_at ASC"
        };

        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| map_err("prepare list_stuck_approvals", e))?;

        let map_fn = |r: &rusqlite::Row<'_>| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<i64>>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, String>(9)?,
                r.get::<_, String>(10)?,
                r.get::<_, Option<String>>(11)?,
                r.get::<_, String>(12)?,
                r.get::<_, i64>(13)?,
                r.get::<_, Option<String>>(14)?,
            ))
        };

        let rows = if let Some(cutoff) = cutoff_epoch {
            stmt.query_map(params![cutoff], map_fn)
        } else {
            stmt.query_map([], map_fn)
        }
        .map_err(|e| map_err("query list_stuck_approvals", e))?;

        let mut out = Vec::new();
        for row in rows {
            let (
                approval_id,
                account_id,
                thread_pk,
                gmail_draft_id,
                gmail_draft_message_id,
                active_idempotency_key,
                subject,
                to_json,
                cc_json,
                body_text,
                body_format_str,
                body_html,
                atts_json,
                updated_at,
                stored_sha,
            ) = row.map_err(|e| map_err("read stuck approval row", e))?;

            let expected_request_sha256 = match stored_sha {
                Some(h) if !h.is_empty() => h,
                _ => {
                    let to_addrs: Vec<String> = serde_json::from_str(&to_json).unwrap_or_default();
                    let cc_addrs: Vec<String> = serde_json::from_str(&cc_json).unwrap_or_default();
                    let body_format = body_format_str
                        .parse::<DraftBodyFormat>()
                        .unwrap_or(DraftBodyFormat::Plain);
                    let atts: Vec<DraftAttachmentRef> =
                        serde_json::from_str(&atts_json).unwrap_or_default();
                    let att_shas: Vec<String> = atts.into_iter().map(|a| a.sha256).collect();
                    canonical_send_request_sha256_rich(
                        &account_id,
                        thread_pk,
                        &subject,
                        &to_addrs,
                        &cc_addrs,
                        &body_text,
                        body_format,
                        body_html.as_deref(),
                        &att_shas,
                    )
                }
            };

            out.push(StuckApprovalRecord {
                approval_id,
                account_id,
                thread_pk,
                gmail_draft_id,
                gmail_draft_message_id,
                active_idempotency_key,
                expected_request_sha256,
                updated_at,
            });
        }
        Ok(out)
    }

    pub fn get_label_type(
        &self,
        account_id: &str,
        gmail_label_id: &str,
    ) -> Result<Option<LabelType>, AppError> {
        let conn = self.conn()?;
        let val: Option<String> = conn
            .query_row(
                "SELECT label_type FROM labels WHERE account_id = ?1 AND gmail_label_id = ?2",
                params![account_id, gmail_label_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_err("get_label_type", e))?;
        val.map(|s| s.parse::<LabelType>()).transpose()
    }

    pub fn get_thread_account_id(&self, thread_pk: i64) -> Result<String, AppError> {
        let conn = self.conn()?;
        let val: Option<String> = conn
            .query_row(
                "SELECT account_id FROM threads WHERE thread_pk = ?1",
                params![thread_pk],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_err("get_thread_account_id", e))?;
        val.ok_or_else(|| AppError::Storage(StorageError::NotFound(format!("thread {thread_pk}"))))
    }

    pub fn get_reconcile_checkpoint(
        &self,
        account_id: &str,
    ) -> Result<Option<ReconcileCheckpoint>, AppError> {
        let conn = self.conn()?;
        let key = format!("recon_checkpoint:{account_id}");
        let val: Option<String> = conn
            .query_row(
                "SELECT value FROM system_kv WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_err("get_reconcile_checkpoint", e))?;
        match val {
            Some(raw) => {
                let cp: ReconcileCheckpoint = serde_json::from_str(&raw).map_err(|e| {
                    AppError::Storage(StorageError::Sqlite(format!(
                        "parse reconcile checkpoint: {e}"
                    )))
                })?;
                Ok(Some(cp))
            }
            None => Ok(None),
        }
    }

    pub fn count_recent_ai_drafts(
        &self,
        account_id: &str,
        since_epoch: i64,
    ) -> Result<usize, AppError> {
        let conn = self.conn()?;
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM draft_approvals
                 WHERE account_id = ?1 AND created_by = 'ai_agent' AND created_at >= ?2",
                params![account_id, since_epoch],
                |r| r.get(0),
            )
            .map_err(|e| map_err("count_recent_ai_drafts", e))?;
        Ok(count.max(0) as usize)
    }

    pub fn get_last_thread_reply_target(&self, thread_pk: i64) -> Result<ReplyTargetDto, AppError> {
        let conn = self.conn()?;
        let row: Option<ReplyTargetDto> = conn
            .query_row(
                "SELECT COALESCE(m.reply_to_addr, m.from_addr) AS reply_addr,
                        m.rfc_message_id,
                        t.gmail_thread_id
                 FROM messages m
                 JOIN threads t ON t.thread_pk = m.thread_pk
                 WHERE m.thread_pk = ?1 AND m.deleted_remotely_at IS NULL
                 ORDER BY m.sent_at DESC, m.message_pk DESC
                 LIMIT 1",
                params![thread_pk],
                |r| {
                    Ok(ReplyTargetDto {
                        reply_addr: r.get(0)?,
                        rfc_message_id: r.get(1)?,
                        gmail_thread_id: r.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(|e| map_err("get_last_thread_reply_target", e))?;
        row.ok_or_else(|| AppError::Storage(StorageError::NotFound(format!("thread {thread_pk}"))))
    }

    pub fn get_thread_participant_emails(&self, thread_pk: i64) -> Result<Vec<String>, AppError> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT from_addr, reply_to_addr, to_addrs_json, cc_addrs_json
                 FROM messages
                 WHERE thread_pk = ?1 AND deleted_remotely_at IS NULL",
            )
            .map_err(|e| map_err("prepare get_thread_participant_emails", e))?;
        let rows = stmt
            .query_map(params![thread_pk], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })
            .map_err(|e| map_err("query get_thread_participant_emails", e))?;

        let mut set = BTreeSet::new();
        for row in rows {
            let (from_addr, reply_to, to_json, cc_json) =
                row.map_err(|e| map_err("read participant row", e))?;
            let f = extract_email_addr(&from_addr);
            if !f.is_empty() {
                set.insert(f);
            }
            if let Some(rt) = reply_to {
                let r = extract_email_addr(&rt);
                if !r.is_empty() {
                    set.insert(r);
                }
            }
            if let Ok(list) = serde_json::from_str::<Vec<String>>(&to_json) {
                for item in list {
                    let e = extract_email_addr(&item);
                    if !e.is_empty() {
                        set.insert(e);
                    }
                }
            }
            if let Ok(list) = serde_json::from_str::<Vec<String>>(&cc_json) {
                for item in list {
                    let e = extract_email_addr(&item);
                    if !e.is_empty() {
                        set.insert(e);
                    }
                }
            }
        }
        Ok(set.into_iter().collect())
    }

    pub fn get_account_email(&self, account_id: &str) -> Result<String, AppError> {
        let conn = self.conn()?;
        let val: Option<String> = conn
            .query_row(
                "SELECT email FROM accounts WHERE account_id = ?1",
                params![account_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_err("get_account_email", e))?;
        val.ok_or_else(|| {
            AppError::Storage(StorageError::NotFound(format!("account {account_id}")))
        })
    }

    pub fn get_account_history_id(&self, account_id: &str) -> Result<Option<String>, AppError> {
        let conn = self.conn()?;
        let row: Option<Option<String>> = conn
            .query_row(
                "SELECT history_id FROM accounts WHERE account_id = ?1",
                params![account_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_err("get_account_history_id", e))?;
        row.ok_or_else(|| {
            AppError::Storage(StorageError::NotFound(format!("account {account_id}")))
        })
    }

    pub fn filter_unseen_recon_ids(
        &self,
        account_id: &str,
        candidate_ids: &[String],
    ) -> Result<Vec<String>, AppError> {
        if candidate_ids.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.conn()?;
        let mut seen: HashSet<String> = HashSet::new();
        for batch in candidate_ids.chunks(500) {
            let placeholders = vec!["?"; batch.len()].join(", ");
            let sql = format!(
                "SELECT gmail_msg_id FROM recon_seen_ids WHERE account_id = ?1 AND gmail_msg_id IN ({placeholders})"
            );
            let mut stmt = conn
                .prepare(&sql)
                .map_err(|e| map_err("prepare filter_unseen_recon_ids", e))?;
            let mut sql_params: Vec<SqlValue> = Vec::with_capacity(batch.len() + 1);
            sql_params.push(SqlValue::Text(account_id.to_string()));
            for id in batch {
                sql_params.push(SqlValue::Text(id.clone()));
            }
            let rows = stmt
                .query_map(params_from_iter(sql_params.iter()), |r| r.get::<_, String>(0))
                .map_err(|e| map_err("query filter_unseen_recon_ids", e))?;
            for row in rows {
                seen.insert(row.map_err(|e| map_err("read filter_unseen_recon_ids", e))?);
            }
        }
        Ok(candidate_ids
            .iter()
            .filter(|id| !seen.contains(*id))
            .cloned()
            .collect())
    }

    pub fn list_accounts_needing_resume(&self, now_epoch: i64) -> Result<Vec<String>, AppError> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT account_id
                 FROM accounts
                 WHERE (sync_status = 'backoff' AND COALESCE(backoff_until, 0) <= ?1)
                    OR (sync_status = 'active' AND EXISTS (
                          SELECT 1 FROM system_kv WHERE key = 'recon_checkpoint:' || accounts.account_id
                        ))
                 ORDER BY created_at ASC",
            )
            .map_err(|e| map_err("prepare list_accounts_needing_resume", e))?;
        let rows = stmt
            .query_map(params![now_epoch], |r| r.get::<_, String>(0))
            .map_err(|e| map_err("query list_accounts_needing_resume", e))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| map_err("read list_accounts_needing_resume", e))?);
        }
        Ok(out)
    }

    pub fn list_labels_for_account(&self, account_id: &str) -> Result<Vec<LabelDto>, AppError> {
        let conn = self.conn()?;
        let exists: Option<String> = conn
            .query_row(
                "SELECT account_id FROM accounts WHERE account_id = ?1",
                params![account_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_err("verify account for labels", e))?;
        if exists.is_none() {
            return Err(AppError::Storage(StorageError::NotFound(format!(
                "account {account_id}"
            ))));
        }

        let mut stmt = conn
            .prepare(
                "SELECT gmail_label_id, name, label_type
                 FROM labels
                 WHERE account_id = ?1
                 ORDER BY label_type ASC, name ASC, gmail_label_id ASC",
            )
            .map_err(|e| map_err("prepare list_labels_for_account", e))?;
        let rows = stmt
            .query_map(params![account_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| map_err("query list_labels_for_account", e))?;
        let mut out = Vec::new();
        for r in rows {
            let (id, name, lt_str) = r.map_err(|e| map_err("read label row", e))?;
            out.push(LabelDto {
                gmail_label_id: id,
                name,
                label_type: lt_str.parse::<LabelType>()?,
            });
        }
        Ok(out)
    }

    pub fn list_top_senders(
        &self,
        account_id: Option<&str>,
        domain_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<TopSenderStatDto>, AppError> {
        let conn = self.conn()?;
        let limit = limit.clamp(1, 200);
        let mut clauses: Vec<&'static str> = vec!["deleted_remotely_at IS NULL", "sender_email != ''"];
        let mut sql_params: Vec<SqlValue> = Vec::new();

        if let Some(acc) = account_id.map(str::trim).filter(|s| !s.is_empty() && *s != "all") {
            clauses.push("account_id = ?");
            sql_params.push(SqlValue::Text(acc.to_string()));
        }
        if let Some(dom) = domain_filter.map(str::trim).filter(|s| !s.is_empty()) {
            clauses.push("sender_domain = ?");
            sql_params.push(SqlValue::Text(dom.to_ascii_lowercase()));
        }
        sql_params.push(SqlValue::Integer(limit as i64));

        let sql = format!(
            "SELECT account_id, sender_email, sender_domain,
                    COUNT(*) AS msg_cnt,
                    COUNT(DISTINCT thread_pk) AS thr_cnt,
                    COALESCE(SUM(raw_size_bytes), 0) AS raw_bytes,
                    COALESCE(MAX(sent_at), 0) AS last_sent
             FROM messages
             WHERE {}
             GROUP BY account_id, sender_email, sender_domain
             ORDER BY raw_bytes DESC, msg_cnt DESC
             LIMIT ?",
            clauses.join(" AND ")
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| map_err("prepare list_top_senders", e))?;
        let rows = stmt
            .query_map(params_from_iter(sql_params.iter()), |r| {
                Ok(TopSenderStatDto {
                    account_id: r.get(0)?,
                    sender_email: r.get(1)?,
                    sender_domain: r.get(2)?,
                    message_count: r.get(3)?,
                    thread_count: r.get(4)?,
                    total_raw_bytes: r.get(5)?,
                    last_sent_at: r.get(6)?,
                })
            })
            .map_err(|e| map_err("query list_top_senders", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_err("read top sender row", e))?);
        }
        Ok(out)
    }

    pub fn list_sender_profiles(
        &self,
        account_id: Option<&str>,
    ) -> Result<Vec<SenderProfileDto>, AppError> {
        let conn = self.conn()?;
        let mut sql_params: Vec<SqlValue> = Vec::new();
        let where_sql = if let Some(acc) =
            account_id.map(str::trim).filter(|s| !s.is_empty() && *s != "all")
        {
            sql_params.push(SqlValue::Text(acc.to_string()));
            "WHERE account_id = ?"
        } else {
            ""
        };
        let sql = format!(
            "SELECT profile_id, account_id, match_kind, match_value, classification,
                    default_priority, default_proposed_action, notes, updated_by, updated_at
             FROM sender_profiles
             {where_sql}
             ORDER BY updated_at DESC, match_value ASC"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| map_err("prepare list_sender_profiles", e))?;
        let rows = stmt
            .query_map(params_from_iter(sql_params.iter()), |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, i64>(9)?,
                ))
            })
            .map_err(|e| map_err("query list_sender_profiles", e))?;
        let mut out = Vec::new();
        for row in rows {
            let (
                profile_id,
                acc_id,
                match_kind,
                match_value,
                class_str,
                prio_opt,
                pa_opt,
                notes,
                updated_by,
                updated_at,
            ) = row.map_err(|e| map_err("read sender_profile row", e))?;
            out.push(SenderProfileDto {
                profile_id,
                account_id: acc_id,
                match_kind,
                match_value,
                classification: class_str.parse::<SenderClassification>()?,
                default_priority: prio_opt.as_deref().map(str::parse::<AiPriority>).transpose()?,
                default_proposed_action: pa_opt
                    .as_deref()
                    .map(str::parse::<ProposedAction>)
                    .transpose()?,
                notes,
                updated_by,
                updated_at,
            });
        }
        Ok(out)
    }

    pub fn list_agent_action_log(
        &self,
        actor_role: Option<&str>,
        status: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AgentActionLogDto>, AppError> {
        let conn = self.conn()?;
        let limit = limit.clamp(1, 200);
        let mut clauses: Vec<&'static str> = Vec::new();
        let mut sql_params: Vec<SqlValue> = Vec::new();
        if let Some(role) = actor_role.map(str::trim).filter(|s| !s.is_empty()) {
            clauses.push("actor_role = ?");
            sql_params.push(SqlValue::Text(role.to_string()));
        }
        if let Some(st) = status.map(str::trim).filter(|s| !s.is_empty()) {
            clauses.push("status = ?");
            sql_params.push(SqlValue::Text(st.to_string()));
        }
        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        sql_params.push(SqlValue::Integer(limit as i64));

        let sql = format!(
            "SELECT action_id, actor_role, command, account_id, target_type, target_id,
                    summary, rationale, diff_json, status, created_at
             FROM agent_action_log
             {where_sql}
             ORDER BY action_id DESC
             LIMIT ?"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| map_err("prepare list_agent_action_log", e))?;
        let rows = stmt
            .query_map(params_from_iter(sql_params.iter()), |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, i64>(10)?,
                ))
            })
            .map_err(|e| map_err("query list_agent_action_log", e))?;
        let mut out = Vec::new();
        for row in rows {
            let (
                action_id,
                actor_role,
                command,
                account_id,
                target_type,
                target_id,
                summary,
                rationale,
                diff_str,
                status,
                created_at,
            ) = row.map_err(|e| map_err("read agent_action_log row", e))?;
            let diff_json = serde_json::from_str(&diff_str).unwrap_or_else(|_| serde_json::json!({}));
            out.push(AgentActionLogDto {
                action_id,
                actor_role,
                command,
                account_id,
                target_type,
                target_id,
                summary,
                rationale,
                diff_json,
                status,
                created_at,
            });
        }
        Ok(out)
    }

    pub fn list_ceo_feedback(&self, limit: usize) -> Result<Vec<FeedbackItemDto>, AppError> {
        let conn = self.conn()?;
        let limit = limit.clamp(1, 200);
        let mut stmt = conn
            .prepare(
                "SELECT 'thread' AS item_kind, CAST(thread_pk AS TEXT) AS id, account_id,
                        subject AS title, ceo_review_status, ceo_feedback_note,
                        COALESCE(ai_triaged_at, last_message_at) AS updated_at
                 FROM threads
                 WHERE ceo_review_status != 'unreviewed' OR ceo_feedback_note IS NOT NULL
                 UNION ALL
                 SELECT 'draft' AS item_kind, approval_id AS id, account_id,
                        subject AS title, status AS ceo_review_status, ceo_feedback_note,
                        updated_at
                 FROM draft_approvals
                 WHERE ceo_feedback_note IS NOT NULL
                 ORDER BY updated_at DESC
                 LIMIT ?1",
            )
            .map_err(|e| map_err("prepare list_ceo_feedback", e))?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok(FeedbackItemDto {
                    item_kind: r.get(0)?,
                    id: r.get(1)?,
                    account_id: r.get(2)?,
                    title: r.get(3)?,
                    ceo_review_status: r.get(4)?,
                    ceo_feedback_note: r.get(5)?,
                    updated_at: r.get(6)?,
                })
            })
            .map_err(|e| map_err("query list_ceo_feedback", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_err("read ceo feedback row", e))?);
        }
        Ok(out)
    }

    pub fn resolve_thread_pk_by_gmail_id(
        &self,
        gmail_thread_id: &str,
        account_id: Option<&str>,
        account_email_hint: Option<&str>,
    ) -> Result<Option<i64>, AppError> {
        let conn = self.conn()?;
        if let Some(acc) = account_id.map(str::trim).filter(|s| !s.is_empty() && *s != "all") {
            return conn
                .query_row(
                    "SELECT thread_pk FROM threads WHERE account_id = ?1 AND gmail_thread_id = ?2",
                    params![acc, gmail_thread_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| map_err("resolve_thread_pk by account", e));
        }
        if let Some(email_hint) = account_email_hint.map(str::trim).filter(|s| !s.is_empty()) {
            let found: Option<i64> = conn
                .query_row(
                    "SELECT t.thread_pk
                     FROM threads t
                     JOIN accounts a ON a.account_id = t.account_id
                     WHERE LOWER(a.email) = LOWER(?1) AND t.gmail_thread_id = ?2
                     LIMIT 1",
                    params![email_hint, gmail_thread_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| map_err("resolve_thread_pk by email", e))?;
            if found.is_some() {
                return Ok(found);
            }
        }
        conn.query_row(
            "SELECT thread_pk FROM threads WHERE gmail_thread_id = ?1 ORDER BY last_message_at DESC LIMIT 1",
            params![gmail_thread_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| map_err("resolve_thread_pk global", e))
    }

    pub fn get_attachment_download_meta(
        &self,
        attachment_id: i64,
    ) -> Result<AttachmentDownloadMeta, AppError> {
        let conn = self.conn()?;
        let row: Option<AttachmentDownloadMeta> = conn
            .query_row(
                "SELECT a.attachment_id, a.message_pk, a.account_id, m.gmail_msg_id,
                        a.gmail_att_id, a.filename, a.mime_type, a.size_bytes
                 FROM attachments a
                 JOIN messages m ON m.message_pk = a.message_pk
                 WHERE a.attachment_id = ?1 AND m.deleted_remotely_at IS NULL",
                params![attachment_id],
                |r| {
                    Ok(AttachmentDownloadMeta {
                        attachment_id: r.get(0)?,
                        message_pk: r.get(1)?,
                        account_id: r.get(2)?,
                        gmail_msg_id: r.get(3)?,
                        gmail_att_id: r.get(4)?,
                        filename: r.get(5)?,
                        mime_type: r.get(6)?,
                        size_bytes: r.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(|e| map_err("get_attachment_download_meta", e))?;
        row.ok_or_else(|| {
            AppError::Storage(StorageError::NotFound(format!(
                "attachment {attachment_id}"
            )))
        })
    }

    pub fn get_draft_uploads_by_ids(
        &self,
        account_id: &str,
        upload_ids: &[String],
    ) -> Result<Vec<DraftUploadDto>, AppError> {
        if upload_ids.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.conn()?;
        let placeholders = vec!["?"; upload_ids.len()].join(", ");
        let sql = format!(
            "SELECT upload_id, account_id, uploaded_by, filename, mime_type,
                    size_bytes, sha256, storage_relpath, linked_approval_id, created_at
             FROM draft_uploads
             WHERE account_id = ?1 AND upload_id IN ({placeholders})"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| map_err("prepare get_draft_uploads_by_ids", e))?;
        let mut sql_params: Vec<SqlValue> = Vec::with_capacity(upload_ids.len() + 1);
        sql_params.push(SqlValue::Text(account_id.to_string()));
        for id in upload_ids {
            sql_params.push(SqlValue::Text(id.clone()));
        }
        let rows = stmt
            .query_map(params_from_iter(sql_params.iter()), |r| {
                Ok(DraftUploadDto {
                    upload_id: r.get(0)?,
                    account_id: r.get(1)?,
                    uploaded_by: r.get(2)?,
                    filename: r.get(3)?,
                    mime_type: r.get(4)?,
                    size_bytes: r.get(5)?,
                    sha256: r.get(6)?,
                    storage_relpath: r.get(7)?,
                    linked_approval_id: r.get(8)?,
                    created_at: r.get(9)?,
                })
            })
            .map_err(|e| map_err("query get_draft_uploads_by_ids", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_err("read draft_upload row", e))?);
        }
        Ok(out)
    }

    pub fn get_message_reply_meta(&self, message_pk: i64) -> Result<MessageReplyMeta, AppError> {
        let conn = self.conn()?;
        let row: Option<MessageReplyMeta> = conn
            .query_row(
                "SELECT m.message_pk, m.thread_pk, m.account_id, t.gmail_thread_id,
                        m.subject, m.rfc_message_id, m.from_addr, m.reply_to_addr,
                        m.to_addrs_json, m.cc_addrs_json
                 FROM messages m
                 JOIN threads t ON t.thread_pk = m.thread_pk
                 WHERE m.message_pk = ?1 AND m.deleted_remotely_at IS NULL",
                params![message_pk],
                |r| {
                    let to_json: String = r.get(8)?;
                    let cc_json: String = r.get(9)?;
                    Ok(MessageReplyMeta {
                        message_pk: r.get(0)?,
                        thread_pk: r.get(1)?,
                        account_id: r.get(2)?,
                        gmail_thread_id: r.get(3)?,
                        subject: r.get(4)?,
                        rfc_message_id: r.get(5)?,
                        from_addr: r.get(6)?,
                        reply_to_addr: r.get(7)?,
                        to_addrs: serde_json::from_str(&to_json).unwrap_or_default(),
                        cc_addrs: serde_json::from_str(&cc_json).unwrap_or_default(),
                    })
                },
            )
            .optional()
            .map_err(|e| map_err("get_message_reply_meta", e))?;
        row.ok_or_else(|| AppError::Storage(StorageError::NotFound(format!("message {message_pk}"))))
    }

    pub fn get_message_attachments_by_ids(
        &self,
        message_pk: i64,
        attachment_ids: &[i64],
    ) -> Result<Vec<AttachmentDownloadMeta>, AppError> {
        if attachment_ids.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.conn()?;
        let placeholders = vec!["?"; attachment_ids.len()].join(", ");
        let sql = format!(
            "SELECT a.attachment_id, a.message_pk, a.account_id, m.gmail_msg_id,
                    a.gmail_att_id, a.filename, a.mime_type, a.size_bytes
             FROM attachments a
             JOIN messages m ON m.message_pk = a.message_pk
             WHERE a.message_pk = ?1 AND m.deleted_remotely_at IS NULL
               AND a.attachment_id IN ({placeholders})"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| map_err("prepare get_message_attachments_by_ids", e))?;
        let mut sql_params: Vec<SqlValue> = Vec::with_capacity(attachment_ids.len() + 1);
        sql_params.push(SqlValue::Integer(message_pk));
        for id in attachment_ids {
            sql_params.push(SqlValue::Integer(*id));
        }
        let rows = stmt
            .query_map(params_from_iter(sql_params.iter()), |r| {
                Ok(AttachmentDownloadMeta {
                    attachment_id: r.get(0)?,
                    message_pk: r.get(1)?,
                    account_id: r.get(2)?,
                    gmail_msg_id: r.get(3)?,
                    gmail_att_id: r.get(4)?,
                    filename: r.get(5)?,
                    mime_type: r.get(6)?,
                    size_bytes: r.get(7)?,
                })
            })
            .map_err(|e| map_err("query get_message_attachments_by_ids", e))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| map_err("read forward attachment meta", e))?);
        }
        Ok(out)
    }
}

fn map_err(ctx: &str, e: rusqlite::Error) -> AppError {
    AppError::Storage(StorageError::Sqlite(format!("{ctx}: {e}")))
}

type RawAccountMetaRow = (
    String,
    String,
    String,
    String,
    Option<i64>,
    Option<String>,
    Option<i64>,
    Option<i64>,
    Option<i64>,
    bool,
);

fn query_account_rows(
    conn: &PooledConnection<SqliteConnectionManager>,
) -> Result<Vec<RawAccountMetaRow>, AppError> {
    let mut stmt = conn
        .prepare(
            "SELECT account_id, email, oauth_mode, sync_status, last_sync_at, last_error_code,
                    remote_messages_total, remote_threads_total, remote_profile_updated_at,
                    EXISTS(
                        SELECT 1 FROM system_kv WHERE key = 'recon_checkpoint:' || accounts.account_id
                    ) AS has_cp
             FROM accounts ORDER BY created_at ASC, account_id ASC",
        )
        .map_err(|e| map_err("prepare account rows", e))?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<i64>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<i64>>(6)?,
                r.get::<_, Option<i64>>(7)?,
                r.get::<_, Option<i64>>(8)?,
                r.get::<_, i64>(9)? != 0,
            ))
        })
        .map_err(|e| map_err("query account rows", e))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| map_err("read account row", e))?);
    }
    Ok(out)
}

fn query_thread_counts_by_account(
    conn: &PooledConnection<SqliteConnectionManager>,
) -> Result<HashMap<String, (i64, i64)>, AppError> {
    let mut map = HashMap::new();
    let mut stmt = conn
        .prepare(
            "SELECT account_id, COUNT(*),
                    COALESCE(SUM(CASE WHEN is_unread = 1 THEN 1 ELSE 0 END), 0)
             FROM threads GROUP BY account_id",
        )
        .map_err(|e| map_err("prepare thread counts", e))?;
    let rows = stmt
        .query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
        })
        .map_err(|e| map_err("query thread counts", e))?;
    for row in rows {
        let (acc_id, total, unread) = row.map_err(|e| map_err("read thread counts", e))?;
        map.insert(acc_id, (total, unread));
    }
    Ok(map)
}

fn query_msg_stats_by_account(
    conn: &PooledConnection<SqliteConnectionManager>,
) -> Result<HashMap<String, (i64, i64, i64)>, AppError> {
    let mut map = HashMap::new();
    let mut stmt = conn
        .prepare(
            "SELECT account_id, COUNT(*), COALESCE(SUM(raw_size_bytes), 0),
                    COALESCE(SUM(text_size_bytes), 0)
             FROM messages WHERE deleted_remotely_at IS NULL GROUP BY account_id",
        )
        .map_err(|e| map_err("prepare message counts", e))?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })
        .map_err(|e| map_err("query message counts", e))?;
    for row in rows {
        let (acc_id, cnt, raw_b, txt_b) = row.map_err(|e| map_err("read message counts", e))?;
        map.insert(acc_id, (cnt, raw_b, txt_b));
    }
    Ok(map)
}

fn sidecar_file_len(db_path: &Path, suffix: &str) -> u64 {
    let mut os = OsString::from(db_path.as_os_str());
    os.push(suffix);
    std::fs::metadata(PathBuf::from(os))
        .map(|m| m.len())
        .unwrap_or(0)
}

fn measure_local_storage(
    db_path: &Path,
    conn: &PooledConnection<SqliteConnectionManager>,
) -> LocalStorageStatsDto {
    let db_file_bytes = std::fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
    let wal_file_bytes = sidecar_file_len(db_path, "-wal");
    let shm_file_bytes = sidecar_file_len(db_path, "-shm");
    let total_sqlite_bytes = db_file_bytes
        .saturating_add(wal_file_bytes)
        .saturating_add(shm_file_bytes);

    let page_count = conn
        .query_row("PRAGMA page_count;", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0)
        .max(0) as u64;
    let page_size = conn
        .query_row("PRAGMA page_size;", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0)
        .max(0) as u64;
    let freelist_count = conn
        .query_row("PRAGMA freelist_count;", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0)
        .max(0) as u64;

    LocalStorageStatsDto {
        db_file_bytes,
        wal_file_bytes,
        shm_file_bytes,
        total_sqlite_bytes,
        sqlite_logical_bytes: page_count.saturating_mul(page_size),
        sqlite_freelist_bytes: freelist_count.saturating_mul(page_size),
    }
}

fn parse_thread_cursor(cursor: &str) -> Result<(i64, i64), AppError> {
    let (ts_part, pk_part) = cursor
        .split_once(':')
        .ok_or_else(|| AppError::Validation("invalid cursor format".to_string()))?;
    let ts = ts_part
        .parse::<i64>()
        .map_err(|_| AppError::Validation("invalid cursor timestamp".to_string()))?;
    let pk = pk_part
        .parse::<i64>()
        .map_err(|_| AppError::Validation("invalid cursor thread_pk".to_string()))?;
    Ok((ts, pk))
}

struct RawThreadRow {
    thread_pk: i64,
    account_id: String,
    email: String,
    gmail_thread_id: String,
    subject: String,
    snippet: String,
    last_message_at: i64,
    message_count: i64,
    is_unread: bool,
    is_starred: bool,
    is_trashed: bool,
    ai_priority: Option<String>,
    proposed_action: String,
    ai_triage_note: Option<String>,
    triage_category: Option<String>,
    ai_summary: Option<String>,
    ai_rationale: Option<String>,
    ai_confidence: Option<i64>,
    action_due_at: Option<i64>,
    ai_triaged_msg_at: Option<i64>,
    last_sender_email: String,
    last_sender_domain: String,
    ceo_review_status: String,
    ceo_feedback_note: Option<String>,
    total_size_bytes: i64,
}

impl RawThreadRow {
    fn into_dto(self) -> Result<ThreadSummaryDto, AppError> {
        let gmail_web_url = normalize::build_gmail_web_url(&self.email, &self.gmail_thread_id);
        let ai_priority = self
            .ai_priority
            .as_deref()
            .map(str::parse::<AiPriority>)
            .transpose()?;
        let proposed_action = self.proposed_action.parse::<ProposedAction>()?;
        let triage_category = self
            .triage_category
            .as_deref()
            .map(str::parse::<TriageCategory>)
            .transpose()?;
        let ceo_review_status = self.ceo_review_status.parse::<CeoReviewStatus>()?;
        Ok(ThreadSummaryDto {
            thread_pk: self.thread_pk,
            account_id: self.account_id,
            email: self.email,
            gmail_thread_id: self.gmail_thread_id,
            gmail_web_url,
            subject: self.subject,
            snippet: self.snippet,
            last_message_at: self.last_message_at,
            message_count: self.message_count,
            is_unread: self.is_unread,
            is_starred: self.is_starred,
            is_trashed: self.is_trashed,
            ai_priority,
            proposed_action,
            ai_triage_note: self.ai_triage_note,
            triage_category,
            ai_summary: self.ai_summary,
            ai_rationale: self.ai_rationale,
            ai_confidence: self.ai_confidence,
            action_due_at: self.action_due_at,
            ai_triaged_msg_at: self.ai_triaged_msg_at,
            last_sender_email: self.last_sender_email,
            last_sender_domain: self.last_sender_domain,
            ceo_review_status,
            ceo_feedback_note: self.ceo_feedback_note,
            total_size_bytes: self.total_size_bytes.max(0),
            labels: Vec::new(),
        })
    }
}

fn map_thread_summary_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawThreadRow> {
    Ok(RawThreadRow {
        thread_pk: r.get(0)?,
        account_id: r.get(1)?,
        email: r.get(2)?,
        gmail_thread_id: r.get(3)?,
        subject: r.get(4)?,
        snippet: r.get(5)?,
        last_message_at: r.get(6)?,
        message_count: r.get(7)?,
        is_unread: r.get::<_, i64>(8)? != 0,
        is_starred: r.get::<_, i64>(9)? != 0,
        is_trashed: r.get::<_, i64>(10)? != 0,
        ai_priority: r.get(11)?,
        proposed_action: r.get(12)?,
        ai_triage_note: r.get(13)?,
        triage_category: r.get(14)?,
        ai_summary: r.get(15)?,
        ai_rationale: r.get(16)?,
        ai_confidence: r.get(17)?,
        action_due_at: r.get(18)?,
        ai_triaged_msg_at: r.get(19)?,
        last_sender_email: r.get(20)?,
        last_sender_domain: r.get(21)?,
        ceo_review_status: r.get(22)?,
        ceo_feedback_note: r.get(23)?,
        total_size_bytes: r.get(24)?,
    })
}

fn escape_like_prefix(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

struct RawDraftRow {
    approval_id: String,
    account_id: String,
    thread_pk: Option<i64>,
    gmail_draft_id: String,
    gmail_draft_message_id: String,
    subject: String,
    to_addrs_json: String,
    cc_addrs_json: String,
    body_text: String,
    body_format: String,
    body_html: Option<String>,
    draft_attachments_json: String,
    draft_kind: String,
    source_message_pk: Option<i64>,
    content_sha256: String,
    ceo_feedback_note: Option<String>,
    has_external_recipient: bool,
    status: String,
    created_by: String,
    gmail_sent_msg_id: Option<String>,
    updated_at: i64,
    send_policy_route: Option<String>,
}

impl RawDraftRow {
    fn into_dto(self) -> Result<DraftApprovalDto, AppError> {
        let to_addrs: Vec<String> = serde_json::from_str(&self.to_addrs_json)
            .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("parse to_addrs: {e}"))))?;
        let cc_addrs: Vec<String> = serde_json::from_str(&self.cc_addrs_json)
            .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("parse cc_addrs: {e}"))))?;
        let attachments: Vec<DraftAttachmentRef> =
            serde_json::from_str(&self.draft_attachments_json).map_err(|e| {
                AppError::Storage(StorageError::Sqlite(format!(
                    "parse draft_attachments_json: {e}"
                )))
            })?;
        let status = self.status.parse::<DraftStatus>()?;
        let body_format = self.body_format.parse::<DraftBodyFormat>()?;
        let draft_kind = self.draft_kind.parse::<DraftKind>()?;
        let send_policy_route = self
            .send_policy_route
            .as_deref()
            .map(str::parse::<SendPolicyRoute>)
            .transpose()?;
        Ok(DraftApprovalDto {
            approval_id: self.approval_id,
            account_id: self.account_id,
            thread_pk: self.thread_pk,
            gmail_draft_id: self.gmail_draft_id,
            gmail_draft_message_id: self.gmail_draft_message_id,
            subject: self.subject,
            to_addrs,
            cc_addrs,
            body_text: self.body_text,
            body_format,
            body_html: self.body_html,
            attachments,
            draft_kind,
            source_message_pk: self.source_message_pk,
            content_sha256: self.content_sha256,
            ceo_feedback_note: self.ceo_feedback_note,
            has_external_recipient: self.has_external_recipient,
            status,
            created_by: self.created_by,
            gmail_sent_msg_id: self.gmail_sent_msg_id,
            updated_at: self.updated_at,
            send_policy_route,
            policy_eligibility: None,
        })
    }
}

fn map_draft_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawDraftRow> {
    Ok(RawDraftRow {
        approval_id: r.get(0)?,
        account_id: r.get(1)?,
        thread_pk: r.get(2)?,
        gmail_draft_id: r.get(3)?,
        gmail_draft_message_id: r.get(4)?,
        subject: r.get(5)?,
        to_addrs_json: r.get(6)?,
        cc_addrs_json: r.get(7)?,
        body_text: r.get(8)?,
        body_format: r.get(9)?,
        body_html: r.get(10)?,
        draft_attachments_json: r.get(11)?,
        draft_kind: r.get(12)?,
        source_message_pk: r.get(13)?,
        content_sha256: r.get(14)?,
        ceo_feedback_note: r.get(15)?,
        has_external_recipient: r.get::<_, i64>(16)? != 0,
        status: r.get(17)?,
        created_by: r.get(18)?,
        gmail_sent_msg_id: r.get(19)?,
        updated_at: r.get(20)?,
        send_policy_route: r.get(21)?,
    })
}

fn load_labels_for_threads(
    conn: &rusqlite::Connection,
    thread_pks: &[i64],
) -> Result<HashMap<i64, Vec<LabelDto>>, AppError> {
    if thread_pks.is_empty() {
        return Ok(HashMap::new());
    }
    let placeholders = vec!["?"; thread_pks.len()].join(", ");
    let sql = format!(
        "SELECT tl.thread_pk, tl.gmail_label_id, l.name, l.label_type
         FROM thread_labels tl
         LEFT JOIN labels l ON l.account_id = tl.account_id AND l.gmail_label_id = tl.gmail_label_id
         WHERE tl.thread_pk IN ({placeholders})
         ORDER BY tl.thread_pk ASC, tl.gmail_label_id ASC"
    );
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| map_err("prepare load_labels_for_threads", e))?;
    let sql_params: Vec<SqlValue> = thread_pks.iter().map(|pk| SqlValue::Integer(*pk)).collect();
    let rows = stmt
        .query_map(params_from_iter(sql_params.iter()), |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })
        .map_err(|e| map_err("query load_labels_for_threads", e))?;

    let mut map: HashMap<i64, Vec<LabelDto>> = HashMap::new();
    for row in rows {
        let (tpk, label_id, opt_name, opt_type) =
            row.map_err(|e| map_err("read thread label row", e))?;
        let label_type = match opt_type.as_deref() {
            Some(s) => s.parse::<LabelType>()?,
            None => {
                if is_builtin_system_label(&label_id) {
                    LabelType::System
                } else {
                    LabelType::User
                }
            }
        };
        let name = opt_name.unwrap_or_else(|| label_id.clone());
        map.entry(tpk).or_default().push(LabelDto {
            gmail_label_id: label_id,
            name,
            label_type,
        });
    }
    Ok(map)
}

fn is_builtin_system_label(id: &str) -> bool {
    matches!(
        id,
        "INBOX"
            | "UNREAD"
            | "STARRED"
            | "TRASH"
            | "SPAM"
            | "SENT"
            | "DRAFT"
            | "IMPORTANT"
            | "CATEGORY_PERSONAL"
            | "CATEGORY_SOCIAL"
            | "CATEGORY_PROMOTIONS"
            | "CATEGORY_UPDATES"
            | "CATEGORY_FORUMS"
    )
}

impl StorageReader {
    pub fn list_send_policy_rules(
        &self,
        account_id: Option<&str>,
        enabled_only: bool,
    ) -> Result<Vec<SendPolicyRuleDto>, AppError> {
        let conn = self.conn()?;
        let mut clauses: Vec<&'static str> = Vec::new();
        let mut sql_params: Vec<SqlValue> = Vec::new();
        if let Some(acc) = account_id.map(str::trim).filter(|s| !s.is_empty() && *s != "all") {
            clauses.push("account_id = ?");
            sql_params.push(SqlValue::Text(acc.to_string()));
        }
        if enabled_only {
            clauses.push("enabled = 1");
        }
        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        let sql = format!(
            "SELECT rule_id, account_id, rule_kind, pattern_or_slug, locked_to_json,
                    max_per_hour, max_per_day, enabled, created_by_ceo, created_at, updated_at
             FROM send_policy_rules
             {where_sql}
             ORDER BY created_at ASC, rule_id ASC"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| map_err("prepare list_send_policy_rules", e))?;
        let rows = stmt
            .query_map(params_from_iter(sql_params.iter()), |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, i64>(7)? != 0,
                    r.get::<_, String>(8)?,
                    r.get::<_, i64>(9)?,
                    r.get::<_, i64>(10)?,
                ))
            })
            .map_err(|e| map_err("query list_send_policy_rules", e))?;
        let mut out = Vec::new();
        for row in rows {
            let (
                rule_id,
                acc_id,
                kind_str,
                pattern_or_slug,
                locked_json,
                max_per_hour,
                max_per_day,
                enabled,
                created_by_ceo,
                created_at,
                updated_at,
            ) = row.map_err(|e| map_err("read send_policy_rule", e))?;
            out.push(SendPolicyRuleDto {
                rule_id,
                account_id: acc_id,
                rule_kind: kind_str.parse::<SendPolicyRuleKind>()?,
                pattern_or_slug,
                locked_to: serde_json::from_str(&locked_json).unwrap_or_default(),
                max_per_hour,
                max_per_day,
                enabled,
                created_by_ceo,
                created_at,
                updated_at,
            });
        }
        Ok(out)
    }

    pub fn get_send_policy_rule(&self, rule_id: &str) -> Result<SendPolicyRuleDto, AppError> {
        let all = self.list_send_policy_rules(None, false)?;
        all.into_iter()
            .find(|r| r.rule_id == rule_id)
            .ok_or_else(|| AppError::Storage(StorageError::NotFound(format!("send_policy_rule {rule_id}"))))
    }

    pub fn get_chat_confirm_enabled(&self) -> Result<bool, AppError> {
        let conn = self.conn()?;
        let val: Option<String> = conn
            .query_row(
                "SELECT value FROM system_kv WHERE key = 'send_policy:chat_confirm_enabled'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_err("get_chat_confirm_enabled", e))?;
        Ok(val.as_deref().map(str::trim) == Some("true"))
    }

    pub fn count_policy_sends_since(
        &self,
        account_id: &str,
        route: Option<SendPolicyRoute>,
        rule_id: Option<&str>,
        since_epoch: i64,
    ) -> Result<usize, AppError> {
        let conn = self.conn()?;
        let mut clauses = vec![
            "account_id = ?".to_string(),
            "created_at >= ?".to_string(),
            "status IN ('in_flight', 'sent', 'uncertain')".to_string(),
        ];
        let mut sql_params = vec![
            SqlValue::Text(account_id.to_string()),
            SqlValue::Integer(since_epoch),
        ];
        if let Some(rt) = route {
            clauses.push("policy_route = ?".to_string());
            sql_params.push(SqlValue::Text(rt.as_str().to_string()));
        }
        if let Some(rid) = rule_id {
            clauses.push("rule_id = ?".to_string());
            sql_params.push(SqlValue::Text(rid.to_string()));
        }
        let sql = format!(
            "SELECT COUNT(*) FROM send_policy_audit_log WHERE {}",
            clauses.join(" AND ")
        );
        let cnt: i64 = conn
            .query_row(&sql, params_from_iter(sql_params.iter()), |r| r.get(0))
            .map_err(|e| map_err("count_policy_sends_since", e))?;
        Ok(cnt.max(0) as usize)
    }

    pub fn list_recent_auto_sent_for_digest(
        &self,
        since_epoch: i64,
        limit: usize,
    ) -> Result<Vec<SendPolicyAuditDto>, AppError> {
        let conn = self.conn()?;
        let lim = limit.clamp(1, 50) as i64;
        let mut stmt = conn
            .prepare(
                "SELECT audit_id, approval_id, account_id, policy_route, rule_id, cycle_key,
                        content_sha256, execution_context, recipients_json, gmail_sent_msg_id,
                        status, created_at
                 FROM send_policy_audit_log
                 WHERE created_at >= ?1 AND status IN ('sent', 'uncertain', 'denied')
                 ORDER BY audit_id DESC
                 LIMIT ?2",
            )
            .map_err(|e| map_err("prepare list_recent_auto_sent_for_digest", e))?;
        let rows = stmt
            .query_map(params![since_epoch, lim], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, String>(10)?,
                    r.get::<_, i64>(11)?,
                ))
            })
            .map_err(|e| map_err("query list_recent_auto_sent_for_digest", e))?;
        let mut out = Vec::new();
        for row in rows {
            let (
                audit_id,
                approval_id,
                account_id,
                route_s,
                rule_id,
                cycle_key,
                content_sha256,
                ctx_s,
                rec_json,
                gmail_sent_msg_id,
                status_s,
                created_at,
            ) = row.map_err(|e| map_err("read send_policy_audit_log", e))?;
            out.push(SendPolicyAuditDto {
                audit_id,
                approval_id,
                account_id,
                policy_route: route_s.parse::<SendPolicyRoute>()?,
                rule_id,
                cycle_key,
                content_sha256,
                execution_context: ctx_s.parse::<PolicyExecutionContext>()?,
                recipients: serde_json::from_str(&rec_json).unwrap_or_default(),
                gmail_sent_msg_id,
                status: status_s.parse::<PolicyAuditStatus>()?,
                created_at,
            });
        }
        Ok(out)
    }
}
