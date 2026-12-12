use crate::domain::mime_text::extract_email_and_domain;
use crate::domain::types::{AppError, StorageError};
use rusqlite::{params, Connection};

const SCHEMA_V1_SQL: &str = r#"
CREATE TABLE system_kv (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    expires_at INTEGER,
    updated_at INTEGER NOT NULL
);

CREATE TABLE accounts (
    account_id        TEXT PRIMARY KEY,
    email             TEXT NOT NULL UNIQUE,
    oauth_mode        TEXT NOT NULL CHECK (oauth_mode IN ('workspace_internal', 'testing_7d')),
    token_issued_at   INTEGER NOT NULL,
    history_id        TEXT,
    sync_status       TEXT NOT NULL CHECK (sync_status IN ('active', 'backoff', 'needs_reauth', 'paused')),
    backoff_until     INTEGER,
    last_sync_at      INTEGER,
    last_error_code   TEXT,
    vault_ref         TEXT NOT NULL,
    created_at        INTEGER NOT NULL
);

CREATE TABLE labels (
    account_id        TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    gmail_label_id    TEXT NOT NULL,
    name              TEXT NOT NULL,
    label_type        TEXT NOT NULL CHECK (label_type IN ('system', 'user')),
    PRIMARY KEY (account_id, gmail_label_id)
);

CREATE TABLE threads (
    thread_pk         INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id        TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    gmail_thread_id   TEXT NOT NULL,
    subject           TEXT NOT NULL DEFAULT '',
    snippet           TEXT NOT NULL DEFAULT '',
    last_message_at   INTEGER NOT NULL,
    message_count     INTEGER NOT NULL DEFAULT 0,
    is_unread         INTEGER NOT NULL DEFAULT 0 CHECK (is_unread IN (0, 1)),
    is_starred        INTEGER NOT NULL DEFAULT 0 CHECK (is_starred IN (0, 1)),
    is_trashed        INTEGER NOT NULL DEFAULT 0 CHECK (is_trashed IN (0, 1)),
    ai_priority       TEXT CHECK (ai_priority IN ('P0', 'P1', 'P2', 'P3')),
    proposed_action   TEXT NOT NULL DEFAULT 'none' CHECK (proposed_action IN ('none', 'archive', 'trash')),
    ai_triage_note    TEXT,
    ai_triaged_at     INTEGER,
    UNIQUE (account_id, gmail_thread_id)
);
CREATE INDEX idx_threads_acc_time ON threads(account_id, last_message_at DESC, thread_pk DESC);
CREATE INDEX idx_threads_unified_time ON threads(last_message_at DESC, thread_pk DESC);
CREATE INDEX idx_threads_proposed ON threads(proposed_action, ai_priority, last_message_at DESC);

CREATE TABLE messages (
    message_pk            INTEGER PRIMARY KEY AUTOINCREMENT,
    thread_pk             INTEGER NOT NULL REFERENCES threads(thread_pk) ON DELETE CASCADE,
    account_id            TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    gmail_msg_id          TEXT NOT NULL,
    rfc_message_id        TEXT,
    subject               TEXT NOT NULL DEFAULT '',
    subject_norm          TEXT NOT NULL DEFAULT '',
    from_addr             TEXT NOT NULL,
    reply_to_addr         TEXT,
    to_addrs_json         TEXT NOT NULL DEFAULT '[]',
    cc_addrs_json         TEXT NOT NULL DEFAULT '[]',
    sent_at               INTEGER NOT NULL,
    latest_text           TEXT NOT NULL DEFAULT '',
    latest_text_norm      TEXT NOT NULL DEFAULT '',
    quoted_text           TEXT NOT NULL DEFAULT '',
    raw_size_bytes        INTEGER NOT NULL DEFAULT 0,
    deleted_remotely_at   INTEGER,
    UNIQUE (account_id, gmail_msg_id)
);
CREATE INDEX idx_messages_thread_sent ON messages(thread_pk, sent_at ASC);

CREATE TABLE recon_seen_ids (
    account_id        TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    gmail_msg_id      TEXT NOT NULL,
    PRIMARY KEY (account_id, gmail_msg_id)
);

CREATE TABLE message_labels (
    message_pk        INTEGER NOT NULL REFERENCES messages(message_pk) ON DELETE CASCADE,
    account_id        TEXT NOT NULL,
    gmail_label_id    TEXT NOT NULL,
    PRIMARY KEY (message_pk, gmail_label_id)
);
CREATE INDEX idx_msg_labels_lookup ON message_labels(account_id, gmail_label_id, message_pk);

CREATE TABLE thread_labels (
    thread_pk         INTEGER NOT NULL REFERENCES threads(thread_pk) ON DELETE CASCADE,
    account_id        TEXT NOT NULL,
    gmail_label_id    TEXT NOT NULL,
    PRIMARY KEY (thread_pk, gmail_label_id)
);

CREATE TABLE attachments (
    attachment_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    message_pk        INTEGER NOT NULL REFERENCES messages(message_pk) ON DELETE CASCADE,
    account_id        TEXT NOT NULL,
    gmail_att_id      TEXT NOT NULL,
    filename          TEXT NOT NULL,
    mime_type         TEXT NOT NULL,
    size_bytes        INTEGER NOT NULL,
    is_inline         INTEGER NOT NULL DEFAULT 0 CHECK (is_inline IN (0, 1)),
    UNIQUE (message_pk, gmail_att_id)
);

CREATE TABLE pending_operations (
    op_id             INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id        TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    thread_pk         INTEGER NOT NULL REFERENCES threads(thread_pk) ON DELETE CASCADE,
    field_key         TEXT NOT NULL CHECK (
        field_key IN ('unread', 'starred', 'archived', 'trashed') OR field_key LIKE 'label:%'
    ),
    op_kind           TEXT NOT NULL CHECK (op_kind IN ('mark_read', 'mark_unread', 'star', 'unstar', 'archive', 'trash', 'untrash', 'add_label', 'remove_label')),
    payload_json      TEXT NOT NULL,
    status            TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'in_flight', 'acked', 'failed_permanent', 'aborted_remote_deleted')),
    attempts          INTEGER NOT NULL DEFAULT 0,
    next_retry_at     INTEGER NOT NULL DEFAULT 0,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL
);
CREATE INDEX idx_pending_ops_due ON pending_operations(account_id, status, next_retry_at);
CREATE INDEX idx_pending_ops_protect ON pending_operations(thread_pk, field_key, status);

CREATE TABLE draft_approvals (
    approval_id                 TEXT PRIMARY KEY,
    account_id                  TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    thread_pk                   INTEGER REFERENCES threads(thread_pk) ON DELETE SET NULL,
    gmail_draft_id              TEXT NOT NULL,
    gmail_draft_message_id      TEXT NOT NULL,
    active_idempotency_key      TEXT,
    subject                     TEXT NOT NULL,
    to_addrs_json               TEXT NOT NULL,
    cc_addrs_json               TEXT NOT NULL DEFAULT '[]',
    body_text                   TEXT NOT NULL,
    has_external_recipient      INTEGER NOT NULL DEFAULT 0 CHECK (has_external_recipient IN (0, 1)),
    status                      TEXT NOT NULL CHECK (status IN ('pending_ceo', 'approved_sending', 'sent', 'dismissed', 'synced_externally')),
    created_by                  TEXT NOT NULL CHECK (created_by IN ('ai_agent', 'ceo')),
    gmail_sent_msg_id           TEXT,
    created_at                  INTEGER NOT NULL,
    updated_at                  INTEGER NOT NULL
);
CREATE INDEX idx_drafts_status_time ON draft_approvals(status, updated_at DESC);

CREATE TABLE send_idempotency (
    idempotency_key   TEXT PRIMARY KEY,
    account_id        TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    approval_id       TEXT NOT NULL REFERENCES draft_approvals(approval_id) ON DELETE CASCADE,
    request_sha256    TEXT NOT NULL,
    state             TEXT NOT NULL CHECK (state IN ('in_flight', 'sent')),
    expires_at        INTEGER NOT NULL,
    created_at        INTEGER NOT NULL
);
CREATE INDEX idx_send_idem_window ON send_idempotency(account_id, request_sha256, expires_at);

CREATE TABLE auth_sessions (
    session_id_hash   TEXT PRIMARY KEY,
    csrf_nonce        TEXT NOT NULL,
    tailscale_user    TEXT NOT NULL,
    expires_at        INTEGER NOT NULL,
    created_at        INTEGER NOT NULL,
    last_seen_at      INTEGER NOT NULL
);
CREATE INDEX idx_auth_sessions_exp ON auth_sessions(expires_at);

CREATE VIRTUAL TABLE messages_fts USING fts5(
    subject_norm,
    latest_text_norm,
    content='messages',
    content_rowid='message_pk',
    tokenize='unicode61 remove_diacritics 2'
);

CREATE VIRTUAL TABLE messages_trigram_fts USING fts5(
    subject,
    latest_text,
    content='messages',
    content_rowid='message_pk',
    tokenize='trigram'
);

PRAGMA user_version = 1;
"#;

const MIGRATION_V2_SQL: &str = r#"
ALTER TABLE accounts ADD COLUMN remote_messages_total INTEGER;
ALTER TABLE accounts ADD COLUMN remote_threads_total INTEGER;
ALTER TABLE accounts ADD COLUMN remote_profile_updated_at INTEGER;
PRAGMA user_version = 2;
"#;

const MIGRATION_V3_SQL: &str = r#"
ALTER TABLE messages ADD COLUMN text_size_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE threads ADD COLUMN total_size_bytes INTEGER NOT NULL DEFAULT 0;
UPDATE messages
SET text_size_bytes = LENGTH(CAST(subject AS BLOB))
                    + LENGTH(CAST(latest_text AS BLOB))
                    + LENGTH(CAST(quoted_text AS BLOB));
UPDATE threads
SET total_size_bytes = COALESCE((
    SELECT SUM(m.raw_size_bytes)
    FROM messages m
    WHERE m.thread_pk = threads.thread_pk AND m.deleted_remotely_at IS NULL
), 0);
PRAGMA user_version = 3;
"#;

const MIGRATION_V4_SQL: &str = r#"
ALTER TABLE threads ADD COLUMN triage_category TEXT
    CHECK (triage_category IS NULL OR triage_category IN ('knowledge', 'newsletter', 'action', 'trash', 'archive', 'other'));
ALTER TABLE threads ADD COLUMN ai_summary TEXT;
ALTER TABLE threads ADD COLUMN ai_rationale TEXT;
ALTER TABLE threads ADD COLUMN ai_confidence INTEGER CHECK (ai_confidence IS NULL OR (ai_confidence BETWEEN 0 AND 100));
ALTER TABLE threads ADD COLUMN action_due_at INTEGER;
ALTER TABLE threads ADD COLUMN ai_triaged_msg_at INTEGER;
ALTER TABLE threads ADD COLUMN last_sender_email TEXT NOT NULL DEFAULT '';
ALTER TABLE threads ADD COLUMN last_sender_domain TEXT NOT NULL DEFAULT '';
ALTER TABLE threads ADD COLUMN ceo_review_status TEXT NOT NULL DEFAULT 'unreviewed'
    CHECK (ceo_review_status IN ('unreviewed', 'approved', 'rejected'));
ALTER TABLE threads ADD COLUMN ceo_feedback_note TEXT;
CREATE INDEX idx_threads_needs_triage ON threads(ai_triaged_msg_at, last_message_at DESC);
CREATE INDEX idx_threads_sender_domain ON threads(last_sender_domain, last_message_at DESC);
CREATE INDEX idx_threads_triage_cat ON threads(triage_category, last_message_at DESC);
CREATE INDEX idx_threads_due ON threads(action_due_at) WHERE action_due_at IS NOT NULL;

ALTER TABLE messages ADD COLUMN sender_email TEXT NOT NULL DEFAULT '';
ALTER TABLE messages ADD COLUMN sender_domain TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_messages_sender_domain ON messages(account_id, sender_domain, sent_at DESC);

CREATE TABLE sender_profiles (
    profile_id              TEXT PRIMARY KEY,
    account_id              TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    match_kind              TEXT NOT NULL CHECK (match_kind IN ('email', 'domain')),
    match_value             TEXT NOT NULL,
    classification          TEXT NOT NULL CHECK (classification IN ('vip', 'colleague', 'vendor', 'newsletter', 'promo_spam', 'automated')),
    default_priority        TEXT CHECK (default_priority IS NULL OR default_priority IN ('P0', 'P1', 'P2', 'P3')),
    default_proposed_action TEXT CHECK (default_proposed_action IS NULL OR default_proposed_action IN ('none', 'archive', 'trash')),
    notes                   TEXT NOT NULL DEFAULT '',
    updated_by              TEXT NOT NULL CHECK (updated_by IN ('ai_agent', 'ceo')),
    updated_at              INTEGER NOT NULL,
    UNIQUE (account_id, match_kind, match_value)
);

CREATE TABLE agent_action_log (
    action_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_role   TEXT NOT NULL CHECK (actor_role IN ('ai_agent', 'ai_interactive', 'ai_background', 'ceo')),
    command      TEXT NOT NULL,
    account_id   TEXT REFERENCES accounts(account_id) ON DELETE SET NULL,
    target_type  TEXT NOT NULL,
    target_id    TEXT NOT NULL,
    summary      TEXT NOT NULL,
    rationale    TEXT NOT NULL DEFAULT '',
    diff_json    TEXT NOT NULL DEFAULT '{}',
    status       TEXT NOT NULL CHECK (status IN ('ok', 'rejected', 'error')),
    created_at   INTEGER NOT NULL
);
CREATE INDEX idx_agent_log_time ON agent_action_log(created_at DESC);
CREATE INDEX idx_agent_log_target ON agent_action_log(account_id, target_type, target_id);

CREATE TABLE draft_uploads (
    upload_id          TEXT PRIMARY KEY,
    account_id         TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    uploaded_by        TEXT NOT NULL CHECK (uploaded_by IN ('ai_agent', 'ceo')),
    filename           TEXT NOT NULL,
    mime_type          TEXT NOT NULL,
    size_bytes         INTEGER NOT NULL CHECK (size_bytes >= 0 AND size_bytes <= 10485760),
    sha256             TEXT NOT NULL,
    storage_relpath    TEXT NOT NULL UNIQUE,
    linked_approval_id TEXT REFERENCES draft_approvals(approval_id) ON DELETE SET NULL,
    created_at         INTEGER NOT NULL
);
CREATE INDEX idx_draft_uploads_gc ON draft_uploads(linked_approval_id, created_at);

ALTER TABLE draft_approvals ADD COLUMN body_format TEXT NOT NULL DEFAULT 'plain'
    CHECK (body_format IN ('plain', 'markdown', 'html'));
ALTER TABLE draft_approvals ADD COLUMN body_html TEXT;
ALTER TABLE draft_approvals ADD COLUMN draft_attachments_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE draft_approvals ADD COLUMN draft_kind TEXT NOT NULL DEFAULT 'new_or_reply'
    CHECK (draft_kind IN ('new_or_reply', 'reply_all', 'forward'));
ALTER TABLE draft_approvals ADD COLUMN source_message_pk INTEGER REFERENCES messages(message_pk) ON DELETE SET NULL;
ALTER TABLE draft_approvals ADD COLUMN content_sha256 TEXT NOT NULL DEFAULT '';
ALTER TABLE draft_approvals ADD COLUMN ceo_feedback_note TEXT;
PRAGMA user_version = 4;
"#;

pub const MIGRATION_V5_SQL: &str = r#"
ALTER TABLE draft_approvals ADD COLUMN send_policy_route TEXT
    CHECK (send_policy_route IS NULL OR send_policy_route IN ('ceo_web', 'scheduled_profile', 'whitelist', 'chat_confirm_standard'));

CREATE TABLE IF NOT EXISTS send_policy_rules (
    rule_id         TEXT PRIMARY KEY,
    account_id      TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    rule_kind       TEXT NOT NULL CHECK (rule_kind IN ('scheduled_profile', 'whitelist_email', 'whitelist_domain')),
    pattern_or_slug TEXT NOT NULL,
    locked_to_json  TEXT NOT NULL DEFAULT '[]',
    max_per_hour    INTEGER NOT NULL DEFAULT 30,
    max_per_day     INTEGER NOT NULL DEFAULT 50,
    enabled         INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_by_ceo  TEXT NOT NULL,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    UNIQUE (account_id, rule_kind, pattern_or_slug)
);

CREATE TABLE IF NOT EXISTS send_policy_audit_log (
    audit_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    approval_id       TEXT NOT NULL REFERENCES draft_approvals(approval_id) ON DELETE CASCADE,
    account_id        TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    policy_route      TEXT NOT NULL CHECK (policy_route IN ('scheduled_profile', 'whitelist', 'chat_confirm_standard')),
    rule_id           TEXT,
    cycle_key         TEXT,
    content_sha256    TEXT NOT NULL,
    execution_context TEXT NOT NULL CHECK (execution_context IN ('interactive_chat', 'scheduled_runner', 'whitelist_auto')),
    recipients_json   TEXT NOT NULL,
    gmail_sent_msg_id TEXT,
    status            TEXT NOT NULL CHECK (status IN ('in_flight', 'sent', 'uncertain', 'denied')),
    created_at        INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_policy_cycle_dedup
    ON send_policy_audit_log(account_id, rule_id, cycle_key)
    WHERE cycle_key IS NOT NULL AND status IN ('in_flight', 'sent', 'uncertain');

INSERT OR IGNORE INTO system_kv(key, value, updated_at) VALUES ('send_policy:chat_confirm_enabled', 'false', 0);
PRAGMA user_version = 5;
"#;

pub const CURRENT_SCHEMA_VERSION: i64 = 5;

fn backfill_v4_metadata(conn: &Connection) -> Result<(), AppError> {
    let msg_rows: Vec<(i64, String)> = {
        let mut stmt = conn
            .prepare("SELECT message_pk, from_addr FROM messages")
            .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("v4 backfill prep msgs: {e}"))))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
            .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("v4 backfill query msgs: {e}"))))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| AppError::Storage(StorageError::Sqlite(format!("v4 backfill read msg: {e}"))))?);
        }
        out
    };

    if !msg_rows.is_empty() {
        let mut upd = conn
            .prepare("UPDATE messages SET sender_email = ?1, sender_domain = ?2 WHERE message_pk = ?3")
            .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("v4 backfill prep upd msg: {e}"))))?;
        for (pk, from_addr) in &msg_rows {
            let (email, domain) = extract_email_and_domain(from_addr);
            upd.execute(params![email, domain, pk])
                .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("v4 backfill upd msg: {e}"))))?;
        }
    }

    let thread_sender_rows: Vec<(i64, String, String)> = {
        let mut stmt = conn
            .prepare(
                "SELECT t.thread_pk,
                        COALESCE((
                            SELECT m.sender_email FROM messages m
                            WHERE m.thread_pk = t.thread_pk AND m.deleted_remotely_at IS NULL
                            ORDER BY m.sent_at DESC, m.message_pk DESC LIMIT 1
                        ), ''),
                        COALESCE((
                            SELECT m.sender_domain FROM messages m
                            WHERE m.thread_pk = t.thread_pk AND m.deleted_remotely_at IS NULL
                            ORDER BY m.sent_at DESC, m.message_pk DESC LIMIT 1
                        ), '')
                 FROM threads t",
            )
            .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("v4 backfill prep threads: {e}"))))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))
            .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("v4 backfill query threads: {e}"))))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| AppError::Storage(StorageError::Sqlite(format!("v4 backfill read thread: {e}"))))?);
        }
        out
    };

    if !thread_sender_rows.is_empty() {
        let mut upd = conn
            .prepare("UPDATE threads SET last_sender_email = ?1, last_sender_domain = ?2 WHERE thread_pk = ?3")
            .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("v4 backfill prep upd thread: {e}"))))?;
        for (tpk, email, domain) in &thread_sender_rows {
            upd.execute(params![email, domain, tpk])
                .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("v4 backfill upd thread: {e}"))))?;
        }
    }

    conn.execute_batch(
        "UPDATE threads
         SET ai_triaged_msg_at = last_message_at
         WHERE ai_triaged_at IS NOT NULL AND ai_triaged_msg_at IS NULL;
         UPDATE threads
         SET triage_category = 'knowledge'
         WHERE triage_category IS NULL
           AND (ai_triage_note LIKE '[Tri thức%' OR ai_triage_note LIKE '[Knowledge%');",
    )
    .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("v4 backfill thread triage flags: {e}"))))?;

    Ok(())
}

/// Applies SQLite schema migrations up to `PRAGMA user_version = 4` inside an atomic transaction.
pub fn run_migrations(conn: &Connection) -> Result<(), AppError> {
    let version: i64 = conn
        .query_row("PRAGMA user_version;", [], |row| row.get(0))
        .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("read user_version: {e}"))))?;

    if !(0..=CURRENT_SCHEMA_VERSION).contains(&version) {
        return Err(AppError::Storage(StorageError::Sqlite(format!(
            "unsupported sqlite schema user_version: {version}"
        ))));
    }
    if version == CURRENT_SCHEMA_VERSION {
        return Ok(());
    }

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("begin migration: {e}"))))?;

    let apply = (|| -> Result<(), AppError> {
        if version < 1 {
            conn.execute_batch(SCHEMA_V1_SQL).map_err(|err| {
                AppError::Storage(StorageError::Sqlite(format!("apply v1 schema: {err}")))
            })?;
        }
        if version < 2 {
            conn.execute_batch(MIGRATION_V2_SQL).map_err(|err| {
                AppError::Storage(StorageError::Sqlite(format!("apply v2 migration: {err}")))
            })?;
        }
        if version < 3 {
            conn.execute_batch(MIGRATION_V3_SQL).map_err(|err| {
                AppError::Storage(StorageError::Sqlite(format!("apply v3 migration: {err}")))
            })?;
        }
        if version < 4 {
            conn.execute_batch(MIGRATION_V4_SQL).map_err(|err| {
                AppError::Storage(StorageError::Sqlite(format!("apply v4 migration: {err}")))
            })?;
            backfill_v4_metadata(conn)?;
        }
        if version < 5 {
            conn.execute_batch(MIGRATION_V5_SQL).map_err(|err| {
                AppError::Storage(StorageError::Sqlite(format!("apply v5 migration: {err}")))
            })?;
        }
        Ok(())
    })();

    if let Err(err) = apply {
        let _ = conn.execute_batch("ROLLBACK;");
        return Err(err);
    }

    conn.execute_batch("COMMIT;")
        .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("commit migration: {e}"))))?;
    Ok(())
}
