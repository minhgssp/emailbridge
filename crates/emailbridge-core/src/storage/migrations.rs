use crate::domain::types::{AppError, StorageError};
use rusqlite::Connection;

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

/// Applies SQLite schema migrations up to `PRAGMA user_version = 3` inside atomic transactions.
pub fn run_migrations(conn: &Connection) -> Result<(), AppError> {
    let version: i64 = conn
        .query_row("PRAGMA user_version;", [], |row| row.get(0))
        .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("read user_version: {e}"))))?;

    match version {
        0 => {
            conn.execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("begin migration: {e}"))))?;
            if let Err(err) = conn.execute_batch(SCHEMA_V1_SQL) {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(AppError::Storage(StorageError::Sqlite(format!(
                    "apply v1 schema: {err}"
                ))));
            }
            if let Err(err) = conn.execute_batch(MIGRATION_V2_SQL) {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(AppError::Storage(StorageError::Sqlite(format!(
                    "apply v2 migration: {err}"
                ))));
            }
            if let Err(err) = conn.execute_batch(MIGRATION_V3_SQL) {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(AppError::Storage(StorageError::Sqlite(format!(
                    "apply v3 migration: {err}"
                ))));
            }
            conn.execute_batch("COMMIT;")
                .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("commit migration: {e}"))))?;
            Ok(())
        }
        1 => {
            conn.execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("begin v2 migration: {e}"))))?;
            if let Err(err) = conn.execute_batch(MIGRATION_V2_SQL) {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(AppError::Storage(StorageError::Sqlite(format!(
                    "apply v2 migration: {err}"
                ))));
            }
            if let Err(err) = conn.execute_batch(MIGRATION_V3_SQL) {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(AppError::Storage(StorageError::Sqlite(format!(
                    "apply v3 migration: {err}"
                ))));
            }
            conn.execute_batch("COMMIT;")
                .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("commit v2->v3 migration: {e}"))))?;
            Ok(())
        }
        2 => {
            conn.execute_batch("BEGIN IMMEDIATE;")
                .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("begin v3 migration: {e}"))))?;
            if let Err(err) = conn.execute_batch(MIGRATION_V3_SQL) {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(AppError::Storage(StorageError::Sqlite(format!(
                    "apply v3 migration: {err}"
                ))));
            }
            conn.execute_batch("COMMIT;")
                .map_err(|e| AppError::Storage(StorageError::Sqlite(format!("commit v3 migration: {e}"))))?;
            Ok(())
        }
        3 => Ok(()),
        other => Err(AppError::Storage(StorageError::Sqlite(format!(
            "unsupported sqlite schema user_version: {other}"
        )))),
    }
}
