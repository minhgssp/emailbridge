# EmailBridge Architecture & Storage Reference (`v4.2.0`)

## 1. Crate & Module Topology
- **`crates/emailbridge-core`:**
  - `domain/`: Domain DTOs (`types.rs`), MIME/header normalization (`mime_text.rs`, `normalize.rs`), 9-field secret scrubber (`scrubber.rs`), and Argon2id + AES-256-GCM streaming vault crypto (`vault.rs`).
  - `storage/`: Single-writer command actor (`db_writer.rs` with prioritized `high_prio_tx(64)` before `bulk_tx(256)`), `r2d2_sqlite` read-only pool (`db_reader.rs`, pool size `8`, `query_only = ON`), SQLite schema migrations `v0 -> v3` (`migrations.rs`), `credential_vault.enc` persistence (`vault_store.rs`), and streaming backup manager (`backup.rs`).
  - `sync/`: Two-way Gmail sync state machine (`account_actor.rs`), HTTP/2 transport (`gmail_http2.rs`, `transport.rs`), OAuth2 PKCE manager (`oauth2.rs`), and atomic draft-send reconciliation (`draft_approval.rs`).
- **`crates/emailbridge-server`:**
  - `lib.rs` & `main.rs`: CLI entrypoints (`init-vault`, `serve`, `backup`), `AppState`, `bearer_limiter`, `login_limiter`, `ai_draft_limiter`, and redacting `tracing` writer.
  - `http/`: Axum router (`router.rs`), authentication + CSRF middleware (`auth_mw.rs`, `csrf.rs`), and embedded Preact static assets (`embed_assets.rs`).
- **`web/`:** Preact + TypeScript + Vite SPA built into `web/dist/` and bundled at compile time via `rust-embed`.
- **`cli/` & `skills/fac-email/`:** Identical stdlib Python CLI (`fac_email_cli.py`), AAIF skill descriptor (`SKILL.md`), safety references, and tests.

## 2. SQLite Schema (`PRAGMA user_version = 3`)
- **Core Tables (12 + `system_kv`):** `system_kv`, `accounts`, `labels`, `threads`, `messages`, `recon_seen_ids`, `message_labels`, `thread_labels`, `attachments`, `pending_operations`, `draft_approvals`, `send_idempotency`, `auth_sessions`.
- **Full-Text Indexes (2 `FTS5` virtual tables):**
  - `messages_fts` (`unicode61 remove_diacritics 2`) for accent-folded Vietnamese & English full-text search.
  - `messages_trigram_fts` (`trigram`) for order codes, invoice IDs, and substring matching.
- **Materialized Size Columns (`v3`):** `messages.text_size_bytes` and `threads.total_size_bytes` (`SUM(raw_size_bytes) WHERE deleted_remotely_at IS NULL`) eliminate full-table scans on `/api/v1/threads` and `/api/v1/ops/stats`.

## 3. REST API & Permission Matrix (`/api/v1/*`)

| Endpoint | Method | AI (`Bearer`) | CEO (`Session + CSRF`) | `READ_ONLY` | `FULL_FREEZE` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `/health` | `GET` | Full detail | Full detail | `200 OK` | `200 OK` *(anon `{status:ok}`)* |
| `/api/v1/auth/session` | `GET/POST/DELETE` | `403` | Allowed | `200 / 204` | `200 / 204` |
| `/api/v1/ops/kill-switch` | `POST` | `403` | Allowed | `200 OK` | `200 OK` |
| `/api/v1/ops/sec-digest` | `GET` | Scrubbed | Full | `200 OK` | `423` (AI) / `200` (CEO) |
| `/api/v1/ops/stats` | `GET` | Read-only | Read-only | `200 OK` | `423` (AI) / `200` (CEO) |
| `/api/v1/ops/stats/refresh` | `POST` | Allowed (`60s` cooldown) | Allowed (`CSRF`) | `200 OK` | `423 Locked` |
| `/api/v1/accounts`, `/threads`, `/threads/:pk` | `GET` | Scrubbed | Full | `200 OK` | `423` (AI) / `200` (CEO) |
| `/api/v1/accounts/:id/sync` (`:id = id\|all`) | `POST` | Allowed | Allowed | Pull allowed | `423 Locked` |
| `/api/v1/threads/:pk/ai-note` | `PATCH` | Allowed | Allowed | `423 Locked` | `423 Locked` |
| `/api/v1/threads/:pk/labels` | `POST` | `user` labels only | Allowed | `423 Locked` | `423 Locked` |
| `/api/v1/threads/batch-triage` | `POST` | `403` | Allowed (`<= 200`) | `423 Locked` | `423 Locked` |
| `/api/v1/drafts` | `GET` | Scrubbed | Full | `200 OK` | `423` (AI) / `200` (CEO) |
| `/api/v1/drafts` | `POST` | Allowed (`20/hr`) | Allowed | `423 Locked` | `423 Locked` |
| `/api/v1/drafts/:id`, `batch-dismiss`, `approve-send` | `PATCH/POST` | `403` | Allowed | `423 Locked` | `423 Locked` |
| `/api/v1/accounts/oauth/start`, `complete` | `POST` | `403` | Allowed | `423 Locked` | `423 Locked` |

## 4. Resource Budget (`MemoryMax=512M`)
- `global_fetch_semaphore(8)` (`format=full <= 4 MiB` JSON; auto-fallback to `format=metadata` above `4 MiB`): `<= 64 MiB` peak fetch working set.
- Async server + WAL page cache baseline: `<= 150 MiB`.
- `BackupManager` `64 KiB` streaming cipher: `<= 4 MiB`.
- `argon2_semaphore(2)` (`Argon2id`): `<= 128 MiB`.
- Combined theoretical upper bound: `~346 MiB < 512M`.
