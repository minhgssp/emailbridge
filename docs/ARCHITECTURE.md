# EmailBridge Architecture & Storage Reference (`v4.3.0`)

## 1. Crate & Module Topology
- **`crates/emailbridge-core`:**
  - `domain/`: Domain DTOs & error contracts (`types.rs`), Markdown sanitization & strict header checks (`mime_text.rs`), Vietnamese accent folding (`normalize.rs`), 9-field secret & prompt-injection scrubber (`scrubber.rs`), and Argon2id + AES-256-GCM streaming vault crypto (`vault.rs`).
  - `storage/`: Single-writer command actor (`db_writer.rs` with prioritized `high_prio_tx(64)` before `bulk_tx(256)`), `r2d2_sqlite` read-only pool (`db_reader.rs`, pool size `8`, `query_only = ON`), SQLite schema migrations `v0 -> v5` (`migrations.rs`), `credential_vault.enc` persistence (`vault_store.rs` with `ai_interactive_token_sha256`, `ai_background_token_sha256`, and fail-closed legacy fallback), `DraftUploadDiskStore`, and streaming backup manager (`backup.rs`).
  - `sync/`: Two-way Gmail sync state machine (`account_actor.rs`), HTTP/2 transport (`gmail_http2.rs`, `transport.rs`), OAuth2 PKCE manager (`oauth2.rs`), atomic draft-send reconciliation (`draft_approval.rs`), and 3-route `SendPolicyEngine` (`send_policy.rs`).
- **`crates/emailbridge-server`:**
  - `lib.rs` & `main.rs`: CLI entrypoints (`init-vault`, `rotate-ai-tokens`, `serve`, `backup`), `AppState`, per-role Bearer/CSRF/login rate limiters, and redacting `tracing` writer.
  - `http/`: Axum router (`router.rs`), dual-token auth + CSRF middleware (`auth_mw.rs`, `csrf.rs`), and embedded Preact static assets (`embed_assets.rs`).
- **`web/`:** Preact + TypeScript + Vite 4-tab bilingual (`VI`/`EN`) SPA compiled into `web/dist/` and bundled at compile time via `rust-embed`.
- **`cli/` & `skills/fac-email/`:** Identical 32-command stdlib Python CLI (`fac_email_cli.py`), AAIF skill descriptor (`SKILL.md v2.1.0`), safety references, and `pytest` suite.

## 2. SQLite Schema (`PRAGMA user_version = 5`)
- **Core & Policy Tables (`v0..v5`):** `system_kv`, `accounts`, `labels`, `threads`, `messages`, `recon_seen_ids`, `message_labels`, `thread_labels`, `attachments`, `pending_operations`, `draft_approvals`, `send_idempotency`, `auth_sessions`, `sender_profiles`, `agent_action_log`, `draft_uploads`, `send_policy_rules` (`max_per_hour DEFAULT 30`, `max_per_day DEFAULT 50`), and `send_policy_audit_log`.
- **Idempotency & Deduplication Indexes:**
  - `idx_policy_cycle_dedup`: Partial unique index `ON send_policy_audit_log(rule_id, cycle_key) WHERE cycle_key IS NOT NULL AND status IN ('in_flight', 'sent', 'uncertain')`.
  - Dual `FTS5` virtual tables: `messages_fts` (`unicode61 remove_diacritics 2`) and `messages_trigram_fts` (`trigram`).

## 3. REST API & Permission Matrix (`/api/v1/*`)

| Endpoint | Method | AI (`Bearer`) | CEO (`Session + CSRF`) | `READ_ONLY` | `FULL_FREEZE` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `/health` | `GET` | Full detail | Full detail | `200 OK` | `200 OK` *(anon `{status:ok}`)* |
| `/api/v1/ops/capabilities` | `GET` | Phase/limits (`32` cmds) | Full | `200 OK` | `200 OK` |
| `/api/v1/auth/session`, `/ops/kill-switch` | `GET/POST/DELETE` | `403` | Allowed | `200 / 204` | `200 / 204` |
| `/api/v1/ops/sec-digest`, `/ops/stats` | `GET` | Scrubbed + `[AUTO_SENT]` | Full | `200 OK` | `423` (AI) / `200` (CEO) |
| `/api/v1/accounts/:id/sync`, `/ops/stats/refresh` | `POST` | Allowed | Allowed | Pull allowed | `423 Locked` |
| `/api/v1/threads`, `/threads/:pk`, `/resolve-url` | `GET` | Scrubbed | Full | `200 OK` | `423` (AI) / `200` (CEO) |
| `/api/v1/attachments/:id/download` | `GET` | Streamed (`<= 15 MiB`) | Streamed | `200 OK` | `423` (AI) / `200` (CEO) |
| `/api/v1/threads/:pk/ai-note`, `/ai-triage-batch` | `PATCH/POST` | Allowed (`<= 50`) | Allowed | `423 Locked` | `423 Locked` |
| `/api/v1/threads/:pk/ceo-review`, `/batch-triage` | `POST` | `403` | Allowed | `423 Locked` | `423 Locked` |
| `/api/v1/accounts/:id/labels*`, `/threads/:pk/labels` | `GET/POST/PATCH` | `user` labels only | Allowed | `423` writes | `423` (AI) / `423` writes |
| `/api/v1/senders/profiles`, `/ops/senders/top` | `GET/PUT` | Allowed (scrubbed) | Allowed | `423` PUT | `423` (AI) / `423` PUT |
| `/api/v1/ops/send-policies/active` | `GET` | Read-only | Read-only | `200 OK` | `423` (AI) / `200` (CEO) |
| `/api/v1/ops/send-policies*`, `/chat-confirm` | `GET/POST/PATCH/PUT/DELETE` | `403` | Allowed | `423` mutations | `423` mutations |
| `/api/v1/drafts`, `/drafts/attachments`, `/drafts/:id` | `GET/POST/PATCH/dismiss` | Own drafts (`20/h`) | Full | `423` writes | `423` (AI) / `423` writes |
| `/api/v1/drafts/:id/policy-check` | `POST` | Allowed | Allowed | `200 OK` | `423` (AI) / `200` (CEO) |
| `/api/v1/drafts/:id/policy-send` | `POST` | Dual-token + 3-route enforced | `403` *(use `/approve-send`)* | `423 Locked` | `423 Locked` |
| `/api/v1/drafts/:id/approve-send`, `/batch-dismiss` | `POST` | `403` | Allowed | `423 Locked` | `423 Locked` |

## 4. Resource Budget (`MemoryMax=512M`)
- `global_fetch_semaphore(8)` (`format=full <= 4 MiB` JSON; auto-fallback to `format=metadata` above `4 MiB`): `<= 64 MiB` peak fetch working set.
- Async server + WAL page cache + `DraftUploadDiskStore` disk streaming: `<= 150 MiB`.
- `BackupManager` `64 KiB` streaming cipher: `<= 4 MiB`.
- `argon2_semaphore(2)` (`Argon2id`): `<= 128 MiB`.
- Combined theoretical upper bound: `~346 MiB < 512M`.
