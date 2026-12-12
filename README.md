# EmailBridge + `/fac-email` (`v4.3.0`)

[![CI](https://github.com/minhgssp/emailbridge/actions/workflows/ci.yml/badge.svg)](https://github.com/minhgssp/emailbridge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Language:** English | [Tiếng Việt (README.vi.md)](README.vi.md)

**EmailBridge `v4.3.0`** is a self-hosted, Agent-First, Zero-Trust **Gmail-to-SQLite bridge daemon** written in Rust (`Axum` + `SQLite v5 FTS5` + embedded `Preact` Web UI), paired with **`/fac-email`** — a 32-command stdlib-only Python CLI and [AAIF Agent Skill](skills/fac-email/SKILL.md).

Instead of giving an LLM raw Gmail OAuth tokens or unrestricted MCP access to delete or email external contacts, EmailBridge mirrors mailboxes into an encrypted local vault + WAL SQLite database on your Linux host (exposed over **Tailscale Serve HTTPS**), delivers scrubbed content in small batches, keeps a 4-tab bilingual (`VI`/`EN`) CEO Review Cockpit, and enforces policy-gated sending with dual-token isolation.

---

## Key Features (`v4.3.0`)

- **Local Gmail Vault (`SQLite v5` + Dual `FTS5`):** Mirrors up to 25 Gmail accounts locally (`unicode61 remove_diacritics 2` + `trigram` FTS5 indexes), tracks `triage_category`, `ai_summary`, `ai_rationale`, `ai_confidence`, `action_due_at`, `sender_profiles`, `agent_action_log`, and supports `ai-triage-batch` (`1..50`).
- **Dual-Token Separation & `rotate-ai-tokens`:**
  - `AI_INTERACTIVE_TOKEN` (`eb_ai_int_...`): For interactive chat sessions (`--token-role interactive`); allowed to trigger `chat_confirm_standard` only when CEO enables it (`>= 3s` cooldown, exact `content_sha256`, `5/h` cap).
  - `AI_BACKGROUND_TOKEN` / legacy `AI_AGENT_TOKEN` (`eb_ai_bg_...`): Fail-closed background token (`403 non_interactive_denied` on `chat_confirm_standard`); only `scheduled_profile` or CEO-approved `whitelist` routes are permitted.
- **3-Route `SendPolicyEngine` (Z3 SMT Proven):**
  - `scheduled_profile`: Exact RFC 5322 recipient set lock (`locked_to`) + SQLite partial unique cycle index (`idx_policy_cycle_dedup` blocking retries on `in_flight`/`sent`/`uncertain`).
  - `whitelist`: Strict anti-spoof RFC 5322 parser + exact `whitelist_email` / `whitelist_domain` matching (`30/h` default per rule). Unmatched recipients always fail closed with `403 policy_requires_ceo_web`.
  - `chat_confirm_standard`: Requires interactive token + CEO Web toggle ON + `3s` cooling period + SHA-256 content match + `5/h` cap.
- **Rich Markdown Drafts & Isolated Attachments:** AI stages Markdown drafts (`pulldown-cmark` + `ammonia` sanitization, sandboxed preview `iframe`, `Bcc` hard-blocked `422`), uploads `<= 10 MiB` attachments (`<= 5` per draft), replies all / forwards with message attachments, and downloads received attachments marked `"untrusted_content": true`.
- **9-Field `SecretScrubber` & Streaming Encrypted Backups (`EncryptorBE32<Aes256Gcm>`):** Redacts OTPs, Bearer/OAuth tokens, and prompt-injection markers; creates `.db.enc` snapshots in `64 KiB` streaming chunks (`<= 4 MiB` peak RAM) via `systemd` timer.
- **4-Tab Bilingual CEO Web Cockpit (`VI` / `EN`):** Embedded via `rust-embed` (`1. AI Review Queue`, `2. AI Draft Queue`, `3. AI Audit & Activity`, `4. Senders & Settings` with CEO Send Policy CRUD).

---

## Architecture

```mermaid
flowchart LR
    G["Gmail API (HTTP/2 OAuth2 PKCE)"] <-->|"2-Way Sync Actor"| CORE["EmailBridge Rust Daemon<br/>(SQLite WAL v5 + FTS5 + SendPolicyEngine)"]
    CORE -->|"Encrypted 64 KiB Stream"| BK[".db.enc Backups"]
    CORE -->|"Embedded Preact UI (4 Tabs)"| TS["Tailscale Serve HTTPS :7840<br/>(/run/emailbridge/http.sock)"]
    TS <-->|"CEO Browser Session + CSRF"| CEO["CEO Cockpit & Policy Rules"]
    TS <-->|"AI_INTERACTIVE / AI_BACKGROUND<br/>(32 CLI cmds, scrubbed)"| CLI["fac_email_cli.py<br/>(/fac-email Agent Skill)"]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/GOOGLE_OAUTH_SETUP.md](docs/GOOGLE_OAUTH_SETUP.md), and [SECURITY.md](SECURITY.md) for DDL, API matrix, and threat-model details.

---

## Quickstart

### Prerequisites
- **Server (Linux x86_64/arm64):** Rust `1.80+`, Node.js `20+`, `systemd`, and `tailscale` (MagicDNS & HTTPS certificates enabled).
- **Client Workstation:** Python `3.10+` (uses Python standard library only — zero external `pip` dependencies).
- **Google Cloud Project:** OAuth2 Desktop/Web credentials (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`). Follow [docs/GOOGLE_OAUTH_SETUP.md](docs/GOOGLE_OAUTH_SETUP.md).

### 1. Build Web UI & Rust Release Binary
```bash
git clone https://github.com/minhgssp/emailbridge.git
cd emailbridge

# Build embedded Preact frontend first (required by rust-embed)
cd web && npm ci && npm run build && cd ..

# Run Rust tests, clippy, and compile release binary
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --bin emailbridge
cp target/release/emailbridge deploy/linux/emailbridge
```

### 2. Install `systemd` Units & Initialize Vault
```bash
sudo bash deploy/linux/install_linux_root.sh

IFS= read -rsp "CEO Vault Passphrase: " EMAILBRIDGE_CEO_PASSPHRASE; echo
IFS= read -rp  "GOOGLE_CLIENT_ID: " GOOGLE_CLIENT_ID
IFS= read -rsp "GOOGLE_CLIENT_SECRET: " GOOGLE_CLIENT_SECRET; echo
export EMAILBRIDGE_CEO_PASSPHRASE GOOGLE_CLIENT_ID GOOGLE_CLIENT_SECRET
sudo --preserve-env=EMAILBRIDGE_CEO_PASSPHRASE,GOOGLE_CLIENT_ID,GOOGLE_CLIENT_SECRET \
  /usr/local/bin/emailbridge init-vault \
  --tailscale-user "<you@your-tailnet>" \
  --allowed-origin "https://<your-host>.ts.net:7840"
unset EMAILBRIDGE_CEO_PASSPHRASE GOOGLE_CLIENT_ID GOOGLE_CLIENT_SECRET
```
Save the one-time `ai_interactive_token` and `ai_background_token` printed by `init-vault`! Set permissions and start services:
```bash
sudo chown -R emailbridge:tailscale /var/lib/emailbridge
sudo chmod 0700 /var/lib/emailbridge /var/lib/emailbridge/.backup_stage /var/lib/emailbridge/.draft_uploads
sudo chmod 0600 /var/lib/emailbridge/credential_vault.enc
sudo chown root:root /etc/emailbridge/master.key && sudo chmod 0400 /etc/emailbridge/master.key
sudo systemctl enable --now emailbridge.service emailbridge-backup.timer
sudo bash deploy/linux/tailscale_serve.sh
```
Upgrading from `v4.2.0`? After swapping `/usr/local/bin/emailbridge` and restarting `emailbridge.service`, run `sudo emailbridge rotate-ai-tokens --role interactive` to mint `AI_INTERACTIVE_TOKEN` while preserving existing OAuth accounts.

### 3. Connect Your Workstation & `/fac-email` Skill
Add credentials to `~/.gemini/config/.mcp.env` (or export in your shell):
```dotenv
EMAILBRIDGE_URL=https://<your-host>.ts.net:7840
AI_INTERACTIVE_TOKEN=eb_ai_int_...
AI_BACKGROUND_TOKEN=eb_ai_bg_...
```
Copy `skills/fac-email` into your agent's skills directory, then verify:
```bash
python skills/fac-email/scripts/fac_email_cli.py capabilities --json
python skills/fac-email/scripts/fac_email_cli.py doctor --json
```
Open `https://<your-host>.ts.net:7840`, unlock with your CEO passphrase, click **`+ Connect Gmail`**, and configure optional SendPolicy rules under **Tab 4 (`Senders & Settings`)**.

---

## Repository Layout

```text
├── crates/
│   ├── emailbridge-core/     # Domain, SendPolicyEngine, AES-256-GCM vault/backup, SecretScrubber, SQLite v5, Gmail HTTP/2
│   └── emailbridge-server/   # Axum router, dual-token auth, Argon2id/CSRF limiters, rotate-ai-tokens, embedded Preact UI
├── web/                      # Preact + TypeScript + Vite 4-tab CEO Cockpit (bilingual VI/EN)
├── cli/fac_email_cli.py      # Standalone 32-command stdlib Python CLI (SHA-256 synced with skills/fac-email)
├── skills/fac-email/         # Portable AAIF Agent Skill package (SKILL.md v2.1.0, references, templates, pytest suite)
├── deploy/linux/             # Hardened systemd units, daily encrypted backup timer, Tailscale Serve helper
├── tests/                    # Full loopback Python E2E harness (test_e2e_emailbridge.py)
└── docs/                     # Architecture spec & Google OAuth setup guide
```

---

## Contributing & License
- Issues and Pull Requests are welcome. Ensure `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `web` typecheck/build, and both Python `pytest` suites pass before opening a PR.
- Licensed under the [MIT License](LICENSE).
