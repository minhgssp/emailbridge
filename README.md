# EmailBridge + `/fac-email`

[![CI](https://github.com/minhgssp/emailbridge/actions/workflows/ci.yml/badge.svg)](https://github.com/minhgssp/emailbridge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Language:** English | [Tiếng Việt (README.vi.md)](README.vi.md)

> [!NOTE]
> **Language Notice:** The current `v4.2.0` release ships with a **Vietnamese-first** embedded Preact Web UI (`+ Kết nối Gmail`, `Tạo link đăng nhập Google`), Vietnamese human-readable CLI output (`stats` / `[SEC_ALERT]`), and a `[Tri thức` default prefix for knowledge-thread metrics (`db_reader.rs`). Full `en/vi` UI & CLI localization and a language-neutral `triage_category` column are scheduled for **`v4.3.0`**.

**EmailBridge** is a self-hosted, Zero-Trust **Gmail-to-SQLite bridge daemon** written in Rust (`Axum` + `SQLite FTS5` + embedded `Preact` Web UI), paired with **`/fac-email`** — a portable, zero-external-dependency Python CLI and [AAIF Agent Skill](skills/fac-email/SKILL.md) that lets AI coding agents triage thousands of emails safely without direct delete or send authority.

Instead of giving an LLM raw OAuth tokens or unrestricted MCP access to delete or email external contacts, EmailBridge keeps Gmail state in an encrypted local vault + WAL SQLite database on your own Linux box (accessible securely over **Tailscale Serve HTTPS**), exposes scrubbed plain text in `<= 3`-thread batches, and locks every irreversible action behind CEO browser approval.

---

## Key Features

- **Local Gmail Vault (`SQLite v3` + Dual `FTS5`):** Mirrors up to 25 Gmail accounts locally (`unicode61 remove_diacritics 2` + `trigram` FTS5 indexes) with precomputed thread sizes, remote message totals, and Gmail web deep links.
- **Strict Role Separation (AI vs. CEO):**
  - **AI Agent (`Bearer AI_AGENT_TOKEN`):** Read-only search, `<= 3`-thread triage batches, `ai_priority` / `proposed_action` tagging, `user` label management, and `pending_ceo` draft staging (`20`/hr limit), protected by a `bearer_limiter` (`5` failed attempts -> `429` for `900s`).
  - **CEO (`eb_session` cookie + `Argon2id` + `HMAC-SHA256` CSRF + `Tailscale-User-Login`):** Exclusive control over OAuth onboarding, bulk archive/trash execution (`batch-triage`), draft approval/sending, and emergency `KILL_SWITCH` (`normal` / `read_only` / `full_freeze`).
- **9-Field `SecretScrubber` & Prompt-Injection Guard:** Masks Bearer tokens, Google refresh tokens, URL tokens, OTP codes, and strips untrusted prompt-injection markers before email text reaches any AI endpoint.
- **Streaming Encrypted Backups (`EncryptorBE32<Aes256Gcm>`):** Produces `.db.enc` snapshots in `64 KiB` streaming chunks (`<= 4 MiB` peak RAM overhead) via `systemd` timer, with `master.key` (`0400`, `root:root`) injected exclusively via `LoadCredential`.
- **Minimal Bulk-Triage Preact UI:** Embedded directly into the single Rust binary (`rust-embed`): sync progress cards, disk telemetry, category tabs (`Triage`), one-click bulk approval, and guided `+ Connect Gmail` OAuth2 PKCE onboarding.
- **Portable `/fac-email` Agent Skill:** AAIF-compatible skill + stdlib-only Python CLI (`fac_email_cli.py`) with `--dry-run`, sliding draft deduplication, and `MAX_FIX_ROUNDS = 3` anti-loop circuit breaker.

---

## Architecture

```mermaid
flowchart LR
    G["Gmail API (HTTP/2 OAuth2 PKCE)"] <-->|"2-Way Sync Actor"| CORE["EmailBridge Rust Daemon<br/>(SQLite WAL v3 + FTS5)"]
    CORE -->|"Encrypted 64 KiB Stream"| BK[".db.enc Backups"]
    CORE -->|"Embedded Preact UI"| TS["Tailscale Serve HTTPS :7840<br/>(/run/emailbridge/http.sock)"]
    TS <-->|"CEO Browser Session + CSRF"| CEO["CEO Bulk Triage & Approval UI"]
    TS <-->|"Bearer AI_AGENT_TOKEN<br/>(Scrubbed <= 3 threads)"| CLI["fac_email_cli.py<br/>(/fac-email Agent Skill)"]
```

For deeper technical contracts, schema DDL, endpoint permissions, and memory budgets, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [SECURITY.md](SECURITY.md).

---

## Security Policy Matrix (`Role × KILL_SWITCH`)

| Zone | Allowed Commands / Endpoints | Authority |
| :--- | :--- | :--- |
| **Green (Read-Only)** | `doctor`, `accounts`, `stats`, `search`, `triage`, `sec-digest`, `sync --dry-run` | Automatic for AI & CEO |
| **Yellow (Isolated Proposals)** | `sync`, `ai-triage`, `label` (`user`), `draft-create` (`pending_ceo`, cap `20/h`) | AI stages safely; no destructive side effects |
| **Red (Hard-Locked HTTP `403`)** | `mark_read`, `star`, `archive`, `trash`, system labels, `batch-triage`, `approve-send`, `kill-switch`, `oauth/*` | CEO Web Session + CSRF only |

---

## Quickstart

### Prerequisites
- **Server (Linux x86_64/arm64):** Rust `1.80+`, Node.js `20+`, `systemd`, and `tailscale` (with MagicDNS & HTTPS certificates enabled).
- **Client Workstation:** Python `3.10+` (uses Python standard library only — zero `pip` packages needed for runtime CLI).
- **Google Cloud Project:** OAuth2 Desktop/Web credentials (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`). Follow [docs/GOOGLE_OAUTH_SETUP.md](docs/GOOGLE_OAUTH_SETUP.md).

### 1. Build Web UI & Rust Release Binary
```bash
git clone https://github.com/minhgssp/emailbridge.git
cd emailbridge

# Build embedded Preact frontend first (required by rust-embed)
cd web && npm ci && npm run build && cd ..

# Run Rust tests, lint, and compile release binary
cargo test --workspace
cargo build --release --bin emailbridge
cp target/release/emailbridge deploy/linux/emailbridge
```

### 2. Install `systemd` Units & Initialize Encrypted Vault
```bash
# Install service user, directories, units, and binary as root
sudo bash deploy/linux/install_linux_root.sh

# Initialize encrypted vault interactively (zero plaintext secrets stored in bash history)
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
Save the one-time `AI_AGENT_TOKEN` printed by `init-vault`! Set permissions and enable services:
```bash
sudo chown -R emailbridge:tailscale /var/lib/emailbridge
sudo chmod 0700 /var/lib/emailbridge /var/lib/emailbridge/.backup_stage
sudo chmod 0600 /var/lib/emailbridge/credential_vault.enc
sudo chown root:root /etc/emailbridge/master.key && sudo chmod 0400 /etc/emailbridge/master.key
sudo systemctl enable --now emailbridge.service emailbridge-backup.timer
sudo bash deploy/linux/tailscale_serve.sh
```

### 3. Connect Your Workstation & `/fac-email` Skill
Add credentials to `~/.gemini/config/.mcp.env` (or export in your shell):
```dotenv
EMAILBRIDGE_URL=https://<your-host>.ts.net:7840
AI_AGENT_TOKEN=eb_ai_...
```
Copy `skills/fac-email` into your agent's skills directory (for example `~/.agents/skills/fac-email` or `.agents/skills/fac-email`), then test connectivity:
```bash
python skills/fac-email/scripts/fac_email_cli.py doctor --json
python skills/fac-email/scripts/fac_email_cli.py stats
```
Open `https://<your-host>.ts.net:7840` in your browser, unlock with your CEO passphrase, click **`+ Connect Gmail`**, and run your first sync.

---

## Repository Layout

```text
├── crates/
│   ├── emailbridge-core/     # Domain, AES-256-GCM vault & backup, SecretScrubber, SQLite v3 writer/reader, Gmail HTTP/2 sync
│   └── emailbridge-server/   # Axum router, Unix socket server, Argon2id/CSRF/Bearer rate-limiters, embedded Preact assets
├── web/                      # Preact + TypeScript + Vite bulk-triage console & OAuth modal
├── cli/fac_email_cli.py      # Standalone 0-token stdlib Python CLI (SHA-256 synced with skills/fac-email)
├── skills/fac-email/         # Portable AAIF Agent Skill package (SKILL.md, references, templates, pytest suite)
├── deploy/linux/             # Hardened systemd units, daily encrypted backup timer, Tailscale Serve helper
├── tests/                    # Full loopback Python E2E harness (test_e2e_emailbridge.py)
└── docs/                     # Architecture spec & Google OAuth setup guide
```

---

## Contributing & License
- Issues and Pull Requests are welcome. Ensure `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `web` typecheck/build, and both Python `pytest` suites pass before opening a PR.
- Licensed under the [MIT License](LICENSE).
