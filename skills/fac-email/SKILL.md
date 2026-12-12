---
name: fac-email
version: 1.0.0
user-invocable: true
license: MIT
compatibility: "Python 3.10+, HTTPS Tailscale Serve or AF_UNIX to EmailBridge"
description: "Operate a Zero-Trust local Gmail SQLite vault via 0-token Python CLI: inspect sync stats, search FTS5 threads, triage batches safely (<= 3 threads), manage user labels, and create CEO-approved drafts."
argument-hint: '[doctor|accounts|stats|sync|search|triage|ai-triage|label|draft-create|sec-digest] [params]'
metadata:
  standard: AAIF-agentskills.io
  backend: EmailBridge v4.2.0
---

# `/fac-email` — AI Agent Skill for EmailBridge

## 1. Purpose & Safety Boundary
- **Role:** Operate a local Gmail SQLite vault (`<= 25` mailboxes) for bulk AI triage, FTS5 search, user-label tagging, draft preparation (`pending_ceo`), and compact executive digests (`<= 30` lines).
- **Hard Security Isolation:** The AI uses `AI_AGENT_TOKEN` (`Bearer`). Destructive actions (`trash`, `archive`, `mark_read`, system labels, `approve-send`, `oauth/*`, `kill-switch`) are hard-locked to HTTP `403` on the Rust backend and require CEO authentication via the Preact Web UI.

## 2. Intent Routing

| User Intent | Branch | Standard `0`-Token CLI Command | Boundary |
| :--- | :--- | :--- | :--- |
| Check daemon health, accounts, sync progress & disk size | `STATS` | `doctor --json` / `accounts` / `stats --refresh` | Do not edit `systemd` units directly |
| Sync Gmail mailboxes or search local SQLite threads | `SYNC_SEARCH` | `sync --account ...` / `search --query ...` | Non-email channels are out of scope |
| Triage clean scrubbed batches (`<= 3` threads/turn) | `TRIAGE` | `triage --limit 3 --json` -> `ai-triage` | Single live web send requires CEO UI |
| Apply user labels or prepare CEO draft | `DRAFT` | `label` / `draft-create --dry-run` | Never send or delete directly |
| Export compact digest or token alert summary | `SEC_DIGEST` | `sec-digest --max-lines 30 --json` | Max `30` lines; zero raw secrets |

## 3. `0`-Token CLI Reference (`scripts/fac_email_cli.py`)

Prefer `--json` and always test write workflows with `--dry-run` first:
1. `doctor`: Check `/health` with auth (`kill_switch_mode`, `accounts_total`, `needs_reauth_accounts`, `oldest_sync_age_secs`, `last_backup_age_secs`, `pending_ops_count`).
2. `accounts`: List connected Gmail mailboxes with message/thread progress and raw Gmail byte counts.
3. `stats [--refresh]`: Inspect local vs Gmail sync coverage `%`, raw vs clean UTF-8 text sizes, and Linux SQLite DB + WAL size (`--refresh` fetches latest totals from Gmail `/profile`).
4. `sync [--account <id|all>] [--dry-run]`: Trigger background two-way sync into SQLite.
5. `search [--query <str>] [--account <id>] [--label <id>] [--priority <P0..P3>] [--proposed <none|archive|trash>] [--note-prefix <str>] [--since <epoch>] [--limit <n>]`: FTS5 search and filtered group inspection (requires at least 1 filter).
6. `triage [--account <id>] [--cursor <tok>] [--limit 3]`: Fetch `<= 3` threads with `latest_text` scrubbed by `SecretScrubber`.
7. `ai-triage --thread <pk> --priority <P0..P3> --proposed <none|archive|trash> [--note ...] [--dry-run]`: Record triage priority, proposed cleanup action, and note.
8. `label --thread <pk> --op <add_label|remove_label> --label-id <id> [--dry-run]`: Add or remove `label_type = 'user'` labels.
9. `draft-create --account <id> [--thread <pk>] --subject <str> --body-file <path> [--to ...] [--dry-run]`: Create a `pending_ceo` draft (auto-selects `COALESCE(reply_to_addr, from_addr)` when `--to` is omitted).
10. `sec-digest [--max-lines 30]`: Emit `<= 30` lines for executive briefing.

## 4. Three-Zone Security Policy

| Zone | Execution Rule | Operations |
| :--- | :--- | :--- |
| **Green** | Automatic execution | `doctor`, `accounts`, `stats`, `search`, `triage`, `sec-digest`, `sync --dry-run` |
| **Yellow** | Isolated proposals/drafts; supports `--dry-run` | `sync`, `ai-triage`, `label` (`user`), `draft-create` (`pending_ceo`, cap `20`/hr) |
| **Red** | Hard HTTP `403` blocked for AI; CEO-only UI | `mark_read`, `star`, `archive`, `trash`, system labels, `approve-send`, `batch-triage`, `kill-switch`, `oauth/*` |

## 5. References & Templates
- [CLI Protocol & Safety Rules](references/01_emailbridge_cli_and_safety_protocol.md)
- [Workstation Connection & Gmail OAuth Onboarding](references/02_server_setup_and_oauth_onboarding.md)
- [Google Cloud OAuth2 Setup Guide](https://github.com/minhgssp/emailbridge/blob/main/docs/GOOGLE_OAUTH_SETUP.md)
- [Executive Digest Template](templates/sec_digest_template.md)

## 6. Gotchas
- **Strict `<= 3` Batch Context:** Never pass `--limit > 3` to `triage`; keep AI review windows focused.
- **Anti-Loop Circuit Breaker (`MAX_FIX_ROUNDS = 3`):** After `3` consecutive errors on the same command, the CLI trips its retry guard; reset only after root-cause verification via `--reset-retry-guard --approval-ref <CEO-REF>`.
- **Zero Raw HTML or Guessed Recipients:** Read scrubbed `latest_text` only; omit `--to` on replies so the backend resolves `COALESCE(reply_to_addr, from_addr)`.
- **Sliding Draft Deduplication:** Tracks SHA-256 over `(account_id, thread_pk, subject, to_addrs, cc_addrs, body_text)` across recent drafts alongside `Idempotency-Key`.
- **Zero Secrets:** Load `AI_AGENT_TOKEN` from environment variables or `~/.gemini/config/.mcp.env`; never echo tokens into logs or outputs.
