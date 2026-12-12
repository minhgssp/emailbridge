# EmailBridge `v4.3.0` CLI Protocol & Safety Guardrails

## 1. Transport & Environment Resolution

- **Environment variables (`os.environ` first, fallback `~/.gemini/config/.mcp.env`):**
  1. `AI_INTERACTIVE_TOKEN`: High-privilege Bearer token for interactive chat (`--token-role interactive`), required for `chat_confirm_standard`.
  2. `AI_BACKGROUND_TOKEN` / `AI_AGENT_TOKEN`: Fail-closed background token (`--token-role background`), blocked (`403 non_interactive_denied`) on `chat_confirm_standard`.
  3. `EMAILBRIDGE_URL`: Tailscale Serve HTTPS endpoint (`https://<your-tailscale-host>.ts.net:7840`).
  4. `EMAILBRIDGE_SOCKET`: AF_UNIX socket path on local Linux hosts (default `/run/emailbridge/http.sock`).
  5. `EMAILBRIDGE_OUTPUT`: Set `json` to default stdout formatting to JSON.
- **Transport Precedence:** `--socket` > `--base-url` > `EMAILBRIDGE_URL` > `EMAILBRIDGE_SOCKET` > `/run/emailbridge/http.sock`.
- **TLS Enforcement:** Plain `http://` is permitted only on loopback (`127.0.0.1`, `localhost`, `::1`); remote hosts require `https://`.

## 2. 32 CLI Subcommands & 3-Route SendPolicy

- **Account/Sync/Search (12):** `capabilities`, `doctor`, `accounts`, `stats`, `sec-digest`, `sync`, `search` (`>= 1` filter), `triage` (`limit <= 3`), `thread-read`, `resolve-url`, `attachment-list`, `attachment-get`.
- **Profiles/Labels/Triage (9):** `sender-stats`, `sender-profile-list`, `sender-profile-set`, `ai-triage`, `ai-triage-batch` (`1..50`), `label-list`, `label-create`, `label-rename`, `label`.
- **Drafts, Audit & Policy Send (11):** `draft-list`, `draft-get`, `draft-attach`, `draft-create`, `draft-update`, `draft-dismiss`, `audit-log`, `feedback-list`, `policy-list`, `policy-check`, `draft-send`.
- **SendPolicy Routes:**
  - `scheduled_profile`: Strict RFC 5322 recipient set equality against CEO `locked_to` + unique `(rule_id, cycle_key)` dedup lock across `in_flight`/`sent`/`uncertain`.
  - `whitelist`: Every `To`/`CC` recipient must strictly parse (no display-name spoof) and match an enabled `whitelist_email` or exact `whitelist_domain` rule (`30/h` default cap).
  - `chat_confirm_standard`: Requires `AI_INTERACTIVE_TOKEN`, CEO Web toggle ON, `>= 3s` edit cooldown, exact `expected_content_sha256`, and `5/h` cap.

## 3. HTTP Error Mapping & Circuit Breaker (`MAX_FIX_ROUNDS = 3`)

| Status | Meaning | Required Agent Action |
| :---: | :--- | :--- |
| `401` | Invalid or missing Bearer token | Stop immediately; inspect `.mcp.env` (never print token values). |
| `403` | Hard-locked role / `policy_requires_ceo_web` / `non_interactive_denied` | Do not retry; hand over to CEO Web Cockpit approval queue. |
| `409` | State conflict (`synced_externally`, `cycle_key` dup, cooldown, or `sha256` mismatch) | Reload latest server state via `draft-get` / `policy-check` before retrying. |
| `422` | Invalid payload (`Bcc` present, Markdown XSS, invalid RFC 5322 header) | Fix inputs locally; `422` never increments the retry circuit breaker. |
| `423` | `KILL_SWITCH` (`read_only` or `full_freeze`) | Halt blocked writes and surface alert in `sec-digest`. |
| `429` | Per-route or global hourly cap reached (`30/h` global, `5/h` chat_confirm, `20/h` drafts) | Defer send to next window and summarize backlog to CEO. |
