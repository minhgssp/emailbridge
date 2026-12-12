# Security Policy & Architecture Model

## Supported Version
| Version | Status |
| :--- | :--- |
| `4.3.x` (`PRAGMA user_version = 5`) | Actively maintained |
| `4.2.x` (`PRAGMA user_version = 3`) | Superseded (upgrade to `4.3.x` + `rotate-ai-tokens`) |

## Security Boundaries by Design

1. **Dual-Token AI Isolation, 3-Route SendPolicy & CEO Auth (`crates/emailbridge-server/src/http/auth_mw.rs`)**
   - **Dual AI Tokens (`Authorization: Bearer <token>`):** Verified via SHA-256 constant-time equality (`subtle::ConstantTimeEq`) against hashed credentials in `credential_vault.enc` and guarded by `bearer_limiter` (`5` consecutive failures lock out `900s` with `429 Too Many Requests`).
     - `AI_INTERACTIVE_TOKEN` (`eb_ai_int_...`): Interactive chat sessions (`--token-role interactive`); allowed to use `chat_confirm_standard` only when the CEO Web toggle is explicitly enabled (`>= 3s` cooldown, exact `content_sha256` TOCTOU lock, `5/h` cap).
     - `AI_BACKGROUND_TOKEN` (`eb_ai_bg_...`, or legacy `AI_AGENT_TOKEN`): Fail-closed background token (`403 non_interactive_denied` on `chat_confirm_standard`); restricted to `scheduled_profile` or CEO-approved `whitelist` routes.
   - **3-Route `SendPolicyEngine` (`crates/emailbridge-core/src/sync/send_policy.rs`):** Enforces `scheduled_profile`, strict anti-spoof RFC 5322 `whitelist` (`30/h` default per rule), and `chat_confirm_standard`. Unmatched external sends always fail closed with `403 policy_requires_ceo_web`; AI remains blocked (`403 Forbidden`) from deleting messages, mutating system labels, modifying drafts via `PATCH`, toggling the kill-switch, or completing OAuth flows.
   - **CEO Session (`eb_session` HttpOnly/Secure/SameSite=Strict cookie):** Requires both a valid `Tailscale-User-Login` identity matching the allowlist and an `Argon2id` passphrase login (`LoginFailureLimiter`: `5` failures lock for `900s`). Every state-changing CEO request validates `X-CSRF-Token` computed via `HMAC-SHA256(csrf_hmac_key, session_id_hash || ":" || csrf_nonce)` and same-origin headers.

2. **Vault Key & Encrypted Backup Handling**
   - `master.key` (`32B`) is owned by `root:root` (`0400`) and injected into the non-privileged `emailbridge` service exclusively via `systemd` `LoadCredential=vault_key:/etc/emailbridge/master.key`.
   - Encrypted backups (`BackupManager`) stream `64 KiB` blocks with `EncryptorBE32<Aes256Gcm>` (`EBK1`, `<= 4 MiB` peak RAM) and wipe temporary `.backup_stage/*.tmp` staging files on RAII `Drop` and daemon boot.

3. **Prompt Injection & Secret Redaction**
   - `SecretScrubber` sanitizes 9 text fields before returning thread content or draft records to AI endpoints (masking OTPs, Bearer/refresh tokens, auth URL parameters, and stripping injection XML tags).
   - Server log output passes through `RedactingStderrMakeWriter` (`redact_log_text`) so `Authorization`, `Cookie`, `Set-Cookie`, `X-CSRF-Token`, `passphrase`, `code`, `verifier`, `token`, and `body_text` never reach `journald`.

4. **Emergency Kill Switch**
   - `normal`: Full sync and draft/triage workflow.
   - `read_only`: Pull sync and AI reads stay online; all mutating AI/CEO writes except kill-switch/auth return `423 Locked`.
   - `full_freeze`: Only `/health`, `/api/v1/auth/session`, `/api/v1/ops/kill-switch`, and CEO read endpoints remain reachable; all AI endpoints and background sync stop immediately.

## Reporting a Vulnerability
Please **do not** open public issues with exploit payloads, OAuth client secrets, or live endpoint hostnames. Report security vulnerabilities privately via **GitHub Security Advisories** (`Security` -> `Advisories` -> `Report a vulnerability`) on `minhgssp/emailbridge`.
