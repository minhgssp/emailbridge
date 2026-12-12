# Security Policy & Architecture Model

## Supported Version
| Version | Status |
| :--- | :--- |
| `4.2.x` (`PRAGMA user_version = 3`) | Actively maintained |

## Security Boundaries by Design

1. **Dual-Role Authentication (`crates/emailbridge-server/src/http/auth_mw.rs`)**
   - **AI Agent (`Authorization: Bearer <AI_AGENT_TOKEN>`):** Verified using SHA-256 constant-time equality (`subtle::ConstantTimeEq`) against the hashed credential in `credential_vault.enc`. Protected by `bearer_limiter` (`5` consecutive failures lock out `900s` with `429 Too Many Requests`). Strictly blocked (`403 Forbidden`) from deleting messages, mutating system labels, batch-triaging, modifying drafts via `PATCH`, approving sends, toggling the kill-switch, or completing OAuth flows.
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
