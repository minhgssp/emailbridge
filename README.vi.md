# EmailBridge + `/fac-email`

[![CI](https://github.com/minhgssp/emailbridge/actions/workflows/ci.yml/badge.svg)](https://github.com/minhgssp/emailbridge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Ngôn ngữ:** [English (README.md)](README.md) | Tiếng Việt

**EmailBridge** là hệ thống cầu nối **Gmail sang SQLite cục bộ** theo kiến trúc **Zero-Trust** viết bằng Rust (`Axum` + `SQLite FTS5` + giao diện Web `Preact` nhúng sẵn), đi kèm **`/fac-email`** — bộ CLI Python thuần (0 thư viện ngoài) và gói kỹ năng [Agent Skill chuẩn AAIF](skills/fac-email/SKILL.md) giúp trợ lý AI phân loại hàng chục nghìn email an toàn mà **không có quyền xóa thư hay tự ý gửi thư**.

Thay vì giao thẳng OAuth token cho LLM, EmailBridge lưu toàn bộ thư và khóa mã hóa trên máy chủ Linux riêng (nối an toàn qua **Tailscale Serve HTTPS**), chỉ trả văn bản đã lọc bí mật theo từng lô nhỏ `<= 3` luồng cho AI đánh nhãn/soạn nháp, và khóa cứng mọi hành vi nhạy cảm sau màn hình duyệt của CEO.

---

## Tính Năng Cốt Lõi

- **Kho Gmail SQLite `v3` & 2 Chỉ Mục `FTS5`:** Đồng bộ đa hòm Gmail (`<= 25` tài khoản) kèm tìm kiếm toàn văn tiếng Việt không dấu (`unicode61 remove_diacritics 2`) và tìm chuỗi con (`trigram`), tính sẵn dung lượng từng luồng và tổng số thư thực tế trên Gmail.
- **Phân Quyền Tách Biệt Tuyệt Đối (AI vs. CEO):**
  - **AI (`Bearer AI_AGENT_TOKEN`):** Chỉ được tra cứu, đọc lô `<= 3` luồng, đề xuất ưu tiên (`P0..P3`), đề xuất hành động (`archive` / `trash`), gắn nhãn người dùng (`user`), và tạo nháp `pending_ceo` (trần `20` nháp/giờ). Đường xác thực được bảo vệ bởi `bearer_limiter` (`5` lần sai token → khóa `429` trong `900s`).
  - **CEO (Phiên `eb_session` + `Argon2id` + `HMAC-SHA256` CSRF + `Tailscale-User-Login`):** Độc quyền kết nối OAuth2 Gmail, duyệt xóa/lưu trữ hàng loạt (`batch-triage`), duyệt gửi nháp (`approve-send`), và bật/tắt `KILL_SWITCH` (`normal` / `read_only` / `full_freeze`).
- **Tầng Lọc Bí Mật `9` Trường (`SecretScrubber`):** Tự động che OTP, token OAuth, tham số khóa URL và gỡ bỏ thẻ tiêm nhiễm lời nhắc (`prompt injection`) trước khi trả văn bản cho AI.
- **Sao Lưu Mã Hóa Theo Luồng (`EncryptorBE32<Aes256Gcm>`):** Đóng gói `.db.enc` từng khối `64 KiB` (đỉnh RAM `<= 4 MiB`) qua `systemd timer`, nạp `master.key` (`root:root 0400`) qua `systemd LoadCredential`.
- **Giao Diện Web Preact Siêu Nhẹ:** Nhúng thẳng vào 1 tệp binary Rust duy nhất (`rust-embed`): hiển thị thẻ tiến độ đồng bộ, dung lượng SQLite, thanh lọc phân nhóm (`Triage`), duyệt hàng loạt 1 chạm và nút `+ Kết nối Gmail`.
- **Gói Kỹ Năng `/fac-email` Di Động:** Dùng được ngay cho Antigravity, Claude Code, Codex hoặc Agent tương thích chuẩn AAIF với cơ chế `--dry-run`, chống trùng nháp và cầu chì ngắt mạch `MAX_FIX_ROUNDS = 3`.

---

## Kiến Trúc Tổng Thể

```mermaid
flowchart LR
    G["Gmail API (HTTP/2 OAuth2 PKCE)"] <-->|"Đồng bộ 2 chiều"| CORE["EmailBridge Rust Daemon<br/>(SQLite WAL v3 + FTS5)"]
    CORE -->|"Mã hóa luồng 64 KiB"| BK["Bản sao lưu .db.enc"]
    CORE -->|"Nhúng Web Preact"| TS["Tailscale Serve HTTPS :7840<br/>(/run/emailbridge/http.sock)"]
    TS <-->|"Phiên CEO + CSRF"| CEO["Giao diện duyệt Web CEO"]
    TS <-->|"Bearer AI_AGENT_TOKEN<br/>(Đã lọc <= 3 luồng)"| CLI["fac_email_cli.py<br/>(Kỹ năng AI /fac-email)"]
```

Chi tiết đặc tả kỹ thuật và hướng dẫn tạo Google OAuth2 xem tại [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/GOOGLE_OAUTH_SETUP.md](docs/GOOGLE_OAUTH_SETUP.md) và [SECURITY.md](SECURITY.md).

---

## Hàng Rào Bảo Mật 3 Lớp (`Role × KILL_SWITCH`)

| Vùng | Lệnh / API cho phép | Quyền thực thi |
| :--- | :--- | :--- |
| **Xanh (Đọc sạch)** | `doctor`, `accounts`, `stats`, `search`, `triage`, `sec-digest`, `sync --dry-run` | AI và CEO chạy tự động |
| **Vàng (Đề xuất cô lập)** | `sync`, `ai-triage`, `label` (`user`), `draft-create` (`pending_ceo`, trần `20/h`) | AI chỉ ghi nháp/đề xuất cục bộ |
| **Đỏ (Khóa cứng HTTP `403`)** | `mark_read`, `star`, `archive`, `trash`, nhãn hệ thống, `batch-triage`, `approve-send`, `kill-switch`, `oauth/*` | Duy nhất phiên CEO + CSRF |

---

## Hướng Dẫn Cài Đặt Nhanh

### 1. Biên dịch Web UI và Binary Rust trên máy chủ Linux
```bash
git clone https://github.com/minhgssp/emailbridge.git
cd emailbridge

# Build giao diện Preact trước (bắt buộc để rust-embed nhúng vào binary)
cd web && npm ci && npm run build && cd ..

# Chạy toàn bộ test và biên dịch bản release
cargo test --workspace
cargo build --release --bin emailbridge
cp target/release/emailbridge deploy/linux/emailbridge
```

### 2. Cài đặt `systemd` & Khởi tạo Kho Bí Mật (Vault)
```bash
sudo bash deploy/linux/install_linux_root.sh

IFS= read -rsp "Mật khẩu CEO Vault: " EMAILBRIDGE_CEO_PASSPHRASE; echo
IFS= read -rp  "GOOGLE_CLIENT_ID: " GOOGLE_CLIENT_ID
IFS= read -rsp "GOOGLE_CLIENT_SECRET: " GOOGLE_CLIENT_SECRET; echo
export EMAILBRIDGE_CEO_PASSPHRASE GOOGLE_CLIENT_ID GOOGLE_CLIENT_SECRET
sudo --preserve-env=EMAILBRIDGE_CEO_PASSPHRASE,GOOGLE_CLIENT_ID,GOOGLE_CLIENT_SECRET \
  /usr/local/bin/emailbridge init-vault \
  --tailscale-user "<email-tailscale-cua-ban>" \
  --allowed-origin "https://<your-host>.ts.net:7840"
unset EMAILBRIDGE_CEO_PASSPHRASE GOOGLE_CLIENT_ID GOOGLE_CLIENT_SECRET
```
Lưu lại chuỗi `AI_AGENT_TOKEN` in duy nhất 1 lần trên màn hình, rồi cấp quyền và bật dịch vụ:
```bash
sudo chown -R emailbridge:tailscale /var/lib/emailbridge
sudo chmod 0700 /var/lib/emailbridge /var/lib/emailbridge/.backup_stage
sudo chmod 0600 /var/lib/emailbridge/credential_vault.enc
sudo chown root:root /etc/emailbridge/master.key && sudo chmod 0400 /etc/emailbridge/master.key
sudo systemctl enable --now emailbridge.service emailbridge-backup.timer
sudo bash deploy/linux/tailscale_serve.sh
```

### 3. Nối cầu từ máy trạm & Cài `/fac-email` Skill
Thêm 2 dòng sau vào `~/.gemini/config/.mcp.env` trên máy trạm làm việc:
```dotenv
EMAILBRIDGE_URL=https://<your-host>.ts.net:7840
AI_AGENT_TOKEN=eb_ai_...
```
Sao chép thư mục `skills/fac-email` vào `.agents/skills/fac-email` của dự án hoặc thư mục kỹ năng toàn cục, sau đó kiểm tra:
```bash
python skills/fac-email/scripts/fac_email_cli.py doctor --json
python skills/fac-email/scripts/fac_email_cli.py stats
```
Truy cập `https://<your-host>.ts.net:7840`, đăng nhập mật khẩu CEO và bấm **`+ Kết nối Gmail`** để nạp các hòm thư theo [hướng dẫn OAuth2](docs/GOOGLE_OAUTH_SETUP.md).

---

## Giấy Phép
Phát hành công khai theo giấy phép [MIT License](LICENSE).
