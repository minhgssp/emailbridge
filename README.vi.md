# EmailBridge + `/fac-email` (`v4.3.0`)

[![CI](https://github.com/minhgssp/emailbridge/actions/workflows/ci.yml/badge.svg)](https://github.com/minhgssp/emailbridge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Ngôn ngữ:** [English (README.md)](README.md) | Tiếng Việt

**EmailBridge `v4.3.0`** là hệ thống cầu nối **Gmail sang SQLite cục bộ** theo kiến trúc **Agent-First · Zero-Trust** viết bằng Rust (`Axum` + `SQLite v5 FTS5` + giao diện Web `Preact` nhúng sẵn), đi kèm **`/fac-email`** — bộ CLI Python thuần `32` lệnh (0 thư viện ngoài) và gói kỹ năng [Agent Skill chuẩn AAIF](skills/fac-email/SKILL.md).

Thay vì giao thẳng OAuth token cho LLM, EmailBridge lưu toàn bộ thư và khóa mã hóa trên máy chủ Linux riêng (nối an toàn qua **Tailscale Serve HTTPS**), chỉ trả văn bản đã lọc bí mật theo từng lô nhỏ cho AI phân loại/soạn nháp, giữ bảng điều khiển CEO `4` tab (`VI`/`EN`) để kiểm soát hàng loạt và thực thi cơ chế gửi tự động có ràng buộc theo 2 tầng token tách biệt.

---

## Tính Năng Nổi Bật (`v4.3.0`)

- **Kho Gmail SQLite `v5` & 2 Chỉ Mục `FTS5`:** Đồng bộ đa hòm Gmail (`<= 25` tài khoản), tìm kiếm tiếng Việt không dấu (`unicode61 remove_diacritics 2`) + chuỗi con (`trigram`), lưu trường phân loại có cấu trúc (`triage_category`, `ai_summary`, `ai_rationale`, `ai_confidence`, `action_due_at`), `sender_profiles`, `agent_action_log`, và hỗ trợ `ai-triage-batch` (`1..50` luồng).
- **Tách Đôi Token AI (`Dual-Token`) & Lệnh `rotate-ai-tokens`:**
  - `AI_INTERACTIVE_TOKEN` (`eb_ai_int_...`): Dành cho phiên chat CEO tương tác trực tiếp (`--token-role interactive`); được phép chạy `chat_confirm_standard` khi CEO bật cờ (`>= 3s` cooldown, khớp `content_sha256`, trần `5/h`).
  - `AI_BACKGROUND_TOKEN` / legacy `AI_AGENT_TOKEN` (`eb_ai_bg_...`): Token nền khóa an toàn mặc định (`403 non_interactive_denied` với `chat_confirm_standard`); chỉ được chạy `scheduled_profile` hoặc `whitelist` đã duyệt trước.
- **Bộ Máy Chính Sách Gửi 3 Tuyến (`SendPolicyEngine` — Đã Chứng Minh Z3 SMT):**
  - `scheduled_profile`: Khóa chặt tập người nhận RFC 5322 (`locked_to`) + chỉ mục SQLite chống gửi trùng chu kỳ (`idx_policy_cycle_dedup` chặn cả trạng thái `in_flight`/`sent`/`uncertain`).
  - `whitelist`: Bộ phân tích địa chỉ chống giả mạo tên hiển thị (`"ceo@vip.com" <evil@...>`) + khớp đúng `whitelist_email` / `whitelist_domain` (`30 thư/giờ` mặc định). Địa chỉ ngoài whitelist luôn trả `403 policy_requires_ceo_web`.
  - `chat_confirm_standard`: Yêu cầu token tương tác + cờ CEO Web + trễ `>= 3s` + khớp mã băm nội dung + trần `5/h`.
- **Nháp Markdown Giàu Định Dạng & Đính Kèm An Toàn:** Soạn Markdown (`pulldown-cmark` + `ammonia`, xem trước qua `iframe sandbox`, chặn `Bcc` `422`), đính kèm `<= 10 MiB` (`<= 5` tệp/nháp), `reply_all` / `forward`, và tải tệp đính kèm đến kèm nhãn `"untrusted_content": true`.
- **Tầng Lọc Bí Mật `9` Trường & Sao Lưu Mã Hóa Luồng (`EncryptorBE32<Aes256Gcm>`):** Tự động che OTP, token, và gỡ bỏ prompt injection; đóng gói `.db.enc` từng khối `64 KiB` (`<= 4 MiB` RAM) qua `systemd timer`.
- **Web Cockpit CEO 4 Tab (`VI` / `EN`):** Nhúng sẵn trong binary Rust (`1. Hàng Đợi Duyệt AI`, `2. Hàng Đợi Nháp AI`, `3. Nhật Ký AI`, `4. Người Gửi, Chính Sách Gửi & Kết Nối`).

---

## Kiến Trúc Tổng Thể

```mermaid
flowchart LR
    G["Gmail API (HTTP/2 OAuth2 PKCE)"] <-->|"Đồng bộ 2 chiều"| CORE["EmailBridge Rust Daemon<br/>(SQLite WAL v5 + FTS5 + SendPolicyEngine)"]
    CORE -->|"Mã hóa luồng 64 KiB"| BK["Bản sao lưu .db.enc"]
    CORE -->|"Nhúng Web Preact (4 Tab)"| TS["Tailscale Serve HTTPS :7840<br/>(/run/emailbridge/http.sock)"]
    TS <-->|"Phiên CEO + CSRF"| CEO["Bảng Duyệt & Quy Tắc CEO"]
    TS <-->|"AI_INTERACTIVE / AI_BACKGROUND<br/>(32 lệnh CLI, đã lọc)"| CLI["fac_email_cli.py<br/>(Kỹ năng /fac-email)"]
```

Chi tiết đặc tả kỹ thuật, ma trận phân quyền và hướng dẫn Google OAuth2 xem tại [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/GOOGLE_OAUTH_SETUP.md](docs/GOOGLE_OAUTH_SETUP.md) và [SECURITY.md](SECURITY.md).

---

## Hướng Dẫn Cài Đặt Nhanh

### 1. Biên dịch Web UI và Binary Rust trên máy chủ Linux
```bash
git clone https://github.com/minhgssp/emailbridge.git
cd emailbridge

cd web && npm ci && npm run build && cd ..
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --bin emailbridge
cp target/release/emailbridge deploy/linux/emailbridge
```

### 2. Cài đặt `systemd` & Khởi tạo Vault (hoặc nâng cấp từ `v4.2.0`)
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
Nếu nâng cấp từ `v4.2.0`, sau khi cập nhật `/usr/local/bin/emailbridge` và khởi động lại `emailbridge.service`, chạy `sudo emailbridge rotate-ai-tokens --role interactive` để cấp riêng `AI_INTERACTIVE_TOKEN` mà không ảnh hưởng token OAuth đã nạp.

### 3. Kết Nối Từ Máy Trạm & Sử Dụng `/fac-email`
Thêm vào `~/.gemini/config/.mcp.env` trên máy trạm:
```dotenv
EMAILBRIDGE_URL=https://<your-host>.ts.net:7840
AI_INTERACTIVE_TOKEN=eb_ai_int_...
AI_BACKGROUND_TOKEN=eb_ai_bg_...
```
Kiểm tra kết nối từ máy trạm:
```bash
python skills/fac-email/scripts/fac_email_cli.py capabilities --json
python skills/fac-email/scripts/fac_email_cli.py doctor --json
```
Truy cập `https://<your-host>.ts.net:7840`, mở khóa phiên CEO, bấm **`+ Kết nối Gmail`**, và cấu hình quy tắc gửi tự động tại **Tab 4**.

---

## Giấy Phép
Phát hành công khai theo giấy phép [MIT License](LICENSE).
