# Hướng Dẫn Nối Cầu Máy Trạm và Nạp Hòm Gmail OAuth2

## 1. Cấu Hình Máy Trạm Điều Phối

Xuất hai biến môi trường tiêu chuẩn trong shell (dùng chung cho mọi AI Agent/CLI), hoặc ghi tùy chọn vào tệp `~/.gemini/config/.mcp.env` (không chép vào thư mục kỹ năng):

```bash
export EMAILBRIDGE_URL="https://<your-tailscale-host>.ts.net:7840"
export AI_AGENT_TOKEN="<token_ai_in_ra_luc_init_vault>"
```

Kiểm tra kết nối từ xa ngay bằng lệnh `0`-token:

```bash
python fac_email_cli.py doctor --json
```

Kết quả đạt chuẩn trả JSON `{"status": "ok", "kill_switch_mode": "normal", ...}`.

## 2. Nạp Hòm Gmail Mới Qua Giao Diện Web CEO (Khuyến Nghị)

1. Mở trình duyệt truy cập `https://<your-tailscale-host>.ts.net:7840` và đăng nhập bằng mật khẩu CEO Vault.
2. Bấm nút **`+ Kết nối Gmail`** trên thanh công cụ góc phải.
3. Chọn chế độ OAuth2 (`testing_7d` cho Gmail cá nhân hoặc `workspace_internal` cho Google Workspace nội bộ) và bấm **1. Tạo link đăng nhập Google**.
4. Bấm **2. Mở trang cấp quyền Google**, chọn đúng tài khoản Gmail (nếu ở trạng thái `Testing`, tài khoản đó phải nằm trong danh sách `Test users` của Google Auth Platform) và bấm **Allow**.
5. Khi Google chuyển hướng về `http://127.0.0.1:7840/oauth/callback?state=...&code=...` (trình duyệt báo không truy cập được là bình thường), sao chép toàn bộ URL trên thanh địa chỉ, dán vào ô **Bước 3** trên giao diện Web và bấm **3. Hoàn tất kết nối**.
6. Bấm **Đồng bộ hòm thư ngay** và xác nhận lại bằng `fac_email_cli.py doctor --json` thấy `accounts_total` đã tăng lên.

## 3. Luồng API Dự Phòng Cho Quản Trị Viên

Các điểm cuối `/api/v1/accounts/oauth/start` và `/api/v1/accounts/{id}/oauth/complete` yêu cầu phiên CEO (`eb_session` cookie cùng `X-CSRF-Token` và `Origin` khớp cấu hình máy chủ); `AI_AGENT_TOKEN` luôn bị từ chối với mã `403` để bảo vệ ranh giới phân quyền.
