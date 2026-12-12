# Giao Thức CLI `EmailBridge` và Xử Lý Lỗi An Toàn

## 1. Quy Chuẩn Giao Vận và Cấu Hình Đầu Vào

- **Biến môi trường hỗ trợ (nạp `os.environ` trước tiên; tùy chọn dự phòng từ tệp `~/.gemini/config/.mcp.env`):**
  1. `AI_AGENT_TOKEN`: khóa Bearer xác thực vai trò AI (`0` lưu vào repo hay log).
  2. `EMAILBRIDGE_URL`: địa chỉ HTTPS Tailscale Serve của máy chủ (`https://<your-tailscale-host>.ts.net:7840`).
  3. `EMAILBRIDGE_SOCKET`: đường dẫn Unix domain socket khi chạy trực tiếp trên máy chủ Linux.
- **Thứ tự ưu tiên giao vận:** `--socket` > `--base-url` > `EMAILBRIDGE_URL` > `EMAILBRIDGE_SOCKET` > `/run/emailbridge/http.sock` (nếu hệ điều hành hỗ trợ `AF_UNIX` và tệp tồn tại).
- **Bảo vệ TLS:** Mọi URL không phải loopback (`127.0.0.1`, `localhost`, `::1`) bắt buộc dùng `https://`. Lệnh HTTP gửi qua `http.client` tiêu chuẩn để miễn nhiễm biến proxy môi trường.

## 2. Bảng Mã Lỗi HTTP và Phản Ứng 3 Phần

| Mã HTTP | Ý nghĩa hệ thống | Hành động của AI |
| :--- | :--- | :--- |
| `401` | Sai hoặc thiếu `AI_AGENT_TOKEN` | Dừng ngay, kiểm tra `.mcp.env` trên máy trạm (không in giá trị token), báo CEO cấp lại nếu cần. |
| `403` | Hành vi vượt quyền AI (như gửi thư, xóa, OAuth, kill-switch) | Không thử lại bằng biến thể khác; chuyển yêu cầu sang bảng duyệt Web của CEO. |
| `409` | Chạm giới hạn trạng thái hoặc trùng `idempotency_key` | Tải lại danh sách từ server bằng `search` / `triage` trước khi quyết định tiếp. |
| `422` | Thiếu dữ liệu đầu vào hợp lệ hoặc chưa cấu hình `GOOGLE_CLIENT_ID` | Kiểm tra tham số hoặc báo CEO bổ sung cấu hình. |
| `423` | `KILL_SWITCH` đang ở chế độ `read_only` hoặc `full_freeze` | Dừng toàn bộ lệnh ghi (`Vàng`), giữ chế độ đọc (`Xanh`), đẩy cảnh báo 3 phần lên bản tin tổng hợp `sec-digest`. |
| `429` | Chạm trần tốc độ `20` nháp/giờ của AI | Xếp hàng chờ sang lượt sau, báo số nháp đã tạo để CEO xử lý bớt trong hàng đợi. |

## 3. Chốt Ngắt Mạch `MAX_FIX_ROUNDS = 3` và Chống Nháp Trùng

- Mỗi lỗi liên tiếp trên cùng lệnh ghi vào `retry_guard.json` đặt tại `<telemetry_office>/reports/` (hoặc thư mục trạng thái người dùng `$XDG_STATE_HOME/fac_email` với quyền `0700` trên POSIX).
- Khi đạt `3` lỗi liên tiếp, CLI trả lỗi `retry_circuit_breaker` với hướng dẫn `3` phần bên trong JSON `stderr`.
- Chỉ được mở lại sau khi CEO khắc phục nguyên nhân gốc và cung cấp mã phê duyệt hợp lệ (`--reset-retry-guard --approval-ref <CEO-*|APPROVAL-*|DEC-*|PROP-YYMMDD-NN>`).
- Lệnh `draft-create` tính băm `sha256` trên `(account_id, thread_pk, subject, to_addrs, cc_addrs, body_text)` để ngăn tạo trùng nháp do chạy lặp.
- Lệnh `stats` đọc `GET /api/v1/ops/stats`; khi truyền `--refresh` gọi `POST /api/v1/ops/stats/refresh` (tối đa `4` luồng, cooldown `60s`, timeout `15s`, hỗ trợ `--dry-run`) kèm bộ kiểm cảnh báo im lặng `_apply_silent_failure_guard`.
- Lệnh `search` bắt buộc truyền ít nhất 1 bộ lọc (`--query`, `--account`, `--label`, `--priority`, `--proposed`, `--note-prefix`, hoặc `--since`).

## 4. Quy Trình Đọc Sạch `SecretScrubber`

- Chỉ đọc tối đa `3` luồng mỗi lượt qua `fac_email_cli.py triage --limit 3 --json`.
- Văn bản `latest_text` trả về đã qua `SecretScrubber` lọc OTP, mã khóa và trích dẫn thừa; AI không được yêu cầu tải tệp đính kèm nhị phân hay mã HTML thô.
