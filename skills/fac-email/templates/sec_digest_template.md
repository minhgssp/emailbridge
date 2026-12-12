# Bản Tin EmailBridge Gửi `/sec` (`<= 30` Dòng)

```text
[EMAILBRIDGE DIGEST] <YYYY-MM-DD HH:MM> | Mode: <normal|read_only|full_freeze>
Accounts: <total> | Needs Reauth: <count> | Pending Drafts: <count> | Last Backup: <age>
---
1. [P0/P1] <Chủ đề tóm tắt> — <Tài khoản nhận> -> Đề xuất: <reply_draft|archive|review>
2. [REAUTH] <email> — Hết hạn phiên OAuth (testing_7d) -> CEO mở Web bấm Kết nối lại
3. [DRAFTS] Có <N> nháp pending_ceo đang chờ duyệt trên Web UI EmailBridge
```

*Quy tắc bắt buộc:* Tổng số dòng xuất ra cho `/sec` không vượt quá `30` dòng và không chứa bất kỳ mã token, mật khẩu hay nội dung thư thô chưa qua `SecretScrubber`.
