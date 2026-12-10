# MÔ HÌNH ĐE DỌA BẢO MẬT (STRIDE THREAT MODEL & OWASP ASVS)

**Phạm vi phân tích:** Cloud Control Plane (`FastAPI + SQLite WAL`), Giao tiếp Mạng (`HTTPS/TLS SPKI Pinning + WSS`), và Windows Workstation Agent (`SYSTEM Service + LocalDNSProxy + LocalCache + User Tray IPC`).

---

## 1. Bảng Phân tích Mối đe dọa STRIDE (Bao gồm Tác nhân là Trẻ em am hiểu CNTT & Rủi ro Stalkerware)

| ID | Nhóm STRIDE | Kịch bản Đe dọa & Tác nhân | Biện pháp Phòng thủ Hiện thực | Mức độ Rủi ro Còn lại |
| :--- | :--- | :--- | :--- | :--- |
| **T1** | **T**ampering | **Trẻ em lùi đồng hồ Windows** về quá khứ hoặc đổi múi giờ sang nước khác để reset quota ngày / vượt khung giờ giới nghiêm. | `ClockGuard` đếm thời gian dùng bằng `time.monotonic()`, neo mốc UTC tối đa đã thấy (`max_seen_utc`), ép dùng `policy_timezone` cố định; phát hiện tụt `> 60s` tự gửi `clock_tampered` và re-lock ngay (M6). | Thấp (Kháng offline & reboot) |
| **T2** | **T**ampering | **Trẻ em sửa file `agent.db` / `config.json`** để tự nâng `daily_limit_minutes`, xóa `blocked_domains` hoặc tắt SafeSearch. | 1) Windows ACL (`acl_manager.py` / `install_service.bat`) chỉ cấp quyền ghi cho `SYSTEM` & `Administrators`. 2) Mọi policy đều kèm chữ ký **HMAC-SHA256** (`derive_child_hmac_secret`); sửa 1 bit bị từ chối tức thời (`PolicyIntegrityError`). 3) Bí mật cục bộ bọc AES-256-GCM + DPAPI. | Thấp |
| **T3** | **E**levation / **D**oS | **Trẻ em mở Task Manager tắt tiến trình Agent** hoặc đổi DNS card mạng sang `8.8.8.8` / bật DoH trên trình duyệt. | 1) Chạy dưới **Windows Service `LocalSystem`** với cấu hình `sc.exe failure` + `failureflag` tự khởi động lại sau 5 giây (M5). 2) `AdapterGuard` quét card mạng 2–3s và giật lại `127.0.0.1` trong SLA `<= 5s`, phát sự kiện `dns_tampered`. 3) `DoHBlocker` trả `NXDOMAIN` cho `use-application-dns.net` + Firewall chặn DoH/DoT `443/853` + Registry Disable DoH. | Thấp–Trung bình (Admin local vẫn kiểm soát được) |
| **T4** | **T**ampering / **I**nformation Disclosure | **Kẻ tấn công mạng (MITM)** chặn đứng giữa Agent và Cloud VPS để đọc trộm JWT hoặc tiêm policy giả mạo. | Bắt buộc TLS 1.2+, tự động kích hoạt **Certificate Pinning SPKI SHA-256** (`TlsPinningConfig.for_letsencrypt_cloud()` / `OGK_TLS_SPKI_PINS`) cho cả HTTPS (`PinnedHTTPSAdapter`) và WSS (`PinnedWSConnection` kiểm tra pin **trước khi gửi header `Authorization`**). | Thấp |
| **T5** | **S**poofing | **Lộ mã PIN hoặc Token thiết bị** để giả mạo thiết bị khác gửi event rác hoặc nhận lệnh từ server. | Mã PIN 8 số có **TTL 10 phút** & **dùng 1 lần** (`used_at`); token thiết bị gắn chặt `device_fingerprint` SHA-256 gửi qua header `X-Device-Fingerprint`, mọi lệch fingerprint bị từ chối `HTTP 403`. Refresh token xoay vòng bảo mật. | Thấp |
| **T6** | **E**levation of Privilege | **IDOR giữa hai gia đình** (Phụ huynh A truy cập `/policy/{child_b}`, `/domains?child_id=child_b`, `/reports/children/{child_b}`, `/ws/commands`). | Mọi endpoint kiểm tra quyền sở hữu DB qua `get_owned_child_or_403` / kiểm tra `owner_parent_id` trên `DomainRule`; trả đồng nhất `HTTP 403` chống dò quét ID; thiết bị trẻ bị chặn xem dữ liệu trẻ khác. | Rất thấp |
| **T7** | **S**poofing / Brute Force | **Tấn công vét cạn mật khẩu phụ huynh** hoặc cướp cookie phiên từ XSS/CSRF. | Băm mật khẩu **Argon2id** (tối thiểu 10 ký tự theo F5); khóa đăng nhập 15 phút sau 5 lần sai (`LoginRateLimiter` + HTTP 429 `Retry-After`); cookie `HttpOnly; SameSite=Lax; Secure` (với reverse proxy IP thực). | Thấp |
| **T8** | **I**nformation Disclosure | **Lạm dụng công cụ thành Stalkerware** (giám sát ngầm xâm phạm quyền riêng tư trẻ em vượt mức cần thiết). | Áp dụng nghiêm ngặt **NT2** (Pydantic chặn `url`, `query_string`, `window_title`, `keystrokes`, `screenshot` ngay tại biên API với HTTP 422), **NT5** (trẻ xem được `audit_logs`), **NT3** (gửi `ChildRequest`), **NT6** (7 miền cứu trợ bất biến), retention 90 ngày + Erase. | Rất thấp |
| **T9** | **R**epudiation | **Phụ huynh hoặc hệ thống phủ nhận việc thay đổi luật**, hoặc mạng chập chờn gây nhân đôi thống kê `duration_sec`. | 1) `audit_logs` ghi rõ `actor_id`, `action`, `old_value`, `new_value`, `ip_address`, `timestamp`. 2) `/api/v1/events/batch` khử trùng tuyệt đối bằng bảng `event_batches(idempotency_key)`. | Rất thấp |
| **T10** | **D**enial of Service | **Mất kết nối Internet kéo dài** hoặc gửi gói DNS lỗi làm treo LocalDNSProxy / khóa oan trẻ khi học tập. | 1) DNS Proxy từ chối gói dị dạng bằng `RCODE=FORMERR`, fallback TCP khi `TC=1`, miễn chặn luôn hostname Cloud VPS. 2) Chế độ `offline_max_days` hỗ trợ `fail_open` hoặc `fail_closed` cấu hình rõ; mọi trường hợp vẫn bảo vệ 7 miền NT6 (`111.vn`). | Thấp |

---

## 2. Danh mục Kiểm tra OWASP ASVS (Mức Cơ bản — L1/L2 cho Sản phẩm Giáo dục/Gia đình)

| Nhóm OWASP ASVS | Yêu cầu Áp dụng trong OpenGuard Kids | Bằng chứng Hiện thực trong Mã nguồn | Trạng thái |
| :--- | :--- | :--- | :--- |
| **V2: Authentication** | Mật khẩu >= 10 ký tự, băm chuẩn memory-hard (Argon2id), chống brute-force khóa tài khoản. | `server/app/schemas/auth.py`, `server/app/core/security.py`, `LoginRateLimiter` trong `auth.py`. | ĐẠT |
| **V3: Session Management** | Access Token ngắn hạn (15 phút), Refresh Token 7 ngày, cookie `HttpOnly` + `SameSite=Lax` + `Secure`. | `server/app/api/v1/auth.py` (`/login`, `/refresh`, `/logout`). | ĐẠT |
| **V4: Access Control** | Kiểm tra quyền sở hữu tài nguyên theo từng hộ gia đình & từng trẻ (chống IDOR) và ACL cục bộ Windows. | `get_owned_child_or_403`, cô lập `DomainRule.child_id`, `agent/storage/acl_manager.py`. | ĐẠT |
| **V5: Input Validation** | Lọc nghiêm ngặt kiểu dữ liệu, FQDN thuần (NT2), từ chối extra fields & ký tự injection/CSV formula. | `schemas/event.py`, `schemas/domain.py`, `export.py` (CSV injection formula escaping). | ĐẠT |
| **V6: Cryptography** | HMAC-SHA256 ký policy chống giả mạo (`verify_hmac_sha256` constant-time), AES-256-GCM + DPAPI. | `server/app/core/security.py`, `agent/core/config.py`, `agent/comm/heartbeat.py`. | ĐẠT |
| **V9: Communication** | Mã hóa đường truyền HTTPS/WSS >= TLS 1.2 kết hợp SPKI Pinning kiểm định trước khi truyền JWT/PIN. | `agent/comm/tls_pinning.py`, `enroll_client.py`, `heartbeat.py`, `ws_client.py`. | ĐẠT |
| **V10 / NT5: Auditing** | Nhật ký thay đổi luật không thể phủ nhận, hiển thị công khai hai chiều cho phụ huynh & trẻ. | `audit_logs` model, `record_audit_log`, `GET /api/v1/policy/{child_id}/audit-logs`. | ĐẠT |
