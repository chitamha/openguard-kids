# CHÍNH SÁCH QUYỀN RIÊNG TƯ & GIẢI TRÌNH DỮ LIỆU MẠNG (PRIVACY.md)

**Dự án:** OpenGuard Kids (OGK) — Hệ thống bảo vệ & đồng hành trực tuyến cho trẻ em  
**Cơ sở tuân thủ:** Nguyên tắc **NT2** (Tối thiểu hóa dữ liệu), **NT5** (Minh bạch hai chiều), **NT6** (Bảo vệ Whitelist khẩn cấp 111), và **Nghị định 13/2023/NĐ-CP** (Điều 19–20 về bảo vệ dữ liệu cá nhân của trẻ em).  
**Cập nhật:** 06/12/2026 (TV2 — Phú)

---

## 1. Triết lý Quyền riêng tư (Privacy-by-Design)

OpenGuard Kids được thiết kế theo mô hình **bảo vệ minh bạch, không phải phần mềm gián điệp (anti-stalkerware)**:
1. **Sự đồng thuận rõ ràng của phụ huynh:** Việc liên kết thiết bị yêu cầu phụ huynh chủ động sinh mã PIN 8 chữ số có hiệu lực 10 phút (`POST /api/v1/enroll/pin`).
2. **Tối thiểu hóa tuyệt đối ở tầng thu thập (NT2):** Cả Windows Agent (`agent/storage/local_cache.py`) lẫn FastAPI Server (`server/app/schemas/event.py`) đều từ chối (`HTTP 422 INVALID_PAYLOAD_STRUCTURE`) mọi bản ghi chứa trường nhạy cảm.
3. **Minh bạch hai chiều với trẻ (NT5):** Trẻ có quyền xem lại báo cáo hoạt động của chính mình (`GET /api/v1/reports/children/{child_id}`) và lịch sử thay đổi luật của phụ huynh (`audit_logs`).
4. **Quyền tiếp cận cứu nạn bất biến (NT6):** 7 tên miền bảo vệ/cứu nạn trẻ em (`111.vn`, `tongdai111.vn`, `hoctructuyen.tongdai111.vn`, `bocongan.gov.vn`, `moh.gov.vn`, `khonggianmang.vn`, `unicef.org`) luôn được miễn chặn và **không bị chặn/xóa** qua API (`HTTP 403 NT6_WHITELIST_PROTECTED`).

---

## 2. Bảng Giải trình Dữ liệu Mạng & Hoạt động (Network Data Inventory)

| Hạng mục dữ liệu | Ví dụ thực tế | Có thu thập? | Tầng / Module xử lý | Mục đích kỹ thuật duy nhất | Mã hóa truyền tải & Lưu trữ | Thời hạn lưu giữ |
|---|---|---|---|---|---|---|
| **Tên miền FQDN thuần** (`subject` khi `web_usage` / `web_blocked`) | `tiktok.com`, `hcmus.edu.vn` | **Có** | `agent/network/dns_proxy.py` → `POST /api/v1/events/batch` | Lọc tên miền 6 nhóm (F2) & thống kê Top 10 tên miền (F3) | HTTPS/TLS 1.2+ (SPKI Pinning) • SQLite WAL (`events`) | Tự xóa sau **90 ngày** |
| **Loại truy vấn DNS** (`qtype`, chỉ lưu tạm RAM trên Agent) | `A`, `AAAA` | **Cục bộ tạm** | `LocalDNSProxy._blocked_events` (ring buffer RAM) | Xử lý sinkhole IPv4 (`0.0.0.0`) / IPv6 (`::`) & chẩn đoán | Không gửi lên bảng `events` của Server | Giải phóng khi tắt Agent |
| **Tên tệp thực thi & mã băm SHA-256** (`app_usage`, `app_blocked`) | `code.exe`, `a3f5...64hex` | **Có** | `agent/enforcers/app_blocker.py`, `time_tracker.py` | Đếm thời lượng dùng máy & chặn ứng dụng chống đổi tên `.exe` | HTTPS/TLS 1.2+ • SQLite WAL (`events`) | Tự xóa sau **90 ngày** |
| **Thời lượng & mốc UTC** (`duration_sec`, `timestamp`) | `300`, `2026-12-06T08:00:00Z` | **Có** | `agent/core/clock_guard.py`, `events.py` | Tính hạn mức ngày/tuần, phát hiện chỉnh lùi đồng hồ (M6) | HTTPS/TLS 1.2+ • SQLite WAL (`events`) | Tự xóa sau **90 ngày** |
| **Khóa khử trùng lô** (`idempotency_key`) | UUID v4 | **Có** | `agent/storage/local_cache.py`, `event_batch.py` | Chống ghi trùng log khi retry qua mạng chập chờn (F4) | HTTPS/TLS 1.2+ • SQLite WAL (`event_batches`) | Tự xóa sau **90 ngày** |
| **Định danh thiết bị băm** (`device_fingerprint`) | SHA-256 (64 hex) | **Có** | `agent/comm/enroll_client.py`, `enroll.py` | Gắn kết thiết bị đã ghép đôi, chống đánh cắp JWT | Băm một chiều SHA-256; không lưu số serial gốc | Đến khi phụ huynh hủy ghép đôi |
| **Token phiên & HMAC secret trên máy trẻ** | JWT / 64-hex | **Có (cục bộ)** | `agent/core/config.py`, `acl_manager.py` | Xác thực Agent & kiểm tra chữ ký chính sách | Mã hóa **Windows DPAPI** + `icacls` (`SYSTEM`/`Admin`) | Xóa khi hủy ghép đôi / gỡ cài đặt |
| **Địa chỉ IP thực của phụ huynh** (`ip_address` trong `audit_logs`) | `203.0.113.55` | **Có (chỉ audit)** | `server/app/core/security.py` (`extract_client_ip`) | Nhật ký kiểm toán thay đổi luật & xuất báo cáo (NT5) | HTTPS/TLS 1.2+ • SQLite WAL (`audit_logs`) | Phục vụ đối soát minh bạch gia đình |
| **URL đầy đủ, Path, Query String** | `google.com/search?q=...` | **KHÔNG** | Chặn cứng bằng regex & `FORBIDDEN_NT2_KEYS` (422) | Bảo vệ từ khóa tìm kiếm, nội dung học/đọc riêng tư | Không bao giờ được ghi đĩa hay truyền mạng | 0 giây |
| **Tiêu đề cửa sổ / tab trình duyệt** (`window_title`, `tab_title`) | `Chat với...` | **KHÔNG** | Chặn cứng (`FORBIDDEN_EVENT_FIELDS` / `FORBIDDEN_NT2_KEYS`) | Tránh lộ tên tài liệu, người nhắn tin, trạng thái cảm xúc | Không bao giờ được thu thập | 0 giây |
| **Nội dung phím gõ (Keylogger) / Clipboard** | Mật khẩu, tin nhắn | **KHÔNG** | Chặn cứng ở schema validation | Chống rủi ro stalkerware & rò rỉ thông tin nhạy cảm | Không bao giờ được thu thập | 0 giây |
| **Ảnh chụp màn hình / Webcam / Micro** | `.png`, audio | **KHÔNG** | Không tích hợp API chụp/ghi âm | Tôn trọng không gian riêng tư & nhân phẩm trẻ em | Không bao giờ được thu thập | 0 giây |
| **Nội dung gói tin TLS/HTTPS (Payload)** | HTML, cookie, chat | **KHÔNG** | DNS Proxy chỉ đọc gói DNS UDP/53 (`QNAME`, `QTYPE`) | **Không** giải mã MITM HTTPS (TLS interception) | Trình duyệt giữ nguyên mã hóa đầu-cuối (E2EE) | 0 giây |

---

## 3. Luồng Truyền dữ liệu Mạng & Bảo vệ Kênh truyền

1. **Truy vấn DNS nội bộ (`UDP 127.0.0.1:53`):**
   - Máy trẻ gửi truy vấn DNS tới `LocalDNSProxy`.
   - Tên miền bị chặn được sinkhole **ngay tại máy trẻ** (`0.0.0.0` cho `A`, `::` cho `AAAA`), không gửi ra upstream DNS bên ngoài.
   - Tên miền hợp lệ / NT6 được chuyển tiếp tới upstream (mặc định `8.8.8.8:53`, chỉ giữ `QNAME`/`QTYPE` theo RFC 1035).
2. **Đồng bộ Agent ↔ Server (`HTTPS` / `WSS`):**
   - Ép tối thiểu **TLS 1.2**, bỏ qua biến môi trường proxy (`trust_env=False`) để chống chuyển hướng qua proxy độc hại.
   - Hỗ trợ **TLS Certificate Pinning** (`agent/comm/tls_pinning.py`): ghim SPKI SHA-256 của Root/Intermediate CA Let's Encrypt (`ISRG Root X1` / `X2`) trên Cloud VPS và hỗ trợ CA tự ký trên Local Lab.
3. **Báo cáo & Xuất tệp (`CSV` / `PDF`):**
   - Chỉ phụ huynh sở hữu hồ sơ (`get_owned_child_or_403`) được phép xuất tệp (`/api/v1/export/children/{child_id}/csv|pdf`).
   - Mọi lượt xuất đều được ghi vào `audit_logs` (`EXPORT_REPORT_CSV`, `EXPORT_REPORT_PDF`).

---

## 4. Quyền của Chủ thể dữ liệu & Cơ chế Xóa (Nghị định 13/2023/NĐ-CP)

- **Tự động xóa sau 90 ngày:** Tác vụ nền `run_periodic_cleanup` (`server/app/core/cleanup_tasks.py`) định kỳ xóa vĩnh viễn các bản ghi `events` và `event_batches` quá hạn `OGK_EVENT_RETENTION_DAYS` (mặc định `90`).
- **Xóa theo yêu cầu ngay lập tức ("Xóa toàn bộ dữ liệu của con tôi"):** `DELETE /api/v1/events/my-data` (và `DELETE /api/v1/events/children/{child_id}`) cho phép phụ huynh xóa sạch toàn bộ nhật ký hoạt động, lô sự kiện và yêu cầu của trẻ bất kỳ lúc nào.
- **Quyền kiểm tra & xuất dữ liệu:** Phụ huynh xuất được bản sao CSV/PDF theo ngày/tuần; trẻ xem được dữ liệu của chính mình qua token thiết bị.
