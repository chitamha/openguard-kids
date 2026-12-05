# TƯ LIỆU THỰC NGHIỆM KỸ THUẬT AGENT — MỤC M5 & M6 (TV1)

Tài liệu tổng hợp thiết kế, cơ chế chống lùi giờ, khả năng chịu lỗi của dịch vụ Windows và số liệu thực nghiệm kiểm chứng cho mục **M5** và **M6** của Báo cáo Kỹ thuật (`BaoCaoKyThuatMang.pdf`) và Báo cáo chính (`BaoCao.docx`).

---

## 1. Mục M6 — Đồng bộ thời gian & Chống chỉnh lùi đồng hồ (`agent/core/clock_guard.py`)

### 1.1. Bài toán & Kịch bản tấn công
* **Lỗ hổng mục tiêu:** Trẻ em sử dụng máy tính cá nhân có thể chỉnh lùi đồng hồ Windows (ví dụ: lùi 3 giờ từ `21:00` về `18:00`) để né giờ giới nghiêm trong ma trận lịch 7x48 hoặc kéo dài hạn mức ngày.
* **Thách thức triển khai Cloud VPS:** Máy chủ `/server` chạy trên Cloud VPS sử dụng múi giờ **UTC (UTC+0)**, trong khi máy trẻ tại Việt Nam sử dụng múi giờ **UTC+7 (`Asia/Ho_Chi_Minh`)**. Nếu so sánh chuỗi giờ cục bộ ngây thơ sẽ dẫn đến báo lỗi giả lệch 7 giờ.

### 1.2. Kiến trúc 3 lớp phòng thủ của `ClockGuard`
1. **Đồng hồ đơn điệu (`time.monotonic()`):**
   * Bộ đếm `TimeTracker` và `ClockGuard` tính khoảng thời gian trôi qua bằng `time.monotonic()`, hoàn toàn độc lập với đồng hồ hệ thống (`GetSystemTime` / `time.time()`).
   * Khi trẻ lùi đồng hồ Windows `3 giờ` (`-10.800s`), `expected_from_mono = anchor_wall + (mono_now - anchor_monotonic)` vẫn tiến đều; `rollback_seconds = expected_from_mono - wall_now` vượt ngưỡng dung sai NTP (`60 giây`) và kích hoạt cờ vi phạm ngay lập tức.
   * **Xử lý Sleep/Hibernate laptop:** Máy tính ngủ đông chỉ làm đồng hồ tường nhảy *tiến*, không bao giờ làm đồng hồ tường lùi về quá khứ; do đó `ClockGuard` không gây khóa nhầm khi trẻ gập/mở máy tính.
2. **Mốc thời gian cao nhất bền vững trong SQLite (`max_seen_timestamp` trong `agent.db`):**
   * Chống lùi giờ qua khởi động lại (BIOS/Windows restart): `time.monotonic()` bị đặt lại về 0 khi reboot, nhưng `clock_max_seen_utc` lưu trong bảng `agent_state` của `C:\ProgramData\OpenGuardKids\agent.db` (bảo vệ bởi Windows ACL chỉ `SYSTEM`/`Administrators` được ghi) sẽ phát hiện ngay nếu đồng hồ sau khởi động nhỏ hơn mốc đã ghi nhận (`max_seen_utc - wall_now > 60s`).
3. **Đối chiếu Cloud Server UTC mỗi nhịp tim (`sync_server_time`):**
   * Chuyển đổi mọi chuỗi ISO 8601 (`"...Z"`, `"+07:00"`, `datetime`) về **Unix Epoch UTC** trước khi tính độ lệch `offset = server_utc - wall_now`.
   * Do đó, máy trẻ ở `2026-12-02T15:00:00+07:00` đối chiếu với Cloud VPS ở `2026-12-02T08:00:00Z` cho kết quả `offset = 0.000s` (không báo giả).
   * Nếu độ lệch tuyệt đối `|offset| > 120s` (cả trường hợp lùi đồng hồ lẫn đẩy tiến đồng hồ để giả lập sang ngày mới/vượt giới nghiêm), `ClockGuard` lập tức trả về `tampered=True, lock_required=True`, giữ nguyên hạn mức còn lại (`TimeTracker` không cộng/hoàn quota), gửi thông báo minh bạch và ghi sự kiện `clock_tampered` chuẩn NT2.

### 1.3. Kết quả kiểm chứng tự động (`tests/unit/test_agent_clock.py`)
| Kịch bản kiểm thử | Đầu vào mô phỏng | Kết quả quan sát |
|---|---|---|
| Đối chiếu múi giờ Cloud UTC vs máy trẻ UTC+7 | Server `2026-12-02T08:00:00Z` vs Máy `15:00:00+07:00` | `offset = 0.0s`, `tampered = False` |
| Nhiễu NTP nhẹ | Đồng hồ lùi `30s` (<= ngưỡng `60s`) | Không khóa nhầm (`tampered = False`) |
| Lùi đồng hồ Windows 3 giờ khi đang chạy | `wall -= 10.800s`, `monotonic += 60s` | Phát hiện tức thì (`rollback > 10.000s`), khóa màn hình, quota giữ nguyên `600.0s`, ghi `clock_tampered` |
| Lùi giờ rồi khởi động lại máy | Khởi tạo `ClockGuard` mới với `agent.db` có sẵn | Phát hiện ngay qua `clock_max_seen_utc` (`tampered = True`) |
| Đẩy tiến đồng hồ 3 giờ trước khi khởi động | `wall = server_utc + 10.800s` | `sync_server_time` phát hiện `offset = -10.800s`, khóa máy & neo lại `max_seen_utc` chuẩn Cloud |

---

## 2. Mục M5 — Khả năng chịu lỗi, Lưu trữ cục bộ & Phục hồi Dịch vụ (`agent/service.py`, `agent/storage/`, `agent/installer/install_service.bat`)

### 2.1. Ba lớp chịu lỗi của Windows Agent
1. **Cô lập quyền truy cập & Lưu trữ Offline (`SQLite WAL + Windows DPAPI + icacls`):**
   * `agent/storage/local_cache.py`: Lưu chính sách (`cached_policy`), hàng đợi sự kiện (`event_queue`) gắn `idempotency_key` bền vững qua retry, hàng đợi yêu cầu NT3 (`child_request_queue`) và trạng thái đồng hồ/thời gian dùng trong `agent.db` (chế độ `PRAGMA journal_mode=WAL`, `busy_timeout=5000`).
   * `agent/core/config.py`: Token truy cập, Refresh Token và HMAC Secret được mã hóa bằng **Windows DPAPI** (`CryptProtectData` với cờ `CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN`) trước khi lưu vào `config.json`. Hỗ trợ `OGK_SERVER_URL` linh hoạt cho cả Cloud VPS (`https://...` / `wss://...`) lẫn Local (`http://127.0.0.1:8000`).
   * `agent/storage/acl_manager.py`: Dùng `icacls` theo SID chuẩn hóa (`*S-1-5-18` `SYSTEM` và `*S-1-5-32-544` `Administrators` toàn quyền; cắt kế thừa `/inheritance:r`), ngăn tài khoản Standard User của trẻ xóa/sửa `agent.db` hoặc `config.json`.
2. **Vượt rào Session 0 Isolation & Chống Shatter Attack (`agent/ipc/pipe_server.py`, `pipe_client.py`):**
   * Dịch vụ Windows chạy tại **Session 0** (quyền `SYSTEM`) không thể gọi trực tiếp `GetLastInputInfo()` hay `LockWorkStation()` lên màn hình người dùng ở Session 1+.
   * Kênh **Named Pipe** `\\.\pipe\OpenGuardKidsPipe` áp dụng SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)` cùng cờ `PIPE_REJECT_REMOTE_CLIENTS` để Tray UI ở User Session đồng bộ thời gian idle, nhận popup 10/5/1 phút, lý do chặn (NT4), thực thi `LockWorkStation()` và gửi yêu cầu NT3 (`REQUEST_MORE_TIME`, `REPORT_FALSE_BLOCK`). Khi không có phiên Tray UI kết nối, Service tự động dự phòng bằng `WTSDisconnectSession`.
3. **Tự phục hồi dịch vụ qua Windows SCM (`install_service.bat`):**
   * Đăng ký dịch vụ `OpenGuardKidsAgent` dưới tài khoản `LocalSystem`, khởi động tự động (`start= auto`).
   * Cấu hình `sc.exe failure OpenGuardKidsAgent reset= 86400 actions= restart/5000/restart/5000/restart/10000` và `sc.exe failureflag OpenGuardKidsAgent 1` giúp SCM tự khởi động lại dịch vụ sau **5 giây** nếu tiến trình bị tắt cưỡng bức.

### 2.2. Kịch bản chịu lỗi M5 (Chuẩn bị nghiệm thu trên VM Windows 11)
| Kịch bản M5 | Hành vi thiết kế | Thời gian mục tiêu | Trạng thái kiểm thử tự động |
|---|---|---|---|
| Mất mạng / Đứt kết nối Internet | `sync_cloud_health()` chuyển `server_online=False`, nạp `cached_policy` trong SQLite tiếp tục chặn app/giờ giới nghiêm; sự kiện dồn vào `event_queue` giữ nguyên `idempotency_key` | 0s gián đoạn thực thi | Đã kiểm chứng trong `test_agent_ipc_service.py` & `test_agent_clock.py` |
| Cloud Server ngừng hoạt động (HTTP 503 / Timeout) | Chế độ `fail_open` duy trì chính sách đã lưu gần nhất; chế độ `fail_closed` khi chưa có policy thực hiện khóa bảo vệ | < 5s timeout | Đã kiểm chứng trong `test_agent_ipc_service.py` |
| Tiến trình Service bị kết thúc | SCM Recovery kích hoạt `restart/5000`, khởi động lại Service, nạp lại `active_usage_seconds` cùng ngày và `cached_policy` từ `agent.db` | <= 5 giây trên VM Windows | Đã cấu hình trong `install_service.bat`, sẵn sàng đo thực tế trên VM |
