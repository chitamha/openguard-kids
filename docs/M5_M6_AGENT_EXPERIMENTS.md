# TƯ LIỆU THỰC NGHIỆM KỸ THUẬT AGENT — MỤC M5 & M6 (TV1)

Tài liệu tổng hợp thiết kế, cơ chế chống lùi giờ, khả năng chịu lỗi của dịch vụ Windows và số liệu thực nghiệm kiểm chứng cho mục **M5** và **M6** của Báo cáo Kỹ thuật (`BaoCaoKyThuatMang.pdf`) và Báo cáo chính (`BaoCao.docx`).

---

## 1. Mục M6 — Đồng bộ thời gian & Chống chỉnh lùi đồng hồ (`agent/core/clock_guard.py`)

### 1.1. Bài toán & Kịch bản tấn công
* **Lỗ hổng mục tiêu:** Trẻ em sử dụng máy tính cá nhân có thể chỉnh lùi đồng hồ Windows (ví dụ: lùi 3 giờ từ `21:00` về `18:00`) để né giờ giới nghiêm trong ma trận lịch 7x48 hoặc kéo dài hạn mức ngày.
* **Thách thức triển khai Cloud VPS & Timezone:** Máy chủ `/server` chạy trên Cloud VPS sử dụng múi giờ **UTC (UTC+0)**, trong khi máy trẻ tại Việt Nam sử dụng múi giờ **UTC+7 (`Asia/Ho_Chi_Minh`)**. Đồng thời trên Windows 11, Standard User có thể được cấp quyền đổi múi giờ (`SeTimeZonePrivilege`) mà không cần Admin.

### 1.2. Kiến trúc 3 lớp phòng thủ & chống lách của `ClockGuard`
1. **Đồng hồ đơn điệu (`time.monotonic()`):**
   * Bộ đếm `TimeTracker` và `ClockGuard` tính khoảng thời gian trôi qua bằng `time.monotonic()`, hoàn toàn độc lập với đồng hồ hệ thống (`GetSystemTime` / `time.time()`).
   * Khi trẻ lùi đồng hồ Windows `3 giờ` (`-10.800s`), `expected_from_mono = anchor_wall + (mono_now - anchor_monotonic)` vẫn tiến đều; `rollback_seconds` vượt ngưỡng dung sai NTP (`60 giây`) và kích hoạt khóa máy liên tục theo chu kỳ cooldown, đồng thời `TimeTracker` vẫn tiếp tục tính hạn mức bằng `time.monotonic()` mà không đóng băng quota.
   * **Xử lý Sleep/Hibernate laptop:** Máy tính ngủ đông chỉ làm đồng hồ tường nhảy *tiến*, không bao giờ làm đồng hồ tường lùi về quá khứ; do đó `ClockGuard` không gây khóa nhầm khi trẻ gập/mở máy tính.
2. **Mốc thời gian cao nhất bền vững trong SQLite (`clock_max_seen_utc` trong `agent.db`):**
   * Chống lùi giờ qua khởi động lại (BIOS/Windows restart): `time.monotonic()` bị đặt lại về 0 khi reboot, nhưng `clock_max_seen_utc` lưu trong bảng `agent_state` của `C:\ProgramData\OpenGuardKids\agent.db` (bảo vệ bởi Windows ACL chỉ `SYSTEM`/`Administrators` được ghi) sẽ phát hiện ngay nếu đồng hồ sau khởi động nhỏ hơn mốc đã ghi nhận (`max_seen_utc - adjusted_wall > 60s`).
   * Ghi đĩa được tiết chế định kỳ (`persist_interval_sec = 15s`) và flush tức thì khi phát hiện vi phạm, đồng bộ Server hoặc tắt dịch vụ để giảm SQLite I/O churn cho mục **M4**.
3. **Đối chiếu Cloud Server UTC mỗi nhịp tim (`sync_server_time`) & Neo múi giờ:**
   * Chuyển đổi mọi chuỗi ISO 8601 (`"...Z"`, `"+07:00"`, `datetime`) về **Unix Epoch UTC** trước khi tính độ lệch `offset = server_utc - wall_now` (`2026-12-02T15:00:00+07:00` vs `2026-12-02T08:00:00Z` $\rightarrow$ `offset = 0.000s`).
   * Khi đồng hồ máy trẻ được chỉnh đúng lại theo Cloud UTC (`|offset| <= 120s`), `sync_server_time()` tự động neo lại `clock_max_seen_utc = server_utc` để tránh kẹt khóa oan sau hồi phục.
   * Sử dụng `policy_timezone_offset_hours` cố định (mặc định `UTC+7` qua `OGK_POLICY_TZ_OFFSET`) để đánh giá ma trận lịch 7x48 độc lập với múi giờ Windows mà trẻ có thể đổi.

### 1.3. Kết quả kiểm chứng tự động (`tests/unit/test_agent_clock.py`)
| Kịch bản kiểm thử | Đầu vào mô phỏng | Kết quả quan sát |
|---|---|---|
| Đối chiếu múi giờ Cloud UTC vs máy trẻ UTC+7 | Server `2026-12-02T08:00:00Z` vs Máy `15:00:00+07:00` | `offset = 0.0s`, `tampered = False` |
| Nhiễu NTP nhẹ & lệch trong ngưỡng Server (`90s`) | Đồng hồ chậm `90s` (`<= 120s`), `mono += 1s` | Không khóa nhầm (`tampered = False`) |
| Lùi đồng hồ Windows 3 giờ khi đang chạy & đăng nhập lại | `wall -= 10.800s`, chạy nhiều chu kỳ `run_once()` | Phát hiện tức thì (`rollback > 10.000s`), khóa lặp lại theo cooldown, `active_seconds` vẫn tăng đúng theo `monotonic`, `AppBlocker` tiếp tục quét |
| Hồi phục đồng hồ đúng giờ sau khi bị tamper | Đồng hồ nhảy lại khớp Cloud `server_utc` | `sync_server_time` neo lại `max_seen_utc = server_utc`, hết `tampered` ngay |
| Đẩy tiến đồng hồ 3 giờ trước khi khởi động | `wall = server_utc + 10.800s` | `sync_server_time` phát hiện `offset = -10.800s`, khóa máy & neo lại `max_seen_utc` chuẩn Cloud |

---

## 2. Mục M5 — Khả năng chịu lỗi, Lưu trữ cục bộ & Phục hồi Dịch vụ (`agent/service.py`, `agent/storage/`, `agent/installer/install_service.bat`)

### 2.1. Ba lớp chịu lỗi của Windows Agent
1. **Cô lập quyền truy cập & Lưu trữ Offline (`SQLite WAL + AES-GCM/DPAPI + icacls`):**
   * `agent/storage/local_cache.py`: Lưu chính sách (`cached_policy` kèm `child_id`), hàng đợi sự kiện (`event_queue`) gắn `idempotency_key` bền vững qua retry (không cắt giảm khi retry `limit` nhỏ hơn), hàng đợi yêu cầu NT3 (`child_request_queue`) và trạng thái đồng hồ/giờ thưởng (`active_usage_seconds`, `active_bonus_seconds`, `last_online_utc`) trong `agent.db` (`WAL`, `busy_timeout=5000`).
   * `agent/core/config.py`: Token truy cập, Refresh Token và HMAC Secret được mã hóa bằng **AES-256-GCM** với khóa bọc bởi **Windows DPAPI** (`CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN`, tiền tố `aesgcm_dpapi:`) và ghi file atomic trước khi lưu vào `config.json`. Hỗ trợ `OGK_SERVER_URL`, `OGK_OFFLINE_MAX_DAYS` (mặc định `7` ngày) và `OGK_POLICY_TZ_OFFSET`.
   * `agent/storage/acl_manager.py`: Dùng `icacls` với `/inheritance:r`, `/remove:g` và `/T` theo SID chuẩn hóa (`*S-1-5-18` `SYSTEM` và `*S-1-5-32-544` `Administrators` toàn quyền).
2. **Vượt rào Session 0 Isolation & Chống Shatter Attack (`agent/ipc/pipe_server.py`, `pipe_client.py`):**
   * Kênh **Named Pipe** `\\.\pipe\OpenGuardKidsPipe` áp dụng SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;AU)` (tước `FILE_CREATE_PIPE_INSTANCE`), cờ `FILE_FLAG_FIRST_PIPE_INSTANCE` và `PIPE_REJECT_REMOTE_CLIENTS`.
   * Cơ chế TTL phiên User Session (`15s`): nếu trẻ tắt `tray_app.py`, Service tự động fallback sang `WTSDisconnectSession` để khóa màn hình.
   * Tích hợp vận hành vòng đời `LocalDNSProxy` (`.start()`/`.stop()`, `safesearch_enforced`, rút sự kiện `web_blocked` đẩy lên `event_queue` & popup NT4, `set_quota_exceeded()`).
3. **Tự phục hồi dịch vụ qua Windows SCM (`install_service.bat`):**
   * Khóa ACL `C:\ProgramData\OpenGuardKids` **trước** khi ghi `config.json`, dừng sạch dịch vụ cũ trước khi cập nhật, nạp `REG_MULTI_SZ Environment`, cấu hình `sc.exe failure OpenGuardKidsAgent reset= 86400 actions= restart/5000/restart/5000/restart/10000` và `sc.exe failureflag OpenGuardKidsAgent 1`.

### 2.2. Kịch bản chịu lỗi M5 (Chuẩn bị nghiệm thu trên VM Windows 11)
| Kịch bản M5 | Hành vi thiết kế | Thời gian mục tiêu | Trạng thái kiểm thử tự động |
|---|---|---|---|
| Mất mạng / Đứt kết nối Internet | `sync_cloud_health()` chuyển `server_online=False`, áp dụng `cached_policy` tới hạn `offline_max_days`; quá hạn thì khóa máy nếu `fail_closed` hoặc cảnh báo nếu `fail_open` | 0s gián đoạn thực thi | Đã kiểm chứng trong `test_agent_ipc_service.py` & `test_agent_clock.py` |
| Cloud Server ngừng hoạt động (HTTP 503 / `unhealthy` / Timeout) | `fail_open` duy trì chính sách cache; `fail_closed` khóa bảo vệ khi chưa có policy hoặc đã quá `offline_max_days` | < 5s timeout | Đã kiểm chứng trong `test_agent_ipc_service.py` |
| Tiến trình Service bị kết thúc | SCM Recovery kích hoạt `restart/5000`, khởi động lại Service, khôi phục `active_usage_seconds`, `active_bonus_seconds` và `cached_policy` từ `agent.db` | <= 5 giây trên VM Windows | Đã cấu hình trong `install_service.bat`, sẵn sàng đo thực tế trên VM |
