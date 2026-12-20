# BẢN NHÁP BÀN GIAO `[BƯỚC 3a]` (TV1 — THỨC): PRIVACY, THREAT MODEL & CHƯƠNG AGENT

Tài liệu do **TV1 (Thức)** biên soạn theo phân công `[Bước 3a]` (19/12/2026) để bàn giao nguyên vẹn cho:
- **TV3 (Tâm)** ghép vào `docs/PRIVACY.md` và `docs/THREATMODEL.md` ở **`[Bước 4b]`** (TV1 không sửa trực tiếp 2 tệp do TV3 chủ biên để tránh conflict nhánh).
- **TV3 (Tâm) / cả nhóm** ghép vào **Chương Module Agent & Windows System** trong `docs/BaoCao.docx` ở Tuần 5.
- Các số liệu đo thực tế tham chiếu trực tiếp từ `docs/experiments/M5_M6_AGENT_EXPERIMENTS.md`, `demo/m4_agent_cpu_ram.json` và `demo/m4_agent_cpu_ram_chart.png`.

---

## 1. Phần đóng góp cho `docs/PRIVACY.md` — Mục *"Quyền riêng tư cho bé"* & Kiểm kê dữ liệu cục bộ

### 1.1. Bản dễ hiểu dành cho học sinh tiểu học (đồng bộ `agent/ui/transparency.py`)

> **Chào em! Ứng dụng OpenGuard Kids ghi nhận gì về em?**
>
> OpenGuard Kids là người bạn giúp ba mẹ đồng hành cùng em học tập và giải trí an toàn trên máy tính — **không phải camera theo dõi bí mật**.
>
> **1. Những gì ứng dụng CÓ ghi nhận (tối giản NT2):**
> - Tên ứng dụng em đang mở (ví dụ: Paint, Word, Game) và thời gian em dùng.
> - Tên trang web chính (ví dụ: `youtube.com`), **không** lưu đường dẫn dài hay video cụ thể.
> - Tổng thời gian em đã dùng máy tính trong ngày và số lần bị chặn.
>
> **2. Những gì ứng dụng KHÔNG BAO GIỜ ghi nhận:**
> - **KHÔNG** đọc tin nhắn, email, bài làm hay tệp cá nhân của em.
> - **KHÔNG** ghi lại những phím em gõ (không có keylogger).
> - **KHÔNG** chụp ảnh màn hình hay quay video máy tính của em.
> - **KHÔNG** gửi dữ liệu của em cho bất kỳ công ty quảng cáo bên thứ ba nào.
>
> **3. Quyền lợi của em trên OpenGuard Kids:**
> - Em luôn biết khi nào ứng dụng đang chạy nhờ biểu tượng chiếc khiên trên khay hệ thống (nếu không hiện biểu tượng, ứng dụng tự dừng — **Fail-safe F5**).
> - Em được xem cùng báo cáo và lịch sử thay đổi quy tắc mà ba mẹ xem (**NT5**).
> - Khi đang làm bài mà sắp hết giờ hoặc bị chặn nhầm trang học tập, em có thể bấm **"Xin thêm giờ"** hoặc **"Em nghĩ trang này bị chặn nhầm"** gửi thẳng tới ba mẹ (**NT3**).
> - **7 địa chỉ an toàn & cứu trợ trẻ em luôn mở mọi lúc (NT6):** `111.vn`, `tongdai111.vn`, `hoctructuyen.tongdai111.vn`, `bocongan.gov.vn`, `moh.gov.vn`, `khonggianmang.vn`, `unicef.org`.

### 1.2. Bảng kiểm kê dữ liệu lưu trữ cục bộ trên máy trạm Windows (`C:\ProgramData\OpenGuardKids\`)

| Tệp / Trường cục bộ | Mục đích | Bảo vệ & Quyền truy cập | Thời hạn lưu / Xóa |
| :--- | :--- | :--- | :--- |
| `config.json` (`access_token`, `refresh_token`, `hmac_secret`, `uninstall_recovery_hash`) | Xác thực thiết bị, kiểm tra chữ ký policy HMAC-SHA256, mã khôi phục gỡ cài đặt offline PBKDF2 (`200.000` vòng) | Mã hóa **AES-256-GCM** (AAD theo tên trường) + khóa DEK bọc **Win32 DPAPI** + ACL NTFS chỉ `SYSTEM`/`Administrators` (`icacls`) | Xóa khi chạy `uninstall_service.bat` hợp pháp |
| `agent.db` (`cached_policy`, `event_queue`, `child_request_queue`, `agent_state`) | Thực thi luật khi mất mạng, đồng bộ lô khử trùng `idempotency_key`, neo mốc `clock_max_seen_utc` chống lùi giờ | SQLite WAL + ACL NTFS chỉ `SYSTEM`/`Administrators` | Xóa sự kiện khi đồng bộ thành công, nhận lệnh `PURGE_LOCAL_DATA`, hoặc khi gỡ cài đặt |
| `uninstall_audit.log` | Ghi nhận thời điểm, email phụ huynh và `device_id` khi gỡ hợp pháp (**không lưu mật khẩu hay token**) | ACL NTFS chỉ `SYSTEM`/`Administrators` | Giữ lại sau khi gỡ cài đặt để kiểm toán (**F4**) |

---

## 2. Phần đóng góp cho `docs/THREATMODEL.md` — 3 Mối đe dọa Máy trạm (OS/Endpoint STRIDE)

| ID | Nhóm STRIDE | Kịch bản Đe dọa & Tác nhân | Biện pháp Phòng thủ của Agent | Kết quả Thực nghiệm M3 & Rủi ro còn lại |
| :--- | :--- | :--- | :--- | :--- |
| **T-OS1** | **D**enial of Service / **T**ampering | **Trẻ em dùng Task Manager tắt `tray_app.py` hoặc cố giết `OpenGuardKidsAgent` / đổi tên `.exe` bị cấm** để vô hiệu hóa đếm giờ, thông báo và chặn app. | 1) Service chạy dưới **`LocalSystem` (Session 0)**, Standard User không có quyền dừng; cấu hình **SCM Recovery** `restart/5000/restart/5000/restart/10000` + `failureflag 1`. 2) Mất tín hiệu `tray_app.py` quá TTL **`15s`** → fallback khóa phiên qua `WTSDisconnectSession`. 3) `AppBlocker` nhận diện theo **SHA-256** nội dung file. 4) Đăng ký autostart `HKLM\...\Run` (`pythonw.exe`). | **Đã chặn:** `renamed_exe_sha256_match = True`, fallback lock TTL `0.16ms` (`tray_ttl_fallback_locks = 1`). *Rủi ro còn lại:* Mất tạm thời nguồn đo `idle_seconds` khi Tray bị tắt cho tới lần khởi động lại tiếp theo (mức Thấp–Trung bình). |
| **T-OS2** | **E**levation of Privilege / **R**epudiation | **Gỡ cài đặt trái phép hoặc vào Safe Mode / đầu độc biến môi trường `OGK_*` & `--server-url`** để gỡ bỏ Agent mà không cần mật khẩu phụ huynh (F4). | 1) `uninstall_service.bat` kiểm tra `net session` (bắt buộc UAC Admin), dùng `DisableDelayedExpansion` tránh nuốt dấu `!` trong mã khôi phục, loại bỏ cờ `--server-url`. 2) `uninstall_auth.py` gọi `mgr.load(apply_env=False)`, giữ nguyên `device_id` & `server_spki_pin` từ đĩa khi DPAPI hỏng, xác thực online `/auth/login` + `DELETE /enroll/devices/{id}` (hoặc kiểm tra hostname qua `/enroll/devices` và `/audit?action=UNPAIR_DEVICE` chống IDOR khi `config.json` hỏng hoàn toàn), ghi `uninstall_audit.log` (`LEGAL_UNINSTALL`). 3) Hỗ trợ mã khôi phục offline **PBKDF2-HMAC-SHA256**. | **Đã chặn:** `OGK_FAIL_MODE=broken_value` không làm hỏng config (`config_corrupted = False`, `device_id` giữ nguyên); `--server-url` bị từ chối mã `1`; `My!Secret!99` giữ nguyên qua `cmd.exe`. *Rủi ro còn lại:* Phụ huynh vẫn cần giữ kín mật khẩu tài khoản Windows Administrator để ngăn trẻ vào Safe Mode (mức Trung bình). |
| **T-OS3** | **T**ampering / **I**nformation Disclosure | **Boot USB, tạo tài khoản Windows khác, chỉnh BIOS Clock, hoặc sửa trực tiếp `agent.db` / `config.json`** để vượt hạn mức, đánh cắp token thiết bị hoặc giả mạo chính sách. | 1) Bí mật cục bộ (`access_token`, `refresh_token`, `hmac_secret`, `uninstall_recovery_hash`) mã hóa **AES-256-GCM + Win32 DPAPI** + `icacls` (`*S-1-5-18`, `*S-1-5-32-544`). 2) Chính sách đệm trong `agent.db` kiểm tra chữ ký **HMAC-SHA256**. 3) `ClockGuard` kết hợp `time.monotonic()`, `clock_max_seen_utc` bền vững trong SQLite và đối chiếu Cloud UTC (phát hiện cả lùi giờ qua reboot). 4) Autostart `HKLM\...\Run` tự động phủ mọi tài khoản Standard User mới tạo. | **Đã chặn:** Lật 1 byte DPAPI thật bị từ chối (`dpapi_1byte_tamper_blocked = True`); lùi giờ 3h qua reboot bị bắt trong `2.340ms`. *Rủi ro còn lại:* Nếu trẻ có quyền vật lý + không khóa BIOS/BitLocker thì có thể boot Linux Live USB sửa NTFS; cần cấu hình khóa BIOS & BitLocker khi triển khai thực tế (mức Thấp–Trung bình). |

---

## 3. Bản nháp Chương *Module Agent & Windows System* (dành cho `docs/BaoCao.docx`)

### 3.1. Kiến trúc tổng thể & Vượt rào Session 0 Isolation
Windows Agent (`agent/`) được chia thành 2 tiến trình tách biệt đặc quyền nhằm đảm bảo vừa chống trẻ vô hiệu hóa dễ dàng, vừa hiển thị minh bạch trên màn hình làm việc (**NT1, F4, F5**):
- **Tiến trình dịch vụ (`agent/service.py` — `OpenGuardKidsAgent`):** Chạy ở **Session 0** dưới tài khoản `LocalSystem`, nắm độc quyền `config.json` (DPAPI/AES-GCM), `agent.db` (SQLite WAL), `LocalDNSProxy`, `AdapterGuard`, `AppBlocker`, `ClockGuard`, `TimeTracker`, kết nối HTTPS/WSS với Cloud Server và bộ đếm hạn mức.
- **Tiến trình giao diện (`agent/tray_app.py`):** Chạy trong phiên **User Session** của trẻ (Standard User) qua khóa `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` dùng `pythonw.exe` (không hiện cửa sổ console đen). Toàn bộ trao đổi với Service đi qua **Named Pipe** `\\.\pipe\OpenGuardKidsPipe` áp dụng SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;AU)` (tước `FILE_CREATE_PIPE_INSTANCE`), cờ `FILE_FLAG_FIRST_PIPE_INSTANCE` và `PIPE_REJECT_REMOTE_CLIENTS` nhằm ngăn tấn công Pipe Squatting và Shatter Attack.

### 3.2. Thực thi chính sách Thời gian & Ứng dụng (F1, F2, M6)
- **Active/Idle & Ma trận lịch 7x48:** `TimeTracker` nhận `idle_seconds` từ API Win32 `GetLastInputInfo` qua Named Pipe (ngưỡng rảnh 120s), trừ hạn mức dựa trên `time.monotonic()`, và đánh giá ma trận lịch 7x48 (`336` bit, mỗi ô 30 phút) theo múi giờ cố định `policy_timezone_offset_hours` (mặc định `UTC+7`).
- **Chặn ứng dụng theo nội dung nhị phân (`AppBlocker`):** Tính **SHA-256** theo từng khối 64 KB thay vì so khớp tên tệp, chặn triệt để thủ thuật đổi tên `game.exe` → `word.exe`, đồng thời áp dụng cooldown chống bão popup NT4 trong `_collect_app_violations()` nhưng vẫn ghi đầy đủ sự kiện lên `LocalCache`.
- **Chống chỉnh lùi đồng hồ (`ClockGuard` — M6):** Kết hợp 3 lớp (`time.monotonic()`, `clock_max_seen_utc` trong SQLite WAL và `sync_server_time` đối chiếu Cloud UTC). Kết quả thực nghiệm trên Windows 11 phát hiện lùi 3 giờ trong **`12.155 ms`**, phát hiện sau reboot trong **`2.340 ms`** và tự neo lại khi đồng hồ khôi phục đúng giờ Cloud UTC.

### 3.3. Bảo mật Cấu hình, Giao diện Minh bạch & Gỡ cài đặt An toàn (F4, F5, NT1–NT6)
- **Bảo mật cấu hình (`agent/core/config.py`):** Các trường bí mật (`access_token`, `refresh_token`, `hmac_secret`, `uninstall_recovery_hash`) được mã hóa bằng **AES-256-GCM** (DEK 32 byte, nonce 12 byte ngẫu nhiên, AAD theo tên trường, thẻ xác thực 16 byte), bọc DEK qua **Win32 DPAPI** (`WinDLL("crypt32", use_last_error=True)`). Tham số **`server_spki_pin`** (RFC 7469) và **`ca_bundle_path`** được nạp đồng bộ vào cả REST (`EnrollClient`, `HeartbeatClient`) lẫn WebSocket (`_ServiceWebSocketClient`) ngay từ `_start_auxiliary_services()`. Chính sách **`offline_max_days`** hỗ trợ minh bạch hai chế độ `fail_open` và `fail_closed` kèm lý giải bảo mật (`FAIL_MODE_RATIONALE`).
- **Tray UI & Thông báo nhân văn (`agent/ui/`):**
  - `tray.py`: Biểu tượng khiên 3 mức màu (xanh/cam/đỏ, có cache ảnh Pillow), luôn hiển thị thời gian còn lại hiệu dụng (tính cả hạn mức ngày lẫn `curfew_remaining_seconds`). Cắt chuỗi an toàn theo giới hạn Win32 `NOTIFYICONDATAW` (`63`/`255` ký tự) và áp dụng **Fail-safe F5** (thoát mã lỗi `1` nếu mất hiển thị icon lúc khởi chạy hoặc trong lúc chạy).
  - `dialogs.py` & `transparency.py`: Kiến trúc `TkUiDispatcher` cô lập 1 luồng Tkinter duy nhất; thông báo một chiều (`wait=False`) mở bằng `tk.Toplevel` non-modal không chặn hàng đợi cảnh báo 10/5/1p/60s. Callback menu khay *"Xin thêm giờ"* và *"Báo chặn nhầm"* chạy trên daemon thread tránh khóa luồng Win32 của `pystray`. Nút *"Xem báo cáo & nhật ký của em"* trỏ thẳng tới `/dashboard/child-view`.
- **Gỡ cài đặt hợp pháp (`uninstall_service.bat`, `uninstall_auth.py`):** Đòi hỏi quyền Admin (`net session`), đọc `config.json` gốc không trộn biến môi trường shell (`apply_env=False`), giữ nguyên kiểm tra sở hữu thiết bị chống IDOR ngay cả khi cấu hình bị hỏng DPAPI hoặc mất JSON, hỗ trợ mã khôi phục offline **PBKDF2-HMAC-SHA256** (`200.000` vòng, giữ nguyên ký tự `!` qua `DisableDelayedExpansion` và `OGK_UNINSTALL_RECOVERY_CODE`), ghi `uninstall_audit.log` (`LEGAL_UNINSTALL`), tắt SCM Recovery, dừng/xóa Service và hoàn nguyên DNS/Firewall.

### 3.4. Tóm tắt Kết quả Kiểm chứng Tự động & Thực nghiệm
- **Hiệu năng (M4, `n = 35` mẫu/chế độ trên Windows 11):** RAM RSS `p95 = 47.46 MB` (rảnh) / `47.72 MB` (cao điểm); CPU chuẩn hóa Task Manager `p50 = 0.10%` (rảnh) / `0.78%` (cao điểm với `1.653` DNS queries + `290` IPC/WAL ops trong 35s).
- **Khả năng chịu lỗi (M5, `n = 15` lần):** Thời gian phục hồi trạng thái SQLite WAL đạt `p50 = 26.14 ms` (`max = 32.93 ms`), bảo toàn 100% chính sách đệm, hạn mức đã dùng, giờ thưởng và hàng đợi sự kiện.
- **Chất lượng mã nguồn:** Đạt trọn bộ 4 cổng CI chính thức của kho mã (`flake8` `0` lỗi, `mypy` `0` lỗi, `pylint W0150,R1732` `10.00/10`, `pytest --cov=./ --cov-fail-under=100` `100.00%` độ phủ).
