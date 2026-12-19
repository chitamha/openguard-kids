# TƯ LIỆU THỰC NGHIỆM KỸ THUẬT OS / AGENT — MỤC M2–M6 (TV1)

Tài liệu tổng hợp thiết kế kiến trúc, bảng so sánh kỹ thuật hệ điều hành, kịch bản bypass OS, số liệu thực nghiệm CPU/RAM (`n = 35` mẫu/chế độ), khả năng chịu lỗi dịch vụ Windows (`M5`), chống chỉnh lùi đồng hồ (`M6`) và bảo mật cấu hình (`server_spki_pin`, `AES-256-GCM + DPAPI`, `uninstall_auth`) phục vụ bàn giao cho **TV2 (Phú)** tổng hợp `docs/BaoCaoKyThuatMang.pdf` (`[Bước 4a]`) và **TV3 (Tâm)** ghép vào `docs/BaoCao.docx`.

- **Tác giả:** TV1 (Thức — `TinyTech-67311`)
- **Mốc hoàn thành:** `[Bước 3a]` (19/12/2026) — cập nhật ngày `20/12/2026`
- **Môi trường đo thực tế:** `Windows 11 Pro (10.0.26300, AMD64)` · `16 logical CPUs` · `15.31 GB RAM` · `Python 3.12.10`
- **Dữ liệu đo gốc đính kèm:**
  - `demo/m4_agent_cpu_ram.json` (70 mẫu số liệu thô: 35 rảnh + 35 cao điểm)
  - `demo/m4_agent_cpu_ram_chart.png` (biểu đồ trực quan CPU/RAM & bảng `p50`/`p95`/`max`)

---

## 1. Mục M2 — So sánh Giải pháp Can thiệp Hệ điều hành Windows (User-mode Service vs WFP / Minifilter / GPO)

| Tiêu chí kỹ thuật | OpenGuard Kids (Windows Service User-mode + `psutil` SHA-256 + Local DNS Proxy) | WFP Callout Driver (Kernel-mode) | File System Minifilter / ETW Kernel | Group Policy / Microsoft Family Safety |
| :--- | :--- | :--- | :--- | :--- |
| **Lớp hoạt động** | User-mode (`LocalSystem`, Session 0) + Tray UI User Session qua Named Pipe | Kernel-mode (`Ring 0`, WDK/C/C++) | Kernel-mode (`FltMgr` / ETW provider) | OS built-in / Microsoft Cloud Account |
| **Chữ ký driver (EV Code Signing)** | **Không cần** (triển khai Python trên máy sạch < 15 phút) | **Bắt buộc** EV cert + WHQL (rào cản chi phí lớn cho đồ án) | **Bắt buộc** EV cert + WHQL | Có sẵn trong Windows |
| **Rủi ro màn hình xanh (BSOD)** | **Không** (lỗi chỉ dừng ở dịch vụ, SCM tự restart sau 5s) | Cao nếu rò rỉ pool hoặc deadlock ở IRQL cao | Cao nếu hook sai I/O path | Rất thấp |
| **Chống đổi tên file `.exe`** | **Có** (băm SHA-256 từng khối 64 KB trong `AppBlocker`) | Có (theo AppID/process path, hạn chế hash streaming) | Có (chặn ngay `IRP_MJ_CREATE`) | AppLocker hỗ trợ hash nhưng yêu cầu bản Enterprise/Education |
| **Lọc web & SafeSearch (F2, NT6)** | **Có** (`LocalDNSProxy` UDP/TCP 53, DoH canary `NXDOMAIN`, 7 miền NT6 bất biến) | Rất mạnh (kiểm soát trực tiếp IP/SNI/QUIC) | Không chuyên lọc mạng | Không hỗ trợ tùy biến danh mục 200+ miền VN & NT6 |
| **Minh bạch với trẻ (NT1, NT3, NT5)** | **Rất tốt** (Tray UI + *"Ứng dụng này ghi nhận gì về em?"* + Xin thêm giờ) | Khó trực quan nếu không kèm User-mode UI | Khó trực quan | Thấp (khó mở rộng luồng Xin thêm giờ/Audit NT5) |
| **Điểm hạn chế trung thực** | Không chặn được truy cập IP thô / VPN full-tunnel tầng kernel; chịu giới hạn Admin cục bộ | Chi phí phát triển & bảo trì rất cao | Nguy cơ biến tướng thành công cụ giám sát sâu (stalkerware) | Phụ thuộc tài khoản Microsoft & gói Pro/Edu |

**Kết luận kiến trúc M2:** Phương án **User-mode `LocalSystem` Service kết hợp `psutil` SHA-256, `LocalDNSProxy`, `AdapterGuard` và kênh IPC Named Pipe bảo vệ bằng SDDL** đạt điểm cân bằng tối ưu giữa an toàn triển khai (0 rủi ro BSOD, không cần EV driver signing), khả năng chống bypass thực tế ở môi trường Standard User, và tuân thủ triệt để nguyên tắc minh bạch chống stalkerware (**NT1–NT6**).

---

## 2. Mục M3 — Thực nghiệm 3 Nhóm Bypass Hệ điều hành (OS Bypass Experiments)

### 2.1. Kết quả kiểm chứng tự động trên Windows 11 (`20/12/2026`)

| # | Kịch bản tấn công / Bypass | Cơ chế phòng thủ | Kết quả thực nghiệm thực tế | Trạng thái |
| :-: | :--- | :--- | :--- | :---: |
| **1a** | **Đổi tên tệp `.exe` bị cấm** (`blocked_game.exe` → `homework_word.exe`) | `AppBlocker` nhận diện theo **SHA-256** nội dung nhị phân, bỏ qua tên file | `sha256` trùng khớp 100% (`08e9d58712316218...`), `renamed_exe_sha256_match = True` | **Đã chặn** |
| **1b** | **Mở Task Manager tắt `tray_app.py` (Standard User)** | TTL phiên User Session **`15s`**; quá hạn Service fallback gọi `WTSDisconnectSession` | Ghi nhận `User Session Tray UI disconnected (TTL 15.0s)` và kích hoạt fallback lock sau `0.16ms` (`tray_ttl_fallback_locks = 1`) | **Đã chặn (khóa bảo vệ)** |
| **1c** | **Mở Task Manager tắt `OpenGuardKidsAgent` (Service)** | Standard User không đủ quyền dừng `LocalSystem`; với tiến trình crash bất ngờ, SCM Recovery tự restart | `install_service.bat` cấu hình `sc.exe failure reset= 86400 actions= restart/5000/restart/5000/restart/10000` + `failureflag 1` | **Cấu hình sẵn sàng nghiệm thu VM** |
| **2a** | **Gỡ cài đặt trái phép / Bypass qua biến môi trường `OGK_*` & `--server-url`** | `uninstall_auth.py` đọc `mgr.load(apply_env=False)`, giữ nguyên `device_id` & `server_spki_pin` trên đĩa, bỏ cờ `--server-url`, kiểm tra quyền sở hữu hostname chống IDOR | Đặt `OGK_FAIL_MODE=broken_value` → **bị bỏ qua** (`config_corrupted = False`, `device_id = "dev_real_m3"`, `authorized = False`); `--server-url` bị từ chối mã `1` | **Đã chặn (vá triệt để `[2B-1]`)** |
| **2b** | **Gõ mã khôi phục offline chứa `!` qua `cmd.exe`** (`My!Secret!99`) | `uninstall_service.bat` bật `DisableDelayedExpansion` khi parse args và truyền qua biến môi trường `OGK_UNINSTALL_RECOVERY_CODE` | Giá trị Python nhận đúng nguyên vẹn **`'My!Secret!99'`** (`recovery_code_exclamation_preserved = True`) | **Đã khắc phục (`[2B-4]`)** |
| **2c** | **Chỉnh sửa 1 byte tệp bí mật `config.json` (DPAPI / AES-GCM)** | Win32 DPAPI (`CryptProtectData`/`CryptUnprotectData`) + AES-256-GCM (AAD theo `field_name`, thẻ xác thực 16 byte) + ACL NTFS | Thực nghiệm DPAPI thật (`len = 246`), lật 1 byte bị từ chối ngay (`dpapi_1byte_tamper_blocked = True`) | **Đã chặn** |
| **3** | **Safe Mode / Boot USB / Tài khoản Windows Admin khác / BIOS Clock** | Chế độ giới hạn vật lý của phần mềm User-mode không gắn TPM/BitLocker | Ghi nhận trung thực là **giới hạn kiến trúc còn lại**: (1) Khóa **BIOS Password** & tắt Boot USB trên máy thật; (2) Chỉ cấp **Standard User** cho trẻ (không cấp Local Admin); (3) Khi khởi động lại sau khi đổi BIOS Clock, `ClockGuard` vẫn phát hiện lùi giờ nhờ `clock_max_seen_utc` bền vững trong SQLite | **Chấp nhận rủi ro + Khuyến nghị vận hành** |

### 2.2. Ghi chú rà soát trung thực cho Safe Mode & Boot USB
- **Windows Safe Mode (không tải Service bên thứ ba):** Khi không có quyền Administrator, trẻ không thể bật `msconfig` / `bcdedit` hoặc nhấn nút giữ `Shift + Restart` vào Safe Mode với quyền quản trị nếu mật khẩu Admin được phụ huynh giữ kín. Trên VM Windows 11, nếu trẻ cố ý kích hoạt Safe Mode bằng quyền Admin cục bộ hoặc khởi động bằng Linux Live USB để sửa trực tiếp phân vùng NTFS, **biện pháp duy nhất ở lớp phần mềm là mã hóa ổ đĩa BitLocker + khóa BIOS/UEFI + tách tài khoản Admin riêng biệt**.
- **Tài khoản Windows khác trên cùng máy:** `install_service.bat` đăng ký `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` (`--scope machine`) nên Tray UI tự khởi động trên **mọi** tài khoản Windows Standard User mới tạo; dịch vụ `OpenGuardKidsAgent` chạy cấp hệ thống (`LocalSystem`) nên áp dụng xuyên suốt mọi phiên người dùng.

---

## 3. Mục M4 — Đo hiệu năng CPU & RAM của Agent (`n = 35` mẫu/chế độ)

### 3.1. Phương pháp đo
- Đo trực tiếp bằng `psutil.Process` trên máy thật `Windows 11 Pro (10.0.26300, AMD64, 16 logical CPUs, 15.31 GB RAM)` với **đồng thời** các thành phần lõi của Agent: `AgentServiceCoordinator`, `LocalDNSProxy` (UDP loopback cục bộ), `AppBlocker` (quét tiến trình Windows thật), `TimeTracker`, `ClockGuard`, `NamedPipeServer` và `LocalCache` (SQLite WAL).
- **Chế độ Rảnh (Idle):** `35` mẫu cách nhau `1 giây`, mô phỏng trẻ rời máy (`idle_seconds = 120s`), không có truy vấn DNS hay tác vụ ghi dồn dập.
- **Chế độ Cao điểm (Peak):** `35` mẫu cách nhau `1 giây`, chịu tải đồng thời từ 2 luồng nền: **`1.653` truy vấn DNS UDP** (~47 truy vấn/giây, trộn tên miền bị chặn `tiktok.com`/`roblox.com`, `111.vn`, SafeSearch `www.google.com`, DoH canary `use-application-dns.net`) và **`290` lượt đồng bộ IPC + ghi SQLite WAL** (~8.3 lượt/giây).
- **Lưu ý quy ước CPU:** `CPU single-core (%)` theo chuẩn `psutil` (`100%` = kín 1 lõi logic); `CPU TaskMgr norm (%)` = chia cho `16` lõi logic (tương ứng số hiển thị trên Windows Task Manager).

### 3.2. Bảng tổng hợp số liệu thực nghiệm M4 (`demo/m4_agent_cpu_ram.json`)

| Chỉ số | Chế độ | `n` | `min` | `mean` | **`p50`** | **`p95`** | `max` |
| :--- | :---: | :-: | :---: | :---: | :---: | :---: | :---: |
| **CPU đơn nhân (`%`, psutil)** | Rảnh (Idle) | 35 | 0.00 | 1.73 | **1.60** | **3.10** | 3.10 |
| **CPU đơn nhân (`%`, psutil)** | Cao điểm (Peak) | 35 | 6.20 | 13.81 | **12.50** | **20.00** | 23.10 |
| **CPU chuẩn hóa Task Manager (`%`)** | Rảnh (Idle) | 35 | 0.00 | 0.11 | **0.10** | **0.19** | 0.19 |
| **CPU chuẩn hóa Task Manager (`%`)** | Cao điểm (Peak) | 35 | 0.39 | 0.86 | **0.78** | **1.25** | 1.44 |
| **RAM RSS (`MB`)** | Rảnh (Idle) | 35 | 46.22 | 47.23 | **47.34** | **47.46** | 47.47 |
| **RAM RSS (`MB`)** | Cao điểm (Peak) | 35 | 47.11 | 47.64 | **47.65** | **47.72** | 47.72 |
| **RAM USS / Private (`MB`)** | Rảnh (Idle) | 35 | 33.50 | 37.53 | **39.02** | **39.14** | 39.14 |
| **RAM USS / Private (`MB`)** | Cao điểm (Peak) | 35 | 38.90 | 39.31 | **39.32** | **39.38** | 39.38 |
| **Số luồng (Threads)** | Rảnh / Cao điểm | 35 | 6 / 8 | 6.4 / 9.9 | **6 / 11** | **8 / 11** | 8 / 11 |

**Nhận xét:** Mức tiêu thụ RAM rất ổn định (**`p95` RSS = `47.46 MB` rảnh, `47.72 MB` cao điểm**, độ lệch chỉ `+0.26 MB` qua `1.653` truy vấn DNS và `290` lượt ghi SQLite WAL — không có dấu hiệu rò rỉ bộ nhớ). CPU chuẩn hóa Task Manager chỉ **`0.10%` (`p50`) khi rảnh** và **`0.78%` (`p50`) / `1.25%` (`p95`) khi chịu tải cao**, hoàn toàn nhẹ cho máy tính học tập của trẻ em. Biểu đồ chi tiết xem tại `demo/m4_agent_cpu_ram_chart.png`.

---

## 4. Mục M5 — Khả năng chịu lỗi, Bảo mật cấu hình (`server_spki_pin`) & Phục hồi Dịch vụ

### 4.1. Ba lớp chịu lỗi & bảo mật cấu hình Agent (`[Bước 1b]` + `[Bước 2b]`)
1. **Lưu trữ cục bộ an toàn (`SQLite WAL` + `AES-256-GCM / Win32 DPAPI` + `icacls`):**
   - `agent/storage/local_cache.py`: lưu `cached_policy`, `event_queue` (khử trùng `idempotency_key`), `child_request_queue` và trạng thái thời gian/giờ thưởng (`active_usage_seconds`, `active_bonus_seconds`, `last_online_utc`) trong `agent.db` (`WAL`, `busy_timeout=5000`).
   - `agent/core/config.py`: mã hóa `access_token`, `refresh_token`, `hmac_secret` và `uninstall_recovery_hash` (**PBKDF2-HMAC-SHA256**, `200.000` vòng) bằng **AES-256-GCM** (DEK 32 byte + nonce 12 byte + AAD theo `field_name`, thẻ xác thực 16 byte), bọc DEK qua `CryptProtectData` (`CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN`, dùng `WinDLL("crypt32", use_last_error=True)`). Mặc định từ chối secret plaintext cũ (`allow_legacy_plaintext=False`).
   - **Ghim chứng chỉ `server_spki_pin`:** Hỗ trợ chuẩn RFC 7469 (`sha256/<base64>`, `sha256:<hex>`, 64-hex), danh sách nhiều pin khử trùng, `ca_bundle_path`, `tls_pin_mode` (`ca_or_peer` / `strict_peer`). Trong `agent/service.py`, `_start_auxiliary_services()` nạp và đồng bộ `_tls_config` từ `config.json` **trước** khi khởi chạy WebSocket client (`[1B-1]`).
   - `agent/storage/acl_manager.py`: gọi `icacls /inheritance:r /remove:g` theo SID chuẩn hóa (`*S-1-5-18` `SYSTEM`, `*S-1-5-32-544` `Administrators`), kèm cảnh báo rõ nếu `AclResult.applied=False`.
2. **Chính sách hết hạn ngoại tuyến (`offline_max_days`, `FAIL_MODE_RATIONALE`):**
   - **`fail_open` (mặc định):** Sau khi quá hạn `offline_max_days`, giữ nguyên chính sách đệm gần nhất và báo cảnh báo cho trẻ/phụ huynh để không làm gián đoạn việc học khi máy tính mất mạng dài ngày hoặc Server bảo trì.
   - **`fail_closed`:** Sau khi quá hạn `offline_max_days` (hoặc chưa có chính sách đệm), tự động khóa màn hình (khóa bám dính theo cooldown + đẩy 1 sự kiện `screen_locked` & 1 thông báo NT4) để ngăn trẻ cố tình ngắt mạng nhằm vô hiệu hóa cập nhật luật mới.
3. **Vượt rào Session 0 Isolation, Fail-safe Tray & SCM Recovery:**
   - Named Pipe `\\.\pipe\OpenGuardKidsPipe` áp dụng SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;AU)` + `FILE_FLAG_FIRST_PIPE_INSTANCE` + `PIPE_REJECT_REMOTE_CLIENTS`.
   - `DialogPresenter` hiển thị thông báo một chiều (`wait=False`) bằng cửa sổ `tk.Toplevel` không chặn hàng đợi `TkUiDispatcher`; callback menu khay chạy trên daemon thread tránh đơ `pystray` Win32; `SystemTrayIcon.notify()` cắt chuỗi theo chuẩn `NOTIFYICONDATAW` (`63`/`255` ký tự) kèm fallback dialog khi trả `False`; watchdog F5 trả mã thoát **`1`** khi mất icon lúc đang chạy.
   - `install_service.bat`: khóa ACL trước khi ghi `config.json`, truyền tùy chọn `OGK_SERVER_SPKI_PIN` / `OGK_CA_BUNDLE` / `OGK_RECOVERY_CODE`, đăng ký `HKLM\...\Run` (`pythonw.exe`) và `sc.exe failure restart/5000/restart/5000/restart/10000` + `failureflag 1`.

### 4.2. Số liệu thực nghiệm phục hồi trạng thái M5 (`n = 15` lần mô phỏng sập/khởi động lại)

| Kịch bản M5 | `n` | `min` | `mean` | **`p50`** | **`p95`** | `max` | Kết quả kiểm chứng |
| :--- | :-: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Phục hồi trạng thái SQLite WAL (`bootstrap()`)** | 15 | 24.72 ms | 26.70 ms | **26.14 ms** | **30.65 ms** | 32.93 ms | Bảo toàn nguyên vẹn `policy_version=9`, `active_seconds=1845.5s`, `bonus_seconds=900s`, `20/20` sự kiện chờ |
| **Mất kết nối quá `offline_max_days=1` (`fail_open`)** | 1 | — | — | — | — | — | `server_online = False`, `locked_count = 0` (giữ luật cache, không khóa học tập) |
| **Mất kết nối quá `offline_max_days=1` (`fail_closed`)** | 1 | — | — | — | — | — | `server_online = False`, `locked_count = 1` (tự khóa ngay trong `0.00ms` logic nội bộ) |
| **Khởi động lại tiến trình Service bị kill** | — | — | — | — | — | ≤ 5.000 ms (mục tiêu SCM) | Cấu hình `restart/5000` sẵn sàng đo nghiệm thu trực tiếp trên VM Windows 11 sạch (`[Bước 5]`) |

---

## 5. Mục M6 — Đồng bộ thời gian & Chống chỉnh lùi đồng hồ (`agent/core/clock_guard.py`)

### 5.1. Kiến trúc 3 lớp phòng thủ
1. **Đồng hồ đơn điệu (`time.monotonic()`):** Độc lập với `GetSystemTime` / `time.time()`; không đóng băng quota khi trẻ lùi giờ Windows và không khóa nhầm khi laptop Sleep/Hibernate.
2. **Mốc thời gian cao nhất bền vững trong SQLite (`clock_max_seen_utc`):** Chống lùi giờ qua khởi động lại BIOS/Windows; tiết chế ghi đĩa (`persist_interval_sec = 15s`) và flush tức thì khi phát hiện vi phạm.
3. **Đối chiếu Cloud Server UTC mỗi nhịp tim (`sync_server_time`) & Neo múi giờ cố định:** Chuẩn hóa mọi ISO 8601 (`Z`, `+07:00`) về Unix Epoch UTC; ép `policy_timezone_offset_hours` cố định (mặc định `UTC+7`) chống lách đổi múi giờ Windows (`SeTimeZonePrivilege`).

### 5.2. Số liệu thực nghiệm M6 trên Windows 11 (`20/12/2026`)

| Kịch bản kiểm thử M6 | Mô phỏng đầu vào | `tampered` | `rollback` / `offset` | Thời gian phát hiện |
| :--- | :--- | :---: | :---: | :---: |
| Đối chiếu múi giờ Cloud UTC vs máy trẻ | Chuỗi ISO `Z` khớp đồng hồ tường | `False` | `offset = 0.0 s` | **2.954 ms** |
| Lùi đồng hồ Windows 3 giờ khi đang chạy | `wall -= 10.800s`, `mono += 1s` | `True` | `rollback = 10.801,0 s` | **12.155 ms** |
| Khởi động lại sau khi lùi giờ (`clock_max_seen_utc`) | Reset `monotonic = 5s`, đọc lại `agent.db` | `True` | `rollback = 10.801,0 s` | **2.340 ms** |
| Đẩy tiến đồng hồ Windows 3 giờ trước khi sync | `wall = server_utc + 10.800s` | `True` | `offset = -10.800,0 s` | **15.304 ms** |
| Hồi phục đồng hồ khớp Cloud UTC | `wall = server_utc` | `False` | `offset = 0.0 s` (tự neo lại) | tức thì |
