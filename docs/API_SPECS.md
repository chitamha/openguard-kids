# API SPECIFICATIONS (ĐẶC TẢ API)

**Phiên bản:** 2.0 (Đồng bộ hoàn chỉnh với mã nguồn Server, Agent & Dashboard)

---

## 1. TỔNG QUAN & BỐI CẢNH KIẾN TRÚC

1. **Windows Client Agent (TV1):** Tiến trình dịch vụ chạy nền tại Session 0 (`LocalSystem`), chịu trách nhiệm thực thi chính sách, khóa máy tức thì, đồng hồ đơn điệu và đệm sự kiện ngoại tuyến (`agent/service.py`).
2. **Network & DNS Proxy (TV2):** Bộ lọc mạng cục bộ `127.0.0.1:53`, phân giải DNS, điều hướng SafeSearch, chặn DoH và bảo vệ card mạng (`AdapterGuard`).
3. **Backend Server & Security (TV3):** Máy chủ FastAPI xử lý xác thực Argon2id, phiên 12 giờ + CSRF, lưu trữ SQLite WAL, phân phối chính sách ký HMAC-SHA256 và WebSocket Broker thời gian thực.

### Hệ thống sử dụng mô hình kết hợp (Hybrid Architecture):

* **RESTful (HTTP/JSON):** Dành cho xác thực, ghép đôi thiết bị, cấu hình chính sách/tên miền, báo cáo thống kê, xuất CSV/PDF và thu thập sự kiện theo lô idempotent.
* **WebSocket (RFC 6455):** Kênh truyền thông hai chiều thường trực (`/ws/commands`) chuyên biệt cho các lệnh khẩn cấp (`< 5 giây`) như khóa ngay, mở khóa, thưởng giờ, đồng bộ chính sách và xóa dữ liệu cục bộ.

---

## 2. NGUYÊN TẮC THIẾT KẾ, QUYỀN RIÊNG TƯ & BẢO MẬT (NT2, NT5, NT6, F5)

### 1. Tối thiểu hóa dữ liệu (Data Minimization - NT2)

* **Tuyệt đối KHÔNG lưu URL đầy đủ, query string, window title, keylogger hay screenshot:** Bảng `events` và schema `EventItemRequest` (với `ConfigDict(extra="forbid")`) từ chối ngay ở biên API (`HTTP 422`) nếu payload chứa các trường bị cấm (`url`, `full_url`, `url_path`, `path`, `query`, `query_string`, `params`, `window_title`, `title`, `page_title`, `tab_title`, `keystrokes`, `keylog`, `screenshot`, `screenshots`, `screen_capture`, `clipboard`) hoặc `subject` chứa `://`, `/`, `\`, `?`, `&`, `=`, `#`, `@`, `:`, khoảng trắng.
* **Chỉ thu thập Metadata kỹ thuật:**
  * `subject`: Tên tệp thực thi (`code.exe`, `notepad++.exe`) hoặc tên miền FQDN thuần (`tiktok.com`).
  * `sha256`: Mã băm SHA-256 (64 hex) của tệp thực thi (tùy chọn).
  * `duration_sec` & `timestamp`: Thời lượng (`0..86400` giây) và mốc thời gian UTC.

### 2. Minh bạch hai chiều & Bảo vệ khẩn cấp (NT5, NT6)

* **NT5:** Cả phụ huynh và thiết bị đã ghép đôi của chính trẻ đều có thể truy vấn `GET /api/v1/policy/{child_id}/audit-logs`, `GET /api/v1/events/children/{child_id}` và `GET /api/v1/reports/children/{child_id}` (chặn IDOR `HTTP 403` nếu truy cập trẻ khác). Mọi thao tác quản trị (kể cả lệnh khẩn cấp qua WebSocket) đều ghi vào `audit_logs`.
* **NT6:** 7 tên miền cứu nạn khẩn cấp (`111.vn`, `tongdai111.vn`, `hoctructuyen.tongdai111.vn`, `bocongan.gov.vn`, `moh.gov.vn`, `khonggianmang.vn`, `unicef.org`) luôn được bảo vệ bất biến — mọi thao tác chặn, gỡ whitelist hoặc xóa đều bị từ chối `403 NT6_WHITELIST_PROTECTED`.

### 3. Bảo mật xác thực, phiên & toàn vẹn (F5)

* **Argon2id:** Mật khẩu phụ huynh tối thiểu 10 ký tự, băm bằng `argon2-cffi` (`Type.ID`), có kiểm tra băm giả lập (`_DUMMY_ARGON2_HASH`) khi email không tồn tại để chống timing attack.
* **Rate Limit kép theo Email & IP:** `LoginRateLimiter` khóa tạm 15 phút (`429`) sau 5 lần sai liên tiếp trên cùng email hoặc cùng IP; kết hợp `slowapi` (`Limiter(key_func=extract_client_ip)`) giới hạn tần suất theo IP trên `/auth/login`, `/auth/register`, `/auth/refresh` và `/enroll/pair`.
* **Phiên phụ huynh 12 giờ & thu hồi phía máy chủ:** Access Token hạn 15 phút (`900s`), Refresh Token gắn phiên `AuthSession` trong SQLite có hạn tối đa **12 giờ** (`43200s`), xoay vòng `jti` khi `/auth/refresh`, và hủy hiệu lực ngay lập tức phía server (`AuthSession.revoked_at` + `RevokedToken`) khi `POST /api/v1/auth/logout`.
* **Kiểm soát truy cập 3 vai trò (RBAC 3 roles) & chống IDOR (F5):**
  * `parent`: Toàn quyền CRUD hồ sơ trẻ của chính mình, phê duyệt/từ chối `/requests`, xuất báo cáo và đọc `audit_logs` thuộc gia đình mình.
  * `child-view`: Tài khoản chỉ xem gắn cố định `linked_child_id`; được xem thông tin hồ sơ, chính sách, danh sách domain, `/events`, `/reports`, `/audit`, gửi yêu cầu `/requests` cho chính `linked_child_id`, nhưng bị từ chối **`403 INSUFFICIENT_ROLE`** (HTTP) và **`1008`** (Dashboard WebSocket) đối với mọi thao tác ghi cấu hình, duyệt yêu cầu hoặc xem hồ sơ trẻ khác.
  * `admin`: Quản trị viên hệ thống có quyền truy xuất và điều phối kiểm toán/chính sách trên toàn hệ thống.
  * Tài khoản đăng ký công khai (`POST /api/v1/auth/register`) luôn bị ép `role="parent"` để chống mass-assignment nâng quyền.
* **Cookie & Chống CSRF:** Cookie `access_token` (`HttpOnly`), `refresh_token` (`HttpOnly`, `path=/api/v1/auth`), và `ogk_csrf_token` (Double-Submit Cookie); đều gắn `SameSite=Lax` và `Secure` (tự động nhận diện HTTPS/Reverse Proxy khi `OGK_COOKIE_SECURE=auto`, hoặc ép `true`/`false`). Mọi thao tác ghi (`POST`/`PUT`/`PATCH`/`DELETE`) kiểm tra `Origin`/`Referer`, và nếu xác thực bằng Cookie bắt buộc kèm header `X-CSRF-Token` khớp cookie `ogk_csrf_token`. Mọi phản hồi HTTP còn gắn `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin` (và HSTS khi chạy HTTPS).
* **TLS 1.2+ Cloud VPS & Local Lab CA (SPKI Pinning):** Cloud VPS dùng Reverse Proxy (Caddy/Nginx) ép `TLSv1.2 TLSv1.3` kèm AEAD cipher suites; Local Lab dùng `server/app/core/tls.py` (`OGK_SSL_CERTFILE`, `OGK_SSL_KEYFILE`, `OGK_TLS_MIN_VERSION=TLSv1.2`) sinh X.509v3 Root CA + leaf certificate kèm thông số `OGK_CA_BUNDLE` và `OGK_TLS_SPKI_PINS` cho Agent.
* **HMAC-SHA256 cho Policy:** Chính sách trả về được ký bằng khóa dẫn xuất riêng theo trẻ (`derive_child_hmac_secret(child_id)`), ký trọn vẹn `schedule_matrix`, giới hạn phút, `blocked_app_hashes`, danh sách domain (`blocked_domains`, `whitelist_domains`, `quota_limited_domains`, `schedule_limited_domains`) và `safesearch_enforced`.

---

## 3. KIẾN TRÚC RESTFUL API (HTTP/JSON)

* **Base URL:** `http://127.0.0.1:8000/api/v1` (hoặc `https://<domain>/api/v1`)

### 3.1. Kiểm tra trạng thái máy chủ (`/health`)

* **Endpoint:** `GET /health`
* **Phản hồi khỏe mạnh (`200 OK`):**

  ```json
  {
    "status": "healthy",
    "app_name": "OpenGuard Kids Central Server",
    "version": "1.0.0",
    "database": {
      "engine": "sqlite3",
      "journal_mode": "wal",
      "is_wal_active": true,
      "status": "connected"
    },
    "timestamp": "2026-12-10T14:30:00+00:00"
  }
  ```

* **Phản hồi khi CSDL lỗi (`503 Service Unavailable`):** Trả HTTP `503` (giúp Docker `HEALTHCHECK` và Agent nhận diện sự cố) với JSON `{"status": "unhealthy", "error": "...", "timestamp": "..."}`.

---

### 3.2. Xác thực phụ huynh (`/auth`)

* `POST /api/v1/auth/register` (`201 Created`): Tạo tài khoản `role: "parent"` (`email`, `password` >= 10 ký tự, `full_name`), ghi audit `REGISTER_PARENT`. Giới hạn tần suất IP bởi `slowapi`.
* `POST /api/v1/auth/login` (`200 OK`):
  * Rate Limit theo Email & IP (`LoginRateLimiter` + `slowapi`), ghi audit `LOGIN_SUCCESS`.
  * Tạo `AuthSession` hạn **12 giờ** (`43200s`) và trả về `TokenResponse` (`access_token`, `token_type: "bearer"`, `expires_in: 900`, `user`).
  * Gắn 3 cookie: `access_token` (`HttpOnly`, `max_age=900`), `refresh_token` (`HttpOnly`, `max_age=43200`, `path=/api/v1/auth`), `ogk_csrf_token` (`max_age=43200`).
* `POST /api/v1/auth/refresh` (`200 OK`):
  * Yêu cầu cookie `refresh_token` + header `X-CSRF-Token` (khớp `ogk_csrf_token`).
  * Kiểm tra `AuthSession` chưa bị hủy và chưa quá 12 giờ; thu hồi `jti` cũ và cấp cặp token mới trong phần thời gian còn lại của phiên 12 giờ.
* `POST /api/v1/auth/logout` (`200 OK`):
  * Yêu cầu `X-CSRF-Token` nếu gọi bằng Cookie (hoặc `Authorization: Bearer`).
  * Đánh dấu hủy `AuthSession.revoked_at`, lưu `jti` của access/refresh token vào `revoked_tokens`, ghi audit `LOGOUT_PARENT` và xóa toàn bộ cookie phiên. Token cũ sau khi logout bị từ chối `401` trên mọi API và `1008` trên WebSocket.
* `GET /api/v1/auth/me` (`200 OK`): Trả về `UserResponse` (gồm `id`, `email`, `full_name`, `role`, `linked_child_id`) của tài khoản đang đăng nhập (`parent`/`child-view`/`admin`).

---

### 3.3. Ghép đôi thiết bị & Làm mới token thiết bị (`/enroll`)

Tuân thủ Điều 19 Nghị định 13/2023/NĐ-CP.

* `POST /api/v1/enroll/pin` (Parent auth + CSRF nếu dùng cookie):
  * Body: `{"child_id": 1, "device_name": "Laptop Học Tập Bé An"}`.
  * Sinh mã PIN 8 số lưu trong bộ nhớ `EnrollmentPinStore` (hạn `expires_in_seconds: 600` = 10 phút, dùng 1 lần — bị xóa ngay khi `consume_pin`), ghi audit `GENERATE_ENROLL_PIN`, trả về `pin_code`, `expires_at`, `qr_payload`.
* `POST /api/v1/enroll/pair` (Rate-limited theo IP bởi `slowapi`):
  * Body: `pin_code` (alias `pin`), `device_fingerprint` (alias `fingerprint`, SHA-256 64 hex khác toàn `0`), `hostname`, `os_version`.
  * Gắn thiết bị vào `child_id`, ghi audit `PAIR_DEVICE` và trả về:

  ```json
  {
    "device_id": "dev_01ab23cd45ef6789",
    "child_id": 1,
    "hostname": "LAPTOP-AN",
    "os_version": "Windows 11 x64",
    "access_token": "<device_jwt_15m>",
    "refresh_token": "<device_refresh_jwt_7d>",
    "hmac_secret": "<64_char_per_child_derived_secret>",
    "token_type": "bearer",
    "expires_in": 900,
    "policy_version": 1
  }
  ```

* `POST /api/v1/enroll/refresh`:
  * Body: `{"refresh_token": "...", "device_fingerprint": "<optional_sha256>"}`.
  * Kiểm tra `Device.is_active` và khớp `fingerprint_hash`, trả về `access_token` (15 phút), `refresh_token` (7 ngày), `hmac_secret`, `expires_in`.
* `GET /api/v1/enroll/devices` (`?child_id=`): Liệt kê thiết bị thuộc quyền sở hữu phụ huynh.
* `DELETE /api/v1/enroll/devices/{device_id}`: Hủy ghép đôi thiết bị, ghi audit `UNPAIR_DEVICE`; mọi JWT của thiết bị bị từ chối `401` ngay lập tức.

---

### 3.4. Hồ sơ trẻ em, Chính sách 336-bit & Nhật ký NT5 (`/policy`)

* `POST /api/v1/policy/children` (`201`), `GET /api/v1/policy/children`, `GET /api/v1/policy/children/{child_id}`, `PUT /api/v1/policy/children/{child_id}`, `DELETE /api/v1/policy/children/{child_id}`: CRUD hồ sơ trẻ kèm kiểm tra sở hữu `get_owned_child_or_403`. `POST` hỗ trợ `auto_seed_domains: true` và tự tạo chính sách mặc định theo tuổi.
* `GET /api/v1/policy/current` (`?child_id=` khi gọi bằng tài khoản phụ huynh; thiết bị dùng JWT + `X-Device-Fingerprint`): Trả về `PolicyResponse` kèm `policy_version`, `daily_limit_minutes`, `weekend_limit_minutes`, `schedule_matrix` (336 bit), `schedule_matrix_compressed` (42-byte Base64), `blocked_app_hashes`, `blocked_domains`, `whitelist_domains`, `quota_limited_domains`, `schedule_limited_domains`, `safesearch_enforced`, `hmac_signature`.
* `GET /api/v1/policy/{child_id}` & `PUT /api/v1/policy/{child_id}`: Đọc hoặc cập nhật chính sách; `PUT` tăng `policy_version`, ký lại HMAC-SHA256, ghi `audit_logs` (`UPDATE_POLICY`), và đẩy ngay `SYNC_POLICY` qua WebSocket tới các Agent đang kết nối (`sync_dispatch`).
* `GET /api/v1/policy/{child_id}/audit-logs`: Trả về danh sách `AuditLogResponse` cho phụ huynh hoặc thiết bị của chính trẻ (NT5).

---

### 3.5. Quản lý 6 nhóm Tên miền & Bảo vệ NT6 (`/domains`)

* `GET /api/v1/domains/categories` (`?child_id=`): Trả về thống kê 6 nhóm chuẩn (`education`, `kids_entertainment`, `social_media`, `online_games`, `harmful_content`, `uncategorized`) + nhóm `emergency_nt6` và danh sách `permanent_nt6_whitelist` (miền khẩn cấp và cổng trường học).
* `GET /api/v1/domains` (`?child_id=&category=&access_mode=&is_blocked=&is_whitelist=&search=&limit=&offset=`): Liệt kê luật tên miền theo trẻ.
* `GET /api/v1/domains/{rule_id}`, `POST /api/v1/domains`, `PUT /api/v1/domains/{rule_id}`, `DELETE /api/v1/domains/{rule_id}`: CRUD luật tên miền FQDN thuần hoặc wildcard `*.domain.com`. Hỗ trợ 5 `access_mode`: `allow`, `block`, `whitelist`, `quota_limited`, `schedule_limited`. Mọi thay đổi ghi `audit_logs`, tăng `Policy.version` và đẩy `SYNC_POLICY` qua WebSocket. Chặn hoặc xóa miền NT6 bị từ chối `403 NT6_WHITELIST_PROTECTED`.
* `POST /api/v1/domains/seed` (`?child_id=`): Nạp bộ dữ liệu mẫu 210+ tên miền theo độ tuổi từ `server/app/seeds/sample_domains.json` (idempotent).

---

### 3.6. Thu thập sự kiện Idempotent & Xóa dữ liệu F3 (`/events`)

* `POST /api/v1/events/batch` (Device JWT + `X-Device-Fingerprint`):
  * Body `EventBatchRequest`: `idempotency_key`, `device_id` (tùy chọn, phải khớp JWT) và `events` (1–1000 mục). Mỗi mục có `type`, `subject`, `duration_sec`, `ts` và `policy_id`. Server lấy `child_id` và `device_id` từ thiết bị đã xác thực. Alias `event_type` và `timestamp` vẫn được hỗ trợ.
  * Bản ghi hoạt động mới dùng `app_start`, `app_stop`, `domain_query`, `blocked_app`, `blocked_domain`, `quota_warning`, `locked`, `unlock_request` hoặc `override_granted`. Tên loại cũ được chuẩn hóa khi nhận. Trường SHA-256 từ Agent cũ không được lưu trong sự kiện. `clock_tampered` và `dns_tampered` được ghi dưới dạng cảnh báo kiểm toán với thời điểm phát sinh.
  * Nếu `idempotency_key` đã tồn tại cho `device_id`, trả `200 OK` với `status: "DUPLICATE_BATCH_IGNORED"`, `deduplicated: true`, `accepted_count: 0`.
* `GET /api/v1/events/children/{child_id}` (`?limit=50&event_type=`): Thống kê & nhật ký sự kiện gần đây cho phụ huynh hoặc thiết bị của trẻ.
* `DELETE /api/v1/events/children/{child_id}` (`?delete_profile=false|true`) & `DELETE /api/v1/events/my-data`: Xóa vĩnh viễn sự kiện, batch idempotency và yêu cầu của trẻ trên Server, ghi `audit_logs` (`ERASE_CHILD_DATA` / `ERASE_ALL_CHILDREN_DATA`), đồng thời đẩy lệnh WebSocket `PURGE_LOCAL_DATA` (`scope: "all"` nếu `delete_profile=true`, ngược lại `"queues_only"`) xuống các Agent đang kết nối. Tác vụ nền `run_periodic_cleanup` cũng tự động xóa sự kiện quá 90 ngày (NĐ 13/2023/NĐ-CP).

---

### 3.7. Báo cáo Thống kê & Xuất CSV/PDF (`/reports`, `/export`)

* `GET /api/v1/reports/children/{child_id}` (`?period=day|week&target_date=YYYY-MM-DD&days=1..90&top_n=1..50`), cùng lối tắt `/daily` và `/weekly`: Tổng hợp thời lượng sử dụng theo ngày, Top 10 ứng dụng, Top 10 tên miền, Top 10 tên miền bị chặn và số cảnh báo tamper (`tamper_alert_count`). Cho phép cả phụ huynh và thiết bị của chính trẻ (NT5).
* `GET /api/v1/export/children/{child_id}/csv` & `GET /api/v1/export/children/{child_id}/pdf`: Xuất báo cáo tuần/ngày ra CSV (UTF-8 BOM, chống CSV Formula Injection) hoặc PDF (ReportLab), ghi `audit_logs` (`EXPORT_REPORT_CSV` / `EXPORT_REPORT_PDF`).

---

### 3.8. Yêu cầu Xin thêm giờ & Báo chặn nhầm (`/requests` - NT3)

* `POST /api/v1/requests` (`201 Created`, Device JWT / `child-view` / `parent` / `admin`):
  * Body `ChildRequestCreateRequest` (`ConfigDict(extra="forbid")`, quét cấm trường NT2):
    ```json
    {
      "child_id": 1,
      "request_type": "more_time",
      "requested_minutes": 15,
      "target_subject": "",
      "reason": "Con cần làm nốt bài tập Toán trực tuyến"
    }
    ```
    * Hoặc báo chặn nhầm (`request_type: "unblock"`): bắt buộc `requested_minutes: 0` và `target_subject` là FQDN thuần (`"khanacademy.org"`) hoặc tên tệp thực thi (`"scratch.exe"`), từ chối `422` nếu chứa URL path/query.
  * Lưu `ChildRequest` trạng thái `"pending"`, ghi `audit_logs` (`CREATE_CHILD_REQUEST`) và đẩy ngay sự kiện WebSocket `CHILD_REQUEST_CREATED` tới bảng điều khiển của phụ huynh sở hữu.
* `GET /api/v1/requests` (`?child_id=&status=&limit=50&offset=0`): Truy xuất danh sách yêu cầu theo quyền sở hữu 3 vai trò và thiết bị (chặn IDOR `403`).
* `POST /api/v1/requests/{request_id}/resolve` (`200 OK`, chỉ `parent` sở hữu hoặc `admin` + CSRF):
  * Body `ChildRequestResolveRequest`: `{"decision": "approved" | "rejected", "parent_response": "...", "granted_minutes": 20}` (hỗ trợ bí danh `"status"` thay cho `"decision"`). Trả `409 REQUEST_ALREADY_RESOLVED` nếu yêu cầu không còn ở trạng thái `pending`. Lưu `granted_minutes` vào `child_requests` và trả về trong `ChildRequestResponse`.
  * Khi `"approved"`:
    * Với `more_time`: đẩy lệnh WebSocket `EMERGENCY_COMMAND` (`action: "GRANT_TIME"`, `params: {"minutes", "extra_minutes", "request_id", "command_id"}`) xuống các Agent đang kết nối của trẻ.
    * Với `unblock` tên miền FQDN: tự động mở quyền `access_mode="allow"` trong `domain_rules` cho `child_id`, tăng `Policy.version` kèm chữ ký HMAC mới và đẩy `EMERGENCY_COMMAND` (`action: "SYNC_POLICY"`).
  * Luôn ghi `audit_logs` (`RESOLVE_CHILD_REQUEST_APPROVED` / `REJECTED`) và phát frame `CHILD_REQUEST_RESPONSE` tới cả thiết bị của trẻ và các tab Dashboard của phụ huynh.

---

### 3.9. Truy xuất Nhật ký Kiểm toán (`/audit` - NT5, F4)

* `GET /api/v1/audit` (`?child_id=&action=&limit=50&offset=0`):
  * Trả về `AuditLogPageResponse` (`total`, `limit`, `offset`, `items` gồm `id`, `actor_id`, `actor_email`, `action`, `target_child_id`, `old_value`, `new_value`, `ip_address`, `timestamp`).
  * Áp dụng cô lập theo vai trò ở tầng DB: `admin` xem toàn hệ thống; `parent` chỉ xem bản ghi của mình và các `child_id` thuộc sở hữu; `child-view` và `device` chỉ xem bản ghi thuộc `linked_child_id` / `device.child_id` của chính trẻ (chặn IDOR `403`).

---

## 4. KÊNH LỆNH THỜI GIAN THỰC (WEBSOCKET RFC 6455)

Giải quyết yêu cầu nghiệp vụ: **"Lệnh khẩn cấp (Khóa ngay, Mở khóa, Thưởng giờ) phải được Agent tiếp nhận và thi hành trong vòng < 5 giây"**.

### 4.1. Kết nối, Xác thực & Chống IDOR/CSWSH

* **URL:** `ws(s)://<host>/ws/commands?client_type=<agent|dashboard>&device_id=<device_id>`
* **Xác thực Agent (`client_type=agent`):**
  * Bắt buộc header `Authorization: Bearer <device_access_token>` và `X-Device-Fingerprint: <sha256>`.
  * Server kiểm định token chưa hết hạn, `Device.is_active=True`, `device_id` trong URL khớp token và khớp `fingerprint_hash`. Sai hoặc hết hạn -> đóng ngay với mã **`1008` (Policy Violation)**.
* **Xác thực Dashboard (`client_type=dashboard`):**
  * Dùng `Authorization: Bearer <parent_access_token>` hoặc Cookie HttpOnly `access_token`.
  * Khi xác thực qua Cookie, kiểm tra thêm header `Origin` khớp Same-Origin / `CORS_ORIGINS` để chống Cross-Site WebSocket Hijacking (CSWSH).
  * Kiểm tra phiên `AuthSession` 12h chưa bị hủy/logout và quyền sở hữu `device_id` thuộc phụ huynh. Thất bại -> đóng ngay với mã **`1008`**.
  * Trên trình duyệt (`dashboard/static/js/websocket.js`), khi nhận mã đóng `1008` (ví dụ Access Token hết hạn sau 15 phút), client tự gọi `POST /api/v1/auth/refresh` (kèm `X-CSRF-Token`) trước khi kết nối lại; nếu phiên 12h đã hết hạn/đăng xuất (`401`/`403`), chuyển sang `AUTH_EXPIRED` và điều hướng về `/dashboard/login`.
* **Keep-alive:** Frame `{"type": "PING"}` -> Server phản hồi `{"type": "PONG", "server_time": "..."}`.

### 4.2. Cấu trúc Message Frame & 6 Lệnh hỗ trợ (`SUPPORTED_ACTIONS`)

#### A. Frame từ Dashboard gửi lên Server:

```json
{
  "device_id": "dev_01ab23cd45ef6789",
  "action": "LOCK_NOW",
  "params": {
    "reason": "Đã đến giờ nghỉ ngơi theo lịch của phụ huynh",
    "grace_period_sec": 0,
    "command_id": "cmd_lock_1733800000000"
  }
}
```

#### B. Frame Server đẩy xuống Agent (`EMERGENCY_COMMAND`):

```json
{
  "type": "EMERGENCY_COMMAND",
  "action": "LOCK_NOW",
  "command_id": "cmd_lock_1733800000000",
  "params": {
    "reason": "Đã đến giờ nghỉ ngơi theo lịch của phụ huynh",
    "grace_period_sec": 0,
    "command_id": "cmd_lock_1733800000000"
  },
  "timestamp": "2026-12-10T14:25:00+00:00",
  "server_dispatch_epoch": 1733840700.12
}
```

* **6 hành động hỗ trợ & cấu trúc `params`:**
  1. `LOCK_NOW`: Khóa màn hình máy tính. Nút **"Khóa ngay"** trên Dashboard gửi `grace_period_sec: 0` để khóa tức thì `< 5s`; giá trị `grace_period_sec > 0` tùy chọn cho phép đếm ngược ân hạn trước khi khóa.
  2. `UNLOCK`: Mở khóa và xóa trạng thái khóa thủ công (`params`: `reason`, `command_id`).
  3. `GRANT_TIME` / `EXTEND_TIME`: Thưởng thêm thời gian sử dụng (`params`: `minutes` và `extra_minutes` tự đồng bộ cả 2 khóa, `reason`, `command_id`).
  4. `SYNC_POLICY`: Yêu cầu Agent tải ngay chính sách mới qua `GET /api/v1/policy/current` (`params`: `child_id`, `policy_version`, `hmac_signature`, `command_id`).
  5. `PURGE_LOCAL_DATA`: Yêu cầu Agent dọn dữ liệu cục bộ (`params`: `scope`: `"queues_only"` hoặc `"all"`, `command_id`).

* **Ghi nhật ký kiểm toán NT5 (`audit_logs`) & Phản hồi:**
  * Mỗi lệnh hợp lệ từ Dashboard đều được ghi vào `audit_logs` (`actor_id`, `actor_email`, `action`, `target_child_id`, `new_value` chứa `device_id`, `status` và `params`, `ip_address`).
  * Server gửi ngay `{"type": "DISPATCH_RESULT", "data": {"action", "device_id", "delivered_count", "dispatch_latency_ms", "status": "SENT"|"AGENT_OFFLINE"}}` về Dashboard phát lệnh.

#### C. Phản hồi xác nhận từ Agent (`ACK` -> `AGENT_ACK`):

* Agent gửi `{"type": "ACK", "command_id": "...", "status": "EXECUTED", "execution_latency_ms": 1.62, "timestamp": "..."}`.
* Server định tuyến riêng về các Dashboard thuộc `owner_parent_id` dưới dạng `{"type": "AGENT_ACK", "device_id": "...", "command_id": "...", "execution_latency_ms": 1.62, "status": "EXECUTED"}` (chống rò rỉ chéo giữa các gia đình).

#### D. Sự kiện Yêu cầu Trẻ em & Phản hồi (`CHILD_REQUEST_CREATED` -> `CHILD_REQUEST_RESPONSE`):

* Khi trẻ/thiết bị gọi `POST /api/v1/requests`, Server đẩy tới Dashboard của phụ huynh frame:
  `{"type": "CHILD_REQUEST_CREATED", "request_id", "child_id", "child_name", "request_type", "requested_minutes", "target_subject", "reason", "status": "pending", "created_at"}`.
* Khi phụ huynh gọi `POST /api/v1/requests/{id}/resolve`, Server đẩy tới Agent (và Dashboard) frame:
  `{"type": "CHILD_REQUEST_RESPONSE", "request_id", "child_id", "request_type", "status": "approved"|"rejected", "decision", "granted_minutes", "target_subject", "parent_response", "resolved_at"}` (kèm lệnh `GRANT_TIME` hoặc `SYNC_POLICY` nếu được duyệt).

---

## 5. BIỂU ĐỒ TUẦN TỰ CHI TIẾT (SEQUENCE DIAGRAMS)

### Sơ đồ 1: Quy trình Ghép đôi & Kích hoạt Thiết bị (Enrollment)

```mermaid
sequenceDiagram
    autonumber
    actor P as Phụ huynh (Dashboard)
    participant S as FastAPI Server (TV3)
    participant DB as SQLite (WAL)
    actor C as Trẻ em (Laptop)
    participant A as Windows Agent (TV1)

    P->>S: POST /api/v1/enroll/pin {child_id: 1, device_name: "Laptop An"}
    S->>S: Sinh mã PIN 8 số trong EnrollmentPinStore (RAM, TTL 600s)
    S->>DB: Ghi audit_logs (GENERATE_ENROLL_PIN)
    S-->>P: Trả về PIN: "84920153" & qr_payload (Hạn 10 phút)

    Note over P,C: Phụ huynh đọc mã PIN hoặc dùng lệnh --pair trên máy trẻ

    A->>S: POST /api/v1/enroll/pair {pin_code, device_fingerprint, hostname, os_version}
    S->>S: Kiểm tra PIN hợp lệ & chưa hết hạn, tiêu thụ 1 lần (consume_pin)
    S->>DB: Lưu Device mới, liên kết child_id, ghi audit_logs (PAIR_DEVICE)
    S-->>A: 200 OK {device_id, access_token, refresh_token, hmac_secret, policy_version}
    Note over A: Agent lưu Token & hmac_secret bằng AES-256-GCM + Windows DPAPI
```

### Sơ đồ 2: Ra lệnh Khẩn cấp qua WebSocket (< 5 giây) & Ghi Audit NT5

```mermaid
sequenceDiagram
    autonumber
    actor P as Phụ huynh
    participant Dash as Web Dashboard
    participant WS as WebSocket Hub (Server)
    participant DB as SQLite WAL (audit_logs)
    participant A as Windows Agent (TV1)
    actor C as Trẻ em

    P->>Dash: Bấm nút "Khóa ngay"
    Dash->>WS: LOCK_NOW {params: {reason, grace_period_sec: 0, command_id}}
    WS->>A: EMERGENCY_COMMAND (Độ trễ truyền < 10ms)
    WS->>DB: record_audit_log(LOCK_NOW, target_child_id, ip_address)
    WS-->>Dash: DISPATCH_RESULT {status: "SENT", dispatch_latency_ms}

    A->>C: Thực thi LockWorkStation() / IPC tức thì (< 1s) & hiển thị lý do NT4
    A-->>WS: ACK {status: "EXECUTED", execution_latency_ms}
    WS-->>Dash: AGENT_ACK (riêng cho các tab của phụ huynh sở hữu)
```

---

## 6. BẢNG QUY CHUẨN XỬ LÝ LỖI (ERROR HANDLING MATRIX)

| Endpoint | HTTP Code | Mã lỗi (`error_code`) | Nguyên nhân & Hành vi ứng xử |
| :--- | :---: | :--- | :--- |
| `GET /health` | `503 Unavailable` | `unhealthy` | Lỗi truy vấn DB SQLite WAL; Docker `HEALTHCHECK` & Agent nhận biết sự cố. |
| `POST /auth/login` | `401 Unauthorized` | `INVALID_CREDENTIALS` | Sai email hoặc mật khẩu (luôn chạy băm giả lập Argon2id). |
| `POST /auth/login` | `429 Too Many Req` | `ACCOUNT_LOCKED` / `IP_RATE_LIMITED` | Sai 5 lần theo email hoặc IP (khóa 15 phút) hoặc vượt ngưỡng `slowapi` theo IP. |
| `POST /auth/refresh` / ghi dùng Cookie | `403 Forbidden` | `CSRF_VALIDATION_FAILED` / `CSRF_ORIGIN_MISMATCH` | Thiếu/sai header `X-CSRF-Token` hoặc `Origin`/`Referer` khác nguồn. |
| `GET /auth/me` (sau `/logout` hoặc >12h) | `401 Unauthorized` | `TOKEN_REVOKED` / `SESSION_REVOKED` | Phiên đăng nhập đã bị hủy phía máy chủ hoặc đã quá hạn 12 giờ. |
| `POST /enroll/pin` | `403 Forbidden` | `CHILD_PROFILE_NOT_FOUND` | Phụ huynh gửi `child_id` không thuộc quyền quản lý của mình (IDOR). |
| `POST /enroll/pair` | `400 Bad Request` | `PIN_EXPIRED_OR_INVALID` | Mã PIN hết hạn 10 phút, đã dùng hoặc sai định dạng. |
| `POST /enroll/pair` | `409 Conflict` | `DEVICE_ALREADY_PAIRED` | Phần cứng `device_fingerprint` này đã ghép đôi trước đó. |
| `POST /domains`, `PUT`, `DELETE` | `403 Forbidden` | `NT6_WHITELIST_PROTECTED` | Cấm chặn, gỡ whitelist hoặc xóa 7 tên miền cứu nạn khẩn cấp NT6. |
| `POST /events/batch` | `422 Unprocessable` | `INVALID_PAYLOAD_STRUCTURE` | Vi phạm NT2 (URL path/query, window title, keylogger, screenshot, event lạ). |
| `POST /events/batch` | `200 OK` | `DUPLICATE_BATCH_IGNORED` | Trùng `idempotency_key`; không ghi trùng sự kiện vào CSDL. |
| API ghi/Dashboard (`child-view`) | `403 Forbidden` | `INSUFFICIENT_ROLE` | Tài khoản `child-view` bị cấm sửa cấu hình hoặc duyệt yêu cầu. |
| `POST /requests/{id}/resolve` | `409 Conflict` | `REQUEST_ALREADY_RESOLVED` | Yêu cầu NT3 đã được phụ huynh phê duyệt hoặc từ chối trước đó. |
| `GET /audit`, `GET /requests` | `403 Forbidden` | `CHILD_PROFILE_NOT_FOUND` | Cố truy cập nhật ký hoặc yêu cầu của gia đình/trẻ khác (IDOR). |
