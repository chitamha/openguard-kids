# API SPECIFICATIONS (ĐẶC TẢ API)

---

## 1. TỔNG QUAN & BỐI CẢNH KIẾN TRÚC

1. **Windows Client Agent (TV1):** Tiến trình dịch vụ chạy nền tại Session 0, chịu trách nhiệm thực thi chính sách và thu thập dữ liệu máy khách.
2. **Network & DNS Proxy (TV2):** Bộ lọc mạng cục bộ, phân giải DNS, điều hướng tìm kiếm an toàn (SafeSearch) và chặn tên miền độc hại.
3. **Backend Server & Security (TV3):** Máy chủ FastAPI xử lý xác thực, lưu trữ SQLite WAL, phân phối chính sách và làm WebSocket Broker.

### Hệ thống sử dụng mô hình kết hợp (Hybrid Architecture):

* **RESTful (HTTP/JSON):** Dành cho các tác vụ đồng bộ/phi đồng bộ có tính dữ liệu tĩnh, cấu hình, lịch sử và xác thực tài khoản.
* **WebSocket (RFC 6455):** Kênh truyền thông hai chiều thường trực (Persistent Full-Duplex Channel) chuyên biệt cho các lệnh khẩn cấp yêu cầu phản hồi tức thời (< 50ms) như khóa máy, mở khóa, thưởng thời gian.

---

## 2. PHẦN 1: NGUYÊN TẮC THIẾT KẾ & QUYỀN RIÊNG TƯ (NT2, NT5, F5)

### 1. Tối thiểu hóa dữ liệu (Data Minimization - NT2)

* **Tuyệt đối KHÔNG lưu URL đầy đủ:** Chỉ lưu Fully Qualified Domain Name (FQDN) như `youtube.com`, `facebook.com`.
  * *Lý do kỹ thuật & đạo đức:* Đường dẫn URL (URL Path) và Query Parameters thường chứa thông tin riêng tư nhạy cảm (từ khóa tìm kiếm `google.com/search?q=...`, mã video riêng tư `youtube.com/watch?v=...`, hoặc session token). Việc lưu URL đầy đủ biến phần mềm thành công cụ theo dõi lén, vi phạm nghiêm trọng quyền riêng tư của trẻ.
* **Tuyệt đối KHÔNG thu thập Window Title, Screenshot, Keylogger:**
  * *Lý do:* Tiêu đề cửa sổ có thể lộ tên tài liệu mật, người đang nhắn tin chat; chụp màn hình và bắt phím là các tính năng điển hình của Stalkerware/Malware.
* **Chỉ thu thập Metadata kỹ thuật:**
  * `subject`: Tên file thực thi (`code.exe`, `chrome.exe`) hoặc tên miền (`tiktok.com`).
  * `SHA-256`: Mã băm nhị phân của tệp thực thi. Giúp nhận dạng chính xác phần mềm mà không cần quét nội dung máy tính, đồng thời chống việc trẻ đổi tên file game thành tên phần mềm học tập để qua mặt.
  * `duration_sec` & `timestamp`: Thời lượng và mốc thời gian để tính tổng thời gian sử dụng trong ngày.

### 2. Minh bạch hai chiều (Two-Way Transparency - NT5)

* Trẻ em không phải là đối tượng bị "theo dõi lén". Trẻ có quyền truy cập endpoint `/child-view/{id}` để tự xem hệ thống đang ghi nhận những gì về mình.
* Mọi thao tác đổi luật của phụ huynh (chặn web, giảm giờ chơi) đều ghi vào `audit_logs` để cả hai bên cùng thấy, tạo sự đối thoại bình đẳng trong gia đình.

### 3. Mã hóa và xác thực toàn vẹn (Integrity & Crypto - F5)

* **Argon2id:** Thuật toán băm mật khẩu hiện đại nhất thế giới (chiến thắng cuộc thi Password Hashing Competition), có khả năng chống tấn công brute-force bằng GPU, ASIC và side-channel tốt hơn hẳn bcrypt/PBKDF2.
* **Bearer Token (JWT):** Quản lý phiên làm việc phi trạng thái (Stateless), hạn 15 phút.
* **HMAC-SHA256 cho Policy:** Chính sách tải về máy Agent được Server ký số. Ngăn chặn triệt để nguy cơ Man-in-the-Middle (MITM) hoặc trẻ am hiểu công nghệ tự sửa file cấu hình JSON cục bộ trên máy để lách luật.

---

## 3. PHẦN 2: KIẾN TRÚC RESTFUL API (HTTP/JSON)

* **Base URL:** `http://127.0.0.1:8000/api/v1`

### 2.1. Kiểm tra trạng thái máy chủ (/health)

* **Endpoint:** `GET /health`
* **Mục đích:** Kiểm tra sự sống của dịch vụ và trạng thái kết nối cơ sở dữ liệu.
* **Phân tích payload phản hồi:**

  ```json
  {
    "status": "healthy",
    "app_name": "OpenGuard Kids Server",
    "version": "1.0.0",
    "database": {
      "engine": "sqlite3",
      "journal_mode": "wal",
      "status": "connected"
    },
    "timestamp": "2026-11-11T14:30:00Z"
  }
  ```

  * `journal_mode: "wal"` (**Write-Ahead Logging**): Tính năng quyết định hiệu năng của SQLite. Bình thường SQLite khóa toàn bộ file khi ghi, nhưng ở chế độ WAL, hệ thống cho phép **đồng thời 1 writer và nhiều readers**, tránh nghẽn khi Agent nạp log liên tục mà phụ huynh đang đọc dashboard.
  * `timestamp`: Chuỗi ISO 8601 UTC kết thúc bằng `Z`, giúp đồng bộ đồng hồ hệ thống.

---

### 2.2. Xác thực phụ huynh (/auth)

* **Đăng ký:** `POST /api/v1/auth/register` (Tạo tài khoản quản trị `role: parent`).
* **Đăng nhập:** `POST /api/v1/auth/login`
  * Trả về `access_token` định dạng JWT Bearer.
  * `expires_in: 900` (15 phút). Hạn ngắn để đảm bảo an toàn, Dashboard dùng cơ chế Silent Refresh để làm mới token trong suốt phiên làm việc.

---

### 2.3. Quy trình ghép đôi thiết bị an toàn (/enroll)

Tuân thủ Điều 19 Nghị định 13/2023/NĐ-CP (Cần sự đồng thuận và xác thực của phụ huynh khi liên kết thiết bị trẻ em).

* **Bước 1: Phụ huynh sinh mã PIN 8 số** (`POST /api/v1/enroll/pin`):
  * Header: `Authorization: Bearer <parent_token>`
  * Body: `{"child_id": 1, "device_name": "Laptop Học Tập Bé An"}`
  * Server trả về `pin_code: "84920153"`, hiệu lực trong `expires_in_seconds: 600` (10 phút) và mã `qr_payload`.
* **Bước 2: Agent gửi mã PIN kích hoạt** (`POST /api/v1/enroll/pair`):
  * Body: `pin_code`, `device_fingerprint` (chuỗi băm định danh phần cứng CPU, Motherboard, MAC), `hostname`, `os_version`.
  * Server kiểm tra hợp lệ, gắn thiết bị vào `child_id` và cấp cặp `access_token` / `refresh_token` riêng cho Agent.

---

### 2.4. Đồng bộ chính sách & Đột phá Ma trận 336-bit (/policy)

* **Endpoint:** `GET /api/v1/policy/current`
* **Phân tích các trường dữ liệu:**
  * `policy_version: 3`: Phiên bản cấu hình tăng dần. Agent chỉ cập nhật khi số phiên bản thay đổi.
  * `daily_limit_minutes: 120` & `weekend_limit_minutes: 180`: Giới hạn thời gian dùng máy ngày thường (2h) và cuối tuần (3h).
  * `schedule_matrix`: **Chuỗi 336 ký tự nhị phân ('0' và '1')**:
    * $\text{Công thức:} 7 \text{ ngày} \times 48 \text{ blocks (mỗi block 30 phút)} = 336 \text{ bits}$.
    * Ký tự `'1'` = Cho phép dùng máy, `'0'` = Giờ giới nghiêm (khóa màn hình).
    * *Đột phá:* Cực kỳ nhẹ (< 400 bytes), thay thế cho cấu trúc JSON lồng nhau nặng nề hàng chục KB. Agent kiểm tra trạng thái trong thời gian $O(1)$ mà không cần truy vấn phức tạp.
  * `blocked_app_hashes`: Danh sách mã băm SHA-256 các tệp nhị phân bị cấm.
  * `blocked_domains` & `whitelist_domains`: Danh sách tên miền cấm (có hỗ trợ wildcard) và danh sách trắng ưu tiên (như `111.vn` - Tổng đài Quốc gia Bảo vệ Trẻ em).
  * `safesearch_enforced: true`: Ép buộc DNS phân giải tìm kiếm an toàn.
  * `hmac_signature`: Chữ ký HMAC-SHA256 bảo đảm tính toàn vẹn của chính sách.

---

### 2.5. Thu thập sự kiện theo lô & Tính Idempotent (/events)

* **Endpoint:** `POST /api/v1/events/batch`
* **Phân tích kỹ thuật:**
  * `idempotency_key`: Chuỗi định danh duy nhất của gói tin (UUID v4).
    * *Ý nghĩa:* Khi mạng bị chập chờn, Agent tự động gửi lại (retry) cùng gói tin. Server phát hiện `idempotency_key` đã xử lý sẽ bỏ qua không ghi trùng dữ liệu vào Database, tránh việc trẻ bị trừ gấp đôi thời gian dùng máy.
  * **Cơ chế Batching:** Gom nhiều sự kiện (`app_active`, `web_blocked`) gửi cùng một lúc định kỳ 5 phút/lần thay vì gửi liên tục, tiết kiệm tối đa tài nguyên I/O và năng lượng pin.

---

## 4. PHẦN 3: KÊNH LỆNH THỜI GIAN THỰC (WEBSOCKET RFC 6455)

Giải quyết yêu cầu nghiệp vụ: **"Lệnh khẩn cấp (Khóa ngay, Mở khóa, Thưởng giờ) phải được Agent tiếp nhận và thi hành trong vòng < 5 giây"**.

### 3.1. Kênh kết nối & Cơ chế Keep-alive

* **URL:** `ws://127.0.0.1:8000/ws/commands?client_type=agent&device_id=dev_01JB89A123`
* Phân loại client rõ ràng: `agent` hoặc `dashboard`.
* **Heartbeat:** Agent gửi frame `{"type": "PING"}` mỗi 60 giây; Server hồi đáp `{"type": "PONG"}` để phát hiện ngắt kết nối đột ngột (Half-open connection).

### 3.2. Cấu trúc Message Frame & 4 Lệnh nghiệp vụ khẩn cấp

#### A. Lệnh từ Server đẩy xuống Agent (Server Push):

```json
{
  "action": "LOCK_NOW",
  "command_id": "cmd_8192a01",
  "reason": "Đã quá 21h00, đến giờ đi ngủ theo lịch",
  "grace_period_sec": 30,
  "timestamp": "2026-11-11T14:25:00Z"
}
```

* **4 Hành động hỗ trợ (`action`):**
  1. `LOCK_NOW`: Khóa màn hình máy tính ngay lập tức.
  2. `UNLOCK`: Mở khóa máy tính.
  3. `GRANT_TIME` (hoặc `EXTEND_TIME`): Thưởng thêm thời lượng sử dụng (ví dụ: `extra_minutes: 15` / `minutes: 15`).
  4. `SYNC_POLICY`: Báo cho Agent biết phụ huynh vừa sửa luật trên Dashboard, yêu cầu Agent gọi API `GET /policy/current` để nạp luật mới ngay lập tức.
* `reason`: **Tính minh bạch nhân văn** - Thông báo lý do rõ ràng trên màn hình trẻ.
* `grace_period_sec: 30`: Thời gian ân hạn 30 giây để trẻ kịp lưu bài tập/tài liệu trước khi máy khóa.

#### B. Phản hồi xác nhận từ Agent (ACK):

```json
{
  "type": "ACK",
  "command_id": "cmd_8192a01",
  "status": "EXECUTED",
  "execution_latency_ms": 42,
  "timestamp": "2026-11-11T14:25:00.042Z"
}
```

* Độ trễ thực thi đo được chỉ **42 mili-giây** (vượt trội hoàn toàn so với chỉ tiêu < 5.000ms của đề bài).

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
    S->>DB: Tạo mã PIN 8 số, lưu expires_at = now + 600s
    S-->>P: Trả về PIN: "84920153" & QR Code (Hạn 10 phút)
  
    Note over P,C: Phụ huynh đọc mã PIN hoặc quét QR trên máy tính của trẻ
  
    A->>S: POST /api/v1/enroll/pair {pin: "84920153", fingerprint: "a3f5b8...", hostname: "DESKTOP-AN"}
    S->>DB: Kiểm tra PIN hợp lệ? Chưa hết hạn? Chưa bị dùng?
    S->>DB: Ghi nhận device_id mới, liên kết với child_id, tạo HMAC Shared Secret
    S-->>A: 200 OK {device_id, access_token, refresh_token, policy_version: 1}
    Note over A: Agent lưu Token & Secret vào Windows Credential Manager an toàn
```

---

### Sơ đồ 2: Kiểm tra Ngoại tuyến bằng Ma trận 336-bit (Offline Enforcement)

```mermaid
sequenceDiagram
    autonumber
    participant A as Windows Agent (TV1)
    participant N as DNS Proxy (TV2)
    participant S as FastAPI Server (TV3)
  
    Note over A: Máy bị rớt mạng Internet (Offline Mode)
    A->>A: Đọc schedule_matrix (336 ký tự) lưu trong Cache cục bộ
    A->>A: Tính index = (Thứ * 48) + (Giờ * 2) + (Phút >= 30 ? 1 : 0)
  
    alt schedule_matrix[index] == '0' (Giờ giới nghiêm)
        A->>A: Kích hoạt Win32 API khóa màn hình LockWorkStation()
        A->>A: Hiển thị màn hình thông báo: "Đang trong giờ giới nghiêm"
    else schedule_matrix[index] == '1' (Được phép dùng)
        N->>N: Kiểm tra tên miền trẻ truy cập
        alt Nằm trong blocked_domains (vd: tiktok.com)
            N-->>A: Trả về DNS 127.0.0.1 (Chặn truy cập)
            A->>A: Gom sự kiện vào bộ nhớ tạm: {event_type: "web_blocked", subject: "tiktok.com"}
        end
    end

    Note over A,S: Khi có mạng trở lại
    A->>S: POST /api/v1/events/batch (Gửi toàn bộ log đã gom kèm idempotency_key)
```

---

### Sơ đồ 3: Ra lệnh Khẩn cấp qua WebSocket (< 50ms)

```mermaid
sequenceDiagram
    autonumber
    actor P as Phụ huynh
    participant Dash as Web Dashboard
    participant WS as WebSocket Broker (Server)
    participant A as Windows Agent (TV1)
    actor C as Trẻ em

    P->>Dash: Bấm nút "Khóa ngay lập tức"
    Dash->>WS: Gửi frame lệnh LOCK_NOW {grace_period_sec: 30, reason: "Đã quá 21h00"}
    WS->>A: Server Push Frame JSON qua kết nối WS duy trì sẵn (Độ trễ < 10ms)
  
    A->>C: Hiện Popup đếm ngược 30 giây: "Còn 30s để lưu bài. Lý do: Đã quá 21h00"
    A-->>WS: Phản hồi ACK {status: "EXECUTED", execution_latency_ms: 42}
    WS-->>Dash: Cập nhật icon Dashboard: "Đã khóa thành công (42ms)"
  
    Note over C: Hết 30 giây đếm ngược
    A->>A: Khóa máy tính hoàn toàn
```

---

## 6. BẢNG QUY CHUẨN XỬ LÝ LỖI (ERROR HANDLING MATRIX)

| Endpoint                |       HTTP Code       | Mã lỗi (`error_code`)     | Nguyên nhân & Hành vi ứng xử                                                                                     |
| :---------------------- | :-------------------: | :---------------------------- | :-------------------------------------------------------------------------------------------------------------------- |
| `POST /auth/login`    | `401 Unauthorized` | `INVALID_CREDENTIALS`       | Sai email hoặc mật khẩu. Không tiết lộ sai trường nào để chống dò quét tài khoản.                     |
| `POST /enroll/pin`    |   `403 Forbidden`   | `CHILD_PROFILE_NOT_FOUND`   | Phụ huynh gửi `child_id` không thuộc quyền quản lý của tài khoản mình.                                   |
| `POST /enroll/pair`   |  `400 Bad Request`  | `PIN_EXPIRED_OR_INVALID`    | Mã PIN đã quá 10 phút hoặc nhập sai. Agent yêu cầu nhập lại mã mới.                                      |
| `POST /enroll/pair`   |   `409 Conflict`   | `DEVICE_ALREADY_PAIRED`     | Phần cứng này đã ghép đôi. Phụ huynh cần xóa thiết bị cũ trên Dashboard trước khi kích hoạt lại.  |
| `GET /policy/current` | `401 Unauthorized` | `TOKEN_EXPIRED`             | Token 15 phút hết hạn. Agent dùng `refresh_token` lấy access token mới ngầm dưới nền.                     |
| `POST /events/batch`  | `422 Unprocessable` | `INVALID_PAYLOAD_STRUCTURE` | Payload vi phạm NT2 (chứa URL path hay window title). Server từ chối ngay lập tức.                              |
| `POST /events/batch`  |      `200 OK`      | `DUPLICATE_BATCH_IGNORED`   | Mã `idempotency_key` đã được xử lý trước đó. Server trả về thành công nhưng không ghi trùng log. |
