# SƠ ĐỒ QUAN HỆ CƠ SỞ DỮ LIỆU (ERD - ENTITY RELATIONSHIP DIAGRAM)  
**Module:** Central Server\
**Phiên bản ORM:** SQLAlchemy 2.0 (Chế độ SQLite Write-Ahead Logging - WAL)  

---

## 1. TỔNG QUAN MÔ HÌNH DỮ LIỆU

Hệ thống cơ sở dữ liệu của OpenGuard Kids được thiết kế theo mô hình thực tế:
> **1 Phụ huynh (Parent) — Quản lý nhiều Trẻ em (Children) — Mỗi Trẻ em sở hữu/sử dụng nhiều Thiết bị máy tính (Devices)**

```
             ┌────────────────────────┐
             │      USERS (Parent)    │
             └───────────┬────────────┘
                         │ 1:N
                         ▼
             ┌────────────────────────┐
             │        CHILDREN        │
             └─────┬────────────┬─────┘
               1:N │            │ 1:N
                   ▼            ▼
      ┌────────────────┐    ┌─────────────────┐
      │     DEVICES    │    │    POLICIES     │
      └───────┬────────┘    └─────────────────┘
          1:N │
              ▼
      ┌────────────────┐
      │     EVENTS     │
      └────────────────┘
```

Đồng thời, CSDL tuân thủ nghiêm ngặt các nguyên tắc:
1. **Nguyên tắc NT2 (Data Minimization) & Nghị định 13/2023/NĐ-CP:** Bảng `events` chỉ lưu tên miền mức 2 (FQDN) và tên tiến trình nhị phân; **tuyệt đối không lưu URL chi tiết, không lưu query string, không lưu window title hay ảnh chụp màn hình**.
2. **Nguyên tắc NT5 (Bi-directional Transparency):** Bảng `audit_logs` lưu lại mọi thay đổi luật của phụ huynh để trẻ có thể xem minh bạch.
3. **Nguyên tắc NT3 (Child Voice):** Bảng `child_requests` hỗ trợ tương tác 2 chiều: trẻ em gửi yêu cầu "Xin thêm giờ" hoặc "Báo chặn nhầm" lên phụ huynh.
4. **Hiệu năng cao & Chống khóa CSDL:** Chạy trên SQLite ở chế độ **WAL (Write-Ahead Logging)** cho phép ghi đồng thời từ nhiều máy trạm trong khi phụ huynh đọc báo cáo trên Web Dashboard mà không gặp lỗi `database is locked`.

---

## 2. SƠ ĐỒ THỰC THỂ QUAN HỆ CHI TIẾT (ERD)

```mermaid
erDiagram
    USERS ||--o{ CHILDREN : "quản lý (1:N)"
    CHILDREN ||--o{ DEVICES : "sở hữu (1:N)"
    CHILDREN ||--o{ POLICIES : "áp dụng (1:N)"
    CHILDREN ||--o{ EVENTS : "phát sinh (1:N)"
    CHILDREN ||--o{ CHILD_REQUESTS : "gửi yêu cầu (1:N)"
    CHILDREN ||--o{ DOMAIN_RULES : "áp dụng luật web (1:N)"
    DEVICES ||--o{ EVENTS : "ghi nhận (1:N)"

    USERS {
        int id PK "Khóa chính tự tăng"
        string email UK "Email đăng nhập phụ huynh (Index, Unique)"
        string password_hash "Mật khẩu băm an toàn Argon2id"
        string full_name "Họ và tên phụ huynh"
        string role "Vai trò: parent / admin / child-view"
        datetime created_at "Thời điểm tạo tài khoản"
    }

    CHILDREN {
        int id PK "Khóa chính tự tăng"
        int parent_id FK "Khóa ngoại trỏ về USERS.id (CASCADE DELETE)"
        string name "Tên hoặc biệt danh của trẻ"
        int age "Độ tuổi của trẻ"
        datetime created_at "Thời điểm tạo hồ sơ"
    }

    DEVICES {
        int id PK "Khóa chính tự tăng"
        string device_id UK "UUID định danh máy trạm (Index, Unique)"
        int child_id FK "Khóa ngoại trỏ về CHILDREN.id (CASCADE DELETE)"
        string hostname "Tên máy tính (Computer Name)"
        string fingerprint_hash "Mã băm phần cứng SHA-256 (CPU + Disk Serial)"
        string os_version "Hệ điều hành (vd: Windows 11 x64)"
        bool is_active "Trạng thái kích hoạt"
        datetime last_heartbeat "Mốc thời gian nhịp tim gần nhất"
        datetime created_at "Thời điểm ghép đôi"
    }

    POLICIES {
        int id PK "Khóa chính tự tăng"
        int child_id FK "Khóa ngoại trỏ về CHILDREN.id (CASCADE DELETE)"
        int version "Phiên bản luật (tăng dần khi cập nhật)"
        int daily_limit_minutes "Hạn mức ngày thường (phút, mặc định 120)"
        int weekend_limit_minutes "Hạn mức cuối tuần (phút, mặc định 180)"
        string schedule_matrix "Ma trận tuần 336-bit (7x48 slots, chuỗi '1'/'0')"
        text blocked_app_hashes "Mảng JSON chứa mã băm SHA-256 các ứng dụng cấm"
        bool safesearch_enforced "Cưỡng chế SafeSearch trên Google/Bing/YouTube"
        string hmac_signature "Chữ ký toàn vẹn HMAC-SHA256 chống sửa luật"
        datetime updated_at "Thời điểm cập nhật luật"
    }

    DOMAIN_RULES {
        int id PK "Khóa chính tự tăng"
        int parent_id FK "Khóa ngoại USERS.id (CASCADE DELETE)"
        int child_id FK "Khóa ngoại CHILDREN.id (CASCADE DELETE)"
        string domain "Tên miền FQDN (UNIQUE cùng child_id)"
        string category "6 nhóm: education, kids_entertainment, social_media, online_games, harmful_content, uncategorized"
        string access_mode "allow | block | whitelist | quota_limited | schedule_limited"
        bool is_blocked "Chặn truy cập qua DNS (0.0.0.0)"
        bool is_whitelist "Danh sách cho phép khẩn cấp"
        string notes "Ghi chú phân loại"
        datetime created_at "Thời điểm thêm luật"
    }

    EVENTS {
        int id PK "Khóa chính tự tăng"
        string device_id FK "Khóa ngoại trỏ về DEVICES.device_id (CASCADE DELETE)"
        int child_id FK "Khóa ngoại trỏ về CHILDREN.id (CASCADE DELETE)"
        string event_type "Loại sự kiện: app_usage, web_blocked, app_blocked"
        string subject "Đối tượng: Tên tiến trình (code.exe) hoặc FQDN (youtube.com)"
        int duration_sec "Thời lượng sử dụng thực tế (giây)"
        datetime timestamp "Mốc thời gian phát sinh sự kiện (Index)"
    }

    CHILD_REQUESTS {
        int id PK "Khóa chính tự tăng"
        int child_id FK "Khóa ngoại trỏ về CHILDREN.id (CASCADE DELETE)"
        string request_type "Loại: more_time (xin thêm giờ), unblock (báo chặn nhầm)"
        text reason "Lý do của trẻ (vd: Em cần làm bài tập nhóm môn Tin)"
        int requested_minutes "Số phút xin thêm (mặc định 15)"
        string target_subject "Đối tượng xin mở (tên miền hoặc ứng dụng)"
        string status "Trạng thái: pending, approved, rejected"
        text parent_response "Lời nhắn phản hồi của cha mẹ"
        datetime created_at "Thời điểm gửi yêu cầu"
        datetime resolved_at "Thời điểm cha mẹ phản hồi"
    }

    AUDIT_LOGS {
        int id PK "Khóa chính tự tăng"
        int actor_id "ID người thao tác"
        string actor_email "Email người thao tác"
        string action "Hành động: UPDATE_POLICY, GRANT_TIME, BLOCK_DOMAIN"
        int target_child_id "ID trẻ em nhận tác động"
        text old_value "Giá trị cấu hình cũ"
        text new_value "Giá trị cấu hình mới"
        string ip_address "Địa chỉ IP thực hiện thao tác"
        datetime timestamp "Thời điểm thao tác (Index)"
    }
```

---

## 3. MÔ TẢ CHI TIẾT CÁC BẢNG VÀ QUAN HỆ

### 3.1. Bảng `users` (Tài khoản Phụ huynh & Quản trị)
* **Mục đích:** Lưu trữ thông tin định danh và thông tin xác thực của phụ huynh.
* **Bảo mật:** Mật khẩu lưu trữ dưới dạng băm Argon2id (chống tấn công vét cạn GPU/ASIC). Phân quyền vai trò qua cột `role` (`parent`, `admin`, `child-view`).
* **Quan hệ:** `1 User` sở hữu `N Children` (`cascade="all, delete-orphan"`).

### 3.2. Bảng `children` (Hồ sơ Trẻ em)
* **Mục đích:** Định danh từng bé trong gia đình, phân loại nhóm tuổi để áp dụng mức chính sách phù hợp.
* **Quan hệ:**
  * Thuộc về 1 `User` qua khóa ngoại `parent_id`.
  * Có `N Devices` (ví dụ: máy tính bàn học tập, laptop).
  * Có `N Policies` (lưu trữ lịch sử chính sách, policy mới nhất có `version` cao nhất).
  * Phát sinh `N Events` (nhật ký hoạt động).
  * Tạo `N ChildRequests` (các yêu cầu xin thêm giờ / báo nhầm).

### 3.3. Bảng `devices` (Máy tính Máy trạm)
* **Mục đích:** Quản lý từng máy trạm của trẻ.
* **Định danh duy nhất:** `device_id` (chuỗi ngẫu nhiên hoặc UUID duy nhất) và `fingerprint_hash` (mã băm phần cứng gồm CPU ProcessorID + Motherboard Serial + Disk Serial băm SHA-256) chống giả mạo thiết bị.
* **Quan hệ:** Thuộc về 1 `Child` qua `child_id`. Khóa ngoại `CASCADE DELETE` giúp tự động làm sạch khi xóa thiết bị.

### 3.4. Bảng `policies` (Quy tắc & Lịch biểu Sử dụng)
* **Mục đích:** Cấu hình toàn bộ giới hạn sử dụng màn hình và kiểm soát truy cập cho trẻ.
* **Đặc tính kỹ thuật nổi bật:**
  * `schedule_matrix`: Chuỗi 336 ký tự (`7 ngày x 48 khung 30 phút`). Ký tự `'1'` đại diện cho khung giờ cho phép, `'0'` đại diện cho giờ giới nghiêm (khóa máy).
  * `hmac_signature`: Chữ ký số HMAC-SHA256 tính toán từ nội dung policy và secret key của Server. Agent xác thực chữ ký này trước khi áp dụng nhằm chống trẻ am hiểu CNTT tự sửa file policy trên máy trạm.

### 3.5. Bảng `domain_rules` (Bộ quy tắc Phân loại Tên miền Web)
* **Mục đích:** Cung cấp cơ sở dữ liệu lọc web riêng cho từng hồ sơ trẻ em (`child_id`) và từng phụ huynh (`parent_id`) cho DNS Proxy (M1, M2).
* **Phân loại:** Lưu trữ tên miền chuẩn FQDN, danh mục 6 nhóm chuẩn F2 (`education`, `kids_entertainment`, `social_media`, `online_games`, `harmful_content`, `uncategorized`) + `emergency_nt6`, chế độ `access_mode` (`allow`, `block`, `whitelist`, `quota_limited`, `schedule_limited`) và chỉ thị cấm (`is_blocked`) hoặc miễn trừ khẩn cấp (`is_whitelist`).

### 3.6. Bảng `events` (Nhật ký Hoạt động Máy trạm)
* **Mục đích:** Tiếp nhận và lưu trữ báo cáo định kỳ 60s từ Agent.
* **Tuân thủ Quyền riêng tư:** Tuyệt đối không lưu URL chi tiết, không lưu ảnh chụp màn hình, không lưu nhật ký gõ phím. Chỉ lưu `event_type`, `subject` (tên miền FQDN hoặc file thực thi) và `duration_sec`.

### 3.7. Bảng `child_requests` (Hộp thư Trao đổi Phụ huynh - Con cái)
* **Mục đích:** Hiện thực hóa nguyên tắc NT3 (Tiếng nói của trẻ). Khi bị khóa máy hoặc bị chặn web học tập, trẻ có thể gửi yêu cầu xin thêm 15 phút hoặc giải trình qua hộp thoại trực quan.
* **Quy trình:** Trạng thái ban đầu `pending` $\to$ Phụ huynh duyệt `approved` hoặc từ chối `rejected` $\to$ CSDL kích hoạt lệnh thưởng giờ tương ứng qua WebSocket.

### 3.8. Bảng `audit_logs` (Nhật ký Kiểm toán Thay đổi)
* **Mục đích:** Minh bạch hai chiều (NT5). Ghi lại vết toàn bộ thao tác cấu hình: ai thực hiện (`actor_email`), thao tác gì (`action`), trên đối tượng nào, giá trị cũ/mới, IP nguồn và thời gian chính xác. Cả phụ huynh và trẻ đều có thể xem nhật ký này để tạo sự tin tưởng trong gia đình.

---

## 4. ĐẶC TẢ CHI TIẾT CÁC TRƯỜNG, KIỂU DỮ LIỆU, KHÓA NGOẠI VÀ CHỈ MỤC (INDEXES)

> **Ghi chú đồng bộ tên module/bảng:** 8 file model trong `server/app/models/` gồm `user.py`, `child.py`, `device.py`, `policy.py`, `domain_rule.py`, `event.py`, `request.py`, `audit_log.py`. Trong đó model `ChildRequest` (`request.py`) ánh xạ tới bảng `child_requests`.

### 4.1. Bảng `users` (`server/app/models/user.py`)
| Cột | Kiểu dữ liệu (SQLAlchemy / SQLite) | Ràng buộc & Mặc định | Khóa / Chỉ mục (Index) | Mô tả |
| :--- | :--- | :--- | :--- | :--- |
| `id` | `Integer` | `NOT NULL`, `AUTOINCREMENT` | **PK**, `ix_users_id` | Khóa chính tự tăng |
| `email` | `String(255)` | `NOT NULL`, `UNIQUE` | `UNIQUE`, `ix_users_email` | Email đăng nhập của phụ huynh |
| `password_hash` | `String(255)` | `NOT NULL` | — | Mật khẩu băm Argon2id |
| `full_name` | `String(100)` | `NOT NULL` | — | Họ và tên phụ huynh |
| `role` | `String(20)` | `NOT NULL`, `DEFAULT 'parent'` | — | Vai trò (`parent`, `admin`, `child-view`) |
| `created_at` | `DateTime` | `NOT NULL`, `DEFAULT utcnow` | — | Thời điểm tạo tài khoản |

### 4.2. Bảng `children` (`server/app/models/child.py`)
| Cột | Kiểu dữ liệu (SQLAlchemy / SQLite) | Ràng buộc & Mặc định | Khóa / Chỉ mục (Index) | Mô tả |
| :--- | :--- | :--- | :--- | :--- |
| `id` | `Integer` | `NOT NULL`, `AUTOINCREMENT` | **PK**, `ix_children_id` | Khóa chính tự tăng |
| `parent_id` | `Integer` | `NOT NULL` | **FK** → `users.id` (`ON DELETE CASCADE`), `ix_children_parent_id` | ID phụ huynh quản lý |
| `name` | `String(100)` | `NOT NULL` | — | Tên hoặc biệt danh của trẻ |
| `age` | `Integer` | `NOT NULL` | — | Độ tuổi của trẻ |
| `created_at` | `DateTime` | `NOT NULL`, `DEFAULT utcnow` | — | Thời điểm tạo hồ sơ |

### 4.3. Bảng `devices` (`server/app/models/device.py`)
| Cột | Kiểu dữ liệu (SQLAlchemy / SQLite) | Ràng buộc & Mặc định | Khóa / Chỉ mục (Index) | Mô tả |
| :--- | :--- | :--- | :--- | :--- |
| `id` | `Integer` | `NOT NULL`, `AUTOINCREMENT` | **PK**, `ix_devices_id` | Khóa chính tự tăng |
| `device_id` | `String(64)` | `NOT NULL`, `UNIQUE` | `UNIQUE`, `ix_devices_device_id` | Mã định danh thiết bị (UUID) |
| `child_id` | `Integer` | `NOT NULL` | **FK** → `children.id` (`ON DELETE CASCADE`), `ix_devices_child_id` | ID hồ sơ trẻ em sở hữu |
| `hostname` | `String(100)` | `NOT NULL` | — | Tên máy tính (Computer Name) |
| `fingerprint_hash` | `String(64)` | `NOT NULL` | — | Mã băm SHA-256 phần cứng |
| `os_version` | `String(100)` | `NOT NULL`, `DEFAULT 'Windows 11 x64'` | — | Phiên bản hệ điều hành |
| `is_active` | `Boolean` | `NOT NULL`, `DEFAULT True` | — | Trạng thái kích hoạt |
| `last_heartbeat` | `DateTime` | `NOT NULL`, `DEFAULT utcnow` | — | Nhịp tim gần nhất từ Agent |
| `created_at` | `DateTime` | `NOT NULL`, `DEFAULT utcnow` | — | Thời điểm ghép đôi thiết bị |

### 4.4. Bảng `policies` (`server/app/models/policy.py`)
| Cột | Kiểu dữ liệu (SQLAlchemy / SQLite) | Ràng buộc & Mặc định | Khóa / Chỉ mục (Index) | Mô tả |
| :--- | :--- | :--- | :--- | :--- |
| `id` | `Integer` | `NOT NULL`, `AUTOINCREMENT` | **PK**, `ix_policies_id` | Khóa chính tự tăng |
| `child_id` | `Integer` | `NOT NULL` | **FK** → `children.id` (`ON DELETE CASCADE`), `ix_policies_child_id` | ID hồ sơ trẻ áp dụng |
| `version` | `Integer` | `NOT NULL`, `DEFAULT 1` | — | Số phiên bản chính sách |
| `daily_limit_minutes` | `Integer` | `NOT NULL`, `DEFAULT 120` | — | Hạn mức ngày thường (phút) |
| `weekend_limit_minutes` | `Integer` | `NOT NULL`, `DEFAULT 180` | — | Hạn mức cuối tuần (phút) |
| `schedule_matrix` | `String(336)` | `NOT NULL`, `DEFAULT '1'*336` | — | Ma trận lịch biểu 336-bit |
| `blocked_app_hashes` | `Text` | `NOT NULL`, `DEFAULT '[]'` | — | Danh sách JSON SHA-256 ứng dụng cấm |
| `safesearch_enforced` | `Boolean` | `NOT NULL`, `DEFAULT True` | — | Cưỡng chế SafeSearch |
| `hmac_signature` | `String(64)` | `NOT NULL`, `DEFAULT ''` | — | Chữ ký toàn vẹn HMAC-SHA256 |
| `updated_at` | `DateTime` | `NOT NULL`, `DEFAULT utcnow` | — | Thời điểm cập nhật gần nhất |

### 4.5. Bảng `domain_rules` (`server/app/models/domain_rule.py`)
| Cột | Kiểu dữ liệu (SQLAlchemy / SQLite) | Ràng buộc & Mặc định | Khóa / Chỉ mục (Index) | Mô tả |
| :--- | :--- | :--- | :--- | :--- |
| `id` | `Integer` | `NOT NULL`, `AUTOINCREMENT` | **PK**, `ix_domain_rules_id` | Khóa chính tự tăng |
| `parent_id` | `Integer` | `NULL` | **FK** → `users.id` (`ON DELETE CASCADE`), `ix_domain_rules_parent_id` | Phụ huynh sở hữu luật |
| `child_id` | `Integer` | `NULL` | **FK** → `children.id` (`ON DELETE CASCADE`), `ix_domain_rules_child_id` | Hồ sơ trẻ áp dụng luật |
| `domain` | `String(255)` | `NOT NULL` | `UNIQUE(child_id, domain)`, `ix_domain_rules_domain` | Tên miền FQDN |
| `category` | `String(50)` | `NOT NULL` | — | Nhóm nội dung (6 nhóm F2 + `emergency_nt6`) |
| `access_mode` | `String(24)` | `NOT NULL`, `DEFAULT 'block'` | — | `allow` / `block` / `whitelist` / `quota_limited` / `schedule_limited` |
| `is_blocked` | `Boolean` | `NOT NULL`, `DEFAULT True` | — | Cờ chặn qua DNS |
| `is_whitelist` | `Boolean` | `NOT NULL`, `DEFAULT False` | — | Cờ danh sách trắng ưu tiên |
| `notes` | `String(255)` | `NOT NULL`, `DEFAULT ''` | — | Ghi chú phân loại |
| `created_at` | `DateTime` | `NOT NULL`, `DEFAULT utcnow` | — | Thời điểm tạo luật |

### 4.6. Bảng `events` (`server/app/models/event.py` — Tuân thủ NT2)
| Cột | Kiểu dữ liệu (SQLAlchemy / SQLite) | Ràng buộc & Mặc định | Khóa / Chỉ mục (Index) | Mô tả |
| :--- | :--- | :--- | :--- | :--- |
| `id` | `Integer` | `NOT NULL`, `AUTOINCREMENT` | **PK**, `ix_events_id` | Khóa chính tự tăng |
| `device_id` | `String(64)` | `NOT NULL` | **FK** → `devices.device_id` (`ON DELETE CASCADE`), `ix_events_device_id` | Thiết bị phát sinh sự kiện |
| `child_id` | `Integer` | `NOT NULL` | **FK** → `children.id` (`ON DELETE CASCADE`), `ix_events_child_id` | Trẻ em phát sinh sự kiện |
| `event_type` | `String(50)` | `NOT NULL` | — | Loại sự kiện (`app_usage`, `web_blocked`, `app_blocked`) |
| `subject` | `String(255)` | `NOT NULL` | — | Tên tiến trình hoặc FQDN (không lưu full URL/title/keystrokes) |
| `duration_sec` | `Integer` | `NOT NULL`, `DEFAULT 0` | — | Thời lượng sử dụng (giây) |
| `timestamp` | `DateTime` | `NOT NULL`, `DEFAULT utcnow` | `ix_events_timestamp` | Thời điểm phát sinh sự kiện |

### 4.7. Bảng `child_requests` (`server/app/models/request.py`)
| Cột | Kiểu dữ liệu (SQLAlchemy / SQLite) | Ràng buộc & Mặc định | Khóa / Chỉ mục (Index) | Mô tả |
| :--- | :--- | :--- | :--- | :--- |
| `id` | `Integer` | `NOT NULL`, `AUTOINCREMENT` | **PK**, `ix_child_requests_id` | Khóa chính tự tăng |
| `child_id` | `Integer` | `NOT NULL` | **FK** → `children.id` (`ON DELETE CASCADE`), `ix_child_requests_child_id` | Trẻ gửi yêu cầu |
| `request_type` | `String(50)` | `NOT NULL` | — | Loại yêu cầu (`more_time`, `unblock`) |
| `reason` | `Text` | `NOT NULL` | — | Lý do trẻ gửi lên phụ huynh |
| `requested_minutes` | `Integer` | `NOT NULL`, `DEFAULT 15` | — | Số phút xin thêm |
| `target_subject` | `String(255)` | `NOT NULL`, `DEFAULT ''` | — | Tên miền hoặc ứng dụng xin mở |
| `status` | `String(20)` | `NOT NULL`, `DEFAULT 'pending'` | — | Trạng thái (`pending`, `approved`, `rejected`) |
| `parent_response` | `Text` | `NOT NULL`, `DEFAULT ''` | — | Phản hồi từ phụ huynh |
| `created_at` | `DateTime` | `NOT NULL`, `DEFAULT utcnow` | — | Thời điểm gửi |
| `resolved_at` | `DateTime` | `NULL` | — | Thời điểm phụ huynh xử lý |

### 4.8. Bảng `audit_logs` (`server/app/models/audit_log.py` — Tuân thủ NT5)
| Cột | Kiểu dữ liệu (SQLAlchemy / SQLite) | Ràng buộc & Mặc định | Khóa / Chỉ mục (Index) | Mô tả |
| :--- | :--- | :--- | :--- | :--- |
| `id` | `Integer` | `NOT NULL`, `AUTOINCREMENT` | **PK**, `ix_audit_logs_id` | Khóa chính tự tăng |
| `actor_id` | `Integer` | `NOT NULL` | — | ID người thực hiện thao tác |
| `actor_email` | `String(255)` | `NOT NULL` | — | Email người thực hiện |
| `action` | `String(100)` | `NOT NULL` | — | Hành động (`UPDATE_POLICY`, `GRANT_TIME`, `BLOCK_DOMAIN`, ...) |
| `target_child_id` | `Integer` | `NULL` | — | ID trẻ chịu tác động |
| `old_value` | `Text` | `NOT NULL`, `DEFAULT ''` | — | Giá trị cũ |
| `new_value` | `Text` | `NOT NULL`, `DEFAULT ''` | — | Giá trị mới |
| `ip_address` | `String(50)` | `NOT NULL`, `DEFAULT '127.0.0.1'` | — | Địa chỉ IP nguồn |
| `timestamp` | `DateTime` | `NOT NULL`, `DEFAULT utcnow` | `ix_audit_logs_timestamp` | Thời điểm thao tác |
