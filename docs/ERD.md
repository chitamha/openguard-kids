# SƠ ĐỒ QUAN HỆ CƠ SỞ DỮ LIỆU (ERD - ENTITY RELATIONSHIP DIAGRAM)
**Dự án:** OpenGuard Kids (OGK) — Hệ thống Quản lý và Bảo vệ Trẻ em Sử dụng Máy tính  
**Phân hệ:** Máy chủ Điều phối Trung tâm (Central Server)  
**Kỹ sư phụ trách:** TV3 - Tâm (Backend, Database & Security Specialist)  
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
        string domain UK "Tên miền (Index, Unique, vd: tiktok.com)"
        string category "Nhóm: social, gaming, adult, education, etc."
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
* **Mục đích:** Cung cấp cơ sở dữ liệu lọc web cho DNS Proxy (M1, M2).
* **Phân loại:** Lưu trữ tên miền chuẩn FQDN, danh mục 6 nhóm tuổi (`education`, `social`, `gaming`, `entertainment`, `adult`, `suspicious`) và chỉ thị cấm (`is_blocked`) hoặc miễn trừ khẩn cấp (`is_whitelist`).

### 3.6. Bảng `events` (Nhật ký Hoạt động Máy trạm)
* **Mục đích:** Tiếp nhận và lưu trữ báo cáo định kỳ 60s từ Agent.
* **Tuân thủ Quyền riêng tư:** Tuyệt đối không lưu URL chi tiết, không lưu ảnh chụp màn hình, không lưu nhật ký gõ phím. Chỉ lưu `event_type`, `subject` (tên miền FQDN hoặc file thực thi) và `duration_sec`.

### 3.7. Bảng `child_requests` (Hộp thư Trao đổi Phụ huynh - Con cái)
* **Mục đích:** Hiện thực hóa nguyên tắc NT3 (Tiếng nói của trẻ). Khi bị khóa máy hoặc bị chặn web học tập, trẻ có thể gửi yêu cầu xin thêm 15 phút hoặc giải trình qua hộp thoại trực quan.
* **Quy trình:** Trạng thái ban đầu `pending` $\to$ Phụ huynh duyệt `approved` hoặc từ chối `rejected` $\to$ CSDL kích hoạt lệnh thưởng giờ tương ứng qua WebSocket.

### 3.8. Bảng `audit_logs` (Nhật ký Kiểm toán Thay đổi)
* **Mục đích:** Minh bạch hai chiều (NT5). Ghi lại vết toàn bộ thao tác cấu hình: ai thực hiện (`actor_email`), thao tác gì (`action`), trên đối tượng nào, giá trị cũ/mới, IP nguồn và thời gian chính xác. Cả phụ huynh và trẻ đều có thể xem nhật ký này để tạo sự tin tưởng trong gia đình.
