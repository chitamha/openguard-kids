# CHÍNH SÁCH QUYỀN RIÊNG TƯ & TỐI THIỂU HÓA DỮ LIỆU (PRIVACY BY DESIGN)

**Phiên bản:** 1.0 (Tuân thủ Nghị định 13/2023/NĐ-CP & Luật Trẻ em 2016)  
**Nguyên tắc cốt lõi:** **NT2 (Data Minimization)** • **NT3 (Child Voice)** • **NT5 (Bi-directional Transparency)** • **NT6 (Emergency Whitelist 111)**

---

## 1. Triết lý "Bảo vệ — Không rình rập" (Anti-Stalkerware Commitment)

OpenGuard Kids được xây dựng nhằm giúp cha mẹ thiết lập ranh giới lành mạnh cho thiết bị học tập và giải trí của con, **không phải phần mềm gián điệp (stalkerware)**. Hệ thống tuyệt đối **KHÔNG** thu thập, lưu trữ hay truyền tải:
- Nội dung tin nhắn, lịch sử tìm kiếm, URL đường dẫn đầy đủ (`/watch?v=...`, `?q=...`).
- Tiêu đề cửa sổ ứng dụng (`Window Title`), nội dung văn bản đang soạn thảo, dữ liệu clipboard.
- Nhật ký gõ phím (`Keylogger`), ảnh chụp màn hình (`Screenshot`), webcam hay micro.
- Số serial phần cứng thô (CPU ID, Mainboard Serial, Disk Serial luôn được băm một chiều **SHA-256** trước khi rời máy trạm).

---

## 2. Bảng kiểm kê Dữ liệu Thu thập (Data Inventory — 4 Cột)

| Loại dữ liệu | Mục đích thu thập | Thời gian lưu trữ | Cơ sở pháp lý / Đồng ý |
| :--- | :--- | :--- | :--- |
| **Tài khoản phụ huynh** (`email`, `full_name`, `password_hash` Argon2id) | Xác thực đăng nhập đa thiết bị và quản lý hồ sơ gia đình (F5). | Cho đến khi phụ huynh xóa tài khoản. | Sự đồng ý rõ ràng của cha mẹ/người giám hộ khi đăng ký (Đ.11 NĐ 13/2023/NĐ-CP). |
| **Hồ sơ trẻ em** (`name`/biệt danh, `age` 6–17) | Áp dụng chính sách thời lượng và bộ lọc web mặc định phù hợp độ tuổi (F1, F2). | Cho đến khi phụ huynh xóa hồ sơ trẻ hoặc nhấn *"Xóa toàn bộ dữ liệu của con tôi"*. | Cha mẹ/người giám hộ thực hiện quyền đại diện theo Đ.20 NĐ 13/2023/NĐ-CP & Luật Trẻ em. |
| **Định danh thiết bị băm** (`device_id` UUID, `fingerprint_hash` SHA-256, `hostname`, `os_version`) | Chống ghép đôi trái phép hoặc giả mạo token thiết bị; giữ trạng thái đồng bộ chính sách (F4, F5). | Trong suốt thời gian thiết bị còn ghép đôi (xóa ngay khi hủy ghép đôi). | Lợi ích an toàn hệ thống và xác thực thiết bị thuộc gia đình. |
| **Chính sách & luật lọc web** (`policies`, `domain_rules` FQDN thuần, `hmac_signature`) | Thực thi giới hạn thời lượng, ma trận 7x48 và DNS lọc web cục bộ ngay cả khi mất mạng (F1, F2, M5). | Theo vòng đời hồ sơ trẻ; cập nhật phiên bản lịch sử để kiểm toán. | Do phụ huynh cấu hình trực tiếp và hiển thị minh bạch cho trẻ qua `audit_logs` (NT5). |
| **Sự kiện hoạt động tối giản NT2** (`event_type`, `subject` dạng `chrome.exe` hoặc `tiktok.com`, `duration_sec`, `timestamp`) | Tổng hợp thời lượng sử dụng ngày/tuần, Top 10 app/domain, cảnh báo bypass DNS/Clock (F3). | **Tự động xóa sau tối đa 90 ngày** (`run_periodic_cleanup`), hoặc xóa tức thì theo yêu cầu. | Tuân thủ nguyên tắc tối thiểu hóa dữ liệu (NT2) và giữ lại tối thiểu theo NĐ 13/2023/NĐ-CP. |
| **Hộp thư trao đổi & kiểm toán** (`child_requests` NT3, `audit_logs` NT5) | Cho phép trẻ xin thêm giờ/báo chặn nhầm và cho cả hai phía xem lịch sử thay đổi luật. | **90 ngày** hoặc xóa ngay khi xóa dữ liệu trẻ. | Minh bạch hai chiều & tôn trọng quyền lắng nghe ý kiến của trẻ (NT3, NT5). |

---

## 3. Quyền kiểm soát dữ liệu của Phụ huynh & Trẻ em

1. **Quyền xóa dữ liệu tức thời ("Xóa toàn bộ dữ liệu của con tôi" — F3):**
   - API `DELETE /api/v1/events/children/{child_id}` (và nút trên Dashboard) xóa sạch sự kiện, batch idempotency và yêu cầu của trẻ trên Cloud DB, đồng thời phát lệnh WebSocket `PURGE_LOCAL_DATA` xuống Windows Agent để dọn hàng đợi SQLite cục bộ.
2. **Quyền được báo cáo chính xác & minh bạch (NT5):**
   - Cả phụ huynh lẫn máy trạm của trẻ đều có thể truy cập nhật ký `audit_logs` (`GET /api/v1/policy/{child_id}/audit-logs`) và báo cáo sử dụng (`GET /api/v1/reports/children/{child_id}`).
3. **Kênh liên lạc khẩn cấp bất biến (NT6):**
   - 7 tên miền cứu trợ trẻ em (`111.vn`, `tongdai111.vn`, `hoctructuyen.tongdai111.vn`, `bocongan.gov.vn`, `moh.gov.vn`, `khonggianmang.vn`, `unicef.org`) không bao giờ bị chặn hoặc xóa, ngay cả khi hết giờ hay mất kết nối Cloud.

---

## 4. Phiên bản Dễ hiểu dành cho Trẻ em (NT3 & NT5)

> **Chào bạn nhỏ! OpenGuard Kids theo dõi và KHÔNG theo dõi những gì?**
>
> - **Ứng dụng CHỈ biết:** Bạn dùng máy tính bao nhiêu phút hôm nay, bạn đang mở phần mềm gì (ví dụ `word.exe`), hoặc máy có truy cập trang web nào (ví dụ `youtube.com`) hay trang đó có bị ba mẹ chặn chưa.
> - **Ứng dụng KHÔNG BAO GIỜ biết:** Bạn đang gõ gì trên bàn phím, bạn tìm kiếm từ khóa gì trên Google, bạn xem video nào cụ thể trên YouTube, tin nhắn của bạn với bạn bè ra sao, hay hình ảnh trên màn hình bạn.
> - **Quyền của bạn trên OpenGuard Kids:**
>   1. Nếu bạn đang làm bài tập mà hết giờ hoặc bị chặn nhầm trang học tập, hãy nhấn nút **"Xin thêm giờ / Báo chặn nhầm"** ngay trên biểu tượng khay hệ thống (System Tray) để gửi tin nhắn cho ba mẹ (Nguyên tắc **NT3**).
>   2. Mỗi khi ba mẹ tăng/giảm giờ hoặc chặn thêm trang mới, bạn đều xem được lý do và thời gian thay đổi trong bảng nhật ký minh bạch (**NT5**).
>   3. Trang **Tổng đài Quốc gia Bảo vệ Trẻ em (`111.vn`)** luôn luôn mở để bạn có thể tìm trợ giúp bất kỳ lúc nào (**NT6**).
