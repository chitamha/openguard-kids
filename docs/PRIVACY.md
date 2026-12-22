# OpenGuard Kids · Quyền riêng tư và dữ liệu gia đình

**Bước 4b · 20/12/2026 · Chủ biên: Tâm (TV3)**

Phạm vi gồm Agent Windows, Dashboard và Server. Các nguyên tắc áp dụng gồm bảo mật (F5), thu thập tối thiểu (NT2), tiếng nói của trẻ (NT3), minh bạch hai chiều (NT5) và miễn chặn tên miền trợ giúp (NT6).

## 1. Dành cho em

**Máy tính kể gì với ba mẹ?** Khi em dùng máy, ứng dụng có thể ghi tên phần mềm ở phía trước màn hình, thời gian sử dụng và những lần bị chặn. Nếu ứng dụng chỉ biết em đã dùng máy bao lâu, báo cáo sẽ cộng khoảng thời gian đó vào tổng số phút.

Máy tính cũng tra cứu tên trang web, ví dụ `vi.wikipedia.org`. Một trang có thể tự tra cứu nhiều tên khác nhau. Vì vậy, một lượt tra cứu chưa chắc là một lần em tự mở trang. Ba mẹ có thể xem tên miền trong nhật ký. Ứng dụng không đọc nội dung trang, tin nhắn hay bài làm, không ghi phím em gõ, chụp màn hình, thu âm hoặc quay phim.

- Bấm biểu tượng chiếc khiên ở khay hệ thống rồi chọn **Ứng dụng này ghi nhận gì về em?**. Bấm **Xem thêm** để đọc từng mục về dữ liệu, quyền lợi và các kênh an toàn. Bấm **Thu gọn** khi đọc xong.
- Để mở **Góc của bé**, chọn **Xem báo cáo nhật ký của em** hoặc vào `/dashboard/child-view`. Em có thể xem thời gian đã dùng, hạn mức, các lần bị chặn và thay đổi quy tắc của mình.
- **Hỏi ba mẹ.** Chọn **Xin thêm giờ** hoặc **Báo chặn nhầm**. Ba mẹ đọc được lời nhắn em gửi. Chỉ cần viết lý do ngắn, ví dụ “Con cần thêm 15 phút để nộp bài”. Em có thể xem câu trả lời trong mục yêu cầu.
- **Khi em cần giúp đỡ.** Bộ lọc dành riêng bảy địa chỉ bên dưới để em tìm trợ giúp. Nếu máy bị khóa, mất mạng hoặc em thấy việc theo dõi khiến mình lo lắng, hãy nói với một người lớn em tin tưởng.

| Các tên miền được miễn chặn theo NT6 |
|---|
| `111.vn`, `tongdai111.vn`, `hoctructuyen.tongdai111.vn`, `bocongan.gov.vn`, `moh.gov.vn`, `khonggianmang.vn`, `unicef.org` |

## 2. Dữ liệu đi đâu và ai được xem?

Tray chạy trong phiên Windows của trẻ. Tray chuyển tên tệp thực thi và số giây không tương tác qua Named Pipe cho Service. Service đo thời gian, lọc DNS, lưu tạm vào SQLite rồi đồng bộ với Server. Dashboard đọc dữ liệu qua API. Khi triển khai Cloud, Agent sử dụng HTTPS và WSS với cấu hình ghim chứng chỉ. Truy vấn gửi đến DNS chuyển tiếp đi theo kênh riêng.

**Phạm vi quyền xem trong các bảng** — “Phụ huynh” là người sở hữu hồ sơ. “Trẻ” là tài khoản `child-view` liên kết với hồ sơ đó. Thiết bị đã ghép đôi có quyền riêng theo API và hồ sơ gắn với thiết bị. Tài khoản `admin` có quyền rộng hơn ở các API hỗ trợ quản trị. Người có quyền đọc trực tiếp tệp máy chủ, bản sao lưu hoặc tệp Windows có thể tiếp cận dữ liệu ngoài giao diện.

### Tài khoản, hồ sơ và hoạt động trên Server

| Trường dữ liệu | Mục đích | Thời hạn lưu và cách xóa | Ai được xem |
|---|---|---|---|
| `users` — email, họ tên, vai trò, `linked_child_id`, mật khẩu băm Argon2id | Đăng nhập và giới hạn quyền theo hồ sơ | Theo vòng đời tài khoản. Chưa có tác vụ xóa tài khoản sau 90 ngày | Chủ tài khoản xem thông tin của mình. Server dùng giá trị băm để xác minh mật khẩu |
| `children` — ID, tên hoặc biệt danh, tuổi, ID phụ huynh | Chọn hồ sơ và giới hạn mặc định theo tuổi | Đến khi xóa hồ sơ | Phụ huynh và trẻ được liên kết |
| `devices` — ID, tên máy, hệ điều hành, dấu vân tay SHA-256, lần liên lạc cuối | Ghép máy, nhận diện và đồng bộ | Đến khi hủy ghép đôi hoặc xóa hồ sơ. Nhật ký hủy ghép có thể giữ tên và ID máy | Phụ huynh quản lý máy. Agent và Server dùng dấu vân tay để xác thực |
| `policies`, `domain_rules` — phiên bản, phút được dùng, lịch 7 × 48, mã băm ứng dụng, tên miền, nhóm, chế độ, ghi chú, SafeSearch, chữ ký HMAC | Áp dụng và kiểm tra quy tắc | Chính sách theo hồ sơ. Luật có thể xóa riêng. Luật chung của phụ huynh có phạm vi riêng | Phụ huynh quản lý. Trẻ xem quy tắc của mình. Agent nhận chính sách cần thực thi |
| `events` — ID trẻ và máy, loại, `subject` (tên ứng dụng hoặc tên miền cấp hai), số giây, `policy_id`, mốc UTC | Tính thời lượng, Top 10, nhật ký chặn và cảnh báo kỹ thuật | **90 ngày mặc định** tính từ `timestamp`, hoặc xóa sớm theo yêu cầu | Phụ huynh, trẻ và thiết bị của hồ sơ qua API báo cáo và sự kiện |
| `event_batches` — khóa chống trùng, ID máy và trẻ, số bản ghi, giờ nhận | Gửi lại lô khi mất xác nhận mà không cộng trùng | **90 ngày mặc định** tính từ `created_at`, hoặc xóa cùng hoạt động | Server xử lý, Agent nhận kết quả đồng bộ |
| `child_requests` — lý do, tên miền hoặc ứng dụng, số phút xin và được cấp, quyết định, phản hồi, thời điểm | Xin thêm giờ và báo chặn nhầm | **90 ngày mặc định** tính từ `created_at`, hoặc xóa sớm cùng hoạt động / hồ sơ | Phụ huynh, trẻ và thiết bị của hồ sơ |
| `pending_commands` — ID máy, `command_id`, hành động (`PURGE_LOCAL_DATA`, `GRANT_TIME`, `LOCK_NOW`, `UNLOCK`), hạn hiệu lực | Bảo đảm phát lại lệnh xóa dữ liệu / cộng giờ khi thiết bị ngoại tuyến | Xóa ngay khi thiết bị xác nhận hoàn tất hoặc khi hết hạn hiệu lực | Server và Agent của thiết bị đích |
| `audit_logs` — người thực hiện, email, IP, hành động, hồ sơ, giá trị trước và sau, thời điểm | Tra cứu ai thay đổi quy tắc, xử lý yêu cầu hay gửi lệnh | Mặc định 90 ngày với bản ghi gắn hồ sơ trẻ. Nhật ký quản trị không gắn hồ sơ giữ riêng. Lệnh xóa hoạt động ghi thêm bản kiểm toán | Phụ huynh xem thao tác của mình và hồ sơ quản lý. Trẻ và thiết bị xem bản ghi gắn với hồ sơ. API có thể trả cả IP và email |

**Cách đọc báo cáo.** `app_stop` có thời lượng dương ghi phần thời gian của ứng dụng ở phía trước. Mục `device` chỉ cộng vào tổng khi không xác định được ứng dụng. `domain_query` ghi lượt tra cứu thành công, thường có thời lượng 0 giây. Server chuẩn hóa các tên sự kiện từ Agent cũ khi nhận lô mới và vẫn đọc lịch sử đã ghi. Cảnh báo thay đổi đồng hồ hoặc DNS mới nằm trong nhật ký kiểm toán. Tên miền con được gộp trước khi xếp hạng. Lượt bị chặn được đếm riêng.

**Giới hạn NT2.** API sự kiện từ chối trường chứa URL đầy đủ, đường dẫn, chuỗi truy vấn, tiêu đề cửa sổ, nội dung bàn phím, clipboard và ảnh màn hình. Tên miền con vẫn có thể tiết lộ dịch vụ đang dùng. Lý do, phản hồi và ghi chú là nội dung do người dùng nhập. Tránh đưa mật khẩu hoặc dữ liệu riêng tư vào các ô này.

### Máy Windows, trình duyệt và lưu lượng mạng

| Trường dữ liệu | Mục đích | Thời hạn lưu và cách xóa | Ai được xem |
|---|---|---|---|
| Tray → Service — `idle_seconds`, `foreground_app`, xác nhận khóa | Tạm dừng đếm khi nhàn rỗi, xác định ứng dụng và xử lý lệnh | Mẫu hiện tại trong RAM. Thời lượng đã tính theo vòng đời sự kiện | Tray và Service trong máy |
| `config.json` — URL, cấu hình CA, token, bí mật HMAC, mã băm khôi phục | Kết nối và xác thực khi gỡ. Các trường bí mật được mã hóa AES-GCM, khóa được bảo vệ bằng DPAPI | Đến khi thay cấu hình hoặc gỡ bằng trình gỡ chính thức | Service và quản trị viên Windows theo ACL. Dashboard không hiển thị bí mật |
| `profile_removals` — mã băm SHA-256 của ID thiết bị và thời điểm xóa | Thông báo xóa hồ sơ cho máy ngoại tuyến khi làm mới token | Mặc định 90 ngày | Chỉ máy chủ |
| `agent.db` — chính sách đệm, bộ đếm, mốc giờ, hàng đợi sự kiện và yêu cầu | Hoạt động ngoại tuyến, phục hồi sau khởi động lại | Lô sự kiện được xóa khi xác nhận. Yêu cầu đã gửi được đánh dấu `synced=1`. Agent dọn sự kiện và yêu cầu quá 90 ngày mỗi giờ trong vòng đồng bộ, kể cả khi mất mạng. Không xóa bộ đếm hoặc chính sách khi dọn | Service và quản trị viên Windows theo ACL |
| `uninstall_audit.log` — thời điểm, email phụ huynh, ID máy, kết quả gỡ | Đối chiếu việc gỡ Agent | Trình gỡ giữ lại tệp này. Chưa có lịch tự dọn | Người có quyền đọc nhật ký trên máy |
| DNS — tên miền đầy đủ, loại truy vấn và phản hồi | Lọc luật, SafeSearch, miễn chặn NT6, chuyển tiếp truy vấn hợp lệ | Xử lý gói trong RAM. `web_blocked` và `domain_query` theo vòng đời sự kiện. Nhật ký vận hành tùy cấu hình | Proxy cục bộ, máy phân giải nhận truy vấn chuyển tiếp, người xem sự kiện theo hồ sơ |
| HTTPS — PIN, dấu vân tay đã băm, token, chính sách và lô sự kiện | Ghép đôi, đồng bộ thời gian, luật và hoạt động | PIN 8 số dùng một lần, mặc định 10 phút trong RAM. Token truy cập 15 phút, token làm mới 7 ngày, phiên phụ huynh 12 giờ theo mặc định. Đây là hạn hiệu lực | Phụ huynh tạo PIN, Agent và Server xử lý xác thực |
| WSS — thông tin xác thực, `PING/PONG`, lệnh, mã lệnh, xác nhận, độ trễ | Khóa, mở khóa, cộng giờ, đồng bộ chính sách, dọn dữ liệu | Khung tin theo kết nối. Thao tác được ghi kiểm toán theo vòng đời `audit_logs` | Server, bên gửi có quyền và thiết bị đích. Người có quyền xem nhật ký thấy hành động |
| Trình duyệt — cookie phiên, token trong `sessionStorage`, ID trẻ và ghi chú mã ứng dụng trong `localStorage` | Duy trì đăng nhập, chọn hồ sơ, nhớ ghi chú cục bộ | Theo hạn phiên hoặc tab. Dữ liệu cục bộ có thể tồn tại đến khi xóa dữ liệu trang | Người dùng cùng hồ sơ trình duyệt và mã chạy trong trang theo quyền truy cập của trình duyệt |
| CSV, PDF và tệp đo thử như `capture_m1_wireshark.pcapng`, `m4_dns_latency.json` | Tải báo cáo hoặc đối chiếu thực nghiệm | Lưu tại nơi tải hoặc sao chép đến khi chủ tệp xóa. Ngoài lịch dọn Server | Phụ huynh có quyền xuất và người được chia sẻ tệp. Nhóm dự án quản lý tệp đo |

Dashboard lấy Chart.js từ jsDelivr. Khi tải tài nguyên, trình duyệt kết nối đến CDN và để lộ địa chỉ IP nguồn cho CDN. Máy phân giải DNS, CDN và nơi lưu bản sao có chính sách lưu riêng.

## 3. Xem, sửa và xóa

1. **Xem và đối chiếu.** Mở Báo cáo, Dòng thời gian và Nhật ký hoặc trang của trẻ. Mốc thời gian lưu chuẩn UTC và nhóm ngày theo múi giờ chính sách / trình duyệt. Phụ huynh xử lý lời nhắn ở mục Yêu cầu.
2. **Xóa lịch sử hoạt động.** `DELETE /api/v1/events/children/{child_id}` xóa sự kiện, khóa chống trùng và yêu cầu của hồ sơ, đồng thời lưu lệnh `PURGE_LOCAL_DATA` bền vững (`queues_only`) và mốc cắt `last_purged_at` để máy ngoại tuyến khi nối mạng lại bắt buộc xóa hàng đợi cục bộ trước khi đồng bộ (không tải ngược dữ liệu cũ). Bộ đếm hạn mức ngày hiện tại và chính sách đang áp dụng được giữ lại để không làm mất hiệu lực thực thi quota. Nút **Xóa toàn bộ dữ liệu của con tôi** dùng `?delete_profile=true` (`scope=all`) để xóa hồ sơ, tài khoản Góc của bé, nhật ký gắn hồ sơ, chính sách và trạng thái cục bộ. Server giữ bản ghi xác nhận thao tác ở cấp tài khoản phụ huynh. Máy ngoại tuyến nhận thông báo xóa khi làm mới token còn hiệu lực trong thời gian lưu dấu xóa. Nếu token đã hết hạn hoặc máy không nối lại mạng, cần xóa cục bộ khi gỡ Agent.
3. **Xóa hoạt động của cả gia đình.** `DELETE /api/v1/events/my-data` áp dụng cho toàn bộ hồ sơ thuộc phụ huynh kèm hàng đợi `PURGE_LOCAL_DATA` bền vững cho từng thiết bị.
4. **Kiểm tra các bản còn lại.** Nhật ký kiểm toán, dữ liệu trình duyệt, bản tải xuống, bản sao lưu và tệp kiểm toán gỡ cài đặt có vòng đời riêng. Hủy ghép đôi và gỡ phần mềm là hai thao tác riêng.

**Mốc 90 ngày.** Server đang chạy dọn dữ liệu theo chu kỳ mặc định một giờ. Ngưỡng tuổi và chu kỳ lần lượt do `OGK_EVENT_RETENTION_DAYS` và `OGK_CLEANUP_INTERVAL_SECONDS` điều khiển. Bản ghi quá hạn được xóa ở lần dọn thành công tiếp theo. Thời gian Server ngừng hoạt động có thể làm chậm việc xóa.

## 4. Đối chiếu mã nguồn

- [Kiểm tra dữ liệu NT2](../server/app/schemas/event.py) · [Đo sử dụng](../agent/service.py) · [Lọc DNS](../agent/network/dns_proxy.py) · [Hàng đợi cục bộ](../agent/storage/local_cache.py)
- [Quyền xem nhật ký](../server/app/api/v1/audit.py) · [Tổng hợp báo cáo](../server/app/api/v1/reports.py) · [Quyền xuất tệp](../server/app/api/v1/export.py)
- [Thời hạn mặc định](../server/app/core/config.py) · [Tác vụ dọn dữ liệu](../server/app/core/cleanup_tasks.py) · [Xóa theo yêu cầu](../server/app/api/v1/events.py) · [Gỡ bản chạy từ mã nguồn](../agent/installer/uninstall_service.bat)
- [Gỡ bản EXE](../agent/installer/windows/Package.cs) · [Hướng dẫn cài và gỡ](../README.md) · [Mô hình đe dọa](THREATMODEL.md)

### Miền ngoài bộ mẫu

Chính sách mặc định cho nhóm 6–11 tuổi chặn các miền **đã được gắn nhãn chưa phân loại** trong bộ mẫu. Miền hoàn toàn mới không có luật phù hợp được phép truy cập nếu không thuộc diện chặn khác. SafeSearch áp dụng riêng cho các công cụ tìm kiếm được hỗ trợ.
