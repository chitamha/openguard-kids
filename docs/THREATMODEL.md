# OpenGuard Kids · Mô hình đe dọa STRIDE và checklist OWASP ASVS

**Bước 4b · 20/12/2026 · Chủ biên: Tâm (TV3)**

Mục tiêu là giữ đúng quyền quản lý của từng gia đình, bảo vệ dữ liệu và quyền lên tiếng của trẻ, duy trì chính sách khi mất mạng và ngăn sử dụng Agent để theo dõi bí mật. Trọng tâm gồm F5, NT2 và NT5. [Phạm vi dữ liệu và quyền xem](PRIVACY.md)

## 1. Phạm vi và ranh giới tin cậy

| Ranh giới | Dữ liệu hoặc quyền đi qua | Điều kiện cần bảo vệ |
|---|---|---|
| Phiên Windows của trẻ ↔ Service chạy bằng LocalSystem | Named Pipe chuyển thời gian nhàn rỗi, tên ứng dụng, yêu cầu, thông báo và xác nhận khóa | Coi dữ liệu từ phiên người dùng là đầu vào cần kiểm tra. Giới hạn quyền tệp, tiến trình và IPC |
| Ứng dụng ↔ LocalDNSProxy ↔ DNS chuyển tiếp | Tên miền, loại truy vấn, kết quả lọc, bản ghi trả về | Tôn trọng miễn chặn NT6, duy trì phân giải và tránh lộ dữ liệu ngoài phạm vi cần thiết |
| Agent ↔ Internet ↔ Cloud VPS | PIN, token thiết bị, dấu vân tay đã băm, chính sách, sự kiện, lệnh WSS và ACK | Xác thực máy chủ, gắn thiết bị với đúng trẻ, bảo vệ nội dung và chống ghi trùng |
| Trình duyệt ↔ Dashboard, API và CDN | Cookie, token, lịch sử, biểu đồ, tệp tải và lệnh phụ huynh | Phân quyền tại Server, kiểm soát phiên, nguồn yêu cầu và mã JavaScript bên thứ ba |
| Caddy ↔ FastAPI ↔ SQLite WAL | Header chuyển tiếp, hồ sơ, dấu vết kiểm toán và khóa ký | Chỉ tin proxy do nhóm quản lý. Giới hạn truy cập cổng nội bộ, tệp cấu hình, DB và bản sao lưu |

**Tác nhân.** Trẻ là người cần được bảo vệ và cũng có thể chủ động thử vượt hạn mức. Giả định thông thường là tài khoản Windows Standard User. Quyền quản trị cục bộ hoặc khả năng khởi động từ ổ ngoài làm tăng rủi ro. Phụ huynh có quyền hợp lệ vẫn có thể lạm dụng công cụ. Các tác nhân khác gồm người ngoài Internet, chủ tài khoản gia đình khác, mã chạy trong trình duyệt và người có quyền vận hành VPS.

**Bề mặt công khai.** Theo Docker Compose, Caddy nhận TCP 80/443 và UDP 443. FastAPI được ánh xạ tới `127.0.0.1:8000` trên máy chủ và nhận lưu lượng từ Caddy trong mạng container. TLS kết thúc tại Caddy. Cấu hình reverse proxy chuyển tiếp mọi đường dẫn, gồm Dashboard, API, WebSocket, `/health` và tài liệu API khi bật. Cần kiểm tra firewall, DNS, chứng chỉ và quyền truy cập thực tế khi triển khai. [Docker Compose](../docker-compose.yml) · [Caddyfile](../deploy/caddy/Caddyfile)

## 2. Bảng STRIDE

**S** — giả mạo danh tính · **T** — sửa đổi trái phép · **R** — chối bỏ hành động · **I** — lộ thông tin · **D** — từ chối dịch vụ · **E** — nâng quyền.

Mức còn lại là đánh giá định tính sau khi áp dụng biện pháp trong bảng. **Cao** khi có thể lộ dữ liệu trẻ, bị lạm dụng kéo dài hoặc mất quyền kiểm soát toàn hệ thống. **Trung bình** khi ảnh hưởng tập trung ở một máy, một phiên hoặc phụ thuộc điều kiện triển khai. Mỗi dòng nêu tình huống cần kiểm tra lại khi nghiệm thu.

### Máy Windows và phiên người dùng

| ID | STRIDE | Tác nhân, tình huống và hậu quả | Biện pháp hiện có | Rủi ro còn lại và cách kiểm chứng |
|---|---|---|---|---|
| T-OS1 | D, T | Trẻ dừng Tray, cố tắt Service hoặc đổi tên ứng dụng bị cấm. Thông báo biến mất và số liệu có thể thiếu | Service tự khởi động, SCM Recovery sau 5/5/10 giây. AppBlocker đối chiếu SHA-256. Sau 15 giây mất tín hiệu Tray, Service có đường khóa dự phòng khi cần thực thi khóa | **Trung bình.** Có thể mất mẫu nhàn rỗi và tên ứng dụng. Kiểm tra thời lượng chuyển sang `device_usage`, tên cũ không tiếp tục được cộng và lệnh khóa vẫn thực thi. [Test IPC](../tests/unit/test_agent_ipc_service.py) · [Test ứng dụng](../tests/unit/test_agent_hash.py) |
| T-OS2 | E, R | Người dùng trái phép gỡ Agent hoặc thay cấu hình máy chủ lúc xác thực gỡ, làm mất bảo vệ và dấu vết | Trình gỡ đòi quyền quản trị, đọc cấu hình đĩa với `apply_env=False`, kiểm tra sở hữu thiết bị hoặc mã khôi phục ngoại tuyến, ghi `LEGAL_UNINSTALL` | **Trung bình.** Người có quyền quản trị có thể sửa tệp và nhật ký. Kiểm tra từ chối tài khoản khác, gỡ hợp lệ và giữ nhật ký. [Test gỡ Agent](../tests/unit/test_tray_uninstall.py) |
| T-OS3 | T, I | Trẻ chỉnh giờ, sửa DB hoặc đọc cấu hình khi có quyền truy cập ổ đĩa. Hậu quả gồm sai hạn mức và lộ bí mật | ClockGuard dùng đồng hồ đơn điệu, mốc UTC lưu bền và giờ Server. ACL giới hạn tệp. AES-GCM và DPAPI bảo vệ bí mật cấu hình. Heartbeat kiểm tra HMAC của chính sách nhận về | **Cao** nếu người dùng kiểm soát ổ đĩa hoặc tài khoản quản trị. Kiểm tra sau khởi động lại, quyền thư mục và chính sách mã hóa ổ của máy triển khai. [Kiểm thử đồng hồ Agent](../tests/unit/test_agent_clock.py) |
| T-OS4 | S, T | Tiến trình cục bộ gửi trạng thái Tray sai hoặc tên ứng dụng không hợp lệ qua IPC, gây sai báo cáo | Pipe từ chối máy khách từ xa, giới hạn kích thước. Service chuẩn hóa tên tệp, dùng bộ đếm thời gian của mình và loại mẫu ứng dụng quá hạn | **Trung bình.** Tiến trình cùng phiên vẫn có thể báo dữ liệu sai. Kiểm tra tên có đường dẫn, mất Tray, thời gian nhàn rỗi và tổng thời lượng ngày. [Pipe](../agent/ipc/pipe_server.py) · [Test báo cáo](../tests/unit/test_reports_domains.py) |

### DNS và kênh truyền

| ID | STRIDE | Tác nhân, tình huống và hậu quả | Biện pháp hiện có | Rủi ro còn lại và cách kiểm chứng |
|---|---|---|---|---|
| T-NET1 | T, E | Trẻ thay DNS của card mạng hoặc sử dụng DNS mã hóa ngoài chính sách, khiến luật lọc mất hiệu lực | AdapterGuard kiểm tra cấu hình khi bật. DoHBlocker xử lý canary và máy phân giải đã biết. Bộ cài có quy tắc trình duyệt và firewall | **Trung bình.** Phụ thuộc quyền và cấu hình máy. Kiểm tra trên máy thử, đồng thời xác nhận 20 miền giáo dục và các miền NT6. [Test DNS](../tests/integration/test_dns_filter_flow.py) · [Test AdapterGuard](../tests/unit/test_adapter_guard.py) |
| T-NET2 | S, T, I | Máy chủ giả hoặc trung gian mạng nhận JWT hay gửi chính sách giả | HTTPS/WSS, CA và pin SPKI. Agent kiểm tra pin trước khi gửi thông tin xác thực trong chế độ ghim trực tiếp. Chính sách nhận về được kiểm tra HMAC | **Trung bình.** Cấu hình sai CA, dùng HTTP hoặc tắt xác minh làm mất bảo vệ. Kiểm tra gia hạn cùng CA, CA lạ và `strict_peer` thiếu pin trên cả ba client. [Test TLS](../tests/unit/test_reports_domains.py) |
| T-NET3 | D, T | Gói DNS lỗi làm gián đoạn học tập. Kết nối bằng IP, VPN hoặc relay có thể nằm ngoài phạm vi lọc theo tên miền | Proxy kiểm tra gói, trả FORMERR cho truy vấn sai, thử TCP khi phản hồi bị cắt. Có thể chặn một số ứng dụng bằng mã băm và relay theo tên | **Trung bình.** DNS chỉ quan sát truy vấn đi qua proxy. Đối chiếu kết quả IP và relay, ghi rõ giới hạn khi nghiệm thu. [Kiểm thử lọc DNS](../tests/integration/test_dns_filter_flow.py) · [Kiểm thử Server](../tests/integration/test_server_experiments.py) |
| T-NET4 | D, R | Khi mất mạng hoặc mất ACK, trẻ có thể bị khóa sai, còn phụ huynh có thể thấy thời lượng bị cộng hai lần | Cache SQLite WAL, chính sách ngoại tuyến, chế độ `fail_open` hoặc `fail_closed`, khóa chống trùng theo lô. Lô đang chờ ACK được giữ nguyên | **Trung bình.** Máy ngoại tuyến có thể bỏ lỡ thay đổi và lệnh xóa. Kiểm tra phục hồi sau kết nối lại, gửi lại lô và so tổng thời gian. [Test offline](../tests/integration/test_offline_mode.py) |

### Cloud VPS, Dashboard và lạm dụng quyền hợp lệ

| ID | STRIDE | Tác nhân, tình huống và hậu quả | Biện pháp hiện có | Rủi ro còn lại và cách kiểm chứng |
|---|---|---|---|---|
| T-VPS1 | S, E | Người ngoài dùng thông tin đăng nhập bị lộ để xem lịch sử hoặc ra lệnh khóa | Argon2id, giới hạn đăng nhập theo email và IP, mặc định 5 lần sai và khóa 15 phút, phiên có hạn và thu hồi khi đăng xuất | **Cao** nếu mật khẩu hoặc phiên đã bị chiếm. Kiểm tra 429, hết hạn và thu hồi phiên. Xác minh cách lấy IP qua proxy thật. [Test xác thực](../tests/unit/test_server_auth.py) |
| T-VPS2 | S, T | Người có PIN hoặc token giả danh thiết bị, gửi sự kiện sai hay nhận lệnh của trẻ | PIN 8 số dùng một lần, mặc định 10 phút. Token gắn với thiết bị và dấu vân tay. Hủy ghép đôi đóng socket thiết bị | **Trung bình.** Cả token và dấu vân tay có thể cùng lộ trên máy bị kiểm soát. Kiểm tra PIN hết hạn, dùng lại, sai máy và thu hồi. [Test ghép đôi](../tests/integration/test_enrollment.py) · [Test WebSocket](../tests/unit/test_websocket.py) |
| T-VPS3 | E, I | Phụ huynh khác hoặc tài khoản trẻ truy cập sai hồ sơ, tải báo cáo hoặc gửi lệnh ngoài quyền | API kiểm tra vai trò, quyền sở hữu, liên kết hồ sơ và thiết bị. WebSocket kiểm tra quyền theo kênh lệnh | **Cao** nếu một đường dẫn bỏ sót kiểm tra. Đối chiếu hai gia đình và hai trẻ trên REST, xuất tệp, nhật ký và WS. [Test phân quyền](../tests/unit/test_server_security.py) |
| T-VPS4 | T, I | Trang ngoài lợi dụng phiên, hoặc JavaScript bên thứ ba đọc token trong trình duyệt | Kiểm tra nguồn, CSRF, cookie HttpOnly cho phiên và kiểm tra Origin của WS. Dashboard dùng `sessionStorage` cho access token | **Cao.** Mã cùng nguồn có thể đọc token. Kiểm tra CSP và tính toàn vẹn tài nguyên CDN trên từng trang, nhất là Reports. [Mã phiên](../dashboard/static/js/common.js) · [Trang Reports](../dashboard/templates/reports.html) |
| T-VPS5 | D, I | Lưu lượng lớn tới API công khai gây cạn tài nguyên hoặc cấu hình sai làm lộ DB và bí mật | Caddy giới hạn giao thức TLS, có timeout. Compose chỉ ánh xạ cổng 8000 trên loopback của host. API có giới hạn ở một số tuyến | **Cao.** Xác nhận firewall, quyền volume, sao lưu, dung lượng đĩa và giới hạn tải trên VPS thực tế. [Cấu hình triển khai](../deploy/README.md) |
| T-VPS6 | R, T | Người quản lý phủ nhận đã thay đổi luật, cộng giờ hoặc khóa máy | Ghi người thực hiện, hành động, hồ sơ, thời gian và dữ liệu thay đổi qua REST hoặc WS. Trẻ xem được nhật ký gắn với mình | **Trung bình.** Người có quyền ghi DB có thể sửa nhật ký. Đối chiếu yêu cầu, lệnh, ACK và bản kiểm toán. [Test yêu cầu và audit](../tests/unit/test_tls_requests_audit.py) |
| T-PR1 | I, E | **Stalkerware** — người quản lý dùng quyền hợp lệ để giám sát bí mật, suy diễn sở thích từ tên miền hoặc chia sẻ báo cáo của trẻ | Giới hạn trường sự kiện NT2, biểu tượng Tray và cửa sổ minh bạch, trang của trẻ, yêu cầu NT3, nhật ký NT5 và miễn chặn NT6 | **Cao.** Tray thoát khi mất biểu tượng, Service có thể tiếp tục chạy. Tệp tải và lời nhắn có thể bị sao chép. Kiểm tra trẻ tự xem được lịch sử, gửi phản hồi và biết ai có quyền xem. [Quyền riêng tư](PRIVACY.md) · [Test Dashboard](../tests/unit/test_dashboard_pages.py) |
| T-PR2 | I, R | Gia đình xóa dữ liệu nhưng bản sao, hàng đợi ngoại tuyến hoặc nhật ký vẫn chứa thông tin | Dọn sự kiện và khóa lô sau ngưỡng 90 ngày mặc định. API xóa hoạt động và gửi `PURGE_LOCAL_DATA` đến Agent | **Cao.** Tệp đã tải và bản sao bên ngoài Server có thời hạn lưu riêng. Kiểm tra máy ngoại tuyến, tệp xuất và bản sao lưu riêng. [Test xóa và lưu giữ](../tests/unit/test_server_events.py) |

## 3. Checklist OWASP ASVS cho lần nghiệm thu

Dùng các chương của **OWASP ASVS 5.0.0** để chọn tiêu chí cho Dashboard và API. Dấu **[x]** biểu thị tình huống cụ thể đã có mã và kiểm thử trong kho. Dấu **[ ]** biểu thị việc cần xác minh thêm hoặc còn thiếu. Phạm vi đánh giá giới hạn ở các mục dưới đây. [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/) · [Bản phát hành 5.0.0](https://github.com/OWASP/ASVS/releases/tag/v5.0.0)

- [x] **V1 · Mã hóa đầu ra.** Kiểm tra ô CSV có thể bị diễn giải thành công thức và ký tự đặc biệt khi xuất báo cáo. [Kiểm thử xuất tệp](../tests/unit/test_reports_domains.py)
- [x] **V2 · Kiểm tra đầu vào.** Từ chối trường ngoài hợp đồng NT2, URL có đường dẫn và tiêu đề cửa sổ. [Kiểm thử sự kiện](../tests/unit/test_server_events.py)
- [x] **V3 · Trình duyệt.** Kiểm tra CSRF và cờ Secure theo kết nối khi dùng cookie. [Kiểm thử CSRF](../tests/unit/test_server_auth.py)
- [ ] **V3 · Tài nguyên bên ngoài.** Xác nhận CSP và tính toàn vẹn của script trên tất cả trang dùng CDN. Lưu header và danh sách tài nguyên khi nghiệm thu. Liên quan T-VPS4.
- [x] **V4 · API và WebSocket.** Kiểm tra thông điệp sai định dạng, nguồn kết nối, quyền nhận lệnh và cách ly ACK. [Kiểm thử WS](../tests/unit/test_websocket.py)
- [x] **V6 · Xác thực.** Kiểm tra quy tắc mật khẩu, băm Argon2id và giới hạn đăng nhập. [Xác thực](../server/app/api/v1/auth.py) · [Kiểm thử](../tests/unit/test_server_auth.py)
- [x] **V7 và V9 · Phiên và token.** Kiểm tra làm mới, hết hạn, đăng xuất và từ chối token đã thu hồi. [Kiểm thử phiên](../tests/unit/test_server_auth.py)
- [x] **V8 · Phân quyền.** Xác nhận phụ huynh và thiết bị chỉ đọc hồ sơ được cấp quyền. [Kiểm thử IDOR](../tests/unit/test_server_security.py)
- [x] **V11 · Mật mã.** Xác nhận Agent từ chối chính sách có chữ ký sai. [Kiểm thử Heartbeat](../tests/unit/test_agent_comm.py)
- [x] **V12 · Giao tiếp.** Kiểm tra HTTPS trong lab với CA hợp lệ, chứng chỉ gia hạn, CA lạ và pin sai. [Kiểm thử TLS](../tests/unit/test_reports_domains.py)
- [ ] **V12 và V13 · Cấu hình Cloud.** Đối chiếu chứng chỉ, HTTPS/WSS, phiên bản TLS, chuyển hướng HTTP, địa chỉ IP sau proxy và cổng công khai với cấu hình đã duyệt. Lưu kết quả theo tên miền triển khai. Liên quan T-NET2 và T-VPS5.
- [ ] **V14 · Bảo vệ dữ liệu.** Chốt thời hạn riêng cho yêu cầu, nhật ký, tệp xuất và bản sao lưu. Kiểm tra xóa khi Agent kết nối lại. Liên quan T-PR2. [Tác vụ dọn hiện tại](../server/app/core/cleanup_tasks.py)
- [x] **V16 · Ghi nhật ký.** Kiểm tra hành động nhạy cảm có người thực hiện và hồ sơ đích, đồng thời giới hạn bản ghi trả về cho trẻ. [API kiểm toán](../server/app/api/v1/audit.py) · [Kiểm thử](../tests/unit/test_dashboard_pages.py)
- [ ] **V16 · Bảo vệ nhật ký.** Đánh giá quyền đọc IP, email và giá trị cũ/mới, quyền sửa DB, việc che bí mật trong log vận hành và khả năng phát hiện sửa log. Liên quan T-VPS6 và T-PR1.

## 4. Bằng chứng bàn giao cho Bước 5

Khi chốt các ô còn mở, ghi môi trường, phiên bản, người kiểm tra, thời điểm, kết quả mong đợi và kết quả quan sát. Dùng tài khoản demo và che thông tin xác thực trong bằng chứng. Tách kết quả thử cục bộ khỏi kết quả trên tên miền VPS đang triển khai.

- Máy trạm và khôi phục sau sự cố — [Chế độ ngoại tuyến](../tests/integration/test_offline_mode.py) · [Kiểm tra bộ cài và cài lại](../agent/installer/windows/VerifyPayload.cs)
- Mạng, DNS và bảo mật kênh truyền — [Kiểm thử TLS](../tests/unit/test_tls_requests_audit.py) · [Kiểm thử lọc DNS](../tests/integration/test_dns_filter_flow.py)
- Đối chiếu sự kiện và lệnh — [Kiểm thử Server](../tests/integration/test_server_experiments.py) · [Phạm vi quyền xem và xóa](PRIVACY.md)
