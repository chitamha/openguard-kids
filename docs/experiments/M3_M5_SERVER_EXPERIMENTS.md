# Bước 3b · Kết quả thực nghiệm Server M3–M5

Tư liệu của TV3 cho TV2 ghép vào BaoCaoKyThuatMang.pdf. Đo ngày
20/12/2026 trên Windows với Python 3.13.10. M3 và M5 dùng môi trường
cục bộ cô lập. M4 đi qua Cloud VPS thật.

## M3 · Phạm vi bảo vệ của bộ lọc DNS

Kịch bản `test_ip_and_fixed_web_proxy` dùng LocalDNSProxy thật, DNS
upstream giả lập và HTTP server chỉ lắng nghe trên loopback. Máy chủ có
một đường dẫn chuyển tiếp cố định chỉ đọc nội dung thử trong cùng lab.

| Thử nghiệm | Kết quả quan sát |
| --- | --- |
| Truy vấn A cho origin.example.com đã chặn | 0.0.0.0 |
| Gửi HTTP thẳng đến IP loopback | HTTP 200, nhận đúng nội dung thử |
| Truy vấn relay.example.com khi chưa chặn và gửi HTTP qua relay | 127.0.0.1, HTTP 200, nhận đúng nội dung gốc |
| Thêm relay.example.com vào danh sách chặn, truy vấn lại | 0.0.0.0 |

**Kết luận** Cả hai đường truy cập đều lấy được nội dung trong lab.
DNS chỉ can thiệp khi có truy vấn tên miền. Khi dùng proxy, bộ lọc trên
máy khách chỉ thấy tên relay. Chặn tên relay đã biết có tác dụng ở bước
phân giải. Kết quả không đánh giá firewall, HTTPS, trình duyệt hay proxy
công cộng. HTTP 200 ở đây chứng minh giới hạn bảo vệ, dù test chạy đạt.

## M4 · Độ trễ lệnh qua WebSocket

Hai client Python trên cùng máy Windows mở hai kết nối WSS riêng theo
giao thức Dashboard và Agent qua `openguard-kids.duckdns.org`. Dùng
thiết bị thử riêng. Client Agent gọi `AgentServiceCoordinator.handle_remote_command`
để xử lý lệnh UNLOCK. Thời điểm kết thúc đo là 09:13:26 giờ Việt Nam.
Cả 30 lệnh đều được chuyển đến đúng một kết nối Agent và nhận ACK
EXECUTED khớp thiết bị và command_id.

| Khoảng đo từ lúc Dashboard gửi | N | p50 (ms) | p95 (ms) | Max (ms) |
| --- | ---: | ---: | ---: | ---: |
| Đến khi Agent nhận frame qua VPS | 30 | 33,063 | 34,908 | 38,610 |
| Đến khi Dashboard nhận ACK qua VPS | 30 | 67,246 | 70,609 | 71,975 |

Đo tuần tự bằng perf_counter_ns, bắt đầu ngay trước send và dùng chung
đồng hồ cho hai đầu. p50 là trung vị, p95 lấy phần tử thứ 29 sau khi
sắp tăng 30 mẫu. Không tính bắt tay TLS, thao tác trình duyệt hay thời
gian mở khóa Windows thực tế. Không cộng hai hàng vì ACK đã bao gồm
chặng chuyển lệnh. Đây là phép đo riêng với số liệu DNS của TV2.

[Mẫu gốc theo thứ tự gửi](../../demo/m4_ws_latency.json) ·
[Công cụ đo](../../scripts/measure_ws.py)

Để đo lại, dùng tài khoản và thiết bị thử riêng đã ghép đôi, không có
Agent khác kết nối cùng ID. Đặt OGK_SERVER_URL (HTTPS), M4_PARENT_TOKEN,
M4_DEVICE_TOKEN, M4_FINGERPRINT và M4_DEVICE_ID trong môi trường tiến trình.
Từ thư mục gốc chạy `python -m scripts.measure_ws`. Thao tác này gửi
30 lệnh UNLOCK, tạo audit log và ghi đè tệp mẫu khi đo thành công.
Không đưa token hoặc fingerprint vào Git.

## M5 · Phục hồi SQLite WAL và đồng bộ offline

- **Dừng tiến trình ghi đột ngột**. Một tiến trình con áp dụng
  set_sqlite_pragma của Server lên CSDL tạm, tắt tự checkpoint để giữ WAL,
  commit 30 dòng, ghi thêm một dòng chưa commit rồi thoát bằng os._exit.
  Tệp WAL còn dữ liệu. Sau khi mở lại, integrity_check trả ok, đủ 30/30
  ID đã commit, 0/1 dòng chưa commit được giữ lại. Ghi mới thành công,
  wal_checkpoint(TRUNCATE) trả (0, 0, 0). Phép thử mô phỏng tiến trình
  bị dừng, không kiểm chứng mất điện hay hỏng ổ đĩa.
- **Agent offline**. Dùng FastAPI TestClient và SQLite tạm. Ngắt kết nối
  bằng lỗi HTTP giả lập, tạo lại bộ điều phối và xác nhận luật chặn từ
  cache vẫn hoạt động. Với hạn 3 ngày và mốc lần cuối online cách 5 ngày,
  fail_open phát cảnh báo, fail_closed khóa thêm một lần.
- **Mất ACK sau commit**. Lô chứa sự kiện đổi DNS và lùi giờ. Server ghi
  thành công nhưng client mất phản hồi. Agent giữ nguyên lô và khóa
  idempotency_key. Khi gửi lại, Server nhận thêm 0 sự kiện cho lô cũ.
  Cả hai chế độ đều có đúng một bản ghi EventBatch cho khóa đó, tổng
  số Event bằng số sự kiện đã xếp hàng và hàng đợi cuối cùng rỗng.

Chạy lại từ thư mục gốc bằng `python -m pytest -q tests/integration`.
Các phép thử tự động chỉ dùng dữ liệu cục bộ, không gửi lệnh lên VPS.
