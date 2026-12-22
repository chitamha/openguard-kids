# Checklist nghiệm thu OpenGuard Kids trên Windows

Dùng máy hoặc VM Windows 10/11 x64 sạch với hai tài khoản Windows, một quản trị viên để cài và một Standard User mô phỏng tài khoản trẻ. Dùng hồ sơ và dữ liệu giả lập. Ghi phiên bản Windows, commit, mã băm bộ cài, URL môi trường lab, thời điểm và tệp bằng chứng của từng ca.

## Các ca bắt buộc

| Đã đạt | Mục | Thao tác và kết quả cần ghi |
| --- | --- | --- |
| [ ] | Cài đặt và ghép đôi | Cài đúng bộ EXE được build từ commit nghiệm thu theo README trong tối đa 15 phút. Tạo PIN, ghép từ hai máy, kiểm tra PIN dùng một lần, khởi động lại và xác nhận Service + Tray tự chạy trong tài khoản Standard User. Kiểm tra lại trên cả Windows 10 và 11 nếu tuyên bố hỗ trợ cả hai. |
| [ ] | NT1, NT3, NT4, NT5 | Ghi thông báo lúc khởi động và biểu tượng Tray. Gửi “Xin thêm giờ” và “Báo chặn nhầm” qua Tray và Góc của bé, xác nhận phụ huynh nhận đúng một yêu cầu mỗi lần và trẻ nhận phản hồi một lần. Chặn app và web rồi ghi lý do và người đặt luật. Mở báo cáo ngày/tuần và nhật ký thay đổi luật từ tài khoản trẻ. Kiểm tra Service tự dừng nếu Tray không thể hiển thị. |
| [ ] | NT6 · DNS | Tại máy trẻ, dùng `nslookup` và trình duyệt thử `111.vn` và một cổng trường được bảo vệ như `hcmus.edu.vn`. Xác nhận luật chặn/quota/giờ giới nghiêm không biến các miền này hoặc tên miền con thành sinkhole khi phiên đang truy cập mạng. Kiểm tra API từ chối tạo luật chặn hoặc xóa miễn trừ. Ghi kết quả DNS, không lưu lịch sử duyệt thật. |
| [ ] | NT6 · Màn hình khóa | Xác nhận Windows vẫn hiển thị màn hình đăng nhập và các chức năng khẩn cấp vốn có trên thiết bị, cả khi khóa theo lịch lẫn khóa ngay. Nếu thiết bị có chức năng gọi khẩn cấp được cấu hình, kiểm tra khả năng tiếp cận bằng quy trình thử của thiết bị. Không gọi số khẩn cấp thật. Ghi rõ nếu phần cứng hoặc phiên bản Windows không có chức năng này. |
| [ ] | F1 · Lịch, quota và sai số | Đặt quota 3 phút, ghi thời điểm hết quota và thời điểm khóa sau ân hạn 60 giây. Ghi ba cảnh báo 10/5/1 phút với quota đủ dài. Đo khóa ở ranh giới lịch 30 phút trong ≤5 giây. Đo 1 giờ với đồng hồ tham chiếu và xác nhận sai số ≤30 giây, có ca màn hình khóa và ca nhàn rỗi trên 5 phút. Lùi đồng hồ 3 giờ trong VM, xác nhận quota không tăng và có bản ghi kiểm toán. |
| [ ] | F2 · Kiểm soát ứng dụng và DNS | Kiểm tra tên và SHA-256 trên một bản sao `notepad.exe` trong thư mục thử nghiệm khi đổi tên. Ghi cửa sổ giải thích. Đo bộ 50 miền an toàn và 20 miền giáo dục trên Agent đã cài, yêu cầu ≥95% chặn và 0/20 dương tính giả. Chụp kết quả SafeSearch bằng `nslookup` và tải trang tìm kiếm trong trình duyệt. |
| [ ] | F3 · Báo cáo và xóa | So cùng ngày/múi giờ trên trang phụ huynh và trẻ. Kiểm tra tổng thời lượng, Top 10 và lượt chặn. Xác nhận batch không lưu URL đầy đủ, tiêu đề cửa sổ hay SHA-256 vào nhật ký hoạt động. Xóa lịch sử hoạt động và xóa toàn bộ hồ sơ theo hai ca riêng. Thử mỗi ca khi Agent online và offline. Sau khi nối lại, xác nhận dữ liệu cũ không xuất hiện trở lại, và ca xóa hồ sơ hủy ghép thiết bị. Dùng dữ liệu giả lập quá 90 ngày để kiểm tra tác vụ dọn. |
| [ ] | F4 · Đồng bộ và lệnh khẩn | Đo từ bấm lưu policy đến lúc Agent áp dụng trong ≤60 giây, kể cả ca chỉ còn heartbeat. Đo khóa ngay, gỡ khóa của Agent và cộng giờ trong ≤5 giây. Xác nhận bằng thay đổi trên máy trẻ. Mở khóa của Agent vẫn để Windows xác thực người dùng. Kiểm tra khi có hai thiết bị cùng hồ sơ. |
| [ ] | F5 · Phiên, TLS và quyền trên máy | Xác nhận cookie trên HTTPS, đăng xuất thu hồi phiên, hồ sơ trẻ chỉ đọc đúng dữ liệu của mình và ghép thiết bị bằng cấu hình TLS của bộ EXE. Kiểm tra Agent từ chối máy chủ thử có chứng chỉ không tin cậy hoặc pin sai. Dùng Standard User xác nhận không ghi được dữ liệu cấu hình Agent trong ProgramData. |
| [ ] | Lịch tuần · Điều hướng | Từ vị trí đang cuộn, chọn Lịch tuần qua menu và mở trực tiếp `/dashboard#schedule-section`. Thử cả trình duyệt desktop và điện thoại, tải lại và dùng Back/Forward. Xác nhận header, tiêu đề và Bạn Mây hiển thị trọn vẹn. Chạy cả hướng dẫn của Mây đến bước ma trận lịch. |

## Bằng chứng kỹ thuật và mục điểm cộng

- [ ] **M1.** Bắt truy vấn/phản hồi DNS thật qua Npcap Loopback cho ca chặn, `111.vn`, SafeSearch và canary DoH. Đính kèm ảnh Wireshark vào báo cáo.
- [ ] **M3.** Ghi kết quả thực tế, phạm vi và biện pháp phòng thủ cho ít nhất 7 kịch bản trong VM. Với DoH và đổi DNS, kiểm tra Chrome sau cài đặt và ghi thời gian khôi phục cấu hình.
- [ ] **M4.** Lưu ≥30 mẫu cho mỗi phép đo. Đo CPU/RAM lúc rảnh và lúc tải, p50/p95 DNS có và không có Agent, và độ trễ lưu policy trên Dashboard đến khi áp dụng. Ghi riêng các phép đo lệnh WSS.
- [ ] **M5–M6.** Đo thời gian phục hồi ở cả ba ca mất mạng, dừng Server và dừng Agent. Kiểm tra bộ đệm sau kết nối lại, chống trùng sau khi mất xác nhận và hành vi khi chính sách offline quá hạn. Ghi kết quả đồng hồ khi lùi giờ và sau khởi động lại.
- [ ] **Gỡ cài đặt.** Dùng trình gỡ chính thức, xác minh mật khẩu phụ huynh hợp lệ, nhật ký gỡ và khôi phục DNS. Thử cài lại sau khi gỡ.

Hồ sơ nộp kèm ảnh kết quả kiểm thử, báo cáo chính, phụ lục mạng, khai báo sử dụng AI và video demo tiếng Việt 5–7 phút. Ghi các trạng thái chưa đo rõ trong báo cáo.
