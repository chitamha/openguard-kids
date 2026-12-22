<div align="center">

---

**OpenGuard Kids** là nền tảng đồng hành cùng gia đình trong việc sử dụng máy tính Windows an toàn và lành mạnh. Thay vì kiểm soát một chiều, hệ thống hướng đến sự **minh bạch hai chiều**: phụ huynh chủ động thiết lập lịch học – giải trí, giới hạn ứng dụng và lọc trang web; còn trẻ luôn theo dõi được thời gian còn lại, hiểu rõ dữ liệu nào được ghi nhận và có thể gửi yêu cầu xin thêm giờ hoặc báo chặn nhầm ngay trên thiết bị.

## Thông tin đồ án

| Thông tin                          | Chi tiết                                           |
| ----------------------------------- | --------------------------------------------------- |
| **Trường**                  | Trường Đại học Khoa học Tự nhiên, ĐHQG-HCM |
| **Môn học**                 | Mạng máy tính (`CSC10008`)                     |
| **Lớp**                      | `25TNT1`                                          |
| **Nhóm**                     | Nhóm 5                                             |
| **Giảng viên hướng dẫn** | Đỗ Hoàng Cường · Huỳnh Thụy Bảo Trân      |

**Thành viên thực hiện**

| STT |     MSSV     | Họ và tên           | Vai trò chính                         |
| :-: | :----------: | ---------------------- | --------------------------------------- |
|  1  | `25122039` | Hà Chí Tâm          | Backend Server, Bảo mật & WebSocket   |
|  2  | `25122044` | Ngô Phạm Hồng Thức | Windows Client Agent & Hệ điều hành |
|  3  | `25122036` | Huỳnh Văn Phú       | Mạng, Local DNS Proxy & TLS            |

---

## Hệ thống hoạt động như thế nào?

| Thành phần           | Vai trò                                                                                                                                           |
| ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| [Dashboard](dashboard/) | Giao diện web để phụ huynh quản lý thiết bị, xem báo cáo và duyệt yêu cầu. Trẻ có giao diện riêng trong **Góc của bé**. |
| [Server](server/app/)   | Dùng FastAPI để xử lý yêu cầu, lưu dữ liệu trong SQLite và chuyển lệnh đến Agent qua WebSocket.                                     |
| [Agent](agent/)         | Chạy trên máy Windows của trẻ, áp dụng lịch sử dụng, kiểm soát ứng dụng và lọc tên miền qua DNS.                                 |

Ví dụ, khi trẻ chọn **Xin thêm giờ** để hoàn thành bài tập, Agent gửi yêu cầu đến Server. Phụ huynh xem lý do và duyệt trên Dashboard. Server chuyển lệnh cộng giờ đến máy đã ghép để Agent cập nhật thời gian còn lại.

Về mạng máy tính, đồ án tập trung vào giao tiếp qua **HTTP/HTTPS**, truyền lệnh thời gian thực qua **WebSocket** và xử lý truy vấn **DNS**. Thư mục [demo/](demo/) có bản bắt gói Wireshark và kết quả đo độ trễ DNS, WebSocket cùng mức sử dụng CPU và RAM của Agent.

## 1. Chọn nơi chạy OpenGuard Kids

| Cách dùng                                            | Đăng nhập trên trình duyệt                                         | Địa chỉ máy chủ nhập vào Agent  |
| ------------------------------------------------------ | ------------------------------------------------------------------------ | -------------------------------------- |
| **VPS** · Dùng trên các máy khác nhau      | [Dashboard trên VPS](https://openguard-kids.duckdns.org/dashboard/login) | `https://openguard-kids.duckdns.org` |
| **Local** · Chạy thử trên cùng máy Windows | [Dashboard local](http://127.0.0.1:8000/dashboard/login)                  | `https://127.0.0.1:8443`             |

- **VPS** — Mở Dashboard và tải bộ cài [OpenGuardKids-Setup.exe](https://github.com/chitamha/openguard-kids/releases/latest/download/OpenGuardKids-Setup.exe) trên [GitHub Releases](https://github.com/chitamha/openguard-kids/releases/latest). Địa chỉ VPS đã được điền sẵn.
- **Local** — [Khởi động Server, bật HTTPS và tạo bộ cài local](deploy/README.md#https-local) trước khi tạo PIN. Dùng `dist\local\OpenGuardKids-Setup.exe`.

<a id="pair"></a>

## 2. Tạo PIN và ghép Agent

Máy của trẻ cần Windows 10/11 x64, .NET Framework 4.8 và quyền quản trị. Agent tự chạy cùng Windows, có thể đổi DNS và khóa màn hình theo lịch.

1. **Trên Dashboard**, đăng nhập tài khoản phụ huynh. Nếu dùng lần đầu, chọn **Đăng ký mới** rồi tạo hồ sơ cho con.
2. Vào **Cài đặt**, chọn hồ sơ trẻ, nhập tên thiết bị và chọn **Tạo mã PIN**. Mã gồm 8 chữ số, mặc định có hiệu lực 10 phút.
3. **Trên máy của trẻ**, mở `OpenGuardKids-Setup.exe` vừa tải (hoặc bộ cài local tương ứng). Kiểm tra **Địa chỉ máy chủ** theo bảng trên, nhập PIN, xác nhận quyền quản lý rồi chọn **Cài đặt và ghép nối**.
4. Chọn **Mở OpenGuard Kids**. Kiểm tra biểu tượng khiên ở khay hệ thống và tên máy trong **Cài đặt → Thiết bị đã ghép** trên Dashboard.

> **Nếu ghép nối thất bại**, kiểm tra địa chỉ Agent không có phần `/dashboard/login`. PIN chỉ dùng được trên Server đã tạo mã. Nếu đổi giữa VPS và local, khởi động lại Server hoặc để mã hết hạn, hãy tạo PIN mới.

## 3. Sử dụng sau khi ghép

- **Phụ huynh** đặt giới hạn trong **Lịch tuần**, xem báo cáo và duyệt yêu cầu trên Dashboard.
- **Trẻ** mở biểu tượng khiên, chọn **Ứng dụng này ghi nhận gì về em?** để xem thời gian còn lại hoặc **Xem báo cáo nhật ký của em** để mở Góc của bé.

**Gỡ bản EXE** qua **Settings → Apps → Installed apps → OpenGuard Kids Agent → Uninstall**. Xác thực phụ huynh rồi đóng trình gỡ. Có thể cài lại ngay nếu chỉ còn trình gỡ chờ Windows xóa. Nếu tệp bị khóa, khởi động lại máy.

<a id="structure"></a>

## Cấu trúc thư mục

```text
openguard-kids/
├── agent/              Dịch vụ Windows và giao diện trên máy của trẻ
│   ├── comm/           Kết nối và đồng bộ với Server
│   ├── enforcers/      Áp dụng giới hạn sử dụng
│   ├── network/        Xử lý truy vấn và lọc DNS
│   ├── ui/             Menu khay hệ thống và hộp thoại
│   └── installer/      Tạo bộ cài, cài đặt và gỡ Agent
├── server/app/         API, cấu hình, mô hình dữ liệu và dữ liệu mẫu
├── dashboard/
│   ├── templates/      Các trang HTML
│   └── static/         CSS, JavaScript và phông chữ
├── deploy/             Cấu hình Caddy, Nginx và systemd
├── scripts/            Chạy HTTPS cục bộ, đo hiệu năng và tạo báo cáo
├── tests/              Kiểm thử đơn vị và tích hợp
├── demo/               Bản bắt gói mạng và kết quả đo
├── docs/               Tài liệu kỹ thuật và báo cáo đồ án
└── docker-compose.yml  Khởi chạy Server và Caddy trên VPS
```

Bộ cài Windows chuẩn (`OpenGuardKids-Setup.exe`) được phát hành sẵn trên [GitHub Releases](https://github.com/chitamha/openguard-kids/releases/latest) thay vì lưu thư mục `dist/` trong mã nguồn. Nếu sửa mã nguồn Agent và cần đóng gói bản phát hành mới, xem [hướng dẫn đóng gói](deploy/README.md#build).

## Tài liệu đồ án

- [Triển khai](deploy/README.md) · [Đặc tả API](docs/API_SPECS.md) · [Sơ đồ dữ liệu](docs/ERD.md)
- [Quyền riêng tư](docs/PRIVACY.md) · [Mô hình đe dọa](docs/THREATMODEL.md) · [Báo cáo kỹ thuật mạng](docs/BaoCaoKyThuatMang.pdf)
