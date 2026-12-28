# OpenGuard Kids

Ứng dụng quản lý thời gian sử dụng máy tính Windows dành cho gia đình. Phụ huynh đặt quy tắc trên Dashboard, còn trẻ có thể xem thời gian đã dùng, lý do bị chặn và phản hồi ngay trên máy của mình.

[Web Dashboard](https://openguard-kids.duckdns.org/dashboard/login) · [Tải bộ cài Windows](https://github.com/chitamha/openguard-kids/releases/latest/download/OpenGuardKids-Setup.exe) · [Hướng dẫn triển khai](deploy/README.md)

## Tính năng

- **Quản lý thời gian.** Phụ huynh đặt hạn mức riêng cho ngày thường và cuối tuần, lập lịch theo từng khung 30 phút. Agent cảnh báo trước khi khóa máy.
- **Lọc ứng dụng và trang web.** Phụ huynh thiết lập luật ứng dụng, chặn tên miền qua DNS proxy cục bộ và bật SafeSearch.
- **Điều khiển từ xa.** Phụ huynh có thể khóa máy, cho phép dùng tiếp hoặc cộng giờ từ Dashboard. Khi mất mạng, Agent tiếp tục áp dụng chính sách đã lưu.
- **Báo cáo và phản hồi.** Phụ huynh xem thời lượng sử dụng và duyệt yêu cầu. Trẻ dùng **Góc của bé** để xem hoạt động, xin thêm giờ hoặc báo chặn nhầm.

## Demo

Dashboard phụ huynh với dữ liệu mẫu.

[![Dashboard phụ huynh với biểu đồ thời lượng và yêu cầu chờ duyệt](docs/screenshots/dashboard-overview.png)](docs/screenshots/dashboard-overview.png)

<details>
<summary>Xem ảnh Lịch tuần và Góc của bé</summary>

### Lịch tuần

![Giới hạn ngày thường, cuối tuần và lịch theo từng khung 30 phút](docs/screenshots/dashboard-schedule.png)

### Góc của bé

![Thời gian còn lại, ứng dụng đã dùng và lượt chặn trong Góc của bé](docs/screenshots/dashboard-child.png)

</details>

## Cài đặt

Máy cài Agent cần **Windows 10/11 x64**, **.NET Framework 4.8** và quyền quản trị để cài đặt.

### Dùng VPS có sẵn

1. Mở [Dashboard trên VPS](https://openguard-kids.duckdns.org/dashboard/login) và đăng ký tài khoản phụ huynh.
2. Tải [OpenGuardKids-Setup.exe](https://github.com/chitamha/openguard-kids/releases/latest/download/OpenGuardKids-Setup.exe) về máy Windows cần quản lý. Bộ cài điền sẵn địa chỉ `https://openguard-kids.duckdns.org`.
3. [Tạo PIN và ghép thiết bị](#pair).

### Chạy local từ mã nguồn

1. Khởi động Server và mở Dashboard tại `http://127.0.0.1:8000/dashboard/login`. Có thể nạp dữ liệu mẫu để xem Dashboard trước khi cài Agent.
2. Để ghép Agent trên cùng máy, bật HTTPS local và tạo bộ cài kèm CA của môi trường thử theo [hướng dẫn chạy local](deploy/README.md#https-local).
3. Chạy `dist\local\OpenGuardKids-Setup.exe` và nhập `https://127.0.0.1:8443` làm địa chỉ máy chủ khi ghép.

Nếu muốn dùng Server riêng cho nhiều máy, xem [triển khai VPS bằng Docker Compose và Caddy](deploy/README.md#vps).

<a id="pair"></a>

## Sử dụng

### Ghép thiết bị bằng PIN

1. Tạo hồ sơ cho con trên Dashboard. Vào **Cài đặt**, chọn hồ sơ, nhập tên máy và bấm **Tạo mã PIN**.
2. Mở bộ cài trên máy Windows cần quản lý. Điền địa chỉ Server, nhập PIN, xác nhận quyền quản lý và chọn **Cài đặt và ghép nối**.
3. Mở OpenGuard Kids. Thiết bị đã ghép sẽ hiện trong **Cài đặt → Thiết bị đã ghép** và Agent có biểu tượng khiên ở khay hệ thống.

PIN có 8 chữ số, dùng một lần và mặc định hết hạn sau 10 phút. Nếu ghép thất bại, kiểm tra địa chỉ máy chủ trong bộ cài và tạo PIN mới trên chính Server đó.

### Luồng sử dụng mẫu

Phụ huynh vào **Lịch tuần** để đặt hạn mức. Khi cần thêm thời gian làm bài, trẻ mở **Góc của bé** và gửi lời nhắn. Phụ huynh duyệt tại **Yêu cầu**, sau đó Server chuyển lệnh cộng giờ tới Agent và thời gian còn lại được cập nhật trên máy của trẻ.

### Cập nhật hoặc gỡ Agent

Trên Windows, mở **Settings → Apps → Installed apps → OpenGuard Kids Agent → Uninstall** và xác thực bằng tài khoản phụ huynh. Để cập nhật, chạy bộ cài mới sau khi gỡ và ghép lại bằng PIN mới. [Đóng gói bộ cài từ mã nguồn](deploy/README.md#build)

## Công nghệ và kiến trúc

| Thành phần | Công nghệ                         | Trách nhiệm                                                                                            |
| ------------ | ----------------------------------- | -------------------------------------------------------------------------------------------------------- |
| Dashboard    | Jinja2, HTML, CSS, JavaScript       | Cấu hình chính sách, xem báo cáo và xử lý yêu cầu của trẻ.                                  |
| Server       | Python, FastAPI, SQLAlchemy, SQLite | Xác thực, lưu chính sách và sự kiện, chuyển lệnh đến Agent.                                  |
| Agent        | Python, pywin32, psutil             | Chạy dưới dạng Windows Service, áp dụng giới hạn tại máy và hiển thị trạng thái qua Tray. |
| Triển khai  | Docker Compose, Caddy               | Chạy Server trên VPS và cung cấp HTTPS.                                                              |

Dashboard và Agent dùng HTTPS để trao đổi dữ liệu với Server. WebSocket chuyển lệnh cần thực thi ngay. DNS proxy trên máy Windows áp dụng luật tên miền tại thời điểm phân giải.

<a id="structure"></a>

## Cấu trúc dự án

```text
openguard-kids/
├── agent/        Windows Service, Tray, DNS proxy và bộ cài
├── dashboard/    Giao diện web phụ huynh và Góc của bé
├── server/app/   API, mô hình dữ liệu và dữ liệu mẫu
├── shared/       Quy tắc NT6 dùng chung cho Agent và Server
├── deploy/       Cấu hình triển khai và hướng dẫn chạy
│   └── docker/   Dockerfile và quy tắc loại trừ khi build
├── scripts/      Script hỗ trợ chạy local và đo hiệu năng
├── tests/        Kiểm thử đơn vị và tích hợp
├── demo/         Bản bắt gói Wireshark và dữ liệu đo
└── docs/         Tài liệu kỹ thuật, báo cáo và ảnh giao diện
```

## Kiểm thử

Từ thư mục gốc trên Windows, dùng các lệnh sau khi đã cài thư viện của Server và Agent trong `.venv`. Bộ kiểm thử JavaScript dùng Node.js. [Hướng dẫn chuẩn bị môi trường](deploy/README.md#https-local)

```powershell
.\.venv\Scripts\python.exe -m pytest -q
node --test tests/unit/dashboard_session.test.cjs tests/unit/dashboard_assistance.test.cjs
```

## Tài liệu

- [Triển khai và đóng gói Agent](deploy/README.md) · [Checklist nghiệm thu trên Windows](docs/WINDOWS_ACCEPTANCE.md)
- [Đặc tả API](docs/API_SPECS.md) · [Sơ đồ dữ liệu](docs/ERD.md)
- [Quyền riêng tư](docs/PRIVACY.md) · [Mô hình đe dọa](docs/THREATMODEL.md)
- [Báo cáo kỹ thuật mạng](docs/BaoCaoKyThuatMang.pdf) · [Bản bắt gói và kết quả đo hiệu năng](demo/)

## Nhóm phát triển

Đồ án môn **Mạng máy tính (CSC10008)**, lớp **25TNT1**, Nhóm 5, Trường Đại học Khoa học Tự nhiên, ĐHQG-HCM. Giảng viên hướng dẫn **Đỗ Hoàng Cường** và **Huỳnh Thụy Bảo Trân**.

| Thành viên           | MSSV         | Phụ trách                        |
| ---------------------- | ------------ | ---------------------------------- |
| Hà Chí Tâm          | `25122039` | Server, bảo mật và WebSocket    |
| Ngô Phạm Hồng Thức | `25122044` | Windows Agent và hệ điều hành |
| Huỳnh Văn Phú       | `25122036` | Mạng, DNS proxy cục bộ và TLS  |
