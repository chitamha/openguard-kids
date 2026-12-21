# OpenGuard Kids

OpenGuard Kids là đồ án môn Mạng máy tính giúp phụ huynh và trẻ em cùng quản lý thời gian sử dụng máy tính Windows. Phụ huynh đặt lịch, theo dõi hoạt động và xử lý yêu cầu từ con qua trình duyệt. Trẻ có thể xem thời gian còn lại, biết những dữ liệu nào được ghi nhận, xin thêm giờ hoặc báo chặn nhầm.

## Hệ thống hoạt động như thế nào?

| Thành phần           | Vai trò                                                                                                                                  |
| ---------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| [Dashboard](dashboard/) | Quản lý hồ sơ và thiết bị, đặt giới hạn theo ngày và lịch tuần, xem báo cáo, xuất PDF/CSV và xem nhật ký thay đổi. |
| [Server](server/)       | Cung cấp API bằng FastAPI, lưu dữ liệu trong SQLite ở chế độ WAL và chuyển lệnh thời gian thực qua WebSocket.               |
| [Agent Windows](agent/) | Nhận chính sách, theo dõi thời lượng sử dụng, áp dụng giới hạn ứng dụng và lọc trang web qua DNS trên máy của trẻ.   |

**Để xem thử giao diện**, chỉ cần chạy Server và Dashboard theo mục 1. Để có dữ liệu hoạt động và điều khiển máy thật, tiếp tục với mục 2.

## 1. Chạy Server và Dashboard trên máy cá nhân

Cần Git và Python 3.11 trở lên. Các lệnh dưới đây dùng PowerShell trên Windows. Nếu đã có mã nguồn, mở PowerShell tại thư mục chứa `README.md` này và bỏ qua bước tải mã nguồn.

```powershell
git clone https://github.com/chitamha/openguard-kids.git
cd openguard-kids
```

Tạo môi trường Python riêng và cài thư viện cho Server.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r server/requirements.txt
```

Khởi động Server để thử nghiệm trên chính máy này. Khi cài mới, tạo khóa **một lần** trong tệp `.env` ở thư mục gốc. Với cơ sở dữ liệu đã có, giữ đúng khóa đã ký chính sách. Đổi khóa khi khởi động lại sẽ khiến SafeSearch và các trang chính sách báo lỗi chữ ký. Biến môi trường trong PowerShell được ưu tiên hơn `.env`.

```powershell
$env:OGK_HOST = "127.0.0.1"
$env:OGK_PORT = "8000"
$env:OGK_COOKIE_SECURE = "false"
if (-not (Test-Path .env) -and -not $env:OGK_SECRET_KEY) {
    if ((Test-Path server/data/openguard.db) -or $env:OGK_DB_PATH) {
        throw "Hãy khôi phục OGK_SECRET_KEY gốc trước khi mở dữ liệu có sẵn."
    }
    .\.venv\Scripts\python.exe -c "import secrets; open('.env','x').write('OGK_SECRET_KEY='+secrets.token_hex(32)+'\n')"
}
.\.venv\Scripts\python.exe -m server.app.main
```

Giữ cửa sổ này mở. Server phục vụ luôn giao diện web và tự khởi tạo cơ sở dữ liệu tại `server/data/openguard.db` theo cấu hình mặc định.

1. Mở [trang kiểm tra hệ thống](http://127.0.0.1:8000/health). Khi Server sẵn sàng, trường `status` trả về `healthy`.
2. Vào [trang đăng nhập](http://127.0.0.1:8000/dashboard/login), chọn **Đăng ký mới**, tạo tài khoản phụ huynh rồi đăng nhập.
3. Tạo hồ sơ đầu tiên cho con. Vào **Lịch tuần** để đặt giới hạn theo ngày và các khung giờ 30 phút, sau đó chọn **Lưu thay đổi**.
4. Mở [Tổng quan](http://127.0.0.1:8000/dashboard) để xem thống kê hoặc [Swagger UI](http://127.0.0.1:8000/docs) để xem API.

Nhấn `Ctrl+C` để dừng Server. Trên Linux hoặc macOS, dùng `python3 -m venv .venv`, thay đường dẫn Python bằng `.venv/bin/python` và đặt biến môi trường bằng `export`.

### Dữ liệu demo cho 7 trang Dashboard

Sau khi đặt các biến môi trường ở mục 1, chạy lệnh sau từ thư mục gốc trong cùng cửa sổ PowerShell trước khi khởi động Server. Dùng cùng `OGK_SECRET_KEY` và `OGK_DB_PATH` cho cả hai lệnh để Server xác minh được chữ ký chính sách.

```powershell
python -m server.app.seeds.seed_data
```

Lưu hai mật khẩu ngẫu nhiên được in ở lần chạy đầu. Đăng nhập bằng `parent.demo@example.com` để xem báo cáo, quản lý luật và duyệt yêu cầu. Dùng `child.demo@example.com` để xem giao diện của Minh An. Lệnh tạo một thiết bị mẫu, lịch tuần, luật tên miền, hoạt động 7 ngày, yêu cầu và nhật ký. Chạy lại sẽ bổ sung ngày còn thiếu và giữ mật khẩu cũ.

## 2. Ghép máy Windows của trẻ

Chỉ thực hiện trên máy được phép quản lý. Trình cài đặt tạo dịch vụ Windows tự khởi động với quyền hệ thống. Agent có thể thay đổi cấu hình DNS và áp dụng giới hạn sử dụng máy.

1. Trên máy của trẻ, chuẩn bị mã nguồn và môi trường `.venv` như mục 1. Mở PowerShell bằng **Run as administrator** tại thư mục gốc của dự án.
2. Cài thư viện Agent và đặt địa chỉ Server. Dùng địa chỉ dưới đây khi chạy thử Agent và Server trên cùng một máy. Nếu dùng hai máy, thay bằng địa chỉ HTTPS mà máy của trẻ truy cập được, ví dụ `https://ogk.example.com` sau khi triển khai mục 3.

   ```powershell
   .\.venv\Scripts\python.exe -m pip install -r agent/requirements.txt
   $serverUrl = "http://127.0.0.1:8000"
   ```
3. Trên Dashboard, vào **Cài đặt**, chọn đúng hồ sơ trẻ, nhập tên thiết bị và chọn **Tạo mã PIN**. Mã gồm 8 chữ số và mặc định có hiệu lực 10 phút.
4. Nhập PIN trên máy của trẻ.

   ```powershell
   $pin = Read-Host "Nhap PIN tu Dashboard"
   .\.venv\Scripts\python.exe -m agent.service --server-url $serverUrl --pair $pin
   ```
5. Khi kết quả trả về có `status` là `paired`, cài và kiểm tra dịch vụ.

   ```powershell
   .\agent\installer\install_service.bat $serverUrl
   sc.exe query OpenGuardKidsAgent
   ```

Trình cài đặt đăng ký Tray tự chạy khi đăng nhập và yêu cầu mở Tray ngay trong phiên hiện tại. Kiểm tra biểu tượng trước khi thử lọc mạng. Service chỉ chuyển DNS sang proxy khi Tray đã hiển thị và proxy đã sẵn sàng. Nếu không thể mở Tray, hãy khởi động lại Windows và đăng nhập bằng tài khoản của trẻ. Khi Service dừng, các card đang dùng DNS loopback được trả về DNS tự động. Nếu dùng DNS tĩnh, hãy lưu lại cấu hình trước khi cài.

Kiểm tra dịch vụ ở trạng thái `RUNNING` và thiết bị xuất hiện trong **Cài đặt → Thiết bị đã ghép**. Nếu PIN hết hạn, tạo mã mới cho cùng hồ sơ và thực hiện lại bước ghép.

### Mở nhanh Agent trên Windows sau khi cài đặt

Mở **OpenGuard Kids** trên Desktop hoặc chạy `OpenGuard Kids.exe` trong thư mục gốc dự án. Nếu Windows hỏi quyền khởi động dịch vụ, chọn **Yes**. Trình mở dùng lại dịch vụ và biểu tượng khay hệ thống nếu chúng đang chạy. Agent áp dụng các chính sách đã lưu, kể cả khi ngoại tuyến.

File EXE cần thư mục `.venv`, mã nguồn Agent và dịch vụ Windows đã cài trên máy. Giữ file tại thư mục gốc và dùng lối tắt trên Desktop. Để tạo lại EXE và lối tắt trên máy phát triển Windows 64-bit, chạy `.\agent\installer\build_launcher.ps1` sau bước cài dịch vụ. Trình mở không khởi động Server.

## 3. Triển khai Server trên VPS bằng Docker Compose

Phương án này dùng [Docker Compose](docker-compose.yml) và [Caddy](deploy/caddy/Caddyfile) để phục vụ Dashboard, API và WebSocket qua HTTPS/WSS. Chỉ cần cài Agent trên máy Windows của trẻ.

1. Cài Docker và Docker Compose trên VPS. Trỏ tên miền về IP của VPS và cho phép kết nối TCP đến cổng 80 và 443.
2. Từ thư mục gốc của dự án trên VPS, tạo `.env` nếu chưa có và sinh khóa bí mật.

   ```bash
   cp -n .env.example .env
   python3 -c "import secrets; print(secrets.token_hex(32))"
   ```
3. Chỉnh các biến sau trong `.env`. Thay tên miền mẫu bằng tên miền thật và lưu khóa vừa sinh vào `OGK_SECRET_KEY`. Server sẽ từ chối khóa giữ chỗ bắt đầu bằng `CHANGE_ME_`. Giữ khóa ổn định giữa các lần khởi động và không đưa `.env` lên Git.

   | Biến                 | Giá trị                    |
   | --------------------- | ---------------------------- |
   | `OGK_DOMAIN`        | `ogk.example.com`          |
   | `OGK_CORS_ORIGINS`  | `https://ogk.example.com`  |
   | `OGK_SECRET_KEY`    | Khóa ngẫu nhiên vừa tạo |
   | `OGK_COOKIE_SECURE` | `true`                     |
4. Khởi động và kiểm tra dịch vụ.

   ```bash
   docker compose up -d --build
   docker compose ps
   curl -fsS https://ogk.example.com/health
   ```

Mở `https://ogk.example.com/dashboard` với tên miền đã cấu hình. Khi cần chẩn đoán, chạy `docker compose logs --tail=100 openguard-server caddy`. Dữ liệu SQLite được lưu trong `server/data/` trên VPS.

Các phương án triển khai khác có sẵn [mẫu dịch vụ systemd](deploy/systemd/openguard-server.service), [cấu hình Nginx](deploy/nginx/openguard.conf) và [công cụ tạo chứng chỉ cho môi trường thử nghiệm](server/app/core/tls.py).

## Cấu trúc thư mục

| Thư mục                                   | Nội dung                                                                                                 |
| ------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| [agent/](agent/)                             | Dịch vụ Windows, Tray, IPC, mạng, đồng bộ và bộ cài                                              |
| [server/app/](server/app/)                   | API, cấu hình, cơ sở dữ liệu, mô hình, schema và dữ liệu mẫu trong `seeds/`                 |
| [dashboard/templates/](dashboard/templates/) | Các trang HTML, khung trang trong `layouts/` và thành phần nhúng trong `partials/`               |
| [dashboard/static/](dashboard/static/)       | CSS và JavaScript của Dashboard                                                                         |
| [tests/](tests/)                             | Kiểm thử đơn vị, tích hợp và thử nghiệm nguyên mẫu                                            |
| [scripts/](scripts/) và [demo/](demo/)       | Công cụ đo, tạo PDF và các tệp kết quả đo                                                       |
| [deploy/](deploy/)                           | Cấu hình Caddy, Nginx và systemd                                                                       |
| [docs/](docs/)                               | Tài liệu chính thức, [thực nghiệm M1–M6](docs/experiments/) và [bản thảo bàn giao](docs/drafts/) |

Các công cụ pytest, coverage, mypy và Ruff ghi dữ liệu tạm vào `.cache/`. Server lưu dữ liệu SQLite mặc định trong `server/data/`.

## Tài liệu đồ án

- [Đặc tả API và giao tiếp thời gian thực](docs/API_SPECS.md)
- [Sơ đồ cơ sở dữ liệu](docs/ERD.md)
- [Quyền riêng tư](docs/PRIVACY.md) và [mô hình mối đe dọa](docs/THREATMODEL.md)
- [Báo cáo kỹ thuật mạng](docs/BaoCaoKyThuatMang.pdf)
