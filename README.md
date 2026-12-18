# OpenGuard Kids

OpenGuard Kids là đồ án môn Mạng máy tính giúp phụ huynh và trẻ em cùng quản lý thời gian sử dụng máy tính Windows. Phụ huynh đặt lịch, theo dõi hoạt động và xử lý yêu cầu từ con qua trình duyệt. Trẻ có thể xem thời gian còn lại, biết những dữ liệu nào được ghi nhận, xin thêm giờ hoặc báo chặn nhầm.

## Hệ thống hoạt động như thế nào?

| Thành phần | Vai trò |
| --- | --- |
| [Dashboard](dashboard/) | Quản lý hồ sơ và thiết bị, đặt giới hạn theo ngày và lịch tuần, xem báo cáo, xuất PDF/CSV và xem nhật ký thay đổi. |
| [Server](server/) | Cung cấp API bằng FastAPI, lưu dữ liệu trong SQLite ở chế độ WAL và chuyển lệnh thời gian thực qua WebSocket. |
| [Agent Windows](agent/) | Nhận chính sách, theo dõi thời lượng sử dụng, áp dụng giới hạn ứng dụng và lọc trang web qua DNS trên máy của trẻ. |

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

Khởi động Server để thử nghiệm trên chính máy này. Các biến dưới đây chỉ có hiệu lực trong cửa sổ PowerShell hiện tại. Khóa ngẫu nhiên mới sẽ làm các phiên đăng nhập cũ hết hiệu lực.

```powershell
$env:OGK_HOST = "127.0.0.1"
$env:OGK_PORT = "8000"
$env:OGK_COOKIE_SECURE = "false"
$env:OGK_SECRET_KEY = .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"
.\.venv\Scripts\python.exe -m server.app.main
```

Giữ cửa sổ này mở. Server phục vụ luôn giao diện web và tự khởi tạo cơ sở dữ liệu tại `server/data/openguard.db` theo cấu hình mặc định.

1. Mở [trang kiểm tra hệ thống](http://127.0.0.1:8000/health). Khi Server sẵn sàng, trường `status` trả về `healthy`.
2. Vào [trang đăng nhập](http://127.0.0.1:8000/dashboard/login), chọn **Đăng ký mới**, tạo tài khoản phụ huynh rồi đăng nhập.
3. Tạo hồ sơ đầu tiên cho con. Vào **Lịch tuần** để đặt giới hạn theo ngày và các khung giờ 30 phút, sau đó chọn **Lưu thay đổi**.
4. Mở [Tổng quan](http://127.0.0.1:8000/dashboard) để xem thống kê hoặc [Swagger UI](http://127.0.0.1:8000/docs) để xem API.

Nhấn `Ctrl+C` để dừng Server. Trên Linux hoặc macOS, dùng `python3 -m venv .venv`, thay đường dẫn Python bằng `.venv/bin/python` và đặt biến môi trường bằng `export`.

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

Kiểm tra dịch vụ ở trạng thái `RUNNING` và thiết bị xuất hiện trong **Cài đặt → Thiết bị đã ghép**. Nếu PIN hết hạn, tạo mã mới cho cùng hồ sơ và thực hiện lại bước ghép.

## 3. Triển khai Server trên VPS bằng Docker Compose

Phương án này dùng [Docker Compose](docker-compose.yml) và [Caddy](deploy/caddy/Caddyfile) để phục vụ Dashboard, API và WebSocket qua HTTPS/WSS. Chỉ cần cài Agent trên máy Windows của trẻ.

1. Cài Docker và Docker Compose trên VPS. Trỏ tên miền về IP của VPS và cho phép kết nối TCP đến cổng 80 và 443.
2. Từ thư mục gốc của dự án trên VPS, tạo `.env` nếu chưa có và sinh khóa bí mật.

   ```bash
   cp -n .env.example .env
   python3 -c "import secrets; print(secrets.token_hex(32))"
   ```

3. Chỉnh các biến sau trong `.env`. Thay tên miền mẫu bằng tên miền thật và lưu khóa vừa sinh vào `OGK_SECRET_KEY`. Server sẽ từ chối khóa giữ chỗ bắt đầu bằng `CHANGE_ME_`. Giữ khóa ổn định giữa các lần khởi động và không đưa `.env` lên Git.

   | Biến | Giá trị |
   | --- | --- |
   | `OGK_DOMAIN` | `ogk.example.com` |
   | `OGK_CORS_ORIGINS` | `https://ogk.example.com` |
   | `OGK_SECRET_KEY` | Khóa ngẫu nhiên vừa tạo |
   | `OGK_COOKIE_SECURE` | `true` |

4. Khởi động và kiểm tra dịch vụ.

   ```bash
   docker compose up -d --build
   docker compose ps
   curl -fsS https://ogk.example.com/health
   ```

Mở `https://ogk.example.com/dashboard` với tên miền đã cấu hình. Khi cần chẩn đoán, chạy `docker compose logs --tail=100 openguard-server caddy`. Dữ liệu SQLite được lưu trong `server/data/` trên VPS.

Các phương án triển khai khác có sẵn [mẫu dịch vụ systemd](deploy/systemd/openguard-server.service), [cấu hình Nginx](deploy/nginx/openguard.conf) và [công cụ tạo chứng chỉ cho môi trường thử nghiệm](server/app/core/tls.py).

## Tài liệu đồ án

- [Đặc tả API và giao tiếp thời gian thực](docs/API_SPECS.md)
- [Sơ đồ cơ sở dữ liệu](docs/ERD.md)
- [Quyền riêng tư](docs/PRIVACY.md) và [mô hình mối đe dọa](docs/THREATMODEL.md)
- [Báo cáo kỹ thuật mạng](docs/BaoCaoKyThuatMang.pdf)
