# Triển khai OpenGuard Kids

**VPS đã chạy?** Mở [Dashboard trên VPS](https://openguard-kids.duckdns.org/dashboard/login), tải bộ cài [OpenGuardKids-Setup.exe](https://github.com/chitamha/openguard-kids/releases/latest/download/OpenGuardKids-Setup.exe) từ [GitHub Releases](https://github.com/chitamha/openguard-kids/releases/latest) rồi [tạo PIN và ghép Agent](../README.md#pair). Trong bộ cài chuẩn, giữ nguyên địa chỉ `https://openguard-kids.duckdns.org`.

Nếu tự triển khai máy chủ, chọn [VPS với Docker Compose](#vps) hoặc [local trên Windows](#https-local). Chạy các lệnh từ thư mục gốc dự án.

<a id="https-local"></a>
## Chạy local trên cùng máy Windows

Dùng Git và Python 3.13 x64 để chạy Server và tạo bộ cài Agent. Mở PowerShell và bỏ qua hai lệnh đầu nếu đã ở thư mục dự án.

```powershell
git clone https://github.com/chitamha/openguard-kids.git
cd openguard-kids
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r server/requirements.txt
```

Chạy khối lệnh sau để mở Server. Lần đầu, lệnh tạo khóa trong `.env` nếu cần. **Giữ khóa gốc khi dùng lại dữ liệu** để Server xác minh được các chính sách đã lưu.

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

Giữ PowerShell mở. Vào [Dashboard](http://127.0.0.1:8000/dashboard/login), chọn **Đăng ký mới**, tạo hồ sơ cho con rồi đặt giới hạn trong **Lịch tuần**. **Giữ Server chạy trong suốt quá trình ghép máy.**

<details>
<summary>Xem thử với dữ liệu mẫu</summary>

Dừng Server, chạy hai lệnh sau trong cùng cửa sổ rồi lưu hai mật khẩu được in ở lần đầu.

```powershell
.\.venv\Scripts\python.exe -m server.app.seeds.seed_data
.\.venv\Scripts\python.exe -m server.app.main
```

Dùng `parent.demo@example.com` để xem báo cáo 7 ngày hoặc `child.demo@example.com` để mở Góc của bé.

</details>

### Bật HTTPS cho Agent

1. Giữ Dashboard ở cổng 8000. Chuẩn bị `caddy.exe` trong `PATH` hoặc `.cache\local-caddy\`. Mở PowerShell thứ hai và chạy `.\scripts\start_local_https.cmd`. Giữ cửa sổ này mở để Caddy chuyển tiếp yêu cầu từ cổng 8443 đến Server đã tạo PIN.
2. Bản phát hành trên GitHub Releases dùng cho HTTPS công khai trên VPS. Khi chạy local (cần Python 3.13 x64 và .NET Framework 4.8), sau khi script trên tạo chứng chỉ riêng, mở PowerShell thứ ba để tạo bản local kèm chứng chỉ CA công khai (giữ `server.key` trên máy chủ):

   ```powershell
   .\.venv\Scripts\python.exe -m pip install -r agent/requirements.txt PyInstaller==6.22.3
   $ca = Join-Path $env:LOCALAPPDATA 'OpenGuardKids\local-https\openguard-local-ca.pem'
   .\agent\installer\windows\build.ps1 -LocalCaPath $ca -OutputDirectory 'dist\local'
   ```

3. Mở [Dashboard local](http://127.0.0.1:8000/dashboard/login) để [tạo PIN và ghép Agent](../README.md#pair). Dùng `dist\local\OpenGuardKids-Setup.exe` và **đổi địa chỉ máy chủ** thành `https://127.0.0.1:8443`.

Địa chỉ `127.0.0.1` luôn trỏ về máy đang chạy Agent. Nếu máy của trẻ khác máy chạy Server, dùng VPS.

<a id="vps"></a>
## Triển khai VPS bằng Docker Compose và Caddy

Cài Docker Compose trên VPS, trỏ `openguard-kids.duckdns.org` về IP của VPS và mở cổng TCP 80, 443.

**1. Chuẩn bị cấu hình.** Với lần cài mới, tạo `.env` và sinh khóa.

```bash
cp -n .env.example .env
python3 -c "import secrets; print(secrets.token_hex(32))"
```

Điền khóa vừa tạo vào `OGK_SECRET_KEY` trong `.env`. Giữ khóa cũ nếu đã có dữ liệu. Không đưa `.env` lên Git. Đặt thêm ba biến sau.

```dotenv
OGK_DOMAIN=openguard-kids.duckdns.org
OGK_CORS_ORIGINS=https://openguard-kids.duckdns.org
OGK_COOKIE_SECURE=true
```

**2. Khởi động và kiểm tra.**

Chạy các lệnh từ thư mục gốc của dự án. Compose dùng `deploy/docker/Dockerfile` và BuildKit đọc `deploy/docker/Dockerfile.dockerignore`. Nếu chỉ cần build image, chạy `docker build -f deploy/docker/Dockerfile .` từ cùng thư mục.

```bash
docker compose up -d --build
docker compose ps
curl -fsS https://openguard-kids.duckdns.org/health
```

Khi `status` là `healthy`, mở [Dashboard trên VPS](https://openguard-kids.duckdns.org/dashboard/login), tải [OpenGuardKids-Setup.exe](https://github.com/chitamha/openguard-kids/releases/latest/download/OpenGuardKids-Setup.exe) từ [GitHub Releases](https://github.com/chitamha/openguard-kids/releases/latest) rồi [tạo PIN và ghép Agent](../README.md#pair) (nếu dùng tên miền HTTPS riêng, nhập địa chỉ đó vào ô **Địa chỉ máy chủ** khi cài). Nếu có lỗi, chạy `docker compose logs --tail=100 openguard-server caddy`. Dữ liệu SQLite nằm trong `server/data/`.

<a id="build"></a>
<details>
<summary>Tự đóng gói bộ cài Windows khi phát hành phiên bản mới</summary>

Chỉ cần thực hiện khi bạn chỉnh sửa mã nguồn `agent/` và muốn xuất lại `dist\OpenGuardKids-Setup.exe` để đăng lên GitHub Releases. Dùng PowerShell tại thư mục gốc trên Windows với Python 3.13 x64 và .NET Framework 4.8 (nếu chưa có `.venv`, chạy `python -m venv .venv`):

```powershell
.\.venv\Scripts\python.exe -m pip install -r agent/requirements.txt PyInstaller==6.22.3
.\agent\installer\windows\build.ps1
```

</details>

<details>
<summary>Cài Agent từ mã nguồn trên Windows</summary>

Cài thư viện bằng `.\.venv\Scripts\python.exe -m pip install -r agent/requirements.txt`, lưu cấu hình DNS tĩnh nếu có rồi mở PowerShell với quyền quản trị. Tạo PIN trên Dashboard của VPS.

```powershell
$serverUrl = "https://openguard-kids.duckdns.org"
$pin = Read-Host "PIN từ Dashboard"
.\.venv\Scripts\python.exe -m agent.service --server-url $serverUrl --pair $pin
```

Khi thấy `paired`, cài dịch vụ và kiểm tra trạng thái `RUNNING`.

```powershell
.\agent\installer\install_service.bat $serverUrl
sc.exe query OpenGuardKidsAgent
```

Chạy `.\agent\installer\build_launcher.ps1` để tạo lối tắt. [Gỡ dịch vụ](../agent/installer/uninstall_service.bat) trước khi chuyển sang bản EXE.

</details>

**Cấu hình khác** — Xem mẫu [systemd](systemd/openguard-server.service) và [Nginx](nginx/openguard.conf) nếu triển khai Ubuntu không dùng Docker. Với phòng lab cần tự cấp chứng chỉ, chạy `python -m server.app.core.tls --help` để xem [các tùy chọn](../server/app/core/tls.py).
