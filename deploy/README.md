# Hướng dẫn Triển khai OpenGuard Kids (Server + Dashboard + SQLite WAL)

## 1. Chạy Local 1 lệnh (Phục vụ chấm bài / phát triển)

Cài đặt dependencies và khởi chạy ngay máy chủ tại `http://127.0.0.1:8000`:

```bash
pip install -r server/requirements.txt
python -m server.app.main
```

- Web Dashboard: `http://127.0.0.1:8000/dashboard` (tự chuyển `ws://`)
- Tài liệu Swagger API: `http://127.0.0.1:8000/docs`
- Kiểm tra SQLite WAL: `http://127.0.0.1:8000/health`

*(Nếu kiểm thử cookie HttpOnly không qua HTTPS trên LAN IP, sao chép `.env.example` thành `.env` và đặt `OGK_COOKIE_SECURE=false`.)*

---

## 2. Triển khai Cloud VPS Ubuntu (Khắc phục lỗi CÙNG WIFI)

### Cách A: Docker Compose + Caddy (Tự động HTTPS TLS 1.2+ Let's Encrypt & WSS)

1. Trỏ bản ghi DNS `A` của tên miền (vd: `ogk.example.com`) về IP Cloud VPS và mở port `80`, `443`.
2. Chuẩn bị `.env` từ mẫu:
   ```bash
   cp .env.example .env
   # Cập nhật OGK_DOMAIN, OGK_CORS_ORIGINS=https://ten-mien-cua-ban, OGK_SECRET_KEY ngẫu nhiên, OGK_COOKIE_SECURE=true
   ```
3. Khởi chạy toàn bộ stack:
   ```bash
   docker compose up -d --build
   ```
4. Kiểm tra: `curl https://ten-mien-cua-ban/health` và truy cập `https://ten-mien-cua-ban/dashboard` bằng điện thoại 4G/Wi-Fi bất kỳ.

### Cách B: Ubuntu + systemd + Nginx + Certbot

1. Clone mã nguồn vào `/opt/openguard-kids`, tạo virtualenv `.venv`, cài `server/requirements.txt` và cấu hình `/opt/openguard-kids/.env`.
2. Cài đặt systemd service:
   ```bash
   sudo useradd -r -s /usr/sbin/nologin openguard || true
   sudo chown -R openguard:openguard /opt/openguard-kids
   sudo cp deploy/systemd/openguard-server.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now openguard-server
   ```
3. Cấu hình Nginx (`deploy/nginx/openguard.conf` với `TLSv1.2 TLSv1.3` và `proxy_read_timeout 300s > 60s` cho `/ws/`) và cấp chứng chỉ Let's Encrypt bằng Certbot:
   ```bash
   sudo cp deploy/nginx/openguard.conf /etc/nginx/sites-available/openguard-kids.conf
   # Thay ogk.example.com bằng domain thật của bạn
   sudo ln -s /etc/nginx/sites-available/openguard-kids.conf /etc/nginx/sites-enabled/
   sudo certbot --nginx -d ten-mien-cua-ban
   sudo nginx -t && sudo systemctl reload nginx
   ```

---

## 3. Chạy Local Lab với Self-Signed CA (HTTPS/WSS dự phòng TLS 1.2+)

Khi triển khai Local Lab nội bộ (không có tên miền công khai cho Let's Encrypt), có thể sinh cặp Root CA & Leaf Certificate chuẩn X.509v3 (`server/app/core/tls.py`) để chạy Uvicorn HTTPS/WSS trực tiếp:

1. Sinh chứng chỉ Root CA + Server leaf kèm mã SPKI SHA-256:
   ```bash
   python -m server.app.core.tls --out-dir server/certs --san localhost --san 127.0.0.1
   ```
   Lệnh xuất `ca.pem`, `server_fullchain.pem`, `server.key` và in JSON chứa mã pin SPKI cho Server + Windows Agent:
   - Server (`.env`):
     ```env
     OGK_SSL_CERTFILE=server/certs/server_fullchain.pem
     OGK_SSL_KEYFILE=server/certs/server.key
     OGK_SSL_CA_CERTS=server/certs/ca.pem
     OGK_TLS_MIN_VERSION=TLSv1.2
     ```
   - Agent (`agent/core/config.py` / `agent/comm/tls_pinning.py`):
     ```env
     OGK_SERVER_URL=https://localhost:8443
     OGK_VERIFY_TLS=true
     OGK_CA_BUNDLE=server/certs/ca.pem
     OGK_TLS_SPKI_PINS=sha256/<CA_OR_LEAF_SPKI_BASE64>
     OGK_TLS_PIN_MODE=ca_or_peer
     ```
2. Khởi chạy Server ở chế độ Local HTTPS/WSS:
   ```bash
   OGK_PORT=8443 OGK_COOKIE_SECURE=true python -m server.app.main
   ```
3. Với **Cloud VPS Production** (Let's Encrypt sau Caddy/Nginx), Agent cấu hình qua `TlsPinningConfig.for_letsencrypt_cloud(...)` hoặc `OGK_TLS_SPKI_PINS` sử dụng sẵn mã ghim dự phòng `LETS_ENCRYPT_ROOT_SPKI_PINS` (`ISRG Root X1`: `sha256/C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=`, `ISRG Root X2`: `sha256/diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI=`).
