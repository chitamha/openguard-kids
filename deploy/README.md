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
