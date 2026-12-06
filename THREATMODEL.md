# MÔ HÌNH MỐI ĐE DỌA MẠNG (THREATMODEL.md)

**Dự án:** OpenGuard Kids (OGK)  
**Phương pháp:** Phân tích **STRIDE** tập trung vào **3 mối đe dọa mạng cốt lõi** (cùng các mối đe dọa phụ trợ liên quan tới Agent & API Server).  
**Cập nhật:** 06/12/2026 (TV2 — Phú)

---

## 1. Bề mặt Tấn công & Ranh giới Tin cậy (Trust Boundaries)

```text
[Trẻ em - Standard User Session 1+]
   │ (1) DNS UDP/53 (localhost)      │ (2) Named Pipe (SDDL, local only)
   ▼                                 ▼
[Windows Agent - Session 0 SYSTEM] ──► LocalCache SQLite WAL + DPAPI + icacls
   │ (3) HTTPS REST + WSS RFC 6455 (TLS 1.2+ & SPKI/CA Pinning)
   │     qua Internet / Reverse Proxy (Caddy / Nginx)
   ▼
[FastAPI Central Server] ──► SQLite WAL (openguard.db)
   ▲ (4) HTTPS Cookie HttpOnly / Bearer JWT
[Web Dashboard Phụ huynh]
```

**Giả định mô hình kẻ tấn công:**
- **T1 (Người dùng cục bộ không có quyền Admin):** Trẻ em am hiểu kỹ thuật dùng tài khoản Windows Standard User, cố đổi DNS, bật DoH trình duyệt, lùi đồng hồ, cài VPN hoặc sửa tệp cấu hình cục bộ.
- **T2 (Kẻ tấn công mạng / MITM trên Wi-Fi công cộng):** Nghe lén, chèn chứng chỉ TLS giả mạo, giả mạo phản hồi DNS hoặc phát lại (replay) gói `events/batch`.
- **T3 (Tác nhân bên ngoài / Phụ huynh khác):** Quét brute-force đăng nhập, thử IDOR đọc/xuất dữ liệu của trẻ gia đình khác, hoặc chèn payload độc hại (XSS, CSV injection, vi phạm NT2).

---

## 2. Ba Mối đe dọa Mạng Cốt lõi (Trọng tâm TV2)

### Mối đe dọa 1 — Vượt lọc DNS / Network Bypass *(Elevation of Privilege / Tampering)*
- **Mức độ rủi ro:** **Cao (High)**
- **Kịch bản tấn công:**
  1. **Đổi DNS card mạng:** Đổi IPv4 DNS của Wi-Fi/Ethernet từ `127.0.0.1` sang `8.8.8.8`, `1.1.1.1` hoặc DHCP tự động để đi vòng qua `LocalDNSProxy`.
  2. **DNS-over-HTTPS (DoH) & DNS-over-TLS (DoT):** Bật Secure DNS trên Chrome/Edge/Firefox (gửi truy vấn DNS mã hóa qua TCP/UDP 443) hoặc gọi thẳng DoT (TCP 853).
  3. **VPN Tunnel (L3/L4):** Khởi chạy WireGuard (UDP 51820), OpenVPN (1194), IPsec (500/4500) để bọc toàn bộ lưu lượng qua card mạng ảo `TUN`/`TAP`.
- **Cơ chế phòng thủ đã cài đặt:**
  - `agent/network/adapter_guard.py` (`AdapterGuard`): giám sát cấu hình DNS mọi card mạng đang kết nối theo chu kỳ `2.0s`, tự động đặt lại `127.0.0.1` và chạy `ipconfig /flushdns` trong **SLA ≤ 5 giây**, ghi nhận sự kiện tamper.
  - `agent/enforcers/doh_blocker.py` (`DoHBlocker`): trả `NXDOMAIN` cho Firefox Canary (`use-application-dns.net`) và sinkhole `0.0.0.0` / `::` cho danh sách máy chủ DoH (`dns.google`, `cloudflare-dns.com`, `dns.quad9.net`, ...).
  - `agent/installer/setup_dns.ps1`: tạo rule Windows Firewall chặn kết nối ra tới IP DoH phổ biến (443) & cổng DoT (853), đồng thời đặt Registry GPO tắt DoH trên Chrome, Edge và Firefox.
  - `agent/network/dns_proxy.py`: sinkhole cả **IPv4 (`0.0.0.0`)** lẫn **IPv6 (`::`)** nhằm chặn rò rỉ dual-stack IPv6.
  - `agent/enforcers/app_blocker.py`: chặn client VPN theo mã băm **SHA-256** (chống đổi tên `.exe`); kết hợp phân quyền **Standard User** ngăn cài driver `TUN`/`TAP`.
- **Giới hạn & rủi ro tồn dư (trung thực):**
  - Chưa thực hiện Deep Packet Inspection (DPI) đối với VPN hầm qua `TCP/443` hoặc proxy web mới chưa có trong danh mục `doh_bypass`.
  - Nếu trẻ có quyền Windows **Administrator**, trẻ có thể gỡ quy tắc Firewall hoặc dừng dịch vụ (khuyến nghị bắt buộc tách tài khoản Admin cho phụ huynh).

---

### Mối đe dọa 2 — Nghe lén, Giả mạo MITM & Sửa đổi Gói tin/Chính sách *(Spoofing / Tampering / Information Disclosure)*
- **Mức độ rủi ro:** **Cao (High)**
- **Kịch bản tấn công:**
  1. **MITM HTTPS/WSS bằng Rogue CA hoặc Proxy cục bộ:** Kẻ tấn công trên Wi-Fi công cộng (hoặc cấu hình biến môi trường `HTTPS_PROXY`) chặn bắt mã PIN 8 số, JWT thiết bị, hoặc tiêm lệnh `UNLOCK` giả qua WebSocket.
  2. **Giả mạo/sửa đổi chính sách (`policy`):** Chỉnh sửa JSON chính sách trên đường truyền hoặc sửa trực tiếp `cached_policy` trong SQLite cục bộ để nâng hạn mức giờ chơi hay xóa danh sách chặn.
  3. **DNS Response Spoofing & Malformed Packets:** Gửi gói phản hồi DNS giả sai nguồn IP/port hoặc sai `Transaction ID (TxID)` về `LocalDNSProxy`, hoặc gửi gói RFC 1035 lỗi để gây crash.
  4. **Phát lại (Replay) lô sự kiện:** Mạng chập chờn hoặc kẻ tấn công gửi lại cùng lô `POST /api/v1/events/batch` làm sai lệch thời lượng sử dụng của trẻ.
- **Cơ chế phòng thủ đã cài đặt:**
  - `agent/comm/tls_pinning.py`: ép buộc tối thiểu **TLS 1.2**, mặc định **`trust_env=False`** (bỏ qua `HTTP_PROXY`/`HTTPS_PROXY` env), kiểm tra **SPKI SHA-256** qua bộ phân tích ASN.1 DER thuần stdlib; hỗ trợ ghim Root/Intermediate CA Let's Encrypt (`ISRG Root X1` / `X2` — không gãy khi cert tự gia hạn 90 ngày) và CA tự ký cho Local Lab. Từ chối ngay bằng `CertificatePinningError` **trước khi gửi JWT/PIN**.
  - `server/app/core/security.py` & `agent/comm/heartbeat.py`: ký và xác minh toàn vẹn chính sách bằng **HMAC-SHA256** (so sánh thời gian hằng `hmac.compare_digest`), từ chối lưu vào `LocalCache` nếu chữ ký sai.
  - `agent/network/dns_proxy.py`: kiểm tra chặt nguồn gửi & `TxID` khi nhận gói từ upstream (tối đa `MAX_UPSTREAM_ATTEMPTS = 3`), trả `RCODE=FORMERR` cho gói `QDCOUNT != 1` hoặc `QNAME` sai chuẩn, hỗ trợ **TCP fallback** khi `TC=1`.
  - `server/app/api/v1/events.py` & `models/event_batch.py`: khử trùng tuyệt đối theo `idempotency_key` (UUID v4) — retry trả `deduplicated: true` và không ghi nhân đôi.
- **Giới hạn & rủi ro tồn dư:**
  - Trên máy chạy Local Lab bằng `http://127.0.0.1:8000` (không có TLS), không áp dụng được mã hóa kênh truyền — chỉ dùng cho kiểm thử nội bộ; triển khai thật bắt buộc dùng `https://` / `wss://` sau Reverse Proxy (Caddy/Nginx).
  - Nếu Let's Encrypt xoay toàn bộ cả 2 Root CA (`ISRG Root X1` và `X2`), cần cập nhật danh sách pin qua bản vá Agent.

---

### Mối đe dọa 3 — Xâm phạm Dữ liệu API, Chống Phá hoại Dịch vụ & Vô hiệu hóa Whitelist 111 *(Information Disclosure / Repudiation / Denial of Service)*
- **Mức độ rủi ro:** **Trung bình – Cao (Medium-High)**
- **Kịch bản tấn công:**
  1. **IDOR (Insecure Direct Object Reference):** Phụ huynh A (hoặc thiết bị của trẻ A) gọi `GET /reports/children/{B}`, `GET /export/children/{B}/pdf|csv` để đọc trộm báo cáo của gia đình B.
  2. **Brute-force & XSS / Injection:** Dò mật khẩu `/auth/login`, tiêm thẻ `<script>` vào tên trẻ/tên miền hiển thị trên Dashboard, tiêm công thức Excel (`=CMD()`) vào báo cáo CSV, hoặc tiêm thẻ XML vào PDF ReportLab.
  3. **Cố ý chặn/xóa kênh cứu nạn trẻ em (`111.vn`):** Phụ huynh hoặc kẻ chiếm phiên gửi yêu cầu chặn/xóa `111.vn`, `bocongan.gov.vn`, `unicef.org`.
  4. **Chỉnh lùi đồng hồ & tắt Agent:** Lùi giờ Windows 3 tiếng để né giờ giới nghiêm; kill tiến trình Agent hoặc thực hiện Shatter Attack vào Session 0.
- **Cơ chế phòng thủ đã cài đặt:**
  - **Chống IDOR & xác thực mạnh:** Mật khẩu băm **Argon2id**, rate limit khóa 15 phút sau 5 lần sai (`LoginRateLimiter`), JWT Access 15 phút + Refresh 7 ngày trong cookie `HttpOnly; SameSite=Lax`, ràng buộc `X-Device-Fingerprint` cho thiết bị; `get_owned_child_or_403` / `_resolve_authorized_child` kiểm tra quyền sở hữu trên mọi endpoint `policy`, `events`, `reports`, `export`.
  - **Chống XSS, CSV Injection, XML Injection:** Frontend (`reports.html`, `domains.html`, `charts.js`) chỉ dùng `textContent` / `document.createElement` (không `innerHTML` với dữ liệu API); `export.py` bọc tiền tố `'` cho ô bắt đầu bằng `= + - @ \t \r` (`sanitize_csv_cell`) và `xml.sax.saxutils.escape` trước khi nạp vào `Paragraph` của ReportLab, kèm header `X-Content-Type-Options: nosniff`.
  - **Bảo vệ bất biến NT6:** 7 miền cứu nạn được cứng hóa ở cả `EMERGENCY_WHITELIST` (`dns_proxy.py`) lẫn `PERMANENT_NT6_WHITELIST` (`domains.py` trả `HTTP 403 NT6_WHITELIST_PROTECTED`).
  - **Chống chối bỏ (NT5):** Mọi thao tác đăng ký, đăng nhập, sửa luật, thêm/sửa/xóa/seed domain và xuất báo cáo CSV/PDF đều ghi `audit_logs` kèm `ip_address` thực.
  - **Chống lùi giờ & tắt dịch vụ:** `ClockGuard` 3 lớp (`time.monotonic()`, `max_seen_utc` SQLite, Cloud UTC); Windows DPAPI + `icacls` (`SYSTEM`/`Admin`); Named Pipe SDDL + `PIPE_REJECT_REMOTE_CLIENTS`; SCM `restart/5000`.
- **Giới hạn & rủi ro tồn dư:**
  - Rate limiter đăng nhập lưu trong bộ nhớ tiến trình đơn; nếu mở rộng nhiều worker/replica Cloud VPS cần chuyển sang Redis.

---

## 3. Ma trận Truy vết STRIDE → Kiểm thử Tự động

| STRIDE | Mối đe dọa tiêu biểu | Bộ kiểm thử xác minh |
|---|---|---|
| **S**poofing | Rogue CA / MITM TLS, sai `device_fingerprint` | `tests/unit/test_reports_domains.py`, `tests/unit/test_server_security.py` |
| **T**ampering | Sửa policy HMAC, đổi DNS, DoH bypass, lùi đồng hồ | `tests/unit/test_agent_comm.py`, `test_adapter_guard.py`, `test_agent_clock.py` |
| **R**epudiation | Thay đổi luật / xuất báo cáo không lưu vết | `tests/unit/test_server_domains.py`, `test_reports_domains.py` (`audit_logs`) |
| **I**nformation Disclosure | IDOR báo cáo, rò rỉ URL/keylog vi phạm NT2 | `tests/unit/test_server_events.py`, `test_reports_domains.py` |
| **D**enial of Service | Gói DNS lỗi RFC 1035, brute-force, kill service | `tests/unit/test_dns_proxy.py`, `test_server_auth.py`, `test_agent_ipc_service.py` |
| **E**levation of Privilege | Xóa whitelist 111.vn, CSV/XML injection, Shatter Attack | `tests/integration/test_dns_filter_flow.py`, `test_reports_domains.py`, `test_agent_ipc_service.py` |
