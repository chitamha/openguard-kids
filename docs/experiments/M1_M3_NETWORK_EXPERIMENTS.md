# HƯỚNG DẪN & MẪU LOG THỰC NGHIỆM MẠNG — MỤC M1 & M3 (TV2 - Phú)

Tài liệu hướng dẫn bắt gói tin Wireshark thật (M1) và đo thực nghiệm giật DNS `< 5s` + chặn DoH trình duyệt (M3) trên Windows 11 (chạy bằng **Administrator**).

---

## 1. Mục M1 — Bắt gói tin thật Wireshark (Npcap Loopback)

> **Lưu ý môi trường:** Cài Wireshark + **Npcap** (tích chọn *Support loopback traffic*) trước khi thực hiện.

1. Mở terminal **Administrator**, khởi chạy Local DNS Proxy:
   ```powershell
   .\.venv\Scripts\python.exe -m agent.network.dns_proxy --host 127.0.0.1 --port 53 --upstream 8.8.8.8
   ```
2. Mở **Wireshark**, chọn giao diện **Adapter for loopback traffic capture (`\Device\NPF_Loopback`)**, đặt Display Filter:
   ```text
   udp.port == 53 || tcp.port == 53
   ```
3. Mở terminal thứ 2, bắn đúng 4 kịch bản bắt buộc (và `AAAA` Sinkhole):
   ```powershell
   nslookup -type=A 111.vn 127.0.0.1
   nslookup -type=A tiktok.com 127.0.0.1
   nslookup -type=AAAA tiktok.com 127.0.0.1
   nslookup -type=A www.google.com 127.0.0.1
   nslookup -type=A use-application-dns.net 127.0.0.1
   ```
4. Dừng capture, lưu file đè tại `demo/capture_m1_wireshark.pcapng` (File → Save As → `.pcapng`).
5. Biên dịch lại báo cáo PDF M1 tự động trích xuất từ file `.pcapng` thật:
   ```powershell
   .\.venv\Scripts\python.exe scripts/generate_pdf.py
   ```
   Đầu ra: `docs/BaoCaoKyThuatMang.pdf`.

---

## 2. Mục M3 — Thực nghiệm khóa DNS, giật DNS ≤ 5s & chặn DoH trình duyệt

### 2.1. Áp dụng khóa DNS + Firewall DoH 443/853 + Registry tắt DoH
```powershell
# Thay URL Cloud VPS thật (hoặc local fallback http://127.0.0.1:8000)
.\agent\installer\setup_dns.ps1 -Mode Apply -ServerUrl "https://your-vps.example.com"
.\agent\installer\setup_dns.ps1 -Mode Status
```

### 2.2. Kịch bản đo giật DNS ≤ 5s (`adapter_guard.py`)
1. Chạy `AdapterGuard` (`poll_interval_sec=2.0`, `sla_ms=5000.0`):
   ```powershell
   .\.venv\Scripts\python.exe -c "import logging; logging.basicConfig(level=logging.INFO); from agent.network.adapter_guard import AdapterGuard; g = AdapterGuard(poll_interval_sec=2.0); g.run_loop(max_cycles=30)"
   ```
2. Trong cửa sổ khác (hoặc Network Connections), đổi DNS của card mạng sang `8.8.8.8`:
   ```powershell
   netsh interface ipv4 set dnsservers name="Wi-Fi" source=static address=8.8.8.8 validate=no
   ```
3. Ghi lại log `DNS tamper on 'Wi-Fi': observed=['8.8.8.8'] -> restored=True in <X>ms` và ảnh chụp màn hình.

### 2.3. Kiểm thử chặn DoH trên trình duyệt
- **Chrome / Edge:** Mở `chrome://policy` / `edge://policy` → xác nhận `DnsOverHttpsMode = off`; thử truy cập `https://1.1.1.1/dns-query` → bị Firewall chặn (TCP/UDP 443).
- **Firefox:** Mở `about:policies` → xác nhận `DNSOverHTTPS.Enabled = false`; kiểm tra `use-application-dns.net` trả `NXDOMAIN`.
- **Khôi phục sau khi đo:**
  ```powershell
  .\agent\installer\setup_dns.ps1 -Mode Rollback
  ```

### 2.4. Bảng ghi nhận số liệu thực nghiệm M3 *(điền sau khi chạy trên máy Windows thật)*
| Lần đo | Kịch bản | Kết quả quan sát | Thời gian phục hồi (ms) | Đạt SLA (≤ 5000ms) | Ảnh/Log |
|---|---|---|---|---|---|
| 1 | Đổi DNS Wi-Fi → `8.8.8.8` | `[Chờ đo trên Windows Admin]` | `... ms` | `...` | `...` |
| 2 | Đổi DNS Wi-Fi → DHCP | `[Chờ đo trên Windows Admin]` | `... ms` | `...` | `...` |
| 3 | Chrome/Edge DoH + `1.1.1.1:443` | `[Chờ đo trên Windows Admin]` | — | — | `...` |
| 4 | Firefox `use-application-dns.net` | `[Chờ đo trên Windows Admin]` | — | — | `...` |


### 2.5. Kịch bản bypass 3 — VPN Tunnel (WireGuard / OpenVPN / IPsec)
- **Cơ chế vượt lọc:** Ứng dụng VPN tạo card mạng ảo (`TUN`/`TAP`) và đóng gói toàn bộ lưu lượng (kể cả DNS UDP/53) vào đường hầm mã hóa UDP `51820` (WireGuard), UDP/TCP `1194` (OpenVPN), hoặc UDP `500`/`4500` (IPsec/IKEv2).
- **Lớp phòng thủ hiện có trong OpenGuard Kids:**
  1. Tài khoản Windows của trẻ chạy ở quyền **Standard User** (không có quyền cài đặt driver card mạng ảo `Wintun`/`TAP-Windows`).
  2. `AppBlocker` chặn tiến trình client VPN bằng mã băm nhị phân **SHA-256** (chống đổi tên file `.exe`).
  3. `LocalDNSProxy` chặn tên miền tải xuống / endpoint VPN được phụ huynh thêm vào nhóm `doh_bypass`.
- **Giới hạn MVP:** Chưa thực hiện Deep Packet Inspection (DPI) trên lưu lượng TCP/443 (ví dụ OpenVPN-over-TCP-443). Chi tiết phân tích rủi ro xem tại `THREATMODEL.md`.

---

## 3. Mục M4 — Đo đạc độ trễ phân giải DNS (`>= 30` mẫu: `p50`, `p95`)

Chạy lệnh sau để tự động đo **50 mẫu** độ trễ UDP DNS thực tế (có/không có `LocalDNSProxy`), lưu `demo/m4_dns_latency.json` và biên dịch lại trọn bộ **M1–M6** vào `docs/BaoCaoKyThuatMang.pdf`:

```powershell
.\.venv\Scripts\python.exe scripts/generate_pdf.py --measure-m4 50
```

> **Ghi chú:** Kết quả đo tự động phản ánh chính xác **độ trễ phụ trội (overhead)** của `LocalDNSProxy` trên loopback UDP (tách biệt jitter mạng Internet). Khi nghiệm thu trên mạng thật, có thể đo bổ sung 30 mẫu `nslookup` tới `8.8.8.8` so với `127.0.0.1` trong cùng phiên Wi-Fi.
