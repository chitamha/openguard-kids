"""
OpenGuard Kids - Local DNS Proxy Engine (UDP 53)
Phân hệ: agent/network/dns_proxy.py (TV2 - Phú)
Tuân thủ:
- RFC 1035: Cấu trúc gói tin DNS chuẩn (Header 12 bytes, Question, Answer).
- NT2: Data Minimization (chỉ phân giải FQDN, không lưu vết URL).
- NT6: Quyền miễn trừ tối thượng cho Cứu nạn khẩn cấp & Bảo vệ trẻ em
  (Whitelist 111).
- F2: DNS Sinkhole (0.0.0.0 cho A record, NXDOMAIN cho AAAA) & Cưỡng chế
  SafeSearch.
"""

from __future__ import annotations

import argparse
import logging
import socket
import sys

from dnslib import QTYPE, RCODE, RR, A, DNSRecord

# Cấu hình logging chuẩn mực
logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] [%(levelname)s] [OGK-DNSProxy] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("OGK-DNSProxy")

# 1. Danh sách Miễn chặn Vĩnh viễn (Nguyên tắc NT6 - Ưu tiên số 1)
EMERGENCY_WHITELIST: set[str] = {
    "111.vn",
    "tongdai111.vn",
    "hoctructuyen.tongdai111.vn",
    "bocongan.gov.vn",
    "moh.gov.vn",
    "khonggianmang.vn",
    "unicef.org",
    "chongluadao.vn",
    "hcmus.edu.vn",
}

# 2. Danh sách SafeSearch Enforced Domains & Target IP (Google SafeSearch)
SAFESEARCH_DOMAINS: set[str] = {
    "google.com",
    "www.google.com",
    "google.com.vn",
    "www.google.com.vn",
}
SAFESEARCH_IP: str = "216.239.38.120"  # forcesafesearch.google.com VIP

# 3. Danh sách Tên miền Chặn mẫu cho PoC (Nguyên tắc F2)
DEFAULT_BLACKLIST: set[str] = {
    "tiktok.com",
    "facebook.com",
    "instagram.com",
    "discord.com",
    "reddit.com",
    "roblox.com",
    "minecraft.net",
    "steampowered.com",
    "badsite-sim-01.example",
    "badsite-sim-02.example",
    "use-application-dns.net",
}


class LocalDNSProxy:
    """
    Máy chủ DNS Proxy cục bộ hỗ trợ DNS Sinkhole, SafeSearch và Forwarding.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 53,
        upstream: str = "8.8.8.8",
        blacklist: set[str] | None = None,
        whitelist: set[str] | None = None,
    ) -> None:
        self.host: str = host
        self.port: int = port
        self.upstream: str = upstream
        self.blacklist: set[str] = set(
            blacklist if blacklist is not None else DEFAULT_BLACKLIST
        )
        self.whitelist: set[str] = set(
            whitelist if whitelist is not None else EMERGENCY_WHITELIST
        )

    @staticmethod
    def normalize(qname: str) -> str:
        """Chuẩn hóa tên miền về dạng chữ thường và xóa dấu chấm ở cuối."""
        return qname.rstrip(".").lower()

    def is_whitelisted(self, domain: str) -> bool:
        """Kiểm tra tên miền có nằm trong Whitelist khẩn cấp NT6 hay không."""
        return any(
            domain == w or domain.endswith("." + w) for w in self.whitelist
        )

    def is_safesearch(self, domain: str) -> bool:
        """Kiểm tra tên miền có cần cưỡng chế SafeSearch hay không."""
        return any(
            domain == s or domain.endswith("." + s) for s in SAFESEARCH_DOMAINS
        )

    def is_blocked(self, domain: str) -> bool:
        """
        Kiểm tra tên miền có nằm trong danh sách cấm (Blacklist) hay không.
        """
        if self.is_whitelisted(domain):
            # NT6: Ưu tiên tối thượng, không bao giờ chặn Whitelist
            return False
        return any(
            domain == b or domain.endswith("." + b) for b in self.blacklist
        )

    def build_sinkhole(self, req: DNSRecord) -> bytes:
        """
        Tạo gói DNS Response chặn: A -> 0.0.0.0 (TTL 60s), AAAA -> NXDOMAIN.
        """
        reply = req.reply()
        reply.header.aa = 1  # Authoritative Answer từ DNS Proxy cục bộ
        if req.q.qtype == QTYPE.A:
            reply.add_answer(
                RR(
                    rname=req.q.qname,
                    rtype=QTYPE.A,
                    rclass=1,
                    ttl=60,
                    rdata=A("0.0.0.0"),
                )
            )
        else:
            reply.header.rcode = RCODE.NXDOMAIN
        return reply.pack()

    def build_safesearch(self, req: DNSRecord) -> bytes:
        """Tạo gói DNS Response điều hướng SafeSearch (216.239.38.120)."""
        reply = req.reply()
        reply.header.aa = 1
        if req.q.qtype == QTYPE.A:
            reply.add_answer(
                RR(
                    rname=req.q.qname,
                    rtype=QTYPE.A,
                    rclass=1,
                    ttl=60,
                    rdata=A(SAFESEARCH_IP),
                )
            )
        else:
            reply.header.rcode = RCODE.NXDOMAIN
        return reply.pack()

    def forward_upstream(self, raw_query: bytes, req: DNSRecord) -> bytes:
        """
        Chuyển tiếp gói tin DNS truy vấn lên Upstream Resolver
        (mặc định 8.8.8.8:53).
        """
        up_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        up_sock.settimeout(2.5)
        try:
            up_sock.sendto(raw_query, (self.upstream, 53))
            resp_data, _ = up_sock.recvfrom(4096)
            return resp_data
        except (TimeoutError, OSError) as err:
            logger.warning("Upstream %s timeout/error: %s", self.upstream, err)
            err_reply = req.reply()
            err_reply.header.rcode = RCODE.SERVFAIL
            return err_reply.pack()
        finally:
            up_sock.close()

    def handle_packet(self, raw_data: bytes) -> bytes:
        """Xử lý gói tin DNS thô: phân tích câu hỏi và điều phối phản hồi."""
        try:
            req = DNSRecord.parse(raw_data)
        except Exception as err:  # noqa: BLE001
            logger.error("Không thể giải mã gói tin DNS: %s", err)
            return b""

        domain = self.normalize(str(req.q.qname))
        qtype_name = QTYPE.get(req.q.qtype, str(req.q.qtype))

        # 1. Ưu tiên NT6: Whitelist khẩn cấp (luôn cho phép forward upstream)
        if self.is_whitelisted(domain):
            logger.info(
                "[WHITELIST-NT6] %s (%s) -> Forward %s",
                domain,
                qtype_name,
                self.upstream,
            )
            return self.forward_upstream(raw_data, req)

        # 2. Cưỡng chế SafeSearch
        if self.is_safesearch(domain):
            logger.info(
                "[SAFESEARCH] %s (%s) -> Rewrite %s",
                domain,
                qtype_name,
                SAFESEARCH_IP,
            )
            return self.build_safesearch(req)

        # 3. Chặn Blacklist (Sinkhole 0.0.0.0)
        if self.is_blocked(domain):
            logger.info(
                "[BLOCKED] %s (%s) -> Sinkhole 0.0.0.0",
                domain,
                qtype_name,
            )
            return self.build_sinkhole(req)

        # 4. Tên miền thông thường hợp lệ: Forward upstream
        logger.info(
            "[ALLOWED] %s (%s) -> Forward %s",
            domain,
            qtype_name,
            self.upstream,
        )
        return self.forward_upstream(raw_data, req)

    def start(self) -> None:
        """Khởi động vòng lặp lắng nghe socket UDP và phục vụ truy vấn."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind((self.host, self.port))
            logger.info(
                "OpenGuard Kids DNS Proxy đang lắng nghe tại UDP %s:%d",
                self.host,
                self.port,
            )
            logger.info(
                "Upstream Resolver: %s:53 | Whitelist NT6: %d | Blacklist: %d",
                self.upstream,
                len(self.whitelist),
                len(self.blacklist),
            )
            while True:
                data, addr = sock.recvfrom(4096)
                resp = self.handle_packet(data)
                if resp:
                    sock.sendto(resp, addr)
        except KeyboardInterrupt:
            logger.info(
                "Nhận tín hiệu dừng (Ctrl+C). Đang đóng DNS Proxy an toàn..."
            )
        except PermissionError:
            logger.error(
                "Không có quyền bind cổng %d! Trên Windows, hãy chạy bằng "
                "Run as Administrator hoặc dùng cổng 5353.",
                self.port,
            )
            raise
        finally:
            sock.close()
            logger.info("Socket DNS Proxy đã được giải phóng an toàn.")


def main() -> None:
    """Điểm nhập lệnh chạy trực tiếp từ dòng lệnh."""
    parser = argparse.ArgumentParser(
        description="OpenGuard Kids Local DNS Proxy"
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Địa chỉ IP lắng nghe (mặc định 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=53,
        help="Cổng UDP lắng nghe (mặc định 53, dự phòng 5353)",
    )
    parser.add_argument(
        "--upstream",
        default="8.8.8.8",
        help="Máy chủ DNS chuyển tiếp (mặc định 8.8.8.8)",
    )
    args = parser.parse_args()

    proxy = LocalDNSProxy(
        host=args.host,
        port=args.port,
        upstream=args.upstream,
    )
    try:
        proxy.start()
    except PermissionError:
        if args.port == 53:
            logger.warning("Thử chuyển sang cổng dự phòng 5353...")
            proxy.port = 5353
            proxy.start()
        else:
            sys.exit(1)


if __name__ == "__main__":
    main()
