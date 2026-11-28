"""
OpenGuard Kids - Local DNS Proxy Engine (UDP 53) (PoC 2 & SafeSearch).
Phân hệ: agent/network/dns_proxy.py (TV2 - Phú).

Tuân thủ:
- RFC 1035: Cấu trúc gói tin DNS chuẩn (Header 12 bytes, Question, Answer).
- NT2: Data Minimization (chỉ phân giải FQDN thuần, không lưu vết URL).
- NT6: Quyền miễn trừ tối thượng cho Cứu nạn khẩn cấp & Bảo vệ trẻ em
  (Whitelist 111).
- F2 / M1:
  * Chặn Canary Domain DoH (use-application-dns.net -> NXDOMAIN) và DoH
    resolvers qua agent/enforcers/doh_blocker.py.
  * DNS Sinkhole (0.0.0.0 cho A record, NXDOMAIN cho AAAA/khác).
  * Cưỡng chế SafeSearch CNAME Rewrite qua agent/network/safesearch.py.
  * So khớp tên miền tối ưu O(1)/O(L) qua agent/network/domain_matcher.py.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterable
import json
import logging
from pathlib import Path
import socket
import sys
import time
from typing import Any

from dnslib import QTYPE, RCODE, RR, A, DNSRecord

from agent.enforcers.doh_blocker import DoHBlocker
from agent.network.domain_matcher import DomainMatcher, normalize_domain
from agent.network.safesearch import SafeSearchEnforcer

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] [%(levelname)s] [OGK-DNSProxy] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("OGK-DNSProxy")

# 1. Danh sách Miễn chặn Vĩnh viễn (Nguyên tắc NT6 - Ưu tiên số 1)
EMERGENCY_WHITELIST: frozenset[str] = frozenset(
    {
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
)

# 2. Danh sách Tên miền Chặn mẫu cho PoC (Nguyên tắc F2)
# Lưu ý: use-application-dns.net được xử lý riêng bởi DoHBlocker -> NXDOMAIN.
DEFAULT_BLACKLIST: frozenset[str] = frozenset(
    {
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
    }
)


class LocalDNSProxy:
    """
    Máy chủ DNS Proxy cục bộ hỗ trợ NT6 Whitelist, DoH Blocker, DNS Sinkhole,
    SafeSearch CNAME Rewrite và Forwarding sang Upstream DNS.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 53,
        upstream: str = "8.8.8.8",
        blacklist: Iterable[str] | None = None,
        whitelist: Iterable[str] | None = None,
        *,
        doh_blocker: DoHBlocker | None = None,
        safesearch: SafeSearchEnforcer | None = None,
        safesearch_enabled: bool = True,
        resolve_safesearch_target: bool = True,
    ) -> None:
        """Khởi tạo DNS Proxy với các bộ lọc và cấu hình lắng nghe UDP."""
        self.host: str = host
        self.port: int = port
        self.upstream: str = upstream

        self._whitelist_matcher: DomainMatcher[bool] = DomainMatcher()
        self._blacklist_matcher: DomainMatcher[bool] = DomainMatcher()

        initial_whitelist = (
            EMERGENCY_WHITELIST if whitelist is None else whitelist
        )
        initial_blacklist = (
            DEFAULT_BLACKLIST if blacklist is None else blacklist
        )
        self._whitelist_matcher.add_many(
            initial_whitelist, True, include_subdomains=True
        )
        self._blacklist_matcher.add_many(
            initial_blacklist, True, include_subdomains=True
        )

        self.doh_blocker: DoHBlocker = (
            DoHBlocker() if doh_blocker is None else doh_blocker
        )
        self._target_cache: dict[tuple[str, int], tuple[float, list[RR]]] = {}

        resolver = (
            self.resolve_target_records if resolve_safesearch_target else None
        )
        self.safesearch: SafeSearchEnforcer = (
            SafeSearchEnforcer(
                enabled=safesearch_enabled,
                target_resolver=resolver,
            )
            if safesearch is None
            else safesearch
        )

    @property
    def whitelist(self) -> frozenset[str]:
        """Trả về tập bất biến các tên miền nằm trong Whitelist NT6."""
        return self._whitelist_matcher.patterns

    @property
    def blacklist(self) -> frozenset[str]:
        """Trả về tập bất biến các tên miền đang bị chặn."""
        return self._blacklist_matcher.patterns

    @staticmethod
    def normalize(qname: str) -> str:
        """Chuẩn hóa tên miền về dạng chữ thường và xóa dấu chấm ở cuối."""
        return normalize_domain(qname)

    def add_whitelisted_domain(self, domain: str) -> None:
        """Bổ sung tên miền (và subdomain) vào danh sách miễn trừ."""
        self._whitelist_matcher.add(domain, True, include_subdomains=True)

    def add_blocked_domain(self, domain: str) -> None:
        """Bổ sung tên miền (và subdomain) vào danh sách chặn."""
        self._blacklist_matcher.add(domain, True, include_subdomains=True)

    def is_whitelisted(self, domain: str) -> bool:
        """Kiểm tra tên miền có nằm trong Whitelist khẩn cấp NT6 hay không."""
        return self._whitelist_matcher.is_match(domain)

    def is_safesearch(self, domain: str) -> bool:
        """Kiểm tra tên miền có thuộc diện cưỡng chế SafeSearch hay không."""
        if self.is_whitelisted(domain):
            return False
        return self.safesearch.is_enforced(domain)

    def is_blocked(self, domain: str) -> bool:
        """Kiểm tra tên miền có nằm trong danh sách cấm hay không."""
        if self.is_whitelisted(domain):
            # NT6: Ưu tiên tối thượng, không bao giờ chặn Whitelist
            return False
        return self._blacklist_matcher.is_match(domain)

    def build_sinkhole(self, req: DNSRecord) -> bytes:
        """
        Tạo gói DNS Response chặn: A -> 0.0.0.0 (TTL 60s), AAAA -> NXDOMAIN.
        """
        reply = req.reply()
        reply.header.aa = 1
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
        """Tạo gói DNS Response CNAME Rewrite cho tên miền SafeSearch."""
        response = self.safesearch.handle_query(req)
        if response is None:
            domain = self.normalize(str(req.q.qname))
            raise ValueError(f"Domain is not under SafeSearch: {domain!r}")
        return response

    def forward_upstream(self, raw_query: bytes, req: DNSRecord) -> bytes:
        """
        Chuyển tiếp gói tin DNS truy vấn lên Upstream Resolver
        (mặc định 8.8.8.8:53).
        """
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up_sock:
            up_sock.settimeout(2.5)
            try:
                up_sock.sendto(raw_query, (self.upstream, 53))
                resp_data, _ = up_sock.recvfrom(4096)
                return resp_data
            except (TimeoutError, OSError) as err:
                logger.warning(
                    "Upstream %s timeout/error: %s", self.upstream, err
                )
                err_reply = req.reply()
                err_reply.header.rcode = RCODE.SERVFAIL
                return err_reply.pack()

    def resolve_target_records(self, target: str, qtype: int) -> list[RR]:
        """
        Phân giải bản ghi A/AAAA cho tên miền SafeSearch đích từ upstream
        kèm bộ nhớ đệm TTL để tăng tốc cho trình duyệt.
        """
        cache_key = (target, qtype)
        now = time.monotonic()
        cached = self._target_cache.get(cache_key)
        if cached is not None and cached[0] > now:
            return list(cached[1])

        qtype_name = QTYPE.get(qtype, "A")
        sub_req = DNSRecord.question(target, qtype_name)
        raw_resp = self.forward_upstream(sub_req.pack(), sub_req)
        parsed = DNSRecord.parse(raw_resp)

        target_fqdn = target.rstrip(".") + "."
        records = [
            RR(
                rname=target_fqdn,
                rtype=rr.rtype,
                rclass=rr.rclass,
                ttl=min(int(rr.ttl), 300),
                rdata=rr.rdata,
            )
            for rr in parsed.rr
            if rr.rtype == qtype
        ]
        if records:
            min_ttl = max(1, min(int(rr.ttl) for rr in records))
            self._target_cache[cache_key] = (now + min_ttl, list(records))
        return records

    def handle_packet(self, raw_data: bytes) -> bytes:
        """
        Xử lý gói tin DNS thô theo thứ tự ưu tiên:
        1. Whitelist NT6 (miễn trừ tuyệt đối -> forward upstream).
        2. DoH Blocker (Canary -> NXDOMAIN, DoH resolver -> block).
        3. Blacklist Sinkhole (A -> 0.0.0.0, AAAA/khác -> NXDOMAIN).
        4. SafeSearch CNAME Rewrite (Google, Bing, YouTube, DuckDuckGo).
        5. Tên miền hợp lệ -> forward upstream.
        """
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

        # 2. Chặn Canary Domain DoH (NXDOMAIN) & DoH Resolvers
        doh_resp = self.doh_blocker.handle_query(req)
        if doh_resp is not None:
            return doh_resp

        # 3. Chặn Blacklist (Sinkhole 0.0.0.0)
        if self.is_blocked(domain):
            logger.info(
                "[BLOCKED] %s (%s) -> Sinkhole 0.0.0.0",
                domain,
                qtype_name,
            )
            return self.build_sinkhole(req)

        # 4. Cưỡng chế SafeSearch bằng CNAME Rewrite
        safesearch_resp = self.safesearch.handle_query(req)
        if safesearch_resp is not None:
            return safesearch_resp

        # 5. Tên miền thông thường hợp lệ: Forward upstream
        logger.info(
            "[ALLOWED] %s (%s) -> Forward %s",
            domain,
            qtype_name,
            self.upstream,
        )
        return self.forward_upstream(raw_data, req)

    @classmethod
    def from_seed_file(
        cls,
        seed_path: str | Path,
        **kwargs: Any,
    ) -> LocalDNSProxy:
        """Khởi tạo LocalDNSProxy từ tệp seed JSON (sample_domains.json)."""
        with open(seed_path, encoding="utf-8") as seed_file:
            data: dict[str, Any] = json.load(seed_file)

        whitelist = set(EMERGENCY_WHITELIST)
        for entry in data.get("permanent_whitelist", []):
            whitelist.add(str(entry["domain"]))

        blacklist: set[str] = set()
        doh_resolvers: set[str] = set()
        for entry in data.get("test_domains", []):
            action = str(entry.get("action", ""))
            dom = str(entry["domain"])
            if action == "BLOCK_BY_DEFAULT":
                blacklist.add(dom)
            elif action == "BLOCK_DOH":
                doh_resolvers.add(dom)

        doh_blocker = DoHBlocker(resolver_domains=doh_resolvers)
        return cls(
            blacklist=blacklist,
            whitelist=whitelist,
            doh_blocker=doh_blocker,
            **kwargs,
        )

    def start(self) -> None:
        """Khởi động vòng lặp lắng nghe socket UDP và phục vụ truy vấn."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            try:
                sock.bind((self.host, self.port))
                logger.info(
                    "OpenGuard Kids DNS Proxy đang lắng nghe tại UDP %s:%d",
                    self.host,
                    self.port,
                )
                logger.info(
                    "Upstream: %s:53 | Whitelist NT6: %d | Blacklist: %d",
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
                    "Nhận tín hiệu dừng (Ctrl+C). Đang đóng DNS Proxy..."
                )
            except PermissionError:
                logger.error(
                    "Không có quyền bind cổng %d! Trên Windows, hãy chạy "
                    "bằng Run as Administrator hoặc dùng cổng 5353.",
                    self.port,
                )
                raise
            finally:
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
    parser.add_argument(
        "--no-safesearch",
        action="store_true",
        help="Tắt chế độ cưỡng chế SafeSearch CNAME Rewrite",
    )
    args = parser.parse_args()

    proxy = LocalDNSProxy(
        host=args.host,
        port=args.port,
        upstream=args.upstream,
        safesearch_enabled=not args.no_safesearch,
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
