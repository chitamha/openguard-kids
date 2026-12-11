"""
OpenGuard Kids - Bộ chặn DNS-over-HTTPS (DoH) & Canary Domain (PoC 2).
Phân hệ: agent/enforcers/doh_blocker.py (TV2 - Phú).

Tuân thủ:
- F2 / M1: Vô hiệu hóa cơ chế tự bật DoH của trình duyệt bằng cách bắt
  Canary Domain (use-application-dns.net, _dns.resolver.arpa) và trả về
  RCODE = NXDOMAIN.
- Chặn các tên miền máy chủ DoH công cộng phổ biến nhằm chống bypass lọc DNS.
- NT2: Chỉ ghi nhận FQDN thuần trong log.
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Iterable

from dnslib import AAAA, QTYPE, RCODE, RR, A, DNSRecord

from agent.network.domain_matcher import DomainMatcher, normalize_domain

logger = logging.getLogger("OGK-DoHBlocker")

# Tên miền Canary chuẩn để báo hiệu cho trình duyệt/HĐH tắt DoH tự động
# - use-application-dns.net: Firefox DoH Canary
# - _dns.resolver.arpa: DDR (RFC 9462) trên Chrome, Edge, Windows 11
# - mask.icloud.com / mask-h2.icloud.com: Apple iCloud Private Relay
DEFAULT_CANARY_DOMAINS: frozenset[str] = frozenset(
    {
        "use-application-dns.net",
        "_dns.resolver.arpa",
        "mask.icloud.com",
        "mask-h2.icloud.com",
    }
)

# Tên miền các máy chủ phân giải DoH phổ biến (khớp sample_domains.json)
DEFAULT_DOH_RESOLVERS: frozenset[str] = frozenset(
    {
        "cloudflare-dns.com",
        "dns.google",
        "dns.quad9.net",
        "doh.opendns.com",
        "dns.nextdns.io",
    }
)

# Địa chỉ IPv4/IPv6 các máy chủ DoH công cộng (chống bypass qua IP trực tiếp)
DOH_RESOLVER_IPS: frozenset[str] = frozenset(
    {
        "1.1.1.1",
        "1.0.0.1",
        "8.8.8.8",
        "8.8.4.4",
        "9.9.9.9",
        "149.112.112.112",
        "208.67.222.222",
        "208.67.220.220",
        "45.90.28.0",
        "45.90.30.0",
        "2606:4700:4700::1111",
        "2606:4700:4700::1001",
        "2001:4860:4860::8888",
        "2001:4860:4860::8844",
        "2620:fe::fe",
        "2620:fe::9",
    }
)


def _normalize_ip(raw_ip: str) -> str:
    """Chuẩn hóa địa chỉ IPv4/IPv6 về dạng rút gọn chuẩn RFC."""
    return str(ipaddress.ip_address(raw_ip.strip()))


class DoHBlocker:
    """Phát hiện và vô hiệu hóa truy vấn Canary Domain cùng DoH Resolvers."""

    def __init__(
        self,
        *,
        canary_domains: Iterable[str] | None = None,
        resolver_domains: Iterable[str] | None = None,
        resolver_ips: Iterable[str] | None = None,
        ttl: int = 60,
    ) -> None:
        """Khởi tạo bộ chặn DoH với danh sách Canary, Resolver và IP DoH."""
        if ttl <= 0:
            raise ValueError("ttl must be a positive integer.")

        self.ttl: int = ttl
        self._canary_matcher: DomainMatcher[bool] = DomainMatcher()
        self._resolver_matcher: DomainMatcher[bool] = DomainMatcher()

        canaries = (
            DEFAULT_CANARY_DOMAINS
            if canary_domains is None
            else canary_domains
        )
        resolvers = (
            DEFAULT_DOH_RESOLVERS
            if resolver_domains is None
            else resolver_domains
        )
        ips = DOH_RESOLVER_IPS if resolver_ips is None else resolver_ips

        self._canary_matcher.add_many(
            canaries, True, include_subdomains=True
        )
        self._resolver_matcher.add_many(
            resolvers, True, include_subdomains=True
        )
        self._resolver_ips: frozenset[str] = frozenset(
            _normalize_ip(ip) for ip in ips
        )

    @property
    def canary_domains(self) -> frozenset[str]:
        """Trả về tập bất biến các Canary Domain đang theo dõi."""
        return self._canary_matcher.patterns

    @property
    def resolver_domains(self) -> frozenset[str]:
        """Trả về tập bất biến các DoH Resolver Domain đang chặn."""
        return self._resolver_matcher.patterns

    @property
    def resolver_ips(self) -> frozenset[str]:
        """Trả về tập bất biến các địa chỉ IP DoH Resolver cần chặn."""
        return self._resolver_ips

    def is_canary(self, domain: str) -> bool:
        """Kiểm tra tên miền có phải Canary Domain vô hiệu hóa DoH không."""
        return self._canary_matcher.is_match(domain)

    def is_doh_resolver(self, domain: str) -> bool:
        """Kiểm tra tên miền có thuộc danh sách máy chủ DoH công cộng không."""
        return self._resolver_matcher.is_match(domain)

    def is_doh_ip(self, ip_address: str) -> bool:
        """Kiểm tra IP có thuộc danh sách máy chủ DoH (IPv4/IPv6) không."""
        try:
            normalized = _normalize_ip(ip_address)
        except ValueError:
            return False
        return normalized in self._resolver_ips

    def build_canary_nxdomain(self, req: DNSRecord) -> bytes:
        """
        Tạo phản hồi NXDOMAIN (RCODE=3, ANCOUNT=0) cho Canary Domain.
        Bắt buộc trả NXDOMAIN thay vì 0.0.0.0 để trình duyệt tắt DoH.
        """
        reply = req.reply()
        reply.header.aa = 1
        reply.header.rcode = RCODE.NXDOMAIN
        return bytes(reply.pack())

    def build_resolver_block(self, req: DNSRecord) -> bytes:
        """Chặn máy chủ DoH: A -> 0.0.0.0, AAAA -> ::, khác -> NXDOMAIN."""
        reply = req.reply()
        reply.header.aa = 1
        if req.q.qtype == QTYPE.A:
            reply.add_answer(
                RR(
                    rname=req.q.qname,
                    rtype=QTYPE.A,
                    rclass=1,
                    ttl=self.ttl,
                    rdata=A("0.0.0.0"),
                )
            )
        elif req.q.qtype == QTYPE.AAAA:
            reply.add_answer(
                RR(
                    rname=req.q.qname,
                    rtype=QTYPE.AAAA,
                    rclass=1,
                    ttl=self.ttl,
                    rdata=AAAA("::"),
                )
            )
        else:
            reply.header.rcode = RCODE.NXDOMAIN
        return bytes(reply.pack())

    def handle_query(self, req: DNSRecord) -> bytes | None:
        """
        Kiểm tra và xử lý truy vấn DNS liên quan đến DoH.
        Trả về gói phản hồi nhị phân nếu bị chặn, hoặc None để đi tiếp.
        """
        if not req.questions:
            return None

        domain = normalize_domain(str(req.q.qname))
        qtype_name = QTYPE.get(req.q.qtype, str(req.q.qtype))

        if self.is_canary(domain):
            logger.info(
                "[DOH-CANARY] %s (%s) -> NXDOMAIN", domain, qtype_name
            )
            return self.build_canary_nxdomain(req)

        if self.is_doh_resolver(domain):
            logger.info(
                "[DOH-BLOCKED] %s (%s) -> Blocked DoH Resolver",
                domain,
                qtype_name,
            )
            return self.build_resolver_block(req)

        return None
