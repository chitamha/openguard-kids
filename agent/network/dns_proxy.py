"""
OpenGuard Kids - Local DNS Proxy Engine (UDP 53) (PoC 2 & SafeSearch).
Phân hệ: agent/network/dns_proxy.py (TV2 - Phú).

Tuân thủ:
- RFC 1035: Cấu trúc gói tin DNS chuẩn (Header 12 bytes, Question, Answer),
  từ chối gói sai Question (QDCOUNT!=1) hoặc QNAME lỗi bằng RCODE.FORMERR,
  đối chiếu Transaction ID & địa chỉ upstream, hỗ trợ TCP fallback (TC=1).
- NT2: Data Minimization (chỉ phân giải FQDN thuần, sự kiện web_blocked không
  chứa URL/Path/Query).
- NT6: Quyền miễn trừ tối thượng cho Cứu nạn khẩn cấp & Bảo vệ trẻ em
  (Whitelist 111 - đúng 7 miền bất biến) và miễn chặn tên miền/IP Cloud VPS.
- F2 / M1:
  * Chặn Canary Domain DoH (use-application-dns.net, _dns.resolver.arpa) và
    DoH resolvers qua agent/enforcers/doh_blocker.py.
  * DNS Sinkhole (0.0.0.0 cho A, :: cho AAAA, NXDOMAIN cho bản ghi khác).
  * Hỗ trợ QUOTA_LIMITED và ALLOW_WITH_SCHEDULE theo ma trận lịch.
  * Cưỡng chế SafeSearch CNAME Rewrite qua agent/network/safesearch.py.
  * Xử lý đa luồng bằng ThreadPoolExecutor & chống crash WinError 10054.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import socket
import struct
import sys
import threading
import time
import urllib.parse
from collections import deque
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from dnslib import AAAA, QTYPE, RCODE, RR, A, DNSBuffer, DNSHeader, DNSRecord

from agent.enforcers.doh_blocker import DoHBlocker
from agent.network.domain_matcher import DomainMatcher, normalize_domain
from agent.network.safesearch import SafeSearchEnforcer

logger = logging.getLogger("OGK-DNSProxy")

# Số lần tối đa đọc bỏ qua gói phản hồi lệch nguồn/TxID từ upstream
MAX_UPSTREAM_ATTEMPTS: int = 3
DEFAULT_UPSTREAM_TIMEOUT: float = 2.5
DEFAULT_MAX_WORKERS: int = 16
DEFAULT_MAX_BLOCKED_EVENTS: int = 10_000
DEFAULT_SOCKET_POLL_TIMEOUT: float = 0.5
DEFAULT_NEGATIVE_CACHE_TTL: int = 30
DEFAULT_ERROR_CACHE_TTL: int = 5
DEFAULT_MAX_TARGET_CACHE: int = 256
DEFAULT_IPV6_HOST: str = "::1"
DEFAULT_FALLBACK_PORT: int = 5354

# 1. Danh sách Miễn chặn Vĩnh viễn (Nguyên tắc NT6 - đúng 7 miền bất biến)
EMERGENCY_WHITELIST: frozenset[str] = frozenset(
    {
        "111.vn",
        "tongdai111.vn",
        "hoctructuyen.tongdai111.vn",
        "bocongan.gov.vn",
        "moh.gov.vn",
        "khonggianmang.vn",
        "unicef.org",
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


def _utc_now_iso() -> str:
    """Trả về mốc thời gian UTC ISO 8601 đuôi 'Z' theo docs/API_SPECS.md."""
    return (
        datetime.now(UTC)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _read_server_url_from_config(
    config_path: str | Path | None = None,
) -> str:
    """Đọc trường server_url thuần từ config.json khi chưa đặt biến ENV."""
    path = (
        Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
        / "OpenGuardKids"
        / "config.json"
        if config_path is None
        else Path(config_path)
    )
    if not path.is_file():
        return ""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    if not isinstance(data, dict):
        return ""
    return str(data.get("server_url") or "").strip()


def _parse_server_exempt(
    server_url: str | None,
) -> tuple[str | None, str | None]:
    """Trích xuất (domain, ip) của Cloud VPS từ OGK_SERVER_URL để miễn chặn."""
    if not server_url:
        return None, None
    cleaned = server_url.strip()
    if not cleaned:
        return None, None
    try:
        direct_ip = ipaddress.ip_address(cleaned.strip("[]"))
        return None, str(direct_ip)
    except ValueError:
        pass
    candidate = cleaned if "://" in cleaned else f"http://{cleaned}"
    parsed = urllib.parse.urlsplit(candidate)
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return None, None
    try:
        return None, str(ipaddress.ip_address(host))
    except ValueError:
        norm = normalize_domain(host)
        return (norm, None) if norm else (None, None)


def _build_formerr(txid: int) -> bytes:
    """Tạo gói DNS phản hồi RCODE=FORMERR theo RFC 1035."""
    reply = DNSRecord(
        DNSHeader(
            id=txid,
            qr=1,
            aa=1,
            ra=1,
            rcode=RCODE.FORMERR,
        )
    )
    return bytes(reply.pack())


def _recv_exact(sock: socket.socket, length: int) -> bytes:
    """Đọc chính xác số byte yêu cầu từ kết nối DNS TCP (RFC 1035 4.2.2)."""
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise OSError("Unexpected EOF from upstream TCP socket.")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


@dataclass(frozen=True)
class BlockedDomainEvent:
    """Bản ghi sự kiện web_blocked chuẩn NT2 (chỉ lưu FQDN thuần)."""

    subject: str
    qtype: str
    reason: str
    timestamp: str
    event_type: str = "web_blocked"

    def to_event_payload(self) -> dict[str, object]:
        """Xuất dict sự kiện chuẩn NT2 khớp API /api/v1/events/batch."""
        return {
            "event_type": self.event_type,
            "subject": self.subject,
            "duration_sec": 0,
            "timestamp": self.timestamp,
        }


class LocalDNSProxy:
    """
    Máy chủ DNS Proxy cục bộ hỗ trợ NT6 Whitelist, DoH Blocker, DNS Sinkhole,
    SafeSearch CNAME Rewrite, Forwarding kiểm chứng TxID và xử lý đa luồng.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 53,
        upstream: str = "8.8.8.8",
        blacklist: Iterable[str] | None = None,
        whitelist: Iterable[str] | None = None,
        *,
        host_v6: str | None = DEFAULT_IPV6_HOST,
        quota_limited: Iterable[str] | None = None,
        quota_exceeded: bool = False,
        schedule_limited: Iterable[str] | None = None,
        schedule_restricted: bool = False,
        server_url: str | None = None,
        auto_whitelist_server: bool = True,
        config_path: str | Path | None = None,
        upstream_port: int = 53,
        upstream_timeout: float = DEFAULT_UPSTREAM_TIMEOUT,
        doh_blocker: DoHBlocker | None = None,
        safesearch: SafeSearchEnforcer | None = None,
        safesearch_enabled: bool = True,
        resolve_safesearch_target: bool = True,
        negative_cache_ttl: int = DEFAULT_NEGATIVE_CACHE_TTL,
        max_target_cache_entries: int = DEFAULT_MAX_TARGET_CACHE,
        max_workers: int = DEFAULT_MAX_WORKERS,
        max_blocked_events: int = DEFAULT_MAX_BLOCKED_EVENTS,
        on_blocked: Callable[[BlockedDomainEvent], None] | None = None,
    ) -> None:
        """Khởi tạo DNS Proxy với các bộ lọc và cấu hình lắng nghe UDP."""
        if not 0 <= port <= 65535:
            raise ValueError(f"port must be in 0..65535, got {port}")
        if not 1 <= upstream_port <= 65535:
            raise ValueError(
                f"upstream_port must be in 1..65535, got {upstream_port}"
            )
        try:
            ipaddress.IPv4Address(upstream)
        except ValueError as err:
            raise ValueError(
                f"Invalid upstream IPv4 address: {upstream!r}"
            ) from err
        if upstream_timeout <= 0:
            raise ValueError("upstream_timeout must be positive.")
        if negative_cache_ttl < 0:
            raise ValueError("negative_cache_ttl must be non-negative.")
        if max_target_cache_entries <= 0:
            raise ValueError(
                "max_target_cache_entries must be a positive integer."
            )
        if max_workers <= 0:
            raise ValueError("max_workers must be a positive integer.")
        if max_blocked_events <= 0:
            raise ValueError("max_blocked_events must be a positive integer.")

        cleaned_v6 = host_v6.strip() if host_v6 is not None else ""
        if cleaned_v6:
            try:
                normalized_v6: str | None = str(
                    ipaddress.IPv6Address(cleaned_v6)
                )
            except ValueError as err:
                raise ValueError(
                    f"Invalid IPv6 listen address: {host_v6!r}"
                ) from err
        else:
            normalized_v6 = None

        self.host: str = host
        self.host_v6: str | None = normalized_v6
        self.port: int = port
        self._bound_port: int = port
        self._bound_port_v6: int | None = None
        self.upstream: str = upstream
        self.upstream_port: int = upstream_port
        self.upstream_timeout: float = float(upstream_timeout)
        self._negative_cache_ttl: int = negative_cache_ttl
        self._max_target_cache_entries: int = max_target_cache_entries
        self.max_workers: int = max_workers
        self._on_blocked = on_blocked
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._ready_event = threading.Event()

        self._whitelist_matcher: DomainMatcher[bool] = DomainMatcher()
        self._blacklist_matcher: DomainMatcher[bool] = DomainMatcher()
        self._quota_matcher: DomainMatcher[bool] = DomainMatcher()
        self._schedule_matcher: DomainMatcher[bool] = DomainMatcher()
        self._quota_exceeded: bool = quota_exceeded
        self._schedule_restricted: bool = schedule_restricted
        self._paused: bool = False
        self._server_exempt_domains: set[str] = set()
        self._server_exempt_ips: set[str] = set()

        # NT6: Luôn nạp sẵn EMERGENCY_WHITELIST bất biến làm nền tối thượng
        self._whitelist_matcher.add_many(
            EMERGENCY_WHITELIST, True, include_subdomains=True
        )
        effective_server_url = (
            server_url
            if server_url is not None
            else (
                os.environ.get("OGK_SERVER_URL", "").strip()
                or _read_server_url_from_config(config_path)
                if auto_whitelist_server
                else ""
            )
        )
        if effective_server_url:
            self.set_server_url(effective_server_url)
        if whitelist is not None:
            self._whitelist_matcher.add_many(
                whitelist, True, include_subdomains=True
            )

        initial_blacklist = (
            DEFAULT_BLACKLIST if blacklist is None else blacklist
        )
        self._blacklist_matcher.add_many(
            initial_blacklist, True, include_subdomains=True
        )
        if quota_limited is not None:
            self._quota_matcher.add_many(
                quota_limited, True, include_subdomains=True
            )
        if schedule_limited is not None:
            self._schedule_matcher.add_many(
                schedule_limited, True, include_subdomains=True
            )

        self.doh_blocker: DoHBlocker = (
            DoHBlocker() if doh_blocker is None else doh_blocker
        )
        self._target_cache: dict[tuple[str, int], tuple[float, list[RR]]] = {}
        self._blocked_events: deque[BlockedDomainEvent] = deque(
            maxlen=max_blocked_events
        )
        self._allowed_queries: deque[str] = deque(maxlen=max_blocked_events)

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
    def bound_port(self) -> int:
        """Trả về cổng UDP thực tế đang bind (hữu ích khi port=0)."""
        return self._bound_port

    @property
    def bound_port_v6(self) -> int | None:
        """Trả về cổng UDP IPv6 thực tế đang bind (hoặc None nếu tắt)."""
        return self._bound_port_v6

    @property
    def whitelist(self) -> frozenset[str]:
        """Trả về tập bất biến các tên miền nằm trong Whitelist NT6."""
        with self._lock:
            return self._whitelist_matcher.patterns

    @property
    def blacklist(self) -> frozenset[str]:
        """Trả về tập bất biến các tên miền đang bị chặn."""
        with self._lock:
            return self._blacklist_matcher.patterns

    @property
    def quota_limited(self) -> frozenset[str]:
        """Trả về tập bất biến các tên miền thuộc nhóm QUOTA_LIMITED."""
        with self._lock:
            return self._quota_matcher.patterns

    @property
    def schedule_limited(self) -> frozenset[str]:
        """Trả về tập bất biến các tên miền thuộc ALLOW_WITH_SCHEDULE."""
        with self._lock:
            return self._schedule_matcher.patterns

    @property
    def server_exempt_domains(self) -> frozenset[str]:
        """Trả về tên miền Cloud VPS được tự động miễn chặn."""
        with self._lock:
            return frozenset(self._server_exempt_domains)

    @property
    def server_exempt_ips(self) -> frozenset[str]:
        """Trả về địa chỉ IP Cloud VPS được tự động miễn chặn."""
        with self._lock:
            return frozenset(self._server_exempt_ips)

    @property
    def blocked_events(self) -> tuple[BlockedDomainEvent, ...]:
        """Trả về lịch sử bất biến các sự kiện web_blocked trong bộ nhớ."""
        with self._lock:
            return tuple(self._blocked_events)

    def set_paused(self, paused: bool) -> None:
        """Tạm dừng lọc DNS khi bật chế độ tạm nghỉ của phụ huynh."""
        with self._lock:
            self._paused = bool(paused)

    @property
    def is_paused(self) -> bool:
        """Trả về True khi DNS Proxy đang tạm nghỉ theo phụ huynh."""
        with self._lock:
            return self._paused

    def set_quota_exceeded(self, exceeded: bool) -> None:
        """Bật/tắt chế độ chặn nhóm tên miền QUOTA_LIMITED khi hết giờ."""
        with self._lock:
            self._quota_exceeded = bool(exceeded)

    def is_quota_limited(self, domain: str) -> bool:
        """Kiểm tra tên miền có thuộc nhóm áp dụng hạn mức Quota không."""
        with self._lock:
            return self._quota_matcher.is_match(domain)

    def set_schedule_restricted(self, restricted: bool) -> None:
        """Bật/tắt chế độ chặn nhóm ALLOW_WITH_SCHEDULE khi ngoài lịch."""
        with self._lock:
            self._schedule_restricted = bool(restricted)

    def is_schedule_limited(self, domain: str) -> bool:
        """Kiểm tra tên miền có thuộc nhóm ALLOW_WITH_SCHEDULE không."""
        with self._lock:
            return self._schedule_matcher.is_match(domain)

    def set_server_url(self, server_url: str | None) -> None:
        """Cập nhật tên miền/IP Cloud VPS tự động miễn chặn để giữ kết nối."""
        exempt_dom, exempt_ip = _parse_server_exempt(server_url)
        with self._lock:
            for old_dom in self._server_exempt_domains:
                if old_dom not in EMERGENCY_WHITELIST:
                    self._whitelist_matcher.remove(old_dom)
            self._server_exempt_domains.clear()
            self._server_exempt_ips.clear()
            if exempt_dom is not None:
                self._server_exempt_domains.add(exempt_dom)
                if exempt_dom not in EMERGENCY_WHITELIST:
                    self._whitelist_matcher.add(
                        exempt_dom, True, include_subdomains=False
                    )
            if exempt_ip is not None:
                self._server_exempt_ips.add(exempt_ip)

    def is_server_exempt(self, host: str) -> bool:
        """Kiểm tra tên miền hoặc IP có trùng Cloud VPS đang miễn chặn."""
        cleaned = host.strip().lower().strip("[]").removesuffix(".")
        if not cleaned:
            return False
        with self._lock:
            if cleaned in self._server_exempt_domains:
                return True
            if self._server_exempt_ips:
                try:
                    norm_ip = str(ipaddress.ip_address(cleaned))
                except ValueError:
                    return False
                return norm_ip in self._server_exempt_ips
            return False

    @staticmethod
    def normalize(qname: str) -> str:
        """Chuẩn hóa tên miền về dạng chữ thường và xóa dấu chấm ở cuối."""
        return normalize_domain(qname)

    def add_whitelisted_domain(self, domain: str) -> None:
        """Bổ sung tên miền (và subdomain) vào danh sách miễn trừ."""
        with self._lock:
            self._whitelist_matcher.add(domain, True, include_subdomains=True)

    def replace_whitelisted_domains(self, domains: Iterable[str]) -> None:
        """Cập nhật danh sách trắng SYNC_POLICY nhưng luôn giữ NT6 & VPS."""
        with self._lock:
            self._whitelist_matcher.clear()
            self._whitelist_matcher.add_many(
                EMERGENCY_WHITELIST, True, include_subdomains=True
            )
            self._whitelist_matcher.add_many(
                self._server_exempt_domains - EMERGENCY_WHITELIST,
                True,
                include_subdomains=False,
            )
            self._whitelist_matcher.add_many(
                domains, True, include_subdomains=True
            )

    def add_blocked_domain(self, domain: str) -> None:
        """Bổ sung tên miền (và subdomain) vào danh sách chặn."""
        with self._lock:
            self._blacklist_matcher.add(domain, True, include_subdomains=True)

    def remove_blocked_domain(self, domain: str) -> bool:
        """Gỡ một tên miền khỏi danh sách chặn (phục vụ mở khóa/SYNC)."""
        with self._lock:
            return self._blacklist_matcher.remove(domain)

    def replace_blocked_domains(self, domains: Iterable[str]) -> None:
        """Thay thế toàn bộ danh sách chặn khi đồng bộ SYNC_POLICY mới."""
        with self._lock:
            self._blacklist_matcher.clear()
            self._blacklist_matcher.add_many(
                domains, True, include_subdomains=True
            )

    def replace_quota_limited_domains(self, domains: Iterable[str]) -> None:
        """Cập nhật danh sách tên miền giới hạn theo quota hằng ngày."""
        with self._lock:
            self._quota_matcher.clear()
            self._quota_matcher.add_many(
                domains, True, include_subdomains=True
            )

    def replace_schedule_limited_domains(
        self, domains: Iterable[str]
    ) -> None:
        """Cập nhật danh sách tên miền giới hạn theo lịch khung giờ."""
        with self._lock:
            self._schedule_matcher.clear()
            self._schedule_matcher.add_many(
                domains, True, include_subdomains=True
            )

    def drain_allowed_queries(self) -> list[str]:
        """Successful address lookups, without inferring website dwell time."""
        with self._lock:
            queries = list(self._allowed_queries)
            self._allowed_queries.clear()
            return queries

    def drain_blocked_events(self) -> list[BlockedDomainEvent]:
        """Lấy và làm sạch hàng đợi sự kiện web_blocked để gửi theo lô."""
        with self._lock:
            pending = list(self._blocked_events)
            self._blocked_events.clear()
            return pending

    def _record_blocked(
        self, domain: str, qtype_name: str, reason: str
    ) -> BlockedDomainEvent:
        """Ghi nhận sự kiện web_blocked chuẩn NT2 và gọi callback nếu có."""
        event = BlockedDomainEvent(
            subject=domain,
            qtype=qtype_name,
            reason=reason,
            timestamp=_utc_now_iso(),
        )
        with self._lock:
            self._blocked_events.append(event)
        if self._on_blocked is not None:
            try:
                self._on_blocked(event)
            except Exception as err:  # noqa: BLE001
                logger.warning("Lỗi callback on_blocked: %s", err)
        return event

    def is_whitelisted(self, domain: str) -> bool:
        """Kiểm tra tên miền/IP có thuộc Whitelist NT6 hoặc Cloud VPS."""
        if self.is_server_exempt(domain):
            return True
        with self._lock:
            return self._whitelist_matcher.is_match(domain)

    def is_safesearch(self, domain: str) -> bool:
        """Kiểm tra tên miền có thuộc diện cưỡng chế SafeSearch hay không."""
        if (
            self.is_whitelisted(domain)
            or self.doh_blocker.is_canary(domain)
            or self.doh_blocker.is_doh_resolver(domain)
            or self.is_blocked(domain)
        ):
            return False
        return self.safesearch.is_enforced(domain)

    def get_block_reason(self, domain: str) -> str | None:
        """Xác định nguyên nhân chặn cụ thể theo danh sách, quota hay lịch."""
        with self._lock:
            if self._paused:
                return None
        if self.is_whitelisted(domain):
            # NT6 & Cloud VPS: Ưu tiên tối thượng, không bao giờ chặn
            return None
        with self._lock:
            if self._blacklist_matcher.is_match(domain):
                return "blacklist"
            if self._quota_exceeded and self._quota_matcher.is_match(domain):
                return "quota_limited"
            if self._schedule_restricted and (
                self._schedule_matcher.is_match(domain)
            ):
                return "schedule_limited"
            return None

    def is_blocked(self, domain: str) -> bool:
        """Kiểm tra tên miền có nằm trong danh sách cấm hay không."""
        return self.get_block_reason(domain) is not None

    def build_sinkhole(self, req: DNSRecord) -> bytes:
        """
        Tạo gói DNS Response chặn: A -> 0.0.0.0, AAAA -> ::, khác -> NXDOMAIN.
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
        elif req.q.qtype == QTYPE.AAAA:
            reply.add_answer(
                RR(
                    rname=req.q.qname,
                    rtype=QTYPE.AAAA,
                    rclass=1,
                    ttl=60,
                    rdata=AAAA("::"),
                )
            )
        else:
            reply.header.rcode = RCODE.NXDOMAIN
        return bytes(reply.pack())

    def build_safesearch(self, req: DNSRecord) -> bytes:
        """Tạo gói DNS Response CNAME Rewrite cho tên miền SafeSearch."""
        response = self.safesearch.handle_query(req)
        if response is None:
            domain = self.normalize(str(req.q.qname))
            raise ValueError(f"Domain is not under SafeSearch: {domain!r}")
        return response

    def _is_valid_upstream_response(
        self,
        parsed: DNSRecord,
        req: DNSRecord,
        expected_qname: str,
        expected_qtype: int | None,
    ) -> bool:
        """Đối chiếu QR=1, TxID và Question (RFC 5452) chống spoofing."""
        if parsed.header.qr != 1:
            logger.warning("Bỏ qua gói upstream không phải DNS Response.")
            return False
        if parsed.header.id != req.header.id:
            logger.warning(
                "Bỏ qua gói DNS sai Transaction ID: %s != %s",
                parsed.header.id,
                req.header.id,
            )
            return False
        if expected_qtype is not None and parsed.questions:
            resp_qname = self.normalize(str(parsed.q.qname))
            if (
                resp_qname != expected_qname
                or parsed.q.qtype != expected_qtype
            ):
                logger.warning(
                    "Bỏ qua gói DNS lệch Question: %s (%s) != %s (%s)",
                    resp_qname,
                    parsed.q.qtype,
                    expected_qname,
                    expected_qtype,
                )
                return False
        return True

    def _forward_upstream_tcp(
        self,
        raw_query: bytes,
        req: DNSRecord,
        expected_qname: str,
        expected_qtype: int | None,
        timeout: float,
    ) -> bytes:
        """Truy vấn lại qua TCP (RFC 1035 4.2.2) khi gói UDP bị cắt (TC=1)."""
        addr = (self.upstream, self.upstream_port)
        framed = struct.pack("!H", len(raw_query)) + raw_query
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp_sock:
            tcp_sock.settimeout(max(0.1, timeout))
            tcp_sock.connect(addr)
            tcp_sock.sendall(framed)
            len_bytes = _recv_exact(tcp_sock, 2)
            resp_len = int(struct.unpack("!H", len_bytes)[0])
            if resp_len <= 0:
                raise OSError("Empty TCP DNS response frame.")
            tcp_data = _recv_exact(tcp_sock, resp_len)
        parsed = DNSRecord.parse(tcp_data)
        if not self._is_valid_upstream_response(
            parsed, req, expected_qname, expected_qtype
        ):
            raise OSError("Upstream TCP response validation failed.")
        return tcp_data

    def forward_upstream(self, raw_query: bytes, req: DNSRecord) -> bytes:
        """
        Chuyển tiếp gói tin DNS truy vấn lên Upstream Resolver
        (mặc định 8.8.8.8:53), đối chiếu nguồn, QR, TxID, Question và tự động
        chuyển sang TCP fallback khi nhận cờ cắt ngắn TC=1.
        """
        expected_addr = (self.upstream, self.upstream_port)
        expected_qname = (
            self.normalize(str(req.q.qname)) if req.questions else ""
        )
        expected_qtype = int(req.q.qtype) if req.questions else None
        deadline = time.monotonic() + self.upstream_timeout

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up_sock:
            up_sock.settimeout(self.upstream_timeout)
            try:
                up_sock.sendto(raw_query, expected_addr)
                for attempt in range(MAX_UPSTREAM_ATTEMPTS):
                    if attempt > 0:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise TimeoutError("Upstream deadline exceeded")
                        up_sock.settimeout(remaining)
                    resp_data, resp_addr = up_sock.recvfrom(4096)
                    if resp_addr != expected_addr:
                        logger.warning(
                            "Bỏ qua gói DNS sai nguồn upstream: %s",
                            resp_addr,
                        )
                        continue
                    try:
                        parsed = DNSRecord.parse(resp_data)
                    except Exception:  # noqa: BLE001
                        logger.warning(
                            "Bỏ qua gói phản hồi upstream lỗi định dạng."
                        )
                        continue
                    if not self._is_valid_upstream_response(
                        parsed, req, expected_qname, expected_qtype
                    ):
                        continue
                    if parsed.header.tc == 1:
                        rem = deadline - time.monotonic()
                        try:
                            return self._forward_upstream_tcp(
                                raw_query,
                                req,
                                expected_qname,
                                expected_qtype,
                                rem,
                            )
                        except Exception as err:  # noqa: BLE001
                            logger.warning(
                                "TCP fallback (TC=1) thất bại: %s", err
                            )
                            return resp_data
                    return resp_data
                raise OSError("Upstream response validation failed")
            except (TimeoutError, OSError) as err:
                logger.warning(
                    "Upstream %s timeout/error: %s", self.upstream, err
                )
                err_reply = req.reply()
                err_reply.header.rcode = RCODE.SERVFAIL
                return bytes(err_reply.pack())

    def _store_target_cache(
        self,
        cache_key: tuple[str, int],
        now: float,
        ttl: int,
        records: list[RR],
    ) -> None:
        """Lưu bản ghi (kể cả negative cache) và giới hạn dung lượng đệm."""
        if ttl <= 0:
            return
        with self._lock:
            expired_keys = [
                key
                for key, (exp, _) in self._target_cache.items()
                if exp <= now
            ]
            for key in expired_keys:
                self._target_cache.pop(key, None)
            while len(self._target_cache) >= self._max_target_cache_entries:
                oldest_key = next(iter(self._target_cache))
                self._target_cache.pop(oldest_key, None)
            self._target_cache[cache_key] = (now + ttl, list(records))

    def resolve_target_records(self, target: str, qtype: int) -> list[RR]:
        """
        Phân giải bản ghi A/AAAA cho tên miền SafeSearch đích từ upstream
        kèm bộ nhớ đệm TTL (bao gồm negative cache cho kết quả rỗng/lỗi).
        """
        cache_key = (target, qtype)
        now = time.monotonic()
        with self._lock:
            cached = self._target_cache.get(cache_key)
            if cached is not None and cached[0] > now:
                if not cached[1]:
                    return []
                rem_ttl = max(1, int(cached[0] - now))
                return [
                    RR(
                        rname=rr.rname,
                        rtype=rr.rtype,
                        rclass=rr.rclass,
                        ttl=min(int(rr.ttl), rem_ttl),
                        rdata=rr.rdata,
                    )
                    for rr in cached[1]
                ]

        qtype_name = QTYPE.get(qtype, "A")
        sub_req = DNSRecord.question(target, qtype_name)
        raw_resp = self.forward_upstream(sub_req.pack(), sub_req)
        parsed = DNSRecord.parse(raw_resp)
        if parsed.header.rcode != RCODE.NOERROR:
            err_ttl = min(self._negative_cache_ttl, DEFAULT_ERROR_CACHE_TTL)
            self._store_target_cache(cache_key, now, err_ttl, [])
            return []

        # Giữ nguyên chuỗi CNAME chain từ tên miền đích tới bản ghi IP cuối
        chain_names: set[str] = {self.normalize(target)}
        expanded = True
        while expanded:
            expanded = False
            for rr in parsed.rr:
                owner = self.normalize(str(rr.rname))
                if rr.rtype == QTYPE.CNAME and owner in chain_names:
                    alias = self.normalize(str(rr.rdata))
                    if alias and alias not in chain_names:
                        chain_names.add(alias)
                        expanded = True

        records: list[RR] = [
            RR(
                rname=rr.rname,
                rtype=rr.rtype,
                rclass=rr.rclass,
                ttl=min(int(rr.ttl), 300),
                rdata=rr.rdata,
            )
            for rr in parsed.rr
            if rr.rtype in (QTYPE.CNAME, qtype)
            and self.normalize(str(rr.rname)) in chain_names
        ]
        if records:
            min_ttl = max(1, min(int(rr.ttl) for rr in records))
            self._store_target_cache(cache_key, now, min_ttl, records)
        else:
            # Negative cache ngắn (mặc định 30s) tránh treo khi thiếu AAAA
            self._store_target_cache(
                cache_key, now, self._negative_cache_ttl, []
            )
        return records

    def handle_packet(self, raw_data: bytes) -> bytes:
        """
        Xử lý gói tin DNS thô theo thứ tự ưu tiên:
        0. Kiểm tra cấu trúc RFC 1035 (QR=1 -> bỏ qua, OPCODE!=0 -> NOTIMP,
           QDCOUNT!=1 hoặc QNAME lỗi -> FORMERR).
        1. Whitelist NT6 & Cloud VPS (miễn trừ tuyệt đối -> forward upstream).
        2. DoH Blocker (Canary -> NXDOMAIN, DoH resolver -> block).
        3. Blacklist Sinkhole (A -> 0.0.0.0, AAAA -> ::, khác -> NXDOMAIN).
        4. SafeSearch CNAME Rewrite (Google, Bing, YouTube, DuckDuckGo).
        5. Tên miền hợp lệ -> forward upstream.
        """
        try:
            req = DNSRecord.parse(raw_data)
        except Exception as err:  # noqa: BLE001
            logger.error("Không thể giải mã gói tin DNS: %s", err)
            return b""

        if req.header.qr != 0:
            logger.warning(
                "[MALFORMED] Bỏ qua gói có cờ QR=1 (không phải DNS Query)."
            )
            return b""

        if req.header.opcode != 0:
            logger.warning(
                "[UNSUPPORTED] Từ chối OPCODE=%d -> NOTIMP",
                req.header.opcode,
            )
            notimp_reply = DNSRecord(
                DNSHeader(
                    id=req.header.id,
                    qr=1,
                    opcode=req.header.opcode,
                    aa=1,
                    ra=1,
                    rcode=RCODE.NOTIMP,
                )
            )
            return bytes(notimp_reply.pack())

        if len(req.questions) != 1:
            logger.warning(
                "[MALFORMED] Gói DNS có QDCOUNT=%d != 1 -> FORMERR",
                len(req.questions),
            )
            return _build_formerr(req.header.id)

        raw_qname = str(req.q.qname)
        domain = self.normalize(raw_qname)
        if raw_qname != "." and not domain:
            logger.warning(
                "[MALFORMED] Gói DNS chứa QNAME không hợp lệ: %r -> FORMERR",
                raw_qname,
            )
            return _build_formerr(req.header.id)

        qtype_name = QTYPE.get(req.q.qtype, str(req.q.qtype))

        # 1. Ưu tiên NT6: Whitelist khẩn cấp (luôn cho phép forward upstream)
        if self.is_paused or self.is_whitelisted(domain):
            logger.info(
                "[WHITELIST-NT6] %s (%s) -> Forward %s",
                domain,
                qtype_name,
                self.upstream,
            )
            return self._allowed_response(domain, req, raw_data)

        # 2. Chặn Canary Domain DoH (NXDOMAIN) & DoH Resolvers
        doh_resp = self.doh_blocker.handle_query(req)
        if doh_resp is not None:
            if not self.doh_blocker.is_canary(
                domain
            ) and self.doh_blocker.is_doh_resolver(domain):
                self._record_blocked(domain, qtype_name, "doh_resolver")
            return doh_resp

        # 3. Chặn theo danh sách / quota / lịch (Sinkhole A -> 0.0.0.0, ::, NX)
        block_reason = self.get_block_reason(domain)
        if block_reason is not None:
            sinkhole_label = {
                QTYPE.A: "0.0.0.0",
                QTYPE.AAAA: "::",
            }.get(req.q.qtype, "NXDOMAIN")
            logger.info(
                "[BLOCKED:%s] %s (%s) -> Sinkhole %s",
                block_reason,
                domain,
                qtype_name,
                sinkhole_label,
            )
            self._record_blocked(domain, qtype_name, block_reason)
            return self.build_sinkhole(req)

        # 4. Cưỡng chế SafeSearch bằng CNAME Rewrite
        safesearch_resp = self.safesearch.handle_query(req)
        if safesearch_resp is not None:
            logger.info(
                "[SAFESEARCH] %s (%s) -> CNAME Rewrite",
                domain or ".",
                qtype_name,
            )
            return self._allowed_response(
                domain, req, raw_data, safesearch_resp
            )

        # 5. Tên miền thông thường hợp lệ: Forward upstream
        logger.info(
            "[ALLOWED] %s (%s) -> Forward %s",
            domain or ".",
            qtype_name,
            self.upstream,
        )
        return self._allowed_response(domain, req, raw_data)

    def _allowed_response(
        self,
        domain: str,
        req: DNSRecord,
        raw_data: bytes,
        response: bytes | None = None,
    ) -> bytes:
        if response is None:
            response = self.forward_upstream(raw_data, req)
        if (
            req.q.qtype in (QTYPE.A, QTYPE.AAAA)
            and "." in domain
            and not self.is_server_exempt(domain)
            and len(response) >= 12
        ):
            header = DNSHeader.parse(DNSBuffer(response))
            if header.rcode == RCODE.NOERROR and header.a and not header.tc:
                with self._lock:
                    self._allowed_queries.append(domain)
        return response

    @classmethod
    def from_seed_file(
        cls,
        seed_path: str | Path,
        *,
        prefer_safesearch: bool = True,
        include_quota_limited: bool = False,
        include_schedule_restricted: bool = False,
        **kwargs: Any,
    ) -> LocalDNSProxy:
        """
        Khởi tạo LocalDNSProxy từ tệp seed JSON (sample_domains.json).

        - Nạp nhóm QUOTA_LIMITED vào bộ lọc quota_limited (chặn ngay nếu
          include_quota_limited=True hoặc khi gọi set_quota_exceeded(True)).
        - Nạp nhóm ALLOW_WITH_SCHEDULE vào bộ lọc schedule_limited (chặn khi
          include_schedule_restricted=True hoặc set_schedule_restricted(True)).
        - Khi prefer_safesearch=True (mặc định), các tên miền thuộc phạm vi
          SafeSearch (như youtube.com) được nhường cho SafeSearchEnforcer
          thay vì bị sinkhole cứng.
        """
        with open(seed_path, encoding="utf-8") as seed_file:
            data: dict[str, Any] = json.load(seed_file)

        whitelist = set(EMERGENCY_WHITELIST)
        for entry in data.get("permanent_whitelist", []):
            whitelist.add(str(entry["domain"]))

        blacklist: set[str] = set()
        quota_limited: set[str] = set()
        schedule_limited: set[str] = set()
        doh_resolvers: set[str] = set()
        for entry in data.get("test_domains", []):
            action = str(entry.get("action", ""))
            dom = str(entry["domain"])
            if action == "BLOCK_BY_DEFAULT":
                blacklist.add(dom)
            elif action == "QUOTA_LIMITED":
                quota_limited.add(dom)
            elif action == "ALLOW_WITH_SCHEDULE":
                schedule_limited.add(dom)
            elif action == "BLOCK_DOH":
                doh_resolvers.add(dom)

        if prefer_safesearch and kwargs.get("safesearch_enabled", True):
            ss_probe = kwargs.get("safesearch") or SafeSearchEnforcer()
            blacklist = {
                dom for dom in blacklist if not ss_probe.is_enforced(dom)
            }

        doh_blocker = DoHBlocker(resolver_domains=doh_resolvers or None)
        return cls(
            blacklist=blacklist,
            whitelist=whitelist,
            quota_limited=quota_limited,
            quota_exceeded=include_quota_limited,
            schedule_limited=schedule_limited,
            schedule_restricted=include_schedule_restricted,
            doh_blocker=doh_blocker,
            **kwargs,
        )

    def wait_until_ready(self, timeout: float = 2.0) -> bool:
        """Chờ cho tới khi socket UDP bind xong và sẵn sàng nhận truy vấn."""
        return self._ready_event.wait(timeout=timeout)

    def stop(self) -> None:
        """Phát tín hiệu dừng vòng lặp UDP một cách an toàn."""
        self._stop_event.set()

    def _serve_datagram(
        self,
        sock: socket.socket,
        data: bytes,
        addr: tuple[Any, ...],
    ) -> None:
        """Xử lý một gói UDP độc lập trong worker thread và gửi phản hồi."""
        try:
            resp = self.handle_packet(data)
        except Exception:
            logger.exception(
                "Lỗi không mong đợi khi xử lý gói DNS từ %s", addr
            )
            return
        if resp:
            try:
                sock.sendto(resp, addr)
            except OSError as err:
                logger.warning(
                    "Không thể gửi phản hồi DNS tới %s: %s", addr, err
                )

    def _serve_socket_loop(
        self,
        sock: socket.socket,
        executor: ThreadPoolExecutor,
    ) -> None:
        """Vòng lặp đọc gói UDP trên 1 socket và chịu lỗi WinError 10054."""
        while not self._stop_event.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except TimeoutError:
                continue
            except ConnectionResetError:
                # Windows UDP ném WinError 10054 khi nhận ICMP Port
                # Unreachable từ client đóng cổng sớm -> bỏ qua an toàn
                logger.debug(
                    "Bỏ qua ConnectionResetError (WinError 10054)."
                )
                continue
            except OSError as err:
                logger.warning("Lỗi đọc UDP socket: %s", err)
                continue
            executor.submit(self._serve_datagram, sock, data, addr)

    def _serve_ipv6_worker(
        self,
        host_v6: str,
        port: int,
        executor: ThreadPoolExecutor,
        ready_evt: threading.Event,
    ) -> None:
        """Mở socket UDP IPv6 [::1]:port và phục vụ song song với IPv4."""
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as v6_sock:
                v6_sock.setsockopt(
                    socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1
                )
                v6_sock.bind((host_v6, port))
                v6_name = v6_sock.getsockname()
                self._bound_port_v6 = (
                    int(v6_name[1])
                    if isinstance(v6_name, tuple) and len(v6_name) >= 2
                    else port
                )
                v6_sock.settimeout(DEFAULT_SOCKET_POLL_TIMEOUT)
                ready_evt.set()
                self._serve_socket_loop(v6_sock, executor)
        except OSError as err:
            logger.warning(
                "Không thể bind DNS IPv6 tại [%s]:%d (%s); "
                "tiếp tục lắng nghe trên IPv4 %s:%d.",
                host_v6,
                port,
                err,
                self.host,
                port,
            )
        finally:
            ready_evt.set()

    def start(self) -> None:
        """Khởi động vòng lặp UDP IPv4 + IPv6 đa luồng chịu WinError 10054."""
        self._stop_event.clear()
        self._ready_event.clear()
        self._bound_port_v6 = None
        v6_thread: threading.Thread | None = None
        with (
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock,
            ThreadPoolExecutor(max_workers=self.max_workers) as executor,
        ):
            try:
                sock.bind((self.host, self.port))
                sock_name = sock.getsockname()
                self._bound_port = (
                    int(sock_name[1])
                    if isinstance(sock_name, tuple) and len(sock_name) >= 2
                    else self.port
                )
                sock.settimeout(DEFAULT_SOCKET_POLL_TIMEOUT)

                if self.host_v6 is not None:
                    v6_ready = threading.Event()
                    v6_thread = threading.Thread(
                        target=self._serve_ipv6_worker,
                        args=(
                            self.host_v6,
                            self._bound_port,
                            executor,
                            v6_ready,
                        ),
                        name="OGK-DNSProxy-IPv6",
                        daemon=True,
                    )
                    v6_thread.start()
                    v6_ready.wait(timeout=1.0)

                self._ready_event.set()
                v6_suffix = (
                    f" & [{self.host_v6}]:{self._bound_port_v6}"
                    if self._bound_port_v6 is not None
                    else ""
                )
                logger.info(
                    "OpenGuard Kids DNS Proxy đang lắng nghe tại UDP %s:%d%s",
                    self.host,
                    self._bound_port,
                    v6_suffix,
                )
                logger.info(
                    "Upstream: %s:%d | Whitelist NT6: %d | Blacklist: %d",
                    self.upstream,
                    self.upstream_port,
                    len(self.whitelist),
                    len(self.blacklist),
                )
                self._serve_socket_loop(sock, executor)
            except KeyboardInterrupt:
                logger.info(
                    "Nhận tín hiệu dừng (Ctrl+C). Đang đóng DNS Proxy..."
                )
            except PermissionError as err:
                logger.error(
                    "Không thể bind cổng %d (%s)! Cổng 53 cần quyền "
                    "Administrator; cổng 5353 thường bị mDNS chiếm — "
                    "hãy chạy Run as Administrator hoặc dùng --port %d.",
                    self.port,
                    err,
                    DEFAULT_FALLBACK_PORT,
                )
                raise
            finally:
                self._stop_event.set()
                if v6_thread is not None:
                    v6_thread.join(timeout=2.0)
                self._bound_port_v6 = None
                self._ready_event.clear()
                logger.info("Socket DNS Proxy đã được giải phóng an toàn.")


def main() -> None:
    """Điểm nhập lệnh chạy trực tiếp từ dòng lệnh."""
    logging.basicConfig(
        level=logging.INFO,
        format="[%(asctime)s] [%(levelname)s] [OGK-DNSProxy] %(message)s",
        datefmt="%H:%M:%S",
    )
    parser = argparse.ArgumentParser(
        description="OpenGuard Kids Local DNS Proxy"
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Địa chỉ IP lắng nghe (mặc định 127.0.0.1)",
    )
    parser.add_argument(
        "--host-v6",
        default=DEFAULT_IPV6_HOST,
        help="Địa chỉ IPv6 lắng nghe song song (mặc định ::1)",
    )
    parser.add_argument(
        "--no-ipv6",
        action="store_true",
        help="Tắt socket IPv6 [::1], chỉ lắng nghe IPv4",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=53,
        help=(
            f"Cổng UDP lắng nghe (mặc định 53, dự phòng "
            f"{DEFAULT_FALLBACK_PORT})"
        ),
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
        host_v6=None if args.no_ipv6 else args.host_v6,
        port=args.port,
        upstream=args.upstream,
        safesearch_enabled=not args.no_safesearch,
    )
    try:
        proxy.start()
    except PermissionError:
        if args.port == 53:
            logger.warning(
                "Không thể bind cổng 53 -> chuyển sang cổng dự phòng %d "
                "(để nghe cổng 53 chuẩn cho nslookup/Wireshark, hãy chạy "
                "PowerShell bằng Run as Administrator).",
                DEFAULT_FALLBACK_PORT,
            )
            proxy.port = DEFAULT_FALLBACK_PORT
            proxy.start()
        else:
            sys.exit(1)


if __name__ == "__main__":
    main()
