"""
OpenGuard Kids - Cưỡng chế Tìm kiếm An toàn (SafeSearch CNAME Rewrite - F2).
Phân hệ: agent/network/safesearch.py (TV2 - Phú).

Tuân thủ:
- F2: Đánh chặn truy vấn DNS tìm kiếm tới Google, Bing, YouTube, DuckDuckGo
  và thực hiện CNAME Rewrite về cổng an toàn theo khuyến nghị chính thức:
    * Google     -> forcesafesearch.google.com
    * Bing       -> strict.bing.com
    * YouTube    -> restrict.youtube.com (hoặc restrictmoderate.youtube.com)
    * DuckDuckGo -> safe.duckduckgo.com
- Hỗ trợ wildcard *.google.com và *.google.com.vn kết hợp danh sách ngoại trừ
  phủ cả subdomain (Maps/Forms/Gemini/Photos/Classroom/Docs...) để không làm
  gián đoạn dịch vụ học tập.
- NT2: Chỉ ghi log tên miền thuần (FQDN), không thu thập từ khóa tìm kiếm.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable

from dnslib import CNAME, QTYPE, RR, DNSRecord

from agent.network.domain_matcher import DomainMatcher, normalize_domain

logger = logging.getLogger("OGK-SafeSearch")

GOOGLE_SAFESEARCH_TARGET: str = "forcesafesearch.google.com"
BING_SAFESEARCH_TARGET: str = "strict.bing.com"
YOUTUBE_STRICT_TARGET: str = "restrict.youtube.com"
YOUTUBE_MODERATE_TARGET: str = "restrictmoderate.youtube.com"
DUCKDUCKGO_SAFESEARCH_TARGET: str = "safe.duckduckgo.com"

# Ngoại trừ các cổng đích (chống lặp vô hạn) và dịch vụ học tập/tiện ích Google
# (miễn trừ luôn cả subdomain nhờ DomainMatcher.add_exclusion)
DEFAULT_SAFESEARCH_EXCLUSIONS: frozenset[str] = frozenset(
    {
        GOOGLE_SAFESEARCH_TARGET,
        BING_SAFESEARCH_TARGET,
        YOUTUBE_STRICT_TARGET,
        YOUTUBE_MODERATE_TARGET,
        DUCKDUCKGO_SAFESEARCH_TARGET,
        "accounts.google.com",
        "apis.google.com",
        "calendar.google.com",
        "classroom.google.com",
        "docs.google.com",
        "drive.google.com",
        "fonts.google.com",
        "forms.google.com",
        "gemini.google.com",
        "mail.google.com",
        "maps.google.com",
        "meet.google.com",
        "photos.google.com",
        "play.google.com",
        "scholar.google.com",
        "sites.google.com",
        "translate.google.com",
    }
)

TargetResolver = Callable[[str, int], list[RR]]


def build_default_rules(youtube_mode: str = "strict") -> dict[str, str]:
    """Tạo bảng quy tắc CNAME Rewrite mặc định cho 4 công cụ tìm kiếm."""
    if youtube_mode == "strict":
        yt_target = YOUTUBE_STRICT_TARGET
    elif youtube_mode == "moderate":
        yt_target = YOUTUBE_MODERATE_TARGET
    else:
        raise ValueError(
            "youtube_mode must be 'strict' or 'moderate', "
            f"got {youtube_mode!r}"
        )

    return {
        # Google Search (wildcard *.google.com kèm ngoại trừ dịch vụ học tập)
        "google.com": GOOGLE_SAFESEARCH_TARGET,
        "*.google.com": GOOGLE_SAFESEARCH_TARGET,
        "www.google.com": GOOGLE_SAFESEARCH_TARGET,
        "images.google.com": GOOGLE_SAFESEARCH_TARGET,
        "video.google.com": GOOGLE_SAFESEARCH_TARGET,
        "encrypted.google.com": GOOGLE_SAFESEARCH_TARGET,
        "google.com.vn": GOOGLE_SAFESEARCH_TARGET,
        "*.google.com.vn": GOOGLE_SAFESEARCH_TARGET,
        "www.google.com.vn": GOOGLE_SAFESEARCH_TARGET,
        "images.google.com.vn": GOOGLE_SAFESEARCH_TARGET,
        # Bing Search
        "bing.com": BING_SAFESEARCH_TARGET,
        "www.bing.com": BING_SAFESEARCH_TARGET,
        "cn.bing.com": BING_SAFESEARCH_TARGET,
        # YouTube Restricted Mode
        "youtube.com": yt_target,
        "www.youtube.com": yt_target,
        "m.youtube.com": yt_target,
        "youtubei.googleapis.com": yt_target,
        "youtube.googleapis.com": yt_target,
        "www.youtube-nocookie.com": yt_target,
        # DuckDuckGo SafeSearch
        "duckduckgo.com": DUCKDUCKGO_SAFESEARCH_TARGET,
        "www.duckduckgo.com": DUCKDUCKGO_SAFESEARCH_TARGET,
        "start.duckduckgo.com": DUCKDUCKGO_SAFESEARCH_TARGET,
        "html.duckduckgo.com": DUCKDUCKGO_SAFESEARCH_TARGET,
        "lite.duckduckgo.com": DUCKDUCKGO_SAFESEARCH_TARGET,
    }


class SafeSearchEnforcer:
    """Bộ cưỡng chế SafeSearch bằng bản ghi CNAME Rewrite qua DomainMatcher."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        youtube_mode: str = "strict",
        rules: dict[str, str] | None = None,
        exclusions: Iterable[str] | None = None,
        target_resolver: TargetResolver | None = None,
        ttl: int = 60,
    ) -> None:
        """Khởi tạo bộ cưỡng chế SafeSearch với bảng luật và resolver đích."""
        if ttl <= 0:
            raise ValueError("ttl must be a positive integer.")

        self.enabled: bool = enabled
        self.ttl: int = ttl
        self._target_resolver = target_resolver
        self._matcher: DomainMatcher[str] = DomainMatcher()

        active_rules = (
            build_default_rules(youtube_mode=youtube_mode)
            if rules is None
            else rules
        )
        for pattern, target in active_rules.items():
            clean_target = normalize_domain(target)
            if not clean_target:
                raise ValueError(f"Invalid SafeSearch target: {target!r}")
            self._matcher.add(pattern, clean_target)
            # Tự động miễn trừ chính tên miền đích để chống vòng lặp DNS
            self._matcher.add_exclusion(clean_target, include_subdomains=True)

        active_exclusions = (
            DEFAULT_SAFESEARCH_EXCLUSIONS
            if exclusions is None
            else exclusions
        )
        self._matcher.add_exclusions(
            active_exclusions, include_subdomains=True
        )

    @property
    def matcher(self) -> DomainMatcher[str]:
        """Trả về đối tượng DomainMatcher đang dùng cho SafeSearch."""
        return self._matcher

    def get_target(self, domain: str) -> str | None:
        """Trả tên miền SafeSearch đích nếu cần cưỡng chế, ngược lại None."""
        if not self.enabled:
            return None
        return self._matcher.match(domain)

    def is_enforced(self, domain: str) -> bool:
        """Kiểm tra tên miền có thuộc diện cưỡng chế SafeSearch hay không."""
        return self.get_target(domain) is not None

    def build_cname_response(self, req: DNSRecord, target: str) -> bytes:
        """
        Tạo gói phản hồi CNAME Rewrite sang cổng SafeSearch an toàn.
        Nếu truy vấn là A/AAAA và có target_resolver, đính kèm thêm bản ghi
        IP của tên miền đích vào Answer Section (không trả NXDOMAIN cho AAAA).
        """
        reply = req.reply()
        reply.header.aa = 1
        target_fqdn = target.rstrip(".") + "."

        reply.add_answer(
            RR(
                rname=req.q.qname,
                rtype=QTYPE.CNAME,
                rclass=1,
                ttl=self.ttl,
                rdata=CNAME(target_fqdn),
            )
        )

        if (
            req.q.qtype in (QTYPE.A, QTYPE.AAAA)
            and self._target_resolver is not None
        ):
            try:
                resolved = self._target_resolver(target, int(req.q.qtype))
                for rr in resolved:
                    reply.add_answer(rr)
            except Exception as err:  # noqa: BLE001
                logger.warning(
                    "Không thể phân giải địa chỉ đích %s: %s", target, err
                )

        return bytes(reply.pack())

    def handle_query(self, req: DNSRecord) -> bytes | None:
        """
        Xử lý truy vấn DNS: trả gói CNAME Rewrite nếu khớp luật SafeSearch,
        ngược lại trả None để DNS Proxy xử lý tiếp.
        """
        if not req.questions:
            return None

        domain = normalize_domain(str(req.q.qname))
        target = self.get_target(domain)
        if target is None:
            return None

        qtype_name = QTYPE.get(req.q.qtype, str(req.q.qtype))
        logger.info(
            "[SAFESEARCH-CNAME] %s (%s) -> %s", domain, qtype_name, target
        )
        return self.build_cname_response(req, target)
