"""
Bộ kiểm thử đơn vị toàn diện cho PoC 2 & SafeSearch CNAME Rewrite (TV2 - Phú).
Kiểm thử:
- agent/network/domain_matcher.py (Hash Set + Reversed-Label Trie, Wildcard,
  exclusions theo subdomain, remove/clear)
- agent/enforcers/doh_blocker.py (Canary Domain NXDOMAIN, DDR Chrome/Edge &
  DoH Resolvers, kiểm tra không bị Circular Import khi import độc lập)
- agent/network/safesearch.py (CNAME Rewrite: Google, Bing, YouTube, DDG,
  không ghi đè Maps/Forms/Gemini/Docs)
- agent/network/dns_proxy.py (LocalDNSProxy UDP đa luồng, chống WinError 10054,
  FORMERR cho QDCOUNT=0, kiểm tra TxID/nguồn upstream, sự kiện web_blocked NT2)
"""

from __future__ import annotations

import socket
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from dnslib import QTYPE, RCODE, RR, A, DNSHeader, DNSRecord

# Import DoHBlocker trước agent.network để bảo đảm không có Circular Import
from agent.enforcers import DoHBlocker as ExportedDoHBlocker
from agent.enforcers.doh_blocker import (
    DEFAULT_CANARY_DOMAINS,
    DEFAULT_DOH_RESOLVERS,
    DOH_RESOLVER_IPS,
    DoHBlocker,
)
from agent.network import dns_proxy
from agent.network.dns_proxy import BlockedDomainEvent, LocalDNSProxy
from agent.network.domain_matcher import DomainMatcher, normalize_domain
from agent.network.safesearch import (
    BING_SAFESEARCH_TARGET,
    DUCKDUCKGO_SAFESEARCH_TARGET,
    GOOGLE_SAFESEARCH_TARGET,
    YOUTUBE_MODERATE_TARGET,
    YOUTUBE_STRICT_TARGET,
    SafeSearchEnforcer,
    build_default_rules,
)

SEEDS_PATH = (
    Path(__file__).resolve().parent.parent.parent
    / "server"
    / "app"
    / "seeds"
    / "sample_domains.json"
)


def _make_mock_socket() -> MagicMock:
    """Tạo socket giả lập hỗ trợ context manager ('with socket(...)')."""
    mock_sock = MagicMock()
    mock_sock.__enter__.return_value = mock_sock
    return mock_sock


def _build_a_response(
    domain: str,
    ip: str,
    ttl: int = 120,
    txid: int | None = None,
) -> bytes:
    """Tạo nhanh gói phản hồi DNS bản ghi A cho mock upstream."""
    req = DNSRecord.question(domain, "A")
    if txid is not None:
        req.header.id = txid
    reply = req.reply()
    reply.add_answer(
        RR(
            rname=req.q.qname,
            rtype=QTYPE.A,
            rclass=1,
            ttl=ttl,
            rdata=A(ip),
        )
    )
    return bytes(reply.pack())


class TestPackageExportsAndNoCircularImport:
    """Xác minh export gói sạch và không phát sinh vòng lặp import."""

    def test_enforcers_and_network_lazy_exports(self) -> None:
        """DoHBlocker được export chuẩn; agent.network hỗ trợ nạp lười."""
        import agent.network as agent_network

        assert ExportedDoHBlocker is DoHBlocker
        assert agent_network.LocalDNSProxy is LocalDNSProxy
        assert agent_network.BlockedDomainEvent is BlockedDomainEvent

        with pytest.raises(AttributeError, match="no attribute"):
            agent_network.__getattr__("NonExistentSymbol")

        # Kiểm chứng ở tiến trình Python mới theo cả 2 chiều import để chắc
        # chắn không bao giờ tái phát Circular Import
        repo_root = Path(__file__).resolve().parent.parent.parent
        for snippet in (
            "from agent.enforcers import DoHBlocker; assert DoHBlocker",
            "from agent.network import LocalDNSProxy; assert LocalDNSProxy",
        ):
            proc = subprocess.run(
                [sys.executable, "-c", snippet],
                cwd=repo_root,
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            assert proc.returncode == 0, proc.stderr


class TestDomainMatcher:
    """Kiểm thử thuật toán so khớp Set + Reversed-Label Trie."""

    def test_normalize_domain_valid_and_invalid(self) -> None:
        """Chuẩn hóa FQDN hợp lệ và từ chối chuỗi vi phạm NT2/rỗng."""
        assert normalize_domain("  WWW.Google.COM.  ") == "www.google.com"
        assert normalize_domain("111.vn.") == "111.vn"
        assert normalize_domain("_dns.resolver.arpa.") == "_dns.resolver.arpa"
        assert normalize_domain("") == ""
        assert normalize_domain("...") == ""
        assert normalize_domain("google.com..") == ""
        assert normalize_domain("bad..example.com") == ""
        assert normalize_domain("https://google.com/search?q=1") == ""
        assert normalize_domain("google.com/path") == ""
        assert normalize_domain("google.com#frag") == ""
        assert normalize_domain("user@google.com") == ""
        assert normalize_domain("-bad.example.com") == ""
        assert normalize_domain("bad-.example.com") == ""
        assert normalize_domain("a" * 64 + ".com") == ""
        assert normalize_domain(("a." * 127) + "com") == ""
        assert normalize_domain("bad domain.com") == ""
        assert normalize_domain("*.google.com") == ""

    def test_exact_wildcard_priority_and_subdomain_exclusions(self) -> None:
        """Kiểm tra exact, wildcard, longest-suffix và ngoại trừ subdomain."""
        matcher: DomainMatcher[str] = DomainMatcher()
        matcher.add("google.com", "apex-rule")
        matcher.add("*.google.com", "wild-google")
        matcher.add("*.vn.google.com", "wild-vn-google")
        matcher.add("tiktok.com", "block-tiktok", include_subdomains=True)
        matcher.add_many(["a.example", "b.example"], "multi")
        matcher.add_exclusion("classroom.google.com")
        matcher.add_exclusions(["docs.google.com"])
        matcher.add_exclusion("exact.google.com", include_subdomains=False)

        assert len(matcher) == 6
        assert "*.google.com" in matcher.patterns
        assert "classroom.google.com" in matcher.exclusions

        # Exact ưu tiên cao nhất và khớp O(1)
        assert matcher.match("GOOGLE.COM.") == "apex-rule"
        # Wildcard khớp subdomain 1 tầng và nhiều tầng
        assert matcher.match("www.google.com") == "wild-google"
        assert matcher.match("img.cdn.google.com") == "wild-google"
        # Hậu tố cụ thể hơn thắng hậu tố ngắn hơn
        assert matcher.match("search.vn.google.com") == "wild-vn-google"
        # include_subdomains khớp cả apex lẫn subdomain
        assert matcher.match("tiktok.com") == "block-tiktok"
        assert matcher.match("m.v16.tiktok.com") == "block-tiktok"
        assert "a.example" in matcher
        assert matcher.is_match("b.example") is True

        # Ngoại trừ phủ cả tên miền gốc lẫn subdomain
        assert matcher.match("classroom.google.com") is None
        assert matcher.match("sub.classroom.google.com") is None
        assert matcher.match("docs.google.com") is None
        assert matcher.match("sub.docs.google.com") is None
        assert "classroom.google.com" not in matcher

        # Ngoại trừ chỉ exact khi include_subdomains=False
        assert matcher.match("exact.google.com") is None
        assert matcher.match("sub.exact.google.com") == "wild-google"

        # Chống false positive hậu tố giả & chuỗi rỗng
        assert matcher.match("notgoogle.com") is None
        assert matcher.match("sub.notgoogle.com") is None
        assert matcher.match("google.com.evil.org") is None
        assert matcher.match("") is None

    def test_remove_and_clear_rules(self) -> None:
        """Kiểm tra gỡ từng luật (exact/wildcard) và xóa sạch bảng luật."""
        matcher: DomainMatcher[str] = DomainMatcher()
        matcher.add("google.com", "apex")
        matcher.add("*.google.com", "wild")
        matcher.add("tiktok.com", "block", include_subdomains=True)
        matcher.add_exclusion("docs.google.com")

        # Gỡ apex nhưng giữ nguyên wildcard *.google.com
        assert matcher.remove("google.com") is True
        assert matcher.match("google.com") is None
        assert matcher.match("www.google.com") == "wild"

        # Gỡ wildcard *.google.com
        assert matcher.remove("*.google.com") is True
        assert matcher.match("www.google.com") is None

        # Gỡ luật include_subdomains=True xóa cả apex lẫn subdomain
        assert matcher.remove("tiktok.com") is True
        assert matcher.match("tiktok.com") is None
        assert matcher.match("m.tiktok.com") is None

        # Phối hợp exact(include_subdomains=True) và '*.domain':
        # gọi remove('*.domain') phải tắt luôn nhánh subdomain
        matcher.add("mix.example", "sub-v1", include_subdomains=True)
        matcher.add("*.mix.example", "wild-v1")
        matcher.add("mix.example", "sub-v2", include_subdomains=True)
        assert matcher.match("mix.example") == "sub-v2"
        assert matcher.match("a.mix.example") == "wild-v1"
        assert matcher.remove("*.mix.example") is True
        assert matcher.match("mix.example") == "sub-v2"
        assert matcher.match("a.mix.example") is None

        # Khi chỉ thêm bằng include_subdomains=True, remove('*.domain') vẫn
        # trả True và xóa nhánh wildcard subdomain nhưng giữ nguyên apex
        matcher.add("subonly.example", "sub-only", include_subdomains=True)
        assert matcher.remove("*.subonly.example") is True
        assert matcher.match("subonly.example") == "sub-only"
        assert matcher.match("a.subonly.example") is None

        # Ghi đè sang include_subdomains=False phải tắt luôn nhánh subdomain
        matcher.add("subonly.example", "sub-again", include_subdomains=True)
        matcher.add("subonly.example", "exact-only", include_subdomains=False)
        assert matcher.match("subonly.example") == "exact-only"
        assert matcher.match("a.subonly.example") is None

        # Gỡ luật không tồn tại / không hợp lệ trả False
        assert matcher.remove("nonexistent.example") is False
        assert matcher.remove("*.nonexistent.example") is False
        assert matcher.remove("*.") is False
        assert matcher.remove("   ") is False

        # clear() xóa luật nhưng giữ exclusions
        matcher.add("example.org", "ok")
        matcher.clear()
        assert len(matcher) == 0
        assert "docs.google.com" in matcher.exclusions

    def test_wildcard_does_not_match_apex_without_exact(self) -> None:
        """Luật '*.bing.com' chỉ khớp subdomain, không tự khớp 'bing.com'."""
        matcher: DomainMatcher[bool] = DomainMatcher()
        matcher.add("*.bing.com", True)

        assert matcher.is_match("www.bing.com") is True
        assert matcher.is_match("bing.com") is False

    def test_invalid_patterns_raise_value_error(self) -> None:
        """Từ chối mẫu wildcard, tên miền và ngoại trừ không hợp lệ."""
        matcher: DomainMatcher[bool] = DomainMatcher()

        with pytest.raises(ValueError, match="wildcard"):
            matcher.add("*.", True)
        with pytest.raises(ValueError, match="domain"):
            matcher.add("https://tiktok.com/video", True)
        with pytest.raises(ValueError, match="exclusion"):
            matcher.add_exclusion("   ")


class TestDoHBlocker:
    """Kiểm thử chặn Canary Domain (Firefox, Chrome/Edge DDR) & DoH."""

    def test_init_validation_and_defaults(self) -> None:
        """Kiểm tra danh sách mặc định, tùy chỉnh và xác thực TTL."""
        blocker = DoHBlocker()
        assert "use-application-dns.net" in blocker.canary_domains
        assert "_dns.resolver.arpa" in blocker.canary_domains
        assert DEFAULT_CANARY_DOMAINS <= blocker.canary_domains
        assert DEFAULT_DOH_RESOLVERS <= blocker.resolver_domains
        assert DOH_RESOLVER_IPS <= blocker.resolver_ips
        assert blocker.is_doh_ip("1.1.1.1") is True
        assert blocker.is_doh_ip("8.8.8.8") is True
        assert (
            blocker.is_doh_ip("2001:4860:4860:0000:0000:0000:0000:8888")
            is True
        )
        assert blocker.is_doh_ip("192.168.1.1") is False
        assert blocker.is_doh_ip("not-an-ip") is False

        custom = DoHBlocker(
            canary_domains=["custom-canary.test"],
            resolver_domains=["doh.custom.test"],
            resolver_ips=["10.0.0.53"],
            ttl=30,
        )
        assert custom.is_canary("custom-canary.test") is True
        assert custom.is_doh_resolver("sub.doh.custom.test") is True
        assert custom.is_doh_ip("10.0.0.53") is True
        assert custom.is_doh_ip("1.1.1.1") is False
        assert custom.ttl == 30

        with pytest.raises(ValueError, match="ttl"):
            DoHBlocker(ttl=0)
        with pytest.raises(ValueError):
            DoHBlocker(resolver_ips=["invalid-ip"])

    def test_canary_domain_and_ddr_return_nxdomain_all_qtypes(self) -> None:
        """Canary Firefox & DDR Chrome/Edge phải trả NXDOMAIN cho mọi QTYPE."""
        blocker = DoHBlocker()

        for canary in ("use-application-dns.net", "_dns.resolver.arpa"):
            for qtype in ("A", "AAAA", "HTTPS", "SVCB"):
                req = DNSRecord.question(canary, qtype)
                raw_resp = blocker.handle_query(req)
                assert raw_resp is not None

                resp = DNSRecord.parse(raw_resp)
                assert resp.header.qr == 1
                assert resp.header.aa == 1
                assert resp.header.rcode == RCODE.NXDOMAIN
                assert len(resp.rr) == 0

        # Kiểm tra không phân biệt hoa thường & dấu chấm cuối
        req_upper = DNSRecord.question("USE-APPLICATION-DNS.NET.", "A")
        resp_upper = DNSRecord.parse(blocker.handle_query(req_upper) or b"")
        assert resp_upper.header.rcode == RCODE.NXDOMAIN

    def test_doh_resolver_domains_blocked_and_normal_passed(self) -> None:
        """Chặn DoH Resolver (A->0.0.0.0, AAAA->NXDOMAIN), bỏ qua web sạch."""
        blocker = DoHBlocker()

        for dom in ("dns.google", "mozilla.cloudflare-dns.com"):
            req_a = DNSRecord.question(dom, "A")
            raw_a = blocker.handle_query(req_a)
            assert raw_a is not None
            resp_a = DNSRecord.parse(raw_a)
            assert resp_a.header.aa == 1
            assert resp_a.header.rcode == RCODE.NOERROR
            assert str(resp_a.rr[0].rdata) == "0.0.0.0"

        req_aaaa = DNSRecord.question("dns.quad9.net", "AAAA")
        raw_aaaa = blocker.handle_query(req_aaaa)
        assert raw_aaaa is not None
        resp_aaaa = DNSRecord.parse(raw_aaaa)
        assert resp_aaaa.header.rcode == RCODE.NOERROR
        assert len(resp_aaaa.rr) == 1
        assert str(resp_aaaa.rr[0].rdata) == "::"

        normal_req = DNSRecord.question("hcmus.edu.vn", "A")
        assert blocker.handle_query(normal_req) is None
        empty_req = DNSRecord(DNSHeader(id=1, qr=0))
        assert blocker.handle_query(empty_req) is None


class TestSafeSearchEnforcer:
    """Kiểm thử Cưỡng chế SafeSearch CNAME Rewrite cho 4 nhà cung cấp."""

    def test_default_rules_and_validation(self) -> None:
        """Kiểm tra chế độ YouTube strict/moderate và xác thực đầu vào."""
        strict_rules = build_default_rules("strict")
        assert strict_rules["www.youtube.com"] == YOUTUBE_STRICT_TARGET

        moderate_rules = build_default_rules("moderate")
        assert moderate_rules["www.youtube.com"] == YOUTUBE_MODERATE_TARGET

        with pytest.raises(ValueError, match="youtube_mode"):
            build_default_rules("invalid")
        with pytest.raises(ValueError, match="ttl"):
            SafeSearchEnforcer(ttl=0)
        with pytest.raises(ValueError, match="target"):
            SafeSearchEnforcer(rules={"google.com": "bad/target"})

    def test_cname_rewrite_google_bing_youtube_duckduckgo(self) -> None:
        """Kiểm tra CNAME Rewrite cho Google, Bing, YouTube, DuckDuckGo."""
        mock_ips = {
            GOOGLE_SAFESEARCH_TARGET: "216.239.38.120",
            BING_SAFESEARCH_TARGET: "204.79.197.220",
            YOUTUBE_STRICT_TARGET: "216.239.38.120",
            DUCKDUCKGO_SAFESEARCH_TARGET: "52.142.124.215",
        }

        def _fake_resolver(target: str, qtype: int) -> list[RR]:
            if qtype == QTYPE.A:
                return [
                    RR(
                        rname=target + ".",
                        rtype=QTYPE.A,
                        rclass=1,
                        ttl=60,
                        rdata=A(mock_ips[target]),
                    )
                ]
            return []

        enforcer = SafeSearchEnforcer(target_resolver=_fake_resolver)
        assert len(enforcer.matcher) > 0

        cases = [
            ("google.com", GOOGLE_SAFESEARCH_TARGET),
            ("www.google.com", GOOGLE_SAFESEARCH_TARGET),
            ("images.google.com", GOOGLE_SAFESEARCH_TARGET),
            ("www.google.com.vn", GOOGLE_SAFESEARCH_TARGET),
            ("bing.com", BING_SAFESEARCH_TARGET),
            ("www.bing.com", BING_SAFESEARCH_TARGET),
            ("youtube.com", YOUTUBE_STRICT_TARGET),
            ("www.youtube.com", YOUTUBE_STRICT_TARGET),
            ("m.youtube.com", YOUTUBE_STRICT_TARGET),
            ("youtubei.googleapis.com", YOUTUBE_STRICT_TARGET),
            ("duckduckgo.com", DUCKDUCKGO_SAFESEARCH_TARGET),
            ("www.duckduckgo.com", DUCKDUCKGO_SAFESEARCH_TARGET),
        ]

        for query_domain, expected_target in cases:
            assert enforcer.is_enforced(query_domain) is True
            req = DNSRecord.question(query_domain, "A")
            raw = enforcer.handle_query(req)
            assert raw is not None

            resp = DNSRecord.parse(raw)
            assert resp.header.qr == 1
            assert resp.header.aa == 1
            assert resp.header.rcode == RCODE.NOERROR
            assert len(resp.rr) == 2
            assert resp.rr[0].rtype == QTYPE.CNAME
            assert str(resp.rr[0].rdata) == expected_target + "."
            assert resp.rr[1].rtype == QTYPE.A
            assert str(resp.rr[1].rdata) == mock_ips[expected_target]

        aaaa_raw = enforcer.handle_query(
            DNSRecord.question("www.google.com", "AAAA")
        )
        assert aaaa_raw is not None
        aaaa_resp = DNSRecord.parse(aaaa_raw)
        assert aaaa_resp.header.rcode == RCODE.NOERROR
        assert len(aaaa_resp.rr) == 1
        assert aaaa_resp.rr[0].rtype == QTYPE.CNAME

    def test_google_non_search_services_and_subdomain_exclusions(self) -> None:
        """Không ép SafeSearch lên dịch vụ Google khác và subdomain loại."""
        default_enforcer = SafeSearchEnforcer()
        for safe_service in (
            "maps.google.com",
            "play.google.com",
            "forms.google.com",
            "sites.google.com",
            "gemini.google.com",
            "photos.google.com",
            "docs.google.com",
            "sub.docs.google.com",
            "classroom.google.com",
            "sub.classroom.google.com",
            "accounts.google.com",
            YOUTUBE_STRICT_TARGET,
        ):
            assert default_enforcer.get_target(safe_service) is None

        # Ngay cả khi dùng luật wildcard *.google.com, subdomain ngoại trừ
        # vẫn được bảo vệ tuyệt đối
        wild_enforcer = SafeSearchEnforcer(
            rules={"*.google.com": GOOGLE_SAFESEARCH_TARGET}
        )
        assert wild_enforcer.get_target("www.google.com") == (
            GOOGLE_SAFESEARCH_TARGET
        )
        assert wild_enforcer.get_target("sub.docs.google.com") is None
        assert wild_enforcer.get_target("sub.classroom.google.com") is None
        assert wild_enforcer.get_target("maps.google.com") is None

    def test_exclusions_loop_prevention_aaaa_cname_and_errors(self) -> None:
        """
        Kiểm tra ngoại trừ tùy chỉnh, AAAA không trả NXDOMAIN, chịu lỗi
        resolver và chế độ tắt enabled=False.
        """
        enforcer = SafeSearchEnforcer(
            rules={"google.com": GOOGLE_SAFESEARCH_TARGET},
            exclusions=["docs.google.com"],
        )
        assert enforcer.get_target("docs.google.com") is None
        assert enforcer.get_target(GOOGLE_SAFESEARCH_TARGET) is None

        default_enforcer = SafeSearchEnforcer()
        assert default_enforcer.handle_query(
            DNSRecord.question("classroom.google.com", "A")
        ) is None

        req_aaaa = DNSRecord.question("www.google.com", "AAAA")
        resp_aaaa = DNSRecord.parse(
            default_enforcer.handle_query(req_aaaa) or b""
        )
        assert resp_aaaa.header.rcode == RCODE.NOERROR
        assert len(resp_aaaa.rr) == 1
        assert resp_aaaa.rr[0].rtype == QTYPE.CNAME

        req_cname = DNSRecord.question("www.bing.com", "CNAME")
        resp_cname = DNSRecord.parse(
            default_enforcer.handle_query(req_cname) or b""
        )
        assert len(resp_cname.rr) == 1
        assert str(resp_cname.rr[0].rdata) == BING_SAFESEARCH_TARGET + "."

        def _broken_resolver(_target: str, _qtype: int) -> list[RR]:
            raise RuntimeError("upstream unavailable")

        resilient = SafeSearchEnforcer(target_resolver=_broken_resolver)
        resp_err = DNSRecord.parse(
            resilient.handle_query(DNSRecord.question("www.google.com", "A"))
            or b""
        )
        assert len(resp_err.rr) == 1
        assert str(resp_err.rr[0].rdata) == GOOGLE_SAFESEARCH_TARGET + "."

        disabled = SafeSearchEnforcer(enabled=False)
        assert disabled.get_target("www.google.com") is None
        assert default_enforcer.handle_query(DNSRecord(DNSHeader(id=2))) is (
            None
        )


class TestLocalDNSProxyUnit:
    """Kiểm thử tích hợp LocalDNSProxy (Sinkhole, Forward, Canary, CNAME)."""

    def test_init_validation_and_dynamic_rule_sync(self) -> None:
        """Kiểm tra xác thực đầu vào, NT6 bất biến, sync luật và callback."""
        with pytest.raises(ValueError, match="port"):
            LocalDNSProxy(port=70000)
        with pytest.raises(ValueError, match="upstream_port"):
            LocalDNSProxy(upstream_port=0)
        with pytest.raises(ValueError, match="upstream"):
            LocalDNSProxy(upstream="not-an-ip")
        with pytest.raises(ValueError, match="upstream_timeout"):
            LocalDNSProxy(upstream_timeout=0.0)
        with pytest.raises(ValueError, match="negative_cache_ttl"):
            LocalDNSProxy(negative_cache_ttl=-1)
        with pytest.raises(ValueError, match="max_target_cache_entries"):
            LocalDNSProxy(max_target_cache_entries=0)
        with pytest.raises(ValueError, match="max_workers"):
            LocalDNSProxy(max_workers=0)
        with pytest.raises(ValueError, match="max_blocked_events"):
            LocalDNSProxy(max_blocked_events=0)
        with pytest.raises(ValueError, match="IPv6"):
            LocalDNSProxy(host_v6="not-an-ipv6")

        # NT6 bất biến ngay cả khi truyền whitelist=[] hoặc replace whitelist
        nt6_proxy = LocalDNSProxy(
            whitelist=[], resolve_safesearch_target=False
        )
        assert nt6_proxy.is_whitelisted("111.vn") is True
        nt6_proxy.replace_whitelisted_domains(["school.edu.vn"])
        assert nt6_proxy.is_whitelisted("111.vn") is True
        assert nt6_proxy.is_whitelisted("school.edu.vn") is True

        captured: list[BlockedDomainEvent] = []
        proxy = LocalDNSProxy(
            port=5353,
            resolve_safesearch_target=False,
            max_blocked_events=2,
            on_blocked=captured.append,
        )

        # Chặn tiktok.com -> sinh sự kiện web_blocked chuẩn NT2
        proxy.handle_packet(DNSRecord.question("m.tiktok.com", "A").pack())
        assert len(captured) == 1
        assert len(proxy.blocked_events) == 1
        payload = captured[0].to_event_payload()
        assert payload["event_type"] == "web_blocked"
        assert payload["subject"] == "m.tiktok.com"
        assert payload["duration_sec"] == 0
        assert str(payload["timestamp"]).endswith("Z")

        drained = proxy.drain_blocked_events()
        assert len(drained) == 1
        assert len(proxy.blocked_events) == 0

        # Callback lỗi không được làm sập gói sinkhole phản hồi
        def _broken_callback(_event: BlockedDomainEvent) -> None:
            raise RuntimeError("callback failure")

        resilient_proxy = LocalDNSProxy(
            resolve_safesearch_target=False,
            on_blocked=_broken_callback,
        )
        sink_resp = DNSRecord.parse(
            resilient_proxy.handle_packet(
                DNSRecord.question("tiktok.com", "A").pack()
            )
        )
        assert str(sink_resp.rr[0].rdata) == "0.0.0.0"

        # Gỡ tiktok.com và đồng bộ tập luật mới; blacklist thắng SafeSearch
        assert proxy.remove_blocked_domain("tiktok.com") is True
        assert proxy.is_blocked("m.tiktok.com") is False

        proxy.replace_blocked_domains(["bad-new.example", "youtube.com"])
        assert proxy.is_blocked("bad-new.example") is True
        assert proxy.is_blocked("facebook.com") is False
        assert proxy.is_safesearch("youtube.com") is False

    def test_empty_question_packet_returns_formerr(self) -> None:
        """Kiểm tra RFC 1035: QDCOUNT=0 FORMERR, QR=1 drop, OPCODE NOTIMP."""
        proxy = LocalDNSProxy(port=5353, resolve_safesearch_target=False)
        empty_pkt = DNSRecord(DNSHeader(id=0x1234, qr=0, opcode=0)).pack()

        with patch.object(proxy, "forward_upstream") as mock_fwd:
            raw_resp = proxy.handle_packet(empty_pkt)

        mock_fwd.assert_not_called()
        resp = DNSRecord.parse(raw_resp)
        assert resp.header.id == 0x1234
        assert resp.header.qr == 1
        assert resp.header.rcode == RCODE.FORMERR
        assert len(resp.questions) == 0

        # Gói mang cờ QR=1 (đã là response) phải bị bỏ qua để tránh vòng lặp
        already_resp = DNSRecord.question("example.com", "A").reply().pack()
        assert proxy.handle_packet(already_resp) == b""

        # OPCODE != 0 (ví dụ UPDATE=5) phải trả RCODE.NOTIMP
        update_pkt = DNSRecord(DNSHeader(id=0x5678, qr=0, opcode=5)).pack()
        notimp_resp = DNSRecord.parse(proxy.handle_packet(update_pkt))
        assert notimp_resp.header.id == 0x5678
        assert notimp_resp.header.rcode == RCODE.NOTIMP

    def test_sinkhole_forward_canary_safesearch_and_nt6_priority(self) -> None:
        """Kiểm tra đủ các nhánh ưu tiên của handle_packet."""
        proxy = LocalDNSProxy(port=5353, resolve_safesearch_target=False)

        # 0. Gói hỏng
        assert proxy.handle_packet(b"\x00\x01") == b""

        # 1. NT6 Whitelist ưu tiên tối thượng kể cả khi thêm vào blacklist
        proxy.add_blocked_domain("111.vn")
        proxy.add_whitelisted_domain("safe-school.edu.vn")
        assert proxy.is_blocked("111.vn") is False
        assert proxy.is_whitelisted("sub.safe-school.edu.vn") is True

        proxy.add_whitelisted_domain("google.com")
        assert proxy.is_safesearch("google.com") is False

        with patch.object(
            proxy, "forward_upstream", return_value=b"nt6-forwarded"
        ) as mock_fwd:
            assert (
                proxy.handle_packet(DNSRecord.question("111.vn", "A").pack())
                == b"nt6-forwarded"
            )
            mock_fwd.assert_called_once()

        # 2a. Canary Domain -> NXDOMAIN (không được trả 0.0.0.0)
        canary_raw = DNSRecord.question("use-application-dns.net", "A").pack()
        canary_resp = DNSRecord.parse(proxy.handle_packet(canary_raw))
        assert canary_resp.header.rcode == RCODE.NXDOMAIN
        assert len(canary_resp.rr) == 0

        # 2b. DoH Resolver -> Sinkhole 0.0.0.0 + ghi sự kiện web_blocked
        doh_raw = DNSRecord.question("cloudflare-dns.com", "A").pack()
        doh_resp = DNSRecord.parse(proxy.handle_packet(doh_raw))
        assert str(doh_resp.rr[0].rdata) == "0.0.0.0"
        assert proxy.blocked_events[-1].reason == "doh_resolver"

        # 3. Blacklist -> Sinkhole 0.0.0.0 (A) và :: (AAAA)
        blocked_a = DNSRecord.parse(
            proxy.handle_packet(DNSRecord.question("m.tiktok.com", "A").pack())
        )
        assert str(blocked_a.rr[0].rdata) == "0.0.0.0"

        blocked_aaaa = DNSRecord.parse(
            proxy.handle_packet(
                DNSRecord.question("tiktok.com", "AAAA").pack()
            )
        )
        assert blocked_aaaa.header.rcode == RCODE.NOERROR
        assert str(blocked_aaaa.rr[0].rdata) == "::"

        # 4. SafeSearch CNAME Rewrite (Bing / YouTube / DuckDuckGo)
        ss_resp = DNSRecord.parse(
            proxy.handle_packet(DNSRecord.question("www.bing.com", "A").pack())
        )
        assert ss_resp.rr[0].rtype == QTYPE.CNAME
        assert str(ss_resp.rr[0].rdata) == BING_SAFESEARCH_TARGET + "."

        # 5. Domain hợp lệ -> Forward upstream 8.8.8.8
        with patch.object(
            proxy, "forward_upstream", return_value=b"allowed-resp"
        ) as mock_fwd:
            assert (
                proxy.handle_packet(
                    DNSRecord.question("example.org", "A").pack()
                )
                == b"allowed-resp"
            )
            mock_fwd.assert_called_once()

    def test_build_safesearch_and_non_matching_error(self) -> None:
        """build_safesearch trả CNAME khi khớp và ném ValueError khi sai."""
        proxy = LocalDNSProxy(resolve_safesearch_target=False)
        req = DNSRecord.question("www.youtube.com", "A")
        resp = DNSRecord.parse(proxy.build_safesearch(req))
        assert resp.rr[0].rtype == QTYPE.CNAME
        assert str(resp.rr[0].rdata) == YOUTUBE_STRICT_TARGET + "."

        with pytest.raises(ValueError, match="SafeSearch"):
            proxy.build_safesearch(DNSRecord.question("example.org", "A"))

    def test_forward_upstream_txid_source_validation_and_cache(self) -> None:
        """Kiểm tra đối chiếu TxID/IP nguồn, SERVFAIL và cache target."""
        proxy = LocalDNSProxy(upstream="8.8.8.8")

        # 1. Resolve target records với mock echo đúng Transaction ID
        sent_txids: list[int] = []

        def _capture_send(data: bytes, _addr: tuple[str, int]) -> None:
            sent_txids.append(DNSRecord.parse(data).header.id)

        def _echo_recv(_buf: int) -> tuple[bytes, tuple[str, int]]:
            reply = _build_a_response(
                GOOGLE_SAFESEARCH_TARGET,
                "216.239.38.120",
                ttl=120,
                txid=sent_txids[-1],
            )
            return (reply, ("8.8.8.8", 53))

        mock_sock = _make_mock_socket()
        mock_sock.sendto.side_effect = _capture_send
        mock_sock.recvfrom.side_effect = _echo_recv

        with patch(
            "agent.network.dns_proxy.socket.socket", return_value=mock_sock
        ):
            rrs_first = proxy.resolve_target_records(
                GOOGLE_SAFESEARCH_TARGET, QTYPE.A
            )
            rrs_second = proxy.resolve_target_records(
                GOOGLE_SAFESEARCH_TARGET, QTYPE.A
            )

        assert len(rrs_first) == 1
        assert str(rrs_first[0].rdata) == "216.239.38.120"
        assert len(rrs_second) == 1
        mock_sock.sendto.assert_called_once()
        mock_sock.__exit__.assert_called_once()

        # 2. Bỏ qua gói sai IP nguồn / hỏng / sai TxID rồi trả SERVFAIL
        req = DNSRecord.question("example.com", "A")
        req.header.id = 0xAAAA
        wrong_txid_pkt = _build_a_response(
            "example.com", "1.2.3.4", txid=0xBBBB
        )
        spoof_sock = _make_mock_socket()
        spoof_sock.recvfrom.side_effect = [
            (wrong_txid_pkt, ("9.9.9.9", 53)),
            (b"\x00\x01", ("8.8.8.8", 53)),
            (wrong_txid_pkt, ("8.8.8.8", 53)),
        ]
        with patch(
            "agent.network.dns_proxy.socket.socket", return_value=spoof_sock
        ):
            servfail = DNSRecord.parse(
                proxy.forward_upstream(req.pack(), req)
            )
        assert servfail.header.rcode == RCODE.SERVFAIL

        # 2b. Bỏ qua gói có QR=0 và gói lệch Question (RFC 5452)
        reflected_query = DNSRecord.question("example.com", "A")
        reflected_query.header.id = 0xAAAA
        wrong_q_resp = _build_a_response("evil.com", "9.9.9.9", txid=0xAAAA)
        good_resp = _build_a_response(
            "example.com", "93.184.216.34", txid=0xAAAA
        )
        rfc5452_sock = _make_mock_socket()
        rfc5452_sock.recvfrom.side_effect = [
            (reflected_query.pack(), ("8.8.8.8", 53)),
            (wrong_q_resp, ("8.8.8.8", 53)),
            (good_resp, ("8.8.8.8", 53)),
        ]
        with patch(
            "agent.network.dns_proxy.socket.socket", return_value=rfc5452_sock
        ):
            accepted = DNSRecord.parse(
                proxy.forward_upstream(req.pack(), req)
            )
        assert str(accepted.rr[0].rdata) == "93.184.216.34"

        # 2c. Hết tổng thời hạn (deadline) giữa các lần thử lại -> SERVFAIL
        deadline_sock = _make_mock_socket()
        deadline_sock.recvfrom.return_value = (wrong_txid_pkt, ("8.8.8.8", 53))
        monotonic_ticks = iter([100.0, 105.0])
        with (
            patch(
                "agent.network.dns_proxy.socket.socket",
                return_value=deadline_sock,
            ),
            patch(
                "agent.network.dns_proxy.time.monotonic",
                side_effect=lambda: next(monotonic_ticks),
            ),
        ):
            expired_resp = DNSRecord.parse(
                proxy.forward_upstream(req.pack(), req)
            )
        assert expired_resp.header.rcode == RCODE.SERVFAIL

        # 3. Negative cache khi timeout/SERVFAIL và khi NOERROR rỗng (AAAA)
        proxy._target_cache[("stale.example", QTYPE.A)] = (0.0, [])
        timeout_sock = _make_mock_socket()
        timeout_sock.recvfrom.side_effect = TimeoutError("timed out")
        with patch(
            "agent.network.dns_proxy.socket.socket", return_value=timeout_sock
        ):
            empty_rrs = proxy.resolve_target_records(
                BING_SAFESEARCH_TARGET, QTYPE.A
            )
            cached_empty = proxy.resolve_target_records(
                BING_SAFESEARCH_TARGET, QTYPE.A
            )
        assert empty_rrs == []
        assert cached_empty == []
        timeout_sock.sendto.assert_called_once()

        # NOERROR không có bản ghi AAAA -> negative cache 30s không gọi lại
        def _echo_empty_aaaa(_buf: int) -> tuple[bytes, tuple[str, int]]:
            aaaa_req = DNSRecord.question(GOOGLE_SAFESEARCH_TARGET, "AAAA")
            aaaa_req.header.id = sent_txids[-1]
            return (bytes(aaaa_req.reply().pack()), ("8.8.8.8", 53))

        sent_txids.clear()
        empty_aaaa_sock = _make_mock_socket()
        empty_aaaa_sock.sendto.side_effect = _capture_send
        empty_aaaa_sock.recvfrom.side_effect = _echo_empty_aaaa
        with patch(
            "agent.network.dns_proxy.socket.socket",
            return_value=empty_aaaa_sock,
        ):
            assert (
                proxy.resolve_target_records(
                    GOOGLE_SAFESEARCH_TARGET, QTYPE.AAAA
                )
                == []
            )
            assert (
                proxy.resolve_target_records(
                    GOOGLE_SAFESEARCH_TARGET, QTYPE.AAAA
                )
                == []
            )
        empty_aaaa_sock.sendto.assert_called_once()

        # Giới hạn dung lượng cache & tắt negative cache (ttl=0)
        bounded_proxy = LocalDNSProxy(
            upstream="8.8.8.8",
            negative_cache_ttl=0,
            max_target_cache_entries=1,
        )
        bounded_proxy._store_target_cache(("noop", QTYPE.A), 10.0, 0, [])
        assert bounded_proxy._target_cache == {}
        bounded_proxy._store_target_cache(("first", QTYPE.A), 10.0, 60, [])
        bounded_proxy._store_target_cache(("second", QTYPE.A), 10.0, 60, [])
        assert list(bounded_proxy._target_cache.keys()) == [
            ("second", QTYPE.A)
        ]

        # Dọn cache hết hạn khi lưu bản ghi mới
        sent_txids.clear()
        evict_sock = _make_mock_socket()
        evict_sock.sendto.side_effect = _capture_send
        evict_sock.recvfrom.side_effect = _echo_recv
        proxy._target_cache.pop((GOOGLE_SAFESEARCH_TARGET, QTYPE.A), None)
        with patch(
            "agent.network.dns_proxy.socket.socket", return_value=evict_sock
        ):
            proxy.resolve_target_records(GOOGLE_SAFESEARCH_TARGET, QTYPE.A)
        assert ("stale.example", QTYPE.A) not in proxy._target_cache

    def test_from_seed_file_integration(self) -> None:
        """Kiểm tra khởi tạo từ sample_domains.json (SafeSearch & Quota)."""
        proxy = LocalDNSProxy.from_seed_file(
            SEEDS_PATH,
            port=5353,
            resolve_safesearch_target=False,
        )
        assert proxy.is_whitelisted("111.vn") is True
        assert proxy.is_whitelisted("tongdai111.vn") is True
        assert proxy.is_blocked("tiktok.com") is True
        # Mặc định prefer_safesearch=True: YouTube đi qua SafeSearch CNAME
        assert proxy.is_blocked("youtube.com") is False
        assert proxy.is_safesearch("youtube.com") is True
        # Nhóm QUOTA_LIMITED được nạp riêng và chỉ chặn khi hết quota
        assert "roblox.com" in proxy.quota_limited
        assert proxy.is_quota_limited("roblox.com") is True
        assert proxy.is_blocked("roblox.com") is False
        proxy.set_quota_exceeded(True)
        assert proxy.is_blocked("roblox.com") is True
        assert proxy.doh_blocker.is_canary("use-application-dns.net") is True
        assert proxy.doh_blocker.is_canary("_dns.resolver.arpa") is True
        assert proxy.doh_blocker.is_doh_resolver("cloudflare-dns.com") is True
        assert proxy.is_blocked("hcmus.edu.vn") is False

        # Khi tắt prefer_safesearch và bật include_quota_limited -> chặn cứng
        strict_proxy = LocalDNSProxy.from_seed_file(
            SEEDS_PATH,
            port=5353,
            prefer_safesearch=False,
            include_quota_limited=True,
            resolve_safesearch_target=False,
        )
        assert strict_proxy.is_blocked("youtube.com") is True
        assert strict_proxy.is_blocked("roblox.com") is True

    def test_start_loop_windows_connreset_permission_and_cli(self) -> None:
        """Kiểm tra start() chịu WinError 10054/OSError, lỗi gửi và main()."""
        proxy = LocalDNSProxy(host="127.0.0.1", host_v6=None, port=5353)
        valid_query = DNSRecord.question("tiktok.com", "A").pack()
        client_addr = ("127.0.0.1", 55000)

        mock_sock = _make_mock_socket()
        mock_sock.recvfrom.side_effect = [
            TimeoutError("poll timeout"),
            ConnectionResetError(10054, "WinError 10054"),
            OSError("temporary udp glitch"),
            (valid_query, client_addr),
            (b"\x00\x01", client_addr),
            KeyboardInterrupt(),
        ]
        with patch(
            "agent.network.dns_proxy.socket.socket", return_value=mock_sock
        ):
            proxy.start()

        mock_sock.bind.assert_called_once_with(("127.0.0.1", 5353))
        assert mock_sock.sendto.call_count == 1
        mock_sock.__exit__.assert_called_once()

        # Lỗi OSError khi sendto hoặc lỗi bất ngờ trong worker không gây crash
        broken_send_sock = _make_mock_socket()
        broken_send_sock.sendto.side_effect = OSError("client closed port")
        proxy._serve_datagram(broken_send_sock, valid_query, client_addr)
        broken_send_sock.sendto.assert_called_once()

        with patch.object(
            proxy, "handle_packet", side_effect=RuntimeError("boom")
        ):
            proxy._serve_datagram(broken_send_sock, valid_query, client_addr)

        # Kiểm thử dừng vòng lặp an toàn bằng proxy.stop() từ luồng khác
        stop_proxy = LocalDNSProxy(
            host="127.0.0.1",
            host_v6=None,
            port=5353,
            resolve_safesearch_target=False,
        )
        started = threading.Event()

        def _poll_then_stop(_buf: int) -> tuple[bytes, tuple[str, int]]:
            started.set()
            raise TimeoutError("poll timeout")

        stop_sock = _make_mock_socket()
        stop_sock.recvfrom.side_effect = _poll_then_stop
        with patch(
            "agent.network.dns_proxy.socket.socket", return_value=stop_sock
        ):
            server_thread = threading.Thread(
                target=stop_proxy.start, daemon=True
            )
            server_thread.start()
            assert started.wait(timeout=2.0) is True
            stop_proxy.stop()
            server_thread.join(timeout=2.0)
        assert not server_thread.is_alive()
        stop_sock.__exit__.assert_called_once()

        # IPv6 không khả dụng -> ghi cảnh báo, vẫn phục vụ IPv4 bình thường
        v4_only_sock = _make_mock_socket()
        v4_only_sock.getsockname.return_value = ("127.0.0.1", 5354)
        v4_only_sock.recvfrom.side_effect = [KeyboardInterrupt()]

        def _socket_factory(family: int, sock_type: int) -> Any:
            if family == socket.AF_INET6:
                raise OSError("IPv6 disabled")
            assert sock_type == socket.SOCK_DGRAM
            return v4_only_sock

        v6_fallback_proxy = LocalDNSProxy(host="127.0.0.1", port=5354)
        with patch(
            "agent.network.dns_proxy.socket.socket",
            side_effect=_socket_factory,
        ):
            v6_fallback_proxy.start()
        assert v6_fallback_proxy.bound_port_v6 is None
        v4_only_sock.__exit__.assert_called_once()

        # Lỗi PermissionError khi bind cổng 53
        denied_sock = _make_mock_socket()
        denied_sock.bind.side_effect = PermissionError("denied")
        with (
            patch(
                "agent.network.dns_proxy.socket.socket",
                return_value=denied_sock,
            ),
            pytest.raises(PermissionError),
        ):
            LocalDNSProxy(port=53).start()
        denied_sock.__exit__.assert_called_once()

        # CLI main(): chạy bình thường, fallback 53->5353 và exit(1)
        with (
            patch(
                "sys.argv",
                ["dns_proxy.py", "--port", "5353", "--no-safesearch"],
            ),
            patch.object(LocalDNSProxy, "start") as mock_start,
        ):
            dns_proxy.main()
        mock_start.assert_called_once()

        seen_ports: list[int] = []

        def _capture_fallback(self_proxy: LocalDNSProxy) -> None:
            seen_ports.append(self_proxy.port)
            if len(seen_ports) == 1:
                raise PermissionError("denied")

        with (
            patch("sys.argv", ["dns_proxy.py"]),
            patch.object(
                LocalDNSProxy,
                "start",
                autospec=True,
                side_effect=_capture_fallback,
            ),
        ):
            dns_proxy.main()
        assert seen_ports == [53, dns_proxy.DEFAULT_FALLBACK_PORT]

        with (
            patch("sys.argv", ["dns_proxy.py", "--port", "5353"]),
            patch.object(
                LocalDNSProxy,
                "start",
                side_effect=PermissionError("denied"),
            ),
            pytest.raises(SystemExit) as exc_info,
        ):
            dns_proxy.main()
        assert exc_info.value.code == 1

    def test_real_udp_loopback_end_to_end(self) -> None:
        """Kiểm thử gửi/nhận UDP loopback thật (không mock socket)."""
        upstream_records = {
            "111.vn": "103.221.220.111",
            GOOGLE_SAFESEARCH_TARGET: "216.239.38.120",
        }

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up_sock:
            up_sock.bind(("127.0.0.1", 0))
            up_sock.settimeout(2.0)
            up_port = int(up_sock.getsockname()[1])

            def _serve_upstream() -> None:
                for _ in range(len(upstream_records)):
                    raw_q, src = up_sock.recvfrom(4096)
                    req = DNSRecord.parse(raw_q)
                    dom = normalize_domain(str(req.q.qname))
                    ip = upstream_records[dom]
                    reply = req.reply()
                    reply.add_answer(
                        RR(
                            rname=req.q.qname,
                            rtype=QTYPE.A,
                            rclass=1,
                            ttl=60,
                            rdata=A(ip),
                        )
                    )
                    up_sock.sendto(bytes(reply.pack()), src)

            up_thread = threading.Thread(target=_serve_upstream, daemon=True)
            up_thread.start()

            live_proxy = LocalDNSProxy(
                host="127.0.0.1",
                port=0,
                upstream="127.0.0.1",
                upstream_port=up_port,
            )
            proxy_thread = threading.Thread(
                target=live_proxy.start, daemon=True
            )
            proxy_thread.start()
            try:
                assert live_proxy.wait_until_ready(timeout=2.0) is True
                proxy_port = live_proxy.bound_port
                assert proxy_port > 0

                def _udp_query(domain: str, qtype: str = "A") -> DNSRecord:
                    pkt = DNSRecord.question(domain, qtype).pack()
                    with socket.socket(
                        socket.AF_INET, socket.SOCK_DGRAM
                    ) as cli:
                        cli.settimeout(2.0)
                        cli.sendto(pkt, ("127.0.0.1", proxy_port))
                        data, _ = cli.recvfrom(4096)
                    return DNSRecord.parse(data)

                # 1. Blacklist Sinkhole 0.0.0.0 qua UDP thật
                sink_resp = _udp_query("tiktok.com", "A")
                assert str(sink_resp.rr[0].rdata) == "0.0.0.0"

                # 2. Canary Domain -> NXDOMAIN qua UDP thật
                canary_resp = _udp_query("use-application-dns.net", "A")
                assert canary_resp.header.rcode == RCODE.NXDOMAIN
                assert len(canary_resp.rr) == 0

                # 3. SafeSearch CNAME + A từ upstream thật qua UDP
                ss_resp = _udp_query("www.google.com", "A")
                assert ss_resp.rr[0].rtype == QTYPE.CNAME
                assert (
                    str(ss_resp.rr[0].rdata) == GOOGLE_SAFESEARCH_TARGET + "."
                )
                assert str(ss_resp.rr[1].rdata) == "216.239.38.120"

                # 4. NT6 Whitelist forward qua UDP thật tới upstream
                nt6_resp = _udp_query("111.vn", "A")
                assert str(nt6_resp.rr[0].rdata) == "103.221.220.111"

                # 5. Lắng nghe IPv6 [::1] song song IPv4 (khớp AdapterGuard)
                assert live_proxy.bound_port_v6 == proxy_port
                pkt_v6 = DNSRecord.question("tiktok.com", "AAAA").pack()
                with socket.socket(
                    socket.AF_INET6, socket.SOCK_DGRAM
                ) as cli_v6:
                    cli_v6.settimeout(2.0)
                    cli_v6.sendto(pkt_v6, ("::1", proxy_port))
                    data_v6, _ = cli_v6.recvfrom(4096)
                v6_resp = DNSRecord.parse(data_v6)
                assert str(v6_resp.rr[0].rdata) == "::"
                # 6. Dynamic quota/schedule domain replacement & clear
                live_proxy.replace_quota_limited_domains(["roblox.com"])
                live_proxy.replace_schedule_limited_domains(["twitch.tv"])
                live_proxy.set_quota_exceeded(True)
                live_proxy.set_schedule_restricted(True)
                assert live_proxy.is_blocked("roblox.com") is True
                assert live_proxy.is_blocked("twitch.tv") is True
            finally:
                live_proxy.stop()
                proxy_thread.join(timeout=2.0)
                up_thread.join(timeout=2.0)
            assert not proxy_thread.is_alive()
