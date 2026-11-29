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

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from dnslib import QTYPE, RCODE, RR, A, DNSHeader, DNSRecord

# Import DoHBlocker trước agent.network để bảo đảm không có Circular Import
from agent.enforcers import DoHBlocker as ExportedDoHBlocker
from agent.enforcers.doh_blocker import (
    DEFAULT_CANARY_DOMAINS,
    DEFAULT_DOH_RESOLVERS,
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
    return reply.pack()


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


class TestDomainMatcher:
    """Kiểm thử thuật toán so khớp Set + Reversed-Label Trie."""

    def test_normalize_domain_valid_and_invalid(self) -> None:
        """Chuẩn hóa FQDN hợp lệ và từ chối chuỗi vi phạm NT2/rỗng."""
        assert normalize_domain("  WWW.Google.COM.  ") == "www.google.com"
        assert normalize_domain("111.vn.") == "111.vn"
        assert normalize_domain("_dns.resolver.arpa.") == "_dns.resolver.arpa"
        assert normalize_domain("") == ""
        assert normalize_domain("...") == ""
        assert normalize_domain("bad..example.com") == ""
        assert normalize_domain("https://google.com/search?q=1") == ""
        assert normalize_domain("google.com/path") == ""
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

        custom = DoHBlocker(
            canary_domains=["custom-canary.test"],
            resolver_domains=["doh.custom.test"],
            ttl=30,
        )
        assert custom.is_canary("custom-canary.test") is True
        assert custom.is_doh_resolver("sub.doh.custom.test") is True
        assert custom.ttl == 30

        with pytest.raises(ValueError, match="ttl"):
            DoHBlocker(ttl=0)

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
        assert resp_aaaa.header.rcode == RCODE.NXDOMAIN
        assert len(resp_aaaa.rr) == 0

        normal_req = DNSRecord.question("hcmus.edu.vn", "A")
        assert blocker.handle_query(normal_req) is None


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


class TestLocalDNSProxyUnit:
    """Kiểm thử tích hợp LocalDNSProxy (Sinkhole, Forward, Canary, CNAME)."""

    def test_init_validation_and_dynamic_rule_sync(self) -> None:
        """Kiểm tra max_workers, remove/replace rule và callback NT2."""
        with pytest.raises(ValueError, match="max_workers"):
            LocalDNSProxy(max_workers=0)

        captured: list[BlockedDomainEvent] = []
        proxy = LocalDNSProxy(
            port=5353,
            resolve_safesearch_target=False,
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
        assert proxy.blocked_events == ()

        # Gỡ tiktok.com và đồng bộ tập luật mới
        assert proxy.remove_blocked_domain("tiktok.com") is True
        assert proxy.is_blocked("m.tiktok.com") is False

        proxy.replace_blocked_domains(["bad-new.example"])
        assert proxy.is_blocked("bad-new.example") is True
        assert proxy.is_blocked("facebook.com") is False

    def test_empty_question_packet_returns_formerr(self) -> None:
        """Gói DNS có QDCOUNT=0 phải trả RCODE.FORMERR, không forward."""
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

        # 3. Blacklist -> Sinkhole 0.0.0.0 (A) và NXDOMAIN (AAAA)
        blocked_a = DNSRecord.parse(
            proxy.handle_packet(DNSRecord.question("m.tiktok.com", "A").pack())
        )
        assert str(blocked_a.rr[0].rdata) == "0.0.0.0"

        blocked_aaaa = DNSRecord.parse(
            proxy.handle_packet(
                DNSRecord.question("tiktok.com", "AAAA").pack()
            )
        )
        assert blocked_aaaa.header.rcode == RCODE.NXDOMAIN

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

        # 3. Timeout khi phân giải target -> trả rỗng, không lưu cache
        timeout_sock = _make_mock_socket()
        timeout_sock.recvfrom.side_effect = TimeoutError("timed out")
        with patch(
            "agent.network.dns_proxy.socket.socket", return_value=timeout_sock
        ):
            empty_rrs = proxy.resolve_target_records(
                BING_SAFESEARCH_TARGET, QTYPE.A
            )
        assert empty_rrs == []

    def test_from_seed_file_integration(self) -> None:
        """Kiểm tra khởi tạo LocalDNSProxy từ tệp sample_domains.json."""
        proxy = LocalDNSProxy.from_seed_file(
            SEEDS_PATH,
            port=5353,
            resolve_safesearch_target=False,
        )
        assert proxy.is_whitelisted("111.vn") is True
        assert proxy.is_whitelisted("tongdai111.vn") is True
        assert proxy.is_blocked("tiktok.com") is True
        assert proxy.doh_blocker.is_canary("use-application-dns.net") is True
        assert proxy.doh_blocker.is_canary("_dns.resolver.arpa") is True
        assert proxy.doh_blocker.is_doh_resolver("cloudflare-dns.com") is True
        assert proxy.is_blocked("hcmus.edu.vn") is False

    def test_start_loop_windows_connreset_permission_and_cli(self) -> None:
        """Kiểm tra start() chịu WinError 10054/OSError, lỗi gửi và main()."""
        proxy = LocalDNSProxy(host="127.0.0.1", port=5353)
        valid_query = DNSRecord.question("tiktok.com", "A").pack()
        client_addr = ("127.0.0.1", 55000)

        mock_sock = _make_mock_socket()
        mock_sock.recvfrom.side_effect = [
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

        # Lỗi OSError khi sendto không làm sập worker
        broken_send_sock = _make_mock_socket()
        broken_send_sock.sendto.side_effect = OSError("client closed port")
        proxy._serve_datagram(broken_send_sock, valid_query, client_addr)
        broken_send_sock.sendto.assert_called_once()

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

        with (
            patch("sys.argv", ["dns_proxy.py", "--port", "53"]),
            patch.object(
                LocalDNSProxy,
                "start",
                side_effect=[PermissionError("denied"), None],
            ) as mock_fb,
        ):
            dns_proxy.main()
        assert mock_fb.call_count == 2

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
