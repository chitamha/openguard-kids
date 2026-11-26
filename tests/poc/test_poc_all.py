"""
Bộ kiểm thử tự động PoC Tuần 1 & Mốc 23/11/2026: OpenGuard Kids (TV2 - Phú)
Tuân thủ:
- NT2: Data Minimization (chỉ lưu FQDN thuần, không URL/Path).
- NT6: Quyền miễn trừ tối thượng cho Cứu nạn khẩn cấp & Bảo vệ trẻ em
  (Whitelist 111).
- RFC 1035: Kiểm thử phân giải DNS, Sinkhole 0.0.0.0, SafeSearch và Wildcard.
"""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from typing import Any

import pytest
from dnslib import RCODE, DNSRecord

from agent.network.dns_proxy import LocalDNSProxy

# Đường dẫn tới tệp sample_domains.json
SEEDS_PATH = os.path.join(
    os.path.dirname(__file__),
    "..",
    "..",
    "server",
    "app",
    "seeds",
    "sample_domains.json",
)


@pytest.fixture
def seed_data() -> dict[str, Any]:
    """Fixture tải dữ liệu từ tệp sample_domains.json."""
    assert os.path.exists(SEEDS_PATH), (
        f"Không tìm thấy tệp seed tại: {SEEDS_PATH}"
    )
    with open(SEEDS_PATH, encoding="utf-8") as f:
        data: dict[str, Any] = json.load(f)
    return data


@pytest.fixture
def proxy() -> LocalDNSProxy:
    """Fixture khởi tạo đối tượng LocalDNSProxy."""
    return LocalDNSProxy(port=5353)


class TestSeedsComplianceNT2NT6:
    """
    Kiểm thử tuân thủ nguyên tắc NT2 và NT6 của bộ dữ liệu
    sample_domains.json.
    """

    def test_schema_and_compliance_flags(
        self, seed_data: dict[str, Any]
    ) -> None:
        """Kiểm tra schema_version và các cam kết tuân thủ NT2/NT6."""
        assert seed_data.get("schema_version") == "1.0.0"
        compliance = seed_data.get("compliance", [])
        assert "NT2_FQDN_ONLY" in compliance
        assert "NT6_PERMANENT_EMERGENCY_WHITELIST" in compliance

    def test_permanent_whitelist_nt6(self, seed_data: dict[str, Any]) -> None:
        """
        Kiểm tra nhóm Whitelist vĩnh viễn NT6: đúng 7 domain cứu trợ,
        bất biến.
        """
        pw: list[dict[str, Any]] = seed_data.get("permanent_whitelist", [])
        assert len(pw) == 7, (
            f"Whitelist khẩn cấp phải có đúng 7 miền, tìm thấy {len(pw)}"
        )

        expected_domains = {
            "111.vn",
            "tongdai111.vn",
            "hoctructuyen.tongdai111.vn",
            "bocongan.gov.vn",
            "moh.gov.vn",
            "khonggianmang.vn",
            "unicef.org",
        }
        actual_domains = {entry["domain"] for entry in pw}
        assert actual_domains == expected_domains

        for entry in pw:
            assert entry.get("immutable") is True
            assert entry.get("priority") == "CRITICAL"
            assert "hotline" in entry
            assert "category" in entry

    def test_test_domains_structure_and_counts(
        self, seed_data: dict[str, Any]
    ) -> None:
        """Kiểm tra mảng phẳng test_domains: đúng 50 domain chia 5 nhóm."""
        td: list[dict[str, Any]] = seed_data.get("test_domains", [])
        assert isinstance(td, list), (
            "test_domains bắt buộc phải là mảng phẳng (list)"
        )
        assert len(td) == 50, (
            f"test_domains phải có đúng 50 miền, tìm thấy {len(td)}"
        )

        counts = Counter(entry["category"] for entry in td)
        assert counts["education"] == 20
        assert counts["kids_entertainment"] == 10
        assert counts["social_media"] == 8
        assert counts["online_games"] == 7
        assert counts["doh_bypass"] == 5

    def test_nt2_fqdn_only(self, seed_data: dict[str, Any]) -> None:
        """
        Kiểm tra tuân thủ NT2: Toàn bộ tên miền phải là FQDN thuần,
        không chứa URL/Path.
        """
        fqdn_pattern = re.compile(
            r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
            r"(\.[A-Za-z0-9-]{1,63})+$"
        )
        all_domains = [
            d["domain"] for d in seed_data["permanent_whitelist"]
        ] + [d["domain"] for d in seed_data["test_domains"]]

        for dom in all_domains:
            assert "http://" not in dom, f"Vi phạm NT2 (chứa giao thức): {dom}"
            assert "https://" not in dom, (
                f"Vi phạm NT2 (chứa giao thức): {dom}"
            )
            assert "/" not in dom, f"Vi phạm NT2 (chứa đường dẫn): {dom}"
            assert "?" not in dom, f"Vi phạm NT2 (chứa query): {dom}"
            assert " " not in dom, f"Vi phạm NT2 (chứa khoảng trắng): {dom}"
            assert fqdn_pattern.match(dom) is not None, (
                f"Không đúng chuẩn FQDN: {dom}"
            )


class TestDNSProxyEngine:
    """Kiểm thử hoạt động của LocalDNSProxy (F2, NT6, SafeSearch)."""

    def test_emergency_whitelist_immunity(self, proxy: LocalDNSProxy) -> None:
        """
        Kiểm tra tính miễn nhiễm tuyệt đối của Whitelist NT6 trước blacklist.
        """
        proxy.blacklist.add("tongdai111.vn")
        proxy.blacklist.add("111.vn")

        # Dù nằm trong blacklist, is_blocked() vẫn trả về False do NT6 ưu tiên
        assert proxy.is_whitelisted("tongdai111.vn")
        assert proxy.is_whitelisted("sub.tongdai111.vn")
        assert proxy.is_blocked("tongdai111.vn") is False
        assert proxy.is_blocked("111.vn") is False

    def test_wildcard_domain_blocking(self, proxy: LocalDNSProxy) -> None:
        """Kiểm tra thuật toán so khớp tên miền con wildcard."""
        assert proxy.is_blocked("tiktok.com") is True
        assert proxy.is_blocked("m.tiktok.com") is True
        assert proxy.is_blocked("v16.tiktok.com") is True
        # Không được bắt nhầm tên miền chứa từ khóa nhưng khác FQDN
        # (False Positive)
        assert proxy.is_blocked("mytiktok.com") is False

    def test_sinkhole_response_a_record(self, proxy: LocalDNSProxy) -> None:
        """
        Kiểm tra DNS Sinkhole cho bản ghi A: trả về 0.0.0.0, AA=1, QR=1,
        RCODE=0.
        """
        req = DNSRecord.question("tiktok.com", "A")
        raw_resp = proxy.build_sinkhole(req)
        resp = DNSRecord.parse(raw_resp)

        assert resp.header.qr == 1  # 1 = Response
        assert resp.header.aa == 1  # 1 = Authoritative Answer
        assert resp.header.rcode == RCODE.NOERROR
        assert len(resp.rr) == 1
        assert str(resp.rr[0].rdata) == "0.0.0.0"
        assert resp.rr[0].ttl == 60

    def test_sinkhole_response_aaaa_record(self, proxy: LocalDNSProxy) -> None:
        """Kiểm tra DNS Sinkhole cho bản ghi IPv6 (AAAA): trả về NXDOMAIN."""
        req = DNSRecord.question("tiktok.com", "AAAA")
        raw_resp = proxy.build_sinkhole(req)
        resp = DNSRecord.parse(raw_resp)

        assert resp.header.qr == 1
        assert resp.header.rcode == RCODE.NXDOMAIN
        assert len(resp.rr) == 0

    def test_safesearch_rewrite(self, proxy: LocalDNSProxy) -> None:
        """Kiểm tra Cưỡng chế SafeSearch cho Google: trả về 216.239.38.120."""
        assert proxy.is_safesearch("www.google.com") is True
        assert proxy.is_safesearch("google.com") is True

        req = DNSRecord.question("www.google.com", "A")
        raw_resp = proxy.build_safesearch(req)
        resp = DNSRecord.parse(raw_resp)

        assert resp.header.qr == 1
        assert resp.header.aa == 1
        assert len(resp.rr) == 1
        assert str(resp.rr[0].rdata) == "216.239.38.120"
