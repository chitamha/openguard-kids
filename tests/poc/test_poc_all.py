"""
Bộ kiểm thử tự động PoC Tuần 1 & Mốc 23/11/2026: OpenGuard Kids (TV2 - Phú)
Tuân thủ:
- NT2: Data Minimization (chỉ lưu FQDN thuần, không URL/Path).
- NT6: Quyền miễn trừ tối thượng cho Cứu nạn khẩn cấp & Bảo vệ trẻ em
  (Whitelist 111).
- RFC 1035: Kiểm thử phân giải DNS, Sinkhole 0.0.0.0, Canary NXDOMAIN,
  SafeSearch CNAME Rewrite và Wildcard.
"""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from dnslib import QTYPE, RCODE, DNSRecord

from agent.network import dns_proxy
from agent.network.dns_proxy import LocalDNSProxy
from agent.network.safesearch import GOOGLE_SAFESEARCH_TARGET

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


def _make_mock_socket() -> MagicMock:
    """Tạo socket giả lập hỗ trợ context manager ('with socket(...)')."""
    mock_sock = MagicMock()
    mock_sock.__enter__.return_value = mock_sock
    return mock_sock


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
    """Fixture khởi tạo đối tượng LocalDNSProxy (không gọi mạng thật)."""
    return LocalDNSProxy(
        port=5353,
        host_v6=None,
        resolve_safesearch_target=False,
    )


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
        """Kiểm tra mảng phẳng test_domains: đúng 210 domain chia 6 nhóm."""
        td: list[dict[str, Any]] = seed_data.get("test_domains", [])
        assert isinstance(td, list), (
            "test_domains bắt buộc phải là mảng phẳng (list)"
        )
        assert len(td) == 210, (
            f"test_domains phải có đúng 210 miền, tìm thấy {len(td)}"
        )

        counts = Counter(entry["category"] for entry in td)
        assert counts["education"] == 45
        assert counts["kids_entertainment"] == 30
        assert counts["social_media"] == 35
        assert counts["online_games"] == 35
        assert counts["harmful_content"] == 40
        assert counts["uncategorized"] == 25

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
    """Kiểm thử hoạt động của LocalDNSProxy (F2, NT6, DoH, SafeSearch)."""

    def test_emergency_whitelist_immunity(self, proxy: LocalDNSProxy) -> None:
        """
        Kiểm tra tính miễn nhiễm tuyệt đối của Whitelist NT6 trước blacklist.
        """
        proxy.add_blocked_domain("tongdai111.vn")
        proxy.add_blocked_domain("111.vn")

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

        assert resp.header.qr == 1
        assert resp.header.aa == 1
        assert resp.header.rcode == RCODE.NOERROR
        assert len(resp.rr) == 1
        assert str(resp.rr[0].rdata) == "0.0.0.0"
        assert resp.rr[0].ttl == 60

    def test_sinkhole_response_aaaa_record(self, proxy: LocalDNSProxy) -> None:
        """Kiểm tra DNS Sinkhole cho bản ghi IPv6 (AAAA): trả về ::."""
        req = DNSRecord.question("tiktok.com", "AAAA")
        raw_resp = proxy.build_sinkhole(req)
        resp = DNSRecord.parse(raw_resp)

        assert resp.header.qr == 1
        assert resp.header.rcode == RCODE.NOERROR
        assert len(resp.rr) == 1
        assert str(resp.rr[0].rdata) == "::"
        assert resp.rr[0].ttl == 60

    def test_safesearch_rewrite(self, proxy: LocalDNSProxy) -> None:
        """Kiểm tra Cưỡng chế SafeSearch CNAME Rewrite cho Google."""
        assert proxy.is_safesearch("www.google.com") is True
        assert proxy.is_safesearch("google.com") is True

        req = DNSRecord.question("www.google.com", "A")
        raw_resp = proxy.build_safesearch(req)
        resp = DNSRecord.parse(raw_resp)

        assert resp.header.qr == 1
        assert resp.header.aa == 1
        assert resp.header.rcode == RCODE.NOERROR
        assert len(resp.rr) == 1
        assert resp.rr[0].rtype == QTYPE.CNAME
        assert str(resp.rr[0].rdata) == GOOGLE_SAFESEARCH_TARGET + "."

    def test_normalize_domain(self) -> None:
        """Kiểm tra chuẩn hóa tên miền chữ hoa và dấu chấm cuối."""
        assert LocalDNSProxy.normalize("WWW.Google.COM.") == "www.google.com"

    def test_safesearch_aaaa_cname(self, proxy: LocalDNSProxy) -> None:
        """Kiểm tra SafeSearch AAAA trả NOERROR + CNAME (không NXDOMAIN)."""
        req = DNSRecord.question("www.google.com", "AAAA")
        resp = DNSRecord.parse(proxy.build_safesearch(req))

        assert resp.header.qr == 1
        assert resp.header.aa == 1
        assert resp.header.rcode == RCODE.NOERROR
        assert len(resp.rr) == 1
        assert resp.rr[0].rtype == QTYPE.CNAME
        assert str(resp.rr[0].rdata) == GOOGLE_SAFESEARCH_TARGET + "."

    def test_forward_upstream_success(self) -> None:
        """Kiểm tra chuyển tiếp gói tin DNS lên upstream thành công."""
        proxy = LocalDNSProxy(upstream="1.1.1.1")
        req = DNSRecord.question("example.com", "A")
        raw_query = req.pack()
        expected_resp = req.reply().pack()

        mock_sock = _make_mock_socket()
        mock_sock.recvfrom.return_value = (expected_resp, ("1.1.1.1", 53))

        with patch(
            "agent.network.dns_proxy.socket.socket", return_value=mock_sock
        ):
            result = proxy.forward_upstream(raw_query, req)

        assert result == expected_resp
        mock_sock.settimeout.assert_called_once_with(2.5)
        mock_sock.sendto.assert_called_once_with(raw_query, ("1.1.1.1", 53))
        mock_sock.__exit__.assert_called_once()

    def test_forward_upstream_timeout(self) -> None:
        """Kiểm tra upstream timeout trả về SERVFAIL và đóng socket."""
        proxy = LocalDNSProxy(upstream="8.8.8.8")
        req = DNSRecord.question("example.com", "A")

        mock_sock = _make_mock_socket()
        mock_sock.recvfrom.side_effect = TimeoutError("timed out")

        with patch(
            "agent.network.dns_proxy.socket.socket", return_value=mock_sock
        ):
            raw_resp = proxy.forward_upstream(req.pack(), req)

        resp = DNSRecord.parse(raw_resp)
        assert resp.header.rcode == RCODE.SERVFAIL
        mock_sock.__exit__.assert_called_once()

    def test_handle_packet_all_branches(self, proxy: LocalDNSProxy) -> None:
        """Kiểm tra tất cả các nhánh điều phối trong handle_packet."""
        assert proxy.handle_packet(b"\x00\x01") == b""

        canary_raw = DNSRecord.question("use-application-dns.net", "A").pack()
        canary_resp = DNSRecord.parse(proxy.handle_packet(canary_raw))
        assert canary_resp.header.rcode == RCODE.NXDOMAIN

        google_raw = DNSRecord.question("www.google.com", "A").pack()
        google_resp = DNSRecord.parse(proxy.handle_packet(google_raw))
        assert google_resp.rr[0].rtype == QTYPE.CNAME
        assert str(google_resp.rr[0].rdata) == GOOGLE_SAFESEARCH_TARGET + "."

        tiktok_raw = DNSRecord.question("tiktok.com", "A").pack()
        tiktok_resp = DNSRecord.parse(proxy.handle_packet(tiktok_raw))
        assert str(tiktok_resp.rr[0].rdata) == "0.0.0.0"

        nt6_raw = DNSRecord.question("111.vn", "A").pack()
        with patch.object(
            proxy, "forward_upstream", return_value=b"nt6-ok"
        ) as mock_fwd:
            assert proxy.handle_packet(nt6_raw) == b"nt6-ok"
            mock_fwd.assert_called_once()

        allowed_raw = DNSRecord.question("example.org", "A").pack()
        with patch.object(
            proxy, "forward_upstream", return_value=b"allowed-ok"
        ) as mock_fwd:
            assert proxy.handle_packet(allowed_raw) == b"allowed-ok"
            mock_fwd.assert_called_once()

    def test_start_loop_and_interrupt(self, proxy: LocalDNSProxy) -> None:
        """Kiểm tra vòng lặp start xử lý gói tin và dừng an toàn khi Ctrl+C."""
        valid_query = DNSRecord.question("tiktok.com", "A").pack()
        client_addr = ("127.0.0.1", 54321)

        mock_sock = _make_mock_socket()
        mock_sock.recvfrom.side_effect = [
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

    def test_start_permission_error(self) -> None:
        """Kiểm tra bind bị PermissionError đóng socket và ném ngoại lệ."""
        proxy = LocalDNSProxy(host="127.0.0.1", port=53)
        mock_sock = _make_mock_socket()
        mock_sock.bind.side_effect = PermissionError("access denied")

        with (
            patch(
                "agent.network.dns_proxy.socket.socket",
                return_value=mock_sock,
            ),
            pytest.raises(PermissionError),
        ):
            proxy.start()

        mock_sock.__exit__.assert_called_once()

    def test_main_cli_flows(self) -> None:
        """Kiểm tra hàm main: chạy bình thường, fallback 53->5353 và exit."""
        with (
            patch("sys.argv", ["dns_proxy.py", "--port", "5353"]),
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
            ) as mock_fallback,
        ):
            dns_proxy.main()
        assert mock_fallback.call_count == 2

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
