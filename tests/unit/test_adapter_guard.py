"""
Bộ kiểm thử đơn vị cho TV2 (02/12/2026 - F2, M1, M3):
- agent/network/windows_enforcer.py (DNS 127.0.0.1, Firewall DoH, Registry)
- agent/network/adapter_guard.py (Giám sát & giật DNS <= 5s)
- agent/installer/setup_dns.ps1 (cấu trúc & tương thích PowerShell 5.1+)
- Các bản vá DNS Proxy / SafeSearch / DoH Blocker / sample_domains (>= 200)
- scripts/generate_pdf.py (parser PCAPNG Npcap Loopback/Eth & xuất PDF M1)
"""

from __future__ import annotations

import json
import socket
import struct
import subprocess
import threading
import time
import types
from collections import Counter
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from dnslib import CNAME, QTYPE, RCODE, RR, A, DNSRecord

from agent.enforcers.doh_blocker import DoHBlocker
from agent.network.adapter_guard import AdapterCheckRecord, AdapterGuard
from agent.network.dns_proxy import (
    EMERGENCY_WHITELIST,
    LocalDNSProxy,
    _parse_server_exempt,
    _read_server_url_from_config,
    _recv_exact,
)
from agent.network.safesearch import (
    GOOGLE_SAFESEARCH_TARGET,
    SafeSearchEnforcer,
)
from agent.network.windows_enforcer import (
    DEFAULT_LOCAL_DNS_V4,
    DEFAULT_LOCAL_DNS_V6,
    DOH_REGISTRY_POLICIES,
    WindowsNetworkEnforcer,
    build_firewall_add_commands,
    build_firewall_delete_commands,
    build_registry_disable_doh_commands,
    build_registry_rollback_commands,
    build_reset_dns_dhcp_command,
    build_reset_dns_v6_dhcp_command,
    build_set_dns_command,
    build_set_dns_v6_command,
    extract_exempt_ips,
    parse_active_adapters,
    parse_ipv4_dns_servers,
    parse_ipv6_dns_servers,
    validate_adapter_name,
)
from scripts import generate_pdf as pdf_mod

REPO_ROOT = Path(__file__).resolve().parents[2]
SEEDS_PATH = REPO_ROOT / "server" / "app" / "seeds" / "sample_domains.json"
SETUP_PS1_PATH = REPO_ROOT / "agent" / "installer" / "setup_dns.ps1"


def _fake_proc(returncode: int = 0, stdout: str = "", stderr: str = "") -> Any:
    return types.SimpleNamespace(
        returncode=returncode, stdout=stdout, stderr=stderr
    )


def _make_pcapng_block(block_type: int, body: bytes) -> bytes:
    pad = (-len(body)) % 4
    padded = body + (b"\x00" * pad)
    total_len = 12 + len(padded)
    return (
        struct.pack("<II", block_type, total_len)
        + padded
        + struct.pack("<I", total_len)
    )


def _wrap_ipv4_udp(
    dns_payload: bytes,
    *,
    src_port: int = 53000,
    dst_port: int = 53,
    proto: int = 17,
    link_type: int = 0,
) -> bytes:
    udp_len = 8 + len(dns_payload)
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    ip_total = 20 + udp_len
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total,
        1,
        0,
        64,
        proto,
        0,
        socket.inet_aton("127.0.0.1"),
        socket.inet_aton("127.0.0.1"),
    )
    if link_type == 0:
        return struct.pack("<I", 2) + ip_hdr + udp_hdr + dns_payload
    eth_hdr = (b"\x00" * 12) + struct.pack("!H", 0x0800)
    return eth_hdr + ip_hdr + udp_hdr + dns_payload


def _write_sample_pcapng(path: Path) -> None:
    shb = _make_pcapng_block(
        0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    )
    idb_null = _make_pcapng_block(1, struct.pack("<HHI", 0, 0, 65535))
    idb_eth = _make_pcapng_block(1, struct.pack("<HHI", 1, 0, 65535))

    q_111 = DNSRecord.question("111.vn", "A")
    r_111 = q_111.reply()
    r_111.header.aa = 0
    r_111.add_answer(RR("111.vn", QTYPE.A, rdata=A("103.1.2.3"), ttl=300))

    proxy = LocalDNSProxy(resolve_safesearch_target=False)
    r_tiktok = proxy.handle_packet(
        DNSRecord.question("tiktok.com", "A").pack()
    )
    r_google = proxy.handle_packet(
        DNSRecord.question("www.google.com", "A").pack()
    )
    r_canary = proxy.handle_packet(
        DNSRecord.question("use-application-dns.net", "A").pack()
    )

    frames = [
        (0, _wrap_ipv4_udp(q_111.pack(), link_type=0)),
        (0, _wrap_ipv4_udp(r_111.pack(), src_port=53, dst_port=53000)),
        (
            1,
            _wrap_ipv4_udp(r_tiktok, src_port=53, dst_port=53001, link_type=1),
        ),
        (0, _wrap_ipv4_udp(r_google, src_port=53, dst_port=53002)),
        (0, _wrap_ipv4_udp(r_canary, src_port=53, dst_port=53003)),
        # Frame không phải DNS / không hợp lệ để phủ toàn bộ nhánh lọc
        (0, _wrap_ipv4_udp(b"\xff", src_port=53, dst_port=53004)),
        (0, _wrap_ipv4_udp(b"nope", src_port=80, dst_port=8080)),
        (0, _wrap_ipv4_udp(b"tcp", proto=6)),
        (0, b"\x00\x01"),
        (0, struct.pack("<I", 23) + b"\x00" * 24),
        (1, b"\x00" * 10),
        (1, (b"\x00" * 12) + struct.pack("!H", 0x86DD) + b"\x00" * 24),
        (0, struct.pack("<I", 2) + b"\x45" * 10),
    ]
    epbs = []
    for iface_id, frame in frames:
        epb_body = (
            struct.pack("<IIIII", iface_id, 0, 0, len(frame), len(frame))
            + frame
        )
        epbs.append(_make_pcapng_block(6, epb_body))
    # Thêm đuôi block hỏng ngắn để phủ điều kiện break
    bad_tail = struct.pack("<III", 6, 4, 4)
    path.write_bytes(shb + idb_null + idb_eth + b"".join(epbs) + bad_tail)


def test_windows_enforcer_helpers_and_commands() -> None:
    """Kiểm tra validate adapter, exempt IP, parser netsh & builder lệnh."""
    assert validate_adapter_name("  Wi-Fi  ") == "Wi-Fi"
    with pytest.raises(ValueError, match="Invalid"):
        validate_adapter_name("   ")
    with pytest.raises(ValueError, match="Unsafe"):
        validate_adapter_name("Wi-Fi; calc.exe")

    assert extract_exempt_ips(None) == frozenset()
    assert extract_exempt_ips("   ") == frozenset()
    assert extract_exempt_ips("203.0.113.5") == frozenset({"203.0.113.5"})
    assert extract_exempt_ips("[2001:db8::1]") == frozenset({"2001:db8::1"})
    assert extract_exempt_ips("https://1.1.1.1:8443") == frozenset({"1.1.1.1"})
    assert extract_exempt_ips("https://ogk.example.com") == frozenset()
    assert extract_exempt_ips("http://") == frozenset()

    iface_text = (
        "Idx Met MTU State Name\n"
        "--- --- --- ----- ----\n"
        "  1  75 4294967295 connected Loopback Pseudo-Interface 1\n"
        " 12  25 1500 connected Wi-Fi\n"
        " 15  35 1500 disconnected Ethernet 2\n"
        " 18  20 1500 connected Ethernet\n"
    )
    assert parse_active_adapters(iface_text) == ["Wi-Fi", "Ethernet"]

    dns_text = (
        'Configuration for interface "Wi-Fi"\n'
        "    DNS servers configured through DHCP: 8.8.8.8\n"
        "                                         999.999.999.999\n"
        "                                         1.1.1.1\n"
        "                                         8.8.8.8\n"
    )
    assert parse_ipv4_dns_servers(dns_text) == ["8.8.8.8", "1.1.1.1"]

    dns_v6_text = (
        'Configuration for interface "Wi-Fi"\n'
        "    DNS servers configured through DHCP: 2001:4860:4860::8888\n"
        "                                         fe80::1%12\n"
        "                                         gggg::1\n"
        "                                         2001:4860:4860::8888\n"
    )
    assert parse_ipv6_dns_servers(dns_v6_text) == [
        "2001:4860:4860::8888",
        "fe80::1",
    ]

    set_cmd = build_set_dns_command("Wi-Fi", DEFAULT_LOCAL_DNS_V4)
    assert "name=Wi-Fi" in set_cmd and "address=127.0.0.1" in set_cmd
    set_v6_cmd = build_set_dns_v6_command("Wi-Fi", DEFAULT_LOCAL_DNS_V6)
    assert "ipv6" in set_v6_cmd and "address=::1" in set_v6_cmd
    reset_cmd = build_reset_dns_dhcp_command("Wi-Fi")
    assert "source=dhcp" in reset_cmd
    reset_v6_cmd = build_reset_dns_v6_dhcp_command("Wi-Fi")
    assert "ipv6" in reset_v6_cmd and "source=dhcp" in reset_v6_cmd

    fw_cmds = build_firewall_add_commands(
        ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"],
        exempt_ips=["1.1.1.1"],
    )
    assert len(fw_cmds) == 6
    v4_cmds = [c for c in fw_cmds if any(a.endswith("-IPv4") for a in c)]
    v6_cmds = [c for c in fw_cmds if any(a.endswith("-IPv6") for a in c)]
    assert len(v4_cmds) == 3 and len(v6_cmds) == 3
    assert all("remoteip=8.8.8.8" in cmd for cmd in v4_cmds)
    assert all("remoteip=2606:4700:4700::1111" in cmd for cmd in v6_cmds)
    assert (
        build_firewall_add_commands(["1.1.1.1"], exempt_ips=["1.1.1.1"]) == []
    )
    assert len(build_firewall_delete_commands()) == 9
    assert len(build_registry_disable_doh_commands()) == len(
        DOH_REGISTRY_POLICIES
    )
    assert len(build_registry_rollback_commands()) == len(
        DOH_REGISTRY_POLICIES
    )


def test_windows_enforcer_apply_rollback_and_errors() -> None:
    """Kiểm tra WindowsNetworkEnforcer trên POSIX, Windows mock & lỗi."""
    with pytest.raises(ValueError, match="timeout_sec"):
        WindowsNetworkEnforcer(timeout_sec=0)

    posix_enf = WindowsNetworkEnforcer(os_name="posix", server_url="8.8.8.8")
    assert posix_enf.dns_ip == "127.0.0.1"
    assert posix_enf.dns_ip_v6 == "::1"
    assert posix_enf.exempt_ips == frozenset({"8.8.8.8"})
    assert posix_enf.list_active_adapters() == []
    assert posix_enf.get_adapter_dns_servers("Wi-Fi") == []
    assert posix_enf.get_adapter_dns_v6_servers("Wi-Fi") == []
    assert posix_enf.flush_dns_cache().ok is False

    seen_cmds: list[list[str]] = []

    def _ok_runner(cmd: list[str], **_kw: Any) -> Any:
        seen_cmds.append(cmd)
        if (
            cmd[:4] == ["netsh", "interface", "ipv4", "show"]
            and cmd[4] == "interfaces"
        ):
            return _fake_proc(0, " 7 25 1500 connected Wi-Fi\n")
        if (
            cmd[:4] == ["netsh", "interface", "ipv4", "show"]
            and cmd[4] == "dnsservers"
        ):
            return _fake_proc(
                0, "    Statically Configured DNS Servers: 127.0.0.1\n"
            )
        if (
            cmd[:4] == ["netsh", "interface", "ipv6", "show"]
            and cmd[4] == "dnsservers"
        ):
            return _fake_proc(
                0, "    Statically Configured DNS Servers: ::1\n"
            )
        return _fake_proc(0, "Ok.")

    win_enf = WindowsNetworkEnforcer(
        doh_ips=["1.1.1.1", "8.8.8.8"],
        server_url="https://1.1.1.1",
        runner=_ok_runner,
        os_name="nt",
    )
    assert win_enf.list_active_adapters() == ["Wi-Fi"]
    assert win_enf.get_adapter_dns_servers("Wi-Fi") == ["127.0.0.1"]
    assert win_enf.get_adapter_dns_v6_servers("Wi-Fi") == ["::1"]

    applied = win_enf.apply_all()
    assert applied.ok is True
    assert applied.action == "apply"
    assert applied.adapters == ("Wi-Fi",)
    assert any(
        c[0] == "reg" and c[1] == "add" and "DnsOverHttpsMode" in c
        for c in seen_cmds
    )

    rolled = win_enf.rollback_all(adapters=["Wi-Fi"])
    assert rolled.ok is True
    assert rolled.action == "rollback"
    rolled_auto = win_enf.rollback_all()
    assert rolled_auto.ok is True
    applied_explicit = win_enf.apply_all(adapters=["Ethernet"])
    assert applied_explicit.adapters == ("Ethernet",)

    def _err_runner(_cmd: list[str], **_kw: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd="netsh", timeout=1.0)

    err_enf = WindowsNetworkEnforcer(runner=_err_runner, os_name="nt")
    res_err = err_enf.set_adapter_dns("Wi-Fi")
    assert res_err.ok is False
    assert res_err.returncode == -1


def test_adapter_guard_snapback_sla_loop_and_background() -> None:
    """Kiểm tra AdapterGuard giật DNS <= 5s, ghi sự kiện NT2 & luồng nền."""
    with pytest.raises(ValueError, match="poll_interval_sec"):
        AdapterGuard(poll_interval_sec=0)
    with pytest.raises(ValueError, match="sla_ms"):
        AdapterGuard(sla_ms=-1)

    default_guard = AdapterGuard()
    assert default_guard.expected_dns == "127.0.0.1"
    assert default_guard.poll_interval_sec == 2.0

    dns_state: dict[str, list[str]] = {"Wi-Fi": ["127.0.0.1"]}
    dns_v6_state: dict[str, list[str]] = {"Wi-Fi": []}
    fail_set = {"value": False}
    flushed = {"count": 0}

    def _runner(cmd: list[str], **_kw: Any) -> Any:
        if cmd[:5] == ["netsh", "interface", "ipv4", "show", "interfaces"]:
            return _fake_proc(0, " 10 25 1500 connected Wi-Fi\n")
        if cmd[:5] == ["netsh", "interface", "ipv4", "show", "dnsservers"]:
            return _fake_proc(0, "\n".join(dns_state["Wi-Fi"]))
        if cmd[:5] == ["netsh", "interface", "ipv6", "show", "dnsservers"]:
            return _fake_proc(0, "\n".join(dns_v6_state["Wi-Fi"]))
        if cmd[:5] == ["netsh", "interface", "ipv4", "set", "dnsservers"]:
            if fail_set["value"]:
                return _fake_proc(1, stderr="Access is denied.")
            dns_state["Wi-Fi"] = ["127.0.0.1"]
            return _fake_proc(0, "Ok.")
        if cmd[:5] == ["netsh", "interface", "ipv6", "set", "dnsservers"]:
            if fail_set["value"]:
                return _fake_proc(1, stderr="IPv6 access denied.")
            dns_v6_state["Wi-Fi"] = ["::1"]
            return _fake_proc(0, "Ok.")
        assert cmd == ["ipconfig", "/flushdns"]
        flushed["count"] += 1
        return _fake_proc(0, "Flushed")

    enforcer = WindowsNetworkEnforcer(runner=_runner, os_name="nt")
    ticks = iter([10.0, 10.12, 15.0, 15.04, 20.0, 20.05, 30.0, 36.0])
    events: list[AdapterCheckRecord] = []

    guard = AdapterGuard(
        enforcer=enforcer,
        poll_interval_sec=0.01,
        sla_ms=5000.0,
        clock=lambda: next(ticks, 40.0),
        on_tamper=events.append,
    )
    assert guard.is_dns_compliant(["127.0.0.1"]) is True
    assert guard.is_dns_compliant(["127.0.0.1", "8.8.8.8"]) is False
    assert guard.is_ipv6_dns_compliant([]) is True
    assert guard.is_ipv6_dns_compliant(["0:0:0:0:0:0:0:1"]) is True
    assert guard.is_ipv6_dns_compliant(["2001:4860:4860::8888"]) is False
    assert guard.is_ipv6_dns_compliant(["not-ipv6"]) is False

    # 1. Bình thường -> không tamper
    ok_records = guard.check_once()
    assert len(ok_records) == 1
    assert ok_records[0].tampered is False

    # 2. Trẻ đổi DNS sang 8.8.8.8 -> giật lại 127.0.0.1 trong 120ms (<= 5000ms)
    dns_state["Wi-Fi"] = ["8.8.8.8", "1.1.1.1"]
    tamper_records = guard.check_once()
    rec = tamper_records[0]
    assert rec.tampered is True
    assert rec.restored is True
    assert rec.recovery_ms == pytest.approx(120.0)
    assert rec.within_sla is True
    assert dns_state["Wi-Fi"] == ["127.0.0.1"]
    assert flushed["count"] == 1
    assert guard.tamper_count == 1
    assert guard.restore_count == 1
    assert len(guard.history) == 1
    ev_payload = rec.to_event_payload()
    assert ev_payload["event_type"] == "dns_tampered"
    assert ev_payload["subject"] == "network_adapter"
    assert len(events) == 1

    # 2b. Trẻ đổi DNS IPv6 sang 2001:4860:4860::8888 -> giật lại ::1
    dns_v6_state["Wi-Fi"] = ["2001:4860:4860::8888"]
    v6_rec = guard.check_adapter("Wi-Fi")
    assert v6_rec.tampered is True and v6_rec.restored is True
    assert dns_v6_state["Wi-Fi"] == ["::1"]
    assert v6_rec.recovery_ms == pytest.approx(40.0)
    assert guard.check_adapter("Wi-Fi").tampered is False

    # 3. Khi netsh lỗi (thiếu quyền Admin) -> restored=False (IPv4 & IPv6)
    dns_state["Wi-Fi"] = ["9.9.9.9"]
    dns_v6_state["Wi-Fi"] = ["2620:fe::fe"]
    fail_set["value"] = True
    failed_rec = guard.check_adapter("Wi-Fi")
    assert failed_rec.tampered is True
    assert failed_rec.restored is False
    assert failed_rec.within_sla is False
    assert "Access is denied" in failed_rec.error
    assert "IPv6 access denied" in failed_rec.error
    dns_v6_state["Wi-Fi"] = ["::1"]

    # 4. Fixed adapters + callback lỗi không làm sập guard + vượt SLA
    fail_set["value"] = False
    dns_state["Wi-Fi"] = ["1.1.1.1"]

    def _boom(_rec: AdapterCheckRecord) -> None:
        raise RuntimeError("callback boom")

    fixed_guard = AdapterGuard(
        enforcer=enforcer,
        adapters=["Wi-Fi"],
        poll_interval_sec=0.005,
        sla_ms=5000.0,
        flush_on_restore=False,
        clock=lambda: next(ticks, 50.0),
        on_tamper=_boom,
    )
    slow_rec = fixed_guard.check_once()[0]
    assert slow_rec.restored is True
    assert slow_rec.within_sla is False

    # 5. run_loop & start/stop nền
    assert fixed_guard.run_loop(max_cycles=2) == 2
    stop_evt = threading.Event()
    assert fixed_guard.run_loop(stop_event=stop_evt, max_cycles=1) == 1
    fixed_guard.start()
    fixed_guard.start()
    assert fixed_guard.is_running is True
    time.sleep(0.02)
    fixed_guard.stop(timeout_sec=1.0)
    assert fixed_guard.is_running is False
    fixed_guard.stop(timeout_sec=1.0)


def test_setup_dns_ps1_rules_and_ps51_compat() -> None:
    """Xác minh setup_dns.ps1 có đủ Apply/Rollback/Status & tương thích PS5."""
    script = SETUP_PS1_PATH.read_text(encoding="utf-8")
    assert "#Requires -RunAsAdministrator" in script
    assert "127.0.0.1" in script
    assert "OpenGuardKids-BlockDoH" in script
    assert "DnsOverHttpsMode" in script
    assert "DNSOverHTTPS" in script
    assert "EnableAutoDoh" in script
    assert "Apply" in script and "Rollback" in script and "Status" in script
    assert "@(Get-TargetAdapters)" in script
    assert "PSObject.Properties.Name" in script
    assert 'Suffix = "IPv4"' in script and 'Suffix = "IPv6"' in script
    assert "IPv4, IPv6" in script
    assert " ? " not in script  # Không dùng toán tử 3 ngôi PS7


def test_dns_proxy_tv2_patches_and_200_plus_seeds(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Kiểm thử toàn bộ bản vá 02/12: 7 NT6, schedule, FORMERR, ::, TC=1."""
    # 1. Đúng 7 miền NT6 bất biến
    assert EMERGENCY_WHITELIST == frozenset(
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

    # 2. sample_domains.json >= 200 tên miền đủ 6 nhóm + 7 NT6
    seed_data = json.loads(SEEDS_PATH.read_text(encoding="utf-8"))
    assert len(seed_data["permanent_whitelist"]) == 7
    td = seed_data["test_domains"]
    assert len(td) >= 200
    counts = Counter(item["category"] for item in td)
    expected_cats = {
        "education",
        "kids_entertainment",
        "social_media",
        "online_games",
        "harmful_content",
        "uncategorized",
    }
    assert set(counts.keys()) == expected_cats
    assert all(counts[cat] >= 25 for cat in expected_cats)

    # 3. _parse_server_exempt & tự động miễn chặn Cloud VPS (domain + IP)
    assert _parse_server_exempt(None) == (None, None)
    assert _parse_server_exempt("   ") == (None, None)
    assert _parse_server_exempt("203.0.113.9") == (None, "203.0.113.9")
    assert _parse_server_exempt("[2001:db8::9]") == (None, "2001:db8::9")
    assert _parse_server_exempt("https://203.0.113.9:8443") == (
        None,
        "203.0.113.9",
    )
    assert _parse_server_exempt("https://vps.ogk.vn/api/v1") == (
        "vps.ogk.vn",
        None,
    )
    assert _parse_server_exempt("http://") == (None, None)

    monkeypatch.setenv("OGK_SERVER_URL", "https://cloud.ogk.vn")
    vps_proxy = LocalDNSProxy(
        blacklist=["cloud.ogk.vn", "tiktok.com"],
        resolve_safesearch_target=False,
    )
    assert vps_proxy.server_exempt_domains == frozenset({"cloud.ogk.vn"})
    assert vps_proxy.is_whitelisted("cloud.ogk.vn") is True
    assert vps_proxy.is_blocked("cloud.ogk.vn") is False
    assert vps_proxy.is_server_exempt("") is False
    vps_proxy.replace_whitelisted_domains(["school.edu.vn"])
    assert vps_proxy.is_whitelisted("cloud.ogk.vn") is True
    vps_proxy.set_server_url("https://203.0.113.50:443")
    assert vps_proxy.server_exempt_ips == frozenset({"203.0.113.50"})
    assert vps_proxy.is_server_exempt("203.0.113.50") is True
    assert vps_proxy.is_server_exempt("not-an-ip.example") is False
    assert vps_proxy.is_whitelisted("203.0.113.50") is True
    vps_proxy.set_server_url("https://111.vn")
    assert vps_proxy.is_whitelisted("sub.111.vn") is True
    vps_proxy.replace_whitelisted_domains(["school.edu.vn"])
    assert vps_proxy.is_whitelisted("sub.111.vn") is True
    vps_proxy.set_server_url(None)
    assert vps_proxy.is_whitelisted("111.vn") is True
    assert vps_proxy.is_whitelisted("sub.111.vn") is True
    monkeypatch.delenv("OGK_SERVER_URL", raising=False)

    no_auto = LocalDNSProxy(
        auto_whitelist_server=False, resolve_safesearch_target=False
    )
    assert no_auto.server_exempt_domains == frozenset()

    # Fallback đọc server_url từ config.json khi chưa có biến OGK_SERVER_URL
    missing_cfg = tmp_path / "missing_cfg.json"
    assert _read_server_url_from_config(missing_cfg) == ""
    bad_json_cfg = tmp_path / "bad.json"
    bad_json_cfg.write_text("{broken", encoding="utf-8")
    assert _read_server_url_from_config(bad_json_cfg) == ""
    list_json_cfg = tmp_path / "list.json"
    list_json_cfg.write_text('["not-dict"]', encoding="utf-8")
    assert _read_server_url_from_config(list_json_cfg) == ""
    valid_cfg = tmp_path / "config.json"
    valid_cfg.write_text(
        json.dumps({"server_url": "https://cfg.ogk.vn"}), encoding="utf-8"
    )
    cfg_proxy = LocalDNSProxy(
        blacklist=["cfg.ogk.vn"],
        config_path=valid_cfg,
        resolve_safesearch_target=False,
    )
    assert cfg_proxy.server_exempt_domains == frozenset({"cfg.ogk.vn"})
    assert cfg_proxy.is_blocked("cfg.ogk.vn") is False

    # 4. Hỗ trợ ALLOW_WITH_SCHEDULE từ seed
    sched_proxy = LocalDNSProxy.from_seed_file(
        SEEDS_PATH,
        resolve_safesearch_target=False,
        include_schedule_restricted=False,
    )
    assert "pbskids.org" in sched_proxy.schedule_limited
    assert sched_proxy.is_schedule_limited("pbskids.org") is True
    assert sched_proxy.is_blocked("pbskids.org") is False
    sched_proxy.set_schedule_restricted(True)
    assert sched_proxy.is_blocked("pbskids.org") is True

    # 5. Chặn QDCOUNT != 1 và QNAME lỗi -> FORMERR
    multi_q = DNSRecord.question("a.example", "A")
    multi_q.add_question(DNSRecord.question("b.example", "A").q)
    resp_multi = DNSRecord.parse(sched_proxy.handle_packet(multi_q.pack()))
    assert resp_multi.header.rcode == RCODE.FORMERR

    bad_q = DNSRecord.question("-bad-.example", "A")
    resp_bad = DNSRecord.parse(sched_proxy.handle_packet(bad_q.pack()))
    assert resp_bad.header.rcode == RCODE.FORMERR

    # 6. Sinkhole AAAA -> :: (cả LocalDNSProxy và DoHBlocker)
    aaaa_resp = DNSRecord.parse(
        sched_proxy.build_sinkhole(DNSRecord.question("tiktok.com", "AAAA"))
    )
    assert aaaa_resp.header.rcode == RCODE.NOERROR
    assert aaaa_resp.rr[0].rtype == QTYPE.AAAA
    assert str(aaaa_resp.rr[0].rdata) == "::"

    txt_resp = DNSRecord.parse(
        sched_proxy.build_sinkhole(DNSRecord.question("tiktok.com", "TXT"))
    )
    assert txt_resp.header.rcode == RCODE.NXDOMAIN

    doh = DoHBlocker()
    doh_aaaa = DNSRecord.parse(
        doh.build_resolver_block(DNSRecord.question("dns.google", "AAAA"))
    )
    assert doh_aaaa.rr[0].rtype == QTYPE.AAAA
    assert str(doh_aaaa.rr[0].rdata) == "::"
    doh_txt = DNSRecord.parse(
        doh.build_resolver_block(DNSRecord.question("dns.google", "TXT"))
    )
    assert doh_txt.header.rcode == RCODE.NXDOMAIN

    # 7. Wildcard *.google.com kèm giữ ngoại trừ dịch vụ học tập
    ss = SafeSearchEnforcer()
    assert ss.get_target("news.google.com") == GOOGLE_SAFESEARCH_TARGET
    assert ss.get_target("m.google.com.vn") == GOOGLE_SAFESEARCH_TARGET
    assert ss.get_target("classroom.google.com") is None
    assert ss.get_target("maps.google.com") is None

    # 8. Giữ nguyên CNAME chain trong resolve_target_records (kể cả đảo thứ tự)
    chain_req = DNSRecord.question(GOOGLE_SAFESEARCH_TARGET, "A")
    chain_reply = chain_req.reply()
    chain_reply.add_answer(
        RR("vip.l.google.com.", QTYPE.A, rdata=A("216.239.38.120"), ttl=600)
    )
    chain_reply.add_answer(
        RR(
            f"{GOOGLE_SAFESEARCH_TARGET}.",
            QTYPE.CNAME,
            rdata=CNAME("vip.l.google.com."),
            ttl=120,
        )
    )
    with patch.object(
        sched_proxy, "forward_upstream", return_value=chain_reply.pack()
    ):
        resolved = sched_proxy.resolve_target_records(
            GOOGLE_SAFESEARCH_TARGET, QTYPE.A
        )
    assert len(resolved) == 2
    assert any(rr.rtype == QTYPE.CNAME for rr in resolved)
    assert any(
        rr.rtype == QTYPE.A and str(rr.rname) == "vip.l.google.com."
        for rr in resolved
    )

    # 9. TCP fallback khi UDP upstream trả cờ TC=1
    q_tc = DNSRecord.question("large.example", "A")
    udp_tc = q_tc.reply()
    udp_tc.header.tc = 1
    full_tcp = q_tc.reply()
    full_tcp.header.tc = 0
    full_tcp.add_answer(
        RR("large.example.", QTYPE.A, rdata=A("93.184.216.34"), ttl=60)
    )
    full_bytes = bytes(full_tcp.pack())
    tcp_frame = struct.pack("!H", len(full_bytes)) + full_bytes

    mock_udp = MagicMock()
    mock_udp.__enter__.return_value = mock_udp
    mock_udp.recvfrom.return_value = (bytes(udp_tc.pack()), ("8.8.8.8", 53))

    tcp_stream = bytearray(tcp_frame)

    def _tcp_recv(n: int) -> bytes:
        chunk = bytes(tcp_stream[:n])
        del tcp_stream[:n]
        return chunk

    mock_tcp = MagicMock()
    mock_tcp.__enter__.return_value = mock_tcp
    mock_tcp.recv.side_effect = _tcp_recv

    with patch("socket.socket", side_effect=[mock_udp, mock_tcp]):
        got = sched_proxy.forward_upstream(q_tc.pack(), q_tc)
    parsed_got = DNSRecord.parse(got)
    assert parsed_got.header.tc == 0
    assert len(parsed_got.rr) == 1

    # TCP fallback thất bại (empty frame / invalid resp / EOF) -> trả UDP gốc
    bad_tcp_empty = MagicMock()
    bad_tcp_empty.__enter__.return_value = bad_tcp_empty
    bad_tcp_empty.recv.side_effect = [struct.pack("!H", 0)]
    with patch("socket.socket", side_effect=[mock_udp, bad_tcp_empty]):
        fb_raw = sched_proxy.forward_upstream(q_tc.pack(), q_tc)
    assert DNSRecord.parse(fb_raw).header.tc == 1

    wrong_tx = DNSRecord.question("large.example", "A")
    wrong_tx.header.id = (q_tc.header.id + 1) & 0xFFFF
    bad_payload = bytes(wrong_tx.reply().pack())
    bad_tcp_tx = MagicMock()
    bad_tcp_tx.__enter__.return_value = bad_tcp_tx
    bad_tcp_tx.recv.side_effect = [
        struct.pack("!H", len(bad_payload)),
        bad_payload,
    ]
    with patch("socket.socket", side_effect=[mock_udp, bad_tcp_tx]):
        fb_raw2 = sched_proxy.forward_upstream(q_tc.pack(), q_tc)
    assert DNSRecord.parse(fb_raw2).header.tc == 1

    eof_sock = MagicMock()
    eof_sock.recv.return_value = b""
    with pytest.raises(OSError, match="Unexpected EOF"):
        _recv_exact(eof_sock, 2)


def test_generate_pdf_pcapng_parser_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Kiểm thử trích xuất PCAPNG, fallback font và xuất PDF M1."""
    assert pdf_mod.parse_pcapng_dns_packets(tmp_path / "missing.pcapng") == []
    assert pdf_mod._extract_udp_dns_payload(b"\x00" * 40, 99) is None
    raw_v4_frame = _wrap_ipv4_udp(
        DNSRecord.question("111.vn", "A").pack(), link_type=0
    )[4:]
    assert (
        pdf_mod._extract_udp_dns_payload(raw_v4_frame, pdf_mod.LINKTYPE_IPV4)
        is not None
    )
    assert (
        pdf_mod._extract_udp_dns_payload(raw_v4_frame, pdf_mod.LINKTYPE_RAW)
        is not None
    )
    assert (
        pdf_mod._extract_udp_dns_payload(b"\x60" + b"\x00" * 39, 101) is None
    )

    repo_pcap = REPO_ROOT / "demo" / "capture_m1_wireshark.pcapng"
    repo_pkts = pdf_mod.parse_pcapng_dns_packets(repo_pcap)
    assert len(repo_pkts) >= 2
    assert pdf_mod._find_response(repo_pkts, "111.vn") is not None
    assert pdf_mod._find_response(repo_pkts, "tiktok.com") is not None

    # Kiểm định nội dung M1: từ chối www.google.com thiếu CNAME & tiktok sai IP
    stale_google = pdf_mod.CapturedDnsPacket(
        frame_index=1,
        raw_dns=b"",
        txid=1,
        qr=1,
        aa=0,
        tc=0,
        rcode=RCODE.NOERROR,
        qdcount=1,
        ancount=1,
        qname="www.google.com",
        qtype="A",
        answers=("A 216.239.38.120 (TTL 60s)",),
    )
    assert pdf_mod._find_response([stale_google], "www.google.com") is None
    assert (
        pdf_mod._find_response([stale_google], "use-application-dns.net")
        is None
    )

    pcap_file = tmp_path / "sample.pcapng"
    _write_sample_pcapng(pcap_file)
    packets = pdf_mod.parse_pcapng_dns_packets(pcap_file)
    assert len(packets) == 5

    out_pdf = tmp_path / "m1_full.pdf"
    assert pdf_mod.main(["--pcap", str(pcap_file), "--out", str(out_pdf)]) == 0
    assert out_pdf.is_file() and out_pdf.stat().st_size > 1000

    # Nhánh thiếu file pcapng + fallback font Helvetica (mô phỏng Linux CI)
    out_empty = tmp_path / "m1_fallback.pdf"
    out_def = tmp_path / "m1_def.pdf"
    with monkeypatch.context() as mp:
        mp.setattr(pdf_mod.os.path, "isfile", lambda _p: False)
        pdf_mod.build_pdf(
            str(out_empty), pcapng_path=tmp_path / "none.pcapng"
        )
        pdf_mod.build_pdf(str(out_def))
    assert out_empty.is_file() and out_empty.stat().st_size > 1000
    assert out_def.is_file()
