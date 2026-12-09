"""
OpenGuard Kids - Bộ cưỡng chế DNS, Firewall DoH & Registry Windows (F2, M3).
Phân hệ: agent/network/windows_enforcer.py (TV2 - Phú).

Tuân thủ:
- M3: Cưỡng chế DNS adapter về 127.0.0.1 (IPv4), tạo luật Windows Firewall
  chặn DoH (TCP/UDP 443) và DoT (TCP 853) tới các máy chủ DNS công cộng,
  cấu hình Registry tắt DoH tự động trên Chrome, Edge, Firefox và Windows.
- Miễn trừ tự động địa chỉ IP Cloud VPS (OGK_SERVER_URL) để không tự cắt
  kết nối giữa Agent và /server.
- Hỗ trợ rollback khôi phục DHCP DNS, gỡ luật Firewall và khóa Registry.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import subprocess
import urllib.parse
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from agent.enforcers.doh_blocker import DOH_RESOLVER_IPS

logger = logging.getLogger("OGK-WinEnforcer")

DEFAULT_LOCAL_DNS_V4: str = "127.0.0.1"
DEFAULT_LOCAL_DNS_V6: str = "::1"
DEFAULT_COMMAND_TIMEOUT_SEC: float = 15.0
FIREWALL_RULE_PREFIX: str = "OpenGuardKids-BlockDoH"
_FIREWALL_FAMILY_SUFFIXES: tuple[str, ...] = ("-IPv4", "-IPv6", "")

# Cổng DoH (TCP/UDP 443 gồm cả HTTP/3 QUIC) và DoT (TCP 853)
DOH_FIREWALL_PORTS: tuple[tuple[str, str], ...] = (
    ("TCP", "443"),
    ("UDP", "443"),
    ("TCP", "853"),
)

# Chính sách Registry tắt DNS-over-HTTPS trên trình duyệt & Windows 11
DOH_REGISTRY_POLICIES: tuple[tuple[str, str, str, str], ...] = (
    (
        r"HKLM\SOFTWARE\Policies\Google\Chrome",
        "DnsOverHttpsMode",
        "REG_SZ",
        "off",
    ),
    (
        r"HKLM\SOFTWARE\Policies\Microsoft\Edge",
        "DnsOverHttpsMode",
        "REG_SZ",
        "off",
    ),
    (
        r"HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS",
        "Enabled",
        "REG_DWORD",
        "0",
    ),
    (
        r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters",
        "EnableAutoDoh",
        "REG_DWORD",
        "0",
    ),
)

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IFACE_ROW_RE = re.compile(
    r"^\s*\d+\s+\d+\s+\d+\s+(connected|disconnected)\s+(.+?)\s*$",
    re.IGNORECASE,
)
_UNSAFE_ADAPTER_CHARS = frozenset("\r\n\x00\"'`|&;$<>")
_LOOPBACK_PREFIXES = ("loopback",)


@dataclass(frozen=True)
class CommandResult:
    """Kết quả thực thi một lệnh hệ thống (netsh/reg/ipconfig)."""

    ok: bool
    command: tuple[str, ...]
    returncode: int
    output: str


@dataclass(frozen=True)
class EnforcementSummary:
    """Tổng hợp kết quả áp dụng hoặc khôi phục khóa DNS/DoH."""

    action: str
    ok: bool
    adapters: tuple[str, ...]
    results: tuple[CommandResult, ...]


def validate_adapter_name(name: str) -> str:
    """Kiểm định tên card mạng Windows an toàn, chặn ký tự điều khiển."""
    cleaned = name.strip()
    if not cleaned or len(cleaned) > 128:
        raise ValueError(f"Invalid network adapter name: {name!r}")
    if any(ch in _UNSAFE_ADAPTER_CHARS for ch in cleaned):
        raise ValueError(f"Unsafe characters in adapter name: {name!r}")
    return cleaned


def extract_exempt_ips(server_url: str | None) -> frozenset[str]:
    """Trích xuất IP Cloud VPS từ OGK_SERVER_URL để không chặn nhầm."""
    if not server_url or not server_url.strip():
        return frozenset()
    raw = server_url.strip()
    try:
        return frozenset({str(ipaddress.ip_address(raw.strip("[]")))})
    except ValueError:
        pass
    candidate = raw if "://" in raw else f"http://{raw}"
    host = (urllib.parse.urlsplit(candidate).hostname or "").strip()
    if not host:
        return frozenset()
    try:
        return frozenset({str(ipaddress.ip_address(host))})
    except ValueError:
        return frozenset()


def parse_active_adapters(netsh_stdout: str) -> list[str]:
    """Phân tích đầu ra `netsh interface ipv4 show interfaces`."""
    adapters: list[str] = []
    for line in netsh_stdout.splitlines():
        match = _IFACE_ROW_RE.match(line)
        if match is None:
            continue
        state = match.group(1).lower()
        name = match.group(2).strip()
        if state != "connected":
            continue
        if name.lower().startswith(_LOOPBACK_PREFIXES):
            continue
        adapters.append(name)
    return adapters


def parse_ipv4_dns_servers(netsh_stdout: str) -> list[str]:
    """Trích xuất danh sách IPv4 DNS server từ `netsh ... show dnsservers`."""
    found: list[str] = []
    for token in _IPV4_RE.findall(netsh_stdout):
        try:
            normalized = str(ipaddress.IPv4Address(token))
        except ValueError:
            continue
        if normalized not in found:
            found.append(normalized)
    return found


def parse_ipv6_dns_servers(netsh_stdout: str) -> list[str]:
    """Trích xuất danh sách IPv6 DNS server từ `netsh interface ipv6`."""
    found: list[str] = []
    for raw_token in netsh_stdout.split():
        cleaned = raw_token.strip(",;()[]").split("%", 1)[0]
        if cleaned.count(":") < 2:
            continue
        try:
            normalized = str(ipaddress.IPv6Address(cleaned))
        except ValueError:
            continue
        if normalized not in found:
            found.append(normalized)
    return found


def build_set_dns_command(
    adapter_name: str,
    dns_ip: str = DEFAULT_LOCAL_DNS_V4,
) -> list[str]:
    """Tạo lệnh netsh ép DNS IPv4 tĩnh của adapter về 127.0.0.1."""
    clean_name = validate_adapter_name(adapter_name)
    valid_ip = str(ipaddress.IPv4Address(dns_ip.strip()))
    return [
        "netsh",
        "interface",
        "ipv4",
        "set",
        "dnsservers",
        f"name={clean_name}",
        "source=static",
        f"address={valid_ip}",
        "register=primary",
        "validate=no",
    ]


def build_set_dns_v6_command(
    adapter_name: str,
    dns_ip: str = DEFAULT_LOCAL_DNS_V6,
) -> list[str]:
    """Tạo lệnh netsh ép DNS IPv6 tĩnh của adapter về ::1."""
    clean_name = validate_adapter_name(adapter_name)
    valid_ip = str(ipaddress.IPv6Address(dns_ip.strip()))
    return [
        "netsh",
        "interface",
        "ipv6",
        "set",
        "dnsservers",
        f"name={clean_name}",
        "source=static",
        f"address={valid_ip}",
        "register=primary",
        "validate=no",
    ]


def build_reset_dns_dhcp_command(adapter_name: str) -> list[str]:
    """Tạo lệnh netsh khôi phục DNS IPv4 tự động (DHCP)."""
    clean_name = validate_adapter_name(adapter_name)
    return [
        "netsh",
        "interface",
        "ipv4",
        "set",
        "dnsservers",
        f"name={clean_name}",
        "source=dhcp",
    ]


def build_reset_dns_v6_dhcp_command(adapter_name: str) -> list[str]:
    """Tạo lệnh netsh khôi phục DNS IPv6 tự động (DHCP)."""
    clean_name = validate_adapter_name(adapter_name)
    return [
        "netsh",
        "interface",
        "ipv6",
        "set",
        "dnsservers",
        f"name={clean_name}",
        "source=dhcp",
    ]


def build_firewall_add_commands(
    doh_ips: Iterable[str] = DOH_RESOLVER_IPS,
    *,
    exempt_ips: Iterable[str] = (),
    rule_prefix: str = FIREWALL_RULE_PREFIX,
) -> list[list[str]]:
    """Tạo lệnh netsh advfirewall tách riêng IPv4 và IPv6 chặn DoH/DoT."""
    excluded = {str(ipaddress.ip_address(ip.strip())) for ip in exempt_ips}
    parsed_ips = [
        ipaddress.ip_address(ip.strip())
        for ip in doh_ips
        if str(ipaddress.ip_address(ip.strip())) not in excluded
    ]
    v4_ips = sorted({str(addr) for addr in parsed_ips if addr.version == 4})
    v6_ips = sorted({str(addr) for addr in parsed_ips if addr.version == 6})
    groups = [
        (suffix, ips)
        for suffix, ips in (("IPv4", v4_ips), ("IPv6", v6_ips))
        if ips
    ]
    commands: list[list[str]] = []
    for proto, port in DOH_FIREWALL_PORTS:
        for family_suffix, ips in groups:
            rule_name = f"{rule_prefix}-{proto}-{port}-{family_suffix}"
            commands.append(
                [
                    "netsh",
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    f"name={rule_name}",
                    "dir=out",
                    "action=block",
                    f"protocol={proto}",
                    f"remoteport={port}",
                    f"remoteip={','.join(ips)}",
                    "profile=any",
                    "enable=yes",
                ]
            )
    return commands


def build_firewall_delete_commands(
    rule_prefix: str = FIREWALL_RULE_PREFIX,
) -> list[list[str]]:
    """Tạo lệnh netsh advfirewall gỡ luật IPv4, IPv6 và tên cũ (nếu có)."""
    return [
        [
            "netsh",
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            f"name={rule_prefix}-{proto}-{port}{suffix}",
        ]
        for proto, port in DOH_FIREWALL_PORTS
        for suffix in _FIREWALL_FAMILY_SUFFIXES
    ]


def build_registry_disable_doh_commands() -> list[list[str]]:
    """Tạo các lệnh `reg add` vô hiệu hóa DoH trên trình duyệt & Windows."""
    return [
        ["reg", "add", key, "/v", value_name, "/t", reg_type, "/d", data, "/f"]
        for key, value_name, reg_type, data in DOH_REGISTRY_POLICIES
    ]


def build_registry_rollback_commands() -> list[list[str]]:
    """Tạo các lệnh `reg delete` gỡ khóa tắt DoH khi khôi phục."""
    return [
        ["reg", "delete", key, "/v", value_name, "/f"]
        for key, value_name, _reg_type, _data in DOH_REGISTRY_POLICIES
    ]


class WindowsNetworkEnforcer:
    """Thực thi khóa DNS 127.0.0.1, Firewall chặn DoH & Registry trên Win."""

    def __init__(
        self,
        *,
        dns_ip: str = DEFAULT_LOCAL_DNS_V4,
        dns_ip_v6: str = DEFAULT_LOCAL_DNS_V6,
        enforce_ipv6: bool = True,
        doh_ips: Iterable[str] = DOH_RESOLVER_IPS,
        server_url: str | None = None,
        rule_prefix: str = FIREWALL_RULE_PREFIX,
        timeout_sec: float = DEFAULT_COMMAND_TIMEOUT_SEC,
        runner: Callable[..., Any] = subprocess.run,
        os_name: str | None = None,
    ) -> None:
        """Khởi tạo bộ cưỡng chế mạng với tùy chọn tiêm runner cho test."""
        if timeout_sec <= 0:
            raise ValueError("timeout_sec must be positive.")
        self._dns_ip = str(ipaddress.IPv4Address(dns_ip.strip()))
        self._dns_ip_v6 = str(ipaddress.IPv6Address(dns_ip_v6.strip()))
        self._enforce_ipv6 = bool(enforce_ipv6)
        self._doh_ips = tuple(
            sorted({str(ipaddress.ip_address(ip.strip())) for ip in doh_ips})
        )
        effective_url = (
            server_url
            if server_url is not None
            else os.environ.get("OGK_SERVER_URL", "")
        )
        self._exempt_ips = extract_exempt_ips(effective_url)
        self._rule_prefix = rule_prefix.strip() or FIREWALL_RULE_PREFIX
        self._timeout_sec = float(timeout_sec)
        self._runner = runner
        self._os_name = os_name

    @property
    def dns_ip(self) -> str:
        """Trả về địa chỉ DNS IPv4 cục bộ đang cưỡng chế."""
        return self._dns_ip

    @property
    def dns_ip_v6(self) -> str:
        """Trả về địa chỉ DNS IPv6 cục bộ đang cưỡng chế."""
        return self._dns_ip_v6

    @property
    def exempt_ips(self) -> frozenset[str]:
        """Trả về tập IP Cloud VPS được miễn trừ khỏi luật Firewall DoH."""
        return self._exempt_ips

    def _is_windows(self) -> bool:
        effective = os.name if self._os_name is None else self._os_name
        return effective == "nt"

    def _run(self, cmd: list[str]) -> CommandResult:
        """Chạy một lệnh hệ thống an toàn (không dùng shell=True)."""
        if not self._is_windows():
            return CommandResult(
                ok=False,
                command=tuple(cmd),
                returncode=-1,
                output="Windows network enforcement is unavailable on POSIX.",
            )
        try:
            proc = self._runner(
                cmd,
                check=False,
                capture_output=True,
                text=True,
                timeout=self._timeout_sec,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            logger.warning("Command failed (%s): %s", cmd[0], exc)
            return CommandResult(
                ok=False,
                command=tuple(cmd),
                returncode=-1,
                output=str(exc),
            )
        rc = int(proc.returncode)
        out = (proc.stdout or proc.stderr or "").strip()
        return CommandResult(
            ok=(rc == 0),
            command=tuple(cmd),
            returncode=rc,
            output=out,
        )

    def list_active_adapters(self) -> list[str]:
        """Liệt kê các card mạng IPv4 đang kết nối (bỏ qua Loopback)."""
        res = self._run(["netsh", "interface", "ipv4", "show", "interfaces"])
        if not res.ok:
            return []
        return parse_active_adapters(res.output)

    def get_adapter_dns_servers(self, adapter_name: str) -> list[str]:
        """Đọc danh sách IPv4 DNS hiện tại của một adapter."""
        clean_name = validate_adapter_name(adapter_name)
        res = self._run(
            [
                "netsh",
                "interface",
                "ipv4",
                "show",
                "dnsservers",
                f"name={clean_name}",
            ]
        )
        if not res.ok:
            return []
        return parse_ipv4_dns_servers(res.output)

    def get_adapter_dns_v6_servers(self, adapter_name: str) -> list[str]:
        """Đọc danh sách IPv6 DNS hiện tại của một adapter."""
        clean_name = validate_adapter_name(adapter_name)
        res = self._run(
            [
                "netsh",
                "interface",
                "ipv6",
                "show",
                "dnsservers",
                f"name={clean_name}",
            ]
        )
        if not res.ok:
            return []
        return parse_ipv6_dns_servers(res.output)

    def set_adapter_dns(self, adapter_name: str) -> CommandResult:
        """Ép DNS IPv4 của adapter về địa chỉ proxy cục bộ (127.0.0.1)."""
        return self._run(build_set_dns_command(adapter_name, self._dns_ip))

    def set_adapter_dns_v6(self, adapter_name: str) -> CommandResult:
        """Ép DNS IPv6 của adapter về địa chỉ loopback (::1)."""
        return self._run(
            build_set_dns_v6_command(adapter_name, self._dns_ip_v6)
        )

    def reset_adapter_dns(self, adapter_name: str) -> CommandResult:
        """Khôi phục DNS IPv4 của adapter về chế độ DHCP."""
        return self._run(build_reset_dns_dhcp_command(adapter_name))

    def reset_adapter_dns_v6(self, adapter_name: str) -> CommandResult:
        """Khôi phục DNS IPv6 của adapter về chế độ DHCP."""
        return self._run(build_reset_dns_v6_dhcp_command(adapter_name))

    def flush_dns_cache(self) -> CommandResult:
        """Xóa bộ nhớ đệm DNS Windows (`ipconfig /flushdns`)."""
        return self._run(["ipconfig", "/flushdns"])

    def apply_firewall_doh_block(self) -> list[CommandResult]:
        """Xóa luật cũ (nếu có) và tạo lại luật Firewall chặn DoH/DoT."""
        for del_cmd in build_firewall_delete_commands(self._rule_prefix):
            self._run(del_cmd)
        results: list[CommandResult] = []
        for add_cmd in build_firewall_add_commands(
            self._doh_ips,
            exempt_ips=self._exempt_ips,
            rule_prefix=self._rule_prefix,
        ):
            results.append(self._run(add_cmd))
        return results

    def remove_firewall_doh_block(self) -> list[CommandResult]:
        """Gỡ toàn bộ luật Firewall chặn DoH/DoT của OpenGuard Kids."""
        return [
            self._run(cmd)
            for cmd in build_firewall_delete_commands(self._rule_prefix)
        ]

    def disable_browser_doh_registry(self) -> list[CommandResult]:
        """Ghi khóa Registry vô hiệu hóa DoH trên Chrome/Edge/Firefox/Win."""
        return [
            self._run(cmd) for cmd in build_registry_disable_doh_commands()
        ]

    def rollback_browser_doh_registry(self) -> list[CommandResult]:
        """Gỡ khóa Registry vô hiệu hóa DoH khi khôi phục."""
        return [self._run(cmd) for cmd in build_registry_rollback_commands()]

    def apply_all(
        self,
        adapters: Iterable[str] | None = None,
    ) -> EnforcementSummary:
        """Áp dụng trọn bộ: DNS 127.0.0.1 + Firewall DoH + Registry + flush."""
        target_adapters = (
            list(adapters)
            if adapters is not None
            else self.list_active_adapters()
        )
        results: list[CommandResult] = []
        for adapter in target_adapters:
            results.append(self.set_adapter_dns(adapter))
            if self._enforce_ipv6:
                results.append(self.set_adapter_dns_v6(adapter))
        results.extend(self.apply_firewall_doh_block())
        results.extend(self.disable_browser_doh_registry())
        results.append(self.flush_dns_cache())
        overall_ok = bool(results) and all(item.ok for item in results)
        return EnforcementSummary(
            action="apply",
            ok=overall_ok,
            adapters=tuple(target_adapters),
            results=tuple(results),
        )

    def rollback_all(
        self,
        adapters: Iterable[str] | None = None,
    ) -> EnforcementSummary:
        """Khôi phục DHCP DNS, gỡ luật Firewall DoH & Registry."""
        target_adapters = (
            list(adapters)
            if adapters is not None
            else self.list_active_adapters()
        )
        results: list[CommandResult] = []
        for adapter in target_adapters:
            results.append(self.reset_adapter_dns(adapter))
            if self._enforce_ipv6:
                results.append(self.reset_adapter_dns_v6(adapter))
        results.extend(self.remove_firewall_doh_block())
        results.extend(self.rollback_browser_doh_registry())
        results.append(self.flush_dns_cache())
        overall_ok = bool(results) and all(item.ok for item in results)
        return EnforcementSummary(
            action="rollback",
            ok=overall_ok,
            adapters=tuple(target_adapters),
            results=tuple(results),
        )
