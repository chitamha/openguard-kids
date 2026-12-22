"""
OpenGuard Kids - Bộ giám sát & giật lại DNS Adapter <= 5s (F2, M3).
Phân hệ: agent/network/adapter_guard.py (TV2 - Phú).

Tuân thủ:
- M3: Giám sát liên tục DNS IPv4 trên các card mạng Windows đang hoạt động
  (chu kỳ mặc định 2.0s <= ngưỡng SLA 5.0s). Khi phát hiện trẻ hoặc phần mềm
  khác đổi DNS (vd: sang 8.8.8.8, 1.1.1.1 hoặc DHCP), tự động giật DNS về
  127.0.0.1, xóa DNS cache, đo độ trễ phục hồi (ms) và ghi nhận sự kiện.
- NT2: Không lưu dữ liệu riêng tư; chỉ ghi metadata kỹ thuật (FQDN/tên thiết
  bị mạng đã chuẩn hóa và mốc thời gian UTC).
"""

from __future__ import annotations

import ipaddress
import logging
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from agent.network.windows_enforcer import (
    DEFAULT_LOCAL_DNS_V4,
    DEFAULT_LOCAL_DNS_V6,
    WindowsNetworkEnforcer,
)

logger = logging.getLogger("OGK-AdapterGuard")

DEFAULT_POLL_INTERVAL_SEC: float = 2.0
MAX_RECOVERY_SLA_MS: float = 5000.0


def _utc_now_iso() -> str:
    """Trả về mốc thời gian UTC ISO 8601 đuôi 'Z'."""
    return (
        datetime.now(UTC)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


@dataclass(frozen=True)
class AdapterCheckRecord:
    """Kết quả kiểm tra và phục hồi DNS của một card mạng."""

    adapter_name: str
    observed_dns: tuple[str, ...]
    expected_dns: str
    tampered: bool
    restored: bool
    recovery_ms: float
    within_sla: bool
    timestamp: str
    error: str = ""

    def to_event_payload(self) -> dict[str, object]:
        """Xuất sự kiện cảnh báo thay đổi DNS tối giản theo chuẩn NT2."""
        return {
            "event_type": "dns_tampered",
            "subject": "network_adapter",
            "duration_sec": 0,
            "timestamp": self.timestamp,
        }


class AdapterGuard:
    """Giám sát DNS adapter và tự động giật về 127.0.0.1 trong <= 5 giây."""

    def __init__(
        self,
        enforcer: WindowsNetworkEnforcer | None = None,
        *,
        expected_dns: str = DEFAULT_LOCAL_DNS_V4,
        expected_dns_v6: str = DEFAULT_LOCAL_DNS_V6,
        monitor_ipv6: bool = True,
        adapters: Iterable[str] | None = None,
        poll_interval_sec: float = DEFAULT_POLL_INTERVAL_SEC,
        sla_ms: float = MAX_RECOVERY_SLA_MS,
        flush_on_restore: bool = True,
        clock: Callable[[], float] = time.perf_counter,
        on_tamper: Callable[[AdapterCheckRecord], None] | None = None,
    ) -> None:
        """Khởi tạo bộ giám sát DNS adapter (IPv4/IPv6) SLA mặc định 5000ms."""
        if poll_interval_sec <= 0:
            raise ValueError("poll_interval_sec must be positive.")
        if sla_ms <= 0:
            raise ValueError("sla_ms must be positive.")

        self._enforcer = (
            WindowsNetworkEnforcer(
                dns_ip=expected_dns, dns_ip_v6=expected_dns_v6
            )
            if enforcer is None
            else enforcer
        )
        self._expected_dns = expected_dns.strip()
        self._expected_dns_v6 = str(
            ipaddress.IPv6Address(expected_dns_v6.strip())
        )
        self._monitor_ipv6 = bool(monitor_ipv6)
        self._fixed_adapters: tuple[str, ...] | None = (
            tuple(adapters) if adapters is not None else None
        )
        self._poll_interval_sec = float(poll_interval_sec)
        self._sla_ms = float(sla_ms)
        self._flush_on_restore = bool(flush_on_restore)
        self._clock = clock
        self._on_tamper = on_tamper

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._history: list[AdapterCheckRecord] = []
        self._tamper_count: int = 0
        self._restore_count: int = 0

    @property
    def expected_dns(self) -> str:
        """Trả về địa chỉ DNS chuẩn cần duy trì (mặc định 127.0.0.1)."""
        return self._expected_dns

    @property
    def poll_interval_sec(self) -> float:
        """Trả về chu kỳ quét card mạng (giây)."""
        return self._poll_interval_sec

    @property
    def tamper_count(self) -> int:
        """Trả về tổng số lần phát hiện đổi DNS trái phép."""
        with self._lock:
            return self._tamper_count

    @property
    def restore_count(self) -> int:
        """Trả về tổng số lần giật lại DNS thành công."""
        with self._lock:
            return self._restore_count

    @property
    def history(self) -> tuple[AdapterCheckRecord, ...]:
        """Trả về lịch sử bất biến các lần phát hiện/phục hồi DNS."""
        with self._lock:
            return tuple(self._history)

    @property
    def is_running(self) -> bool:
        """Trả về True nếu luồng giám sát nền đang hoạt động."""
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def is_dns_compliant(self, observed_dns: Iterable[str]) -> bool:
        """Hợp lệ khi và chỉ khi DNS IPv4 duy nhất là expected_dns."""
        items = [ip.strip() for ip in observed_dns if ip.strip()]
        return items == [self._expected_dns]

    def is_ipv6_dns_compliant(self, observed_dns_v6: Iterable[str]) -> bool:
        """Hợp lệ khi không có DNS IPv6 ngoài (rỗng hoặc chỉ expected_v6)."""
        items = [ip.strip() for ip in observed_dns_v6 if ip.strip()]
        if not items:
            return True
        try:
            normalized = [str(ipaddress.IPv6Address(ip)) for ip in items]
        except ValueError:
            return False
        return normalized == [self._expected_dns_v6]

    def _target_adapters(self) -> list[str]:
        if self._fixed_adapters is not None:
            return list(self._fixed_adapters)
        return self._enforcer.list_active_adapters()

    def release_local_dns(self) -> None:
        """Release only adapters still pointing to our loopback proxy."""
        for name in self._target_adapters():
            if self.is_dns_compliant(
                self._enforcer.get_adapter_dns_servers(name)
            ):
                self._enforcer.reset_adapter_dns(name)
            if self._monitor_ipv6:
                v6 = self._enforcer.get_adapter_dns_v6_servers(name)
                if v6 and self.is_ipv6_dns_compliant(v6):
                    self._enforcer.reset_adapter_dns_v6(name)
        self._enforcer.flush_dns_cache()

    def check_adapter(self, adapter_name: str) -> AdapterCheckRecord:
        """Kiểm tra IPv4/IPv6 DNS; nếu sai thì giật ngay về 127.0.0.1 / ::1."""
        observed_v4 = tuple(
            self._enforcer.get_adapter_dns_servers(adapter_name)
        )
        observed_v6 = (
            tuple(self._enforcer.get_adapter_dns_v6_servers(adapter_name))
            if self._monitor_ipv6
            else ()
        )
        v4_ok = self.is_dns_compliant(observed_v4)
        v6_ok = (
            self.is_ipv6_dns_compliant(observed_v6)
            if self._monitor_ipv6
            else True
        )
        observed = observed_v4 + observed_v6
        if v4_ok and v6_ok:
            return AdapterCheckRecord(
                adapter_name=adapter_name,
                observed_dns=observed,
                expected_dns=self._expected_dns,
                tampered=False,
                restored=False,
                recovery_ms=0.0,
                within_sla=True,
                timestamp=_utc_now_iso(),
            )

        start = float(self._clock())
        restore_results = []
        if not v4_ok:
            restore_results.append(
                self._enforcer.set_adapter_dns(adapter_name)
            )
        if not v6_ok:
            restore_results.append(
                self._enforcer.set_adapter_dns_v6(adapter_name)
            )
        all_ok = all(res.ok for res in restore_results)
        if all_ok and self._flush_on_restore:
            self._enforcer.flush_dns_cache()
        recovery_ms = max(0.0, round((float(self._clock()) - start) * 1000, 3))
        within_sla = all_ok and recovery_ms <= self._sla_ms
        err_text = "; ".join(
            res.output for res in restore_results if not res.ok and res.output
        )

        record = AdapterCheckRecord(
            adapter_name=adapter_name,
            observed_dns=observed,
            expected_dns=self._expected_dns,
            tampered=True,
            restored=all_ok,
            recovery_ms=recovery_ms,
            within_sla=within_sla,
            timestamp=_utc_now_iso(),
            error="" if all_ok else err_text,
        )
        with self._lock:
            self._tamper_count += 1
            if all_ok:
                self._restore_count += 1
            self._history.append(record)

        logger.warning(
            "DNS tamper on '%s': observed=%s -> restored=%s in %.2fms",
            adapter_name,
            list(observed),
            all_ok,
            recovery_ms,
        )
        if self._on_tamper is not None:
            try:
                self._on_tamper(record)
            except Exception as exc:  # noqa: BLE001
                logger.warning("on_tamper callback error: %s", exc)
        return record

    def check_once(self) -> list[AdapterCheckRecord]:
        """Quét một lượt toàn bộ các adapter đang giám sát."""
        return [
            self.check_adapter(adapter) for adapter in self._target_adapters()
        ]

    def run_loop(
        self,
        *,
        stop_event: threading.Event | None = None,
        max_cycles: int | None = None,
    ) -> int:
        """Chạy vòng lặp giám sát DNS cho đến khi dừng hoặc đủ max_cycles."""
        evt = self._stop_event if stop_event is None else stop_event
        cycles = 0
        while not evt.is_set():
            self.check_once()
            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                break
            evt.wait(self._poll_interval_sec)
        return cycles

    def start(self) -> None:
        """Khởi chạy luồng nền giám sát và tự động giật DNS <= 5s."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self.run_loop,
                kwargs={"stop_event": self._stop_event},
                name="OGK-AdapterGuard",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout_sec: float = 3.0) -> None:
        """Dừng an toàn luồng nền giám sát DNS."""
        self._stop_event.set()
        with self._lock:
            thread = self._thread
            self._thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout_sec)
