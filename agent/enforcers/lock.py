"""
OpenGuard Kids - Bộ khóa màn hình Windows tức thì (PoC 1.2).
Phân hệ: agent/enforcers/lock.py (TV1 - Thức).

Tuân thủ:
- F1: Gọi Windows API ctypes.windll.user32.LockWorkStation() để khóa màn
  hình ngay lập tức (< 1 giây) khi hết giờ hoặc nhận lệnh LOCK_NOW.
- NT2 / API_SPECS.md: Xuất phản hồi ACK cho WebSocket và sự kiện
  screen_locked không chứa dữ liệu riêng tư.

Lưu ý kiến trúc Session 0 Isolation:
- Win32 LockWorkStation() chỉ tác động trong Interactive User Session.
  Khi tích hợp Windows Service (Session 0), lệnh khóa sẽ được chuyển tiếp
  sang User Session qua IPC Named Pipe (hoặc dự phòng WTSDisconnectSession).
"""

from __future__ import annotations

import ctypes
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from agent.core.time_tracker import TimeSnapshot

logger = logging.getLogger("OGK-ScreenLocker")

# Ngưỡng độ trễ tối đa cho phép khi thực thi lệnh khóa màn hình (< 1 giây)
MAX_LOCK_LATENCY_MS: float = 1000.0


def _utc_now_iso() -> str:
    """Trả về mốc thời gian UTC hiện tại theo chuẩn ISO 8601 đuôi 'Z'
    khớp theo quy định API_SPECS.md"""
    return (
        datetime.now(UTC)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _get_windll() -> Any:
    """Trả về ctypes.windll trên Windows hoặc None ở hệ điều hành khác."""
    return getattr(ctypes, "windll", None)


def lock_workstation(windll: Any | None = None) -> bool:
    """Gọi Win32 user32.LockWorkStation() và trả về True nếu thành công."""
    dll = _get_windll() if windll is None else windll
    if dll is None:
        raise OSError("ctypes.windll is not available on this platform.")

    result = int(dll.user32.LockWorkStation())
    return result != 0


@dataclass(frozen=True)
class LockResult:
    """Kết quả và độ trễ đo được của một lần khóa màn hình."""

    locked: bool
    reason: str
    latency_ms: float
    timestamp: str
    within_sla: bool
    command_id: str | None = None

    def to_ack_payload(self) -> dict[str, object]:
        """Đóng gói bản tin ACK gửi qua WebSocket theo docs/API_SPECS.md."""
        return {
            "type": "ACK",
            "command_id": self.command_id or "",
            "status": "EXECUTED" if self.locked else "FAILED",
            "execution_latency_ms": round(self.latency_ms, 3),
            "timestamp": self.timestamp,
        }

    def to_event_payload(self) -> dict[str, object]:
        """Xuất dict sự kiện screen_locked chuẩn NT2 cho /events/batch."""
        return {
            "event_type": "screen_locked",
            "subject": "workstation",
            "duration_sec": 0,
            "timestamp": self.timestamp,
        }


class ScreenLocker:
    """Thực thi khóa màn hình tức thì và giám sát độ trễ dưới 1 giây."""

    def __init__(
        self,
        *,
        lock_fn: Callable[[], bool] = lock_workstation,
        clock: Callable[[], float] = time.perf_counter,
        on_lock: Callable[[LockResult], None] | None = None,
    ) -> None:
        """Khởi tạo bộ khóa màn hình với hàm khóa, đồng hồ và callback."""
        self._lock_fn = lock_fn
        self._clock = clock
        self._on_lock = on_lock
        self._history: list[LockResult] = []

    @property
    def history(self) -> tuple[LockResult, ...]:
        """Trả về lịch sử bất biến các lần gọi khóa màn hình."""
        return tuple(self._history)

    def lock_now(
        self,
        reason: str = "Time limit reached",
        *,
        command_id: str | None = None,
    ) -> LockResult:
        """Khóa màn hình ngay lập tức và đo độ trễ thực thi (ms)."""
        # Đo độ trễ bằng perf_counter và đối chiếu ngưỡng SLA < 1000ms
        start = float(self._clock())
        try:
            locked = bool(self._lock_fn())
        except OSError as exc:
            logger.error("LockWorkStation raised OSError: %s", exc)
            locked = False
        latency_ms = max(0.0, (float(self._clock()) - start) * 1000.0)
        within_sla = latency_ms < MAX_LOCK_LATENCY_MS

        result = LockResult(
            locked=locked,
            reason=reason,
            latency_ms=latency_ms,
            timestamp=_utc_now_iso(),
            within_sla=within_sla,
            command_id=command_id,
        )
        self._history.append(result)

        if locked and within_sla:
            logger.warning(
                "Workstation locked in %.2fms: reason=%s",
                latency_ms,
                reason,
            )
        else:
            logger.warning(
                "Workstation lock issue: locked=%s latency=%.2fms reason=%s",
                locked,
                latency_ms,
                reason,
            )

        if self._on_lock is not None:
            self._on_lock(result)
        return result

    def enforce_time_limit(
        self,
        snapshot: TimeSnapshot,
        reason: str = "Daily active time limit exceeded",
    ) -> LockResult | None:
        """Tự động khóa màn hình nếu TimeSnapshot báo đã vượt hạn mức."""
        if not snapshot.is_limit_exceeded:
            return None
        return self.lock_now(reason=reason)
