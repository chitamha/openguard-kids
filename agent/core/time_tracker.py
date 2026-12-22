"""
OpenGuard Kids - Bộ đo thời gian sử dụng & nhàn rỗi qua GetLastInputInfo.
Phân hệ: agent/core/time_tracker.py (TV1 - Thức, PoC 1.2).

Tuân thủ:
- F1: Đo thời gian sử dụng thực tế (Active Time), tạm dừng bộ đếm khi trẻ
  không tương tác chuột/bàn phím từ 5 phút trở lên (idle_threshold = 300s).
- NT2: Tối thiểu hóa dữ liệu - chỉ theo dõi tổng thời lượng sử dụng,
  tuyệt đối không ghi nhận nội dung gõ phím (keylogger) hay tiêu đề cửa sổ.

Lưu ý kiến trúc Session 0 Isolation:
- Win32 GetLastInputInfo() chỉ đọc được tương tác trong Interactive User
  Session. Khi tích hợp Windows Service (Session 0), tiến trình trợ giúp
  tại User Session (agent/tray_app.py) sẽ truy vấn và đồng bộ qua IPC.
"""

from __future__ import annotations

import ctypes
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger("OGK-TimeTracker")

# Ngưỡng không tương tác mặc định 300 giây (5 phút) trước khi tạm dừng đếm
DEFAULT_IDLE_THRESHOLD_SEC: float = 300.0
_DWORD_MASK: int = 0xFFFFFFFF


class LASTINPUTINFO(ctypes.Structure):
    """Cấu trúc Win32 LASTINPUTINFO dùng cho hàm GetLastInputInfo."""

    _fields_ = [
        ("cbSize", ctypes.c_uint),
        ("dwTime", ctypes.c_uint),
    ]


def _get_windll() -> Any:
    """Trả về ctypes.windll trên Windows hoặc None ở hệ điều hành khác."""
    # Lấy động qua getattr để tránh lỗi kiểm tra kiểu tĩnh mypy trên Linux CI
    return getattr(ctypes, "windll", None)


def get_idle_seconds(windll: Any | None = None) -> float:
    """Tính số giây kể từ lần tương tác chuột hoặc bàn phím cuối cùng."""
    dll = _get_windll() if windll is None else windll
    if dll is None:
        raise OSError("ctypes.windll is not available on this platform.")

    # Bắt buộc gán cbSize bằng kích thước struct trước khi gọi GetLastInputInfo
    info = LASTINPUTINFO()
    info.cbSize = ctypes.sizeof(LASTINPUTINFO)
    ok = int(dll.user32.GetLastInputInfo(ctypes.byref(info)))
    if ok == 0:
        raise OSError("Win32 GetLastInputInfo call failed.")

    # Trừ modulo 32-bit để xử lý chính xác khi GetTickCount tràn sau ~49.7 ngày
    current_tick = int(dll.kernel32.GetTickCount()) & _DWORD_MASK
    elapsed_ms = (current_tick - int(info.dwTime)) & _DWORD_MASK
    return elapsed_ms / 1000.0


@dataclass(frozen=True)
class TimeSnapshot:
    """Bản chụp bất biến của thời gian dùng thực, nhàn rỗi và hạn mức."""

    active_seconds: float
    idle_seconds: float
    idle_paused_seconds: float
    is_idle: bool
    remaining_seconds: float | None
    is_limit_exceeded: bool


class TimeTracker:
    """Theo dõi thời gian dùng máy thực tế và tạm dừng khi người dùng rảnh."""

    def __init__(
        self,
        idle_threshold_sec: float = DEFAULT_IDLE_THRESHOLD_SEC,
        *,
        daily_limit_sec: float | None = None,
        idle_provider: Callable[[], float] = get_idle_seconds,
        session_locked_provider: Callable[[], bool] | None = None,
        clock: Callable[[], float] = time.monotonic,
        on_limit_reached: Callable[[TimeSnapshot], None] | None = None,
    ) -> None:
        """Khởi tạo bộ đếm thời gian với ngưỡng idle và hạn mức ngày."""
        if idle_threshold_sec <= 0:
            raise ValueError("idle_threshold_sec must be positive.")
        if daily_limit_sec is not None and daily_limit_sec < 0:
            raise ValueError("daily_limit_sec must be non-negative.")

        self._idle_threshold_sec: float = float(idle_threshold_sec)
        self._daily_limit_sec: float | None = (
            float(daily_limit_sec) if daily_limit_sec is not None else None
        )
        self._idle_provider = idle_provider
        self._session_locked_provider = session_locked_provider
        self._session_locked: bool = False
        self._clock = clock
        self._on_limit_reached = on_limit_reached

        self._active_seconds: float = 0.0
        self._idle_paused_seconds: float = 0.0
        self._bonus_seconds: float = 0.0
        self._is_idle: bool = False
        self._paused: bool = False
        self._limit_notified: bool = False
        self._last_tick: float = float(self._clock())

    @property
    def idle_threshold_sec(self) -> float:
        """Trả về ngưỡng nhàn rỗi (giây) để tạm dừng đếm thời gian dùng."""
        return self._idle_threshold_sec

    @property
    def active_seconds(self) -> float:
        """Trả về tổng số giây sử dụng thực tế (Active Time) đã tích lũy."""
        return self._active_seconds

    @property
    def idle_paused_seconds(self) -> float:
        """Trả về tổng số giây đã tạm dừng đếm do trẻ không tương tác."""
        return self._idle_paused_seconds

    @property
    def bonus_seconds(self) -> float:
        """Trả về tổng số giây được thưởng thêm (GRANT_TIME)."""
        return self._bonus_seconds

    @property
    def is_idle(self) -> bool:
        """Trả về True nếu chu kỳ kiểm tra gần nhất đang ở trạng thái rảnh."""
        return self._is_idle

    @property
    def effective_limit_seconds(self) -> float | None:
        """Trả về hạn mức hiệu lực gồm giới hạn ngày cộng giờ được thưởng."""
        if self._daily_limit_sec is None:
            return None
        return self._daily_limit_sec + self._bonus_seconds

    @property
    def remaining_seconds(self) -> float | None:
        """Trả về số giây sử dụng còn lại trước khi chạm hạn mức ngày."""
        limit = self.effective_limit_seconds
        if limit is None:
            return None
        return max(0.0, limit - self._active_seconds)

    @property
    def is_limit_exceeded(self) -> bool:
        """Trả về True khi thời gian dùng thực tế đã chạm hoặc vượt hạn mức."""
        limit = self.effective_limit_seconds
        return limit is not None and self._active_seconds >= limit

    def set_daily_limit(self, daily_limit_sec: float | None) -> None:
        """Cập nhật hạn mức thời gian sử dụng trong ngày (đơn vị giây)."""
        if daily_limit_sec is not None and daily_limit_sec < 0:
            raise ValueError("daily_limit_sec must be non-negative.")
        self._daily_limit_sec = (
            float(daily_limit_sec) if daily_limit_sec is not None else None
        )
        if not self.is_limit_exceeded:
            self._limit_notified = False

    def grant_extra_time(self, extra_seconds: float) -> None:
        """Cộng thêm giờ thưởng (lệnh GRANT_TIME) và mở lại cờ thông báo."""
        if extra_seconds <= 0:
            raise ValueError("extra_seconds must be positive.")
        self._bonus_seconds += float(extra_seconds)
        if not self.is_limit_exceeded:
            self._limit_notified = False

    def set_bonus_seconds(self, bonus_seconds: float) -> None:
        """Đồng bộ tổng giờ thưởng trong ngày từ máy chủ (không cộng đúp)."""
        if bonus_seconds < 0:
            raise ValueError("bonus_seconds must be non-negative.")
        self._bonus_seconds = float(bonus_seconds)
        if not self.is_limit_exceeded:
            self._limit_notified = False

    @property
    def is_paused(self) -> bool:
        """Trả về True khi đang tạm nghỉ theo chế độ phụ huynh."""
        return self._paused

    def set_paused(self, paused: bool) -> None:
        """Tạm dừng đếm thời gian và cảnh báo hạn mức khi phụ huynh tạm nghỉ."""
        new_state = bool(paused)
        if new_state != self._paused:
            self._paused = new_state
            self._last_tick = float(self._clock())

    def restore_state(
        self,
        *,
        active_seconds: float = 0.0,
        bonus_seconds: float = 0.0,
    ) -> None:
        """Khôi phục bộ đếm sử dụng & giờ thưởng cùng ngày sau restart."""
        if active_seconds < 0:
            raise ValueError("active_seconds must be non-negative.")
        if bonus_seconds < 0:
            raise ValueError("bonus_seconds must be non-negative.")
        self._active_seconds = float(active_seconds)
        self._bonus_seconds = float(bonus_seconds)
        self._last_tick = float(self._clock())
        if not self.is_limit_exceeded:
            self._limit_notified = False

    @property
    def is_session_locked(self) -> bool:
        """Trả về True khi phiên người dùng bị khóa hoặc không hoạt động."""
        if self._session_locked:
            return True
        if self._session_locked_provider is not None:
            return bool(self._session_locked_provider())
        return False

    def set_session_locked(self, locked: bool) -> None:
        """Cập nhật trực tiếp trạng thái khóa màn hình / mất phiên."""
        self._session_locked = bool(locked)

    def rebase(self) -> None:
        """Exclude service startup before the first visible tray sample."""
        self._last_tick = float(self._clock())

    def reset_daily(self) -> None:
        """Đặt lại bộ đếm đầu ngày mới và neo lại đồng hồ đơn điệu."""
        self._active_seconds = 0.0
        self._idle_paused_seconds = 0.0
        self._bonus_seconds = 0.0
        self._is_idle = False
        self._limit_notified = False
        self._last_tick = float(self._clock())

    def _safe_get_idle_seconds(self) -> float:
        """Đọc thời gian idle an toàn; trả về 0.0 nếu gặp OSError."""
        try:
            return max(0.0, float(self._idle_provider()))
        except OSError as exc:
            logger.warning("Failed to query idle time: %s", exc)
            return 0.0

    def tick(self) -> TimeSnapshot:
        """Cập nhật bộ đếm theo thời gian trôi qua và kiểm tra hạn mức."""
        now = float(self._clock())
        delta = max(0.0, now - self._last_tick)
        self._last_tick = now

        # Dừng tính ngay nếu tạm nghỉ, phiên khóa hoặc idle >= 300s
        if self._paused:
            self._is_idle = True
            return TimeSnapshot(
                active_seconds=self._active_seconds,
                idle_seconds=self._safe_get_idle_seconds(),
                idle_paused_seconds=self._idle_paused_seconds,
                is_idle=True,
                remaining_seconds=self.remaining_seconds,
                is_limit_exceeded=False,
            )
        locked_now = self.is_session_locked
        idle_sec = self._safe_get_idle_seconds()
        if locked_now or idle_sec >= self._idle_threshold_sec:
            self._is_idle = True
            self._idle_paused_seconds += delta
        else:
            self._is_idle = False
            self._active_seconds += delta

        snapshot = TimeSnapshot(
            active_seconds=self._active_seconds,
            idle_seconds=idle_sec,
            idle_paused_seconds=self._idle_paused_seconds,
            is_idle=self._is_idle,
            remaining_seconds=self.remaining_seconds,
            is_limit_exceeded=self.is_limit_exceeded,
        )

        # Chỉ cảnh báo và kích hoạt callback đúng một lần khi mới vượt ngưỡng
        if snapshot.is_limit_exceeded and not self._limit_notified:
            self._limit_notified = True
            logger.warning(
                "Daily active limit reached: active=%.1fs limit=%.1fs",
                snapshot.active_seconds,
                self.effective_limit_seconds,
            )
            if self._on_limit_reached is not None:
                self._on_limit_reached(snapshot)

        return snapshot
