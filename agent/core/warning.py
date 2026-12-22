"""
OpenGuard Kids - Cảnh báo hết giờ (10/5/1 phút) & Ân hạn 60 giây (F1).
Phân hệ: agent/core/warning.py (TV1 - Thức).

Tuân thủ:
- F1 & NT5: Thông báo minh bạch cho trẻ trước khi hết giờ tại các mốc
  10 phút, 5 phút và 1 phút; khi chạm ngưỡng 0 giây sẽ kích hoạt thời gian
  ân hạn 60 giây (grace period) để trẻ kịp lưu bài trước khi khóa máy.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime

from agent.core.schedule_matrix import ScheduleMatrix

logger = logging.getLogger("OGK-WarningManager")

# Các mốc cảnh báo mặc định (phút) và thời gian ân hạn 60 giây trước khi khóa
DEFAULT_WARNING_MINUTES: tuple[int, ...] = (10, 5, 1)
DEFAULT_GRACE_PERIOD_SEC: float = 60.0


@dataclass(frozen=True)
class WarningEvent:
    """Sự kiện cảnh báo hoặc kích hoạt ân hạn/khóa màn hình cho UI/IPC."""

    event_kind: str
    reason: str
    remaining_seconds: float
    threshold_minutes: int | None = None
    grace_remaining_sec: float | None = None


class WarningManager:
    """Điều phối cảnh báo 10/5/1 phút và thời gian ân hạn 60 giây."""

    def __init__(
        self,
        warning_minutes: Iterable[int] = DEFAULT_WARNING_MINUTES,
        *,
        grace_period_sec: float = DEFAULT_GRACE_PERIOD_SEC,
        clock: Callable[[], float] = time.monotonic,
        on_event: Callable[[WarningEvent], None] | None = None,
    ) -> None:
        """Khởi tạo bộ cảnh báo với các mốc phút và thời gian ân hạn."""
        sorted_mins = tuple(
            sorted({int(m) for m in warning_minutes}, reverse=True)
        )
        if not sorted_mins or any(m <= 0 for m in sorted_mins):
            raise ValueError("warning_minutes must contain positive integers.")
        if grace_period_sec < 0:
            raise ValueError("grace_period_sec must be non-negative.")

        self._warning_minutes: tuple[int, ...] = sorted_mins
        self._grace_period_sec: float = float(grace_period_sec)
        self._clock = clock
        self._on_event = on_event

        self._triggered: set[int] = set()
        self._prev_remaining: float | None = None
        self._grace_started_at: float | None = None
        self._lock_triggered: bool = False
        self._curfew_locked: bool = False

    @property
    def warning_minutes(self) -> tuple[int, ...]:
        """Trả về các mốc cảnh báo (phút) sắp xếp giảm dần."""
        return self._warning_minutes

    @property
    def grace_period_sec(self) -> float:
        """Trả về thời lượng ân hạn mặc định tính bằng giây."""
        return self._grace_period_sec

    @property
    def triggered_thresholds(self) -> frozenset[int]:
        """Trả về tập các mốc phút đã phát cảnh báo trong phiên hiện tại."""
        return frozenset(self._triggered)

    @property
    def is_in_grace_period(self) -> bool:
        """Trả về True nếu đang trong giai đoạn đếm ngược ân hạn."""
        return (
            self._grace_started_at is not None and not self._lock_triggered
        )

    @property
    def is_lock_due(self) -> bool:
        """Trả về True khi đang ngoài khung giờ hoặc đã hết ân hạn."""
        return self._lock_triggered or self._curfew_locked

    @property
    def grace_remaining_seconds(self) -> float | None:
        """Trả về số giây ân hạn còn lại hoặc None nếu chưa vào ân hạn."""
        if self._grace_started_at is None:
            return None
        elapsed = max(0.0, float(self._clock()) - self._grace_started_at)
        return max(0.0, self._grace_period_sec - elapsed)

    def reset(self) -> None:
        """Đặt lại toàn bộ trạng thái cảnh báo và đồng hồ ân hạn."""
        self._triggered.clear()
        self._prev_remaining = None
        self._grace_started_at = None
        self._lock_triggered = False
        self._curfew_locked = False

    def _emit(self, event: WarningEvent) -> WarningEvent:
        """Ghi log cảnh báo và đẩy sự kiện ra callback nếu đã cấu hình."""
        logger.warning("[%s] %s", event.event_kind, event.reason)
        if self._on_event is not None:
            self._on_event(event)
        return event

    def evaluate(
        self,
        remaining_seconds: float,
        *,
        reason_label: str = "hạn mức ngày",
    ) -> list[WarningEvent]:
        """Đánh giá thời gian còn lại để phát cảnh báo hoặc đếm ân hạn."""
        emitted: list[WarningEvent] = []

        if remaining_seconds > 0:
            # Hủy trạng thái ân hạn nếu vừa được cộng thêm giờ hoặc đổi lịch
            self._grace_started_at = None
            self._lock_triggered = False
            prev = self._prev_remaining
            self._prev_remaining = float(remaining_seconds)

            if prev is None:
                # Quota ngắn (ví dụ 3 phút): bỏ qua các ngưỡng lớn hơn đã qua
                for minutes in self._warning_minutes:
                    if minutes * 60.0 > remaining_seconds:
                        self._triggered.add(minutes)
            elif remaining_seconds > prev:
                # Mở lại các mốc cao hơn mức mới, giữ mốc lớn hơn chưa chạm
                for minutes in self._warning_minutes:
                    if remaining_seconds > minutes * 60.0:
                        self._triggered.discard(minutes)
                    elif minutes * 60.0 > remaining_seconds:
                        self._triggered.add(minutes)

            crossed = [
                minutes
                for minutes in self._warning_minutes
                if remaining_seconds <= minutes * 60.0
                and minutes not in self._triggered
            ]
            for minutes in crossed:
                self._triggered.add(minutes)
            if crossed:
                chosen = crossed[-1]
                msg = (
                    f"Cảnh báo: Còn {chosen} phút trước khi hết "
                    f"{reason_label}."
                )
                event = WarningEvent(
                    event_kind="warning",
                    reason=msg,
                    remaining_seconds=float(remaining_seconds),
                    threshold_minutes=chosen,
                )
                emitted.append(self._emit(event))
            return emitted

        self._prev_remaining = 0.0

        # Khi đã chạm 0 giây: bắt đầu thời gian ân hạn (grace period) 60s
        if self._grace_started_at is None:
            self._grace_started_at = float(self._clock())
            if self._grace_period_sec > 0:
                grace_sec_int = int(self._grace_period_sec)
                msg = (
                    f"Đã hết {reason_label}! Còn {grace_sec_int} giây "
                    "ân hạn để lưu bài."
                )
                grace_event = WarningEvent(
                    event_kind="grace_started",
                    reason=msg,
                    remaining_seconds=0.0,
                    grace_remaining_sec=self._grace_period_sec,
                )
                emitted.append(self._emit(grace_event))
                return emitted

        # Hết thời gian ân hạn -> phát sự kiện lock_due đúng một lần
        grace_left = self.grace_remaining_seconds
        if (
            grace_left is not None
            and grace_left <= 0.0
            and not self._lock_triggered
        ):
            self._lock_triggered = True
            lock_msg = f"Hết thời gian ân hạn ({reason_label}), khóa màn hình."
            lock_event = WarningEvent(
                event_kind="lock_due",
                reason=lock_msg,
                remaining_seconds=0.0,
                grace_remaining_sec=0.0,
            )
            emitted.append(self._emit(lock_event))
        return emitted

    def evaluate_policy(
        self,
        *,
        schedule: ScheduleMatrix,
        quota_remaining_sec: float | None = None,
        now_dt: datetime | None = None,
    ) -> list[WarningEvent]:
        """Kết hợp ma trận lịch 7x48 và hạn mức ngày để đánh giá cảnh báo."""
        curfew_sec = schedule.seconds_until_curfew(now_dt)
        if curfew_sec == 0:
            # A curfew must not restart an exhausted quota's grace period.
            if quota_remaining_sec is None or quota_remaining_sec > 0:
                self._grace_started_at = None
                self._lock_triggered = False
            elif self._grace_started_at is None:
                self._grace_started_at = float(self._clock())
            if self._curfew_locked:
                return []
            self._curfew_locked = True
            return [
                self._emit(
                    WarningEvent(
                        event_kind="lock_due",
                        reason="Ngoài khung giờ cho phép",
                        remaining_seconds=0.0,
                    )
                )
            ]
        self._curfew_locked = False
        # Ưu tiên mốc nào sắp tới gần nhất giữa giờ giới nghiêm và hạn mức
        if curfew_sec is not None and (
            quota_remaining_sec is None or curfew_sec <= quota_remaining_sec
        ):
            return self.evaluate(
                curfew_sec, reason_label="khung giờ cho phép"
            )
        if quota_remaining_sec is not None:
            return self.evaluate(
                quota_remaining_sec, reason_label="hạn mức ngày"
            )
        self.reset()
        return []
