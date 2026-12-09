"""
OpenGuard Kids - Chống lùi giờ & đối chiếu thời gian Cloud UTC (F1, M6).

Tuân thủ:
- M6: Dùng time.monotonic() kết hợp lưu max_seen_timestamp xuống SQLite
  (agent.db) và đối chiếu thời gian UTC từ Cloud Server mỗi nhịp tim.
- Xử lý chuẩn lệch múi giờ: mọi phép so khớp sử dụng Unix Epoch UTC để máy
  trẻ ở Việt Nam (UTC+7) đối chiếu chính xác với Cloud VPS chạy UTC (UTC+0).
- Phát hiện trẻ lùi đồng hồ (hoặc chỉnh lệch giờ so với Server) -> không tăng
  quota, yêu cầu khóa máy và phát sự kiện cảnh báo tuân thủ NT2.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone, tzinfo
import logging
import math
import threading
import time
from typing import Callable

from agent.storage.local_cache import LocalCache

logger = logging.getLogger("OGK-ClockGuard")

DEFAULT_ROLLBACK_TOLERANCE_SEC: float = 60.0
DEFAULT_FORWARD_JUMP_TOLERANCE_SEC: float = 120.0
DEFAULT_SERVER_DRIFT_THRESHOLD_SEC: float = 120.0
STATE_KEY_MAX_SEEN_UTC: str = "clock_max_seen_utc"


def _format_utc_iso(epoch_sec: float) -> str:
    """Định dạng mốc Unix Epoch UTC sang chuỗi ISO 8601 đuôi 'Z'."""
    return (
        datetime.fromtimestamp(epoch_sec, tz=timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def parse_utc_timestamp(value: str | float | int | datetime) -> float:
    """Chuyển đổi chuỗi ISO 8601, datetime hoặc số giây sang Unix Epoch UTC."""
    if isinstance(value, bool):
        raise ValueError("Timestamp must not be a boolean.")

    if isinstance(value, (int, float)):
        numeric = float(value)
        if not math.isfinite(numeric):
            raise ValueError("Timestamp number must be finite.")
        return numeric

    if isinstance(value, datetime):
        dt = (
            value.replace(tzinfo=timezone.utc)
            if value.tzinfo is None
            else value.astimezone(timezone.utc)
        )
        return dt.timestamp()

    cleaned = value.strip()
    if not cleaned:
        raise ValueError("Timestamp string must not be empty.")
    if cleaned.endswith(("Z", "z")):
        cleaned = f"{cleaned[:-1]}+00:00"
    parsed = datetime.fromisoformat(cleaned)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    else:
        parsed = parsed.astimezone(timezone.utc)
    return parsed.timestamp()


@dataclass(frozen=True)
class ClockCheckResult:
    """Kết quả kiểm tra toàn vẹn đồng hồ hệ thống và độ lệch Cloud UTC."""

    tampered: bool
    lock_required: bool
    reason: str
    wall_utc: float
    effective_utc: float
    max_seen_utc: float
    rollback_seconds: float
    server_offset_seconds: float
    timestamp: str

    def to_event_payload(self) -> dict[str, object]:
        """Xuất bản ghi sự kiện clock_tampered chuẩn NT2 cho /events/batch."""
        return {
            "event_type": "clock_tampered",
            "subject": "system_clock",
            "duration_sec": 0,
            "timestamp": self.timestamp,
        }


class ClockGuard:
    """Giám sát đồng hồ chống lùi giờ bằng monotonic, SQLite và Cloud UTC."""

    def __init__(
        self,
        *,
        cache: LocalCache | None = None,
        rollback_tolerance_sec: float = DEFAULT_ROLLBACK_TOLERANCE_SEC,
        forward_jump_tolerance_sec: float = (
            DEFAULT_FORWARD_JUMP_TOLERANCE_SEC
        ),
        server_drift_threshold_sec: float = (
            DEFAULT_SERVER_DRIFT_THRESHOLD_SEC
        ),
        monotonic_clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        on_tamper: Callable[[ClockCheckResult], None] | None = None,
        policy_tz: tzinfo | None = None,
        persist_interval_sec: float = 0.0,
    ) -> None:
        """Khởi tạo bộ bảo vệ đồng hồ với ngưỡng chịu lỗi và SQLite cache."""
        if rollback_tolerance_sec < 0:
            raise ValueError("rollback_tolerance_sec must be non-negative.")
        if forward_jump_tolerance_sec < 0:
            raise ValueError(
                "forward_jump_tolerance_sec must be non-negative."
            )
        if server_drift_threshold_sec < 0:
            raise ValueError(
                "server_drift_threshold_sec must be non-negative."
            )
        if persist_interval_sec < 0:
            raise ValueError("persist_interval_sec must be non-negative.")

        self._cache = cache
        self._rollback_tolerance_sec = float(rollback_tolerance_sec)
        self._forward_jump_tolerance_sec = float(forward_jump_tolerance_sec)
        self._server_drift_threshold_sec = float(server_drift_threshold_sec)
        self._monotonic_clock = monotonic_clock
        self._wall_clock = wall_clock
        self._on_tamper = on_tamper
        self._policy_tz = policy_tz
        self._persist_interval_sec = float(persist_interval_sec)
        self._lock = threading.RLock()

        wall_now = float(self._wall_clock())
        mono_now = float(self._monotonic_clock())
        persisted_max = (
            self._cache.get_float_state(STATE_KEY_MAX_SEEN_UTC)
            if self._cache is not None
            else None
        )

        self._anchor_wall_utc: float = wall_now
        self._anchor_monotonic: float = mono_now
        self._max_seen_utc: float = (
            max(wall_now, persisted_max)
            if persisted_max is not None
            else wall_now
        )
        self._server_offset_sec: float = 0.0
        self._effective_utc: float = self._max_seen_utc
        self._last_persist_mono: float = mono_now

        self._persist_max_seen(force=True)

    @property
    def max_seen_utc(self) -> float:
        """Trả về mốc thời gian UTC lớn nhất từng ghi nhận."""
        with self._lock:
            return self._max_seen_utc

    @property
    def server_offset_seconds(self) -> float:
        """Trả về độ lệch ước lượng giữa Cloud UTC và đồng hồ cục bộ."""
        with self._lock:
            return self._server_offset_sec

    def set_policy_timezone(self, tz: tzinfo | None) -> None:
        """Đặt múi giờ cố định theo cấu hình phụ huynh (chống Timezone)."""
        with self._lock:
            self._policy_tz = tz

    def effective_utc_now(self) -> datetime:
        """Trả về thời điểm UTC thực tế đáng tin cậy (chống lùi giờ)."""
        with self._lock:
            mono_elapsed = max(
                0.0, float(self._monotonic_clock()) - self._anchor_monotonic
            )
            anchor_estimate = self._anchor_wall_utc + mono_elapsed
            drift_limit = self._server_drift_threshold_sec
            wall_adjusted = (
                float(self._wall_clock()) + self._server_offset_sec
            )
            within_server_drift = abs(self._server_offset_sec) <= drift_limit
            within_forward_jump = (
                (wall_adjusted - anchor_estimate)
                <= self._forward_jump_tolerance_sec
            )
            if within_server_drift and within_forward_jump:
                effective = max(
                    anchor_estimate,
                    self._max_seen_utc,
                    wall_adjusted,
                )
            else:
                effective = max(anchor_estimate, self._max_seen_utc)
            return datetime.fromtimestamp(effective, tz=timezone.utc)

    def effective_local_now(self, tz: tzinfo | None = None) -> datetime:
        """Quy đổi thời gian thực tế tin cậy sang múi giờ chính sách."""
        with self._lock:
            target_tz = self._policy_tz if tz is None else tz
        utc_dt = self.effective_utc_now()
        return utc_dt.astimezone(target_tz)

    def _persist_max_seen(self, *, force: bool = False) -> None:
        """Lưu mốc max_seen_utc xuống SQLite (có tiết chế I/O định kỳ)."""
        if self._cache is None:
            return
        now_mono = float(self._monotonic_clock())
        if (
            not force
            and self._persist_interval_sec > 0.0
            and (now_mono - self._last_persist_mono)
            < self._persist_interval_sec
        ):
            return
        self._cache.set_float_state(
            STATE_KEY_MAX_SEEN_UTC, self._max_seen_utc
        )
        self._last_persist_mono = now_mono

    def flush(self) -> None:
        """Đẩy ngay mốc max_seen_utc xuống SQLite khi tắt hoặc có sự cố."""
        with self._lock:
            self._persist_max_seen(force=True)

    def check(self) -> ClockCheckResult:
        """Kiểm tra hành vi lùi đồng hồ Windows so với monotonic/SQLite."""
        notify_result: ClockCheckResult | None = None
        with self._lock:
            wall_now = float(self._wall_clock())
            mono_now = float(self._monotonic_clock())
            mono_elapsed = max(0.0, mono_now - self._anchor_monotonic)
            expected_from_mono = self._anchor_wall_utc + mono_elapsed
            adjusted_wall = wall_now + self._server_offset_sec

            mono_rollback = max(0.0, expected_from_mono - adjusted_wall)
            persisted_rollback = max(0.0, self._max_seen_utc - adjusted_wall)
            rollback_sec = max(mono_rollback, persisted_rollback)
            forward_jump_sec = max(0.0, adjusted_wall - expected_from_mono)
            server_drift = abs(self._server_offset_sec)

            is_rollback = rollback_sec > self._rollback_tolerance_sec
            is_forward_jump = (
                forward_jump_sec > self._forward_jump_tolerance_sec
            )
            is_server_tamper = (
                server_drift > self._server_drift_threshold_sec
            )
            tampered = is_rollback or is_forward_jump or is_server_tamper

            if tampered:
                effective = max(expected_from_mono, self._max_seen_utc)
                self._effective_utc = effective
                self._max_seen_utc = max(self._max_seen_utc, effective)
                self._persist_max_seen(force=True)
                if is_rollback:
                    reason = (
                        "Phát hiện đồng hồ Windows bị chỉnh lùi "
                        f"{round(rollback_sec)}s (ngưỡng cho phép "
                        f"{int(self._rollback_tolerance_sec)}s)."
                    )
                elif is_server_tamper:
                    reason = (
                        "Đồng hồ máy tính lệch quá ngưỡng so với Cloud UTC."
                    )
                else:
                    reason = (
                        "Phát hiện đồng hồ Windows bị đẩy tiến "
                        f"{round(forward_jump_sec)}s (ngưỡng cho phép "
                        f"{int(self._forward_jump_tolerance_sec)}s)."
                    )
                result = ClockCheckResult(
                    tampered=True,
                    lock_required=True,
                    reason=reason,
                    wall_utc=wall_now,
                    effective_utc=effective,
                    max_seen_utc=self._max_seen_utc,
                    rollback_seconds=round(rollback_sec, 3),
                    server_offset_seconds=round(self._server_offset_sec, 3),
                    timestamp=_format_utc_iso(effective),
                )
                logger.warning(
                    "Clock tamper detected: rollback=%.1fs forward=%.1fs "
                    "offset=%.1fs",
                    rollback_sec,
                    forward_jump_sec,
                    self._server_offset_sec,
                )
                notify_result = result
            else:
                effective = max(
                    expected_from_mono, adjusted_wall, self._max_seen_utc
                )
                self._effective_utc = effective
                self._max_seen_utc = max(self._max_seen_utc, effective)
                self._anchor_wall_utc = effective
                self._anchor_monotonic = mono_now
                self._persist_max_seen(force=False)
                result = ClockCheckResult(
                    tampered=False,
                    lock_required=False,
                    reason="Đồng hồ hệ thống bình thường.",
                    wall_utc=wall_now,
                    effective_utc=effective,
                    max_seen_utc=self._max_seen_utc,
                    rollback_seconds=0.0,
                    server_offset_seconds=round(self._server_offset_sec, 3),
                    timestamp=_format_utc_iso(effective),
                )

        if notify_result is not None and self._on_tamper is not None:
            self._on_tamper(notify_result)
        return result

    def sync_server_time(
        self,
        server_time: str | float | int | datetime,
    ) -> ClockCheckResult:
        """Đối chiếu giờ UTC từ Cloud Server mỗi nhịp tim (heartbeat)."""
        server_utc = parse_utc_timestamp(server_time)
        notify_result: ClockCheckResult | None = None

        with self._lock:
            wall_now = float(self._wall_clock())
            mono_now = float(self._monotonic_clock())
            offset = server_utc - wall_now
            self._server_offset_sec = offset
            self._anchor_wall_utc = server_utc
            self._anchor_monotonic = mono_now
            self._effective_utc = server_utc

            if (
                offset < -self._server_drift_threshold_sec
                or self._max_seen_utc
                > server_utc + self._server_drift_threshold_sec
            ):
                # Neo lại theo Cloud UTC tin cậy khi đồng hồ từng bị đẩy tiến
                # trước lúc mở Agent hoặc vừa hồi phục từ mốc lệch tương lai.
                self._max_seen_utc = server_utc
            else:
                self._max_seen_utc = max(self._max_seen_utc, server_utc)
            self._persist_max_seen(force=True)

            tampered = abs(offset) > self._server_drift_threshold_sec
            rollback_sec = max(0.0, offset)
            if tampered:
                direction = "chậm hơn" if offset > 0 else "nhanh hơn"
                reason = (
                    f"Đồng hồ Windows {direction} Cloud UTC "
                    f"{round(abs(offset))}s (vượt ngưỡng "
                    f"{int(self._server_drift_threshold_sec)}s)."
                )
                result = ClockCheckResult(
                    tampered=True,
                    lock_required=True,
                    reason=reason,
                    wall_utc=wall_now,
                    effective_utc=server_utc,
                    max_seen_utc=self._max_seen_utc,
                    rollback_seconds=round(rollback_sec, 3),
                    server_offset_seconds=round(offset, 3),
                    timestamp=_format_utc_iso(server_utc),
                )
                logger.warning(
                    "Cloud UTC drift exceeded: offset=%.1fs server=%s",
                    offset,
                    result.timestamp,
                )
                notify_result = result
            else:
                result = ClockCheckResult(
                    tampered=False,
                    lock_required=False,
                    reason="Đã đồng bộ thời gian chuẩn Cloud UTC.",
                    wall_utc=wall_now,
                    effective_utc=server_utc,
                    max_seen_utc=self._max_seen_utc,
                    rollback_seconds=0.0,
                    server_offset_seconds=round(offset, 3),
                    timestamp=_format_utc_iso(server_utc),
                )

        if notify_result is not None and self._on_tamper is not None:
            self._on_tamper(notify_result)
        return result
