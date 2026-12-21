"""
Kiểm thử đơn vị cho Ma trận lịch tuần 7x48 & Cảnh báo 10/5/1 phút + ân hạn.
Phân hệ: tests/unit/test_schedule_matrix.py (TV1 - Thức).
"""

from __future__ import annotations

import base64
import logging
from datetime import datetime

import pytest

from agent.core.schedule_matrix import (
    BLOCKS_PER_DAY,
    DAYS_PER_WEEK,
    TOTAL_BITS,
    ScheduleMatrix,
    encode_bits_to_base64,
    slot_to_bit_index,
)
from agent.core.warning import (
    DEFAULT_GRACE_PERIOD_SEC,
    DEFAULT_WARNING_MINUTES,
    WarningEvent,
    WarningManager,
)


class _ManualClock:
    """Đồng hồ đơn điệu giả lập để điều khiển thời gian ân hạn khi test."""

    def __init__(self, initial: float = 0.0) -> None:
        """Khởi tạo mốc thời gian ban đầu (giây)."""
        self.now = initial

    def __call__(self) -> float:
        """Trả về mốc thời gian giả lập hiện tại."""
        return self.now

    def advance(self, seconds: float) -> None:
        """Cộng thêm một khoảng thời gian giả lập (giây)."""
        self.now += seconds


def test_schedule_matrix_base64_and_bitstring_roundtrip() -> None:
    """Giải mã Base64 & bitstring 336-bit thành lưới 7x48 chuẩn xác."""
    # Cho phép dùng máy từ 07:00 (block 14) tới trước 21:00 (block 42)
    grid = [
        [14 <= block < 42 for block in range(BLOCKS_PER_DAY)]
        for _ in range(DAYS_PER_WEEK)
    ]
    matrix = ScheduleMatrix(grid)
    assert len(matrix.grid) == 7
    assert len(matrix.grid[0]) == 48

    bitstring = matrix.to_bitstring()
    assert len(bitstring) == TOTAL_BITS
    b64_payload = matrix.to_base64()

    from_b64 = ScheduleMatrix.from_encoded(b64_payload)
    from_bits = ScheduleMatrix.from_encoded(bitstring)
    assert from_b64.grid == matrix.grid
    assert from_bits.to_bitstring() == bitstring
    assert from_b64.is_slot_allowed(0, 14) is True
    assert from_b64.is_slot_allowed(0, 42) is False

    # Kiểm tra nhanh ma trận allow_all() và block_all()
    all_open = ScheduleMatrix.allow_all()
    all_closed = ScheduleMatrix.block_all()
    assert all_open.is_slot_allowed(6, 47) is True
    assert all_closed.is_slot_allowed(0, 0) is False


def test_schedule_matrix_invalid_inputs() -> None:
    """Từ chối rõ ràng các chuỗi Base64, bitstring hoặc tọa độ không hợp lệ."""
    with pytest.raises(ValueError, match="Invalid schedule matrix"):
        ScheduleMatrix.from_encoded("!!!khong-phai-base64!!!")

    short_b64 = base64.b64encode(b"short-16-bytes!!").decode("ascii")
    with pytest.raises(ValueError, match="42 bytes"):
        ScheduleMatrix.from_encoded(short_b64)

    with pytest.raises(ValueError, match="336"):
        encode_bits_to_base64("01" * 10)

    with pytest.raises(ValueError, match="7 day rows"):
        ScheduleMatrix([[True] * BLOCKS_PER_DAY])

    with pytest.raises(ValueError, match="48 blocks"):
        ScheduleMatrix([[True] * 10 for _ in range(DAYS_PER_WEEK)])

    with pytest.raises(ValueError, match="day index"):
        slot_to_bit_index(7, 0)

    with pytest.raises(ValueError, match="block index"):
        slot_to_bit_index(0, 48)


def test_schedule_matrix_local_time_and_seconds_until_curfew() -> None:
    """Kiểm tra giờ địa phương theo block 30 phút và đếm ngược giới nghiêm."""
    # Thứ Hai (0): cho phép block 40 (20:00) & 41 (20:30), cấm từ 21:00 (42)
    # Chủ Nhật (6): cho phép block cuối tuần 47 (23:30), cấm đầu Thứ Hai (0)
    grid = [[True] * BLOCKS_PER_DAY for _ in range(DAYS_PER_WEEK)]
    grid[0][42] = False
    grid[0][0] = False
    matrix = ScheduleMatrix(grid)

    # 2026-11-23 là Thứ Hai (weekday == 0)
    assert matrix.is_allowed_at(datetime(2026, 11, 23, 20, 15, 0)) is True
    assert matrix.is_allowed_at(datetime(2026, 11, 23, 20, 45, 0)) is True
    assert matrix.is_allowed_at(datetime(2026, 11, 23, 21, 0, 0)) is False

    # Kiểm tra gọi is_allowed_at() dùng đồng hồ hệ thống địa phương (dt=None)
    assert ScheduleMatrix.allow_all().is_allowed_at() is True
    assert ScheduleMatrix.block_all().is_allowed_at() is False

    # Đang ở trong block cấm -> còn 0.0 giây
    assert (
        matrix.seconds_until_curfew(datetime(2026, 11, 23, 21, 5, 0))
        == pytest.approx(0.0)
    )

    # Còn đúng 10 phút tới 21:00 -> 600.0 giây
    assert (
        matrix.seconds_until_curfew(datetime(2026, 11, 23, 20, 50, 0))
        == pytest.approx(600.0)
    )

    # 20:15:00 -> 15 phút (block 40) + 30 phút (block 41) = 2700.0 giây
    assert (
        matrix.seconds_until_curfew(datetime(2026, 11, 23, 20, 15, 0))
        == pytest.approx(2700.0)
    )

    # Chủ Nhật 2026-11-29 23:45:00 quấn sang 00:00 Thứ Hai -> 900.0 giây
    assert (
        matrix.seconds_until_curfew(datetime(2026, 11, 29, 23, 45, 0))
        == pytest.approx(900.0)
    )

    # Lưới mở toàn tuần -> không có giờ giới nghiêm (None)
    assert ScheduleMatrix.allow_all().seconds_until_curfew() is None


def test_warning_manager_thresholds_grace_period_rearm_and_zero_grace(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Kiểm tra mốc cảnh báo 10/5/1 phút, ân hạn 60s và mở khóa cờ lại."""
    with pytest.raises(ValueError, match="warning_minutes"):
        WarningManager(warning_minutes=[])

    with pytest.raises(ValueError, match="warning_minutes"):
        WarningManager(warning_minutes=[0, 5])

    with pytest.raises(ValueError, match="grace_period_sec"):
        WarningManager(grace_period_sec=-1.0)

    clock = _ManualClock(100.0)
    received: list[WarningEvent] = []
    manager = WarningManager(
        warning_minutes=DEFAULT_WARNING_MINUTES,
        grace_period_sec=DEFAULT_GRACE_PERIOD_SEC,
        clock=clock,
        on_event=received.append,
    )
    assert manager.warning_minutes == (10, 5, 1)
    assert manager.grace_period_sec == 60.0
    assert manager.grace_remaining_seconds is None

    with caplog.at_level(logging.WARNING, logger="OGK-WarningManager"):
        # Còn 700s (> 10 phút) -> chưa cảnh báo
        assert manager.evaluate(700.0) == []

        # Chạm mốc 10 phút (600s) -> cảnh báo 10 phút
        ev10 = manager.evaluate(600.0)
        assert len(ev10) == 1
        assert ev10[0].event_kind == "warning"
        assert ev10[0].threshold_minutes == 10

        # Ở 500s không bắn trùng cảnh báo 10 phút
        assert manager.evaluate(500.0) == []

        # Chạm mốc 5 phút (300s) và mốc 1 phút (60s)
        ev5 = manager.evaluate(300.0)
        assert [e.threshold_minutes for e in ev5] == [5]
        ev1 = manager.evaluate(60.0)
        assert [e.threshold_minutes for e in ev1] == [1]
        assert manager.triggered_thresholds == frozenset({10, 5, 1})

        # Chạm 0s -> kích hoạt thời gian ân hạn 60 giây (grace_started)
        ev_grace = manager.evaluate(0.0)
        assert len(ev_grace) == 1
        assert ev_grace[0].event_kind == "grace_started"
        assert ev_grace[0].grace_remaining_sec == pytest.approx(60.0)
        assert manager.is_in_grace_period is True
        assert manager.is_lock_due is False

        # Sau 30s vẫn đang trong ân hạn (còn 30s), chưa khóa
        clock.advance(30.0)
        assert manager.evaluate(0.0) == []
        assert manager.grace_remaining_seconds == pytest.approx(30.0)
        assert manager.is_in_grace_period is True

        # Đủ 60s ân hạn -> phát lock_due đúng 1 lần
        clock.advance(30.0)
        ev_lock = manager.evaluate(0.0)
        assert len(ev_lock) == 1
        assert ev_lock[0].event_kind == "lock_due"
        assert manager.is_lock_due is True
        assert manager.is_in_grace_period is False
        assert manager.grace_remaining_seconds == pytest.approx(0.0)

        # Gọi tiếp không bắn trùng lock_due
        clock.advance(10.0)
        assert manager.evaluate(0.0) == []

        # Được phụ huynh thưởng thêm 15 phút (900s) -> hủy ân hạn & nạp lại cờ
        assert manager.evaluate(900.0) == []
        assert manager.is_lock_due is False
        assert manager.is_in_grace_period is False
        assert manager.triggered_thresholds == frozenset()
        ev10_again = manager.evaluate(600.0)
        assert len(ev10_again) == 1
        assert ev10_again[0].threshold_minutes == 10

    assert len(received) == 6
    assert "Cảnh báo: Còn 10 phút" in caplog.text

    manager.reset()
    assert manager.triggered_thresholds == frozenset()

    # Trường hợp grace_period_sec = 0.0 -> khóa ngay lập tức khi chạm 0s
    zero_grace = WarningManager(grace_period_sec=0.0, clock=clock)
    ev_immediate = zero_grace.evaluate(0.0)
    assert len(ev_immediate) == 1
    assert ev_immediate[0].event_kind == "lock_due"


def test_evaluate_policy_combines_schedule_and_quota() -> None:
    """Kết hợp ma trận lịch 7x48 và hạn mức ngày, chọn ngưỡng tới sớm hơn."""
    # Thứ Hai 2026-11-23 cấm từ 21:00 (block 42)
    grid = [[True] * BLOCKS_PER_DAY for _ in range(DAYS_PER_WEEK)]
    grid[0][42] = False
    schedule = ScheduleMatrix(grid)
    manager = WarningManager()

    # 20:55 (còn 300s tới giờ giới nghiêm) vs quota còn 1200s -> ưu tiên lịch
    # Chỉ phát đúng ngưỡng 5 phút (không phát nhầm ngưỡng 10 phút đã qua - B1)
    now_curfew = datetime(2026, 11, 23, 20, 55, 0)
    ev_curfew = manager.evaluate_policy(
        schedule=schedule,
        quota_remaining_sec=1200.0,
        now_dt=now_curfew,
    )
    assert [e.threshold_minutes for e in ev_curfew] == [5]
    assert "khung giờ cho phép" in ev_curfew[0].reason

    # Lịch mở hoàn toàn, chỉ còn quota 60s -> chỉ phát đúng ngưỡng 1 phút (B1)
    manager.reset()
    ev_quota = manager.evaluate_policy(
        schedule=ScheduleMatrix.allow_all(),
        quota_remaining_sec=60.0,
        now_dt=now_curfew,
    )
    assert [e.threshold_minutes for e in ev_quota] == [1]
    assert "hạn mức ngày" in ev_quota[0].reason

    # Lịch mở hoàn toàn và không giới hạn quota -> trả về danh sách rỗng
    assert (
        manager.evaluate_policy(
            schedule=ScheduleMatrix.allow_all(),
            quota_remaining_sec=None,
            now_dt=now_curfew,
        )
        == []
    )
