"""
Kiểm thử đơn vị cho PoC 1.2: Đo thời gian nhàn rỗi (GetLastInputInfo)
và Khóa màn hình tức thì (LockWorkStation < 1 giây).
Phân hệ: tests/unit/test_agent_time.py (TV1 - Thức).
"""

from __future__ import annotations

import ctypes
import logging
import time
from typing import Any

import pytest

from agent.core import time_tracker
from agent.core.time_tracker import (
    DEFAULT_IDLE_THRESHOLD_SEC,
    LASTINPUTINFO,
    TimeSnapshot,
    TimeTracker,
    get_idle_seconds,
)
from agent.enforcers import lock as lock_module
from agent.enforcers.lock import (
    MAX_LOCK_LATENCY_MS,
    LockResult,
    ScreenLocker,
    lock_workstation,
)


class _FakeUser32:
    """Thư viện user32 giả lập GetLastInputInfo và LockWorkStation."""

    def __init__(
        self,
        *,
        last_input_tick: int = 0,
        last_input_ok: int = 1,
        lock_result: int = 1,
    ) -> None:
        """Khởi tạo giá trị trả về giả lập cho các hàm Win32 user32."""
        self.last_input_tick = last_input_tick
        self.last_input_ok = last_input_ok
        self.lock_result = lock_result
        self.lock_calls = 0

    def GetLastInputInfo(self, info_ptr: Any) -> int:
        """Điền LASTINPUTINFO.dwTime và kiểm tra đúng cbSize == 8 byte."""
        struct_ptr = ctypes.cast(info_ptr, ctypes.POINTER(LASTINPUTINFO))
        struct_ref = struct_ptr.contents
        assert struct_ref.cbSize == ctypes.sizeof(LASTINPUTINFO)
        struct_ref.dwTime = self.last_input_tick
        return self.last_input_ok

    def LockWorkStation(self) -> int:
        """Đếm số lần gọi LockWorkStation mà không khóa máy thật."""
        self.lock_calls += 1
        return self.lock_result


class _FakeKernel32:
    """Thư viện kernel32 giả lập hàm GetTickCount."""

    def __init__(self, tick_count: int = 0) -> None:
        """Khởi tạo mốc tick hệ thống giả lập (mili-giây)."""
        self.tick_count = tick_count

    def GetTickCount(self) -> int:
        """Trả về số tick 32-bit giả lập tính từ lúc khởi động Windows."""
        return self.tick_count


class _FakeWinDLL:
    """Đối tượng chứa giả lập ctypes.windll.user32 và kernel32."""

    def __init__(self, user32: _FakeUser32, kernel32: _FakeKernel32) -> None:
        """Gắn hai đối tượng user32 và kernel32 giả lập."""
        self.user32 = user32
        self.kernel32 = kernel32


class _ManualClock:
    """Đồng hồ đơn điệu giả lập để điều khiển thời gian trôi trong test."""

    def __init__(self, initial: float = 0.0) -> None:
        """Khởi tạo mốc thời gian ban đầu (giây)."""
        self.now = initial

    def __call__(self) -> float:
        """Trả về mốc thời gian giả lập hiện tại."""
        return self.now

    def advance(self, seconds: float) -> None:
        """Tăng thời gian giả lập thêm một khoảng giây chỉ định."""
        self.now += seconds


def test_get_idle_seconds_ctypes_struct_wraparound_and_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kiểm tra struct LASTINPUTINFO, tràn số DWORD 32-bit và nhánh lỗi."""
    assert ctypes.sizeof(LASTINPUTINFO) == 8
    _ = time_tracker._get_windll()

    user32 = _FakeUser32(last_input_tick=10_000, last_input_ok=1)
    kernel32 = _FakeKernel32(tick_count=15_250)
    fake_dll = _FakeWinDLL(user32, kernel32)
    assert get_idle_seconds(windll=fake_dll) == pytest.approx(5.25)

    # Giả lập tràn số 32-bit của GetTickCount sau ~49.7 ngày bật máy
    user32.last_input_tick = 0xFFFFFF00
    kernel32.tick_count = 0x00000100
    assert get_idle_seconds(windll=fake_dll) == pytest.approx(0.512)

    # Lỗi khi GetLastInputInfo trả về 0
    user32.last_input_ok = 0
    with pytest.raises(OSError, match="GetLastInputInfo"):
        get_idle_seconds(windll=fake_dll)

    # Lỗi trên môi trường không phải Windows (ctypes.windll là None)
    monkeypatch.setattr(time_tracker, "_get_windll", lambda: None)
    with pytest.raises(OSError, match="windll"):
        get_idle_seconds()


def test_time_tracker_pauses_active_time_after_300s_idle_and_resumes() -> None:
    """Tạm dừng Active Time khi idle >= 300s và đếm tiếp khi thao tác lại."""
    clock = _ManualClock(1000.0)
    current_idle = 0.0
    tracker = TimeTracker(
        idle_threshold_sec=DEFAULT_IDLE_THRESHOLD_SEC,
        daily_limit_sec=600.0,
        idle_provider=lambda: current_idle,
        clock=clock,
    )
    assert tracker.idle_threshold_sec == 300.0

    # 0s -> 120s: trẻ đang sử dụng bình thường (idle = 2s < 300s)
    clock.advance(120.0)
    current_idle = 2.0
    snap1 = tracker.tick()
    assert snap1.is_idle is False
    assert snap1.active_seconds == pytest.approx(120.0)
    assert snap1.idle_paused_seconds == pytest.approx(0.0)
    assert snap1.remaining_seconds == pytest.approx(480.0)
    assert snap1.is_limit_exceeded is False

    # 120s -> 299s: chưa chạm ngưỡng 300s -> vẫn tính Active Time
    clock.advance(179.0)
    current_idle = 299.0
    snap2 = tracker.tick()
    assert snap2.is_idle is False
    assert snap2.active_seconds == pytest.approx(299.0)

    # 299s -> 600s: idle chạm mốc 300s -> BẮT BUỘC TẠM DỪNG Active Time
    clock.advance(301.0)
    current_idle = 300.0
    snap3 = tracker.tick()
    assert snap3.is_idle is True
    assert tracker.is_idle is True
    assert snap3.active_seconds == pytest.approx(299.0)
    assert snap3.idle_paused_seconds == pytest.approx(301.0)
    assert snap3.is_limit_exceeded is False

    # 600s -> 900s: tiếp tục rảnh 600s -> Active Time giữ nguyên 299s
    clock.advance(300.0)
    current_idle = 600.0
    snap4 = tracker.tick()
    assert snap4.is_idle is True
    assert tracker.active_seconds == pytest.approx(299.0)
    assert tracker.idle_paused_seconds == pytest.approx(601.0)

    # 900s -> 960s: trẻ di chuột lại (idle = 1s) -> Active Time đếm tiếp
    clock.advance(60.0)
    current_idle = 1.0
    snap5 = tracker.tick()
    assert snap5.is_idle is False
    assert snap5.active_seconds == pytest.approx(359.0)
    assert snap5.remaining_seconds == pytest.approx(241.0)


def test_time_tracker_validation_oserror_grant_limit_and_reset(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Kiểm tra kiểm định đầu vào, chịu lỗi OSError, thưởng giờ và reset."""
    with pytest.raises(ValueError, match="idle_threshold_sec"):
        TimeTracker(idle_threshold_sec=0.0)

    with pytest.raises(ValueError, match="daily_limit_sec"):
        TimeTracker(daily_limit_sec=-5.0)

    def _broken_idle() -> float:
        raise OSError("Simulated GetLastInputInfo denial")

    clock = _ManualClock(0.0)
    tracker = TimeTracker(
        daily_limit_sec=None,
        idle_provider=_broken_idle,
        clock=clock,
    )
    assert tracker.effective_limit_seconds is None
    assert tracker.remaining_seconds is None

    clock.advance(50.0)
    with caplog.at_level(logging.WARNING, logger="OGK-TimeTracker"):
        snap = tracker.tick()
    assert snap.active_seconds == pytest.approx(50.0)
    assert "Failed to query idle time" in caplog.text

    with pytest.raises(ValueError, match="daily_limit_sec"):
        tracker.set_daily_limit(-1.0)

    with pytest.raises(ValueError, match="extra_seconds"):
        tracker.grant_extra_time(0.0)

    tracker.set_daily_limit(100.0)
    assert tracker.effective_limit_seconds == pytest.approx(100.0)
    tracker.grant_extra_time(30.0)
    assert tracker.bonus_seconds == pytest.approx(30.0)
    assert tracker.effective_limit_seconds == pytest.approx(130.0)
    assert tracker.remaining_seconds == pytest.approx(80.0)

    with pytest.raises(ValueError, match="active_seconds"):
        tracker.restore_state(active_seconds=-1.0)
    with pytest.raises(ValueError, match="bonus_seconds"):
        tracker.restore_state(bonus_seconds=-1.0)

    tracker.restore_state(active_seconds=40.0, bonus_seconds=20.0)
    assert tracker.active_seconds == pytest.approx(40.0)
    assert tracker.bonus_seconds == pytest.approx(20.0)
    assert tracker.remaining_seconds == pytest.approx(80.0)

    tracker.reset_daily()
    assert tracker.active_seconds == pytest.approx(0.0)
    assert tracker.bonus_seconds == pytest.approx(0.0)
    assert tracker.idle_paused_seconds == pytest.approx(0.0)
    assert tracker.effective_limit_seconds == pytest.approx(100.0)


def test_lock_workstation_ctypes_and_platform_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kiểm tra lock_workstation gọi Win32 và báo lỗi khi thiếu windll."""
    _ = lock_module._get_windll()

    user32 = _FakeUser32(lock_result=1)
    fake_dll = _FakeWinDLL(user32, _FakeKernel32())
    assert lock_workstation(windll=fake_dll) is True
    assert user32.lock_calls == 1

    user32.lock_result = 0
    assert lock_workstation(windll=fake_dll) is False
    assert user32.lock_calls == 2

    monkeypatch.setattr(lock_module, "_get_windll", lambda: None)
    with pytest.raises(OSError, match="windll"):
        lock_workstation()


def test_screen_locker_latency_under_1s_ack_and_failure_modes() -> None:
    """Kiểm tra ScreenLocker đo độ trễ < 1s, xuất ACK/NT2 và xử lý lỗi."""
    user32 = _FakeUser32(lock_result=1)
    fake_dll = _FakeWinDLL(user32, _FakeKernel32())

    ticks = iter([10.000, 10.0155])
    captured: list[LockResult] = []
    locker = ScreenLocker(
        lock_fn=lambda: lock_workstation(windll=fake_dll),
        clock=lambda: next(ticks),
        on_lock=captured.append,
    )

    result = locker.lock_now("Curfew 21:00", command_id="cmd_8192a01")
    assert result.locked is True
    assert result.within_sla is True
    assert result.latency_ms == pytest.approx(15.5)
    assert result.latency_ms < MAX_LOCK_LATENCY_MS
    assert result.timestamp.endswith("Z")
    assert captured == [result]
    assert locker.history == (result,)

    ack = result.to_ack_payload()
    assert ack["type"] == "ACK"
    assert ack["command_id"] == "cmd_8192a01"
    assert ack["status"] == "EXECUTED"
    assert ack["execution_latency_ms"] == pytest.approx(15.5)

    event_payload = result.to_event_payload()
    assert event_payload == {
        "event_type": "screen_locked",
        "subject": "workstation",
        "duration_sec": 0,
        "timestamp": result.timestamp,
    }

    # Kiểm tra SLA với đồng hồ time.perf_counter thật (< 1000ms)
    fast_locker = ScreenLocker(
        lock_fn=lambda: lock_workstation(windll=fake_dll),
        clock=time.perf_counter,
    )
    fast_result = fast_locker.lock_now("Real perf_counter check")
    assert fast_result.locked is True
    assert fast_result.within_sla is True
    assert fast_result.latency_ms < MAX_LOCK_LATENCY_MS

    # Hàm Win32 trả về 0 -> trạng thái FAILED
    user32.lock_result = 0
    failed_locker = ScreenLocker(
        lock_fn=lambda: lock_workstation(windll=fake_dll),
        clock=time.perf_counter,
    )
    failed_result = failed_locker.lock_now("Session locked failure")
    assert failed_result.locked is False
    assert failed_result.to_ack_payload()["status"] == "FAILED"

    # Bắt OSError an toàn khi LockWorkStation lỗi mà không làm sập Agent
    def _raise_oserror() -> bool:
        raise OSError("Simulated Session 0 isolation lock failure")

    err_locker = ScreenLocker(lock_fn=_raise_oserror, clock=time.perf_counter)
    err_result = err_locker.lock_now("Session 0 isolation")
    assert err_result.locked is False
    assert err_result.to_ack_payload()["status"] == "FAILED"


def test_integration_time_tracker_auto_locks_screen_on_limit() -> None:
    """Tích hợp TimeTracker + ScreenLocker: tự khóa < 1s khi hết giờ."""
    user32 = _FakeUser32(lock_result=1)
    fake_dll = _FakeWinDLL(user32, _FakeKernel32())
    locker = ScreenLocker(
        lock_fn=lambda: lock_workstation(windll=fake_dll),
        clock=time.perf_counter,
    )
    lock_events: list[LockResult] = []

    def _handle_limit(snapshot: TimeSnapshot) -> None:
        res = locker.enforce_time_limit(snapshot)
        assert res is not None
        lock_events.append(res)

    clock = _ManualClock(0.0)
    current_idle = 0.0
    tracker = TimeTracker(
        idle_threshold_sec=300.0,
        daily_limit_sec=600.0,
        idle_provider=lambda: current_idle,
        clock=clock,
        on_limit_reached=_handle_limit,
    )

    # Dùng 300s: chưa hết giờ -> enforce_time_limit trả về None
    clock.advance(300.0)
    snap_mid = tracker.tick()
    assert locker.enforce_time_limit(snap_mid) is None
    assert user32.lock_calls == 0

    # Rảnh 600s (>= 300s): tạm dừng đếm, không được khóa nhầm sớm
    clock.advance(600.0)
    current_idle = 350.0
    snap_idle = tracker.tick()
    assert snap_idle.is_limit_exceeded is False
    assert user32.lock_calls == 0

    # Dùng thêm 300s -> chạm hạn mức 600s -> kích hoạt khóa màn hình ngay
    clock.advance(300.0)
    current_idle = 0.0
    snap_limit = tracker.tick()
    assert snap_limit.is_limit_exceeded is True
    assert len(lock_events) == 1
    assert user32.lock_calls == 1
    assert lock_events[0].within_sla is True

    # Các chu kỳ tick sau khi đã hết giờ không gửi trùng lệnh khóa
    clock.advance(10.0)
    tracker.tick()
    assert len(lock_events) == 1

    # Phụ huynh thưởng thêm 120s -> hết trạng thái vượt giờ, chạy tiếp rồi khóa
    tracker.grant_extra_time(120.0)
    assert tracker.is_limit_exceeded is False
    clock.advance(120.0)
    snap_bonus_end = tracker.tick()
    assert snap_bonus_end.is_limit_exceeded is True
    assert len(lock_events) == 2
    assert user32.lock_calls == 2
