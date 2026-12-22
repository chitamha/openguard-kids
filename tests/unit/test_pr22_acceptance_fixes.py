"""
Kiểm thử hồi quy PR #22 (A1–A6, B1–B8 và mục 4).
"""

from __future__ import annotations

import contextlib
import ctypes
import os
import sqlite3
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from dnslib import DNSRecord
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy import event as sa_event
from sqlalchemy.orm import Session, sessionmaker

from agent.comm.enroll_client import EnrollClient
from agent.comm.heartbeat import (
    HeartbeatClient,
    PolicyIntegrityError,
    verify_policy_hmac_sha256,
)
from agent.core.clock_guard import ClockGuard
from agent.core.config import AgentConfig, AgentConfigManager
from agent.core.schedule_matrix import ScheduleMatrix
from agent.core.time_tracker import TimeTracker
from agent.core.warning import WarningManager
from agent.enforcers.app_blocker import AppBlocker, compute_file_sha256
from agent.ipc.pipe_client import (
    NamedPipeClient,
    UserSessionAgentBridge,
    confirmed_lock,
    interactive_desktop,
    session_not_confirmed_locked,
)
from agent.ipc.pipe_server import InMemoryPipeChannel
from agent.network.adapter_guard import AdapterGuard
from agent.network.dns_proxy import LocalDNSProxy
from agent.service import AgentServiceCoordinator, has_logged_in_console_user
from agent.storage.local_cache import LocalCache, to_second_level_domain
from agent.tray_app import TrayAppController, TrayVisibilityError
from server.app.api.v1.auth import login_rate_limiter
from server.app.core.cleanup_tasks import purge_expired_events
from server.app.db.base import Base, utc_now
from server.app.db.session import (
    ensure_events_and_policies_migration,
    get_db,
    set_sqlite_pragma,
)
from server.app.main import app
from server.app.models.audit_log import AuditLog
from server.app.models.domain_rule import DomainRule
from server.app.models.event import Event
from server.app.models.pending_command import (
    PendingCommand,
    acknowledge,
    enqueue,
)
from server.app.models.request import ChildRequest
from server.app.models.user import User
from server.app.schemas.domain import EMERGENCY_CATEGORY
from server.app.schemas.event import (
    F3_CANONICAL_EVENT_TYPES,
    normalize_second_level_domain,
)
from server.app.schemas.policy import AppRuleItem


@pytest.fixture
def pr22_env(
    tmp_path: Path,
) -> Iterator[tuple[TestClient, sessionmaker[Session]]]:
    """Khởi tạo môi trường FastAPI + SQLite WAL độc lập cho kiểm thử PR #22."""
    db_file = tmp_path / "pr22_acceptance.db"
    eng = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
    )
    sa_event.listen(eng, "connect", set_sqlite_pragma)
    Base.metadata.create_all(bind=eng)
    factory = sessionmaker(autocommit=False, autoflush=False, bind=eng)

    def _override_db() -> Iterator[Session]:
        with factory() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    login_rate_limiter.clear()
    try:
        with TestClient(app, base_url="https://testserver") as client:
            yield client, factory
    finally:
        login_rate_limiter.clear()
        app.dependency_overrides.pop(get_db, None)
        eng.dispose()


def _register_and_login(
    client: TestClient,
    email: str,
    password: str = "ParentStrong#2026",
) -> dict[str, str]:
    reg = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password, "full_name": "Parent"},
    )
    assert reg.status_code == 201
    return _login(client, email, password)


def _login(
    client: TestClient, email: str, password: str = "ParentStrong#2026"
) -> dict[str, str]:
    login = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert login.status_code == 200
    tok = login.json()["access_token"]
    client.cookies.clear()
    return {"Authorization": f"Bearer {tok}"}


def _pair_child_device(
    client: TestClient,
    parent_hdrs: dict[str, str],
    child_id: int,
    fp_char: str,
) -> tuple[str, dict[str, str], dict[str, Any]]:
    pin_res = client.post(
        "/api/v1/enroll/pin",
        json={"child_id": child_id, "device_name": f"PC-{fp_char}"},
        headers=parent_hdrs,
    )
    assert pin_res.status_code == 200
    pin = pin_res.json()["pin_code"]
    fp = fp_char * 64
    pair_res = client.post(
        "/api/v1/enroll/pair",
        json={
            "pin_code": pin,
            "device_fingerprint": fp,
            "hostname": f"PC-{fp_char}",
            "os_version": "Windows 11",
        },
    )
    assert pair_res.status_code == 200
    pdata = pair_res.json()
    hdrs = {
        "Authorization": f"Bearer {pdata['access_token']}",
        "X-Device-Fingerprint": fp,
    }
    return str(pdata["device_id"]), hdrs, pdata


def test_a1_b1_curfew_immediate_sticky_lock_and_short_quota_warnings(
    tmp_path: Path,
) -> None:
    """A1 & B1: Lịch cấm khóa ngay (<=5s), duy trì khóa; quota 3p chuẩn."""
    clock = {"now": 0.0}
    wm = WarningManager(clock=lambda: clock["now"])

    # B1: Quota ngắn 3 phút (180s) -> không phát cảnh báo 10 hay 5 phút
    assert wm.evaluate(180.0) == []
    assert wm.evaluate(120.0) == []
    ev_1m = wm.evaluate(60.0)
    assert [e.threshold_minutes for e in ev_1m] == [1]

    # Cộng thêm giờ vừa phải (lên 420s = 7p): mở lại mốc 5p, giữ chặn mốc 10p
    assert wm.evaluate(420.0) == []
    ev_5m = wm.evaluate(295.0)
    assert [e.threshold_minutes for e in ev_5m] == [5]

    # Bước nhảy thô qua nhiều ngưỡng chỉ phát ngưỡng sát nhất
    wm.reset()
    assert wm.evaluate(700.0) == []
    ev_jump = wm.evaluate(250.0)
    assert [e.threshold_minutes for e in ev_jump] == [5]

    # A1: Lịch cấm hoàn toàn + quota còn 900s -> lock_due ngay tại giây 0
    wm.reset()
    ev_curfew = wm.evaluate_policy(
        schedule=ScheduleMatrix.block_all(),
        quota_remaining_sec=900.0,
        now_dt=datetime(2026, 12, 20, 22, 0, 0),
    )
    assert len(ev_curfew) == 1
    assert ev_curfew[0].event_kind == "lock_due"
    assert wm.is_lock_due is True
    assert (
        wm.evaluate_policy(
            schedule=ScheduleMatrix.block_all(),
            quota_remaining_sec=900.0,
            now_dt=datetime(2026, 12, 20, 22, 0, 5),
        )
        == []
    )
    assert wm.is_lock_due is True

    # Khi sang khung giờ cho phép và quota còn 900s -> tự mở trạng thái cấm
    assert (
        wm.evaluate_policy(
            schedule=ScheduleMatrix.allow_all(),
            quota_remaining_sec=900.0,
            now_dt=datetime(2026, 12, 21, 8, 0, 0),
        )
        == []
    )
    assert wm.is_lock_due is False

    # Kiểm tra Coordinator khóa lại khi phiên mở lại mà không spam sự kiện
    mono = {"now": 10.0}
    wall = {"now": datetime(2026, 12, 20, 22, 0, 0, tzinfo=UTC).timestamp()}
    locks: list[int] = []
    lock_ok = {"ok": False}

    def _fallback_lock() -> bool:
        locks.append(1)
        return lock_ok["ok"]

    cache = LocalCache(tmp_path / "a1.db")
    cg = ClockGuard(
        cache=cache,
        monotonic_clock=lambda: mono["now"],
        wall_clock=lambda: wall["now"],
    )
    coord = AgentServiceCoordinator(
        data_dir=tmp_path / "a1_svc",
        cache=cache,
        clock_guard=cg,
        schedule=ScheduleMatrix.block_all(),
        fallback_lock_fn=_fallback_lock,
        acl_applier=lambda _d: None,
        manage_dns_proxy=False,
        manage_comm=False,
        tamper_relock_cooldown_sec=3.0,
        mono_clock=lambda: mono["now"],
    )
    coord.bootstrap()

    # Lần khóa đầu thất bại -> chưa ghi sự kiện, sau 2s thử lại thành công
    r1 = coord.run_once()
    assert r1["locked"] is False
    assert cache.count_pending_events() == 0

    lock_ok["ok"] = True
    mono["now"] += 2.1
    wall["now"] += 2.1
    r2 = coord.run_once()
    assert r2["locked"] is True

    # Duy trì khóa lại sau cooldown nhưng không ghi thêm screen_locked
    with contextlib.closing(sqlite3.connect(cache.db_path)) as conn:
        cnt_before = conn.execute(
            "SELECT COUNT(*) FROM event_queue WHERE event_type='screen_locked'"
        ).fetchone()[0]
    assert cnt_before == 1

    mono["now"] += 3.5
    wall["now"] += 3.5
    r3 = coord.run_once()
    assert r3["locked"] is True
    with contextlib.closing(sqlite3.connect(cache.db_path)) as conn:
        cnt_after = conn.execute(
            "SELECT COUNT(*) FROM event_queue WHERE event_type='screen_locked'"
        ).fetchone()[0]
    assert cnt_after == 1


def test_a2_session_lock_tray_loss_and_win32_desktop_helpers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A2: Không đếm giờ khi khóa máy, chưa có Tray hoặc mất kết nối Tray."""
    clock = {"now": 0.0}
    monkeypatch.setattr(
        "agent.ipc.pipe_client.foreground_executable", lambda: "study.exe"
    )
    locked_flag = {"locked": True}
    tt = TimeTracker(
        idle_provider=lambda: 0.0,
        session_locked_provider=lambda: locked_flag["locked"],
        clock=lambda: clock["now"],
    )
    for _ in range(600):
        clock["now"] += 1.0
        tt.tick()
    assert tt.active_seconds == 0.0

    locked_flag["locked"] = False
    tt.set_session_locked(True)
    clock["now"] += 10.0
    tt.tick()
    assert tt.active_seconds == 0.0
    tt.set_session_locked(False)
    clock["now"] += 15.0
    tt.tick()
    assert tt.active_seconds == pytest.approx(15.0)

    # Mô phỏng 1 giờ (3600s) trên Service: chưa có Tray -> mở khóa -> Win+L ->
    # mở lại -> idle > 300s -> mất Tray. Sai số = 0s (<= 30s/giờ).
    mono = {"now": 100.0}
    wall = {"now": 1_760_000_000.0}
    cache = LocalCache(tmp_path / "a2.db")
    cg = ClockGuard(
        cache=cache,
        monotonic_clock=lambda: mono["now"],
        wall_clock=lambda: wall["now"],
    )
    coord = AgentServiceCoordinator(
        data_dir=tmp_path / "a2_svc",
        cache=cache,
        clock_guard=cg,
        acl_applier=lambda _d: None,
        manage_dns_proxy=False,
        manage_comm=False,
        user_session_ttl_sec=10.0,
        mono_clock=lambda: mono["now"],
    )
    coord.bootstrap()

    client = NamedPipeClient(transport=InMemoryPipeChannel(coord.pipe_server))
    sim_idle = {"val": 0.0}
    sim_active = {"ok": True}
    bridge = UserSessionAgentBridge(
        client,
        idle_provider=lambda: sim_idle["val"],
        lock_fn=lambda: True,
        desktop_active=lambda: sim_active["ok"],
    )

    # Exercise real IPC state without thousands of unrelated SQL status reads.
    monkeypatch.setattr(coord.pipe_server, "_status_provider", dict)
    # 1) 300s đầu chưa có tín hiệu Tray -> 0s
    for _ in range(300):
        mono["now"] += 1.0
        wall["now"] += 1.0
        coord._time_tracker.tick()
    assert coord._time_tracker.active_seconds == 0.0

    # 2) 1200s hoạt động có Tray -> +1200s
    for _ in range(1200):
        sim_idle["val"] = 1.0
        bridge.poll_once()
        mono["now"] += 1.0
        wall["now"] += 1.0
        coord._time_tracker.tick()
    assert coord._time_tracker.active_seconds == pytest.approx(1200.0)

    # 3) 900s bấm Win+L (idle vừa về 0 nhưng desktop_active=False) -> +0s
    sim_active["ok"] = False
    sim_idle["val"] = 0.0
    for _ in range(900):
        bridge.poll_once()
        mono["now"] += 1.0
        wall["now"] += 1.0
        coord._time_tracker.tick()
    assert coord._time_tracker.active_seconds == pytest.approx(1200.0)

    # 4) 600s mở máy nhưng để không thao tác (1..600s, qua ngưỡng 300s) ->
    # +299s
    sim_active["ok"] = True
    for step in range(1, 601):
        sim_idle["val"] = float(step - 1)
        bridge.poll_once()
        mono["now"] += 1.0
        wall["now"] += 1.0
        coord._time_tracker.tick()
    assert coord._time_tracker.active_seconds == pytest.approx(1499.0)

    # 5) 600s Tray ngừng gửi mẫu (quá hạn TTL 10s) -> chỉ tối đa TTL ~10s
    sim_idle["val"] = 0.0
    bridge.poll_once()
    for _ in range(600):
        mono["now"] += 1.0
        wall["now"] += 1.0
        coord._time_tracker.tick()
    assert abs(coord._time_tracker.active_seconds - 1499.0) <= 15.0

    # Kiểm tra đầy đủ nhánh interactive_desktop & confirmed_lock
    monkeypatch.setattr(ctypes, "windll", None, raising=False)
    assert interactive_desktop(windll=None) is False

    class _BadWts:
        WTS_CURRENT_SERVER_HANDLE = 0
        WTS_CURRENT_SESSION = -1
        WTSConnectState = 8
        WTSActive = 0

        @staticmethod
        def WTSQuerySessionInformation(*_a: Any) -> int:
            return 4  # WTSDisconnected

    class _ErrWts(_BadWts):
        @staticmethod
        def WTSQuerySessionInformation(*_a: Any) -> int:
            raise OSError("WTS unavailable")

    class _OkWts(_BadWts):
        @staticmethod
        def WTSQuerySessionInformation(*_a: Any) -> int:
            return 0

    class _FakeUser32:
        def __init__(self, handle: int, desk_name: str, ok: bool = True):
            self._handle = handle
            self._desk_name = desk_name
            self._ok = ok
            self.closed = 0
            self.OpenInputDesktop = lambda *args: self._open(*args)

        def _open(self, *_a: Any) -> int:
            return self._handle

        def GetUserObjectInformationW(
            self, _desk: Any, _idx: int, buf: Any, _sz: int, _needed: Any
        ) -> int:
            buf.value = self._desk_name
            return 1 if self._ok else 0

        def CloseDesktop(self, _desk: Any) -> int:
            self.closed += 1
            return 1

    class _DllWrap:
        def __init__(self, user32: Any) -> None:
            self.user32 = user32

    assert (
        interactive_desktop(
            windll=_DllWrap(_FakeUser32(1, "Default")), wts_module=_BadWts
        )
        is False
    )
    assert (
        interactive_desktop(
            windll=_DllWrap(_FakeUser32(1, "Default")), wts_module=_ErrWts
        )
        is False
    )
    assert (
        interactive_desktop(
            windll=_DllWrap(_FakeUser32(0, "Default")), wts_module=_OkWts
        )
        is False
    )
    u_winlogon = _FakeUser32(99, "Winlogon")
    assert (
        interactive_desktop(windll=_DllWrap(u_winlogon), wts_module=_OkWts)
        is False
    )
    assert u_winlogon.closed == 1

    u_default = _FakeUser32(99, "Default")
    assert (
        interactive_desktop(windll=_DllWrap(u_default), wts_module=_OkWts)
        is True
    )
    assert u_default.closed == 1

    # Nhánh mặc định UserSessionAgentBridge khi dùng get_idle_seconds thật
    default_bridge = UserSessionAgentBridge(client)
    assert default_bridge._desktop_active is interactive_desktop

    assert confirmed_lock(active_fn=lambda: False) is True
    assert (
        confirmed_lock(active_fn=lambda: True, lock_fn=lambda: False) is False
    )
    states = iter([True, True, False])
    assert (
        confirmed_lock(
            active_fn=lambda: next(states),
            lock_fn=lambda: True,
            sleep_fn=lambda _s: None,
            polls=5,
        )
        is True
    )
    assert (
        confirmed_lock(
            active_fn=lambda: True,
            lock_fn=lambda: True,
            sleep_fn=lambda _s: None,
            polls=2,
        )
        is False
    )


def test_session_confirmation_requires_positive_windows_lock_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from unittest.mock import Mock

    wts = Mock()
    monkeypatch.setattr(ctypes, "windll", Mock(wtsapi32=wts), raising=False)
    wts.WTSQuerySessionInformationW.return_value = 0
    assert session_not_confirmed_locked()
    fields = (ctypes.c_uint32 * 5)(1, 0, 42, 0, 1)
    length = 4

    def query(
        server: int, sid: int, info: int, buf: Any, size: Any
    ) -> int:
        assert (server, sid, info) == (0, -1, 25)
        size._obj.value = length
        buf._obj.value = ctypes.addressof(fields)
        return 1

    wts.WTSQuerySessionInformationW.side_effect = query
    assert session_not_confirmed_locked(wts)
    length = ctypes.sizeof(fields)
    assert session_not_confirmed_locked(wts)
    fields[4] = 0xFFFFFFFF
    assert session_not_confirmed_locked(wts)
    fields[4] = 0
    assert not session_not_confirmed_locked(wts)
    assert wts.WTSFreeMemory.call_count == 4


def test_a3_lock_confirmation_failure_timeout_and_receipt(
    tmp_path: Path,
) -> None:
    """A3: Chỉ báo EXECUTED & ghi screen_locked khi khóa thực sự thành công."""
    cache = LocalCache(tmp_path / "a3.db")
    coord = AgentServiceCoordinator(
        data_dir=tmp_path / "a3_svc",
        cache=cache,
        fallback_lock_fn=lambda: False,
        acl_applier=lambda _d: None,
        manage_dns_proxy=False,
        manage_comm=False,
    )
    coord._ack_timeout = 0.08
    coord.bootstrap()

    # 1. Không có Tray và fallback trả False -> FAILED, 0 sự kiện screen_locked
    ack_fb = coord.handle_remote_command(
        {"action": "LOCK_NOW", "command_id": "cmd_fb_fail"}
    )
    assert ack_fb["status"] == "FAILED"
    assert cache.count_pending_events() == 0

    # 2. Có Tray nhưng Tray không phản hồi kịp -> timeout FAILED, 0 sự kiện
    client = NamedPipeClient(transport=InMemoryPipeChannel(coord.pipe_server))
    tray_lock_ok = {"ok": False}
    bridge = UserSessionAgentBridge(
        client,
        idle_provider=lambda: 1.0,
        lock_fn=lambda: tray_lock_ok["ok"],
        desktop_active=lambda: True,
    )
    bridge.poll_once()
    ack_timeout = coord.handle_remote_command(
        {"action": "LOCK_NOW", "command_id": "cmd_timeout"}
    )
    assert ack_timeout["status"] == "FAILED"

    # 3. Có Tray và Tray báo locked=False -> FAILED, 0 sự kiện screen_locked
    coord._ack_timeout = 2.5

    def _respond_async() -> None:
        for _ in range(400):
            if coord.pipe_server._user_commands:
                break
            threading.Event().wait(0.005)
        bridge.poll_once()
        bridge.poll_once()

    t_fail = threading.Thread(target=_respond_async)
    t_fail.start()
    ack_nack = coord.handle_remote_command(
        {"action": "LOCK_NOW", "command_id": "cmd_nack"}
    )
    t_fail.join()
    assert ack_nack["status"] == "FAILED"

    with contextlib.closing(sqlite3.connect(cache.db_path)) as conn:
        locked_cnt = conn.execute(
            "SELECT COUNT(*) FROM event_queue WHERE event_type='screen_locked'"
        ).fetchone()[0]
    assert locked_cnt == 0

    # 4. Tray xác nhận locked=True -> EXECUTED, ghi đúng 1 screen_locked +
    # receipt
    tray_lock_ok["ok"] = True
    t_ok = threading.Thread(target=_respond_async)
    t_ok.start()
    ack_ok = coord.handle_remote_command(
        {"action": "LOCK_NOW", "command_id": "cmd_ok_1"}
    )
    t_ok.join()
    assert ack_ok["status"] == "EXECUTED"

    # Gửi lặp lại cùng command_id -> idempotent EXECUTED không khóa lần hai
    ack_dup = coord.handle_remote_command(
        {"action": "LOCK_NOW", "command_id": "cmd_ok_1"}
    )
    assert ack_dup["status"] == "EXECUTED"

    # Gửi lặp LOCK_NOW có grace_period_sec cùng command_id -> SCHEDULED
    ack_sch1 = coord.handle_remote_command(
        {
            "action": "LOCK_NOW",
            "command_id": "cmd_sch_1",
            "params": {"grace_period_sec": 30},
        }
    )
    ack_sch2 = coord.handle_remote_command(
        {
            "action": "LOCK_NOW",
            "command_id": "cmd_sch_1",
            "params": {"grace_period_sec": 30},
        }
    )
    assert ack_sch1["status"] == "SCHEDULED"
    assert ack_sch2["status"] == "SCHEDULED"


def test_a4_durable_heartbeat_offline_purge_and_idempotent_grant(
    pr22_env: tuple[TestClient, sessionmaker[Session]],
    tmp_path: Path,
) -> None:
    """A4: Hàng đợi lệnh bền vững khi offline, xóa sạch không đẩy ngược."""
    client, factory = pr22_env
    p_hdrs = _register_and_login(client, "parent_a4@ogk.vn")
    c_res = client.post(
        "/api/v1/policy/children",
        json={"name": "Bé An", "age": 10},
        headers=p_hdrs,
    )
    child_id = int(c_res.json()["id"])
    dev_id, dev_hdrs, pdata = _pair_child_device(client, p_hdrs, child_id, "4")

    # Kiểm thử trực tiếp helper enqueue (SYNC_POLICY bỏ qua, trùng command_id,
    # ghi đè LOCK_NOW/UNLOCK cũ, và lệnh quá hạn)
    with factory() as db:
        enqueue(db, dev_id, "SYNC_POLICY", {"command_id": "ign"})
        enqueue(db, dev_id, "LOCK_NOW", {"command_id": "lk1"})
        enqueue(db, dev_id, "LOCK_NOW", {"command_id": "lk1"})
        enqueue(db, dev_id, "UNLOCK", {"command_id": "ulk1"})
        db.add(
            PendingCommand(
                device_id=dev_id,
                command_id="expired_cmd",
                action="LOCK_NOW",
                params={"command_id": "expired_cmd"},
                expires=utc_now() - timedelta(minutes=1),
            )
        )
        acknowledge(db, dev_id, [])
        acknowledge(db, dev_id, ["ulk1"])
        db.commit()

    # Phụ huynh gửi lệnh qua WS khi Agent đang offline -> queued=True
    raw_jwt = p_hdrs["Authorization"].split(" ", 1)[1]
    with client.websocket_connect(
        f"/ws/commands?client_type=dashboard&device_id={dev_id}",
        headers={"Authorization": f"Bearer {raw_jwt}"},
    ) as ws_dash:
        ws_dash.send_json(
            {
                "type": "COMMAND",
                "action": "UNLOCK",
                "device_id": dev_id,
                "params": {"command_id": "ws_off_unlock"},
            }
        )
        ws_reply = ws_dash.receive_json()
        assert ws_reply["data"]["queued"] is True

    # Trẻ gửi yêu cầu xin thêm giờ rồi thiết bị mất mạng
    req_res = client.post(
        "/api/v1/requests",
        json={
            "request_type": "more_time",
            "requested_minutes": 15,
            "reason": "Xin thêm giờ",
        },
        headers=dev_hdrs,
    )
    assert req_res.status_code == 201
    req_id = int(req_res.json()["id"])

    # Khi Agent offline: phụ huynh duyệt +15p VÀ bấm xóa dữ liệu con (/my-data)
    res_approve = client.post(
        f"/api/v1/requests/{req_id}/resolve",
        json={"decision": "approved", "granted_minutes": 15},
        headers=p_hdrs,
    )
    assert res_approve.status_code == 200
    assert (
        client.delete("/api/v1/events/my-data", headers=p_hdrs).status_code
        == 200
    )

    # Khi chưa xác nhận xóa cục bộ, cả /events/batch lẫn /requests bị chặn 409
    assert (
        client.post(
            "/api/v1/requests",
            json={
                "request_type": "more_time",
                "requested_minutes": 5,
                "reason": "Stale offline request",
            },
            headers=dev_hdrs,
        ).status_code
        == 409
    )

    # Chuẩn bị Agent cục bộ có sẵn 1 sự kiện cũ, 1 request cũ & quota 120s
    data_dir = tmp_path / "a4_agent"
    cfg_mgr = AgentConfigManager(
        data_dir / "config.json",
        protect_fn=lambda b: b,
        unprotect_fn=lambda b: b,
    )
    cfg_mgr.save(
        AgentConfig(
            server_url="https://testserver",
            device_id=dev_id,
            child_id=child_id,
            access_token=pdata["access_token"],
            refresh_token=pdata["refresh_token"],
            hmac_secret=pdata["hmac_secret"],
            verify_tls=False,
        )
    )
    cache = LocalCache(data_dir / "agent.db")

    def _http_get(url: str, **kw: Any) -> Any:
        path = url.replace("https://testserver", "")
        return client.get(path, headers=kw.get("headers"))

    def _http_post(url: str, **kw: Any) -> Any:
        path = url.replace("https://testserver", "")
        return client.post(
            path, json=kw.get("json"), headers=kw.get("headers")
        )

    hb = HeartbeatClient(
        cfg_mgr,
        cache,
        verify_tls=False,
        device_fingerprint="4" * 64,
        http_get=_http_get,
        http_post=_http_post,
    )
    coord = AgentServiceCoordinator(
        data_dir=data_dir,
        config_manager=cfg_mgr,
        cache=cache,
        heartbeat_client=hb,
        http_get=_http_get,
        http_post=_http_post,
        device_fingerprint="4" * 64,
        acl_applier=lambda _d: None,
        manage_dns_proxy=False,
        manage_comm=False,
    )
    coord.bootstrap()
    coord._time_tracker.restore_state(active_seconds=120.0)
    cache.enqueue_event("app_usage", "old_offline.exe", duration_sec=60)
    cache.enqueue_child_request(
        "more_time", "Old offline req", requested_minutes=10
    )

    # Nhánh lỗi HTTP ở HeartbeatClient.exchange & owner mismatch
    bad_hb = HeartbeatClient(
        cfg_mgr,
        cache,
        verify_tls=False,
        http_post=lambda *_a, **_kw: type("R", (), {"status_code": 503})(),
    )
    with pytest.raises(OSError, match="Heartbeat failed"):
        bad_hb.exchange(cfg_mgr.load(), 0, "inactive", [])

    mismatch_hb = HeartbeatClient(
        cfg_mgr,
        cache,
        verify_tls=False,
        http_post=lambda *_a, **_kw: type(
            "R",
            (),
            {
                "status_code": 200,
                "json": staticmethod(lambda: {"child_id": 999}),
            },
        )(),
    )
    with pytest.raises(PolicyIntegrityError, match="Heartbeat owner"):
        mismatch_hb.exchange(cfg_mgr.load(), 0, "inactive", [])

    # Nhánh PURGE_LOCAL_DATA scope lạ bị giữ lại không upload
    with factory() as db:
        bad_cmd = PendingCommand(
            device_id=dev_id,
            command_id="bad_purge_scope",
            action="PURGE_LOCAL_DATA",
            params={"command_id": "bad_purge_scope", "scope": "invalid_scope"},
            expires=None,
        )
        db.add(bad_cmd)
        db.commit()
    assert coord.sync_cloud_health() is True
    with factory() as db:
        db.query(PendingCommand).filter_by(
            command_id="bad_purge_scope"
        ).delete()
        db.commit()

    # Agent nối mạng trở lại -> xóa sạch hàng đợi cũ, giữ quota 120s, cộng
    # +15p đúng 1 lần!
    assert coord.sync_cloud_health() is True
    assert coord._time_tracker.active_seconds == pytest.approx(120.0)
    assert coord._time_tracker.bonus_seconds == pytest.approx(900.0)

    # Đồng bộ lần 2 không cộng trùng giờ và không tải lại old_offline.exe
    assert coord.sync_cloud_health() is True
    assert coord._time_tracker.bonus_seconds == pytest.approx(900.0)
    ev_after = client.get(
        f"/api/v1/events/children/{child_id}", headers=p_hdrs
    ).json()
    subjects = {e["subject"] for e in ev_after["events"]}
    assert "old_offline.exe" not in subjects

    # Mốc last_purged_at trên Server chặn mọi sự kiện đóng dấu thời gian cũ
    # hơn mốc xóa
    stale_ts = (utc_now() - timedelta(hours=2)).isoformat()
    stale_resp = client.post(
        "/api/v1/events/batch",
        json={
            "idempotency_key": "post-ack-stale-ts",
            "events": [
                {
                    "event_type": "app_usage",
                    "subject": "ancient.exe",
                    "duration_sec": 30,
                    "timestamp": stale_ts,
                }
            ],
        },
        headers=dev_hdrs,
    )
    assert stale_resp.status_code == 200
    assert stale_resp.json()["accepted_count"] == 0

    # WS ACK xóa lệnh chờ khỏi PendingCommand
    with factory() as db:
        enqueue(db, dev_id, "UNLOCK", {"command_id": "ws_ack_cmd"})
        db.commit()
    with client.websocket_connect(
        f"/ws/commands?client_type=agent&device_id={dev_id}",
        headers=dev_hdrs,
    ) as ws_agent:
        ws_agent.send_json(
            {
                "type": "ACK",
                "command_id": "ws_ack_cmd",
                "status": "EXECUTED",
                "execution_latency_ms": 5.0,
            }
        )
        ws_agent.send_json({"type": "PING"})
        assert ws_agent.receive_json()["type"] == "PONG"
    beat_check = client.post(
        "/api/v1/heartbeat",
        json={"status": "active", "quota_used_sec": 120, "policy_version": 1},
        headers=dev_hdrs,
    )
    assert beat_check.json()["pending_commands"] == []

    # A deleted profile has no device row for a future heartbeat. A signed
    # refresh from this enrollment must still deliver the deletion notice.
    cache.enqueue_event("app_start", "offline.exe")
    assert (
        client.delete(
            f"/api/v1/events/children/{child_id}?delete_profile=true",
            headers=p_hdrs,
        ).status_code
        == 200
    )
    coord._enroll_client = EnrollClient(cfg_mgr, http_post=_http_post)
    hb._refresh_token_fn = coord._refresh_tokens
    coord.sync_cloud_health()
    assert coord._profile_removed.is_set()
    coord._stop_auxiliary_services()
    assert not cfg_mgr.load().is_enrolled
    assert cache.count_pending_events() == 0
    assert cache.load_policy() is None


def test_a5_tray_visibility_failsafe_login_wait_and_dns_restore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A5: Chờ đăng nhập, dừng an toàn khi lỗi/thoát Tray & hoàn nguyên DNS."""

    class _NoConsoleWts:
        WTSUserName = 5

        @staticmethod
        def WTSGetActiveConsoleSessionId() -> int:
            return 0xFFFFFFFF

    class _EmptyUserWts:
        WTSUserName = 5

        @staticmethod
        def WTSGetActiveConsoleSessionId() -> int:
            return 1

        @staticmethod
        def WTSQuerySessionInformation(*_a: Any) -> str:
            return "   "

    class _ActiveUserWts:
        WTSUserName = 5

        @staticmethod
        def WTSGetActiveConsoleSessionId() -> int:
            return 1

        @staticmethod
        def WTSQuerySessionInformation(*_a: Any) -> str:
            return "be_an"

    class _ErrConsoleWts:
        @staticmethod
        def WTSGetActiveConsoleSessionId() -> int:
            raise OSError("no wts")

    assert has_logged_in_console_user(_NoConsoleWts) is False
    assert has_logged_in_console_user(_EmptyUserWts) is False
    assert has_logged_in_console_user(_ActiveUserWts) is True
    assert has_logged_in_console_user(_ErrConsoleWts) is False

    # Kiểm tra AdapterGuard.release_local_dns khôi phục cả IPv4 & IPv6
    class _FakeEnforcer:
        def __init__(self) -> None:
            self.v4 = ["127.0.0.1"]
            self.v6 = ["::1"]
            self.flushed = 0

        def list_active_adapters(self) -> list[str]:
            return ["Wi-Fi"]

        def get_adapter_dns_servers(self, _n: str) -> list[str]:
            return list(self.v4)

        def get_adapter_dns_v6_servers(self, _n: str) -> list[str]:
            return list(self.v6)

        def reset_adapter_dns(self, _n: str) -> Any:
            self.v4 = []

        def reset_adapter_dns_v6(self, _n: str) -> Any:
            self.v6 = []

        def flush_dns_cache(self) -> Any:
            self.flushed += 1

    enf = _FakeEnforcer()
    guard = AdapterGuard(
        enforcer=enf,  # type: ignore[arg-type]
        monitor_ipv6=True,
    )
    guard.release_local_dns()
    assert enf.v4 == [] and enf.v6 == [] and enf.flushed == 1

    # 1. Pre-login (chưa ai đăng nhập) -> sau đó đăng nhập nhưng Tray quá hạn
    # -> dừng = 0
    login_states = iter([False, True])
    coord_timeout = AgentServiceCoordinator(
        data_dir=tmp_path / "a5_to",
        require_tray=True,
        tray_startup_timeout_sec=0.05,
        console_user_checker=lambda: next(login_states, True),
        acl_applier=lambda _d: None,
        manage_dns_proxy=False,
        manage_comm=False,
    )
    assert coord_timeout.run_loop(interval_sec=0.01) == 0

    # 2. Lỗi tạo icon (TrayVisibilityError) báo visible=False -> dừng ngay = 0
    enf2 = _FakeEnforcer()
    guard2 = AdapterGuard(
        enforcer=enf2,  # type: ignore[arg-type]
        monitor_ipv6=True,
    )
    coord_fail = AgentServiceCoordinator(
        data_dir=tmp_path / "a5_fail",
        adapter_guard=guard2,
        require_tray=True,
        tray_startup_timeout_sec=2.0,
        console_user_checker=lambda: True,
        acl_applier=lambda _d: None,
        manage_dns_proxy=False,
        manage_comm=False,
    )
    p_client = NamedPipeClient(
        transport=InMemoryPipeChannel(coord_fail.pipe_server)
    )

    class _BrokenTrayIcon:
        def run(self, **_kw: Any) -> None:
            raise TrayVisibilityError("Icon shell unavailable")

    t_ctrl = TrayAppController(
        pipe_client=p_client,
        tray_icon=_BrokenTrayIcon(),  # type: ignore[arg-type]
    )
    assert t_ctrl.run() == 1
    assert coord_fail.run_loop(interval_sec=0.01) == 0
    coord_fail._stop_auxiliary_services()
    assert enf2.v4 == [] and enf2.v6 == []

    # Nhánh lỗi ống dẫn khi Tray báo lỗi hiển thị không làm văng ngoại lệ
    broken_pipe_client = NamedPipeClient(
        transport=lambda _b: (_ for _ in ()).throw(OSError("pipe closed"))
    )
    t_ctrl_offline = TrayAppController(
        pipe_client=broken_pipe_client,
        tray_icon=_BrokenTrayIcon(),  # type: ignore[arg-type]
    )
    assert t_ctrl_offline.run() == 1

    # Nhánh _visible đã set cùng lúc _tray_failed set
    coord_race = AgentServiceCoordinator(
        data_dir=tmp_path / "a5_race",
        require_tray=True,
        acl_applier=lambda _d: None,
        manage_dns_proxy=False,
        manage_comm=False,
    )
    coord_race._visible.set()
    coord_race._tray_failed.set()
    assert coord_race.run_loop(interval_sec=0.01) == 0

    # 3. Tray hiển thị thành công, chạy 1 chu kỳ rồi Tray thoát / báo hỏng
    mono = {"now": 10.0}
    enf3 = _FakeEnforcer()
    guard3 = AdapterGuard(
        enforcer=enf3,  # type: ignore[arg-type]
        monitor_ipv6=True,
    )
    coord_run = AgentServiceCoordinator(
        data_dir=tmp_path / "a5_run",
        adapter_guard=guard3,
        require_tray=True,
        user_session_ttl_sec=5.0,
        console_user_checker=lambda: True,
        acl_applier=lambda _d: None,
        manage_dns_proxy=False,
        manage_comm=False,
        mono_clock=lambda: mono["now"],
    )
    c_run = NamedPipeClient(
        transport=InMemoryPipeChannel(coord_run.pipe_server)
    )
    vis_state: dict[str, bool | None] = {"v": True}
    b_run = UserSessionAgentBridge(
        c_run,
        idle_provider=lambda: 0.0,
        lock_fn=lambda: True,
        visibility=lambda: vis_state["v"],
        desktop_active=lambda: True,
    )
    b_run.poll_once()

    # Advance the mock clock only after the first complete cycle.
    original_cycle = coord_run.run_once

    def expire_after_cycle() -> None:
        original_cycle()
        mono["now"] += 20.0

    monkeypatch.setattr(coord_run, "run_once", expire_after_cycle)
    monkeypatch.setattr(coord_run.pipe_server, "start", lambda: None)
    monkeypatch.setattr(coord_run, "_sync_background", lambda: None)
    coord_run._start_auxiliary_services()
    try:
        cycles = coord_run.run_loop(interval_sec=0.02, max_cycles=10)
    finally:
        coord_run._stop_auxiliary_services()
    assert 1 <= cycles < 10
    assert enf3.v4 == []

    # Nhánh _tray_failed kích hoạt ngay giữa vòng lặp đang chạy
    coord_mid_fail = AgentServiceCoordinator(
        data_dir=tmp_path / "a5_mid",
        require_tray=True,
        console_user_checker=lambda: False,
        acl_applier=lambda _d: None,
        manage_dns_proxy=False,
        manage_comm=False,
    )
    c_mid = NamedPipeClient(
        transport=InMemoryPipeChannel(coord_mid_fail.pipe_server)
    )
    c_mid.sync_user_state(0.0, visible=True, interactive=True)
    c_mid.sync_user_state(0.0, visible=False, interactive=False)
    coord_mid_fail._tray_failed.clear()
    monkeypatch.setattr(coord_mid_fail, "_sync_background", lambda: None)
    monkeypatch.setattr(
        coord_mid_fail, "run_once", coord_mid_fail._tray_failed.set
    )
    assert coord_mid_fail.run_loop(interval_sec=0.02, max_cycles=10) < 10


def test_a6_p05_re_enrollment_isolation_and_live_hot_reload(
    pr22_env: tuple[TestClient, sessionmaker[Session]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A6 & P0-5: Ghép đôi khi Service đang chạy + đổi trẻ A(v5) -> B(v1)."""
    client, _factory = pr22_env
    p_hdrs = _register_and_login(client, "parent_a6@ogk.vn")

    ca = client.post(
        "/api/v1/policy/children",
        json={"name": "Trẻ A", "age": 10},
        headers=p_hdrs,
    ).json()["id"]
    cb = client.post(
        "/api/v1/policy/children",
        json={"name": "Trẻ B", "age": 8},
        headers=p_hdrs,
    ).json()["id"]

    # Tăng phiên bản chính sách Trẻ A lên v5, Trẻ B giữ nguyên v1
    # (daily_limit=90p)
    for lim in (110, 105, 100, 95):
        assert (
            client.put(
                f"/api/v1/policy/{ca}",
                json={"daily_limit_minutes": lim},
                headers=p_hdrs,
            ).status_code
            == 200
        )

    def _http_get(url: str, **kw: Any) -> Any:
        return client.get(
            url.replace("https://testserver", ""), headers=kw.get("headers")
        )

    def _http_post(url: str, **kw: Any) -> Any:
        return client.post(
            url.replace("https://testserver", ""),
            json=kw.get("json"),
            headers=kw.get("headers"),
        )

    data_dir = tmp_path / "a6_agent"
    cfg_mgr = AgentConfigManager(
        data_dir / "config.json",
        protect_fn=lambda b: b,
        unprotect_fn=lambda b: b,
        env={"OGK_SERVER_URL": "https://testserver"},
    )
    cache = LocalCache(data_dir / "agent.db")
    hb = HeartbeatClient(
        cfg_mgr,
        cache,
        verify_tls=False,
        device_fingerprint="6" * 64,
        http_get=_http_get,
        http_post=_http_post,
    )

    class _StubWs:
        def __init__(self) -> None:
            self.started = 0
            self.stopped = 0

        def start(self) -> None:
            self.started += 1

        def stop(self, **_kw: Any) -> None:
            self.stopped += 1

    stub_ws = _StubWs()
    coord = AgentServiceCoordinator(
        data_dir=data_dir,
        config_manager=cfg_mgr,
        cache=cache,
        heartbeat_client=hb,
        ws_client=stub_ws,  # type: ignore[arg-type]
        http_get=_http_get,
        http_post=_http_post,
        device_fingerprint="6" * 64,
        acl_applier=lambda _d: None,
        manage_dns_proxy=False,
        manage_comm=True,
    )
    monkeypatch.setattr(coord, "_get_ws_client", lambda: stub_ws)
    # P0-5: Khởi động Service TRƯỚC KHI ghép đôi (chưa có config.json)
    coord.bootstrap()
    assert coord.config is not None and not coord.config.is_enrolled
    assert stub_ws.started == 0

    # Ghép đôi vào Trẻ A (v5) trong khi Service đang chạy
    pin_a = client.post(
        "/api/v1/enroll/pin",
        json={"child_id": ca, "device_name": "Shared-PC"},
        headers=p_hdrs,
    ).json()["pin_code"]
    enroll_cli = EnrollClient(
        cfg_mgr,
        verify_tls=False,
        fingerprint_fn=lambda: "6" * 64,
        http_post=_http_post,
    )
    enroll_cli.pair(pin_a, server_url="https://testserver")

    # Service tự hot-reload config.json, bật WS và tải Policy v5 của Trẻ A
    assert coord.sync_cloud_health() is True
    assert stub_ws.started == 1
    assert cache.get_policy_version() == 5
    assert "testserver" in coord.dns_proxy.server_exempt_domains

    # Tích lũy 300s quota và để lại sự kiện chưa gửi của Trẻ A trong agent.db
    coord._time_tracker.restore_state(active_seconds=300.0)
    coord.flush_state()
    cache.enqueue_event("app_usage", "child_a_secret.exe", duration_sec=180)
    assert cache.count_pending_events() >= 1

    # Kiểm tra nhánh từ chối Policy owner mismatch trong
    # HeartbeatClient.sync_policy
    bad_cfg = AgentConfig(
        server_url="https://testserver",
        device_id=coord.config.device_id,
        child_id=9999,
        access_token=coord.config.access_token,
        hmac_secret=coord.config.hmac_secret,
        verify_tls=False,
    )
    with pytest.raises(PolicyIntegrityError, match="Policy owner"):
        hb.sync_policy(bad_cfg, force=True)

    # Kiểm tra nhánh đổi child_id trực tiếp trong sync_policy
    cfg_a = cfg_mgr.load()
    pin_b = client.post(
        "/api/v1/enroll/pin",
        json={"child_id": cb, "device_name": "Shared-PC-B"},
        headers=p_hdrs,
    ).json()["pin_code"]
    assert (
        client.delete(
            f"/api/v1/enroll/devices/{coord.config.device_id}", headers=p_hdrs
        ).status_code
        == 200
    )
    res_b = enroll_cli.pair(pin_b, server_url="https://testserver")
    assert res_b.child_id == cb
    cfg_b = cfg_mgr.load()
    assert hb.flush_events(cfg_b).stopped_on_error
    assert coord.flush_child_requests(cfg_b).stopped_on_error
    # A stale policy response cannot replace B's configuration.
    with monkeypatch.context() as patch:
        old_resp = type(
            "Reply",
            (),
            {
                "status_code": 200,
                "json": staticmethod(
                    lambda: {"child_id": ca, "policy_version": 7}
                ),
            },
        )()
        patch.setattr(
            hb, "_request_with_refresh", lambda *_args: (old_resp, cfg_a)
        )
        with pytest.raises(PolicyIntegrityError, match="Device changed"):
            hb.sync_policy(cfg_a, force=True)

    # Nhánh sync_policy trực tiếp khi cache vẫn đang giữ child_id của Trẻ A
    # (v5)
    # mà Trẻ B mới ở phiên bản v1 (< v5)!
    pol_b = hb.sync_policy(cfg_mgr.load(), force=False)
    assert pol_b is not None
    assert pol_b["child_id"] == cb
    assert pol_b["policy_version"] == 1

    # Equal versions must not hide a profile change either.
    cache.save_policy({"child_id": ca, "policy_version": 1})
    cache.enqueue_event("app_usage", "from_a.exe", duration_sec=5)
    equal = hb.sync_policy(cfg_b)
    assert equal and equal["child_id"] == cb and equal["policy_version"] == 1
    assert cache.count_pending_events() == 0

    # Nạp lại tình huống cache đã bị xóa bởi tiến trình khác trước khi Service
    # reload
    assert coord.sync_cloud_health() is True
    assert coord._time_tracker.active_seconds == 0.0

    cache.enqueue_child_request("more_time", "study", requested_minutes=5)
    monkeypatch.setattr(coord, "_refresh_tokens", lambda: cfg_a)
    monkeypatch.setattr(
        coord,
        "_post_child_request_http",
        lambda *_args: type("Unauthorized", (), {"status_code": 401})(),
    )
    assert coord.flush_child_requests(cfg_b).stopped_on_error

    # Trẻ B tuyệt đối không nhận bất kỳ sự kiện nào của Trẻ A!
    ev_b = client.get(f"/api/v1/events/children/{cb}", headers=p_hdrs).json()
    assert all(e["subject"] != "child_a_secret.exe" for e in ev_b["events"])


def test_b2_network_error_in_background_never_blocks_curfew_enforcement(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """B2: Lỗi hoặc nghẽn đồng bộ mạng ở luồng nền không chặn khóa lịch."""
    locks: list[str] = []

    def lock() -> bool:
        locks.append("locked")
        return True

    coord = AgentServiceCoordinator(
        data_dir=tmp_path / "b2_svc",
        schedule=ScheduleMatrix.block_all(),
        fallback_lock_fn=lock,
        acl_applier=lambda _d: None,
        manage_dns_proxy=False,
        manage_comm=False,
    )
    sync_calls = {"n": 0}

    def _exploding_sync() -> bool:
        sync_calls["n"] += 1
        raise OSError("Simulated uncaught network failure")

    monkeypatch.setattr(coord, "sync_cloud_health", _exploding_sync)
    cycles = coord.run_loop(
        interval_sec=0.01, health_interval_sec=0.01, max_cycles=3
    )
    assert cycles == 3
    assert len(locks) >= 1
    assert sync_calls["n"] >= 1


def test_b3_per_minute_merge_interleaved_dns_and_server_pagination(
    pr22_env: tuple[TestClient, sessionmaker[Session]],
    tmp_path: Path,
) -> None:
    """B3: 600s app xen kẽ 1.200 DNS gộp đúng 10 bản ghi app & phân trang."""
    cache = LocalCache(tmp_path / "b3.db")
    base_dt = datetime(2026, 12, 20, 10, 0, 0, tzinfo=UTC)
    # Keep the WAL open across sequential writes, as on a running agent.
    with contextlib.closing(sqlite3.connect(cache.db_path)) as keep_open:
        keep_open.execute("SELECT 1 FROM event_queue").fetchall()
        for sec in range(600):
            ts = (
                (base_dt + timedelta(seconds=sec))
                .isoformat()
                .replace("+00:00", "Z")
            )
            cache.enqueue_event(
                "app_usage",
                "code.exe",
                duration_sec=1,
                timestamp=ts,
                merge_usage=True,
            )
            cache.enqueue_domain_queries(
                ["sub1.khanacademy.org", "sub2.wikipedia.org"], ts
            )

    with contextlib.closing(sqlite3.connect(cache.db_path)) as conn:
        app_rows = conn.execute(
            "SELECT COUNT(*), SUM(duration_sec) FROM event_queue "
            "WHERE event_type='app_usage'"
        ).fetchone()
        dns_rows = conn.execute(
            "SELECT COUNT(*) FROM event_queue WHERE event_type='domain_query'"
        ).fetchone()
    assert app_rows == (10, 600)
    assert dns_rows == (1200,)

    # Đẩy toàn bộ lên Server rồi kiểm tra lọc ngày & phân trang (offset/limit)
    client, _factory = pr22_env
    p_hdrs = _register_and_login(client, "parent_b3@ogk.vn")
    cid = client.post(
        "/api/v1/policy/children",
        json={"name": "Bé Bình", "age": 11},
        headers=p_hdrs,
    ).json()["id"]
    _dev_id, dev_hdrs, _pdata = _pair_child_device(client, p_hdrs, cid, "3")

    while True:
        batch = cache.peek_pending_batch(limit=500)
        if batch is None:
            break
        b_key, evs = batch
        r = client.post(
            "/api/v1/events/batch",
            json={"idempotency_key": b_key, "events": evs},
            headers=dev_hdrs,
        )
        assert r.status_code == 200
        cache.ack_batch(b_key)

    p1 = client.get(
        f"/api/v1/events/children/{cid}?start_date=2026-12-20"
        "&end_date=2026-12-20&limit=500&offset=0&activity_only=true",
        headers=p_hdrs,
    ).json()
    p2 = client.get(
        f"/api/v1/events/children/{cid}?start_date=2026-12-20"
        "&end_date=2026-12-20&limit=500&offset=500&activity_only=true",
        headers=p_hdrs,
    ).json()
    p3 = client.get(
        f"/api/v1/events/children/{cid}?start_date=2026-12-20"
        "&end_date=2026-12-20&limit=500&offset=1000&activity_only=true",
        headers=p_hdrs,
    ).json()
    assert p1["total_events"] == 1210
    assert p1["total_active_seconds"] == 600
    combined = p1["events"] + p2["events"] + p3["events"]
    assert len(combined) == 1210
    app_sec_sum = sum(
        e["duration_sec"] for e in combined if e["event_type"] == "app_usage"
    )
    assert app_sec_sum == 600


def test_b4_p213_app_modes_rename_hmac_and_unblock_approval(
    pr22_env: tuple[TestClient, sessionmaker[Session]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """B4 & P2-13: Chế độ blocklist/allowlist, đổi tên exe & duyệt mở app."""
    with pytest.raises(ValueError, match="mode"):
        AppBlocker(mode="invalid")
    with pytest.raises(ValueError, match="app_control_mode"):
        AppBlocker().configure_policy(mode="invalid")
    with pytest.raises(ValueError, match="Tên ứng dụng"):
        AppRuleItem(name="C:\\bad\\app.exe")
    with pytest.raises(ValueError, match="AppRuleItem"):
        AppRuleItem(name="", sha256="   ")

    sys_dir = tmp_path / "Windows"
    sys_dir.mkdir()
    sys_exe = sys_dir / "svchost.exe"
    sys_exe.write_bytes(b"SYSTEM-BIN")

    scratch_exe = tmp_path / "scratch.exe"
    scratch_exe.write_bytes(b"GENUINE-SCRATCH-EDU")
    scratch_sha = compute_file_sha256(scratch_exe)

    game_renamed = tmp_path / "game_as_notepad.exe"
    game_renamed.write_bytes(b"SECRET-GAME-BINARY")
    game_sha = compute_file_sha256(game_renamed)

    fake_scratch = tmp_path / "sub" / "scratch.exe"
    fake_scratch.parent.mkdir()
    fake_scratch.write_bytes(b"FAKE-GAME-PRETENDING-SCRATCH")

    unlisted_exe = tmp_path / "random_tool.exe"
    unlisted_exe.write_bytes(b"RANDOM-TOOL")
    ghost_exe = tmp_path / "missing_file.exe"

    # Synthetic PIDs must not collide with the test runner on Linux.
    pid_base = os.getpid()

    class _P:
        def __init__(self, pid: int, name: str, exe: Path) -> None:
            self.pid = pid_base + pid
            self.info = {"pid": self.pid, "name": name, "exe": str(exe)}
            self.killed = False

        def kill(self) -> None:
            self.killed = True

    # 1. Blocklist: bắt bằng hash (kể cả đổi tên), bắt bằng tên, miễn hash
    # allow
    procs_blk = [
        _P(101, "notepad.exe", game_renamed),
        _P(102, "random_tool.exe", unlisted_exe),
        _P(103, "scratch.exe", scratch_exe),
        _P(104, "missing_file.exe", ghost_exe),
    ]
    monkeypatch.setattr(
        "agent.enforcers.app_blocker.psutil.process_iter",
        lambda _a: procs_blk,
    )
    blocker = AppBlocker(system_roots=[sys_dir])
    assert blocker.mode == "blocklist"
    assert blocker.scan_once() == []
    blocker.configure_policy(
        mode="blocklist",
        blocked_hashes=[game_sha],
        app_rules=[
            {"name": "random_tool.exe", "sha256": None, "mode": "block"},
            {"name": "missing_file.exe", "sha256": None, "mode": "block"},
            {"name": "", "sha256": scratch_sha, "mode": "allow"},
        ],
    )
    v_blk = blocker.scan_once()
    assert {v.pid - pid_base for v in v_blk} == {101, 102}

    # 2. Allowlist: chỉ cho phép system_roots + đúng cặp (scratch.exe +
    # scratch_sha)
    # Tệp fake_scratch trùng tên scratch.exe nhưng khác SHA-256 -> BỊ CHẶN!
    procs_allow = [
        _P(201, "svchost.exe", sys_exe),
        _P(202, "scratch.exe", scratch_exe),
        _P(203, "scratch.exe", fake_scratch),
        _P(204, "random_tool.exe", unlisted_exe),
        _P(205, "missing_file.exe", ghost_exe),
    ]
    monkeypatch.setattr(
        "agent.enforcers.app_blocker.psutil.process_iter",
        lambda _a: procs_allow,
    )
    blocker.configure_policy(
        mode="allowlist",
        app_rules=[
            {"name": "scratch.exe", "sha256": scratch_sha, "mode": "allow"},
            {"name": "allowed_by_name.exe", "sha256": None, "mode": "allow"},
        ],
    )
    v_allow = blocker.scan_once()
    assert {v.pid - pid_base for v in v_allow} == {203, 204}

    # 3. Server Policy ký HMAC cho allowlist/app_rules & duyệt NT3 unblock app
    # + .com + NT6
    client, factory = pr22_env
    p_hdrs = _register_and_login(client, "parent_b4@ogk.vn")
    cid = client.post(
        "/api/v1/policy/children",
        json={"name": "Bé Chi", "age": 9},
        headers=p_hdrs,
    ).json()["id"]
    _dev_id, dev_hdrs, pdata = _pair_child_device(client, p_hdrs, cid, "7")

    put_pol = client.put(
        f"/api/v1/policy/{cid}",
        json={
            "app_control_mode": "blocklist",
            "blocked_app_hashes": [game_sha, scratch_sha],
            "app_rules": [
                {
                    "name": "scratch.exe",
                    "sha256": scratch_sha,
                    "mode": "block",
                },
                {"name": "other.exe", "sha256": None, "mode": "block"},
            ],
        },
        headers=p_hdrs,
    )
    assert put_pol.status_code == 200
    pol_wire = client.get("/api/v1/policy/current", headers=dev_hdrs).json()
    assert verify_policy_hmac_sha256(pol_wire, pdata["hmac_secret"]) is True
    tampered = {**pol_wire, "app_control_mode": "allowlist"}
    assert verify_policy_hmac_sha256(tampered, pdata["hmac_secret"]) is False

    # Lưu & tải LocalCache bảo toàn app_control_mode và app_rules
    lc = LocalCache(tmp_path / "b4_cache.db")
    with pytest.raises(ValueError, match="app_control_mode"):
        lc.save_policy({**pol_wire, "app_control_mode": "broken"})
    lc.save_policy(pol_wire)
    loaded_pol = lc.load_policy()
    assert loaded_pol is not None
    assert len(loaded_pol["app_rules"]) == 2
    assert lc.get_policy_id() == pol_wire["id"]
    added = client.post(
        f"/api/v1/domains?child_id={cid}",
        json={
            "domain": "example-test.edu.vn",
            "category": "social_media",
            "is_blocked": True,
            "is_whitelist": False,
        },
        headers=p_hdrs,
    )
    assert added.status_code == 201
    bumped = client.get("/api/v1/policy/current", headers=dev_hdrs).json()
    assert bumped["policy_version"] > pol_wire["policy_version"]
    assert bumped["app_rules"] == pol_wire["app_rules"]
    assert bumped["blocked_app_hashes"] == pol_wire["blocked_app_hashes"]
    assert verify_policy_hmac_sha256(bumped, pdata["hmac_secret"])

    # Duyệt mở chặn: (a) app có trong app_rules, (b) app mới theo tên,
    # (c) mã SHA-256 trực tiếp (đã có & chưa có), (d) miền .com và miền NT6
    for target in (
        "scratch.exe",
        "new_study_app.exe",
        game_sha,
        "f" * 64,
        "youtube.com",
        "111.vn",
    ):
        rq = client.post(
            "/api/v1/requests",
            json={
                "request_type": "unblock",
                "target_subject": target,
                "reason": "Cần dùng học tập",
            },
            headers=dev_hdrs,
        )
        assert rq.status_code == 201
        rs = client.post(
            f"/api/v1/requests/{rq.json()['id']}/resolve",
            json={"decision": "approved"},
            headers=p_hdrs,
        )
        assert rs.status_code == 200

    # Duyệt mở thêm 1 mã SHA-256 đang nằm sẵn trong app_rules
    approved = client.get("/api/v1/policy/current", headers=dev_hdrs).json()
    assert verify_policy_hmac_sha256(approved, pdata["hmac_secret"])
    assert scratch_sha not in approved["blocked_app_hashes"]
    assert game_sha not in approved["blocked_app_hashes"]
    assert "youtube.com" not in approved["blocked_domains"]
    assert any(
        rule["name"] == "scratch.exe" and rule["mode"] == "allow"
        and rule["sha256"] == scratch_sha
        for rule in approved["app_rules"]
    )
    blocker.configure_policy(
        mode=approved["app_control_mode"],
        blocked_hashes=approved["blocked_app_hashes"],
        app_rules=approved["app_rules"],
    )
    monkeypatch.setattr(
        "agent.enforcers.app_blocker.psutil.process_iter",
        lambda _a: [_P(301, "scratch.exe", scratch_exe)],
    )
    assert blocker.scan_once() == []

    put_sha_rule = client.put(
        f"/api/v1/policy/{cid}",
        json={
            "blocked_app_hashes": ["e" * 64],
            "app_rules": [
                {"name": "e.exe", "sha256": "e" * 64, "mode": "block"}
            ],
        },
        headers=p_hdrs,
    )
    assert put_sha_rule.status_code == 200
    rq_sha = client.post(
        "/api/v1/requests",
        json={
            "request_type": "unblock",
            "target_subject": "e" * 64,
            "reason": "Mở theo hash",
        },
        headers=dev_hdrs,
    ).json()["id"]
    assert (
        client.post(
            f"/api/v1/requests/{rq_sha}/resolve",
            json={"decision": "approved"},
            headers=p_hdrs,
        ).status_code
        == 200
    )

    final_pol = client.get(f"/api/v1/policy/{cid}", headers=p_hdrs).json()
    assert scratch_sha not in final_pol["blocked_app_hashes"]
    assert game_sha not in final_pol["blocked_app_hashes"]
    assert "e" * 64 not in final_pol["blocked_app_hashes"]
    with factory() as db:
        nt6_rule = (
            db.query(DomainRule)
            .filter_by(child_id=cid, domain="111.vn")
            .first()
        )
        assert nt6_rule is not None
        assert nt6_rule.category == EMERGENCY_CATEGORY
        yt_rule = (
            db.query(DomainRule)
            .filter_by(child_id=cid, domain="youtube.com")
            .first()
        )
        assert yt_rule is not None and yt_rule.is_blocked is False


def test_b5_b8_and_section4_schema_nt4_tz_idor_child_account_retention(
    pr22_env: tuple[TestClient, sessionmaker[Session]],
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """B5-B8 & Mục 4: SLD, policy_id, 9 loại F3, NT4, múi giờ, IDOR, token."""
    # B8: Kiểm tra server/requirements.txt yêu cầu uvicorn>=0.47.0
    req_txt = (
        Path(__file__).resolve().parents[2] / "server" / "requirements.txt"
    ).read_text(encoding="utf-8")
    assert "uvicorn[standard]>=0.47.0" in req_txt

    # P3-23: base.html không còn nạp Google Fonts bên ngoài
    base_html = (
        Path(__file__).resolve().parents[2]
        / "dashboard"
        / "templates"
        / "layouts"
        / "base.html"
    ).read_text(encoding="utf-8")
    assert "fonts.googleapis.com" not in base_html

    # B5: SLD chuẩn hóa cho cả TLD đơn và TLD kép (.edu.vn, *.sub.domain)
    assert to_second_level_domain("*.vi.khanacademy.org.") == "khanacademy.org"
    assert to_second_level_domain("portal.hcmus.edu.vn") == "hcmus.edu.vn"
    assert normalize_second_level_domain("*.sub.vio.edu.vn.") == "vio.edu.vn"

    # Migration cho CSDL SQLite cũ (cả LocalCache và Server SQLAlchemy)
    old_agent_db = tmp_path / "legacy_agent.db"
    with contextlib.closing(sqlite3.connect(old_agent_db)) as conn, conn:
        conn.execute(
            "CREATE TABLE cached_policy ("
            "id INTEGER PRIMARY KEY, policy_version INTEGER NOT NULL, "
            "daily_limit_minutes INTEGER NOT NULL, "
            "weekend_limit_minutes INTEGER NOT NULL, "
            "schedule_matrix TEXT NOT NULL, blocked_app_hashes TEXT NOT NULL, "
            "blocked_domains TEXT NOT NULL, whitelist_domains TEXT NOT NULL, "
            "safesearch_enforced INTEGER NOT NULL, "
            "hmac_signature TEXT NOT NULL, updated_at TEXT NOT NULL)"
        )
        conn.execute(
            "CREATE TABLE event_queue ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL, "
            "subject TEXT NOT NULL, duration_sec INTEGER NOT NULL DEFAULT 0, "
            "timestamp TEXT NOT NULL, sha256 TEXT, batch_key TEXT, "
            "created_at TEXT NOT NULL)"
        )
    upgraded_cache = LocalCache(old_agent_db)
    assert upgraded_cache.get_policy_id() is None

    old_srv_db = tmp_path / "legacy_srv.db"
    old_eng = create_engine(f"sqlite:///{old_srv_db}")
    with old_eng.begin() as sql_conn:
        sql_conn.execute(
            text(
                "CREATE TABLE events (id INTEGER PRIMARY KEY, "
                "device_id TEXT, child_id INTEGER, event_type TEXT, "
                "subject TEXT, duration_sec INTEGER, timestamp DATETIME)"
            )
        )
        sql_conn.execute(
            text(
                "CREATE TABLE policies (id INTEGER PRIMARY KEY, "
                "child_id INTEGER, version INTEGER)"
            )
        )
        sql_conn.execute(
            text(
                "CREATE TABLE children (id INTEGER PRIMARY KEY, "
                "parent_id INTEGER, name TEXT, age INTEGER)"
            )
        )
    ensure_events_and_policies_migration(old_eng)
    ensure_events_and_policies_migration(old_eng)
    old_eng.dispose()

    # B6 & P2-15: LocalDNSProxy phân biệt 3 nguyên nhân chặn + log SafeSearch
    proxy = LocalDNSProxy(
        port=0,
        host_v6=None,
        blacklist=["bad.example.com"],
        quota_limited=["game.example.com"],
        schedule_limited=["video.example.com"],
        quota_exceeded=True,
        schedule_restricted=True,
        resolve_safesearch_target=False,
    )
    assert proxy.get_block_reason("111.vn") is None
    assert proxy.get_block_reason("sub.bad.example.com") == "blacklist"
    assert proxy.get_block_reason("play.game.example.com") == "quota_limited"
    assert proxy.get_block_reason("m.video.example.com") == "schedule_limited"
    assert proxy.get_block_reason("khanacademy.org") is None

    for qname in (
        "sub.bad.example.com",
        "play.game.example.com",
        "m.video.example.com",
    ):
        proxy.handle_packet(DNSRecord.question(qname, "A").pack())

    with caplog.at_level("INFO", logger="OGK-DNSProxy"):
        proxy.handle_packet(DNSRecord.question("www.google.com", "A").pack())
    assert "[SAFESEARCH]" in caplog.text
    assert "Forward" not in caplog.text

    nt4_coord = AgentServiceCoordinator(
        data_dir=tmp_path / "b6_svc",
        dns_proxy=proxy,
        acl_applier=lambda _d: None,
        manage_dns_proxy=False,
        manage_comm=False,
        block_notice_cooldown_sec=60.0,
    )
    nt4_coord.bootstrap()
    nt4_coord._cache.save_policy({"id": 42, "policy_version": 1})
    assert nt4_coord._collect_dns_blocked_events() == 3
    notes = list(nt4_coord.pipe_server._notifications)
    assert "danh sách tạm khóa" in notes[0].message
    assert "hết thời gian" in notes[1].message
    assert "ngoài khung giờ" in notes[2].message
    assert len({n.actor for n in notes}) == 3
    for replace_rules in (
        proxy.replace_schedule_limited_domains,
        proxy.replace_quota_limited_domains,
        proxy.replace_blocked_domains,
    ):
        replace_rules(["same.test"])
        for _ in range(2):
            proxy.handle_packet(DNSRecord.question("same.test", "A").pack())
        assert nt4_coord._collect_dns_blocked_events() == 2
    repeated = list(nt4_coord.pipe_server._notifications)[3:]
    assert len(repeated) == 3
    assert {n.actor for n in repeated} == {n.actor for n in notes}

    # Sự kiện foreground chuyển app phát app_start/app_stop + unlock_request +
    # quota_warning
    nt4_coord._update_foreground_app(" bad\x01name ")
    nt4_coord._update_foreground_app("code.exe")
    nt4_coord._update_foreground_app("word.exe")
    nt4_coord._on_child_request_enqueued(
        {"target_subject": "sub.khanacademy.org"}
    )
    nt4_coord._on_child_request_enqueued({"target_subject": "scratch.exe"})
    nt4_coord._warning_manager.reset()
    nt4_coord._time_tracker.set_daily_limit(60.0)
    nt4_coord.run_once()

    peeked = nt4_coord.cache.peek_pending_batch(limit=50)
    assert peeked is not None
    _, local_evs = peeked
    assert all(e.get("policy_id") == 42 for e in local_evs)
    assert any(
        e["subject"] == "example.com" for e in local_evs
    )  # Đã rút gọn SLD trong agent.db!
    assert {"app_start", "app_stop", "unlock_request", "quota_warning"} <= {
        e["event_type"] for e in local_evs
    }

    # Kiểm tra toàn tuyến trên Server: đủ 9 loại F3, tách nhật ký kỹ thuật, B7
    # TZ, P1-10, P2-12, P3-23
    client, factory = pr22_env
    p_hdrs = _register_and_login(client, "parent_b5@ogk.vn")
    cid = client.post(
        "/api/v1/policy/children",
        json={"name": "Bé Dương", "age": 10},
        headers=p_hdrs,
    ).json()["id"]
    pol_id = client.get(f"/api/v1/policy/{cid}", headers=p_hdrs).json()["id"]
    dev_id, dev_hdrs, pdata = _pair_child_device(client, p_hdrs, cid, "8")

    # 9 loại F3 chuẩn + 1 cảnh báo kỹ thuật clock_tampered lúc 00:30 ngày
    # 21/12 giờ VN (17:30 ngày 20/12 UTC)
    vn_midnight_utc = "2026-12-20T17:30:00Z"
    nine_events = [
        {
            "event_type": "app_start",
            "subject": "code.exe",
            "duration_sec": 0,
            "timestamp": vn_midnight_utc,
        },
        {
            "event_type": "app_stop",
            "subject": "code.exe",
            "duration_sec": 120,
            "timestamp": vn_midnight_utc,
        },
        {
            "event_type": "domain_query",
            "subject": "vi.khanacademy.org",
            "duration_sec": 0,
            "timestamp": vn_midnight_utc,
        },
        {
            "event_type": "blocked_app",
            "subject": "lol.exe",
            "duration_sec": 0,
            "timestamp": vn_midnight_utc,
        },
        {
            "event_type": "blocked_domain",
            "subject": "m.tiktok.com",
            "duration_sec": 0,
            "timestamp": vn_midnight_utc,
        },
        {
            "event_type": "quota_warning",
            "subject": "quota_5m",
            "duration_sec": 0,
            "timestamp": vn_midnight_utc,
        },
        {
            "event_type": "locked",
            "subject": "workstation",
            "duration_sec": 0,
            "timestamp": vn_midnight_utc,
        },
        {
            "event_type": "unlock_request",
            "subject": "quota",
            "duration_sec": 0,
            "timestamp": vn_midnight_utc,
        },
        {
            "event_type": "override_granted",
            "subject": "quota",
            "duration_sec": 900,
            "timestamp": vn_midnight_utc,
        },
        {
            "event_type": "clock_tampered",
            "subject": "system_clock",
            "duration_sec": 0,
            "timestamp": vn_midnight_utc,
        },
    ]
    assert {e["event_type"] for e in nine_events[:9]} == set(
        F3_CANONICAL_EVENT_TYPES
    )
    bad_batch = client.post(
        "/api/v1/events/batch",
        json={
            "idempotency_key": "b5-nine-types",
            "events": [{**nine_events[0], "policy_id": pol_id + 999}],
        },
        headers=dev_hdrs,
    )
    assert bad_batch.status_code == 422
    assert bad_batch.json()["detail"] == "INVALID_EVENT_POLICY"
    nine_events[0]["policy_id"] = pol_id
    ing = client.post(
        "/api/v1/events/batch",
        json={"idempotency_key": "b5-nine-types", "events": nine_events},
        headers=dev_hdrs,
    )
    assert ing.status_code == 200

    # Kiểm tra trực tiếp trong SQLite Server: SLD đã chuẩn hóa + có policy_id
    # + tách AuditLog kỹ thuật
    with factory() as db:
        stored_evs = db.query(Event).filter(Event.child_id == cid).all()
        assert all(ev.policy_id == pol_id for ev in stored_evs)
        web_subjects = {
            ev.subject
            for ev in stored_evs
            if ev.event_type in ("domain_query", "blocked_domain")
        }
        assert web_subjects == {"khanacademy.org", "tiktok.com"}
        tech_audit = (
            db.query(AuditLog)
            .filter_by(
                target_child_id=cid,
                action="TECHNICAL_ALERT_CLOCK_TAMPERED",
            )
            .first()
        )
        assert tech_audit is not None

    act_only = client.get(
        f"/api/v1/events/children/{cid}?activity_only=true",
        headers=p_hdrs,
    ).json()
    assert act_only["total_events"] == 9
    assert act_only["technical_alerts"] == 1

    # B7: Đối chiếu múi giờ UTC+7 (420 phút) tại nửa đêm 2026-12-21
    rep_vn = client.get(
        f"/api/v1/reports/children/{cid}?period=day"
        "&target_date=2026-12-21&tz_offset_minutes=420",
        headers=p_hdrs,
    ).json()
    assert rep_vn["total_active_seconds"] == 120
    for offset, expected in [(420, 120), (0, 0)]:
        summary = client.get(
            f"/api/v1/events/children/{cid}?start_date=2026-12-21"
            f"&end_date=2026-12-21&tz_offset_minutes={offset}",
            headers=p_hdrs,
        ).json()
        assert summary["total_active_seconds"] == expected
        if not expected:
            assert summary["blocked_attempts"] == 0
            assert summary["technical_alerts"] == 0
    assert rep_vn["daily_usage"][0]["date"] == "2026-12-21"
    assert (
        client.get(
            f"/api/v1/reports/children/{cid}/daily"
            "?target_date=2026-12-21&tz_offset_minutes=420",
            headers=p_hdrs,
        ).json()["total_active_seconds"]
        == 120
    )
    assert (
        client.get(
            f"/api/v1/reports/children/{cid}/weekly"
            "?target_date=2026-12-21&tz_offset_minutes=420",
            headers=p_hdrs,
        ).json()["total_active_seconds"]
        == 120
    )
    assert (
        client.get(
            f"/api/v1/export/children/{cid}/csv"
            "?period=day&target_date=2026-12-21&tz_offset_minutes=420",
            headers=p_hdrs,
        ).status_code
        == 200
    )
    assert (
        client.get(
            f"/api/v1/export/children/{cid}/pdf"
            "?period=day&target_date=2026-12-21&tz_offset_minutes=420",
            headers=p_hdrs,
        ).status_code
        == 200
    )

    # P1-10: Phụ huynh tạo & cập nhật tài khoản child-view cho hồ sơ mới ->
    # trẻ đăng nhập xem NT5
    assert (
        client.post(
            f"/api/v1/policy/children/{cid}/child-view-account",
            json={"email": "invalid-email", "password": "KidPassword#2026"},
            headers=p_hdrs,
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"/api/v1/policy/children/{cid}/child-view-account",
            json={
                "email": "parent_b5@ogk.vn",
                "password": "KidPassword#2026",
            },
            headers=p_hdrs,
        ).status_code
        == 409
    )
    cv_create = client.post(
        f"/api/v1/policy/children/{cid}/child-view-account",
        json={
            "email": "duong.kid@ogk.vn",
            "password": "KidPassword#2026",
            "full_name": "Bé Dương",
        },
        headers=p_hdrs,
    )
    assert cv_create.status_code == 201
    cv_update = client.post(
        f"/api/v1/policy/children/{cid}/child-view-account",
        json={
            "email": "duong.kid@ogk.vn",
            "password": "NewKidPassword#2026",
            "full_name": "Dương NT5",
        },
        headers=p_hdrs,
    )
    assert cv_update.status_code == 201

    cv_login = client.post(
        "/api/v1/auth/login",
        json={"email": "duong.kid@ogk.vn", "password": "NewKidPassword#2026"},
    )
    assert cv_login.status_code == 200
    cv_hdrs = {"Authorization": f"Bearer {cv_login.json()['access_token']}"}
    client.cookies.clear()
    cv_rep = client.get(
        f"/api/v1/reports/children/{cid}?period=day"
        "&target_date=2026-12-21&tz_offset_minutes=420",
        headers=cv_hdrs,
    )
    assert cv_rep.status_code == 200
    assert (
        cv_rep.json()["total_active_seconds"] == rep_vn["total_active_seconds"]
    )
    assert (
        client.get(
            f"/api/v1/audit?child_id={cid}", headers=cv_hdrs
        ).status_code
        == 200
    )

    # P2-12: Luật tên miền toàn cục (parent_id=None, child_id=None) chặn
    # parent thường sửa/xóa
    with factory() as db:
        g_rule = DomainRule(
            parent_id=None,
            child_id=None,
            domain="global-rule.example",
            category="harmful_content",
            access_mode="block",
            is_blocked=True,
            is_whitelist=False,
        )
        db.add(g_rule)
        db.commit()
        gid = g_rule.id
    assert (
        client.put(
            f"/api/v1/domains/{gid}",
            json={"notes": "hacked"},
            headers=p_hdrs,
        ).status_code
        == 403
    )
    assert (
        client.delete(f"/api/v1/domains/{gid}", headers=p_hdrs).status_code
        == 403
    )
    _register_and_login(client, "admin_p212@ogk.vn")
    with factory() as db:
        adm = db.query(User).filter_by(email="admin_p212@ogk.vn").first()
        assert adm is not None
        adm.role = "admin"
        db.commit()
    admin_hdrs = _login(client, "admin_p212@ogk.vn")
    assert (
        client.delete(f"/api/v1/domains/{gid}", headers=admin_hdrs).status_code
        == 200
    )

    # P3-23: Refresh token của thiết bị sau khi xoay vòng bị thu hồi ngay
    ref1 = client.post(
        "/api/v1/enroll/refresh",
        json={
            "refresh_token": pdata["refresh_token"],
            "device_fingerprint": "8" * 64,
        },
    )
    assert ref1.status_code == 200
    ref_replay = client.post(
        "/api/v1/enroll/refresh",
        json={
            "refresh_token": pdata["refresh_token"],
            "device_fingerprint": "8" * 64,
        },
    )
    assert ref_replay.status_code == 401

    # Thời hạn 90 ngày dọn cả ChildRequest quá hạn và PendingCommand hết hạn
    with factory() as db:
        db.add(
            ChildRequest(
                child_id=cid,
                request_type="more_time",
                reason="Old >90d",
                requested_minutes=15,
                created_at=datetime(2026, 1, 1, 0, 0, 0),
            )
        )
        db.add(
            PendingCommand(
                device_id=dev_id,
                command_id="old_exp",
                action="UNLOCK",
                params={"command_id": "old_exp"},
                expires=datetime(2026, 1, 1, 0, 0, 0),
            )
        )
        db.commit()
        db.add(AuditLog(
            actor_id=1, actor_email="old@example.org", action="TEST",
            target_child_id=cid, timestamp=datetime(2026, 1, 1),
        ))
        db.commit()
        rep_clean = purge_expired_events(
            db,
            retention_days=90,
            now=datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC),
        )
        assert rep_clean.deleted_requests >= 1
        assert rep_clean.deleted_commands >= 1
        assert rep_clean.deleted_child_audits >= 1


def test_misc_policy_coverage_edges(
    tmp_path: Path,
) -> None:
    """Phủ hết các nhánh biên kiểm định trong policy.py và service.py."""
    from server.app.api.v1.policy import _parse_app_rules

    assert _parse_app_rules("{}") == []
    lc = LocalCache(tmp_path / "edge.db")
    with pytest.raises(ValueError, match="non-negative"):
        lc.save_policy({"id": -1, "policy_version": 1})
    lc.enqueue_event("app_start", "study.exe", policy_id=42)
    batch = lc.peek_pending_batch()
    assert batch and batch[1][0]["policy_id"] == 42
    blocker = AppBlocker()
    blocker.configure_policy(app_rules=[{"sha256": "a" * 64}])
    assert blocker.blocked_hashes == {"a" * 64}


def test_usage_merge_respects_policy_and_executable(tmp_path: Path) -> None:
    cache = LocalCache(tmp_path / "separate.db")
    ids = [
        cache.enqueue_event(
            "app_usage",
            "code.exe",
            duration_sec=1,
            timestamp="2026-12-20T17:30:01Z",
            policy_id=pid,
            sha256=digest * 64,
            merge_usage=True,
        )
        for pid, digest in [(1, "A"), (2, "a"), (2, "b"), (1, "a")]
    ]
    assert len(set(ids)) == 3
    assert ids[0] == ids[3]


def test_network_stall_does_not_delay_curfew(tmp_path: Path) -> None:
    started = threading.Event()
    release = threading.Event()
    locked = threading.Event()

    def slow_sync() -> bool:
        started.set()
        return release.wait(10)

    def confirm_lock() -> bool:
        if started.wait(1) and not release.is_set():
            locked.set()
        return True

    coord = AgentServiceCoordinator(
        data_dir=tmp_path / "slow",
        schedule=ScheduleMatrix.block_all(),
        fallback_lock_fn=confirm_lock,
        acl_applier=lambda _d: None,
        manage_dns_proxy=False,
        manage_comm=False,
    )
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(coord, "sync_cloud_health", slow_sync)
        loop = threading.Thread(
            target=coord.run_loop,
            kwargs={"interval_sec": 0.01, "max_cycles": 3},
        )
        loop.start()
        try:
            assert locked.wait(5)
        finally:
            release.set()
            loop.join(5)
        assert not loop.is_alive()


def test_local_expiry_boundary(tmp_path: Path) -> None:
    cache = LocalCache(tmp_path / "expiry.db")
    cache.save_policy({"id": 12, "policy_version": 1})
    now = datetime(2026, 12, 21, tzinfo=UTC)
    for age in (90, 91):
        stamp = (now - timedelta(days=age)).isoformat()
        cache.enqueue_event("app_start", "test.exe", timestamp=stamp)
        rid = cache.enqueue_child_request(
            "more_time", "study", requested_minutes=15
        )
        with contextlib.closing(sqlite3.connect(cache.db_path)) as db, db:
            db.execute(
                "UPDATE child_request_queue SET created_at=? WHERE id=?",
                (stamp, rid),
            )
    cache.expire_activity(now)
    batch = cache.peek_pending_batch(limit=10)
    assert batch and len(batch[1]) == 1
    assert cache.count_pending_requests() == 1
    assert cache.get_policy_id() == 12


def test_safesearch_policy_roundtrips(
    pr22_env: tuple[TestClient, sessionmaker[Session]], tmp_path: Path
) -> None:
    from time import perf_counter

    client, _ = pr22_env
    headers = _register_and_login(client, "test_ss@ogk.vn")
    cid = client.post(
        "/api/v1/policy/children",
        json={"name": "Demo", "age": 10}, headers=headers,
    ).json()["id"]
    _, device, pairing = _pair_child_device(client, headers, cid, "d")
    proxy = LocalDNSProxy(
        port=0, host_v6=None, resolve_safesearch_target=False
    )
    agent = AgentServiceCoordinator(
        data_dir=tmp_path / "ss", dns_proxy=proxy, manage_dns_proxy=False,
        manage_comm=False, acl_applier=lambda _d: None,
    )
    agent.bootstrap()
    elapsed = []
    for i in range(30):
        enabled = bool(i % 2)
        start = perf_counter()
        put = client.put(
            f"/api/v1/policy/{cid}",
            json={"safesearch_enforced": enabled}, headers=headers,
        )
        assert put.status_code == 200
        wire = client.get("/api/v1/policy/current", headers=device).json()
        assert wire["policy_version"] == put.json()["policy_version"]
        assert verify_policy_hmac_sha256(wire, pairing["hmac_secret"])
        agent.apply_policy(wire)
        assert proxy.is_safesearch("www.google.com") is enabled
        elapsed.append((perf_counter() - start) * 1000)
    print("SafeSearch TestClient ms", sorted(round(e, 2) for e in elapsed))


def test_curfew_does_not_restart_quota_grace() -> None:
    now = 0.0
    warnings = WarningManager(clock=lambda: now)
    allowed = ScheduleMatrix.allow_all()
    blocked = ScheduleMatrix.block_all()
    assert warnings.evaluate(0)[0].event_kind == "grace_started"
    now = 45
    warnings.evaluate_policy(schedule=blocked, quota_remaining_sec=0)
    now = 61
    events = warnings.evaluate_policy(schedule=allowed, quota_remaining_sec=0)
    assert [ev.event_kind for ev in events] == ["lock_due"]
    assert warnings.is_lock_due

    warnings.reset()
    warnings.evaluate_policy(schedule=blocked, quota_remaining_sec=0)
    now += 90
    warnings.evaluate_policy(schedule=allowed, quota_remaining_sec=0)
    assert warnings.is_lock_due


def test_command_retry_after_write_failure_and_lost_ack(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    cache = LocalCache(tmp_path / "agent.db")
    cache.bind_device("pc", 1)
    coord = AgentServiceCoordinator(
        data_dir=tmp_path, cache=cache, manage_dns_proxy=False,
        dns_proxy=LocalDNSProxy(resolve_safesearch_target=False),
    )
    grant = {"action": "GRANT_TIME", "command_id": "reward", "minutes": 5}

    def disk_full(_values: dict[str, str]) -> None:
        raise sqlite3.OperationalError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr(cache, "save_runtime", disk_full)
        with pytest.raises(sqlite3.OperationalError):
            coord.handle_remote_command(grant)
    assert coord._time_tracker.bonus_seconds == 0
    assert coord.handle_remote_command(grant)["status"] == "EXECUTED"
    assert coord._time_tracker.bonus_seconds == 300
    coord.apply_policy({
        "child_id": 1, "whitelist_domains": ["old.example"],
        "safesearch_enforced": False,
    })
    purge = {"action": "PURGE_LOCAL_DATA", "scope": "all", "command_id": "p"}
    assert coord.handle_remote_command(purge)["status"] == "EXECUTED"
    assert coord.dns_proxy.safesearch.enabled
    assert not coord.dns_proxy.is_whitelisted("old.example")
    assert not cache.bind_device("pc", 1)
    cache.enqueue_event("app_usage", "new.exe", duration_sec=3)
    assert coord.handle_remote_command(purge)["status"] == "EXECUTED"
    assert cache.count_pending_events() == 1
    assert coord.handle_remote_command(grant)["status"] == "EXECUTED"
    assert coord._time_tracker.bonus_seconds == 0


def test_repair_during_heartbeat_and_http_retry(tmp_path: Path) -> None:
    manager = AgentConfigManager(
        tmp_path / "config.json", env={},
        protect_fn=lambda b: b, unprotect_fn=lambda b: b,
    )
    old = AgentConfig(device_id="pc", child_id=1, access_token="old")
    new = AgentConfig(device_id="pc", child_id=2, access_token="new")
    manager.save(old)
    cache = LocalCache(tmp_path / "agent.db")
    cache.bind_device("pc", 1)
    cache.enqueue_event("app_usage", "old.exe", duration_sec=1)
    calls = []

    def post(url: str, **kw: Any) -> Any:
        calls.append(kw["headers"]["Authorization"])
        manager.save(new)
        if url.endswith("/heartbeat"):
            return type("Reply", (), {
                "status_code": 200,
                "json": staticmethod(lambda: {
                    "child_id": 1,
                    "pending_commands": [{"action": "PURGE_LOCAL_DATA"}],
                }),
            })()
        return type("Reply", (), {"status_code": 401})()

    hb = HeartbeatClient(
        manager, cache, http_post=post, refresh_token_fn=manager.load,
    )
    with pytest.raises(PolicyIntegrityError, match="during heartbeat"):
        hb.exchange(old, 1, "active", [])
    manager.save(old)
    assert hb.flush_events(old).stopped_on_error
    assert calls == ["Bearer old", "Bearer old"]
    assert cache.count_pending_events() == 1
