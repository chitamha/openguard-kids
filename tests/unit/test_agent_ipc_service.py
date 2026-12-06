"""
Kiểm thử đơn vị cho Nhiệm vụ 04/12 của TV1 (NT1, NT3, NT4, M5, Session 0):
- agent/ipc/pipe_server.py & agent/ipc/pipe_client.py
- agent/service.py & agent/installer/install_service.bat
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import importlib
import json
from pathlib import Path
import sys
import threading
import types
from typing import Any

import pytest
import requests

from agent.core.clock_guard import ClockGuard
from agent.core.config import AgentConfigManager
from agent.core.schedule_matrix import BLOCKS_PER_DAY, DAYS_PER_WEEK
from agent.core.time_tracker import TimeTracker
from agent.core.warning import WarningEvent, WarningManager
from agent.enforcers.app_blocker import AppBlocker
from agent.ipc import pipe_client as pipe_client_mod
from agent.ipc import pipe_server as pipe_server_mod
from agent.ipc.pipe_client import (
    ERROR_PIPE_BUSY,
    NamedPipeClient,
    UserSessionAgentBridge,
)
from agent.ipc.pipe_server import (
    MAX_IPC_MESSAGE_BYTES,
    PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_SDDL,
    InMemoryPipeChannel,
    NamedPipeServer,
    build_pipe_security_attributes,
)
from agent.network.dns_proxy import EMERGENCY_WHITELIST, LocalDNSProxy
from agent import service as service_mod
from agent.service import (
    SERVICE_NAME,
    AgentServiceCoordinator,
    WindowsServiceRunner,
    create_win32_service_class,
    wts_disconnect_active_session,
)
from agent.storage.acl_manager import AclResult
from agent.storage.local_cache import LocalCache


class _FakeSecurityAttrs:
    """Giả lập cấu trúc win32security.SECURITY_ATTRIBUTES."""

    def __init__(self) -> None:
        """Khởi tạo thuộc tính mô tả bảo mật và cờ kế thừa handle."""
        self.SECURITY_DESCRIPTOR: Any = None
        self.bInheritHandle: bool = True


class _FakeWin32Security:
    """Giả lập module win32security cho kiểm thử SDDL chống Shatter."""

    SDDL_REVISION_1 = 1
    SECURITY_ATTRIBUTES = _FakeSecurityAttrs

    def __init__(self) -> None:
        """Lưu lại các chuỗi SDDL đã chuyển đổi."""
        self.converted_sddl: list[str] = []

    def ConvertStringSecurityDescriptorToSecurityDescriptor(
        self,
        sddl: str,
        revision: int,
    ) -> dict[str, Any]:
        """Chuyển đổi SDDL sang mô tả bảo mật giả lập."""
        assert revision == self.SDDL_REVISION_1
        self.converted_sddl.append(sddl)
        return {"sddl": sddl}


class _FakePyWinTypes:
    """Giả lập module pywintypes chứa lớp error chuẩn Win32."""

    class error(OSError):
        """Ngoại lệ lỗi Win32 có thuộc tính winerror."""

        def __init__(self, winerror: int, msg: str = "pipe error") -> None:
            """Khởi tạo lỗi Win32 với mã lỗi số nguyên."""
            super().__init__(winerror, msg)
            self.winerror = winerror


class _FakeWin32PipeAndFile:
    """Giả lập win32pipe + win32file phục vụ test Server và Client thật."""

    PIPE_ACCESS_DUPLEX = 0x3
    PIPE_TYPE_MESSAGE = 0x4
    PIPE_READMODE_MESSAGE = 0x2
    PIPE_WAIT = 0x0
    PIPE_UNLIMITED_INSTANCES = 255
    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    OPEN_EXISTING = 3

    def __init__(
        self,
        server_obj: NamedPipeServer | None = None,
        *,
        busy_once: bool = False,
    ) -> None:
        """Khởi tạo trạng thái pipe giả lập để kiểm thử vòng đời đầy đủ."""
        self.server_obj = server_obj
        self.busy_once = busy_once
        self.connect_count = 0
        self.entered_event = threading.Event()
        self.block_on_connect: threading.Event | None = None
        self.created_modes: list[int] = []
        self.wait_calls: list[tuple[str, int]] = []
        self.closed_handles: list[int] = []
        self.disconnected_handles: list[int] = []
        self.incoming_payload = b'{"action":"PING"}'
        self.last_written: bytes = b""
        self.disconnect_raises = False

    def CreateNamedPipe(
        self,
        _name: str,
        _open_mode: int,
        pipe_mode: int,
        _max_inst: int,
        _out_buf: int,
        _in_buf: int,
        _timeout: int,
        _sa: Any,
    ) -> int:
        """Ghi nhận cờ pipe_mode và trả về handle giả."""
        self.created_modes.append(pipe_mode)
        return 101

    def ConnectNamedPipe(self, _handle: int, _overlapped: Any) -> None:
        """Chấp nhận kết nối pipe hoặc chặn đợi cho test start/stop."""
        self.connect_count += 1
        if self.block_on_connect is not None:
            self.entered_event.set()
            self.block_on_connect.wait(timeout=2.0)
            raise OSError("Pipe stopped")

    def DisconnectNamedPipe(self, handle: int) -> None:
        """Ghi nhận ngắt kết nối hoặc mô phỏng lỗi OSError khi dọn dẹp."""
        self.disconnected_handles.append(handle)
        if self.disconnect_raises:
            raise OSError("Already disconnected")

    def WaitNamedPipe(self, name: str, timeout_ms: int) -> None:
        """Ghi nhận lệnh chờ khi pipe đang bận (ERROR_PIPE_BUSY)."""
        self.wait_calls.append((name, timeout_ms))

    def CreateFile(
        self,
        _name: str,
        _access: int,
        _share: int,
        _sa: Any,
        _disp: int,
        _flags: int,
        _tmpl: Any,
    ) -> int:
        """Mở handle phía client hoặc ném ERROR_PIPE_BUSY lần đầu."""
        if self.busy_once:
            self.busy_once = False
            raise _FakePyWinTypes.error(ERROR_PIPE_BUSY, "Pipe busy")
        return 202

    def SetNamedPipeHandleState(
        self, _handle: int, _mode: int, _max_cnt: Any, _timeout: Any
    ) -> None:
        """Thiết lập chế độ PIPE_READMODE_MESSAGE."""

    def ReadFile(self, handle: int, _max_bytes: int) -> tuple[int, bytes]:
        """Đọc dữ liệu yêu cầu (Server) hoặc phản hồi (Client)."""
        if handle == 101:
            return (0, self.incoming_payload)
        assert self.server_obj is not None
        return (0, self.server_obj.handle_raw_message(self.last_written))

    def WriteFile(self, _handle: int, data: bytes) -> tuple[int, int]:
        """Ghi dữ liệu vào pipe giả lập."""
        self.last_written = bytes(data)
        return (0, len(data))

    def FlushFileBuffers(self, _handle: int) -> None:
        """Đẩy dữ liệu đệm xuống pipe."""

    def CloseHandle(self, handle: int) -> None:
        """Đóng handle giả lập."""
        self.closed_handles.append(handle)


class _FakeHttpResponse:
    """Phản hồi HTTP giả lập cho requests.get tới /health."""

    def __init__(self, status_code: int, payload: dict[str, Any]) -> None:
        """Khởi tạo mã HTTP và JSON trả về."""
        self.status_code = status_code
        self._payload = payload

    def json(self) -> dict[str, Any]:
        """Trả về body JSON."""
        return self._payload


def test_ipc_named_pipe_bidirectional_nt1_nt3_nt4_and_validation(
    tmp_path: Path,
) -> None:
    """Kiểm tra IPC 2 chiều: NT1, NT3, NT4, ủy quyền Lock & bảo vệ payload."""
    cache = LocalCache(tmp_path / "agent.db")
    reported_idle: list[float] = []
    lock_acks: list[tuple[str, bool]] = []
    child_reqs: list[dict[str, Any]] = []

    server = NamedPipeServer(
        cache=cache,
        status_provider=lambda: {
            "remaining_seconds": 1800.0,
            "policy_version": 3,
            "server_online": True,
        },
        on_user_idle=reported_idle.append,
        on_lock_ack=lambda cid, ok: lock_acks.append((cid, ok)),
        on_child_request=child_reqs.append,
    )
    assert server.pipe_name == r"\\.\pipe\OpenGuardKidsPipe"

    # Kiểm thử server khi không có status_provider hoặc cache
    bare_server = NamedPipeServer()
    assert bare_server.handle_request({"action": "GET_STATUS"})["status"] == {}
    assert (
        bare_server.handle_request(
            {"action": "REQUEST_MORE_TIME", "reason": "Học tiếp"}
        )["request_id"]
        == 0
    )
    assert (
        bare_server.handle_request(
            {
                "action": "REPORT_FALSE_BLOCK",
                "target_subject": "hcmus.edu.vn",
                "reason": "Trang trường học",
            }
        )["request_id"]
        == 0
    )

    client = NamedPipeClient(transport=InMemoryPipeChannel(server))
    assert client.pipe_name == r"\\.\pipe\OpenGuardKidsPipe"
    assert client.ping() is True

    status_resp = client.get_status()
    assert status_resp["ok"] is True
    assert status_resp["status"]["remaining_seconds"] == pytest.approx(1800.0)

    # Đẩy cảnh báo 10/5/1p, ân hạn, lý do chặn NT4 & lệnh LOCK_WORKSTATION
    server.push_warning(
        WarningEvent(
            event_kind="warning",
            reason="Còn 5 phút sử dụng.",
            remaining_seconds=300.0,
            threshold_minutes=5,
        )
    )
    server.push_warning(
        WarningEvent(
            event_kind="grace_started",
            reason="Còn 60s ân hạn.",
            remaining_seconds=0.0,
            grace_remaining_sec=60.0,
        )
    )
    server.push_warning(
        WarningEvent(
            event_kind="lock_due",
            reason="Hết ân hạn.",
            remaining_seconds=0.0,
            grace_remaining_sec=0.0,
        )
    )
    server.push_block_reason(
        subject="tiktok.com",
        block_type="Trang web",
        reason="Chặn mạng xã hội trong giờ học.",
        actor="Phụ huynh",
    )
    server.request_user_lock("Đã quá 21:00", command_id="cmd_lock_01")

    received_notes: list[dict[str, Any]] = []
    lock_calls = 0

    def _user_lock() -> bool:
        nonlocal lock_calls
        lock_calls += 1
        return True

    bridge = UserSessionAgentBridge(
        client,
        idle_provider=lambda: 12.5,
        lock_fn=_user_lock,
        on_notification=received_notes.append,
    )
    sync_1 = bridge.poll_once()
    assert sync_1["ok"] is True
    assert reported_idle == [12.5]
    assert lock_calls == 1
    assert len(received_notes) == 4
    assert received_notes[3]["metadata"]["subject"] == "tiktok.com"

    # Chu kỳ kế tiếp báo ACK khóa màn hình ngược lại Service
    bridge.poll_once()
    assert lock_acks == [("cmd_lock_01", True)]

    # Nhánh lỗi OSError trong User Session không làm sập bridge
    err_bridge = UserSessionAgentBridge(
        client,
        idle_provider=lambda: (_ for _ in ()).throw(OSError("no session")),
        lock_fn=lambda: (_ for _ in ()).throw(OSError("lock failed")),
    )
    server.request_user_lock("Test lỗi", command_id="cmd_err")
    err_bridge.poll_once()
    err_bridge.poll_once()
    assert lock_acks[-1] == ("cmd_err", False)

    # Trẻ gửi yêu cầu NT3: Xin thêm giờ & Báo chặn nhầm
    more_ok = client.request_more_time(15, "Em làm nốt bài tập Toán")
    assert more_ok["ok"] is True and more_ok["status"] == "pending"
    unblock_ok = client.report_false_block(
        "https://khanacademy.org/math", "Trang học tập bị chặn nhầm"
    )
    assert unblock_ok["ok"] is True
    assert unblock_ok["target_subject"] == "khanacademy.org"
    assert len(child_reqs) == 2

    # Kiểm định đầu vào lỗi và an toàn chống payload quá cỡ
    assert server.handle_request({"action": "UNKNOWN"})["ok"] is False
    assert (
        server.handle_request(
            {"action": "SYNC_USER_STATE", "idle_seconds": "bad"}
        )["ok"]
        is False
    )
    assert (
        server.handle_request(
            {"action": "REQUEST_MORE_TIME", "requested_minutes": "abc"}
        )["ok"]
        is False
    )
    assert (
        server.handle_request(
            {
                "action": "REQUEST_MORE_TIME",
                "requested_minutes": 999,
                "reason": "Xin quá nhiều",
            }
        )["ok"]
        is False
    )
    assert (
        server.handle_request(
            {
                "action": "REPORT_FALSE_BLOCK",
                "target_subject": "",
                "reason": "thiếu subject",
            }
        )["ok"]
        is False
    )
    assert (
        server.handle_request(
            {
                "action": "REPORT_FALSE_BLOCK",
                "target_subject": "http:///bad-url",
                "reason": "URL lỗi",
            }
        )["ok"]
        is False
    )

    assert json.loads(server.handle_raw_message(b"not-json"))["ok"] is False
    assert json.loads(server.handle_raw_message(b"[]"))["ok"] is False
    oversized = b"x" * (MAX_IPC_MESSAGE_BYTES + 10)
    assert json.loads(server.handle_raw_message(oversized))["ok"] is False

    # Đa luồng đồng thời client <-> server
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _i: client.ping(), range(8)))
    assert all(results)

    with pytest.raises(ValueError, match="timeout_ms"):
        NamedPipeClient(timeout_ms=0)

    bad_client = NamedPipeClient(transport=lambda _raw: b"[]")
    assert bad_client.ping() is False

    oversized_client = NamedPipeClient(transport=lambda raw: raw)
    with pytest.raises(ValueError, match="MAX_IPC_MESSAGE_BYTES"):
        oversized_client.send_request({"big": "a" * MAX_IPC_MESSAGE_BYTES})


def test_ipc_win32_named_pipe_sddl_busy_retry_and_missing_pywin32(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kiểm tra tạo Pipe Win32 SDDL chống Shatter Attack và ERROR_PIPE_BUSY."""
    fake_sec = _FakeWin32Security()
    sa = build_pipe_security_attributes(win32security_mod=fake_sec)
    assert sa.bInheritHandle is False
    assert fake_sec.converted_sddl == [PIPE_SDDL]

    server = NamedPipeServer(
        status_provider=lambda: {"policy_version": 7},
    )
    fake_pipe = _FakeWin32PipeAndFile(server, busy_once=True)
    server._win32_backend = (fake_pipe, fake_pipe, fake_sec)

    assert server.serve_once() is True
    assert (fake_pipe.created_modes[0] & PIPE_REJECT_REMOTE_CLIENTS) != 0
    assert fake_pipe.disconnected_handles == [101]
    assert fake_pipe.closed_handles == [101]

    # Khi DisconnectNamedPipe gặp OSError vẫn phải CloseHandle sạch sẽ
    fake_pipe.disconnect_raises = True
    assert server.serve_once() is True
    assert fake_pipe.closed_handles == [101, 101]

    # Kiểm thử start()/stop() luồng nền NamedPipeServer chắc chắn qua Timer
    fake_pipe.disconnect_raises = False
    release_pipe = threading.Event()
    fake_pipe.block_on_connect = release_pipe
    server.start()
    assert fake_pipe.entered_event.wait(timeout=2.0) is True
    server.start()
    release_timer = threading.Timer(0.05, release_pipe.set)
    release_timer.start()
    server.stop(timeout_sec=2.0)
    release_timer.join(timeout=2.0)

    # Kiểm thử Client Win32 với nhánh ERROR_PIPE_BUSY -> WaitNamedPipe -> retry
    fake_pywin = _FakePyWinTypes()
    client = NamedPipeClient(
        win32_backend=(fake_pipe, fake_pipe, fake_pywin)
    )
    assert client.ping() is True
    assert len(fake_pipe.wait_calls) == 1
    assert 202 in fake_pipe.closed_handles

    # Nhánh lỗi khác không phải ERROR_PIPE_BUSY (winerror & OSError args[0])
    def _raise_access_denied(*_args: Any) -> Any:
        raise _FakePyWinTypes.error(5, "Access Denied")

    monkeypatch.setattr(fake_pipe, "CreateFile", _raise_access_denied)
    assert client.ping() is False

    def _raise_plain_oserror(*_args: Any) -> Any:
        raise OSError("Pipe unavailable")

    monkeypatch.setattr(fake_pipe, "CreateFile", _raise_plain_oserror)
    assert client.ping() is False

    # Kiểm tra load động pywin32 (thành công giả lập & ImportError -> OSError)
    fake_mods = {
        "win32pipe": fake_pipe,
        "win32file": fake_pipe,
        "win32security": fake_sec,
        "pywintypes": fake_pywin,
    }
    monkeypatch.setattr(
        importlib, "import_module", lambda name: fake_mods[name]
    )
    assert pipe_server_mod._load_win32_server_modules() == (
        fake_pipe,
        fake_pipe,
        fake_sec,
    )
    assert pipe_client_mod._load_win32_client_modules() == (
        fake_pipe,
        fake_pipe,
        fake_pywin,
    )
    assert build_pipe_security_attributes().bInheritHandle is False

    def _missing_mod(name: str) -> Any:
        raise ImportError(f"Missing {name}")

    monkeypatch.setattr(importlib, "import_module", _missing_mod)
    with pytest.raises(OSError, match="win32security"):
        build_pipe_security_attributes()
    with pytest.raises(OSError, match="pywin32 modules"):
        pipe_server_mod._load_win32_server_modules()
    with pytest.raises(OSError, match="pywin32 client"):
        pipe_client_mod._load_win32_client_modules()


def test_service_coordinator_bootstrap_cloud_offline_lock_and_ws_commands(
    tmp_path: Path,
) -> None:
    """Kiểm tra Service lắp ghép đầy đủ module, chạy offline & lệnh WS."""
    data_dir = tmp_path / "ProgramData" / "OpenGuardKids"
    cache = LocalCache(data_dir / "agent.db")
    cfg_mgr = AgentConfigManager(
        data_dir / "config.json",
        protect_fn=lambda b: b,
        unprotect_fn=lambda b: b,
        env={"OGK_SERVER_URL": "https://ogk-vps.example.com:8443"},
    )

    vn_tz = timezone(timedelta(hours=7))
    wall_epoch = datetime(2026, 12, 4, 14, 0, 0, tzinfo=vn_tz).timestamp()
    mono_state = {"now": 100.0}
    wall_state = {"now": wall_epoch}
    server_utc_state = {"now": wall_epoch}
    clock_guard = ClockGuard(
        cache=cache,
        monotonic_clock=lambda: mono_state["now"],
        wall_clock=lambda: wall_state["now"],
    )

    # Lưu sẵn policy offline trước khi khởi động (M5)
    grid = [[True] * BLOCKS_PER_DAY for _ in range(DAYS_PER_WEEK)]
    cache.save_policy(
        {
            "policy_version": 5,
            "daily_limit_minutes": 10,
            "weekend_limit_minutes": 20,
            "schedule_matrix": "".join(
                "1" if cell else "0" for row in grid for cell in row
            ),
            "blocked_app_hashes": [],
            "blocked_domains": ["tiktok.com"],
            "whitelist_domains": ["khanacademy.org"],
        }
    )
    today_str = clock_guard.effective_local_now().date().isoformat()
    cache.set_state(service_mod.STATE_KEY_ACTIVE_DATE, today_str)
    cache.set_float_state(service_mod.STATE_KEY_ACTIVE_SECONDS, 60.0)

    blocked_exe = tmp_path / "forbidden_game.exe"
    blocked_exe.write_bytes(b"FAKE-GAME-BINARY")
    app_blocker = AppBlocker()
    bad_hash = app_blocker.add_blocked_executable(blocked_exe)
    cache.save_policy(
        {
            "policy_version": 6,
            "daily_limit_minutes": 10,
            "weekend_limit_minutes": 20,
            "schedule_matrix": "1" * 336,
            "blocked_app_hashes": [bad_hash],
            "blocked_domains": ["tiktok.com"],
            "whitelist_domains": ["khanacademy.org"],
        }
    )

    class _FakeProc:
        """Tiến trình giả lập ứng dụng vi phạm để AppBlocker diệt."""

        def __init__(self, pid: int, name: str, exe: str) -> None:
            self.pid = pid
            self.info = {"pid": pid, "name": name, "exe": exe}
            self.killed = False

        def kill(self) -> None:
            self.killed = True

    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(
        "agent.enforcers.app_blocker.psutil.process_iter",
        lambda _attrs: [_FakeProc(9001, "word.exe", str(blocked_exe))],
    )

    tracker = TimeTracker(
        idle_threshold_sec=300.0,
        idle_provider=lambda: coordinator._read_user_idle(),
        clock=lambda: mono_state["now"],
    )
    warning_mgr = WarningManager(
        grace_period_sec=0.0,
        clock=lambda: mono_state["now"],
    )
    fallback_locks: list[str] = []
    dns_proxy = LocalDNSProxy(port=5353)

    def _record_fallback_lock() -> bool:
        fallback_locks.append("wts")
        return True

    health_calls = {"fail": False}

    def _fake_http_get(url: str, **_kwargs: Any) -> _FakeHttpResponse:
        assert url == "https://ogk-vps.example.com:8443/health"
        if health_calls["fail"]:
            raise requests.ConnectionError("Cloud VPS unreachable")
        utc_iso = (
            datetime.fromtimestamp(server_utc_state["now"], tz=timezone.utc)
            .isoformat()
            .replace("+00:00", "Z")
        )
        return _FakeHttpResponse(
            200, {"status": "healthy", "timestamp": utc_iso}
        )

    coordinator = AgentServiceCoordinator(
        data_dir=data_dir,
        config_manager=cfg_mgr,
        cache=cache,
        clock_guard=clock_guard,
        time_tracker=tracker,
        warning_manager=warning_mgr,
        app_blocker=app_blocker,
        dns_proxy=dns_proxy,
        http_get=_fake_http_get,
        comm_sync_fn=lambda _cfg: {
            "policy_version": 7,
            "daily_limit_minutes": 10,
            "weekend_limit_minutes": 20,
            "schedule_matrix": "1" * 336,
            "blocked_app_hashes": [bad_hash],
            "blocked_domains": ["tiktok.com", "discord.com"],
            "whitelist_domains": ["khanacademy.org"],
        },
        fallback_lock_fn=_record_fallback_lock,
        acl_applier=lambda d: AclResult(True, str(d), ("cmd",), 0, "ok"),
    )

    cfg = coordinator.bootstrap()
    assert cfg.server_hostname == "ogk-vps.example.com"
    assert "ogk-vps.example.com" in coordinator.dns_proxy.whitelist
    assert EMERGENCY_WHITELIST <= coordinator.dns_proxy.whitelist
    assert tracker.active_seconds == pytest.approx(60.0)
    assert coordinator.config is cfg
    assert coordinator.cache is cache

    # 1. Kết nối Cloud VPS thành công & áp dụng policy mới nhất
    assert coordinator.sync_cloud_health() is True
    assert coordinator.server_online is True
    assert cache.get_policy_version() == 7
    assert "discord.com" in dns_proxy.blacklist

    # 2. Hết hạn mức (60s + 540s = 600s) -> cảnh báo & khóa + diệt app
    mono_state["now"] += 540.0
    wall_state["now"] += 540.0
    server_utc_state["now"] += 540.0
    cycle_1 = coordinator.run_once()
    assert cycle_1["clock_tampered"] is False
    assert cycle_1["locked"] is True
    assert cycle_1["blocked_apps"] == 1
    assert len(fallback_locks) == 1

    # 3. Kết nối User Session qua Named Pipe -> chuyển sang ủy quyền Pipe
    ipc_client = NamedPipeClient(
        transport=InMemoryPipeChannel(coordinator.pipe_server)
    )
    bridge = UserSessionAgentBridge(
        ipc_client,
        idle_provider=lambda: 5.0,
        lock_fn=lambda: True,
    )
    sync_resp = bridge.poll_once()
    assert sync_resp["status"]["server_online"] is True
    assert len(sync_resp["notifications"]) >= 2

    # 4. Các lệnh khẩn cấp WebSocket: LOCK_NOW, UNLOCK, GRANT_TIME, SYNC_POLICY
    ack_lock = coordinator.handle_remote_command(
        {"action": "LOCK_NOW", "command_id": "c1", "reason": "Đến giờ ngủ"}
    )
    assert ack_lock["status"] == "EXECUTED"
    assert bridge.poll_once()["ok"] is True
    assert bridge.poll_once()["ok"] is True

    ack_unlock = coordinator.handle_remote_command(
        {"action": "UNLOCK", "command_id": "c2"}
    )
    assert ack_unlock["status"] == "EXECUTED"

    ack_grant = coordinator.handle_remote_command(
        {
            "action": "EXTEND_TIME",
            "params": {"minutes": 15, "command_id": "c3"},
        }
    )
    assert ack_grant["status"] == "EXECUTED"
    assert tracker.remaining_seconds == pytest.approx(900.0)

    assert (
        coordinator.handle_remote_command(
            {"action": "GRANT_TIME", "params": {"extra_minutes": 0}}
        )["status"]
        == "FAILED"
    )
    assert (
        coordinator.handle_remote_command({"action": "SYNC_POLICY"})["status"]
        == "EXECUTED"
    )
    assert (
        coordinator.handle_remote_command({"action": "UNKNOWN"})["status"]
        == "FAILED"
    )

    # 5. Sang ngày mới tự động reset bộ đếm ngày về 0s, rồi đếm tiếp 60s
    wall_state["now"] += 86_400.0
    server_utc_state["now"] += 86_400.0
    cycle_midnight = coordinator.run_once()
    assert cycle_midnight["active_seconds"] == pytest.approx(0.0)
    mono_state["now"] += 60.0
    wall_state["now"] += 60.0
    server_utc_state["now"] += 60.0
    cycle_next_day = coordinator.run_once()
    assert cycle_next_day["active_seconds"] == pytest.approx(60.0)

    # 6. Chỉnh lùi đồng hồ 3 giờ -> run_once khóa ngay, không tăng quota
    wall_state["now"] -= 10_800.0
    tamper_cycle = coordinator.run_once()
    assert tamper_cycle["clock_tampered"] is True
    assert tamper_cycle["locked"] is True
    # Chu kỳ lặp lại vẫn chặn tăng thời lượng và không spam trùng sự kiện
    assert coordinator.run_once()["clock_tampered"] is True
    # sync_cloud_health cũng phát hiện đồng hồ lệch khi Cloud trả UTC thật
    assert coordinator.sync_cloud_health() is True

    # 7. Mất kết nối Cloud VPS (M5 offline mode)
    health_calls["fail"] = True
    assert coordinator.sync_cloud_health() is False
    assert coordinator.server_online is False

    monkeypatch.undo()


def test_service_fail_closed_loops_runner_win32_and_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kiểm tra fail_closed, run_loop, background, Runner & CLI."""
    # Kiểm tra wts_disconnect_active_session với ctypes.windll giả lập
    _ = service_mod._get_windll()

    class _FakeWTSWinDLL:
        def __init__(self, sid: int, ok: int) -> None:
            self.kernel32 = types.SimpleNamespace(
                WTSGetActiveConsoleSessionId=lambda: sid
            )
            self.wtsapi32 = types.SimpleNamespace(
                WTSDisconnectSession=lambda _srv, _id, _wait: ok
            )

    assert wts_disconnect_active_session(
        windll=_FakeWTSWinDLL(0xFFFFFFFF, 1)
    ) is False
    assert wts_disconnect_active_session(windll=_FakeWTSWinDLL(1, 1)) is True

    monkeypatch.setattr(service_mod, "_get_windll", lambda: None)
    with pytest.raises(OSError, match="windll"):
        wts_disconnect_active_session()

    # fail_closed khi chưa có cache & HTTP trả lỗi 503 -> phải khóa máy
    locked_flags: list[bool] = []

    def _record_closed_lock() -> bool:
        locked_flags.append(True)
        return True

    coord_closed = AgentServiceCoordinator(
        data_dir=tmp_path / "closed",
        config_manager=AgentConfigManager(
            tmp_path / "closed" / "config.json",
            env={"OGK_FAIL_MODE": "fail_closed"},
        ),
        http_get=lambda _url, **_kw: _FakeHttpResponse(503, {}),
        comm_sync_fn=lambda _cfg: None,
        fallback_lock_fn=_record_closed_lock,
        acl_applier=lambda d: AclResult(True, str(d), ("cmd",), 0, "ok"),
    )
    assert coord_closed.sync_cloud_health() is False
    assert locked_flags == [True]

    # Tham số vòng lặp không hợp lệ & chạy run_loop / background
    with pytest.raises(ValueError, match="interval"):
        coord_closed.run_loop(interval_sec=-1.0)

    stop_evt = threading.Event()
    assert (
        coord_closed.run_loop(
            interval_sec=0.0, stop_event=stop_evt, max_cycles=2
        )
        == 2
    )

    coord_bg = AgentServiceCoordinator(
        data_dir=tmp_path / "bg",
        http_get=lambda _u, **_kw: _FakeHttpResponse(200, {}),
        fallback_lock_fn=lambda: True,
        acl_applier=lambda d: AclResult(True, str(d), ("cmd",), 0, "ok"),
    )
    monkeypatch.setattr(coord_bg.pipe_server, "start", lambda: None)
    monkeypatch.setattr(coord_bg.pipe_server, "stop", lambda **_kw: None)
    coord_bg.start_background(interval_sec=0.01)
    coord_bg.start_background(interval_sec=0.01)
    coord_bg.stop_background(timeout_sec=1.0)

    # WindowsServiceRunner & create_win32_service_class
    default_runner = WindowsServiceRunner()
    assert isinstance(default_runner.coordinator, AgentServiceCoordinator)

    runner = WindowsServiceRunner(coord_bg)
    assert runner.run(interval_sec=0.0, max_cycles=1) == 1
    runner.stop()

    statuses: list[int] = []
    logged: list[tuple[int, int, tuple[str, str]]] = []

    class _BaseFramework:
        def __init__(self, args: Any) -> None:
            self.args = args

        def ReportServiceStatus(self, status: int) -> None:
            statuses.append(status)

    fake_util = types.SimpleNamespace(
        ServiceFramework=_BaseFramework,
        HandleCommandLine=lambda cls: statuses.append(999 if cls else 0),
    )
    fake_svc = types.SimpleNamespace(SERVICE_STOP_PENDING=3)
    fake_mgr = types.SimpleNamespace(
        EVENTLOG_INFORMATION_TYPE=1,
        PYS_SERVICE_STARTED=2,
        LogMsg=lambda t, m, d: logged.append((t, m, d)),
    )

    svc_cls = create_win32_service_class(
        win32serviceutil_mod=fake_util,
        win32service_mod=fake_svc,
        servicemanager_mod=fake_mgr,
    )
    assert svc_cls._svc_name_ == SERVICE_NAME
    svc_inst = svc_cls(["ogk"])
    svc_inst._runner = WindowsServiceRunner(coord_bg)
    monkeypatch.setattr(
        svc_inst._runner, "run", lambda: 1
    )
    svc_inst.SvcDoRun()
    svc_inst.SvcStop()
    assert statuses == [3]
    assert logged[0][2] == (SERVICE_NAME, "")

    # Kiểm tra CLI main(): --configure-url, --once và --console
    cfg_dir = tmp_path / "cli_cfg"
    assert (
        service_mod.main(
            [
                "--configure-url",
                "https://vps.ogk.vn/",
                "--data-dir",
                str(cfg_dir),
            ]
        )
        == 0
    )
    saved_cfg = AgentConfigManager(cfg_dir / "config.json").load()
    assert saved_cfg.server_url == "https://vps.ogk.vn"

    monkeypatch.setattr(
        service_mod.requests,
        "get",
        lambda _u, **_kw: _FakeHttpResponse(200, {"status": "healthy"}),
    )
    assert (
        service_mod.main(
            [
                "--once",
                "--data-dir",
                str(tmp_path / "cli_once"),
                "--server-url",
                "https://cloud.ogk.vn",
            ]
        )
        == 0
    )
    assert (
        service_mod.main(
            [
                "--console",
                "--cycles",
                "1",
                "--data-dir",
                str(tmp_path / "cli2"),
            ]
        )
        == 0
    )

    # Kiểm tra CLI forwarding tới win32serviceutil & _try_build_win32_service
    fake_mods = {
        "win32serviceutil": fake_util,
        "win32service": fake_svc,
        "servicemanager": fake_mgr,
    }
    monkeypatch.setattr(sys, "argv", ["service.py", "install"])
    monkeypatch.setattr(
        importlib, "import_module", lambda name: fake_mods[name]
    )
    built_cls = service_mod._try_build_win32_service_class()
    assert built_cls is not None and built_cls._svc_name_ == SERVICE_NAME

    monkeypatch.setattr(service_mod, "OpenGuardKidsService", built_cls)
    assert service_mod.main(["install"]) == 0
    monkeypatch.setattr(service_mod, "OpenGuardKidsService", None)
    assert service_mod.main(["install"]) == 0
    assert 999 in statuses

    def _missing_scm(name: str) -> Any:
        raise ImportError(f"Missing {name}")

    monkeypatch.setattr(importlib, "import_module", _missing_scm)
    assert service_mod._try_build_win32_service_class() is None
    assert service_mod.main(["install"]) == 1
    with pytest.raises(OSError, match="pywin32 service modules"):
        create_win32_service_class()


def test_install_service_bat_contains_required_scm_and_acl_rules() -> None:
    """Xác minh file install_service.bat đủ OGK_SERVER_URL, icacls & M5 SCM."""
    bat_path = (
        Path(__file__).resolve().parents[2]
        / "agent"
        / "installer"
        / "install_service.bat"
    )
    content = bat_path.read_text(encoding="utf-8")
    assert "OGK_SERVER_URL" in content
    assert "--configure-url" in content
    assert "PYTHONPATH" in content
    assert "*S-1-5-18:(OI)(CI)F" in content
    assert "*S-1-5-32-544:(OI)(CI)F" in content
    assert "sc.exe failure" in content
    assert "restart/5000" in content
    assert "sc.exe failureflag" in content
    assert "OpenGuardKidsAgent" in content
