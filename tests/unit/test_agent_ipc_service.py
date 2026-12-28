"""
Kiểm thử đơn vị cho Nhiệm vụ 04/12 của TV1 (NT1, NT3, NT4, M5, Session 0):
- agent/ipc/pipe_server.py & agent/ipc/pipe_client.py
- agent/service.py & agent/installer/install_service.bat
"""

from __future__ import annotations

import contextlib
import importlib
import json
import logging
import re
import sqlite3
import sys
import threading
import types
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
import requests

from agent import service as service_mod
from agent.core.clock_guard import ClockGuard
from agent.core.config import AgentConfig, AgentConfigManager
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
    ERROR_BROKEN_PIPE,
    ERROR_MORE_DATA,
    ERROR_PIPE_CONNECTED,
    FILE_FLAG_FIRST_PIPE_INSTANCE,
    MAX_IPC_MESSAGE_BYTES,
    PIPE_CLIENT_ACCESS_MASK,
    PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_SDDL,
    InMemoryPipeChannel,
    NamedPipeServer,
    build_pipe_security_attributes,
    extract_winerror,
    read_pipe_message,
)
from agent.network.dns_proxy import (
    DEFAULT_BLACKLIST,
    EMERGENCY_WHITELIST,
    LocalDNSProxy,
)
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
    """Giả lập module pywintypes (error kế thừa Exception như thật)."""

    class error(Exception):
        """Ngoại lệ lỗi Win32 không kế thừa OSError."""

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
        self.open_modes: list[int] = []
        self.created_modes: list[int] = []
        self.wait_calls: list[tuple[str, int]] = []
        self.client_access_flags: list[int] = []
        self.closed_handles: list[int] = []
        self.disconnected_handles: list[int] = []
        self.connect_actions: list[Exception] = []
        self.read_chunks: list[tuple[int, bytes]] = []
        self.write_error: Exception | None = None
        self.incoming_payload = b'{"action":"PING"}'
        self.last_written: bytes = b""
        self.disconnect_raises = False

    def CreateNamedPipe(
        self,
        _name: str,
        open_mode: int,
        pipe_mode: int,
        _max_inst: int,
        _out_buf: int,
        _in_buf: int,
        _timeout: int,
        _sa: Any,
    ) -> int:
        """Ghi nhận open_mode/pipe_mode và trả về handle giả."""
        self.open_modes.append(open_mode)
        self.created_modes.append(pipe_mode)
        return 101

    def ConnectNamedPipe(self, _handle: int, _overlapped: Any) -> None:
        """Chấp nhận kết nối, ném lỗi giả lập hoặc chặn đợi tới wake."""
        self.connect_count += 1
        if self.connect_actions:
            raise self.connect_actions.pop(0)
        if self.block_on_connect is not None:
            self.entered_event.set()
            self.block_on_connect.wait(timeout=2.0)

    def DisconnectNamedPipe(self, handle: int) -> None:
        """Ghi nhận ngắt kết nối hoặc mô phỏng lỗi Win32 khi dọn dẹp."""
        self.disconnected_handles.append(handle)
        if self.disconnect_raises:
            raise _FakePyWinTypes.error(ERROR_BROKEN_PIPE, "Disconnected")

    def WaitNamedPipe(self, name: str, timeout_ms: int) -> None:
        """Ghi nhận lệnh chờ khi pipe đang bận (ERROR_PIPE_BUSY)."""
        self.wait_calls.append((name, timeout_ms))

    def CreateFile(
        self,
        _name: str,
        access: int,
        _share: int,
        _sa: Any,
        _disp: int,
        _flags: int,
        _tmpl: Any,
    ) -> int:
        """Mở handle phía client hoặc đánh thức Server bị block."""
        self.client_access_flags.append(access)
        if self.busy_once:
            self.busy_once = False
            raise _FakePyWinTypes.error(ERROR_PIPE_BUSY, "Pipe busy")
        if self.block_on_connect is not None:
            self.block_on_connect.set()
        return 202

    def SetNamedPipeHandleState(
        self, _handle: int, _mode: int, _max_cnt: Any, _timeout: Any
    ) -> None:
        """Thiết lập chế độ PIPE_READMODE_MESSAGE."""

    def ReadFile(self, handle: int, _max_bytes: int) -> tuple[int, bytes]:
        """Đọc dữ liệu yêu cầu (Server) hoặc phản hồi (Client)."""
        if self.read_chunks:
            return self.read_chunks.pop(0)
        if handle == 101:
            return (0, self.incoming_payload)
        assert self.server_obj is not None
        return (0, self.server_obj.handle_raw_message(self.last_written))

    def WriteFile(self, _handle: int, data: bytes) -> tuple[int, int]:
        """Ghi dữ liệu vào pipe giả lập."""
        if self.write_error is not None:
            err = self.write_error
            self.write_error = None
            raise err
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


@pytest.mark.parametrize("body", [b"not JSON", b"[]"])
def test_malformed_child_request_response_allows_retry(body: bytes) -> None:
    response = requests.Response()
    response.status_code = 422
    response._content = body
    assert not service_mod._is_child_request_validation_error(response)


def test_missing_windll_never_confirms_a_session_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delattr(pipe_client_mod.ctypes, "windll", raising=False)
    assert not pipe_client_mod.interactive_desktop()
    assert pipe_client_mod.session_not_confirmed_locked()
    assert not pipe_client_mod.confirmed_lock(
        lock_fn=lambda: True, sleep_fn=lambda _: None, polls=1
    )


def test_foreground_binary_and_usage_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import ctypes
    from unittest.mock import Mock

    monkeypatch.setattr(ctypes, "windll", None, raising=False)
    assert pipe_client_mod.foreground_executable() == ""
    dll = Mock()
    monkeypatch.setattr(ctypes, "windll", dll)
    dll.user32.GetForegroundWindow.return_value = 0
    assert pipe_client_mod.foreground_executable() == ""
    dll.user32.GetForegroundWindow.return_value = 42

    def set_pid(hwnd: Any, output: Any) -> None:
        ctypes.cast(output, ctypes.POINTER(ctypes.c_ulong))[0] = 321

    dll.user32.GetWindowThreadProcessId.side_effect = set_pid
    process = Mock()
    monkeypatch.setattr(pipe_client_mod.psutil, "Process", process)
    process.return_value.name.return_value = "Code.exe"
    assert pipe_client_mod.foreground_executable() == "Code.exe"
    process.assert_called_once_with(321)
    process.side_effect = pipe_client_mod.psutil.AccessDenied(321)
    assert pipe_client_mod.foreground_executable() == ""

    cache = LocalCache(tmp_path / "usage.db")

    def record_tick(second: int) -> int:
        return cache.enqueue_event(
            "app_usage",
            "Code.exe",
            duration_sec=1,
            timestamp=f"2026-12-12T10:30:{second:02d}Z",
            merge_usage=True,
        )

    first = record_tick(1)
    assert record_tick(2) == first
    reserved = cache.peek_pending_batch()
    assert reserved and reserved[1][0]["duration_sec"] == 2
    assert record_tick(3) != first
    assert cache.peek_pending_batch() == reserved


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

    # Kiểm thử server khi không có status_provider hoặc cache & max_queue_size
    with pytest.raises(ValueError, match="max_queue_size"):
        NamedPipeServer(max_queue_size=0)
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

    # Nếu sync_user_state lỗi OSError, ACK chưa gửi phải được giữ lại
    server.request_user_lock("Test retry ack", command_id="cmd_keep")
    bridge.poll_once()

    def _fail_once(_raw: bytes) -> bytes:
        raise OSError("Transient broken pipe")

    flaky_client = NamedPipeClient(transport=_fail_once)
    flaky_orig = bridge._client
    bridge._client = flaky_client
    with pytest.raises(OSError, match="Transient"):
        bridge.poll_once()
    bridge._client = flaky_orig
    bridge.poll_once()
    assert lock_acks[-1] == ("cmd_keep", True)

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
            {"action": "REQUEST_MORE_TIME", "requested_minutes": True}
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
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Kiểm tra Pipe SDDL 0x0012019B, pywintypes.error & ERROR_MORE_DATA."""
    assert "0x0012019B;;;AU" in PIPE_SDDL
    assert "GRGW" not in PIPE_SDDL

    fake_sec = _FakeWin32Security()
    fake_pywin = _FakePyWinTypes()
    sa = build_pipe_security_attributes(win32security_mod=fake_sec)
    assert sa.bInheritHandle is False
    assert fake_sec.converted_sddl == [PIPE_SDDL]

    server = NamedPipeServer(
        status_provider=lambda: {"policy_version": 7},
    )
    fake_pipe = _FakeWin32PipeAndFile(server, busy_once=True)
    server._win32_backend = (fake_pipe, fake_pipe, fake_sec, fake_pywin)

    # Kiểm tra ERROR_PIPE_CONNECTED (535) được coi là kết nối thành công
    fake_pipe.connect_actions.append(
        _FakePyWinTypes.error(ERROR_PIPE_CONNECTED, "Already connected")
    )
    assert server.serve_once() is True
    assert (fake_pipe.open_modes[0] & FILE_FLAG_FIRST_PIPE_INSTANCE) != 0
    assert (fake_pipe.created_modes[0] & PIPE_REJECT_REMOTE_CLIENTS) != 0
    assert fake_pipe.disconnected_handles == [101]
    assert fake_pipe.closed_handles == [101]

    # Khi ConnectNamedPipe gặp lỗi khác 535 -> phải ném lỗi ra ngoài
    fake_pipe.connect_actions.append(_FakePyWinTypes.error(5, "Access denied"))
    with pytest.raises(_FakePyWinTypes.error):
        server.serve_once()

    # Phân mảnh ERROR_MORE_DATA (234) & kiểm tra vượt MAX_IPC_MESSAGE_BYTES
    fake_pipe.read_chunks = [
        (ERROR_MORE_DATA, b'{"action":'),
        (0, b'"PING"}'),
    ]
    assert read_pipe_message(fake_pipe, 101) == b'{"action":"PING"}'
    assert (
        read_pipe_message(
            types.SimpleNamespace(ReadFile=lambda _h, _n: b'{"ok":true}'), 1
        )
        == b'{"ok":true}'
    )
    assert (
        extract_winerror(OSError(ERROR_PIPE_BUSY, "busy"))
        == ERROR_PIPE_BUSY
    )

    fake_pipe.read_chunks = [
        (ERROR_MORE_DATA, b"a" * MAX_IPC_MESSAGE_BYTES),
        (0, b"b"),
    ]
    with pytest.raises(ValueError, match="size limit"):
        read_pipe_message(fake_pipe, 101)

    # Nếu WriteFile lỗi giữa chừng khi SYNC_USER_STATE -> hoàn trả queue!
    server.push_warning(
        WarningEvent(
            event_kind="warning", reason="Còn 1 phút", remaining_seconds=60.0
        )
    )
    server.request_user_lock("Lock urgent", command_id="cmd_rollback")
    fake_pipe.incoming_payload = (
        b'{"action":"SYNC_USER_STATE","idle_seconds":1}'
    )
    fake_pipe.write_error = _FakePyWinTypes.error(ERROR_BROKEN_PIPE, "Broken")
    with pytest.raises(_FakePyWinTypes.error):
        server.serve_once()
    fake_pipe.incoming_payload = b'{"action":"PING"}'
    assert len(server._notifications) == 1
    assert len(server._user_commands) == 1
    server._notifications.clear()
    server._user_commands.clear()

    # Khi DisconnectNamedPipe gặp lỗi vẫn phải CloseHandle sạch sẽ
    fake_pipe.disconnect_raises = True
    assert server.serve_once() is True
    assert fake_pipe.closed_handles[-1] == 101

    # Kiểm thử _serve_loop() giữ handle cố định, chịu lỗi BROKEN_PIPE/pywin
    # và stop() tự đánh thức ConnectNamedPipe qua _wake_pipe_server()
    fake_pipe.disconnect_raises = False
    fake_pipe.busy_once = False
    fake_pipe.connect_actions.extend(
        [
            _FakePyWinTypes.error(ERROR_BROKEN_PIPE, "Client dropped"),
            _FakePyWinTypes.error(995, "Aborted I/O"),
        ]
    )
    release_pipe = threading.Event()
    fake_pipe.block_on_connect = release_pipe
    server.start()
    assert fake_pipe.entered_event.wait(timeout=2.0) is True
    server.start()
    server.stop(timeout_sec=2.0)
    assert PIPE_CLIENT_ACCESS_MASK in fake_pipe.client_access_flags

    # Kiểm thử nhánh break ngay trong _stop_event.wait(0.05) khi stop()
    server._stop_event.clear()
    fake_pipe.block_on_connect = None
    fake_pipe.connect_actions.append(
        _FakePyWinTypes.error(ERROR_BROKEN_PIPE, "Dropped right before stop")
    )
    stop_timer = threading.Timer(0.01, server._stop_event.set)
    stop_timer.start()
    server._serve_loop()
    stop_timer.join(timeout=1.0)
    server._stop_event.clear()

    # Kiểm thử Client Win32 với nhánh ERROR_PIPE_BUSY -> WaitNamedPipe -> retry
    fake_pipe.busy_once = True
    client = NamedPipeClient(
        win32_backend=(fake_pipe, fake_pipe, fake_pywin)
    )
    assert client.ping() is True
    assert len(fake_pipe.wait_calls) == 1
    assert 202 in fake_pipe.closed_handles

    # Nhánh lỗi Retry sau WaitNamedPipe & lỗi I/O pywintypes -> OSError
    calls = {"n": 0}

    def _busy_then_fail(*_args: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 1:
            raise _FakePyWinTypes.error(ERROR_PIPE_BUSY, "Busy")
        raise _FakePyWinTypes.error(2, "Missing after wait")

    monkeypatch.setattr(fake_pipe, "CreateFile", _busy_then_fail)
    assert client.ping() is False

    monkeypatch.setattr(fake_pipe, "CreateFile", lambda *_a: 202)
    fake_pipe.write_error = _FakePyWinTypes.error(109, "Write broken")
    assert client.ping() is False

    # Nhánh _wake_pipe_server bỏ qua an toàn khi CreateFile lỗi hoặc thiếu DLL
    def _raise_access_denied(*_args: Any) -> Any:
        raise _FakePyWinTypes.error(5, "Access Denied")

    monkeypatch.setattr(fake_pipe, "CreateFile", _raise_access_denied)
    server._wake_pipe_server()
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
        fake_pywin,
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
    server._win32_backend = None
    server._wake_pipe_server()
    with pytest.raises(OSError, match="win32security"):
        build_pipe_security_attributes()
    with pytest.raises(OSError, match="pywin32 modules"):
        pipe_server_mod._load_win32_server_modules()
    with pytest.raises(OSError, match="pywin32 client"):
        pipe_client_mod._load_win32_client_modules()

    # 5.4: _serve_loop() thoát êm khi thiếu pywin32 (không crash thread)
    with caplog.at_level(logging.WARNING, logger="OGK-PipeServer"):
        server.start()
        assert server._thread is not None
        server._thread.join(timeout=2.0)
    assert "pywin32 unavailable" in caplog.text
    server.stop()

    # 5.4: _serve_loop() retry có backoff khi CreateNamedPipe lỗi tạm thời
    retry_server = NamedPipeServer(
        status_provider=lambda: {"policy_version": 8},
        retry_initial_sec=0.005,
        retry_max_sec=0.01,
    )
    retry_pipe = _FakeWin32PipeAndFile(retry_server)
    create_attempts = {"n": 0}
    orig_create = retry_pipe.CreateNamedPipe

    def _flaky_create_pipe(*args: Any) -> int:
        create_attempts["n"] += 1
        if create_attempts["n"] <= 2:
            raise _FakePyWinTypes.error(5, "Previous pipe still closing")
        return orig_create(*args)

    monkeypatch.setattr(retry_pipe, "CreateNamedPipe", _flaky_create_pipe)
    monkeypatch.setattr(
        retry_pipe,
        "CloseHandle",
        lambda h: (
            (_ for _ in ()).throw(OSError("Close ignored"))
            if h == 101
            else None
        ),
    )
    retry_pipe.block_on_connect = threading.Event()
    retry_server._win32_backend = (
        retry_pipe,
        retry_pipe,
        fake_sec,
        fake_pywin,
    )
    retry_server.start()
    assert retry_pipe.entered_event.wait(timeout=2.0) is True
    assert create_attempts["n"] == 3
    retry_server.stop(timeout_sec=2.0)

    # Thoát êm nếu CreateNamedPipe lỗi liên tục rồi gọi stop()
    create_attempted = threading.Event()

    def _fail_create_pipe(*_args: Any) -> int:
        create_attempted.set()
        raise OSError("Access denied")

    fail_pipe = types.SimpleNamespace(
        PIPE_TYPE_MESSAGE=4,
        PIPE_READMODE_MESSAGE=2,
        PIPE_WAIT=0,
        PIPE_ACCESS_DUPLEX=3,
        CreateNamedPipe=_fail_create_pipe,
    )
    always_fail_server = NamedPipeServer(
        retry_initial_sec=0.5,
        retry_max_sec=0.5,
        win32_backend=(fail_pipe, fake_pipe, fake_sec, fake_pywin),
    )
    always_fail_server.start()
    assert create_attempted.wait(timeout=2.0) is True
    always_fail_server.stop(timeout_sec=2.0)

    always_fail_server._stop_event.set()
    always_fail_server._serve_loop()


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

    blocked_exe = tmp_path / "League of Legends.exe"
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
        lambda _attrs: [
            _FakeProc(9001, "League of Legends.exe", str(blocked_exe))
        ],
    )

    tracker = TimeTracker(
        idle_threshold_sec=300.0,
        idle_provider=lambda: 0.0,  # Simulated continuous input for quota test
        clock=lambda: mono_state["now"],
    )
    warning_mgr = WarningManager(
        grace_period_sec=0.0,
        clock=lambda: mono_state["now"],
    )
    fallback_locks: list[str] = []
    dns_proxy = LocalDNSProxy(port=0)

    def _record_fallback_lock() -> bool:
        fallback_locks.append("wts")
        return True

    health_calls = {"fail": False}

    def _fake_http_get(url: str, **_kwargs: Any) -> _FakeHttpResponse:
        assert url == "https://ogk-vps.example.com:8443/health"
        if health_calls["fail"]:
            raise requests.ConnectionError("Cloud VPS unreachable")
        utc_iso = (
            datetime.fromtimestamp(server_utc_state["now"], tz=UTC)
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
            "safesearch_enforced": False,
        },
        fallback_lock_fn=_record_fallback_lock,
        acl_applier=lambda d: AclResult(True, str(d), ("cmd",), 0, "ok"),
        manage_dns_proxy=True,
        user_session_ttl_sec=10.0,
        tamper_relock_cooldown_sec=5.0,
        state_flush_interval_sec=0.0,
        mono_clock=lambda: mono_state["now"],
    )

    cfg = coordinator.bootstrap()
    assert cfg.server_hostname == "ogk-vps.example.com"
    assert "ogk-vps.example.com" in coordinator.dns_proxy.whitelist
    assert EMERGENCY_WHITELIST <= coordinator.dns_proxy.whitelist
    assert tracker.active_seconds == pytest.approx(60.0)
    assert coordinator.config is cfg
    assert coordinator.cache is cache

    # P1-17: Policy lỗi KHÔNG được ghi đè cached_policy trên SQLite
    with pytest.raises(ValueError, match="schedule"):
        coordinator.apply_policy(
            {"policy_version": 99, "schedule_matrix": "x"}
        )
    assert cache.get_policy_version() == 6

    # Policy thiếu blocked_domains phải giữ nguyên blacklist hiện tại qua
    # restart (không ghi đè thành [] xuống 0 domain)
    fresh_dns = LocalDNSProxy(port=0)
    fresh_coord = AgentServiceCoordinator(
        data_dir=tmp_path / "omit_dom",
        dns_proxy=fresh_dns,
        acl_applier=lambda d: AclResult(True, str(d), ("cmd",), 0, "ok"),
    )
    fresh_coord.cache.save_policy(
        {"policy_version": 1, "whitelist_domains": ["khanacademy.org"]}
    )
    fresh_coord.bootstrap()
    assert DEFAULT_BLACKLIST <= fresh_dns.blacklist

    # 1. Kết nối Cloud VPS thành công, đồng bộ DNS blacklist & safesearch
    assert coordinator.sync_cloud_health() is True
    assert coordinator.server_online is True
    assert cache.get_policy_version() == 7
    assert "discord.com" in dns_proxy.blacklist
    assert dns_proxy.safesearch.enabled is False

    # P1-16: Sự kiện web_blocked từ DNS Proxy vào event_queue & popup NT4
    dns_proxy._record_blocked("discord.com", "A", "Blocked by test")

    # 2. Hết hạn mức (60s + 540s = 600s) -> cảnh báo & khóa + diệt app
    mono_state["now"] += 540.0
    wall_state["now"] += 540.0
    server_utc_state["now"] += 540.0
    cycle_1 = coordinator.run_once()
    assert cycle_1["clock_tampered"] is False
    assert cycle_1["locked"] is True
    assert cycle_1["blocked_apps"] == 1
    assert dns_proxy._quota_exceeded is True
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
    original_lock = coordinator.pipe_server.request_user_lock

    def deliver_and_confirm(reason: str, *, command_id: str = "") -> None:
        original_lock(reason, command_id=command_id)
        bridge.poll_once()
        bridge.poll_once()

    monkeypatch.setattr(
        coordinator.pipe_server, "request_user_lock", deliver_and_confirm
    )
    sync_resp = bridge.poll_once()
    assert sync_resp["status"]["server_online"] is True
    assert len(sync_resp["notifications"]) >= 3

    # 4. Các lệnh khẩn cấp WebSocket: LOCK_NOW (kèm grace), UNLOCK, GRANT_TIME
    for bad_grace in ("bad", False, -1):
        assert (
            coordinator.handle_remote_command(
                {
                    "action": "LOCK_NOW",
                    "params": {"grace_period_sec": bad_grace},
                }
            )["status"]
            == "FAILED"
        )

    ack_grace = coordinator.handle_remote_command(
        {
            "action": "LOCK_NOW",
            "command_id": "c_grace",
            "params": {"grace_period_sec": 2},
        }
    )
    assert ack_grace["status"] == "SCHEDULED"
    assert coordinator.run_once()["locked"] is False
    mono_state["now"] += 2.0
    wall_state["now"] += 2.0
    server_utc_state["now"] += 2.0
    assert coordinator.run_once()["locked"] is True

    # Duy trì _manual_locked theo cooldown (không spam screen_locked) rồi mở
    sql_locks = (
        "SELECT COUNT(*) FROM event_queue "
        "WHERE event_type='screen_locked';"
    )
    with contextlib.closing(sqlite3.connect(cache.db_path)) as conn:
        manual_locks_before = conn.execute(sql_locks).fetchone()[0]
    mono_state["now"] += 6.0
    wall_state["now"] += 6.0
    server_utc_state["now"] += 6.0
    assert coordinator.run_once()["locked"] is True
    with contextlib.closing(sqlite3.connect(cache.db_path)) as conn:
        manual_locks_after = conn.execute(sql_locks).fetchone()[0]
    assert manual_locks_after == manual_locks_before

    ack_lock = coordinator.handle_remote_command(
        {"action": "LOCK_NOW", "command_id": "c1", "reason": "Đến giờ ngủ"}
    )
    assert ack_lock["status"] == "EXECUTED"
    assert (
        coordinator.handle_remote_command(
            {"action": "LOCK_NOW", "params": {"grace_period_sec": "0"}}
        )["status"]
        == "EXECUTED"
    )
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
    assert tracker.remaining_seconds == pytest.approx(892.0)

    # P1-18: Khởi tạo coordinator mới sau restart giữ nguyên bonus_seconds
    restarted_coord = AgentServiceCoordinator(
        data_dir=data_dir,
        config_manager=cfg_mgr,
        cache=cache,
        clock_guard=ClockGuard(
            cache=cache,
            monotonic_clock=lambda: mono_state["now"],
            wall_clock=lambda: wall_state["now"],
        ),
        acl_applier=lambda d: AclResult(True, str(d), ("cmd",), 0, "ok"),
    )
    restarted_coord.bootstrap()
    assert restarted_coord._time_tracker.bonus_seconds == pytest.approx(
        900.0
    )

    for bad_mins in (0, True, "not_int"):
        assert (
            coordinator.handle_remote_command(
                {"action": "GRANT_TIME", "params": {"extra_minutes": bad_mins}}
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
    mono_state["now"] += 86_400.0
    wall_state["now"] += 86_400.0
    server_utc_state["now"] += 86_400.0
    assert bridge.poll_once()["ok"] is True
    cycle_midnight = coordinator.run_once()
    assert cycle_midnight["active_seconds"] == pytest.approx(0.0)
    mono_state["now"] += 60.0
    wall_state["now"] += 60.0
    server_utc_state["now"] += 60.0
    cycle_next_day = coordinator.run_once()
    assert cycle_next_day["active_seconds"] == pytest.approx(60.0)

    # 6. P1-03 & P1-05 & 5.6: Chỉnh lùi đồng hồ 3 giờ -> UTC tin cậy,
    # chu kỳ 2 trong cooldown vẫn đếm monotonic & diệt app,
    # chu kỳ 3 hết cooldown tự khóa lại nhưng không spam screen_locked!
    wall_state["now"] -= 10_800.0
    tamper_cycle_1 = coordinator.run_once()
    assert tamper_cycle_1["clock_tampered"] is True
    assert tamper_cycle_1["locked"] is True
    pending_batch = cache.peek_pending_batch(limit=50)
    assert pending_batch is not None
    locked_events = [
        e for e in pending_batch[1] if e["event_type"] == "screen_locked"
    ]
    assert locked_events[-1]["timestamp"].startswith("2026-12-05")
    app_events = [
        e for e in pending_batch[1] if e["event_type"] == "app_blocked"
    ]
    assert any(
        e["subject"] == "League_of_Legends.exe" for e in app_events
    )
    with contextlib.closing(sqlite3.connect(cache.db_path)) as conn:
        tamper_locks_before = conn.execute(sql_locks).fetchone()[0]

    mono_state["now"] += 2.0
    tamper_cycle_2 = coordinator.run_once()
    assert tamper_cycle_2["clock_tampered"] is True
    assert tamper_cycle_2["locked"] is False
    assert tamper_cycle_2["blocked_apps"] == 1
    assert tamper_cycle_2["active_seconds"] == pytest.approx(62.0)

    mono_state["now"] += 6.0
    tamper_cycle_3 = coordinator.run_once()
    assert tamper_cycle_3["clock_tampered"] is True
    assert tamper_cycle_3["locked"] is True
    with contextlib.closing(sqlite3.connect(cache.db_path)) as conn:
        tamper_locks_after = conn.execute(sql_locks).fetchone()[0]
    assert tamper_locks_after == tamper_locks_before

    # P1-14: Quá hạn TTL User Session (tray_app bị tắt) -> fallback WTS
    mono_state["now"] += 20.0
    before_fallback = len(fallback_locks)
    assert coordinator._perform_lock() is True
    assert len(fallback_locks) == before_fallback + 1

    # sync_cloud_health cũng phát hiện đồng hồ lệch khi Cloud trả UTC thật,
    # sau khi chỉnh lại giờ chuẩn thì phục hồi sạch
    assert coordinator.sync_cloud_health() is True
    wall_state["now"] = server_utc_state["now"]
    assert coordinator.sync_cloud_health() is True
    active_before_fwd = coordinator.run_once()["active_seconds"]

    # 7. Mất kết nối Cloud VPS (M5 offline) & chống đẩy tiến +24h reset quota
    health_calls["fail"] = True
    assert coordinator.sync_cloud_health() is False
    assert coordinator.server_online is False

    mono_state["now"] += 1.0
    wall_state["now"] += 86_400.0
    fwd_cycle = coordinator.run_once()
    assert fwd_cycle["clock_tampered"] is True
    assert fwd_cycle["locked"] is True
    assert fwd_cycle["active_seconds"] > active_before_fwd

    # P1-17: Cached policy hỏng trong SQLite không làm crash bootstrap
    with contextlib.closing(sqlite3.connect(cache.db_path)) as conn, conn:
        conn.execute(
            "UPDATE cached_policy SET schedule_matrix = 'corrupted';"
        )
    assert (
        restarted_coord.bootstrap().server_url
        == "https://ogk-vps.example.com:8443"
    )

    monkeypatch.undo()


def test_service_fail_closed_loops_runner_win32_and_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kiểm tra fail_closed, offline_max_days, DNS lifecycle & Runner."""
    monkeypatch.setenv("PROGRAMDATA", str(tmp_path / "sys_programdata"))

    with pytest.raises(ValueError, match="timing intervals"):
        AgentServiceCoordinator(
            data_dir=tmp_path / "bad_timing",
            user_session_ttl_sec=-1.0,
        )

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

    health_resp = _FakeHttpResponse(503, {})
    coord_closed = AgentServiceCoordinator(
        data_dir=tmp_path / "closed",
        config_manager=AgentConfigManager(
            tmp_path / "closed" / "config.json",
            env={"OGK_FAIL_MODE": "fail_closed", "OGK_OFFLINE_MAX_DAYS": "1"},
        ),
        http_get=lambda _url, **_kw: health_resp,
        comm_sync_fn=lambda _cfg: None,
        fallback_lock_fn=_record_closed_lock,
        acl_applier=lambda d: AclResult(True, str(d), ("cmd",), 0, "ok"),
    )
    assert coord_closed.sync_cloud_health() is False
    assert locked_flags == [True]

    # HTTP 200 nhưng {"status": "unhealthy"} vẫn coi là Cloud offline (P1-19)
    health_resp = _FakeHttpResponse(200, {"status": "unhealthy"})
    coord_closed._http_get = lambda _url, **_kw: _FakeHttpResponse(
        200, {"status": "unhealthy"}
    )
    assert coord_closed.sync_cloud_health() is False
    assert coord_closed.server_online is False

    # Quá hạn offline_max_days=1 với policy đã cache:
    # fail_closed phải khóa bảo vệ; fail_open gửi thông báo offline_expired
    coord_closed.cache.save_policy({"policy_version": 2})
    old_online = (
        coord_closed._clock_guard.effective_utc_now().timestamp()
        - (2 * 86_400.0)
    )
    coord_closed.cache.set_float_state(
        service_mod.STATE_KEY_LAST_ONLINE_UTC, old_online
    )
    assert coord_closed.sync_cloud_health() is False
    assert len(locked_flags) == 3

    coord_open = AgentServiceCoordinator(
        data_dir=tmp_path / "open_exp",
        config_manager=AgentConfigManager(
            tmp_path / "open_exp" / "config.json",
            env={"OGK_FAIL_MODE": "fail_open", "OGK_OFFLINE_MAX_DAYS": "1"},
        ),
        http_get=lambda _url, **_kw: _FakeHttpResponse(503, {}),
        acl_applier=lambda d: AclResult(True, str(d), ("cmd",), 0, "ok"),
    )
    coord_open.cache.save_policy({"policy_version": 2})
    coord_open.cache.set_float_state(
        service_mod.STATE_KEY_LAST_ONLINE_UTC, old_online
    )
    assert coord_open.sync_cloud_health() is False
    assert len(coord_open.pipe_server._notifications) == 1
    assert coord_open.pipe_server._notifications[0].kind == "offline_expired"
    # Lần kế tiếp không gửi trùng thông báo hết hạn offline
    assert coord_open.sync_cloud_health() is False
    assert len(coord_open.pipe_server._notifications) == 1

    # Tham số vòng lặp không hợp lệ & run_loop tự chịu ngoại lệ ở chu kỳ (E2)
    with pytest.raises(ValueError, match="interval"):
        coord_closed.run_loop(interval_sec=-1.0)

    stop_evt = threading.Event()
    assert (
        coord_closed.run_loop(
            interval_sec=0.0, stop_event=stop_evt, max_cycles=2
        )
        == 2
    )

    boom_coord = AgentServiceCoordinator(
        data_dir=tmp_path / "boom",
        http_get=lambda _u, **_kw: _FakeHttpResponse(200, {}),
        fallback_lock_fn=lambda: True,
        acl_applier=lambda d: AclResult(True, str(d), ("cmd",), 0, "ok"),
        manage_dns_proxy=False,
    )
    monkeypatch.setattr(
        boom_coord,
        "run_once",
        lambda: (_ for _ in ()).throw(RuntimeError("Transient loop bug")),
    )
    assert boom_coord.run_loop(interval_sec=0.0, max_cycles=2) == 2

    # Vòng đời DNS Proxy (bind port=0 thật, lỗi PermissionError, và timeout)
    coord_bg = AgentServiceCoordinator(
        data_dir=tmp_path / "bg",
        dns_proxy=LocalDNSProxy(port=0),
        http_get=lambda _u, **_kw: _FakeHttpResponse(200, {}),
        fallback_lock_fn=lambda: True,
        acl_applier=lambda d: AclResult(True, str(d), ("cmd",), 0, "ok"),
    )
    monkeypatch.setattr(coord_bg.pipe_server, "start", lambda: None)
    monkeypatch.setattr(coord_bg.pipe_server, "stop", lambda **_kw: None)
    coord_bg.start_background(interval_sec=0.01)
    coord_bg.start_background(interval_sec=0.01)
    coord_bg.start_dns_proxy()
    assert coord_bg.dns_proxy.bound_port > 0
    coord_bg.stop_background(timeout_sec=1.0)

    # Nhánh PermissionError và timeout chờ ready ở start_dns_proxy
    coord_dns_err = AgentServiceCoordinator(
        data_dir=tmp_path / "dns_err",
        acl_applier=lambda d: AclResult(True, str(d), ("cmd",), 0, "ok"),
    )
    monkeypatch.setattr(
        coord_dns_err.dns_proxy,
        "start",
        lambda: (_ for _ in ()).throw(PermissionError("Port 53 denied")),
    )
    coord_dns_err.start_dns_proxy()
    coord_dns_err.stop_dns_proxy()

    slow_done = threading.Event()
    coord_dns_slow = AgentServiceCoordinator(
        data_dir=tmp_path / "dns_slow",
        acl_applier=lambda d: AclResult(True, str(d), ("cmd",), 0, "ok"),
    )
    monkeypatch.setattr(
        coord_dns_slow.dns_proxy, "start", lambda: slow_done.wait(timeout=1.0)
    )
    monkeypatch.setattr(coord_dns_slow.dns_proxy, "stop", slow_done.set)
    coord_dns_slow.start_dns_proxy(ready_timeout_sec=0.04)
    coord_dns_slow.stop_dns_proxy()

    coord_no_dns = AgentServiceCoordinator(
        data_dir=tmp_path / "no_dns",
        manage_dns_proxy=False,
        acl_applier=lambda d: AclResult(True, str(d), ("cmd",), 0, "ok"),
    )
    coord_no_dns.start_dns_proxy()
    monkeypatch.setattr(
        coord_no_dns.dns_proxy,
        "stop",
        lambda: (_ for _ in ()).throw(AssertionError("Should not stop")),
    )
    coord_no_dns.stop_dns_proxy()

    # WindowsServiceRunner (P1-21 đã cô lập PROGRAMDATA) & Win32 Service class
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
    assert svc_cls._exe_name_ == sys.executable
    expected_svc_path = Path(service_mod.__file__).resolve()
    assert svc_cls._exe_args_ == f'-I -B "{expected_svc_path}" --scm'
    svc_inst = svc_cls(["ogk"])
    svc_inst._runner = WindowsServiceRunner(coord_bg)
    monkeypatch.setattr(svc_inst._runner, "run", lambda: 1)
    svc_inst.SvcDoRun()
    svc_inst.SvcStop()
    assert statuses == [3]
    assert logged[0][2] == (SERVICE_NAME, "")

    # Kiểm tra CLI main(): --configure-url, --once và --console
    # Keep the temporary CLI directory accessible to the pytest user.
    monkeypatch.setattr(
        service_mod,
        "apply_directory_acl",
        lambda d: AclResult(True, str(d), ("cmd",), 0, "ok"),
    )
    cfg_dir = tmp_path / "cli_cfg"
    monkeypatch.setenv("OGK_SERVER_URL", "https://ambient.ogk.vn")
    monkeypatch.setenv("OGK_FAIL_MODE", "fail_closed")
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
    saved_cfg = AgentConfigManager(cfg_dir / "config.json").load(
        apply_env=False
    )
    assert saved_cfg.server_url == "https://vps.ogk.vn"
    assert saved_cfg.fail_mode == "fail_open"
    assert (
        AgentConfigManager(cfg_dir / "config.json", env={}).load().server_url
        == "https://vps.ogk.vn"
    )
    monkeypatch.delenv("OGK_SERVER_URL", raising=False)
    monkeypatch.delenv("OGK_FAIL_MODE", raising=False)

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
    monkeypatch.setattr(
        service_mod.LocalDNSProxy,
        "start",
        lambda _self: (_ for _ in ()).throw(PermissionError("no port 53")),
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


def test_scm_dispatches_registered_service(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agent import service

    calls = []
    manager = types.SimpleNamespace(
        Initialize=lambda: calls.append("init"),
        PrepareToHostSingle=calls.append,
        StartServiceCtrlDispatcher=lambda: calls.append("dispatch"),
    )
    monkeypatch.setitem(sys.modules, "servicemanager", manager)
    monkeypatch.setattr(service, "OpenGuardKidsService", object)
    assert service.main(["--scm"]) == 0
    assert calls == ["init", object, "dispatch"]


def test_install_service_bat_contains_required_scm_and_acl_rules() -> None:
    """Xác minh install_service.bat khóa ACL trước, /T, STOPPED & SCM M5."""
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
    assert "/remove:g" in content
    assert "/T" in content
    assert "STOPPED" in content
    assert "CFG_ERR" in content
    assert content.index("icacls") < content.index("--configure-url")
    assert "sc.exe failure" in content
    assert "restart/5000" in content
    assert "sc.exe failureflag" in content
    assert "OpenGuardKidsAgent" in content
    assert "if %errorlevel% neq 0 goto wait_stop_done" in content

    # Đảm bảo không có nhãn :label nằm trong khối (...) và mọi goto đều hợp lệ
    block_depth = 0
    defined_labels: set[str] = set()
    goto_targets: set[str] = set()
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.upper().startswith("REM "):
            continue
        if line.startswith(":"):
            assert block_depth == 0, f"Label inside (...) block: {line}"
            defined_labels.add(line[1:].split()[0].lower())
            continue
        unquoted = re.sub(r'"[^"]*"', "", line)
        lower_line = unquoted.lower()
        if "goto " in lower_line:
            goto_targets.add(lower_line.split("goto ", 1)[1].split()[0])
        if unquoted.startswith(")"):
            block_depth -= 1
            assert block_depth >= 0
        if unquoted.endswith("("):
            block_depth += 1
    assert block_depth == 0
    assert goto_targets <= defined_labels


def test_service_comm_tls_acl_recovery_purge_and_cli_pair(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Phủ nhánh phục hồi ACL SQLite, comm/TLS, PURGE_LOCAL_DATA và --pair."""
    # 1. OperationalError khi mở LocalCache -> tự gọi acl_applier và mở lại
    orig_cache_cls = service_mod.LocalCache
    cache_calls = {"n": 0}

    def _flaky_cache(path: Path) -> Any:
        cache_calls["n"] += 1
        if cache_calls["n"] == 1:
            raise sqlite3.OperationalError("unable to open database file")
        return orig_cache_cls(path)

    acl_fix_calls: list[Path] = []

    def _record_acl(d: str | Path) -> AclResult:
        acl_fix_calls.append(Path(d))
        return AclResult(True, str(d), ("icacls",), 0, "ok")

    monkeypatch.setattr(service_mod, "LocalCache", _flaky_cache)
    recovered = AgentServiceCoordinator(
        data_dir=tmp_path / "acl_recover",
        acl_applier=_record_acl,
        manage_dns_proxy=False,
    )
    assert len(acl_fix_calls) == 1
    assert recovered.cache is not None
    monkeypatch.undo()

    # 2. Lazily constructed comm/adapter clients, _probe_health_response HTTPS,
    #    _on_dns_tamper, apply_policy quota/schedule & PURGE_LOCAL_DATA
    from agent.comm import EnrollResult, TlsPinningConfig
    from agent.network.adapter_guard import AdapterCheckRecord

    cfg_dir = tmp_path / "enrolled_svc"
    cfg_mgr = AgentConfigManager(
        cfg_dir / "config.json",
        protect_fn=lambda value: value,
        unprotect_fn=lambda value: value,
        env={"OGK_SERVER_URL": "https://ogk.example.com"},
    )
    cfg_mgr.save(
        AgentConfig(
            server_url="https://ogk.example.com",
            device_id="dev_svc_1",
            access_token="tok_1",
            refresh_token="ref_1",
            hmac_secret="a" * 64,
        )
    )
    coord = AgentServiceCoordinator(
        data_dir=cfg_dir,
        config_manager=cfg_mgr,
        dns_proxy=LocalDNSProxy(
            port=0,
            resolve_safesearch_target=False,
            auto_whitelist_server=False,
        ),
        tls_config=TlsPinningConfig.for_letsencrypt_cloud(),
        acl_applier=lambda d: AclResult(True, str(d), ("icacls",), 0, "ok"),
        manage_dns_proxy=False,
    )
    assert len(coord._get_device_fingerprint()) == 64
    assert coord._get_enroll_client() is not None
    assert coord._get_heartbeat_client() is not None
    assert coord._get_ws_client() is not None
    assert coord._get_adapter_guard() is not None

    monkeypatch.setattr(
        coord._enroll_client,
        "refresh_tokens",
        lambda: cfg_mgr.load(),
    )
    hb_refresh = coord._get_heartbeat_client()._refresh_token_fn
    assert hb_refresh is not None
    assert hb_refresh() == cfg_mgr.load()
    ws_refresh = coord._get_ws_client()._refresh_token_fn
    assert ws_refresh is not None
    assert ws_refresh() == cfg_mgr.load()

    coord._on_hb_policy_updated(
        {
            "child_id": 1,
            "policy_version": 2,
            "daily_limit_minutes": 60,
            "weekend_limit_minutes": 90,
            "quota_limited_domains": ["roblox.com"],
            "schedule_limited_domains": ["twitch.tv"],
        }
    )
    assert "roblox.com" in coord.dns_proxy.quota_limited
    assert "twitch.tv" in coord.dns_proxy.schedule_limited

    # _probe_health_response với build_pinned_requests_session giả lập
    @contextlib.contextmanager
    def _fake_sess(_tls: Any) -> Any:
        yield types.SimpleNamespace(
            get=lambda _u, timeout=5.0: _FakeHttpResponse(
                200, {"status": "healthy"}
            )
        )

    monkeypatch.setattr(
        service_mod, "build_pinned_requests_session", _fake_sess
    )
    monkeypatch.setattr(
        coord._heartbeat_client, "exchange",
        lambda cfg, *_args: (cfg, {"pending_commands": []}),
    )
    monkeypatch.setattr(
        coord._heartbeat_client,
        "as_comm_sync_callback",
        lambda: (lambda _cfg: {"policy_version": 3, "blocked_domains": []}),
    )
    assert coord.sync_cloud_health() is True

    # _on_dns_tamper
    coord._on_dns_tamper(
        AdapterCheckRecord(
            adapter_name="Wi-Fi",
            observed_dns=("8.8.8.8",),
            expected_dns="127.0.0.1",
            tampered=True,
            restored=True,
            recovery_ms=50.0,
            within_sla=True,
            timestamp="2026-12-10T00:00:00Z",
        )
    )
    assert coord.cache.count_pending_events() >= 1
    assert any(
        n.kind == "dns_tampered" for n in coord.pipe_server._notifications
    )

    # PURGE_LOCAL_DATA (queues_only / all / invalid)
    assert (
        coord.handle_remote_command(
            {"action": "PURGE_LOCAL_DATA", "params": {"scope": "bad"}}
        )["status"]
        == "FAILED"
    )
    assert (
        coord.handle_remote_command(
            {"action": "PURGE_LOCAL_DATA", "params": {"scope": "queues_only"}}
        )["status"]
        == "EXECUTED"
    )
    assert coord.cache.count_pending_events() == 0
    coord.cache.save_policy({"policy_version": 3})
    assert (
        coord.handle_remote_command(
            {"action": "PURGE_LOCAL_DATA", "params": {"scope": "all"}}
        )["status"]
        == "EXECUTED"
    )
    assert coord.cache.load_policy() is None

    # Vòng đời _start_auxiliary_services khi bật manage_adapter_guard=True
    started: list[str] = []
    coord._manage_adapter_guard = True
    monkeypatch.setattr(
        coord._adapter_guard, "release_local_dns", lambda: None
    )
    monkeypatch.setattr(
        coord._ws_client, "start", lambda: started.append("ws_start")
    )
    monkeypatch.setattr(
        coord._ws_client,
        "stop",
        lambda **_kw: started.append("ws_stop"),
    )
    monkeypatch.setattr(
        coord._adapter_guard, "start", lambda: started.append("ag_start")
    )
    monkeypatch.setattr(
        coord._adapter_guard,
        "stop",
        lambda **_kw: started.append("ag_stop"),
    )
    monkeypatch.setattr(coord.pipe_server, "start", lambda: None)
    monkeypatch.setattr(coord.pipe_server, "stop", lambda **_kw: None)
    coord._start_auxiliary_services()
    coord._stop_auxiliary_services(timeout_sec=0.1)
    assert started == ["ws_start", "ag_start", "ag_stop", "ws_stop"]
    coord._manage_dns_proxy = True
    monkeypatch.setattr(coord, "start_dns_proxy", lambda: None)
    monkeypatch.setattr(
        coord.dns_proxy, "wait_until_ready", lambda timeout: False
    )
    coord._start_monitoring()
    assert started.count("ag_start") == 1

    # CLI --pair thành công & thất bại
    pair_dir = tmp_path / "cli_pair"
    monkeypatch.setattr(
        service_mod,
        "apply_directory_acl",
        lambda d: AclResult(True, str(d), ("icacls",), 0, "ok"),
    )

    class _FakeEnroll:
        def __init__(self, *_a: Any, **_kw: Any) -> None:
            pass

        def pair(
            self, pin: str, server_url: str | None = None
        ) -> EnrollResult:
            if pin == "00000000":
                raise service_mod.EnrollmentError("Invalid PIN")
            return EnrollResult(
                device_id="dev_pair",
                child_id=5,
                hostname="WIN-PC",
                os_version="Windows 11",
                access_token="t",
                refresh_token="r",
                expires_in=900,
                policy_version=1,
                server_url=server_url or "https://ogk.example.com",
                device_fingerprint="a" * 64,
                hmac_secret="h" * 64,
            )

    monkeypatch.setattr(service_mod, "EnrollClient", _FakeEnroll)
    assert (
        service_mod.main(
            [
                "--pair",
                "12345678",
                "--server-url",
                "https://ogk.example.com",
                "--data-dir",
                str(pair_dir),
            ]
        )
        == 0
    )
    assert (
        service_mod.main(
            ["--pair", "00000000", "--data-dir", str(pair_dir)]
        )
        == 1
    )
