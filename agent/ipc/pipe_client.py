"""
OpenGuard Kids - Kênh IPC Named Pipe Client chạy tại User Session (NT1/NT3).
Phân hệ: agent/ipc/pipe_client.py (TV1 - Thức).

Tuân thủ:
- Vượt rào Session 0 Isolation: Tray UI chạy trong phiên đăng nhập của trẻ
  đọc thời gian idle từ GetLastInputInfo, gửi về Service qua Named Pipe,
  nhận lệnh khóa màn hình LockWorkStation, popup cảnh báo 10/5/1p, lý do
  chặn (NT4) và gửi yêu cầu 'Xin thêm giờ' / 'Báo chặn nhầm' (NT3).
- Mở Pipe bằng quyền hạt mịn PIPE_CLIENT_ACCESS_MASK (0x0012019B), không
  dùng GENERIC_WRITE (tránh bị từ chối khi đã tước FILE_CREATE_PIPE_INSTANCE).
"""

from __future__ import annotations

import ctypes
import importlib
import json
import logging
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any

import psutil

from agent.core.time_tracker import get_idle_seconds
from agent.enforcers.lock import lock_workstation
from agent.ipc.pipe_server import (
    DEFAULT_PIPE_NAME,
    MAX_IPC_MESSAGE_BYTES,
    PIPE_CLIENT_ACCESS_MASK,
    extract_winerror,
    read_pipe_message,
)

logger = logging.getLogger("OGK-PipeClient")

ERROR_PIPE_BUSY: int = 231


def interactive_desktop(
    *,
    windll: Any | None = None,
    wts_module: Any | None = None,
) -> bool:
    """Only the unlocked, active Windows session may accrue usage."""
    dll = getattr(ctypes, "windll", None) if windll is None else windll
    if dll is None:
        return False
    try:
        wts = (
            importlib.import_module("win32ts")
            if wts_module is None
            else wts_module
        )
        state = wts.WTSQuerySessionInformation(
            wts.WTS_CURRENT_SERVER_HANDLE,
            wts.WTS_CURRENT_SESSION,
            wts.WTSConnectState,
        )
        if state != wts.WTSActive:
            return False
    except (ImportError, OSError):
        return False

    user = dll.user32
    user.OpenInputDesktop.restype = ctypes.c_void_p
    handle = user.OpenInputDesktop(0, False, 0x0001)  # DESKTOP_READOBJECTS
    if not handle:
        return False
    desktop = ctypes.c_void_p(handle)
    try:
        name = ctypes.create_unicode_buffer(256)
        size = ctypes.c_ulong()
        ok = bool(
            user.GetUserObjectInformationW(
                desktop, 2, name, ctypes.sizeof(name), ctypes.byref(size)
            )
        )
        return ok and name.value.casefold() == "default"
    finally:
        user.CloseDesktop(desktop)


def session_not_confirmed_locked(wts: Any = None) -> bool:
    """Windows 10/11 x64 WTSINFOEX_LEVEL1.SessionFlags must confirm lock.

    A missing desktop handle (e.g. UAC secure desktop) is insufficient.
    Read only the prefix of WTSINFOEXW, never the user names or timestamps.
    """
    if wts is None:
        dll = getattr(ctypes, "windll", None)
        if dll is None:
            return True
        wts = dll.wtsapi32
    buffer = ctypes.c_void_p()
    size = ctypes.c_uint32()
    if not wts.WTSQuerySessionInformationW(
        0, -1, 25, ctypes.byref(buffer), ctypes.byref(size)
    ):
        return True
    try:
        # DWORD Level, x64 alignment, SessionId, SessionState, SessionFlags.
        if size.value < 20 or not buffer.value:
            return True
        fields = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_uint32))
        return fields[0] != 1 or fields[4] != 0
    finally:
        wts.WTSFreeMemory(buffer)


def confirmed_lock(
    *,
    lock_fn: Callable[[], bool] = lock_workstation,
    active_fn: Callable[[], bool] = session_not_confirmed_locked,
    sleep_fn: Callable[[float], None] = time.sleep,
    polls: int = 20,
) -> bool:
    """LockWorkStation is asynchronous. Wait for the desktop transition."""
    if not active_fn():
        return True
    if not lock_fn():
        return False
    for _ in range(polls):
        sleep_fn(0.05)
        if not active_fn():
            return True
    return False


def foreground_executable() -> str:
    """Read only the binary name in the interactive desktop session."""
    dll = getattr(ctypes, "windll", None)
    if dll is None:
        return ""
    try:
        window = dll.user32.GetForegroundWindow
        window.restype = ctypes.c_void_p
        hwnd = window()
        if not hwnd:
            return ""
        pid = ctypes.c_ulong()
        dll.user32.GetWindowThreadProcessId(
            ctypes.c_void_p(hwnd), ctypes.byref(pid)
        )
        return psutil.Process(pid.value).name() if pid.value else ""
    except (OSError, psutil.Error):
        return ""


def _load_win32_client_modules() -> tuple[Any, Any, Any]:
    """Nạp động các module pywin32 cho Named Pipe Client."""
    try:
        win32pipe = importlib.import_module("win32pipe")
        win32file = importlib.import_module("win32file")
        pywintypes = importlib.import_module("pywintypes")
    except ImportError as exc:
        raise OSError(
            "pywin32 client modules are unavailable on this platform."
        ) from exc
    return win32pipe, win32file, pywintypes


class NamedPipeClient:
    """Named Pipe Client chạy ở User Session trao đổi với SYSTEM Service."""

    def __init__(
        self,
        pipe_name: str = DEFAULT_PIPE_NAME,
        *,
        timeout_ms: int = 3000,
        transport: Callable[[bytes], bytes] | None = None,
        win32_backend: tuple[Any, Any, Any] | None = None,
    ) -> None:
        """Khởi tạo client kết nối tới Named Pipe của OpenGuard Kids."""
        if timeout_ms <= 0:
            raise ValueError("timeout_ms must be positive.")
        self._pipe_name = pipe_name
        self._timeout_ms = int(timeout_ms)
        self._transport = transport
        self._win32_backend = win32_backend

    @property
    def pipe_name(self) -> str:
        """Trả về tên Named Pipe đích."""
        return self._pipe_name

    def _open_pipe_handle(
        self,
        win32pipe: Any,
        win32file: Any,
        pywintypes: Any,
    ) -> Any:
        """Mở kết nối tới Named Pipe, tự chờ nếu ERROR_PIPE_BUSY."""
        flags = PIPE_CLIENT_ACCESS_MASK
        try:
            return win32file.CreateFile(
                self._pipe_name,
                flags,
                0,
                None,
                win32file.OPEN_EXISTING,
                0,
                None,
            )
        except (pywintypes.error, OSError) as exc:
            if extract_winerror(exc) != ERROR_PIPE_BUSY:
                raise OSError(f"Cannot connect to pipe: {exc}") from exc
            try:
                win32pipe.WaitNamedPipe(self._pipe_name, self._timeout_ms)
                return win32file.CreateFile(
                    self._pipe_name,
                    flags,
                    0,
                    None,
                    win32file.OPEN_EXISTING,
                    0,
                    None,
                )
            except (pywintypes.error, OSError) as retry_exc:
                raise OSError(
                    f"Cannot connect to pipe after wait: {retry_exc}"
                ) from retry_exc

    def _send_via_win32(self, raw_request: bytes) -> bytes:
        """Gửi yêu cầu và đọc phản hồi qua Win32 Named Pipe thật."""
        win32pipe, win32file, pywintypes = (
            _load_win32_client_modules()
            if self._win32_backend is None
            else self._win32_backend
        )
        handle = self._open_pipe_handle(win32pipe, win32file, pywintypes)
        try:
            try:
                win32pipe.SetNamedPipeHandleState(
                    handle, win32pipe.PIPE_READMODE_MESSAGE, None, None
                )
                win32file.WriteFile(handle, raw_request)
                return read_pipe_message(win32file, handle)
            except (pywintypes.error, OSError) as exc:
                raise OSError(f"Named Pipe I/O error: {exc}") from exc
        finally:
            win32file.CloseHandle(handle)

    def send_request(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Gửi thông điệp JSON tới Pipe Server và giải mã phản hồi."""
        raw_req = json.dumps(dict(payload), ensure_ascii=False).encode("utf-8")
        if len(raw_req) > MAX_IPC_MESSAGE_BYTES:
            raise ValueError("IPC request exceeds MAX_IPC_MESSAGE_BYTES.")

        raw_resp = (
            self._transport(raw_req)
            if self._transport is not None
            else self._send_via_win32(raw_req)
        )
        parsed = json.loads(raw_resp.decode("utf-8"))
        if isinstance(parsed, dict):
            return parsed
        raise ValueError("IPC response must be a JSON object.")

    def ping(self) -> bool:
        """Kiểm tra kênh IPC Named Pipe còn sống hay không."""
        try:
            resp = self.send_request({"action": "PING"})
        except (OSError, ValueError):
            return False
        return bool(resp.get("ok") and resp.get("action") == "PONG")

    def get_status(self) -> dict[str, Any]:
        """Lấy thông tin trạng thái và thời gian còn lại (NT1)."""
        return self.send_request({"action": "GET_STATUS"})

    def sync_user_state(
        self,
        idle_seconds: float,
        *,
        visible: bool | None = None,
        interactive: bool = True,
        executed_locks: Sequence[Mapping[str, Any]] = (),
    ) -> dict[str, Any]:
        """Đồng bộ thời gian idle, ACK lệnh khóa và nhận cảnh báo UI."""
        app_name = foreground_executable() if interactive else ""
        return self.send_request(
            {
                "action": "SYNC_USER_STATE",
                "idle_seconds": float(idle_seconds),
                "foreground_app": app_name,
                "tray_visible": visible,
                "interactive": interactive,
                "session_locked": not interactive,
                "executed_locks": [dict(item) for item in executed_locks],
            }
        )

    def request_more_time(
        self,
        requested_minutes: int = 15,
        reason: str = "Em xin thêm giờ học bài",
    ) -> dict[str, Any]:
        """Gửi yêu cầu 'Xin thêm giờ' từ giao diện của trẻ (NT3)."""
        return self.send_request(
            {
                "action": "REQUEST_MORE_TIME",
                "requested_minutes": int(requested_minutes),
                "reason": reason,
            }
        )

    def report_false_block(
        self,
        target_subject: str,
        reason: str = "Em nghĩ trang này bị chặn nhầm",
    ) -> dict[str, Any]:
        """Gửi yêu cầu 'Báo chặn nhầm' từ giao diện của trẻ (NT3)."""
        return self.send_request(
            {
                "action": "REPORT_FALSE_BLOCK",
                "target_subject": target_subject,
                "reason": reason,
            }
        )

    def complete_task(
        self,
        task_id: int,
        child_note: str = "",
    ) -> dict[str, Any]:
        """Báo ba mẹ biết em đã hoàn thành nhiệm vụ được giao."""
        return self.send_request(
            {
                "action": "COMPLETE_TASK",
                "task_id": int(task_id),
                "child_note": child_note.strip()[:255],
            }
        )

    def get_transparency_data(
        self,
        *,
        refresh: bool = False,
    ) -> dict[str, Any]:
        """Lấy yêu cầu đã gửi & nhật ký NT5 (hỗ trợ cả cache offline)."""
        return self.send_request(
            {
                "action": "GET_TRANSPARENCY_DATA",
                "refresh": bool(refresh),
            }
        )


class UserSessionAgentBridge:
    """Cầu nối chạy ở User Session để xử lý idle và LockWorkStation."""

    def __init__(
        self,
        client: NamedPipeClient,
        *,
        idle_provider: Callable[[], float] = get_idle_seconds,
        lock_fn: Callable[[], bool] = confirmed_lock,
        visibility: Callable[[], bool | None] | None = None,
        desktop_active: Callable[[], bool] | None = None,
        on_notification: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        """Khởi tạo cầu nối User Session với client Named Pipe và Win32."""
        self._client = client
        self._idle_provider = idle_provider
        self._lock_fn = lock_fn
        self._visibility = visibility
        if desktop_active is not None:
            self._desktop_active = desktop_active
        elif idle_provider is get_idle_seconds:
            self._desktop_active = interactive_desktop
        else:
            self._desktop_active = lambda: True
        self._on_notification = on_notification
        self._pending_lock_acks: list[dict[str, Any]] = []

    def _safe_idle_seconds(self) -> float:
        """Đọc thời gian không tương tác từ phiên người dùng an toàn."""
        try:
            return max(0.0, float(self._idle_provider()))
        except OSError as exc:
            logger.warning("User session idle query failed: %s", exc)
            return 0.0

    def _safe_lock_workstation(self) -> bool:
        """Gọi LockWorkStation trong Interactive User Session an toàn."""
        try:
            return bool(self._lock_fn())
        except OSError as exc:
            logger.warning("User session LockWorkStation failed: %s", exc)
            return False

    def poll_once(self) -> dict[str, Any]:
        """Thực hiện 1 chu kỳ đồng bộ giữa User Session và Service."""
        idle_sec = self._safe_idle_seconds()
        acks_to_send = list(self._pending_lock_acks)

        # Chỉ xóa ACK sau khi sync_user_state() truyền thành công qua Pipe
        visible = None if self._visibility is None else self._visibility()
        is_active = bool((visible is not False) and self._desktop_active())
        resp = self._client.sync_user_state(
            idle_sec,
            visible=visible,
            interactive=is_active,
            executed_locks=acks_to_send,
        )
        del self._pending_lock_acks[: len(acks_to_send)]

        for cmd in resp.get("user_commands", []):
            if isinstance(cmd, Mapping) and (
                cmd.get("action") == "LOCK_WORKSTATION"
            ):
                locked = self._safe_lock_workstation()
                self._pending_lock_acks.append(
                    {
                        "command_id": str(cmd.get("command_id", "")),
                        "locked": locked,
                    }
                )

        if self._on_notification is not None:
            for note in resp.get("notifications", []):
                if isinstance(note, Mapping):
                    self._on_notification(dict(note))

        return resp
