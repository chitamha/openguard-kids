"""
OpenGuard Kids - Kênh IPC Named Pipe Server chạy tại Session 0 (NT1/NT3/NT4).
Phân hệ: agent/ipc/pipe_server.py (TV1 - Thức).

Tuân thủ:
- Vượt rào Session 0 Isolation: Windows Service (SYSTEM) giao tiếp 2 chiều
  với Tray UI (User Session) để đọc idle GetLastInputInfo, ủy quyền khóa
  màn hình LockWorkStation, đẩy cảnh báo 10/5/1p, lý do chặn (NT4) và nhận
  yêu cầu 'Xin thêm giờ' / 'Báo chặn nhầm' (NT3).
- Chống Shatter Attack & Pipe Squatting: gắn Windows Security Attributes (SDDL)
  cho pipe \\\\.\\pipe\\OpenGuardKidsPipe tước FILE_CREATE_PIPE_INSTANCE khỏi
  Authenticated Users (0x0012019B), bật FILE_FLAG_FIRST_PIPE_INSTANCE và
  PIPE_REJECT_REMOTE_CLIENTS.
"""

from __future__ import annotations

import importlib
import json
import logging
import threading
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from agent.core.warning import WarningEvent
from agent.storage.local_cache import (
    LocalCache,
    sanitize_subject_for_request,
)

logger = logging.getLogger("OGK-PipeServer")

DEFAULT_PIPE_NAME: str = r"\\.\pipe\OpenGuardKidsPipe"
# SYSTEM & Administrators toàn quyền; Authenticated Users chỉ được đọc/ghi
# (0x0012019B = READ_CONTROL | SYNCHRONIZE | FILE_READ_* | FILE_WRITE_DATA/EA/
# ATTRIBUTES), loại bỏ bit 0x0004 (FILE_CREATE_PIPE_INSTANCE) chống giả mạo.
PIPE_CLIENT_ACCESS_MASK: int = 0x0012019B
PIPE_SDDL: str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;AU)"
PIPE_REJECT_REMOTE_CLIENTS: int = 0x00000008
FILE_FLAG_FIRST_PIPE_INSTANCE: int = 0x00080000
ERROR_BROKEN_PIPE: int = 109
ERROR_MORE_DATA: int = 234
ERROR_PIPE_CONNECTED: int = 535
MAX_IPC_MESSAGE_BYTES: int = 65536
DEFAULT_MAX_IPC_QUEUE_SIZE: int = 100
DEFAULT_PIPE_RETRY_INITIAL_SEC: float = 0.25
DEFAULT_PIPE_RETRY_MAX_SEC: float = 5.0


def _utc_now_iso() -> str:
    """Trả về mốc thời gian UTC hiện tại theo chuẩn ISO 8601 đuôi 'Z'."""
    return (
        datetime.now(UTC)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def extract_winerror(exc: BaseException) -> int | None:
    """Trích xuất mã lỗi Win32 từ pywintypes.error hoặc OSError."""
    winerr = getattr(exc, "winerror", None)
    if isinstance(winerr, int):
        return winerr
    args = getattr(exc, "args", ())
    if args and isinstance(args[0], int):
        return args[0]
    return None


def read_pipe_message(win32file: Any, handle: Any) -> bytes:
    """Đọc trọn thông điệp Named Pipe (hỗ trợ phân mảnh ERROR_MORE_DATA)."""
    chunks: list[bytes] = []
    total_bytes = 0
    while True:
        read_result = win32file.ReadFile(handle, MAX_IPC_MESSAGE_BYTES)
        if isinstance(read_result, tuple):
            hr = int(read_result[0])
            chunk = bytes(read_result[1])
        else:
            hr = 0
            chunk = bytes(read_result)
        chunks.append(chunk)
        total_bytes += len(chunk)
        if total_bytes > MAX_IPC_MESSAGE_BYTES:
            raise ValueError("IPC payload exceeds size limit.")
        if hr != ERROR_MORE_DATA:
            break
    return b"".join(chunks)


def build_pipe_security_attributes(
    sddl: str = PIPE_SDDL,
    *,
    win32security_mod: Any | None = None,
) -> Any:
    """Tạo SECURITY_ATTRIBUTES chuẩn SDDL chống Shatter Attack cho Pipe."""
    if win32security_mod is None:
        try:
            sec_mod: Any = importlib.import_module("win32security")
        except ImportError as exc:
            raise OSError(
                "pywin32 win32security is unavailable on this platform."
            ) from exc
    else:
        sec_mod = win32security_mod

    sd = sec_mod.ConvertStringSecurityDescriptorToSecurityDescriptor(
        sddl, sec_mod.SDDL_REVISION_1
    )
    sa = sec_mod.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = sd
    sa.bInheritHandle = False
    return sa


def _load_win32_server_modules() -> tuple[Any, Any, Any, Any]:
    """Nạp động các module pywin32 cần thiết cho Named Pipe Server."""
    try:
        win32pipe = importlib.import_module("win32pipe")
        win32file = importlib.import_module("win32file")
        win32security = importlib.import_module("win32security")
        pywintypes = importlib.import_module("pywintypes")
    except ImportError as exc:
        raise OSError(
            "pywin32 modules are unavailable on this platform."
        ) from exc
    return win32pipe, win32file, win32security, pywintypes


@dataclass(frozen=True)
class IpcNotification:
    """Thông điệp cảnh báo hoặc giải thích lý do gửi xuống User Session."""

    kind: str
    title: str
    message: str
    actor: str = "Phụ huynh"
    timestamp: str = field(default_factory=_utc_now_iso)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Chuyển thông báo thành dict JSON gửi qua Named Pipe."""
        return {
            "kind": self.kind,
            "title": self.title,
            "message": self.message,
            "actor": self.actor,
            "timestamp": self.timestamp,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class UserSessionCommand:
    """Lệnh ủy quyền thao tác từ Session 0 xuống Interactive User Session."""

    action: str
    reason: str
    command_id: str = ""
    timestamp: str = field(default_factory=_utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        """Chuyển lệnh ủy quyền thành dict JSON."""
        return {
            "action": self.action,
            "reason": self.reason,
            "command_id": self.command_id,
            "timestamp": self.timestamp,
        }


class NamedPipeServer:
    """Named Pipe Server (Session 0) giao tiếp 2 chiều với Tray UI."""

    def __init__(
        self,
        pipe_name: str = DEFAULT_PIPE_NAME,
        *,
        cache: LocalCache | None = None,
        status_provider: Callable[[], Mapping[str, Any]] | None = None,
        on_session: Callable[[bool | None, bool], None] | None = None,
        on_user_idle: Callable[[float], None] | None = None,
        on_foreground_app: Callable[[str], None] | None = None,
        on_lock_ack: Callable[[str, bool], None] | None = None,
        on_child_request: Callable[[dict[str, Any]], None] | None = None,
        on_complete_task: Callable[[int, str], None] | None = None,
        transparency_data_provider: (
            Callable[[bool], Mapping[str, Any]] | None
        ) = None,
        win32_backend: tuple[Any, Any, Any, Any] | None = None,
        max_queue_size: int = DEFAULT_MAX_IPC_QUEUE_SIZE,
        retry_initial_sec: float = DEFAULT_PIPE_RETRY_INITIAL_SEC,
        retry_max_sec: float = DEFAULT_PIPE_RETRY_MAX_SEC,
    ) -> None:
        """Khởi tạo Named Pipe Server cùng các callback điều phối Service."""
        if max_queue_size <= 0:
            raise ValueError("max_queue_size must be positive.")
        self._pipe_name = pipe_name
        self._cache = cache
        self._status_provider = status_provider
        self._on_session = on_session
        self._on_user_idle = on_user_idle
        self._on_foreground_app = on_foreground_app
        self._on_lock_ack = on_lock_ack
        self._on_child_request = on_child_request
        self._on_complete_task = on_complete_task
        self._transparency_data_provider = transparency_data_provider
        self._win32_backend = win32_backend
        self._max_queue_size = int(max_queue_size)
        self._retry_initial_sec = max(0.0, float(retry_initial_sec))
        self._retry_max_sec = max(
            self._retry_initial_sec, float(retry_max_sec)
        )

        self._lock = threading.RLock()
        self._notifications: deque[IpcNotification] = deque(
            maxlen=self._max_queue_size
        )
        self._user_commands: deque[UserSessionCommand] = deque(
            maxlen=self._max_queue_size
        )
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def pipe_name(self) -> str:
        """Trả về tên Named Pipe mà Server đang lắng nghe."""
        return self._pipe_name

    def push_notification(self, notification: IpcNotification) -> None:
        """Đưa một thông báo vào hàng đợi giới hạn chờ gửi xuống Tray UI."""
        with self._lock:
            self._notifications.append(notification)

    def push_warning(self, event: WarningEvent) -> None:
        """Đóng gói WarningEvent (10/5/1p hoặc ân hạn) thành popup UI."""
        if event.event_kind == "warning" and event.threshold_minutes:
            title = f"Còn {event.threshold_minutes} phút sử dụng"
        elif event.event_kind == "grace_started":
            title = "Đã hết giờ - Thời gian ân hạn 60s"
        else:
            title = "Sắp khóa màn hình"

        self.push_notification(
            IpcNotification(
                kind=event.event_kind,
                title=title,
                message=event.reason,
                actor="Quy tắc lịch/hạn mức của Phụ huynh",
                metadata={
                    "remaining_seconds": event.remaining_seconds,
                    "threshold_minutes": event.threshold_minutes,
                    "grace_remaining_sec": event.grace_remaining_sec,
                },
            )
        )

    def push_block_reason(
        self,
        *,
        subject: str,
        block_type: str,
        reason: str,
        actor: str = "Phụ huynh",
    ) -> None:
        """Đẩy thông báo giải thích minh bạch lý do chặn theo NT4."""
        self.push_notification(
            IpcNotification(
                kind="block_reason",
                title=f"Đã chặn ({block_type}): {subject}",
                message=reason,
                actor=actor,
                metadata={"subject": subject, "block_type": block_type},
            )
        )

    def request_user_lock(
        self,
        reason: str,
        *,
        command_id: str = "",
    ) -> None:
        """Ủy quyền lệnh LockWorkStation xuống phiên User Session."""
        with self._lock:
            self._user_commands.append(
                UserSessionCommand(
                    action="LOCK_WORKSTATION",
                    reason=reason,
                    command_id=command_id,
                )
            )

    def cancel_user_lock(self, command_id: str) -> None:
        with self._lock:
            for command in list(self._user_commands):
                if command.command_id == command_id:
                    self._user_commands.remove(command)

    def _current_status(self) -> dict[str, Any]:
        """Lấy bản chụp trạng thái hiện tại từ Service Coordinator."""
        if self._status_provider is None:
            return {}
        return dict(self._status_provider())

    def _restore_pending(
        self,
        notes: list[IpcNotification],
        cmds: list[UserSessionCommand],
    ) -> None:
        """Hoàn trả thông báo/lệnh chưa ghi thành công về đầu hàng đợi."""
        with self._lock:
            if notes:
                merged_notes = [*notes, *self._notifications][
                    : self._max_queue_size
                ]
                self._notifications.clear()
                self._notifications.extend(merged_notes)
            if cmds:
                merged_cmds = [*cmds, *self._user_commands][
                    : self._max_queue_size
                ]
                self._user_commands.clear()
                self._user_commands.extend(merged_cmds)

    def _handle_sync_user_state(
        self,
        payload: Mapping[str, Any],
        *,
        drained_out: tuple[
            list[IpcNotification], list[UserSessionCommand]
        ] | None = None,
    ) -> dict[str, Any]:
        """Xử lý đồng bộ idle từ User Session & trả về thông báo/lệnh."""
        idle_raw = payload.get("idle_seconds", 0.0)
        try:
            idle_sec = max(0.0, float(idle_raw))
        except (TypeError, ValueError):
            return {"ok": False, "error": "Invalid idle_seconds value."}

        if self._on_session is not None:
            visible = payload.get("tray_visible")
            session_locked = payload.get("session_locked") is True
            raw_interactive = payload.get("interactive", True)
            self._on_session(
                visible if isinstance(visible, bool) else None,
                (raw_interactive is True) and not session_locked,
            )
        if self._on_foreground_app is not None:
            app = payload.get("foreground_app")
            self._on_foreground_app(app if isinstance(app, str) else "")
        if self._on_user_idle is not None:
            self._on_user_idle(idle_sec)

        executed_locks = payload.get("executed_locks", [])
        if isinstance(executed_locks, list) and self._on_lock_ack is not None:
            for item in executed_locks:
                if isinstance(item, Mapping):
                    cmd_id = str(item.get("command_id", ""))
                    locked = item.get("locked") is True
                    self._on_lock_ack(cmd_id, locked)

        with self._lock:
            drained_notes = list(self._notifications)
            self._notifications.clear()
            drained_cmds = list(self._user_commands)
            self._user_commands.clear()

        if drained_out is not None:
            drained_out[0].extend(drained_notes)
            drained_out[1].extend(drained_cmds)

        return {
            "ok": True,
            "action": "SYNC_RESULT",
            "status": self._current_status(),
            "notifications": [n.to_dict() for n in drained_notes],
            "user_commands": [c.to_dict() for c in drained_cmds],
        }

    def _handle_more_time_request(
        self,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Lưu yêu cầu 'Xin thêm giờ' của trẻ (NT3)."""
        mins_val = payload.get("requested_minutes", 15)
        if isinstance(mins_val, bool):
            return {"ok": False, "error": "Invalid requested_minutes."}
        try:
            minutes = int(mins_val)
        except (TypeError, ValueError):
            return {"ok": False, "error": "Invalid requested_minutes."}

        reason = str(payload.get("reason", "")).strip()
        if not reason or len(reason) > 255 or not 1 <= minutes <= 180:
            return {
                "ok": False,
                "error": (
                    "Yêu cầu cần lý do hợp lệ (<= 255 ký tự) "
                    "và số phút từ 1 đến 180."
                ),
            }

        req_id = (
            self._cache.enqueue_child_request(
                "more_time", reason, requested_minutes=minutes
            )
            if self._cache is not None
            else 0
        )
        req_info: dict[str, Any] = {
            "id": req_id,
            "request_type": "more_time",
            "requested_minutes": minutes,
            "reason": reason,
        }
        if self._on_child_request is not None:
            self._on_child_request(req_info)

        return {
            "ok": True,
            "action": "REQUEST_MORE_TIME",
            "request_id": req_id,
            "status": "pending",
            "requested_minutes": minutes,
        }

    def _handle_false_block_request(
        self,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Lưu yêu cầu 'Báo chặn nhầm' tuân thủ NT2 & NT3."""
        raw_subject = str(payload.get("target_subject", "")).strip()
        reason = str(payload.get("reason", "")).strip()
        if not raw_subject or not reason or len(reason) > 255:
            return {
                "ok": False,
                "error": (
                    "Thiếu tên miền/ứng dụng hoặc lý do không hợp lệ "
                    "(<= 255 ký tự)."
                ),
            }

        try:
            clean_subject = sanitize_subject_for_request(raw_subject)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

        req_id = (
            self._cache.enqueue_child_request(
                "unblock", reason, target_subject=clean_subject
            )
            if self._cache is not None
            else 0
        )
        req_info: dict[str, Any] = {
            "id": req_id,
            "request_type": "unblock",
            "target_subject": clean_subject,
            "reason": reason,
        }
        if self._on_child_request is not None:
            self._on_child_request(req_info)

        return {
            "ok": True,
            "action": "REPORT_FALSE_BLOCK",
            "request_id": req_id,
            "status": "pending",
            "target_subject": clean_subject,
        }

    def _dispatch_request(
        self,
        payload: Mapping[str, Any],
        *,
        drained_out: tuple[
            list[IpcNotification], list[UserSessionCommand]
        ] | None = None,
    ) -> dict[str, Any]:
        """Điều phối yêu cầu IPC đã giải mã theo action hợp lệ."""
        action = str(payload.get("action", "")).strip().upper()
        if action == "PING":
            return {"ok": True, "action": "PONG", "pipe_name": self._pipe_name}
        if action == "GET_STATUS":
            return {
                "ok": True,
                "action": "STATUS",
                "status": self._current_status(),
            }
        if action == "SYNC_USER_STATE":
            return self._handle_sync_user_state(
                payload, drained_out=drained_out
            )
        if action == "REQUEST_MORE_TIME":
            return self._handle_more_time_request(payload)
        if action == "REPORT_FALSE_BLOCK":
            return self._handle_false_block_request(payload)
        if action == "COMPLETE_TASK":
            return self._handle_complete_task(payload)
        if action == "GET_TRANSPARENCY_DATA":
            return self._handle_get_transparency_data(payload)
        return {
            "ok": False,
            "error": f"Unsupported IPC action: {action!r}",
        }

    def _handle_get_transparency_data(
        self, payload: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Trả danh sách yêu cầu & nhật ký minh bạch (NT3/NT5) cho UI."""
        refresh = payload.get("refresh") is True
        if self._transparency_data_provider is not None:
            data = dict(self._transparency_data_provider(refresh))
            requests_list = list(data.get("requests") or [])[:25]
            audit_list = list(data.get("audit_logs") or [])[:30]
            source = str(data.get("source") or "cache")
        else:
            requests_list = (
                self._cache.list_recent_requests(limit=25)
                if self._cache is not None
                else []
            )
            audit_list = []
            source = "local"
        result: dict[str, Any] = {
            "ok": True,
            "action": "TRANSPARENCY_DATA",
            "requests": requests_list,
            "audit_logs": audit_list,
            "source": source,
        }
        while len(json.dumps(result, ensure_ascii=False).encode("utf-8")) > (
            MAX_IPC_MESSAGE_BYTES - 1024
        ) and (audit_list or requests_list):
            if audit_list:
                audit_list.pop()
            else:
                requests_list.pop()
        return result

    def _handle_complete_task(
        self, payload: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Xử lý khi trẻ bấm 'Đã hoàn thành' nhiệm vụ ba mẹ giao."""
        raw_id = payload.get("task_id")
        if isinstance(raw_id, bool):
            return {"ok": False, "error": "Invalid task_id."}
        try:
            task_id = int(raw_id)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return {"ok": False, "error": "Invalid task_id."}
        if task_id <= 0:
            return {"ok": False, "error": "task_id must be positive."}
        child_note = str(payload.get("child_note") or "").strip()[:255]
        if self._on_complete_task is not None:
            self._on_complete_task(task_id, child_note)
        return {
            "ok": True,
            "action": "COMPLETE_TASK",
            "task_id": task_id,
            "status": "completed_pending",
        }

    def handle_request(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Điều phối yêu cầu IPC đã giải mã theo action hợp lệ."""
        return self._dispatch_request(payload)

    def _process_raw_message(
        self, raw_bytes: bytes
    ) -> tuple[bytes, list[IpcNotification], list[UserSessionCommand]]:
        """Giải mã JSON, xử lý và trả về bytes kèm danh sách đã rút."""
        if len(raw_bytes) > MAX_IPC_MESSAGE_BYTES:
            err = {"ok": False, "error": "IPC payload exceeds size limit."}
            return json.dumps(err, ensure_ascii=False).encode("utf-8"), [], []

        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            err = {"ok": False, "error": "Invalid JSON IPC request."}
            return json.dumps(err, ensure_ascii=False).encode("utf-8"), [], []

        if not isinstance(parsed, dict):
            err = {"ok": False, "error": "IPC request must be a JSON object."}
            return json.dumps(err, ensure_ascii=False).encode("utf-8"), [], []

        drained: tuple[list[IpcNotification], list[UserSessionCommand]] = (
            [],
            [],
        )
        response = self._dispatch_request(parsed, drained_out=drained)
        resp_bytes = json.dumps(response, ensure_ascii=False).encode("utf-8")
        return resp_bytes, drained[0], drained[1]

    def handle_raw_message(self, raw_bytes: bytes) -> bytes:
        """Kiểm tra kích thước, giải mã JSON và trả về phản hồi bytes."""
        resp_bytes, _notes, _cmds = self._process_raw_message(raw_bytes)
        return resp_bytes

    def _get_win32_backend(self) -> tuple[Any, Any, Any, Any]:
        """Trả về bộ module Win32 (thật hoặc mock phục vụ test)."""
        if self._win32_backend is None:
            return _load_win32_server_modules()
        return self._win32_backend

    def _create_pipe_handle(
        self,
        win32pipe: Any,
        win32security: Any,
    ) -> Any:
        """Khởi tạo handle Named Pipe với SDDL chống Shatter & Squatting."""
        sa = build_pipe_security_attributes(
            PIPE_SDDL, win32security_mod=win32security
        )
        pipe_mode = (
            win32pipe.PIPE_TYPE_MESSAGE
            | win32pipe.PIPE_READMODE_MESSAGE
            | win32pipe.PIPE_WAIT
            | PIPE_REJECT_REMOTE_CLIENTS
        )
        open_mode = (
            win32pipe.PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
        )
        return win32pipe.CreateNamedPipe(
            self._pipe_name,
            open_mode,
            pipe_mode,
            1,
            MAX_IPC_MESSAGE_BYTES,
            MAX_IPC_MESSAGE_BYTES,
            0,
            sa,
        )

    def _serve_on_handle(
        self,
        handle: Any,
        win32pipe: Any,
        win32file: Any,
        pywintypes: Any,
    ) -> bool:
        """Chờ 1 client kết nối trên handle có sẵn, xử lý rồi ngắt phiên."""
        try:
            win32pipe.ConnectNamedPipe(handle, None)
        except (pywintypes.error, OSError) as exc:
            if extract_winerror(exc) != ERROR_PIPE_CONNECTED:
                raise

        try:
            if self._stop_event.is_set():
                return False
            raw_req = read_pipe_message(win32file, handle)
            resp_bytes, notes, cmds = self._process_raw_message(raw_req)
            try:
                win32file.WriteFile(handle, resp_bytes)
                win32file.FlushFileBuffers(handle)
            except (pywintypes.error, OSError):
                self._restore_pending(notes, cmds)
                raise
            return True
        finally:
            try:
                win32pipe.DisconnectNamedPipe(handle)
            except (pywintypes.error, OSError):
                logger.debug("DisconnectNamedPipe ignored Win32/OS error.")

    def serve_once(self) -> bool:
        """Tạo một phiên Named Pipe Win32 an toàn và phục vụ 1 yêu cầu."""
        win32pipe, win32file, win32security, pywintypes = (
            self._get_win32_backend()
        )
        handle = self._create_pipe_handle(win32pipe, win32security)
        try:
            return self._serve_on_handle(
                handle, win32pipe, win32file, pywintypes
            )
        finally:
            win32file.CloseHandle(handle)

    def _serve_loop(self) -> None:
        """Vòng lặp nền giữ handle cố định lắng nghe cho tới khi stop()."""
        try:
            win32pipe, win32file, win32security, pywintypes = (
                self._get_win32_backend()
            )
        except OSError as exc:
            logger.warning(
                "Named Pipe server stopped (pywin32 unavailable): %s", exc
            )
            return

        handle: Any | None = None
        backoff = self._retry_initial_sec
        while not self._stop_event.is_set():
            try:
                handle = self._create_pipe_handle(win32pipe, win32security)
                break
            except (pywintypes.error, OSError) as exc:
                logger.warning(
                    "Named Pipe creation failed (retrying in %.2fs): %s",
                    backoff,
                    exc,
                )
                if self._stop_event.wait(backoff):
                    return
                backoff = min(self._retry_max_sec, max(backoff * 2.0, 0.01))

        if handle is None:
            return

        try:
            while not self._stop_event.is_set():
                try:
                    self._serve_on_handle(
                        handle, win32pipe, win32file, pywintypes
                    )
                except (pywintypes.error, OSError, ValueError) as exc:
                    if extract_winerror(exc) == ERROR_BROKEN_PIPE:
                        logger.debug("Named Pipe client disconnected early.")
                    else:
                        logger.warning("Named Pipe serve error: %s", exc)
                    if self._stop_event.wait(0.05):
                        break
        finally:
            try:
                win32file.CloseHandle(handle)
            except (pywintypes.error, OSError):
                logger.debug("CloseHandle ignored Win32/OS error.")

    def _wake_pipe_server(self) -> None:
        """Mở kết nối tự đánh thức để ConnectNamedPipe thoát không treo."""
        try:
            _pipe, win32file, _sec, pywintypes = self._get_win32_backend()
        except OSError:
            return
        try:
            wake_handle = win32file.CreateFile(
                self._pipe_name,
                PIPE_CLIENT_ACCESS_MASK,
                0,
                None,
                win32file.OPEN_EXISTING,
                0,
                None,
            )
        except (pywintypes.error, OSError):
            return
        win32file.CloseHandle(wake_handle)

    def start(self) -> None:
        """Khởi chạy luồng nền lắng nghe Named Pipe."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._serve_loop,
                name="OGK-PipeServer",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout_sec: float = 2.0) -> None:
        """Đánh thức và dừng luồng lắng nghe Named Pipe an toàn."""
        self._stop_event.set()
        with self._lock:
            thread = self._thread
            self._thread = None
        if thread is not None and thread.is_alive():
            self._wake_pipe_server()
            thread.join(timeout=timeout_sec)


class InMemoryPipeChannel:
    """Kênh IPC giả lập trong RAM để kiểm thử 2 chiều trên mọi hệ điều hành."""

    def __init__(self, server: NamedPipeServer) -> None:
        """Gắn NamedPipeServer đích cho các lời gọi kiểm thử đa luồng."""
        self._server = server

    def __call__(self, raw_bytes: bytes) -> bytes:
        """Chuyển tiếp gói tin raw bytes tới NamedPipeServer."""
        return self._server.handle_raw_message(raw_bytes)
