"""
OpenGuard Kids - Entrypoint Tray UI chạy tại User Session (NT1/NT3/NT4/F5).
Phân hệ: agent/tray_app.py (TV1 - Thức).

Tuân thủ:
- Khởi chạy cùng phiên đăng nhập của trẻ qua HKCU\\...\\Run (Standard User).
- Vượt rào Session 0 Isolation: dùng UserSessionAgentBridge qua Named Pipe
  để đồng bộ thời gian idle, thực thi LockWorkStation, hiển thị popup cảnh
  báo / lý do chặn và gửi yêu cầu 'Xin thêm giờ' / 'Báo chặn nhầm'.
- Fail-safe F5: thoát với mã lỗi 1 ngay nếu không hiển thị được biểu tượng.
"""

from __future__ import annotations

import argparse
import importlib
import json
import logging
import sys
import threading
import urllib.parse
import webbrowser
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

if (_REPO_ROOT := str(Path(__file__).resolve().parents[1])) not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from agent.core.config import DEFAULT_SERVER_URL
from agent.ipc.pipe_client import (
    NamedPipeClient,
    UserSessionAgentBridge,
)
from agent.ipc.pipe_server import DEFAULT_PIPE_NAME
from agent.ui.dialogs import (
    DialogContent,
    DialogPresenter,
    TkUiDispatcher,
    format_notification_dialog,
)
from agent.ui.transparency import TransparencyWindow
from agent.ui.tray import SystemTrayIcon, TrayVisibilityError

logger = logging.getLogger("OGK-TrayApp")

AUTOSTART_RUN_KEY: str = r"Software\Microsoft\Windows\CurrentVersion\Run"
AUTOSTART_VALUE_NAME: str = "OpenGuardKidsTray"
AUTOSTART_SCOPES: tuple[str, ...] = ("machine", "user")
DEFAULT_POLL_INTERVAL_SEC: float = 0.5


def resolve_tray_python_executable(python_exe: str | None = None) -> str:
    """Ưu tiên pythonw.exe cạnh python.exe để không bật cửa sổ CMD đen."""
    exe = python_exe or sys.executable
    candidate = Path(exe).with_name("pythonw.exe")
    if candidate.is_file():
        return str(candidate)
    return exe


def build_child_dashboard_url(server_url: str) -> str:
    """Xây dựng URL mở màn hình báo cáo & nhật ký NT5 của trẻ."""
    cleaned = server_url.strip().rstrip("/")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise ValueError("server_url must be a valid http:// or https:// URL.")
    return f"{cleaned}/dashboard/child-view"


def _default_winreg_loader() -> Any:
    """Nạp động winreg để tương thích Linux CI."""
    return importlib.import_module("winreg")


def configure_user_autostart(
    enable: bool,
    *,
    scope: str | None = None,
    python_exe: str | None = None,
    script_path: Path | None = None,
    winreg_loader: Callable[[], Any] | None = None,
) -> bool:
    """Đăng ký (HKLM/HKCU, ưu tiên pythonw.exe) hoặc gỡ autostart Tray UI."""
    if scope is not None and scope not in AUTOSTART_SCOPES:
        raise ValueError(f"scope must be one of {AUTOSTART_SCOPES}.")
    loader = _default_winreg_loader if winreg_loader is None else winreg_loader
    try:
        winreg = loader()
    except ImportError:
        logger.warning("winreg is unavailable on this platform.")
        return False

    exe = resolve_tray_python_executable(python_exe)
    target_script = (
        Path(__file__).resolve() if script_path is None else Path(script_path)
    )
    command_line = f'"{exe}" "{target_script}"'
    hives = {
        "machine": winreg.HKEY_LOCAL_MACHINE,
        "user": winreg.HKEY_CURRENT_USER,
    }
    if enable:
        eff_scope = "machine" if scope is None else scope
        with winreg.CreateKey(hives[eff_scope], AUTOSTART_RUN_KEY) as key:
            winreg.SetValueEx(
                key,
                AUTOSTART_VALUE_NAME,
                0,
                winreg.REG_SZ,
                command_line,
            )
        return True

    target_scopes = AUTOSTART_SCOPES if scope is None else (scope,)
    for sc in target_scopes:
        try:
            with winreg.CreateKey(hives[sc], AUTOSTART_RUN_KEY) as key:
                winreg.DeleteValue(key, AUTOSTART_VALUE_NAME)
        except (FileNotFoundError, PermissionError):
            continue
    return True


class TrayAppController:
    """Bộ điều phối Tray UI, Named Pipe Bridge & Fail-safe F5."""

    def __init__(
        self,
        *,
        pipe_name: str = DEFAULT_PIPE_NAME,
        pipe_client: NamedPipeClient | None = None,
        bridge: UserSessionAgentBridge | None = None,
        dialog_presenter: DialogPresenter | None = None,
        transparency_window: TransparencyWindow | None = None,
        tray_icon: SystemTrayIcon | None = None,
        browser_opener: Callable[[str], Any] = webbrowser.open,
        poll_interval_sec: float = DEFAULT_POLL_INTERVAL_SEC,
    ) -> None:
        """Khởi tạo bộ điều phối ứng dụng khay hệ thống cho User Session."""
        if poll_interval_sec <= 0:
            raise ValueError("poll_interval_sec must be positive.")

        self._poll_interval_sec = float(poll_interval_sec)
        self._browser_opener = browser_opener
        self._last_status: dict[str, Any] | None = None
        self._stop_event = threading.Event()
        self._poll_thread: threading.Thread | None = None
        self._tray_ready: bool = False
        self._visibility_failed: bool = False
        self._lock = threading.RLock()
        self._ui_dispatcher: TkUiDispatcher | None = (
            TkUiDispatcher()
            if dialog_presenter is None or transparency_window is None
            else None
        )

        self._pipe_client = (
            pipe_client
            if pipe_client is not None
            else NamedPipeClient(pipe_name=pipe_name)
        )
        self._dialogs = (
            dialog_presenter
            if dialog_presenter is not None
            else DialogPresenter(ui_dispatcher=self._ui_dispatcher)
        )
        self._bridge = (
            bridge
            if bridge is not None
            else UserSessionAgentBridge(
                self._pipe_client,
                on_notification=self._handle_notification,
                visibility=lambda: (
                    self._tray.is_visible() if self._tray_ready else None
                ),
            )
        )
        self._transparency = (
            transparency_window
            if transparency_window is not None
            else TransparencyWindow(
                self._pipe_client,
                self._dialogs,
                status_provider=lambda: self.last_status,
                ui_dispatcher=self._ui_dispatcher,
                on_open_child_dashboard=self.open_child_dashboard,
            )
        )
        self._tray = (
            tray_icon
            if tray_icon is not None
            else SystemTrayIcon(
                on_open_transparency=self.open_transparency,
                on_request_more_time=lambda: self._dispatch_menu_action(
                    "more-time", self.handle_request_more_time
                ),
                on_report_false_block=lambda: self._dispatch_menu_action(
                    "false-block", self.handle_report_false_block
                ),
                on_open_child_dashboard=self.open_child_dashboard,
                on_visibility_failed=self._on_visibility_failed,
            )
        )

    def _dispatch_menu_action(
        self,
        name: str,
        fn: Callable[[], Any],
    ) -> threading.Thread:
        """Tách callback menu khay sang luồng phụ tránh đơ pystray Win32."""

        def _runner() -> None:
            try:
                fn()
            except Exception as exc:  # noqa: BLE001
                logger.warning("Tray menu action '%s' failed: %s", name, exc)

        thread = threading.Thread(
            target=_runner,
            name=f"OGK-TrayMenu-{name}",
            daemon=True,
        )
        thread.start()
        return thread

    @property
    def last_status(self) -> dict[str, Any] | None:
        """Trả về bản chụp trạng thái gần nhất nhận từ Windows Service."""
        with self._lock:
            return (
                dict(self._last_status)
                if self._last_status is not None
                else None
            )

    def _on_visibility_failed(self, exc: Exception) -> None:
        logger.error("Tray visibility check failed (F5 fail-safe): %s", exc)
        self._visibility_failed = True
        self._stop_event.set()
        try:
            self._pipe_client.sync_user_state(
                0, visible=False, interactive=False
            )
        except Exception:
            logger.warning(
                "Could not report tray failure to service", exc_info=True
            )

    def _handle_notification(self, notification: Mapping[str, Any]) -> None:
        content = format_notification_dialog(notification)
        raw_meta = notification.get("metadata")
        meta: Mapping[str, Any] = (
            raw_meta if isinstance(raw_meta, Mapping) else {}
        )
        block_type = str(meta.get("block_type", "")).strip().lower()
        if content.kind == "task_assigned":
            self._tray.notify(content.title, content.message)

            def _on_task_done(tid: int) -> None:
                self._dispatch_menu_action(
                    f"task-done-{tid}",
                    lambda: self._pipe_client.complete_task(tid),
                )

            self._dialogs.show_task_prompt(meta, _on_task_done)
            return
        if content.kind == "child_request_response" or (
            content.kind == "block_reason" and block_type == "trang web"
        ):
            if not self._tray.notify(content.title, content.format_body()):
                self._dialogs.show_content(content, wait=False)
            return
        self._dialogs.show_content(content, wait=False)
        self._tray.notify(content.title, content.message)

    def _safe_update_tray_status(
        self,
        status: Mapping[str, Any] | None,
    ) -> None:
        try:
            self._tray.update_status(status)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Tray icon update failed: %s", exc)

    def poll_once(self) -> dict[str, Any] | None:
        """Thực hiện 1 lượt đồng bộ Named Pipe và cập nhật biểu tượng."""
        try:
            resp = self._bridge.poll_once()
        except (OSError, ValueError) as exc:
            logger.warning("Named Pipe poll failed: %s", exc)
            with self._lock:
                self._last_status = None
            self._safe_update_tray_status(None)
            return None

        raw_status = resp.get("status")
        if isinstance(raw_status, Mapping):
            status_dict = dict(raw_status)
            with self._lock:
                self._last_status = status_dict
            self._safe_update_tray_status(status_dict)
            return status_dict
        return self.last_status

    def open_transparency(self) -> Any:
        """Mở màn hình 'Ứng dụng này ghi nhận gì về em' (NT1)."""
        return self._transparency.open(self.last_status)

    def handle_request_more_time(self) -> dict[str, Any] | None:
        """Hỏi và gửi yêu cầu 'Xin thêm giờ' qua Named Pipe (NT3)."""
        try:
            answer = self._dialogs.prompt_more_time()
            if answer is None:
                return None
            return self._transparency.submit_more_time(answer[0], answer[1])
        except (ValueError, OSError) as exc:
            self._dialogs.show_content(
                DialogContent(
                    title="Không thể gửi yêu cầu",
                    message=str(exc),
                    actor="Hệ thống OpenGuard Kids",
                    severity="error",
                    kind="error",
                ),
                wait=False,
            )
            return None

    def handle_report_false_block(self) -> dict[str, Any] | None:
        """Hỏi và gửi yêu cầu 'Báo chặn nhầm' qua Named Pipe (NT3)."""
        try:
            answer = self._dialogs.prompt_false_block()
            if answer is None:
                return None
            return self._transparency.submit_false_block(answer[0], answer[1])
        except (ValueError, OSError) as exc:
            self._dialogs.show_content(
                DialogContent(
                    title="Không thể gửi báo chặn nhầm",
                    message=str(exc),
                    actor="Hệ thống OpenGuard Kids",
                    severity="error",
                    kind="error",
                ),
                wait=False,
            )
            return None

    def open_child_dashboard(self) -> str:
        """Mở giao diện Web Dashboard xem báo cáo & nhật ký (NT5)."""
        status = self.last_status or {}
        raw_url = str(status.get("server_url") or DEFAULT_SERVER_URL)
        target_url = build_child_dashboard_url(raw_url)
        self._browser_opener(target_url)
        return target_url

    def _poll_loop(self, max_polls: int | None = None) -> None:
        count = 0
        while not self._stop_event.is_set():
            try:
                self.poll_once()
            except Exception as exc:  # noqa: BLE001
                logger.warning("Unexpected tray poll error: %s", exc)
            if self._tray_ready and not self._tray.is_visible():
                self._on_visibility_failed(
                    TrayVisibilityError(
                        "Biểu tượng khay hệ thống không còn hiển thị (F5)."
                    )
                )
                self._tray.stop()
                break
            count += 1
            if max_polls is not None and count >= max_polls:
                break
            self._stop_event.wait(self._poll_interval_sec)

    def stop(self) -> None:
        """Dừng vòng lặp đồng bộ, biểu tượng khay và luồng Tkinter."""
        self._stop_event.set()
        self._tray_ready = False
        self._tray.stop()
        with self._lock:
            thread = self._poll_thread
            self._poll_thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=3.0)
        if self._ui_dispatcher is not None:
            self._ui_dispatcher.stop()

    def run(self, *, max_polls: int | None = None) -> int:
        """Chạy biểu tượng Tray; chỉ khởi chạy luồng poll khi icon sẵn sàng."""
        self._stop_event.clear()
        self._tray_ready = False
        self._visibility_failed = False
        initial_status = self.poll_once()
        poll_thread = threading.Thread(
            target=self._poll_loop,
            kwargs={"max_polls": max_polls},
            name="OGK-TrayPoll",
            daemon=True,
        )

        def _start_poll() -> None:
            self._tray_ready = True
            with self._lock:
                self._poll_thread = poll_thread
            poll_thread.start()

        try:
            self._tray.run(
                startup_status=initial_status,
                on_ready=_start_poll,
            )
            return 1 if self._visibility_failed else 0
        except TrayVisibilityError as exc:
            self._on_visibility_failed(exc)
            return 1
        finally:
            self._stop_event.set()
            self._tray_ready = False
            if poll_thread.is_alive():
                poll_thread.join(timeout=3.0)
            if self._ui_dispatcher is not None:
                self._ui_dispatcher.stop()


def main(argv: Sequence[str] | None = None) -> int:
    """Điểm nhập dòng lệnh của ứng dụng Tray UI OpenGuard Kids."""
    parser = argparse.ArgumentParser(
        description="OpenGuard Kids User Session Tray UI"
    )
    parser.add_argument(
        "--pipe-name",
        default=DEFAULT_PIPE_NAME,
        help="Đường dẫn Named Pipe kết nối tới Windows Service",
    )
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=DEFAULT_POLL_INTERVAL_SEC,
        help="Chu kỳ đồng bộ Named Pipe (giây)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Chỉ đồng bộ 1 lượt với Service, in JSON rồi thoát",
    )
    parser.add_argument(
        "--install-autostart",
        action="store_true",
        help="Đăng ký Tray UI tự chạy khi người dùng đăng nhập",
    )
    parser.add_argument(
        "--remove-autostart",
        action="store_true",
        help="Gỡ đăng ký tự chạy của Tray UI khỏi HKLM/HKCU Run",
    )
    parser.add_argument(
        "--scope",
        choices=AUTOSTART_SCOPES,
        default=None,
        help="Phạm vi Registry Run: machine (HKLM) hoặc user (HKCU)",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.install_autostart:
        return 0 if configure_user_autostart(True, scope=args.scope) else 1
    if args.remove_autostart:
        return 0 if configure_user_autostart(False, scope=args.scope) else 1

    controller = TrayAppController(
        pipe_name=args.pipe_name,
        poll_interval_sec=args.poll_interval,
    )
    if args.once:
        status = controller.poll_once()
        print(json.dumps(status or {}, ensure_ascii=False))
        return 0 if status is not None else 1
    return controller.run()


if __name__ == "__main__":
    raise SystemExit(main())
