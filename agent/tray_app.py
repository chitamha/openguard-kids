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
from pathlib import Path
import sys
import threading
from typing import Any, Callable, Mapping, Sequence
import urllib.parse
import webbrowser

_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:  # pragma: no cover
    sys.path.insert(0, _REPO_ROOT)

from agent.core.config import DEFAULT_SERVER_URL  # noqa: E402
from agent.ipc.pipe_client import (  # noqa: E402
    NamedPipeClient,
    UserSessionAgentBridge,
)
from agent.ipc.pipe_server import DEFAULT_PIPE_NAME  # noqa: E402
from agent.ui.dialogs import DialogPresenter  # noqa: E402
from agent.ui.transparency import TransparencyWindow  # noqa: E402
from agent.ui.tray import SystemTrayIcon, TrayVisibilityError  # noqa: E402

logger = logging.getLogger("OGK-TrayApp")

AUTOSTART_RUN_KEY: str = r"Software\Microsoft\Windows\CurrentVersion\Run"
AUTOSTART_VALUE_NAME: str = "OpenGuardKidsTray"
DEFAULT_POLL_INTERVAL_SEC: float = 2.0


def build_child_dashboard_url(server_url: str) -> str:
    """Xây dựng URL mở màn hình báo cáo & nhật ký NT5 của trẻ."""
    cleaned = server_url.strip().rstrip("/")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise ValueError("server_url must be a valid http:// or https:// URL.")
    return f"{cleaned}/dashboard"


def _default_winreg_loader() -> Any:
    """Nạp động winreg để tương thích Linux CI."""
    return importlib.import_module("winreg")


def configure_user_autostart(
    enable: bool,
    *,
    python_exe: str | None = None,
    script_path: Path | None = None,
    winreg_loader: Callable[[], Any] | None = None,
) -> bool:
    """Đăng ký hoặc gỡ khởi động cùng phiên trẻ tại HKCU\\...\\Run."""
    loader = _default_winreg_loader if winreg_loader is None else winreg_loader
    try:
        winreg = loader()
    except ImportError:
        logger.warning("winreg is unavailable on this platform.")
        return False

    exe = python_exe or sys.executable
    target_script = (
        Path(__file__).resolve() if script_path is None else Path(script_path)
    )
    command_line = f'"{exe}" "{target_script}"'
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, AUTOSTART_RUN_KEY) as key:
        if enable:
            winreg.SetValueEx(
                key,
                AUTOSTART_VALUE_NAME,
                0,
                winreg.REG_SZ,
                command_line,
            )
            return True
        try:
            winreg.DeleteValue(key, AUTOSTART_VALUE_NAME)
        except FileNotFoundError:
            return True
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
        self._lock = threading.RLock()

        self._pipe_client = (
            pipe_client
            if pipe_client is not None
            else NamedPipeClient(pipe_name=pipe_name)
        )
        self._dialogs = (
            dialog_presenter
            if dialog_presenter is not None
            else DialogPresenter()
        )
        self._bridge = (
            bridge
            if bridge is not None
            else UserSessionAgentBridge(
                self._pipe_client,
                on_notification=self._handle_notification,
            )
        )
        self._transparency = (
            transparency_window
            if transparency_window is not None
            else TransparencyWindow(
                self._pipe_client,
                self._dialogs,
                status_provider=lambda: self._last_status,
            )
        )
        self._tray = (
            tray_icon
            if tray_icon is not None
            else SystemTrayIcon(
                on_open_transparency=self.open_transparency,
                on_request_more_time=self.handle_request_more_time,
                on_report_false_block=self.handle_report_false_block,
                on_open_child_dashboard=self.open_child_dashboard,
                on_visibility_failed=self._on_visibility_failed,
            )
        )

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
        self._stop_event.set()

    def _handle_notification(self, notification: Mapping[str, Any]) -> None:
        content = self._dialogs.show_notification(notification)
        self._tray.notify(content.title, content.message)

    def poll_once(self) -> dict[str, Any] | None:
        """Thực hiện 1 lượt đồng bộ Named Pipe và cập nhật biểu tượng."""
        try:
            resp = self._bridge.poll_once()
        except (OSError, ValueError) as exc:
            logger.warning("Named Pipe poll failed: %s", exc)
            with self._lock:
                self._last_status = None
            self._tray.update_status(None)
            return None

        raw_status = resp.get("status")
        if isinstance(raw_status, Mapping):
            status_dict = dict(raw_status)
            with self._lock:
                self._last_status = status_dict
            self._tray.update_status(status_dict)
            return status_dict
        return self.last_status

    def open_transparency(self) -> Any:
        """Mở màn hình 'Ứng dụng này ghi nhận gì về em' (NT1)."""
        return self._transparency.open(self.last_status)

    def handle_request_more_time(self) -> dict[str, Any] | None:
        """Hỏi và gửi yêu cầu 'Xin thêm giờ' qua Named Pipe (NT3)."""
        answer = self._dialogs.prompt_more_time()
        if answer is None:
            return None
        return self._transparency.submit_more_time(answer[0], answer[1])

    def handle_report_false_block(self) -> dict[str, Any] | None:
        """Hỏi và gửi yêu cầu 'Báo chặn nhầm' qua Named Pipe (NT3)."""
        answer = self._dialogs.prompt_false_block()
        if answer is None:
            return None
        return self._transparency.submit_false_block(answer[0], answer[1])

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
            self.poll_once()
            count += 1
            if max_polls is not None and count >= max_polls:
                break
            self._stop_event.wait(self._poll_interval_sec)

    def stop(self) -> None:
        """Dừng vòng lặp đồng bộ và biểu tượng khay hệ thống."""
        self._stop_event.set()
        self._tray.stop()
        with self._lock:
            thread = self._poll_thread
            self._poll_thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=3.0)

    def run(self, *, max_polls: int | None = None) -> int:
        """Chạy đồng bộ Pipe nền + biểu tượng Tray trên luồng chính."""
        self._stop_event.clear()
        initial_status = self.poll_once()
        poll_thread = threading.Thread(
            target=self._poll_loop,
            kwargs={"max_polls": max_polls},
            name="OGK-TrayPoll",
            daemon=True,
        )
        with self._lock:
            self._poll_thread = poll_thread
        poll_thread.start()
        try:
            self._tray.run(startup_status=initial_status)
            return 0
        except TrayVisibilityError:
            self._stop_event.set()
            return 1
        finally:
            self._stop_event.set()
            if poll_thread.is_alive():
                poll_thread.join(timeout=3.0)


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
        help="Đăng ký Tray UI tự chạy khi trẻ đăng nhập (HKCU Run)",
    )
    parser.add_argument(
        "--remove-autostart",
        action="store_true",
        help="Gỡ đăng ký tự chạy của Tray UI khỏi HKCU Run",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.install_autostart:
        return 0 if configure_user_autostart(True) else 1
    if args.remove_autostart:
        return 0 if configure_user_autostart(False) else 1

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
