"""
OpenGuard Kids - Biểu tượng khay hệ thống (System Tray) & Fail-safe (NT1, F5).
Phân hệ: agent/ui/tray.py (TV1 - Thức).

Tuân thủ:
- NT1: Luôn hiển thị biểu tượng thời gian còn lại + thông báo khi khởi động.
- F5 (Chống lạm dụng / Fail-safe): Không được chạy ngầm không biểu tượng.
  Nếu không thể hiển thị biểu tượng pystray, ném TrayVisibilityError và dừng.
"""

from __future__ import annotations

import importlib
import logging
from collections.abc import Callable, Mapping
from typing import Any

from PIL import Image, ImageDraw

from agent.ui.dialogs import (
    compute_effective_remaining,
    format_remaining_text,
)
from agent.ui.theme import (
    DEFAULT_POLICY_TZ_OFFSET_MINUTES,
    format_iso_policy_time,
)

logger = logging.getLogger("OGK-Tray")

COLOR_OK: str = "#2E7D32"
COLOR_WARN: str = "#EF6C00"
COLOR_LOCKED: str = "#C62828"
LOW_TIME_WARN_SECONDS: float = 600.0
MAX_TOOLTIP_LENGTH: int = 120

STARTUP_NOTICE_TITLE: str = "OpenGuard Kids đang hoạt động"
STARTUP_NOTICE_MESSAGE: str = (
    "Ứng dụng đang đồng hành cùng em. Bấm biểu tượng để xem thời gian còn lại."
)
MAX_WIN32_NOTIFY_TITLE_LEN: int = 63
MAX_WIN32_NOTIFY_MESSAGE_LEN: int = 255


def _truncate_win32_text(text: str, max_len: int) -> str:
    """Cắt chuỗi theo giới hạn NOTIFYICONDATAW (szInfoTitle=63, szInfo=255)."""
    if len(text) <= max_len:
        return text
    if max_len <= 1:
        return text[:max_len]
    return f"{text[: max_len - 1]}…"


class TrayVisibilityError(RuntimeError):
    """Ngoại lệ Fail-safe F5 khi không thể hiển thị biểu tượng khay."""


def select_tray_status_color(status: Mapping[str, Any] | None) -> str:
    """Chọn màu biểu tượng theo trạng thái: xanh / cam / đỏ."""
    if not status:
        return COLOR_LOCKED
    if status.get("parent_break_active"):
        return COLOR_OK
    if status.get("manual_locked") or status.get("is_curfew_now"):
        return COLOR_LOCKED
    remaining, _curfew_dominant = compute_effective_remaining(status)
    if remaining is not None:
        if remaining <= 0.0:
            return COLOR_LOCKED
        if remaining <= LOW_TIME_WARN_SECONDS:
            return COLOR_WARN
    return COLOR_OK


def format_remaining_tooltip(status: Mapping[str, Any] | None) -> str:
    """Tạo chuỗi tooltip khay hệ thống (<= 120 ký tự cho Windows Shell)."""
    if not status:
        return "OpenGuard Kids - Đang kết nối dịch vụ..."
    if status.get("parent_break_active"):
        raw_until = str(status.get("parent_break_until") or "").strip()
        raw_offset = status.get("policy_tz_offset_minutes")
        tz_offset = (
            int(raw_offset)
            if raw_offset is not None
            else DEFAULT_POLICY_TZ_OFFSET_MINUTES
        )
        _day, hhmm, _full = format_iso_policy_time(
            raw_until, offset_minutes=tz_offset
        )
        tail = f" đến {hhmm}" if hhmm else ""
        text = f"OpenGuard Kids - Đang tạm nghỉ (Phụ huynh tạm dừng{tail})"
        return text[:MAX_TOOLTIP_LENGTH]
    if status.get("manual_locked"):
        return "OpenGuard Kids - Máy đang tạm khóa bởi Phụ huynh"
    if status.get("is_curfew_now"):
        return "OpenGuard Kids - Đang ngoài khung giờ cho phép"
    remaining, curfew_dominant = compute_effective_remaining(status)
    rem_text = format_remaining_text(remaining)
    curfew_tag = " (đến giờ nghỉ)" if curfew_dominant else ""
    suffix = " (Offline)" if not status.get("server_online") else ""
    text = f"OpenGuard Kids - Còn lại: {rem_text}{curfew_tag}{suffix}"
    return text[:MAX_TOOLTIP_LENGTH]


def create_tray_icon_image(
    color: str = COLOR_OK,
    size: int = 64,
) -> Image.Image:
    """Vẽ biểu tượng khiên OpenGuard Kids bằng Pillow."""
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    pad = max(2, size // 16)
    draw.ellipse(
        (pad, pad, size - pad, size - pad),
        fill=color,
        outline="#FFFFFF",
        width=max(2, size // 16),
    )
    mid = size // 2
    shield = [
        (mid, size // 4),
        (size * 3 // 4, size * 3 // 8),
        (size * 3 // 4, size * 5 // 8),
        (mid, size * 4 // 5),
        (size // 4, size * 5 // 8),
        (size // 4, size * 3 // 8),
    ]
    draw.polygon(shield, fill="#FFFFFF")
    return img


def _load_pystray_module() -> Any:
    """Nạp động pystray; ném TrayVisibilityError nếu thiếu hoặc lỗi."""
    try:
        return importlib.import_module("pystray")
    except Exception as exc:
        raise TrayVisibilityError(
            f"Không thể nạp thư viện pystray để hiển thị biểu tượng: {exc}"
        ) from exc


class SystemTrayIcon:
    """Quản lý biểu tượng pystray, menu tiếng Việt & cơ chế Fail-safe F5."""

    def __init__(
        self,
        *,
        on_open_transparency: Callable[[], Any] | None = None,
        on_request_more_time: Callable[[], Any] | None = None,
        on_report_false_block: Callable[[], Any] | None = None,
        on_open_child_dashboard: Callable[[], Any] | None = None,
        on_visibility_failed: Callable[[Exception], None] | None = None,
        pystray_loader: Callable[[], Any] | None = None,
        image_factory: Callable[[str], Any] = create_tray_icon_image,
    ) -> None:
        """Khởi tạo khay hệ thống kèm các callback nghiệp vụ NT1/NT3/NT5."""
        self._on_open_transparency = on_open_transparency
        self._on_request_more_time = on_request_more_time
        self._on_report_false_block = on_report_false_block
        self._on_open_child_dashboard = on_open_child_dashboard
        self._on_visibility_failed = on_visibility_failed
        self._pystray_loader = (
            _load_pystray_module if pystray_loader is None else pystray_loader
        )
        self._image_factory = image_factory
        self._icon: Any = None
        self._current_status: dict[str, Any] | None = None
        self._image_cache: dict[str, Any] = {}
        self._last_color: str | None = None
        self._last_tooltip: str | None = None

    def _get_cached_image(self, color: str) -> Any:
        img = self._image_cache.get(color)
        if img is None:
            img = self._image_factory(color)
            self._image_cache[color] = img
        return img

    def is_visible(self) -> bool:
        """Kiểm tra biểu tượng khay hiện còn hiển thị trên thanh tác vụ."""
        return self._icon is not None and bool(
            getattr(self._icon, "visible", False)
        )

    @property
    def current_tooltip(self) -> str:
        """Trả về chuỗi tooltip tương ứng trạng thái gần nhất."""
        return format_remaining_tooltip(self._current_status)

    def _build_menu(self, pystray_mod: Any) -> Any:
        def _run_cb(cb: Callable[[], Any] | None) -> Callable[..., None]:
            def _handler(*_args: Any) -> None:
                if cb is not None:
                    cb()

            return _handler

        return pystray_mod.Menu(
            pystray_mod.MenuItem(
                lambda _item: self.current_tooltip,
                None,
                enabled=False,
            ),
            pystray_mod.MenuItem(
                "Ứng dụng này ghi nhận gì về em?",
                _run_cb(self._on_open_transparency),
                default=True,
            ),
            pystray_mod.MenuItem(
                "Xin thêm giờ",
                _run_cb(self._on_request_more_time),
            ),
            pystray_mod.MenuItem(
                "Em nghĩ trang này bị chặn nhầm",
                _run_cb(self._on_report_false_block),
            ),
            pystray_mod.MenuItem(
                "Xem báo cáo nhật ký của em",
                _run_cb(self._on_open_child_dashboard),
            ),
        )

    def update_status(self, status: Mapping[str, Any] | None) -> None:
        """Chỉ cập nhật tooltip, icon (cache) & menu khi có thay đổi."""
        self._current_status = dict(status) if status is not None else None
        if self._icon is None:
            return
        new_tooltip = format_remaining_tooltip(self._current_status)
        new_color = select_tray_status_color(self._current_status)
        if new_color != self._last_color:
            self._icon.icon = self._get_cached_image(new_color)
            self._last_color = new_color
        if new_tooltip != self._last_tooltip:
            self._icon.title = new_tooltip
            self._last_tooltip = new_tooltip
            if hasattr(self._icon, "update_menu"):
                self._icon.update_menu()

    def notify(self, title: str, message: str) -> bool:
        """Gửi thông báo bóng (balloon/toast) an toàn theo chuẩn Win32."""
        if self._icon is None or not hasattr(self._icon, "notify"):
            return False
        safe_title = _truncate_win32_text(
            str(title), MAX_WIN32_NOTIFY_TITLE_LEN
        )
        safe_message = _truncate_win32_text(
            str(message), MAX_WIN32_NOTIFY_MESSAGE_LEN
        )
        try:
            self._icon.notify(safe_message, safe_title)
            return True
        except Exception as exc:  # noqa: BLE001
            logger.debug("Tray notify unavailable: %s", exc)
            return False

    def stop(self) -> None:
        """Dừng biểu tượng khay hệ thống nếu đang chạy."""
        if self._icon is not None:
            self._icon.stop()

    def run(
        self,
        startup_status: Mapping[str, Any] | None = None,
        *,
        on_ready: Callable[[], None] | None = None,
    ) -> None:
        """Khởi chạy khay hệ thống; tự dừng nếu không hiện được icon (F5)."""
        self._current_status = (
            dict(startup_status) if startup_status is not None else None
        )
        visibility_error: list[TrayVisibilityError] = []

        def _fail(exc: TrayVisibilityError) -> None:
            visibility_error.append(exc)
            if self._on_visibility_failed is not None:
                self._on_visibility_failed(exc)
            if self._icon is not None:
                self._icon.stop()

        try:
            pystray_mod = self._pystray_loader()
            init_color = select_tray_status_color(self._current_status)
            init_tooltip = self.current_tooltip
            icon_img = self._get_cached_image(init_color)
            self._last_color = init_color
            self._last_tooltip = init_tooltip
            menu = self._build_menu(pystray_mod)
            self._icon = pystray_mod.Icon(
                "OpenGuardKids",
                icon_img,
                init_tooltip,
                menu,
            )

            def _setup(icon: Any) -> None:
                icon.visible = True
                if not bool(getattr(icon, "visible", False)):
                    _fail(
                        TrayVisibilityError(
                            "Không thể hiển thị biểu tượng khay hệ thống (F5)."
                        )
                    )
                    return
                self.notify(STARTUP_NOTICE_TITLE, STARTUP_NOTICE_MESSAGE)
                if on_ready is not None:
                    on_ready()

            self._icon.run(setup=_setup)
        except TrayVisibilityError as exc:
            if not visibility_error:
                _fail(exc)
            raise visibility_error[0] from exc
        except Exception as exc:
            wrapped = TrayVisibilityError(
                f"Biểu tượng khay hệ thống gặp lỗi và buộc dừng (F5): {exc}"
            )
            _fail(wrapped)
            raise wrapped from exc

        if visibility_error:
            raise visibility_error[0]
