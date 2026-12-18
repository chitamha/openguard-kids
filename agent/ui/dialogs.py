"""
OpenGuard Kids - Popup cảnh báo 10/5/1p, ân hạn 60s & lý do chặn (NT3/NT4).
Phân hệ: agent/ui/dialogs.py (TV1 - Thức).

Tuân thủ:
- NT3: Kiểm định dữ liệu đầu vào khi trẻ gửi 'Xin thêm giờ' (1..180 phút)
  và 'Em nghĩ trang này bị chặn nhầm' (chuẩn hóa FQDN/tên tệp theo NT2).
- NT4: Mọi thông báo chặn hoặc khóa máy đều giải thích rõ lý do và người
  đặt luật; tuyệt đối không im lặng hay giả vờ lỗi mạng.
"""

from __future__ import annotations

from dataclasses import dataclass
import importlib
import logging
from typing import Any, Callable, Mapping

from agent.storage.local_cache import sanitize_subject_for_request

logger = logging.getLogger("OGK-Dialogs")

MAX_REASON_LENGTH: int = 255
MIN_MORE_TIME_MINUTES: int = 1
MAX_MORE_TIME_MINUTES: int = 180


@dataclass(frozen=True)
class DialogContent:
    """Nội dung hộp thoại minh bạch hiển thị cho trẻ em."""

    title: str
    message: str
    actor: str
    severity: str
    kind: str

    def format_body(self) -> str:
        """Ghép thông điệp chính kèm dòng ghi rõ người đặt luật (NT4)."""
        clean_actor = self.actor.strip() or "Phụ huynh"
        return f"{self.message}\n\nNgười đặt quy tắc: {clean_actor}"


def format_remaining_text(seconds: float | None) -> str:
    """Định dạng thời gian còn lại sang tiếng Việt dễ hiểu cho trẻ."""
    if seconds is None:
        return "Không giới hạn"
    total = int(max(0.0, float(seconds)))
    if total == 0:
        return "Đã hết giờ"
    if total < 60:
        return "Dưới 1 phút"
    hours, rem_sec = divmod(total, 3600)
    minutes = rem_sec // 60
    if hours > 0 and minutes > 0:
        return f"{hours} giờ {minutes} phút"
    if hours > 0:
        return f"{hours} giờ"
    return f"{minutes} phút"


def format_notification_dialog(
    notification: Mapping[str, Any],
) -> DialogContent:
    """Chuyển thông báo IPC từ Service thành nội dung hộp thoại NT4."""
    kind = str(notification.get("kind", "info")).strip().lower()
    raw_title = str(notification.get("title", "")).strip()
    raw_message = str(notification.get("message", "")).strip()
    actor = str(notification.get("actor", "Phụ huynh")).strip() or "Phụ huynh"
    metadata = notification.get("metadata")
    meta: Mapping[str, Any] = (
        metadata if isinstance(metadata, Mapping) else {}
    )

    if kind == "warning":
        title = raw_title or "Sắp hết thời gian sử dụng"
        body = raw_message or "Em hãy chuẩn bị lưu bài học nhé."
        if "lưu bài" not in body.lower():
            body = f"{body}\nEm hãy nhớ lưu lại bài làm của mình nhé."
        return DialogContent(title, body, actor, "warning", kind)

    if kind in {"grace_started", "lock_due"}:
        grace = meta.get("grace_remaining_sec")
        title = raw_title or "Thời gian ân hạn 60 giây"
        body = raw_message or "Máy tính sắp khóa theo lịch/hạn mức."
        if grace is not None and kind == "grace_started":
            body = f"{body}\nEm còn {int(float(grace))} giây để lưu bài."
        return DialogContent(title, body, actor, "warning", kind)

    if kind == "block_reason":
        subject = str(meta.get("subject", "")).strip()
        block_type = str(meta.get("block_type", "Quy tắc")).strip()
        title = raw_title or f"Đã chặn ({block_type}): {subject}"
        body = raw_message or (
            f"'{subject}' đang nằm trong danh sách giới hạn. "
            "Nếu em nghĩ bị chặn nhầm, hãy bấm 'Báo chặn nhầm'."
        )
        return DialogContent(title, body, actor, "error", kind)

    if kind in {"grant_time", "unlocked", "child_request_response"}:
        title = raw_title or "Phản hồi từ Phụ huynh"
        body = raw_message or "Phụ huynh vừa cập nhật trạng thái cho em."
        return DialogContent(title, body, actor, "info", kind)

    if kind in {"dns_tampered", "offline_expired"}:
        title = raw_title or "Thông báo bảo vệ hệ thống"
        body = raw_message or "Hệ thống vừa tự động bảo vệ cấu hình an toàn."
        return DialogContent(title, body, actor, "warning", kind)

    return DialogContent(
        raw_title or "Thông báo OpenGuard Kids",
        raw_message or "Hệ thống đang hoạt động bình thường.",
        actor,
        "info",
        kind,
    )


def validate_more_time_input(
    minutes_raw: Any,
    reason: str,
) -> tuple[int, str]:
    """Kiểm định đầu vào yêu cầu 'Xin thêm giờ' (1..180 phút, lý do)."""
    if isinstance(minutes_raw, bool):
        raise ValueError("Số phút xin thêm phải là số nguyên từ 1 đến 180.")
    try:
        minutes = int(str(minutes_raw).strip())
    except (TypeError, ValueError) as exc:
        raise ValueError(
            "Số phút xin thêm phải là số nguyên từ 1 đến 180."
        ) from exc
    if not MIN_MORE_TIME_MINUTES <= minutes <= MAX_MORE_TIME_MINUTES:
        raise ValueError("Số phút xin thêm phải từ 1 đến 180.")

    clean_reason = reason.strip()
    if not clean_reason:
        raise ValueError("Em hãy viết lý do ngắn gọn trước khi gửi nhé.")
    if len(clean_reason) > MAX_REASON_LENGTH:
        raise ValueError(
            f"Lý do tối đa {MAX_REASON_LENGTH} ký tự."
        )
    return minutes, clean_reason


def validate_false_block_input(
    subject_raw: str,
    reason: str,
) -> tuple[str, str]:
    """Kiểm định & chuẩn hóa NT2 đầu vào yêu cầu 'Báo chặn nhầm'."""
    clean_subject = sanitize_subject_for_request(subject_raw)
    clean_reason = reason.strip()
    if not clean_reason:
        raise ValueError("Em hãy viết lý do vì sao cần mở trang/ứng dụng này.")
    if len(clean_reason) > MAX_REASON_LENGTH:
        raise ValueError(
            f"Lý do tối đa {MAX_REASON_LENGTH} ký tự."
        )
    return clean_subject, clean_reason


def _default_tk_loader() -> tuple[Any, Any, Any]:
    """Nạp động Tkinter để tương thích môi trường Linux CI không có GUI."""
    tk_mod = importlib.import_module("tkinter")
    messagebox_mod = importlib.import_module("tkinter.messagebox")
    simpledialog_mod = importlib.import_module("tkinter.simpledialog")
    return tk_mod, messagebox_mod, simpledialog_mod


class DialogPresenter:
    """Bộ hiển thị popup thông báo và hộp thoại gửi yêu cầu NT3."""

    def __init__(
        self,
        *,
        show_message_fn: Callable[[DialogContent], None] | None = None,
        prompt_more_time_fn: Callable[[], tuple[int, str] | None]
        | None = None,
        prompt_false_block_fn: Callable[[], tuple[str, str] | None]
        | None = None,
        tk_loader: Callable[[], tuple[Any, Any, Any]] | None = None,
    ) -> None:
        """Khởi tạo presenter với callback tùy chọn hoặc Tkinter thật."""
        self._show_message_fn = show_message_fn
        self._prompt_more_time_fn = prompt_more_time_fn
        self._prompt_false_block_fn = prompt_false_block_fn
        self._tk_loader = (
            _default_tk_loader if tk_loader is None else tk_loader
        )

    def _display_via_tk(self, content: DialogContent) -> None:
        tk_mod, messagebox_mod, _simpledialog_mod = self._tk_loader()
        root = tk_mod.Tk()
        try:
            root.withdraw()
            root.attributes("-topmost", True)
            body = content.format_body()
            if content.severity == "error":
                messagebox_mod.showerror(content.title, body, parent=root)
            elif content.severity == "warning":
                messagebox_mod.showwarning(content.title, body, parent=root)
            else:
                messagebox_mod.showinfo(content.title, body, parent=root)
        finally:
            root.destroy()

    def show_content(self, content: DialogContent) -> bool:
        """Hiển thị DialogContent; fallback ghi log nếu không có GUI."""
        if self._show_message_fn is not None:
            self._show_message_fn(content)
            return True
        try:
            self._display_via_tk(content)
            return True
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "Dialog fallback log (%s): %s - %s",
                exc,
                content.title,
                content.message,
            )
            return False

    def show_notification(
        self,
        notification: Mapping[str, Any],
    ) -> DialogContent:
        """Định dạng và hiển thị một thông báo IPC từ Windows Service."""
        content = format_notification_dialog(notification)
        self.show_content(content)
        return content

    def prompt_more_time(self) -> tuple[int, str] | None:
        """Hỏi số phút (1..180) và lý do cho yêu cầu 'Xin thêm giờ'."""
        if self._prompt_more_time_fn is not None:
            return self._prompt_more_time_fn()
        tk_mod, _messagebox_mod, simpledialog_mod = self._tk_loader()
        root = tk_mod.Tk()
        try:
            root.withdraw()
            root.attributes("-topmost", True)
            raw_minutes = simpledialog_mod.askinteger(
                "Xin thêm giờ",
                "Em muốn xin thêm bao nhiêu phút (1 - 180)?",
                initialvalue=15,
                minvalue=MIN_MORE_TIME_MINUTES,
                maxvalue=MAX_MORE_TIME_MINUTES,
                parent=root,
            )
            if raw_minutes is None:
                return None
            raw_reason = simpledialog_mod.askstring(
                "Xin thêm giờ",
                "Lý do em cần thêm giờ (ví dụ: làm nốt bài tập Toán):",
                parent=root,
            )
            if raw_reason is None:
                return None
        finally:
            root.destroy()
        return validate_more_time_input(raw_minutes, raw_reason)

    def prompt_false_block(self) -> tuple[str, str] | None:
        """Hỏi tên trang web/ứng dụng và lý do 'Báo chặn nhầm'."""
        if self._prompt_false_block_fn is not None:
            return self._prompt_false_block_fn()
        tk_mod, _messagebox_mod, simpledialog_mod = self._tk_loader()
        root = tk_mod.Tk()
        try:
            root.withdraw()
            root.attributes("-topmost", True)
            raw_subject = simpledialog_mod.askstring(
                "Báo chặn nhầm",
                (
                    "Tên trang web hoặc ứng dụng bị chặn "
                    "(ví dụ: khanacademy.org):"
                ),
                parent=root,
            )
            if raw_subject is None:
                return None
            raw_reason = simpledialog_mod.askstring(
                "Báo chặn nhầm",
                "Vì sao em cần dùng trang web / ứng dụng này?",
                parent=root,
            )
            if raw_reason is None:
                return None
        finally:
            root.destroy()
        return validate_false_block_input(raw_subject, raw_reason)
