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

import importlib
import logging
import queue
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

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


def compute_effective_remaining(
    status: Mapping[str, Any] | None,
) -> tuple[float | None, bool]:
    """Lấy thời gian còn lại ngắn nhất giữa hạn mức ngày và giờ giới nghiêm."""
    if not status:
        return None, False
    raw_quota = status.get("remaining_seconds")
    raw_curfew = status.get("curfew_remaining_seconds")
    quota_sec = float(raw_quota) if raw_quota is not None else None
    curfew_sec = float(raw_curfew) if raw_curfew is not None else None
    if curfew_sec is not None and (
        quota_sec is None or curfew_sec <= quota_sec
    ):
        return curfew_sec, True
    return quota_sec, False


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
        if (
            grace is not None
            and kind == "grace_started"
            and "giây" not in body.lower()
        ):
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

    if kind in {
        "grant_time",
        "unlocked",
        "child_request_response",
        "parent_break",
        "task_assigned",
        "task_resolved",
    }:
        title = raw_title or "Phản hồi từ Phụ huynh"
        body = raw_message or "Phụ huynh vừa cập nhật trạng thái cho em."
        if (
            kind == "child_request_response"
            and meta.get("status") == "invalid"
        ):
            return DialogContent(title, body, actor, "error", kind)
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


_UI_STOP_SENTINEL = object()
_UiTaskFn = Callable[[Any, Any, Any, Any], Any]
_TK_NAMED_FONTS: tuple[str, ...] = (
    "TkDefaultFont",
    "TkTextFont",
    "TkHeadingFont",
    "TkMenuFont",
    "TkCaptionFont",
)


def _resolve_ui_font() -> str:
    """Nạp font Be Vietnam Pro dùng chung với màn hình minh bạch."""
    from agent.ui.transparency import _dashboard_font

    return _dashboard_font()


def _apply_tk_font_defaults(
    root: Any,
    family: str,
    *,
    font_mod: Any = None,
) -> None:
    """Áp dụng font mặc định cho cửa sổ Tk và hộp thoại simpledialog."""
    if hasattr(root, "option_add"):
        root.option_add("*Font", (family, 10))
    if font_mod is None:
        if not hasattr(root, "tk"):
            return
        font_mod = importlib.import_module("tkinter.font")
    for name in _TK_NAMED_FONTS:
        font_mod.nametofont(name).configure(family=family)


class TkUiDispatcher:
    """Điều phối 1 luồng Tkinter & 1 tk.Tk() ẩn duy nhất cho toàn bộ UI."""

    def __init__(
        self,
        *,
        tk_loader: Callable[[], tuple[Any, Any, Any]] | None = None,
        poll_ms: int = 16,
    ) -> None:
        """Khởi tạo bộ điều phối luồng UI kèm hàng đợi không chặn."""
        self._tk_loader = (
            _default_tk_loader if tk_loader is None else tk_loader
        )
        self._poll_ms = max(10, int(poll_ms))
        self._queue: queue.Queue[Any] = queue.Queue()
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._init_error: BaseException | None = None
        self._tk_bundle: tuple[Any, Any, Any] | None = None
        self._root: Any = None

    def _run_loop(self) -> None:
        try:
            bundle = self._tk_loader()
            tk_mod = bundle[0]
            root = tk_mod.Tk()
            _apply_tk_font_defaults(root, _resolve_ui_font())
            root.withdraw()
            root.attributes("-topmost", True)
            self._tk_bundle = bundle
            self._root = root
        except BaseException as exc:  # noqa: BLE001
            self._init_error = exc
            self._ready.set()
            return

        self._ready.set()

        def _drain() -> None:
            stopped = False
            while True:
                try:
                    item = self._queue.get_nowait()
                except queue.Empty:
                    break
                if item is _UI_STOP_SENTINEL:
                    stopped = True
                    break
                fn, done_evt, box = item
                try:
                    box["value"] = fn(*bundle, root)
                except BaseException as exc:  # noqa: BLE001
                    box["error"] = exc
                finally:
                    if done_evt is not None:
                        done_evt.set()
            if stopped:
                root.destroy()
                return
            root.after(self._poll_ms, _drain)

        root.after(self._poll_ms, _drain)
        try:
            root.mainloop()
        finally:
            with self._lock:
                self._root = None
                self._tk_bundle = None
                self._thread = None

    def _ensure_started(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                thread = self._thread
            else:
                self._ready.clear()
                self._init_error = None
                thread = threading.Thread(
                    target=self._run_loop,
                    name="OGK-TkUI",
                    daemon=True,
                )
                self._thread = thread
                thread.start()
        self._ready.wait(timeout=5.0)
        if self._init_error is not None:
            raise RuntimeError(
                f"Không thể khởi tạo giao diện Tkinter: {self._init_error}"
            ) from self._init_error

    def submit(
        self,
        fn: _UiTaskFn,
        *,
        wait: bool = True,
    ) -> Any:
        """Thực thi tác vụ GUI trên luồng Tkinter duy nhất (an toàn lồng)."""
        with self._lock:
            current_is_ui = (
                self._thread is not None
                and threading.current_thread() is self._thread
            )
            bundle = self._tk_bundle
            root = self._root
        if current_is_ui and bundle is not None and root is not None:
            return fn(*bundle, root)

        self._ensure_started()
        done_evt = threading.Event() if wait else None
        box: dict[str, Any] = {}
        self._queue.put((fn, done_evt, box))
        if done_evt is None:
            return None
        done_evt.wait()
        if "error" in box:
            raise box["error"]
        return box.get("value")

    def stop(self, timeout_sec: float = 2.0) -> None:
        """Dừng luồng Tkinter và giải phóng cửa sổ gốc ẩn."""
        with self._lock:
            thread = self._thread
        if thread is None or not thread.is_alive():
            return
        self._queue.put(_UI_STOP_SENTINEL)
        thread.join(timeout=timeout_sec)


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
        show_task_prompt_fn: (
            Callable[[Mapping[str, Any], Callable[[int], None]], None] | None
        ) = None,
        tk_loader: Callable[[], tuple[Any, Any, Any]] | None = None,
        ui_dispatcher: TkUiDispatcher | None = None,
    ) -> None:
        """Khởi tạo presenter với callback tùy chọn hoặc 1 luồng Tkinter."""
        self._show_message_fn = show_message_fn
        self._prompt_more_time_fn = prompt_more_time_fn
        self._prompt_false_block_fn = prompt_false_block_fn
        self._show_task_prompt_fn = show_task_prompt_fn
        self._tk_loader = (
            _default_tk_loader if tk_loader is None else tk_loader
        )
        self._owns_dispatcher = ui_dispatcher is None
        self._ui_dispatcher = (
            TkUiDispatcher(tk_loader=self._tk_loader)
            if ui_dispatcher is None
            else ui_dispatcher
        )
        self._active_alert_win: Any = None

    def close(self) -> None:
        """Dừng luồng Tkinter nội bộ nếu presenter tự khởi tạo."""
        if self._owns_dispatcher:
            self._ui_dispatcher.stop()

    def _display_via_tk(
        self,
        content: DialogContent,
        *,
        wait: bool = True,
    ) -> None:
        def _show(
            tk_mod: Any,
            messagebox_mod: Any,
            _simpledialog_mod: Any,
            root: Any,
        ) -> None:
            body = content.format_body()
            if not wait and hasattr(tk_mod, "Toplevel"):
                prev = self._active_alert_win
                if prev is not None:
                    self._active_alert_win = None
                    try:
                        prev.destroy()
                    except Exception:
                        logger.debug("Alert already closed", exc_info=True)
                win = tk_mod.Toplevel(root)
                self._active_alert_win = win
                win.title(content.title)
                win.attributes("-topmost", True)

                def _close_alert() -> None:
                    if self._active_alert_win is win:
                        self._active_alert_win = None
                    win.destroy()

                win.protocol("WM_DELETE_WINDOW", _close_alert)
                font = _resolve_ui_font()
                tk_mod.Label(
                    win,
                    text=body,
                    font=(font, 10),
                    wraplength=460,
                    justify="left",
                ).pack(padx=16, pady=(14, 10), anchor="w")
                tk_mod.Button(
                    win,
                    text="Đã hiểu",
                    font=(font, 10, "bold"),
                    command=_close_alert,
                ).pack(pady=(0, 12))
                win.lift()
                return
            if content.severity == "error":
                messagebox_mod.showerror(content.title, body, parent=root)
            elif content.severity == "warning":
                messagebox_mod.showwarning(content.title, body, parent=root)
            else:
                messagebox_mod.showinfo(content.title, body, parent=root)

        self._ui_dispatcher.submit(_show, wait=wait)

    def show_content(
        self,
        content: DialogContent,
        *,
        wait: bool = True,
    ) -> bool:
        """Hiển thị DialogContent; fallback ghi log nếu không có GUI."""
        if self._show_message_fn is not None:
            self._show_message_fn(content)
            return True
        try:
            self._display_via_tk(content, wait=wait)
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
        *,
        wait: bool = True,
    ) -> DialogContent:
        """Định dạng và hiển thị một thông báo IPC từ Windows Service."""
        content = format_notification_dialog(notification)
        self.show_content(content, wait=wait)
        return content

    def prompt_more_time(self) -> tuple[int, str] | None:
        """Hỏi số phút (1..180) và lý do cho yêu cầu 'Xin thêm giờ'."""
        if self._prompt_more_time_fn is not None:
            return self._prompt_more_time_fn()

        def _ask(
            _tk_mod: Any,
            _messagebox_mod: Any,
            simpledialog_mod: Any,
            root: Any,
        ) -> tuple[Any, Any] | None:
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
            return raw_minutes, raw_reason

        result = self._ui_dispatcher.submit(_ask, wait=True)
        if result is None:
            return None
        return validate_more_time_input(result[0], result[1])

    def prompt_false_block(self) -> tuple[str, str] | None:
        """Hỏi tên trang web/ứng dụng và lý do 'Báo chặn nhầm'."""
        if self._prompt_false_block_fn is not None:
            return self._prompt_false_block_fn()

        def _ask(
            _tk_mod: Any,
            _messagebox_mod: Any,
            simpledialog_mod: Any,
            root: Any,
        ) -> tuple[Any, Any] | None:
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
            return raw_subject, raw_reason

        result = self._ui_dispatcher.submit(_ask, wait=True)
        if result is None:
            return None
        return validate_false_block_input(result[0], result[1])

    def show_task_prompt(
        self,
        task: Mapping[str, Any],
        on_complete: Callable[[int], None],
        *,
        wait: bool = False,
    ) -> bool:
        """Hiển thị cửa sổ nhiệm vụ ba mẹ giao kèm nút 'Đã hoàn thành'."""
        if self._show_task_prompt_fn is not None:
            self._show_task_prompt_fn(task, on_complete)
            return True
        task_id = int(task.get("id") or task.get("task_id") or 0)
        title = str(task.get("title") or "Nhiệm vụ mới").strip()
        desc = str(task.get("description") or "").strip()
        reward = int(task.get("reward_minutes") or 15)

        def _open(
            tk_mod: Any,
            _msg_mod: Any,
            _sd_mod: Any,
            root: Any,
        ) -> None:
            win = tk_mod.Toplevel(root)
            win.title("Nhiệm vụ ba mẹ giao")
            win.attributes("-topmost", True)
            win.configure(bg="#f8f9fd")
            font = _resolve_ui_font()
            tk_mod.Label(
                win,
                text=f"Nhiệm vụ: {title}",
                font=(font, 12, "bold"),
                bg="#f8f9fd",
                fg="#202942",
                wraplength=420,
                justify="left",
            ).pack(padx=18, pady=(16, 6), anchor="w")
            if desc:
                tk_mod.Label(
                    win,
                    text=desc,
                    font=(font, 10),
                    bg="#f8f9fd",
                    fg="#475569",
                    wraplength=420,
                    justify="left",
                ).pack(padx=18, pady=(0, 8), anchor="w")
            tk_mod.Label(
                win,
                text=f"Phần thưởng khi hoàn thành: +{reward} phút",
                font=(font, 10, "bold"),
                bg="#ddf7ec",
                fg="#17664e",
                padx=10,
                pady=4,
            ).pack(padx=18, pady=(0, 14), anchor="w")
            btn_row = tk_mod.Frame(win, bg="#f8f9fd")
            btn_row.pack(fill="x", padx=18, pady=(0, 16))

            def _done() -> None:
                if task_id > 0:
                    on_complete(task_id)
                win.destroy()

            tk_mod.Button(
                btn_row,
                text="Đã hoàn thành",
                command=_done,
                bg="#17664e",
                fg="white",
                font=(font, 10, "bold"),
                relief="flat",
                padx=14,
                pady=7,
                cursor="hand2",
            ).pack(side="left", padx=(0, 8))
            tk_mod.Button(
                btn_row,
                text="Để sau",
                command=win.destroy,
                bg="#e2e8f0",
                fg="#0f172a",
                font=(font, 10),
                relief="flat",
                padx=12,
                pady=7,
                cursor="hand2",
            ).pack(side="left")
            win.lift()

        try:
            self._ui_dispatcher.submit(_open, wait=wait)
            return True
        except Exception as exc:  # noqa: BLE001
            logger.warning("Task prompt fallback log (%s): %s", exc, title)
            return False
