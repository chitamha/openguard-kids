"""
OpenGuard Kids - Màn hình minh bạch cho trẻ tiểu học (NT1/NT2/NT3/NT5/NT6).
Phân hệ: agent/ui/transparency.py (TV1 - Thức).

Tuân thủ:
- NT1: Ngôn ngữ thân thiện, giải thích rõ 'Ứng dụng này ghi nhận gì về em'.
- NT2: Cam kết không đọc tin nhắn, không chụp màn hình, không ghi phím gõ.
- NT3: Hai nút 'Xin thêm giờ' và 'Em nghĩ trang này bị chặn nhầm' qua IPC.
- NT6: Công khai 7 địa chỉ cứu nạn & Tổng đài bảo vệ trẻ em 111 luôn mở.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from agent.ipc.pipe_client import NamedPipeClient
from agent.ui.dialogs import (
    DialogContent,
    DialogPresenter,
    TkUiDispatcher,
    compute_effective_remaining,
    format_remaining_text,
    validate_false_block_input,
    validate_more_time_input,
)

TRANSPARENCY_TITLE: str = "Ứng dụng này ghi nhận gì về em?"

WHAT_WE_RECORD: tuple[str, ...] = (
    "Tên ứng dụng em đang mở (ví dụ: Paint, Word, Game).",
    "Tên trang web chính (ví dụ: youtube.com), không lưu đường dẫn chi tiết.",
    "Tổng thời gian em đã dùng máy tính trong ngày và số lần bị chặn.",
)

WHAT_WE_NEVER_RECORD: tuple[str, ...] = (
    "KHÔNG đọc tin nhắn, email, bài làm hay tệp cá nhân của em.",
    "KHÔNG ghi lại những phím em gõ (không có keylogger).",
    "KHÔNG chụp ảnh màn hình hay quay video máy tính của em.",
    "KHÔNG gửi dữ liệu của em cho bất kỳ công ty quảng cáo bên thứ ba nào.",
)

EMERGENCY_SAFE_SITES: tuple[str, ...] = (
    "111.vn",
    "tongdai111.vn",
    "hoctructuyen.tongdai111.vn",
    "bocongan.gov.vn",
    "moh.gov.vn",
    "khonggianmang.vn",
    "unicef.org",
)

CHILD_RIGHTS: tuple[str, ...] = (
    "Em luôn biết khi nào ứng dụng đang chạy nhờ biểu tượng trên thanh khay.",
    "Em được xem cùng báo cáo và lịch sử thay đổi quy tắc mà ba mẹ xem.",
    "Em có thể bấm 'Xin thêm giờ' hoặc 'Báo chặn nhầm' để gửi ba mẹ.",
    "Tổng đài Quốc gia Bảo vệ Trẻ em 111 luôn miễn chặn mọi lúc.",
)


@dataclass(frozen=True)
class TransparencyContent:
    """Dữ liệu hiển thị của màn hình 'Ứng dụng này ghi nhận gì về em'."""

    title: str
    greeting: str
    status_summary: str
    what_we_record: tuple[str, ...]
    what_we_never_record: tuple[str, ...]
    child_rights: tuple[str, ...]
    emergency_sites: tuple[str, ...]


def _format_used_time(seconds: float) -> str:
    """Match the dashboard's nearest-minute display for elapsed whole seconds."""
    elapsed = max(0, int(seconds))
    if 0 < elapsed < 60:
        return f"{elapsed} giây"
    hours, minutes = divmod((elapsed + 30) // 60, 60)
    return f"{hours} giờ {minutes} phút" if hours else f"{minutes} phút"


def build_transparency_content(
    status: Mapping[str, Any] | None = None,
) -> TransparencyContent:
    """Dựng nội dung minh bạch dễ hiểu cho học sinh cấp 1 kèm trạng thái."""
    if not status:
        summary = "Đang chờ kết nối với dịch vụ OpenGuard Kids trên máy tính."
    else:
        eff_sec, curfew_dominant = compute_effective_remaining(status)
        rem_text = format_remaining_text(eff_sec)
        if curfew_dominant:
            rem_text = f"{rem_text} (đến giờ nghỉ)"
        online_text = (
            "Đang kết nối máy chủ"
            if status.get("server_online")
            else "Đang chạy ngoại tuyến (offline)"
        )
        policy_ver = int(status.get("policy_version") or 0)
        usage = ""
        if status.get("active_seconds") is not None:
            used = _format_used_time(status["active_seconds"])
            usage = f"Đã dùng hôm nay trên máy này: {used}\n"
        summary = (
            f"{usage}Thời gian còn lại hôm nay: {rem_text}\n"
            f"Phiên bản quy tắc: v{policy_ver} | {online_text}"
        )
    return TransparencyContent(
        title=TRANSPARENCY_TITLE,
        greeting=(
            "Chào em! OpenGuard Kids là người bạn giúp ba mẹ đồng hành "
            "cùng em học tập và giải trí an toàn trên máy tính."
        ),
        status_summary=summary,
        what_we_record=WHAT_WE_RECORD,
        what_we_never_record=WHAT_WE_NEVER_RECORD,
        child_rights=CHILD_RIGHTS,
        emergency_sites=EMERGENCY_SAFE_SITES,
    )


def _default_tk_module() -> Any:
    """Nạp động Tkinter phục vụ Linux CI không có display."""
    return importlib.import_module("tkinter")


class TransparencyWindow:
    """Cửa sổ minh bạch NT1/NT3 nối Named Pipe gửi yêu cầu lên Service."""

    def __init__(
        self,
        pipe_client: NamedPipeClient,
        dialog_presenter: DialogPresenter,
        *,
        status_provider: Callable[[], Mapping[str, Any] | None] | None = None,
        ui_renderer: Callable[
            [TransparencyContent, Callable[[], None], Callable[[], None]],
            None,
        ]
        | None = None,
        tk_loader: Callable[[], Any] | None = None,
        ui_dispatcher: TkUiDispatcher | None = None,
    ) -> None:
        """Khởi tạo cửa sổ minh bạch với NamedPipeClient và DialogPresenter."""
        self._pipe_client = pipe_client
        self._dialogs = dialog_presenter
        self._status_provider = status_provider
        self._ui_renderer = ui_renderer
        self._tk_loader = _default_tk_module if tk_loader is None else (
            tk_loader
        )
        self._owns_dispatcher = ui_dispatcher is None
        self._ui_dispatcher = (
            TkUiDispatcher(
                tk_loader=lambda: (self._tk_loader(), None, None)
            )
            if ui_dispatcher is None
            else ui_dispatcher
        )
        self._active_win: Any = None

    def close(self) -> None:
        """Dừng luồng Tkinter nội bộ nếu cửa sổ tự khởi tạo."""
        if self._owns_dispatcher:
            self._ui_dispatcher.stop()

    def submit_more_time(
        self,
        minutes: Any,
        reason: str,
    ) -> dict[str, Any]:
        """Kiểm định và gửi yêu cầu 'Xin thêm giờ' qua Named Pipe (NT3)."""
        clean_minutes, clean_reason = validate_more_time_input(minutes, reason)
        resp = self._pipe_client.request_more_time(
            requested_minutes=clean_minutes,
            reason=clean_reason,
        )
        if resp.get("ok"):
            self._dialogs.show_content(
                DialogContent(
                    title="Đã gửi yêu cầu xin thêm giờ",
                    message=(
                        f"Em đã xin thêm {clean_minutes} phút. "
                        "Ba mẹ sẽ nhận được yêu cầu sớm nhé!"
                    ),
                    actor="Hệ thống OpenGuard Kids",
                    severity="info",
                    kind="grant_time",
                ),
                wait=False,
            )
        else:
            self._dialogs.show_content(
                DialogContent(
                    title="Chưa gửi được yêu cầu",
                    message=str(resp.get("error") or "Vui lòng thử lại sau."),
                    actor="Hệ thống OpenGuard Kids",
                    severity="error",
                    kind="error",
                ),
                wait=False,
            )
        return resp

    def submit_false_block(
        self,
        subject: str,
        reason: str,
    ) -> dict[str, Any]:
        """Kiểm định NT2 và gửi yêu cầu 'Báo chặn nhầm' qua Named Pipe."""
        clean_subject, clean_reason = validate_false_block_input(
            subject, reason
        )
        resp = self._pipe_client.report_false_block(
            target_subject=clean_subject,
            reason=clean_reason,
        )
        if resp.get("ok"):
            self._dialogs.show_content(
                DialogContent(
                    title="Đã gửi báo chặn nhầm",
                    message=(
                        f"Đã báo '{clean_subject}' cho ba mẹ xem xét mở lại."
                    ),
                    actor="Hệ thống OpenGuard Kids",
                    severity="info",
                    kind="child_request_response",
                ),
                wait=False,
            )
        else:
            self._dialogs.show_content(
                DialogContent(
                    title="Chưa gửi được báo cáo",
                    message=str(resp.get("error") or "Vui lòng thử lại sau."),
                    actor="Hệ thống OpenGuard Kids",
                    severity="error",
                    kind="error",
                ),
                wait=False,
            )
        return resp

    def _prompt_and_send_more_time(self) -> None:
        try:
            answer = self._dialogs.prompt_more_time()
            if answer is not None:
                self.submit_more_time(answer[0], answer[1])
        except (ValueError, OSError) as exc:
            self._dialogs.show_content(
                DialogContent(
                    title="Không thể gửi yêu cầu",
                    message=str(exc),
                    actor="Hệ thống OpenGuard Kids",
                    severity="error",
                    kind="error",
                )
            )

    def _prompt_and_send_false_block(self) -> None:
        try:
            answer = self._dialogs.prompt_false_block()
            if answer is not None:
                self.submit_false_block(answer[0], answer[1])
        except (ValueError, OSError) as exc:
            self._dialogs.show_content(
                DialogContent(
                    title="Không thể gửi báo chặn nhầm",
                    message=str(exc),
                    actor="Hệ thống OpenGuard Kids",
                    severity="error",
                    kind="error",
                )
            )

    def _render_tk_window(
        self,
        content: TransparencyContent,
        *,
        wait: bool = False,
    ) -> None:
        def _open_toplevel(
            tk_mod: Any,
            _msg_mod: Any,
            _dlg_mod: Any,
            root: Any,
        ) -> None:
            if self._active_win is not None:
                self._active_win.lift()
                self._active_win.focus_force()
                return
            win = tk_mod.Toplevel(root)
            self._active_win = win
            win.title(content.title)

            def _on_close() -> None:
                self._active_win = None
                win.destroy()

            win.protocol("WM_DELETE_WINDOW", _on_close)

            tk_mod.Label(
                win,
                text=content.greeting,
                wraplength=580,
                justify="left",
            ).pack(padx=16, pady=(14, 6), anchor="w")
            status_label = tk_mod.Label(
                win,
                text=content.status_summary,
                wraplength=580,
                justify="left",
                anchor="w",
            )
            status_label.pack(padx=16, pady=(0, 10), anchor="w")
            provider = self._status_provider
            if provider is not None:
                # Read cached tray state without blocking Tk on IPC.
                previous = content.status_summary

                def refresh_status() -> None:
                    nonlocal previous
                    if self._active_win is not win:
                        return
                    latest = build_transparency_content(provider())
                    if latest.status_summary != previous:
                        previous = latest.status_summary
                        status_label.configure(text=previous)
                    root.after(1000, refresh_status)

                root.after(1000, refresh_status)

            sections = (
                ("Những gì ứng dụng ghi nhận:", content.what_we_record),
                (
                    "Những gì ứng dụng KHÔNG ghi nhận:",
                    content.what_we_never_record,
                ),
                ("Quyền lợi của em:", content.child_rights),
                (
                    "Địa chỉ an toàn luôn mở (NT6):",
                    (", ".join(content.emergency_sites),),
                ),
            )
            for heading, items in sections:
                tk_mod.Label(win, text=heading, anchor="w").pack(
                    padx=16, pady=(6, 2), anchor="w"
                )
                for line in items:
                    tk_mod.Label(
                        win,
                        text=f"• {line}",
                        wraplength=570,
                        justify="left",
                        anchor="w",
                    ).pack(padx=24, pady=1, anchor="w")

            btn_frame = tk_mod.Frame(win)
            btn_frame.pack(pady=14)
            tk_mod.Button(
                btn_frame,
                text="Xin thêm giờ",
                command=self._prompt_and_send_more_time,
            ).pack(side="left", padx=8)
            tk_mod.Button(
                btn_frame,
                text="Em nghĩ trang này bị chặn nhầm",
                command=self._prompt_and_send_false_block,
            ).pack(side="left", padx=8)

        self._ui_dispatcher.submit(_open_toplevel, wait=wait)

    def open(
        self,
        status: Mapping[str, Any] | None = None,
        *,
        wait: bool = False,
    ) -> TransparencyContent:
        """Mở cửa sổ minh bạch với dữ liệu mới nhất (không chặn Tray)."""
        eff_status = (
            status
            if status is not None
            else (
                self._status_provider()
                if self._status_provider is not None
                else None
            )
        )
        content = build_transparency_content(eff_status)
        if self._ui_renderer is not None:
            self._ui_renderer(
                content,
                self._prompt_and_send_more_time,
                self._prompt_and_send_false_block,
            )
        else:
            self._render_tk_window(content, wait=wait)
        return content
