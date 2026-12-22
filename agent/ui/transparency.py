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
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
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

PAGE = "#f8f9fd"
INK = "#202942"
MUTED = "#58657a"
PURPLE = "#6146ce"
LAVENDER = "#efebff"
MINT = "#ddf7ec"
BORDER = "#e0e5f0"


@lru_cache(maxsize=1)
def _dashboard_font() -> str:
    """Load the existing dashboard font for this process on Windows."""
    if sys.platform == "win32":
        import ctypes

        bundled = getattr(sys, "_MEIPASS", None)
        fonts = (
            Path(bundled) / "dashboard-fonts"
            if bundled
            else (
                Path(__file__).resolve().parents[1]
                / "installer"
                / "windows"
                / "fonts"
            )
        )
        add_font = ctypes.windll.gdi32.AddFontResourceExW
        regular = add_font(
            str(fonts / "BeVietnamPro-Regular.ttf"), 0x10, None
        )
        bold = add_font(str(fonts / "BeVietnamPro-Bold.ttf"), 0x10, None)
        if regular and bold:
            return "Be Vietnam Pro"
    return "Segoe UI"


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
    used_today: str = "Chưa có dữ liệu"
    remaining_today: str = "Chưa có dữ liệu"
    connection: str = (
        "Đang chờ kết nối với dịch vụ OpenGuard Kids trên máy tính."
    )
    online: bool = False


def _format_used_time(seconds: float) -> str:
    """Match dashboard's nearest-minute display for elapsed whole seconds."""
    elapsed = max(0, int(seconds))
    if 0 < elapsed < 60:
        return f"{elapsed} giây"
    hours, minutes = divmod((elapsed + 30) // 60, 60)
    return f"{hours} giờ {minutes} phút" if hours else f"{minutes} phút"


def build_transparency_content(
    status: Mapping[str, Any] | None = None,
) -> TransparencyContent:
    """Dựng nội dung minh bạch dễ hiểu cho học sinh cấp 1 kèm trạng thái."""
    used = remaining = "Chưa có dữ liệu"
    online = bool(status and status.get("server_online"))
    if not status:
        connection = summary = (
            "Đang chờ kết nối với dịch vụ OpenGuard Kids trên máy tính."
        )
    else:
        eff_sec, curfew_dominant = compute_effective_remaining(status)
        rem_text = format_remaining_text(eff_sec)
        if curfew_dominant:
            rem_text = f"{rem_text} (đến giờ nghỉ)"
        online_text = (
            "Đang kết nối máy chủ"
            if online
            else "Đang chạy ngoại tuyến (offline)"
        )
        policy_ver = int(status.get("policy_version") or 0)
        usage = ""
        if status.get("active_seconds") is not None:
            used = _format_used_time(status["active_seconds"])
            usage = f"Đã dùng hôm nay trên máy này: {used}\n"
        remaining = rem_text
        connection = f"Phiên bản quy tắc: v{policy_ver}  ·  {online_text}"
        summary = (
            f"{usage}Thời gian còn lại hôm nay: {rem_text}\n"
            f"Phiên bản quy tắc: v{policy_ver} | {online_text}"
        )
    return TransparencyContent(
        title=TRANSPARENCY_TITLE,
        greeting="Chào em! Mình cùng xem hoạt động hôm nay nhé.",
        status_summary=summary,
        what_we_record=WHAT_WE_RECORD,
        what_we_never_record=WHAT_WE_NEVER_RECORD,
        child_rights=CHILD_RIGHTS,
        emergency_sites=EMERGENCY_SAFE_SITES,
        used_today=used,
        remaining_today=remaining,
        connection=connection,
        online=online,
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
            win.configure(bg=PAGE)
            width = min(800, win.winfo_screenwidth() - 48)
            height = min(650, win.winfo_screenheight() - 100)
            win.geometry(f"{width}x{height}")
            win.minsize(min(width, 620), min(height, 440))
            font = _dashboard_font()

            def _on_close() -> None:
                self._active_win = None
                win.destroy()

            win.protocol("WM_DELETE_WINDOW", _on_close)
            win.bind("<Escape>", lambda _event: _on_close())

            footer = tk_mod.Frame(
                win,
                bg="white",
                highlightbackground=BORDER,
                highlightthickness=1,
            )
            footer.pack(side="bottom", fill="x")
            actions = tk_mod.Frame(footer, bg="white")
            actions.pack(anchor="e", padx=22, pady=12)
            for text, callback, bg, fg, hover in (
                (
                    "Xin thêm giờ",
                    self._prompt_and_send_more_time,
                    PURPLE,
                    "white",
                    "#4c33a9",
                ),
                (
                    "Báo chặn nhầm",
                    self._prompt_and_send_false_block,
                    LAVENDER,
                    "#49349e",
                    "#e0d9ff",
                ),
            ):
                tk_mod.Button(
                    actions,
                    text=text,
                    command=callback,
                    bg=bg,
                    fg=fg,
                    activebackground=hover,
                    activeforeground=fg,
                    cursor="hand2",
                    font=(font, 10, "bold"),
                    padx=16,
                    pady=10,
                    relief="flat",
                    borderwidth=0,
                    highlightthickness=2,
                    highlightbackground="white",
                    highlightcolor=PURPLE,
                    takefocus=True,
                ).pack(side="left", padx=(8, 0))

            scroll = tk_mod.Scrollbar(win, orient="vertical")
            scroll.pack(side="right", fill="y")
            canvas = tk_mod.Canvas(
                win,
                bg=PAGE,
                highlightthickness=0,
                yscrollcommand=scroll.set,
            )
            canvas.pack(fill="both", expand=True)
            scroll.configure(command=canvas.yview)
            content_frame = tk_mod.Frame(canvas, bg=PAGE)
            content_item = canvas.create_window(
                (0, 0), window=content_frame, anchor="nw"
            )
            content_frame.bind(
                "<Configure>",
                lambda _event: canvas.configure(
                    scrollregion=canvas.bbox("all")
                ),
            )
            win.bind(
                "<MouseWheel>",
                lambda event: canvas.yview_scroll(
                    -event.delta // 120, "units"
                ),
            )
            win.bind(
                "<Prior>",
                lambda _event: canvas.yview_scroll(-1, "pages"),
            )
            win.bind(
                "<Next>",
                lambda _event: canvas.yview_scroll(1, "pages"),
            )

            def label(
                parent: Any,
                text: str,
                bg: str,
                *,
                size: int = 10,
                color: str = INK,
                bold: bool = False,
            ) -> Any:
                return tk_mod.Label(
                    parent,
                    text=text,
                    bg=bg,
                    fg=color,
                    anchor="w",
                    justify="left",
                    font=(font, size, "bold" if bold else "normal"),
                )

            hero = tk_mod.Frame(content_frame, bg=LAVENDER)
            hero.pack(fill="x", padx=22, pady=(14, 10))
            label(
                hero,
                "OpenGuard Kids  ·  Góc của bé",
                LAVENDER,
                color="#49349e",
                bold=True,
            ).pack(fill="x", padx=18, pady=(9, 2))
            title = label(hero, content.title, LAVENDER, size=16, bold=True)
            title.pack(fill="x", padx=18)
            greeting = label(hero, content.greeting, LAVENDER, color=MUTED)
            greeting.pack(fill="x", padx=18, pady=(3, 9))

            metrics = tk_mod.Frame(content_frame, bg=PAGE)
            metrics.pack(fill="x", padx=22)
            metrics.grid_columnconfigure((0, 1), weight=1, uniform="metric")
            values = []
            for column, (heading, value, color) in enumerate(
                (
                    (
                        "Đã dùng hôm nay trên máy này",
                        content.used_today,
                        "#49349e",
                    ),
                    (
                        "Thời gian còn lại hôm nay",
                        content.remaining_today,
                        "#17664e",
                    ),
                )
            ):
                card = tk_mod.Frame(
                    metrics,
                    bg="white",
                    highlightbackground=BORDER,
                    highlightthickness=1,
                )
                card.grid(
                    row=0,
                    column=column,
                    sticky="nsew",
                    padx=(0, 6) if column == 0 else (6, 0),
                )
                label(card, heading, "white", color=MUTED).pack(
                    fill="x", padx=14, pady=(8, 0)
                )
                metric_value = label(
                    card, value, "white", size=15, color=color, bold=True
                )
                metric_value.pack(fill="x", padx=14, pady=(2, 9))
                values.append(metric_value)

            tone = MINT if content.online else LAVENDER
            status_label = label(
                content_frame, content.connection, tone, color=INK
            )
            status_label.configure(padx=12, pady=5)
            status_label.pack(fill="x", padx=22, pady=(8, 12))
            provider = self._status_provider
            if provider is not None:
                # Read cached tray state without blocking Tk on IPC.
                previous = content

                def refresh_status() -> None:
                    nonlocal previous
                    if self._active_win is not win:
                        return
                    latest = build_transparency_content(provider())
                    if latest != previous:
                        previous = latest
                        values[0].configure(text=latest.used_today)
                        values[1].configure(text=latest.remaining_today)
                        status_label.configure(
                            text=latest.connection,
                            bg=MINT if latest.online else LAVENDER,
                        )
                    root.after(1000, refresh_status)

                root.after(1000, refresh_status)

            sections = (
                ("Ứng dụng ghi nhận gì?", content.what_we_record, MINT),
                (
                    "Ứng dụng không ghi nhận gì?",
                    content.what_we_never_record,
                    LAVENDER,
                ),
                ("Quyền lợi của em", content.child_rights, LAVENDER),
                (
                    "Kênh an toàn luôn mở",
                    (", ".join(content.emergency_sites),),
                    MINT,
                ),
            )
            headings = []
            entries = []

            def add_section(
                heading: str, items: tuple[str, ...], background: str
            ) -> None:
                card = tk_mod.Frame(
                    content_frame,
                    bg="white",
                    highlightbackground=BORDER,
                    highlightthickness=1,
                )
                card.pack(fill="x", padx=22, pady=(0, 7))
                bar = tk_mod.Frame(card, bg=background)
                bar.pack(fill="x")
                details = tk_mod.Frame(card, bg="white")
                expanded = False

                def toggle() -> None:
                    nonlocal expanded
                    expanded = not expanded
                    if expanded:
                        details.pack(fill="x", pady=(8, 2))
                    else:
                        details.pack_forget()
                    button.configure(
                        text="Thu gọn" if expanded else "Xem thêm"
                    )

                button = tk_mod.Button(
                    bar,
                    text="Xem thêm",
                    command=toggle,
                    width=10,
                    relief="flat",
                    bg=background,
                    fg="#17664e" if background == MINT else "#49349e",
                    font=(font, 10, "bold"),
                    cursor="hand2",
                    bd=0,
                    pady=7,
                )
                button.pack(side="right", padx=6)
                header = label(bar, heading, background, bold=True)
                header.pack(fill="x", padx=12, pady=6)
                headings.append(header)
                for line in items:
                    entry = label(details, f"•  {line}", "white", color=MUTED)
                    entry.pack(fill="x", padx=13, pady=(0, 6))
                    entries.append(entry)

            for section in sections:
                add_section(*section)

            def fit_content(event: Any) -> None:
                canvas.itemconfigure(content_item, width=event.width)
                for item in (title, greeting, status_label, *entries):
                    item.configure(wraplength=max(220, event.width - 84))
                for item in headings:
                    item.configure(wraplength=max(160, event.width - 220))
                for item in values:
                    item.configure(
                        wraplength=max(180, (event.width - 56) // 2 - 30)
                    )

            canvas.bind("<Configure>", fit_content)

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
