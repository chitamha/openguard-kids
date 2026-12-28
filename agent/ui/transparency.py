"""
OpenGuard Kids - Giao diện đồng hành cho trẻ em (NT1/NT2/NT3/NT5/NT6).
Phân hệ: agent/ui/transparency.py (TV1 - Thức).

Đồng bộ bố cục & ngôn ngữ thiết kế Web Dashboard dành cho trẻ em:
- 3 tab điều hướng bên trái: Góc của bé, Yêu cầu, Nhật ký.
- Linh vật Bạn Mây, thẻ bo góc, thanh tiến độ chuyển sắc & font Be Vietnam Pro.
- Tuân thủ NT1, NT2, NT3, NT5 và NT6 (Tổng đài 111 luôn hiển thị).
"""

from __future__ import annotations

import importlib
import sys
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from shared.nt6 import PROTECTED_DOMAINS

from agent.ipc.pipe_client import NamedPipeClient
from agent.ui import theme as th
from agent.ui.dialogs import (
    DialogContent,
    DialogPresenter,
    TkUiDispatcher,
    compute_effective_remaining,
    format_remaining_text,
    validate_false_block_input,
    validate_more_time_input,
)

TRANSPARENCY_TITLE: str = "OpenGuard Kids — Góc của bé"

# Giữ alias màu tương thích ngược
PAGE = th.PAGE
INK = th.INK
MUTED = th.MUTED
PURPLE = th.PRIMARY
LAVENDER = th.LAVENDER
MINT = th.MINT
BORDER = th.BORDER

WHAT_WE_RECORD: tuple[str, ...] = (
    "Tổng số phút em dùng máy mỗi ngày.",
    "Tên phần mềm em mở (ví dụ: word.exe, scratch.exe).",
    "Tên trang web chính (ví dụ: khanacademy.org), không lưu URL chi tiết.",
)

WHAT_WE_NEVER_RECORD: tuple[str, ...] = (
    "KHÔNG đọc tin nhắn, email, bài làm hay tệp cá nhân của em.",
    "KHÔNG ghi lại những phím em gõ (không có keylogger).",
    "KHÔNG chụp ảnh màn hình, quay video hay thu âm micro.",
    "KHÔNG gửi dữ liệu của em cho bên quảng cáo thứ ba.",
)

EMERGENCY_SAFE_SITES: tuple[str, ...] = tuple(sorted(PROTECTED_DOMAINS))

CHILD_RIGHTS: tuple[str, ...] = (
    "Em luôn biết khi nào ứng dụng đang chạy nhờ biểu tượng trên thanh khay.",
    "Em được xem cùng báo cáo và lịch sử thay đổi quy tắc mà ba mẹ xem.",
    "Em có thể gửi 'Xin thêm giờ' hoặc 'Báo chặn nhầm' trong mục Yêu cầu.",
    "Tổng đài Quốc gia Bảo vệ Trẻ em 111 luôn miễn chặn mọi lúc.",
)

_MORE_TIME_CHIPS: tuple[tuple[str, str], ...] = (
    ("Làm nốt bài tập ạ", "Em đang làm nốt bài tập trực tuyến ạ"),
    ("Kịp lưu dự án ạ", "Cho em xin thêm ít phút để lưu bài đang dở ạ"),
    ("Xin thưởng giải trí ạ", "Hôm nay em xong bài sớm, xin thêm chút ạ"),
)
_UNBLOCK_CHIPS: tuple[tuple[str, str], ...] = (
    ("Trang bài học ạ", "Đây là trang học tập thầy cô giao trên lớp ạ"),
    ("Phần mềm thực hành ạ", "Em cần phần mềm này để thực hành bài học ạ"),
)
_NAV_ITEMS: tuple[tuple[str, str], ...] = (
    ("child_view", "Góc của bé"),
    ("requests", "Yêu cầu"),
    ("audit", "Nhật ký"),
)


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
        dll = getattr(ctypes, "windll", None)
        if dll is not None:
            add_font = dll.gdi32.AddFontResourceExW
            regular = add_font(
                str(fonts / "BeVietnamPro-Regular.ttf"), 0x10, None
            )
            bold = add_font(str(fonts / "BeVietnamPro-Bold.ttf"), 0x10, None)
            if regular and bold:
                return "Be Vietnam Pro"
    return "Segoe UI"


@dataclass(frozen=True)
class TransparencyContent:
    """Dữ liệu hiển thị của ứng dụng đồng hành cho trẻ em (NT1/NT3/NT5)."""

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
    parent_break_active: bool = False
    parent_break_text: str = ""
    group_budgets: tuple[Mapping[str, Any], ...] = ()
    tasks: tuple[Mapping[str, Any], ...] = ()
    policy_version: int = 0
    used_seconds: float = 0.0
    bonus_seconds: float = 0.0
    daily_limit_seconds: float | None = None
    effective_remaining_seconds: float | None = None
    safesearch_enforced: bool = True
    is_curfew_now: bool = False
    manual_locked: bool = False
    mascot_mood: str = "hello"
    pending_requests_count: int = 0
    policy_tz_offset_minutes: int = th.DEFAULT_POLICY_TZ_OFFSET_MINUTES


def _visual_structural_key(content: TransparencyContent) -> tuple[Any, ...]:
    """Khóa thay đổi cấu trúc UI (không chứa float giây đang nhảy)."""
    budgets_key = tuple(
        (
            str(b.get("group_name") or ""),
            str(b.get("label") or ""),
            b.get("daily_limit_minutes"),
        )
        for b in content.group_budgets
    )
    tasks_key = tuple(
        (
            t.get("id"),
            str(t.get("title") or ""),
            int(t.get("reward_minutes") or 15),
            str(t.get("status") or ""),
            str(t.get("description") or ""),
        )
        for t in content.tasks
    )
    return (
        content.online,
        content.policy_version,
        content.parent_break_active,
        content.parent_break_text,
        content.is_curfew_now,
        content.manual_locked,
        content.safesearch_enforced,
        content.mascot_mood,
        content.pending_requests_count,
        content.daily_limit_seconds,
        int(content.bonus_seconds // 60),
        budgets_key,
        tasks_key,
    )


def _visual_text_key(content: TransparencyContent) -> tuple[Any, ...]:
    """Khóa các giá trị chữ/thanh tiến độ cập nhật tại chỗ (không reload)."""
    budgets_used = tuple(
        _format_used_time(max(0.0, float(b.get("used_seconds") or 0.0)))
        for b in content.group_budgets
    )
    pct = 0
    if content.daily_limit_seconds and content.daily_limit_seconds > 0:
        pct = min(
            100,
            int((content.used_seconds / content.daily_limit_seconds) * 100),
        )
    return (
        content.used_today,
        content.remaining_today,
        pct,
        budgets_used,
    )


def _format_used_time(seconds: float) -> str:
    """Match dashboard's nearest-minute display for elapsed whole seconds."""
    elapsed = max(0, int(seconds))
    if 0 < elapsed < 60:
        return f"{elapsed} giây"
    hours, minutes = divmod((elapsed + 30) // 60, 60)
    return f"{hours} giờ {minutes} phút" if hours else f"{minutes} phút"


def _compute_mascot_mood(
    *,
    break_active: bool,
    manual_locked: bool,
    is_curfew: bool,
    eff_sec: float | None,
    used_sec: float,
) -> str:
    if break_active:
        return "happy"
    if manual_locked or is_curfew or (eff_sec is not None and eff_sec <= 0):
        return "rest"
    if eff_sec is not None and eff_sec < 900:
        return "soon"
    return "hello" if used_sec <= 0 else "happy"


def build_transparency_content(
    status: Mapping[str, Any] | None = None,
) -> TransparencyContent:
    """Dựng nội dung minh bạch dễ hiểu cho học sinh cấp 1 kèm trạng thái."""
    used = remaining = "Chưa có dữ liệu"
    online = bool(status and status.get("server_online"))
    break_active = bool(status and status.get("parent_break_active"))
    is_curfew = bool(status and status.get("is_curfew_now"))
    manual_locked = bool(status and status.get("manual_locked"))
    safesearch = (
        bool(status.get("safesearch_enforced", True)) if status else True
    )
    break_text = ""
    raw_budgets = status.get("app_group_budgets") if status else None
    budgets: tuple[Mapping[str, Any], ...] = (
        tuple(b for b in raw_budgets if isinstance(b, Mapping))
        if isinstance(raw_budgets, list)
        else ()
    )
    raw_tasks = status.get("tasks") if status else None
    tasks: tuple[Mapping[str, Any], ...] = (
        tuple(t for t in raw_tasks if isinstance(t, Mapping))
        if isinstance(raw_tasks, list)
        else ()
    )
    raw_offset = status.get("policy_tz_offset_minutes") if status else None
    tz_offset = (
        int(raw_offset)
        if raw_offset is not None
        else th.DEFAULT_POLICY_TZ_OFFSET_MINUTES
    )
    if break_active and status:
        until_raw = str(status.get("parent_break_until") or "").strip()
        _day, hhmm, _full = th.format_iso_policy_time(
            until_raw, offset_minutes=tz_offset
        )
        break_text = (
            "Đang tạm nghỉ (Phụ huynh tạm dừng"
            + (f" đến {hhmm})" if hhmm else ")")
        )

    policy_ver = 0
    used_sec = 0.0
    bonus_sec = 0.0
    limit_sec: float | None = None
    eff_sec: float | None = None
    pending_reqs = 0
    mood = "hello"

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
        bonus_sec = float(status.get("bonus_seconds") or 0.0)
        pending_reqs = int(status.get("pending_requests") or 0)
        usage = ""
        if status.get("active_seconds") is not None:
            used_sec = max(0.0, float(status["active_seconds"]))
            used = _format_used_time(used_sec)
            usage = f"Đã dùng hôm nay trên máy này: {used}\n"
        raw_lim = status.get("effective_limit_seconds")
        if raw_lim is not None:
            limit_sec = max(0.0, float(raw_lim))
        elif status.get("remaining_seconds") is not None and (
            status.get("active_seconds") is not None
        ):
            limit_sec = used_sec + max(0.0, float(status["remaining_seconds"]))
        remaining = rem_text
        connection = f"Phiên bản quy tắc: v{policy_ver}  ·  {online_text}"
        summary = (
            f"{usage}Thời gian còn lại hôm nay: {rem_text}\n"
            f"Phiên bản quy tắc: v{policy_ver} | {online_text}"
        )
        mood = _compute_mascot_mood(
            break_active=break_active,
            manual_locked=manual_locked,
            is_curfew=is_curfew,
            eff_sec=eff_sec,
            used_sec=used_sec,
        )

    return TransparencyContent(
        title=TRANSPARENCY_TITLE,
        greeting="Em và ba mẹ cùng xem chung một bộ số liệu trung thực.",
        status_summary=summary,
        what_we_record=WHAT_WE_RECORD,
        what_we_never_record=WHAT_WE_NEVER_RECORD,
        child_rights=CHILD_RIGHTS,
        emergency_sites=EMERGENCY_SAFE_SITES,
        used_today=used,
        remaining_today=remaining,
        connection=connection,
        online=online,
        parent_break_active=break_active,
        parent_break_text=break_text,
        group_budgets=budgets,
        tasks=tasks,
        policy_version=policy_ver,
        used_seconds=used_sec,
        bonus_seconds=bonus_sec,
        daily_limit_seconds=limit_sec,
        effective_remaining_seconds=eff_sec,
        safesearch_enforced=safesearch,
        is_curfew_now=is_curfew,
        manual_locked=manual_locked,
        mascot_mood=mood,
        pending_requests_count=pending_reqs,
        policy_tz_offset_minutes=tz_offset,
    )


def _default_tk_module() -> Any:
    """Nạp động Tkinter phục vụ Linux CI không có display."""
    return importlib.import_module("tkinter")


def _is_real_tk(tk_mod: Any) -> bool:
    return hasattr(tk_mod, "PhotoImage") and hasattr(tk_mod, "Entry")


class TransparencyWindow:
    """Cửa sổ đồng hành cho trẻ em với 3 tab: Góc của bé, Yêu cầu, Nhật ký."""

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
        on_open_child_dashboard: Callable[[], Any] | None = None,
    ) -> None:
        """Khởi tạo cửa sổ đồng hành với NamedPipeClient & DialogPresenter."""
        self._pipe_client = pipe_client
        self._dialogs = dialog_presenter
        self._status_provider = status_provider
        self._ui_renderer = ui_renderer
        self._tk_loader = (
            _default_tk_module if tk_loader is None else tk_loader
        )
        self._owns_dispatcher = ui_dispatcher is None
        self._ui_dispatcher = (
            TkUiDispatcher(
                tk_loader=lambda: (self._tk_loader(), None, None)
            )
            if ui_dispatcher is None
            else ui_dispatcher
        )
        self._on_open_child_dashboard = on_open_child_dashboard
        self._active_win: Any = None
        self._active_tab: str = "child_view"
        self._req_mode: str = "more_time"
        self._req_filter: str = "all"
        self._audit_group: str = "all"
        self._requests_cache: list[dict[str, Any]] = []
        self._audit_cache: list[dict[str, Any]] = []
        self._data_source: str = "local"
        self._data_loading: bool = False
        self._sent_mood_until: bool = False
        self._req_feedback: tuple[str, str] | None = None

    def close(self) -> None:
        """Dừng luồng Tkinter nội bộ nếu cửa sổ tự khởi tạo."""
        if self._owns_dispatcher:
            self._ui_dispatcher.stop()

    def submit_more_time(
        self,
        minutes: Any,
        reason: str,
        *,
        silent: bool = False,
    ) -> dict[str, Any]:
        """Kiểm định và gửi yêu cầu 'Xin thêm giờ' qua Named Pipe (NT3)."""
        clean_minutes, clean_reason = validate_more_time_input(minutes, reason)
        resp = self._pipe_client.request_more_time(
            requested_minutes=clean_minutes,
            reason=clean_reason,
        )
        if not silent:
            if resp.get("ok"):
                self._dialogs.show_content(
                    DialogContent(
                        title="Đã lưu yêu cầu xin thêm giờ",
                        message=(
                            f"Em đã xin thêm {clean_minutes} phút. "
                            "Yêu cầu sẽ được gửi khi máy kết nối với máy chủ."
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
                        message=str(
                            resp.get("error") or "Vui lòng thử lại sau."
                        ),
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
        *,
        silent: bool = False,
    ) -> dict[str, Any]:
        """Kiểm định NT2 và gửi yêu cầu 'Báo chặn nhầm' qua Named Pipe."""
        clean_subject, clean_reason = validate_false_block_input(
            subject, reason
        )
        resp = self._pipe_client.report_false_block(
            target_subject=clean_subject,
            reason=clean_reason,
        )
        if not silent:
            if resp.get("ok"):
                self._dialogs.show_content(
                    DialogContent(
                        title="Đã lưu báo chặn nhầm",
                        message=(
                            f"Máy sẽ gửi báo cáo về '{clean_subject}' "
                            "khi kết nối."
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
                        message=str(
                            resp.get("error") or "Vui lòng thử lại sau."
                        ),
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

    def _fetch_transparency_data_async(
        self,
        root: Any,
        win: Any,
        on_done: Callable[[], None],
        *,
        refresh: bool = False,
    ) -> None:
        if self._data_loading:
            return
        self._data_loading = True

        def _worker() -> None:
            try:
                resp = self._pipe_client.get_transparency_data(
                    refresh=refresh
                )
                if resp.get("ok"):
                    reqs = resp.get("requests")
                    auds = resp.get("audit_logs")
                    if isinstance(reqs, list):
                        self._requests_cache = [
                            dict(r) for r in reqs if isinstance(r, Mapping)
                        ]
                    if isinstance(auds, list):
                        self._audit_cache = [
                            dict(a) for a in auds if isinstance(a, Mapping)
                        ]
                    self._data_source = str(resp.get("source") or "cache")
            except (OSError, ValueError):
                pass
            finally:
                self._data_loading = False

            def _apply() -> None:
                if self._active_win is win:
                    on_done()

            root.after(0, _apply)

        threading.Thread(
            target=_worker,
            name="OGK-TransparencyFetch",
            daemon=True,
        ).start()

    def _render_simple_tk(
        self,
        tk_mod: Any,
        root: Any,
        content: TransparencyContent,
        *,
        initial_tab: str = "child_view",
    ) -> None:
        """Nhánh tương thích tối giản cho test headless (_fake_tk_bundle)."""
        win = tk_mod.Toplevel(root)
        self._active_win = win
        self._active_tab = initial_tab
        win.title(content.title)
        win.configure(bg=PAGE)
        width = min(980, win.winfo_screenwidth() - 48)
        height = min(680, win.winfo_screenheight() - 80)
        win.geometry(f"{width}x{height}")
        win.minsize(min(width, 760), min(height, 480))
        font = _dashboard_font()

        def _on_close() -> None:
            self._active_win = None
            win.destroy()

        win.protocol("WM_DELETE_WINDOW", _on_close)
        win.bind("<Escape>", lambda _event: _on_close())

        nav_bar = tk_mod.Frame(win, bg=th.SURFACE)
        nav_bar.pack(side="left", fill="y")
        body_frame = tk_mod.Frame(win, bg=PAGE)
        body_frame.pack(fill="both", expand=True)

        def label(
            parent: Any,
            text: str,
            bg: str = th.SURFACE,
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

        tab_box = tk_mod.Frame(body_frame, bg=PAGE)
        tab_box.pack(fill="both", expand=True)
        live_labels: list[Any] = []

        def switch_tab(tab_key: str) -> None:
            self._active_tab = tab_key
            render_tab()

        for key, nav_title in _NAV_ITEMS:
            tk_mod.Button(
                nav_bar,
                text=nav_title,
                command=lambda k=key: switch_tab(k),
                bg=LAVENDER if key == self._active_tab else th.SURFACE,
                fg=th.PRIMARY_INK if key == self._active_tab else th.SUBTLE,
                font=(font, 10, "bold"),
                relief="flat",
                cursor="hand2",
                padx=12,
                pady=8,
            ).pack(fill="x", padx=8, pady=4)

        def render_tab() -> None:
            live_labels.clear()
            cur = build_transparency_content(
                self._status_provider() if self._status_provider else None
            )
            if self._active_tab == "requests":
                label(
                    tab_box, "Yêu cầu của em", PAGE, size=14, bold=True
                ).pack(fill="x", padx=16, pady=8)
                tk_mod.Button(
                    tab_box,
                    text="Xin thêm giờ",
                    command=self._prompt_and_send_more_time,
                    bg=PURPLE,
                    fg="white",
                    font=(font, 10, "bold"),
                    relief="flat",
                    cursor="hand2",
                ).pack(anchor="w", padx=16, pady=4)
                tk_mod.Button(
                    tab_box,
                    text="Báo chặn nhầm",
                    command=self._prompt_and_send_false_block,
                    bg=LAVENDER,
                    fg=th.PRIMARY_INK,
                    font=(font, 10, "bold"),
                    relief="flat",
                    cursor="hand2",
                ).pack(anchor="w", padx=16, pady=4)
                filtered = th.filter_child_requests(
                    self._requests_cache, self._req_filter
                )
                for req in filtered:
                    label(
                        tab_box,
                        str(req.get("reason") or req.get("request_type")),
                    ).pack(fill="x", padx=16, pady=2)
                return
            if self._active_tab == "audit":
                label(
                    tab_box, "Nhật ký thay đổi", PAGE, size=14, bold=True
                ).pack(fill="x", padx=16, pady=8)
                for entry in th.filter_audit_entries(
                    self._audit_cache, self._audit_group
                ):
                    info = th.format_audit_entry(
                        entry, offset_minutes=cur.policy_tz_offset_minutes
                    )
                    label(tab_box, info["sentence"]).pack(
                        fill="x", padx=16, pady=2
                    )
                return

            label(
                tab_box,
                "Chào em! Hôm nay em đã dùng gì?",
                LAVENDER,
                size=15,
                bold=True,
            ).pack(fill="x", padx=16, pady=(12, 4))
            used_lbl = label(tab_box, cur.used_today, th.SURFACE, size=14)
            used_lbl.pack(fill="x", padx=16)
            rem_lbl = label(tab_box, cur.remaining_today, th.SURFACE, size=14)
            rem_lbl.pack(fill="x", padx=16)
            conn_lbl = label(tab_box, cur.connection, MINT)
            conn_lbl.pack(fill="x", padx=16, pady=4)
            live_labels.extend([used_lbl, rem_lbl, conn_lbl])

            for t_item in cur.tasks:
                t_id = int(t_item.get("id") or 0)
                t_st = str(t_item.get("status") or "")
                row = tk_mod.Frame(tab_box, bg=th.SURFACE)
                row.pack(fill="x", padx=16, pady=2)
                label(row, str(t_item.get("title") or "")).pack(side="left")
                if t_st == "assigned" and t_id > 0:
                    tk_mod.Button(
                        row,
                        text="Đã hoàn thành",
                        command=lambda tid=t_id: (
                            self._pipe_client.complete_task(tid)
                        ),
                        bg=th.SAFE_DARK,
                        fg="white",
                        font=(font, 10, "bold"),
                        relief="flat",
                        padx=10,
                        pady=4,
                        cursor="hand2",
                    ).pack(side="right")

            label(tab_box, "Có ghi lại:", th.MINT_SOFT, bold=True).pack(
                fill="x", padx=16
            )
            label(
                tab_box, "Không bao giờ xem:", th.LAVENDER_SOFT, bold=True
            ).pack(fill="x", padx=16)
            label(
                tab_box,
                ", ".join(cur.emergency_sites),
                th.MINT_SOFT,
            ).pack(fill="x", padx=16, pady=4)

        render_tab()
        provider = self._status_provider
        if provider is not None:
            previous = content

            def refresh_status() -> None:
                nonlocal previous
                if self._active_win is not win:
                    return
                latest = build_transparency_content(provider())
                if latest != previous:
                    previous = latest
                    if len(live_labels) == 3:
                        live_labels[0].configure(text=latest.used_today)
                        live_labels[1].configure(text=latest.remaining_today)
                        live_labels[2].configure(
                            text=latest.connection,
                            bg=MINT if latest.online else LAVENDER,
                        )
                root.after(1000, refresh_status)

            root.after(1000, refresh_status)

    def _render_styled_tk(
        self,
        tk_mod: Any,
        root: Any,
        content: TransparencyContent,
        *,
        initial_tab: str = "child_view",
    ) -> None:
        """Giao diện chính đồng bộ Web Dashboard (Pillow + Be Vietnam Pro)."""
        from PIL import ImageTk

        win = tk_mod.Toplevel(root)
        self._active_win = win
        self._active_tab = initial_tab
        win.title(content.title)
        win.configure(bg=PAGE)
        sw = win.winfo_screenwidth()
        sh = win.winfo_screenheight()
        width = min(1000, max(780, sw - 48))
        height = min(700, max(540, sh - 80))
        pos_x = max(0, (sw - width) // 2)
        pos_y = max(0, (sh - height) // 2)
        win.geometry(f"{width}x{height}+{pos_x}+{pos_y}")
        win.minsize(min(width, 820), min(height, 540))
        font = _dashboard_font()

        icon_photo = ImageTk.PhotoImage(th.make_shield_badge(64))
        win.iconphoto(False, icon_photo)
        shell_refs: list[Any] = [icon_photo]
        page_refs: list[Any] = []
        nav_refs: list[Any] = []
        font_cache: dict[tuple[int, str], Any] = {}
        photo_cache: dict[tuple[Any, ...], Any] = {}

        def get_tk_font(
            size: int, weight: Literal["normal", "bold"] = "normal"
        ) -> Any:
            import tkinter.font as tkfont

            key = (size, weight)
            f_obj = font_cache.get(key)
            if f_obj is None:
                f_obj = tkfont.Font(family=font, size=size, weight=weight)
                font_cache[key] = f_obj
            return f_obj

        def keep_img(
            pil_img: Any,
            bucket: list[Any],
            cache_key: tuple[Any, ...] | None = None,
        ) -> Any:
            if cache_key is not None:
                cached = photo_cache.get(cache_key)
                if cached is not None:
                    bucket.append(cached)
                    return cached
            photo = ImageTk.PhotoImage(pil_img)
            if cache_key is not None:
                if len(photo_cache) > 300:
                    photo_cache.clear()
                photo_cache[cache_key] = photo
            bucket.append(photo)
            return photo

        def get_rounded_photo(
            w: int,
            h: int,
            radius: int,
            fill: str,
            bucket: list[Any],
            *,
            border: str | None = None,
            left_accent: str | None = None,
            bg: str | None = None,
        ) -> Any:
            iw = max(8, int(w))
            ih = max(8, int(h))
            key = ("rr", iw, ih, int(radius), fill, border, left_accent, bg)
            cached = photo_cache.get(key)
            if cached is not None:
                bucket.append(cached)
                return cached
            return keep_img(
                th.make_rounded_rect(
                    iw,
                    ih,
                    radius,
                    fill,
                    border=border,
                    left_accent=left_accent,
                    bg=bg,
                ),
                bucket,
                key,
            )

        def get_gradient_photo(
            w: int,
            h: int,
            radius: int,
            c_start: str,
            c_end: str,
            bucket: list[Any],
            *,
            mid_color: str | None = None,
            border: str | None = None,
            bg: str | None = None,
        ) -> Any:
            iw = max(8, int(w))
            ih = max(8, int(h))
            key = (
                "gr",
                iw,
                ih,
                int(radius),
                c_start,
                c_end,
                mid_color,
                border,
                bg,
            )
            cached = photo_cache.get(key)
            if cached is not None:
                bucket.append(cached)
                return cached
            return keep_img(
                th.make_gradient_rect(
                    iw,
                    ih,
                    radius,
                    c_start,
                    c_end,
                    mid_color=mid_color,
                    border=border,
                    bg=bg,
                ),
                bucket,
                key,
            )

        def get_icon_photo(
            kind: str, color: str, size: int, bucket: list[Any]
        ) -> Any:
            key = ("ic", kind, color, size)
            cached = photo_cache.get(key)
            if cached is not None:
                bucket.append(cached)
                return cached
            return keep_img(
                th.make_nav_icon(kind, color, size=size), bucket, key
            )

        def _on_close() -> None:
            self._active_win = None
            win.destroy()

        win.protocol("WM_DELETE_WINDOW", _on_close)
        win.bind("<Escape>", lambda _event: _on_close())

        def make_pill_button(
            parent: Any,
            text: str,
            command: Callable[[], None],
            *,
            bg_fill: str,
            fg_color: str,
            hover_fill: str,
            parent_bg: str,
            border: str | None = None,
            height_px: int = 36,
            pad_x: int = 16,
            font_size: int = 9,
            radius: int = 18,
            bold: bool = True,
            width_px: int | None = None,
            refs: list[Any],
        ) -> Any:
            style_w: Literal["normal", "bold"] = "bold" if bold else "normal"
            f_obj = get_tk_font(font_size, style_w)
            tw = f_obj.measure(text)
            btn_w = width_px if width_px is not None else tw + pad_x * 2
            img_norm = get_rounded_photo(
                btn_w,
                height_px,
                radius,
                bg_fill,
                refs,
                border=border,
                bg=parent_bg,
            )
            img_hov = get_rounded_photo(
                btn_w,
                height_px,
                radius,
                hover_fill,
                refs,
                border=border,
                bg=parent_bg,
            )
            cv = tk_mod.Canvas(
                parent,
                width=btn_w,
                height=height_px,
                bg=parent_bg,
                highlightthickness=0,
                bd=0,
                cursor="hand2",
                takefocus=1,
            )
            bg_item = cv.create_image(0, 0, anchor="nw", image=img_norm)
            cv.create_text(
                btn_w // 2,
                height_px // 2,
                text=text,
                fill=fg_color,
                font=(font, font_size, style_w),
            )
            cv.bind(
                "<Enter>", lambda _e: cv.itemconfigure(bg_item, image=img_hov)
            )
            cv.bind(
                "<Leave>", lambda _e: cv.itemconfigure(bg_item, image=img_norm)
            )
            cv.bind("<Button-1>", lambda _e: command())
            cv.bind("<Return>", lambda _e: command())
            cv.bind("<space>", lambda _e: command())
            return cv

        def make_pill_badge(
            parent: Any,
            text: str,
            *,
            bg_fill: str,
            fg_color: str,
            parent_bg: str,
            border: str | None = None,
            height_px: int = 24,
            pad_x: int = 11,
            font_size: int = 8,
            dot_color: str | None = None,
            refs: list[Any],
        ) -> Any:
            f_obj = get_tk_font(font_size, "bold")
            dot_gap = 11 if dot_color else 0
            pw = f_obj.measure(text) + pad_x * 2 + dot_gap
            img = get_rounded_photo(
                pw,
                height_px,
                height_px // 2,
                bg_fill,
                refs,
                border=border,
                bg=parent_bg,
            )
            cv = tk_mod.Canvas(
                parent,
                width=pw,
                height=height_px,
                bg=parent_bg,
                highlightthickness=0,
                bd=0,
            )
            cv.create_image(0, 0, anchor="nw", image=img)
            tx = pad_x + dot_gap
            if dot_color:
                cy = height_px // 2
                cv.create_oval(
                    pad_x,
                    cy - 3,
                    pad_x + 6,
                    cy + 3,
                    fill=dot_color,
                    outline="",
                )
            cv.create_text(
                tx,
                height_px // 2,
                anchor="w",
                text=text,
                fill=fg_color,
                font=(font, font_size, "bold"),
            )
            return cv

        def make_card(
            parent: Any,
            card_w: int,
            *,
            fill: str = th.SURFACE,
            border: str | None = th.BORDER,
            parent_bg: str = PAGE,
            radius: int = 16,
            pad_x: int = 18,
            pad_y: int = 14,
            left_accent: str | None = None,
            builder: Callable[[Any, int], None],
        ) -> Any:
            cv = tk_mod.Canvas(
                parent,
                width=card_w,
                height=40,
                bg=parent_bg,
                highlightthickness=0,
                bd=0,
            )
            inner_w = max(80, card_w - pad_x * 2)
            inner = tk_mod.Frame(cv, bg=fill, width=inner_w)
            builder(inner, inner_w)
            inner.update_idletasks()
            req_h = inner.winfo_reqheight()
            card_h = max(36, req_h + pad_y * 2)
            bg_photo = get_rounded_photo(
                card_w,
                card_h,
                radius,
                fill,
                page_refs,
                border=border,
                left_accent=left_accent,
                bg=parent_bg,
            )
            cv.configure(width=card_w, height=card_h)
            cv.create_image(0, 0, anchor="nw", image=bg_photo)
            cv.create_window(
                pad_x,
                pad_y,
                anchor="nw",
                window=inner,
                width=inner_w,
                height=req_h,
            )
            return cv

        # --- Topbar (khớp layouts/base.html) ---
        topbar = tk_mod.Frame(win, bg=th.SURFACE, height=58)
        topbar.pack(side="top", fill="x")
        topbar.pack_propagate(False)
        tk_mod.Frame(win, bg=th.BORDER, height=1).pack(side="top", fill="x")

        tb_left = tk_mod.Frame(topbar, bg=th.SURFACE)
        tb_left.pack(side="left", padx=18, pady=10)
        logo_img = keep_img(th.make_shield_badge(36), shell_refs)
        tk_mod.Label(tb_left, image=logo_img, bg=th.SURFACE).pack(side="left")
        tk_mod.Label(
            tb_left,
            text="OpenGuard Kids",
            bg=th.SURFACE,
            fg=INK,
            font=(font, 12, "bold"),
        ).pack(side="left", padx=(10, 8))
        make_pill_badge(
            tb_left,
            "Góc của bé",
            bg_fill=LAVENDER,
            fg_color=th.PRIMARY_INK,
            parent_bg=th.SURFACE,
            refs=shell_refs,
        ).pack(side="left")

        tb_right = tk_mod.Frame(topbar, bg=th.SURFACE)
        tb_right.pack(side="right", padx=18, pady=10)
        status_pill_host = tk_mod.Frame(tb_right, bg=th.SURFACE)
        status_pill_host.pack(side="left", padx=(0, 8))

        def refresh_all(*, fetch_remote: bool = True) -> None:
            if fetch_remote:
                self._fetch_transparency_data_async(
                    root, win, render_current_view, refresh=True
                )
            render_topbar_status()
            render_sidebar()
            render_current_view()

        make_pill_button(
            tb_right,
            "Làm mới",
            lambda: refresh_all(fetch_remote=True),
            bg_fill=th.SURFACE,
            fg_color=th.SUBTLE,
            hover_fill=th.SOFT,
            border=th.BORDER_STRONG,
            parent_bg=th.SURFACE,
            height_px=32,
            pad_x=12,
            font_size=8,
            radius=16,
            refs=shell_refs,
        ).pack(side="left")

        # --- Body shell: Left sidebar + Scrollable main area ---
        main_shell = tk_mod.Frame(win, bg=PAGE)
        main_shell.pack(fill="both", expand=True)

        sidebar = tk_mod.Frame(main_shell, bg=th.SURFACE, width=196)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)
        tk_mod.Frame(main_shell, bg=th.BORDER, width=1).pack(
            side="left", fill="y"
        )

        nav_list_frame = tk_mod.Frame(sidebar, bg=th.SURFACE)
        nav_list_frame.pack(side="top", fill="x", padx=10, pady=(18, 8))
        sidebar_footer = tk_mod.Frame(sidebar, bg=th.SURFACE)
        sidebar_footer.pack(side="bottom", fill="x", padx=10, pady=14)

        right_wrap = tk_mod.Frame(main_shell, bg=PAGE)
        right_wrap.pack(side="left", fill="both", expand=True)

        scroll = tk_mod.Scrollbar(right_wrap, orient="vertical", width=11)
        scroll.pack(side="right", fill="y")
        canvas = tk_mod.Canvas(
            right_wrap,
            bg=PAGE,
            highlightthickness=0,
            bd=0,
            yscrollincrement=1,
            yscrollcommand=scroll.set,
        )
        canvas.pack(side="left", fill="both", expand=True)
        scroll.configure(command=canvas.yview)
        view_frame = tk_mod.Frame(canvas, bg=PAGE)
        view_item = canvas.create_window(
            (0, 0), window=view_frame, anchor="nw"
        )

        wheel_accum = [0.0]

        def _on_wheel(event: Any) -> None:
            delta = getattr(event, "delta", 0)
            if not delta:
                return
            bbox = canvas.bbox("all")
            if not bbox:
                return
            if bbox[3] - bbox[1] <= canvas.winfo_height():
                return
            wheel_accum[0] += -float(delta) * 0.45
            pixels = int(wheel_accum[0])
            if pixels != 0:
                wheel_accum[0] -= pixels
                canvas.yview_scroll(pixels, "units")

        win.bind("<MouseWheel>", _on_wheel)
        win.bind("<Prior>", lambda _e: canvas.yview_scroll(-1, "pages"))
        win.bind("<Next>", lambda _e: canvas.yview_scroll(1, "pages"))

        def render_topbar_status() -> None:
            for ch in status_pill_host.winfo_children():
                ch.destroy()
            cur = build_transparency_content(
                self._status_provider() if self._status_provider else None
            )
            if cur.policy_version > 0:
                make_pill_badge(
                    status_pill_host,
                    f"v{cur.policy_version}",
                    bg_fill=th.MUTED_BG,
                    fg_color=th.SUBTLE,
                    parent_bg=th.SURFACE,
                    refs=shell_refs,
                ).pack(side="left", padx=(0, 6))
            make_pill_badge(
                status_pill_host,
                "Trực tuyến" if cur.online else "Ngoại tuyến",
                bg_fill=MINT if cur.online else LAVENDER,
                fg_color=th.SAFE_DARK if cur.online else th.PRIMARY_INK,
                parent_bg=th.SURFACE,
                dot_color=th.TEAL if cur.online else th.PRIMARY,
                refs=shell_refs,
            ).pack(side="left")

        def switch_tab(
            tab_key: str, *, req_mode: str | None = None
        ) -> None:
            self._active_tab = tab_key
            if req_mode is not None:
                self._req_mode = req_mode
            self._req_feedback = None
            wheel_accum[0] = 0.0
            canvas.yview_moveto(0.0)
            render_sidebar()
            render_current_view()
            if tab_key in ("requests", "audit"):
                self._fetch_transparency_data_async(
                    root, win, render_current_view, refresh=False
                )

        def render_sidebar() -> None:
            nav_refs.clear()
            for ch in nav_list_frame.winfo_children():
                ch.destroy()
            for ch in sidebar_footer.winfo_children():
                ch.destroy()
            cur = build_transparency_content(
                self._status_provider() if self._status_provider else None
            )
            pending_cnt = max(
                cur.pending_requests_count,
                sum(
                    1
                    for r in self._requests_cache
                    if str(r.get("status") or "pending") == "pending"
                ),
            )
            for key, title in _NAV_ITEMS:
                active = key == self._active_tab
                bg_fill = LAVENDER if active else th.SURFACE
                fg_col = "#5335BC" if active else th.SUBTLE
                hov_fill = LAVENDER if active else "#F5F6FD"
                row_w, row_h = 176, 44
                img_n = get_rounded_photo(
                    row_w, row_h, 12, bg_fill, nav_refs, bg=th.SURFACE
                )
                img_h = get_rounded_photo(
                    row_w, row_h, 12, hov_fill, nav_refs, bg=th.SURFACE
                )
                icon_img = get_icon_photo(key, fg_col, 19, nav_refs)
                item_cv = tk_mod.Canvas(
                    nav_list_frame,
                    width=row_w,
                    height=row_h,
                    bg=th.SURFACE,
                    highlightthickness=0,
                    bd=0,
                    cursor="hand2",
                    takefocus=1,
                )
                bg_id = item_cv.create_image(0, 0, anchor="nw", image=img_n)
                item_cv.create_image(
                    14, row_h // 2, anchor="w", image=icon_img
                )
                item_cv.create_text(
                    42,
                    row_h // 2,
                    anchor="w",
                    text=title,
                    fill=fg_col,
                    font=(font, 9, "bold"),
                )
                if key == "requests" and pending_cnt > 0:
                    badge_img = get_rounded_photo(
                        24, 20, 10, th.WARN_SOFT, nav_refs, bg=bg_fill
                    )
                    item_cv.create_image(
                        row_w - 12, row_h // 2, anchor="e", image=badge_img
                    )
                    item_cv.create_text(
                        row_w - 24,
                        row_h // 2,
                        text=str(min(99, pending_cnt)),
                        fill=th.WARN_INK,
                        font=(font, 8, "bold"),
                    )
                item_cv.bind(
                    "<Enter>",
                    lambda _e, c=item_cv, b=bg_id, i=img_h: c.itemconfigure(
                        b, image=i
                    ),
                )
                item_cv.bind(
                    "<Leave>",
                    lambda _e, c=item_cv, b=bg_id, i=img_n: c.itemconfigure(
                        b, image=i
                    ),
                )
                item_cv.bind("<Button-1>", lambda _e, k=key: switch_tab(k))
                item_cv.bind("<Return>", lambda _e, k=key: switch_tab(k))
                item_cv.pack(pady=3)

            # Footer NT6 Tổng đài 111
            foot_w = 176
            foot_h = 104 if self._on_open_child_dashboard else 74
            foot_bg = get_rounded_photo(
                foot_w,
                foot_h,
                14,
                th.MINT_SOFT,
                nav_refs,
                border=th.MINT_BORDER,
                bg=th.SURFACE,
            )
            fcv = tk_mod.Canvas(
                sidebar_footer,
                width=foot_w,
                height=foot_h,
                bg=th.SURFACE,
                highlightthickness=0,
                bd=0,
            )
            fcv.create_image(0, 0, anchor="nw", image=foot_bg)
            f_icon = get_icon_photo("shield", th.SAFE_INK, 17, nav_refs)
            fcv.create_image(12, 20, anchor="w", image=f_icon)
            fcv.create_text(
                35,
                20,
                anchor="w",
                text="Tổng đài 111",
                fill=th.SAFE_INK,
                font=(font, 9, "bold"),
            )
            fcv.create_text(
                12,
                44,
                anchor="w",
                text="Miễn phí · Luôn mở 24/7",
                fill=th.SUBTLE,
                font=(font, 8),
            )
            if self._on_open_child_dashboard is not None:
                web_btn = make_pill_button(
                    fcv,
                    "Mở trang Web",
                    lambda: (
                        self._on_open_child_dashboard()
                        if self._on_open_child_dashboard
                        else None
                    ),
                    bg_fill=th.SURFACE,
                    fg_color=th.SAFE_DARK,
                    hover_fill=MINT,
                    border=th.MINT_BORDER,
                    parent_bg=th.MINT_SOFT,
                    height_px=28,
                    pad_x=10,
                    font_size=8,
                    radius=14,
                    width_px=foot_w - 24,
                    refs=nav_refs,
                )
                fcv.create_window(12, 62, anchor="nw", window=web_btn)
            fcv.pack()

        def content_width_px() -> int:
            cw = int(canvas.winfo_width() or 0)
            if cw <= 100:
                cw = width - 196 - 1 - 11
            return max(480, cw - 40)

        def _compute_rem_heading(
            cur: TransparencyContent,
        ) -> tuple[str, str]:
            eff = cur.effective_remaining_seconds
            if cur.parent_break_active:
                return (
                    "Đang tạm nghỉ (ba mẹ tạm dừng kiểm soát)",
                    th.SAFE_INK,
                )
            if cur.manual_locked:
                return ("Máy đang tạm khóa bởi ba mẹ", th.DANGER_INK)
            if cur.is_curfew_now:
                return (
                    "Đang trong khung giờ nghỉ theo lịch tuần",
                    th.WARN_INK,
                )
            if eff is not None and eff <= 0:
                return ("Đã đến giờ nghỉ rồi!", th.DANGER_INK)
            if eff is not None:
                return (
                    f"Em còn {cur.remaining_today}",
                    th.WARN_INK if eff < 900 else th.PRIMARY_INK,
                )
            return (cur.remaining_today, th.PRIMARY_INK)

        def _compute_quota_summary(cur: TransparencyContent) -> str:
            lim_txt = (
                _format_used_time(cur.daily_limit_seconds)
                if cur.daily_limit_seconds
                else "Không giới hạn"
            )
            bonus_note = (
                f" (+{_format_used_time(cur.bonus_seconds)} thưởng)"
                if cur.bonus_seconds >= 60
                else ""
            )
            return (
                f"Hôm nay đã dùng: {cur.used_today}  /  "
                f"Hạn mức {lim_txt}{bonus_note}"
            )

        live_refs: dict[str, Any] = {}
        live_bar_refs: dict[str, Any] = {}

        def _update_child_view_in_place(cur: TransparencyContent) -> None:
            rem_head, rem_col = _compute_rem_heading(cur)
            if "rem_lbl" in live_refs:
                sig = (rem_head, rem_col)
                if live_bar_refs.get("rem_sig") != sig:
                    live_bar_refs["rem_sig"] = sig
                    live_refs["rem_lbl"].configure(text=rem_head, fg=rem_col)
            if "used_meta_lbl" in live_refs:
                summary = _compute_quota_summary(cur)
                if live_bar_refs.get("used_meta_sig") != summary:
                    live_bar_refs["used_meta_sig"] = summary
                    live_refs["used_meta_lbl"].configure(text=summary)
            if (
                "kpi_used_lbl" in live_refs
                and live_bar_refs.get("kpi_used_sig") != cur.used_today
            ):
                live_bar_refs["kpi_used_sig"] = cur.used_today
                live_refs["kpi_used_lbl"].configure(text=cur.used_today)
            if "kpi_rem_lbl" in live_refs:
                rem_short = cur.remaining_today.replace(" (đến giờ nghỉ)", "")
                if live_bar_refs.get("kpi_rem_sig") != rem_short:
                    live_bar_refs["kpi_rem_sig"] = rem_short
                    live_refs["kpi_rem_lbl"].configure(text=rem_short)
            if "quota_bar" in live_refs:
                bcv, bar_w, bar_h, prev_fill = live_refs["quota_bar"]
                pct = (
                    min(1.0, cur.used_seconds / cur.daily_limit_seconds)
                    if cur.daily_limit_seconds and cur.daily_limit_seconds > 0
                    else 0.0
                )
                if pct > 0.01:
                    fw = max(14, int(bar_w * pct))
                    if pct >= 0.95:
                        c1, c2 = th.DANGER, "#DC2626"
                    elif pct >= 0.75:
                        c1, c2 = th.WARN, "#FB923C"
                    else:
                        c1, c2 = th.TEAL, th.PRIMARY
                    quota_sig: tuple[Any, ...] = (fw, c1, c2)
                else:
                    fw, c1, c2 = 0, "", ""
                    quota_sig = (0, "", "")
                if live_bar_refs.get("quota_sig") != quota_sig:
                    live_bar_refs["quota_sig"] = quota_sig
                    if prev_fill is not None:
                        bcv.delete(prev_fill)
                    new_fill = None
                    if fw > 0:
                        fill_photo = ImageTk.PhotoImage(
                            th.make_gradient_rect(
                                fw, bar_h, 7, c1, c2, bg="#E8EDF5"
                            )
                        )
                        live_bar_refs["quota"] = fill_photo
                        new_fill = bcv.create_image(
                            0, 0, anchor="nw", image=fill_photo
                        )
                    live_refs["quota_bar"] = (bcv, bar_w, bar_h, new_fill)
            for idx, (grp_ref, grp) in enumerate(
                zip(live_refs.get("group_rows") or (), cur.group_budgets)
            ):
                g_lbl_w, gcv, biw, g_prev, g_lim = grp_ref
                g_used_s = max(0.0, float(grp.get("used_seconds") or 0.0))
                lim_txt = (
                    "Không giới hạn"
                    if g_lim is None
                    else f"{int(g_lim)} phút"
                )
                g_text = f"{_format_used_time(g_used_s)} / {lim_txt}"
                if live_bar_refs.get(f"grp-txt-{idx}") != g_text:
                    live_bar_refs[f"grp-txt-{idx}"] = g_text
                    g_lbl_w.configure(text=g_text)
                gpct = (
                    min(1.0, g_used_s / (float(g_lim) * 60.0))
                    if g_lim and float(g_lim) > 0
                    else 0.0
                )
                if gpct > 0.01:
                    gfw = max(8, int(biw * gpct))
                    gc = th.DANGER if gpct >= 0.95 else th.PRIMARY
                    g_sig: tuple[Any, ...] = (gfw, gc)
                else:
                    gfw, gc = 0, ""
                    g_sig = (0, "")
                if live_bar_refs.get(f"grp-sig-{idx}") != g_sig:
                    live_bar_refs[f"grp-sig-{idx}"] = g_sig
                    if g_prev is not None:
                        gcv.delete(g_prev)
                    g_new = None
                    if gfw > 0:
                        gf_photo = ImageTk.PhotoImage(
                            th.make_rounded_rect(gfw, 8, 4, gc, bg=th.MUTED_BG)
                        )
                        live_bar_refs[f"grp-{idx}"] = gf_photo
                        g_new = gcv.create_image(
                            0, 0, anchor="nw", image=gf_photo
                        )
                    live_refs["group_rows"][idx] = (
                        g_lbl_w,
                        gcv,
                        biw,
                        g_new,
                        g_lim,
                    )

        def build_child_view(
            host: Any, cur: TransparencyContent, cw: int
        ) -> None:
            gap = 12
            live_refs.clear()
            live_refs["group_rows"] = []
            # 1) Hero Card + Mascot + Quota Box

            def _hero(inner: Any, iw: int) -> None:
                mood = "sent" if self._sent_mood_until else cur.mascot_mood
                top_row = tk_mod.Frame(inner, bg=th.LAVENDER_SOFT)
                top_row.pack(fill="x", pady=(0, 12))
                mascot_holder = tk_mod.Frame(
                    top_row, bg=th.SURFACE, width=102, height=84
                )
                mascot_holder.pack(side="left", padx=(0, 14))
                mascot_holder.pack_propagate(False)
                m_box_img = get_rounded_photo(
                    102,
                    84,
                    18,
                    th.SURFACE,
                    page_refs,
                    border=th.BORDER_LAVENDER,
                    bg=th.LAVENDER_SOFT,
                )
                m_cv = tk_mod.Canvas(
                    mascot_holder,
                    width=102,
                    height=84,
                    bg=th.LAVENDER_SOFT,
                    highlightthickness=0,
                    bd=0,
                )
                m_cv.create_image(0, 0, anchor="nw", image=m_box_img)
                m_img = keep_img(
                    th.make_may_mascot(mood, 90, 74),
                    page_refs,
                    ("may", mood, 90, 74),
                )
                m_cv.create_image(51, 42, image=m_img)
                m_cv.pack()

                title_col = tk_mod.Frame(top_row, bg=th.LAVENDER_SOFT)
                title_col.pack(side="left", fill="x", expand=True)
                tk_mod.Label(
                    title_col,
                    text="Chào em! Hôm nay em đã dùng gì?",
                    bg=th.LAVENDER_SOFT,
                    fg=INK,
                    anchor="w",
                    justify="left",
                    wraplength=max(240, iw - 130),
                    font=(font, 15, "bold"),
                ).pack(fill="x", pady=(6, 3))
                tk_mod.Label(
                    title_col,
                    text=cur.greeting,
                    bg=th.LAVENDER_SOFT,
                    fg=th.SUBTLE,
                    anchor="w",
                    justify="left",
                    wraplength=max(240, iw - 130),
                    font=(font, 9),
                ).pack(fill="x")

                if cur.parent_break_active and cur.parent_break_text:
                    make_pill_badge(
                        title_col,
                        cur.parent_break_text,
                        bg_fill=th.WARN_SOFT,
                        fg_color=th.WARN_INK,
                        border=th.WARN_BORDER,
                        parent_bg=th.LAVENDER_SOFT,
                        height_px=24,
                        refs=page_refs,
                    ).pack(anchor="w", pady=(6, 0))

                # Inner white quota card
                def _quota(qi: Any, qiw: int) -> None:
                    rem_head, rem_col = _compute_rem_heading(cur)
                    rem_lbl = tk_mod.Label(
                        qi,
                        text=rem_head,
                        bg=th.SURFACE,
                        fg=rem_col,
                        anchor="w",
                        font=(font, 17, "bold"),
                    )
                    rem_lbl.pack(fill="x", pady=(0, 6))
                    live_refs["rem_lbl"] = rem_lbl

                    meta_row = tk_mod.Frame(qi, bg=th.SURFACE)
                    meta_row.pack(fill="x", pady=(0, 8))
                    used_meta_lbl = tk_mod.Label(
                        meta_row,
                        text=_compute_quota_summary(cur),
                        bg=th.SURFACE,
                        fg=th.SUBTLE,
                        anchor="w",
                        font=(font, 9, "bold"),
                    )
                    used_meta_lbl.pack(side="left")
                    live_refs["used_meta_lbl"] = used_meta_lbl
                    ss_on = cur.safesearch_enforced
                    make_pill_badge(
                        meta_row,
                        (
                            "Tìm kiếm an toàn: Bật"
                            if ss_on
                            else "Tìm kiếm an toàn: Tắt"
                        ),
                        bg_fill=MINT if ss_on else th.NEUTRAL_SOFT,
                        fg_color=th.SAFE_DARK if ss_on else th.NEUTRAL_INK,
                        parent_bg=th.SURFACE,
                        refs=page_refs,
                    ).pack(side="right")

                    # Progress bar
                    pct = 0.0
                    if cur.daily_limit_seconds and cur.daily_limit_seconds > 0:
                        pct = min(
                            1.0, cur.used_seconds / cur.daily_limit_seconds
                        )
                    bar_w = max(200, qiw)
                    bar_h = 14
                    track_img = get_rounded_photo(
                        bar_w, bar_h, 7, "#E8EDF5", page_refs, bg=th.SURFACE
                    )
                    bcv = tk_mod.Canvas(
                        qi,
                        width=bar_w,
                        height=bar_h,
                        bg=th.SURFACE,
                        highlightthickness=0,
                        bd=0,
                    )
                    bcv.create_image(0, 0, anchor="nw", image=track_img)
                    fill_item = None
                    if pct > 0.01:
                        fw = max(14, int(bar_w * pct))
                        if pct >= 0.95:
                            c1, c2 = th.DANGER, "#DC2626"
                        elif pct >= 0.75:
                            c1, c2 = th.WARN, "#FB923C"
                        else:
                            c1, c2 = th.TEAL, th.PRIMARY
                        fill_img = get_gradient_photo(
                            fw, bar_h, 7, c1, c2, page_refs, bg="#E8EDF5"
                        )
                        fill_item = bcv.create_image(
                            0, 0, anchor="nw", image=fill_img
                        )
                        live_bar_refs["quota_sig"] = (fw, c1, c2)
                    else:
                        live_bar_refs["quota_sig"] = (0, "", "")
                    bcv.pack(anchor="w", pady=(0, 12))
                    live_refs["quota_bar"] = (bcv, bar_w, bar_h, fill_item)

                    act_row = tk_mod.Frame(qi, bg=th.SURFACE)
                    act_row.pack(fill="x")
                    make_pill_button(
                        act_row,
                        "Nhắn cho ba mẹ",
                        lambda: switch_tab("requests", req_mode="more_time"),
                        bg_fill=th.PRIMARY,
                        fg_color="#FFFFFF",
                        hover_fill=th.PRIMARY_HOVER,
                        parent_bg=th.SURFACE,
                        height_px=38,
                        pad_x=18,
                        font_size=9,
                        radius=19,
                        refs=page_refs,
                    ).pack(side="left", padx=(0, 8))
                    make_pill_button(
                        act_row,
                        "Báo chặn nhầm",
                        lambda: switch_tab("requests", req_mode="unblock"),
                        bg_fill=LAVENDER,
                        fg_color=th.PRIMARY_INK,
                        hover_fill=th.LAVENDER_HOVER,
                        parent_bg=th.SURFACE,
                        height_px=38,
                        pad_x=16,
                        font_size=9,
                        radius=19,
                        refs=page_refs,
                    ).pack(side="left")

                make_card(
                    inner,
                    iw,
                    fill=th.SURFACE,
                    border=th.BORDER_LAVENDER,
                    parent_bg=th.LAVENDER_SOFT,
                    radius=14,
                    pad_x=16,
                    pad_y=14,
                    builder=_quota,
                ).pack(fill="x")

            make_card(
                host,
                cw,
                fill=th.LAVENDER_SOFT,
                border=th.BORDER_LAVENDER,
                parent_bg=PAGE,
                radius=18,
                pad_x=18,
                pad_y=16,
                builder=_hero,
            ).pack(anchor="w", pady=(0, gap))

            # 2) 4 KPI Cards
            open_tasks = sum(
                1
                for t in cur.tasks
                if str(t.get("status") or "") == "assigned"
            )
            pending_reqs = max(
                cur.pending_requests_count,
                sum(
                    1
                    for r in self._requests_cache
                    if str(r.get("status") or "pending") == "pending"
                ),
            )
            cols = 4 if cw >= 620 else 2
            base_kpi_w = (cw - gap * (cols - 1)) // cols
            rem_kpi = cw - (base_kpi_w * cols + gap * (cols - 1))
            kpi_data = (
                (
                    "clock",
                    th.PRIMARY,
                    "Đã dùng hôm nay",
                    cur.used_today,
                    "Trên máy này",
                ),
                (
                    "shield",
                    th.SAFE_INK,
                    "Thời gian còn lại",
                    cur.remaining_today.replace(" (đến giờ nghỉ)", ""),
                    "Theo hạn mức ngày",
                ),
                (
                    "task",
                    th.WARN_INK,
                    "Nhiệm vụ mở",
                    f"{open_tasks} việc",
                    "Thưởng thêm giờ",
                ),
                (
                    "requests",
                    th.INFO_INK,
                    "Yêu cầu chờ",
                    f"{pending_reqs} yêu cầu",
                    "Xem mục Yêu cầu",
                ),
            )
            kpi_grid = tk_mod.Frame(host, bg=PAGE)
            kpi_grid.pack(anchor="w", pady=(0, gap))
            for idx, (ic, ic_col, heading, val, sub) in enumerate(kpi_data):
                r_i, c_i = divmod(idx, cols)
                this_w = base_kpi_w + (rem_kpi if c_i == cols - 1 else 0)

                def _kpi(
                    ki: Any,
                    kiw: int,
                    _idx: int = idx,
                    _ic: str = ic,
                    _col: str = ic_col,
                    _h: str = heading,
                    _v: str = val,
                    _s: str = sub,
                ) -> None:
                    ic_img = get_icon_photo(_ic, _col, 20, page_refs)
                    tk_mod.Label(ki, image=ic_img, bg=th.SURFACE).pack(
                        anchor="w", pady=(0, 5)
                    )
                    tk_mod.Label(
                        ki,
                        text=_h,
                        bg=th.SURFACE,
                        fg=th.MUTED,
                        anchor="w",
                        font=(font, 8, "bold"),
                    ).pack(fill="x")
                    val_lbl = tk_mod.Label(
                        ki,
                        text=_v,
                        bg=th.SURFACE,
                        fg=INK,
                        anchor="w",
                        font=(font, 12, "bold"),
                    )
                    val_lbl.pack(fill="x", pady=(2, 1))
                    if _idx == 0:
                        live_refs["kpi_used_lbl"] = val_lbl
                    elif _idx == 1:
                        live_refs["kpi_rem_lbl"] = val_lbl
                    elif _idx == 3:
                        live_refs["kpi_pending_lbl"] = val_lbl
                    tk_mod.Label(
                        ki,
                        text=_s,
                        bg=th.SURFACE,
                        fg=th.MUTED,
                        anchor="w",
                        wraplength=max(80, kiw - 2),
                        font=(font, 8),
                    ).pack(fill="x")

                card = make_card(
                    kpi_grid,
                    this_w,
                    fill=th.SURFACE,
                    border=th.BORDER_LAVENDER,
                    parent_bg=PAGE,
                    radius=15,
                    pad_x=13,
                    pad_y=12,
                    builder=_kpi,
                )
                card.grid(
                    row=r_i,
                    column=c_i,
                    padx=(0, gap) if c_i < cols - 1 else (0, 0),
                    pady=(0, gap) if r_i == 0 and cols == 2 else (0, 0),
                    sticky="w",
                )

            # 3) Ngân sách theo nhóm ứng dụng
            if cur.group_budgets:

                def _budgets(bi: Any, biw: int) -> None:
                    hdr = tk_mod.Frame(bi, bg=th.SURFACE)
                    hdr.pack(fill="x", pady=(0, 8))
                    tk_mod.Label(
                        hdr,
                        text="Ngân sách theo nhóm ứng dụng",
                        bg=th.SURFACE,
                        fg=INK,
                        font=(font, 11, "bold"),
                    ).pack(side="left")
                    for g_idx, grp in enumerate(cur.group_budgets):
                        g_lbl = str(
                            grp.get("label") or grp.get("group_name") or ""
                        )
                        g_used_s = max(
                            0.0, float(grp.get("used_seconds") or 0.0)
                        )
                        g_lim = grp.get("daily_limit_minutes")
                        lim_txt = (
                            "Không giới hạn"
                            if g_lim is None
                            else f"{int(g_lim)} phút"
                        )
                        g_text = f"{_format_used_time(g_used_s)} / {lim_txt}"
                        meta = tk_mod.Frame(bi, bg=th.SURFACE)
                        meta.pack(fill="x", pady=(4, 2))
                        tk_mod.Label(
                            meta,
                            text=g_lbl,
                            bg=th.SURFACE,
                            fg=INK,
                            font=(font, 9, "bold"),
                        ).pack(side="left")
                        g_val_lbl = tk_mod.Label(
                            meta,
                            text=g_text,
                            bg=th.SURFACE,
                            fg=th.MUTED,
                            font=(font, 8, "bold"),
                        )
                        g_val_lbl.pack(side="right")
                        live_bar_refs[f"grp-txt-{g_idx}"] = g_text
                        gpct = (
                            min(1.0, g_used_s / (float(g_lim) * 60.0))
                            if g_lim and float(g_lim) > 0
                            else 0.0
                        )
                        tr_img = get_rounded_photo(
                            biw, 8, 4, th.MUTED_BG, page_refs, bg=th.SURFACE
                        )
                        gcv = tk_mod.Canvas(
                            bi,
                            width=biw,
                            height=8,
                            bg=th.SURFACE,
                            highlightthickness=0,
                            bd=0,
                        )
                        gcv.create_image(0, 0, anchor="nw", image=tr_img)
                        g_fill_item = None
                        if gpct > 0.01:
                            gfw = max(8, int(biw * gpct))
                            gc = th.DANGER if gpct >= 0.95 else th.PRIMARY
                            gf_img = get_rounded_photo(
                                gfw, 8, 4, gc, page_refs, bg=th.MUTED_BG
                            )
                            g_fill_item = gcv.create_image(
                                0, 0, anchor="nw", image=gf_img
                            )
                            live_bar_refs[f"grp-sig-{g_idx}"] = (gfw, gc)
                        else:
                            live_bar_refs[f"grp-sig-{g_idx}"] = (0, "")
                        gcv.pack(anchor="w", pady=(0, 6))
                        live_refs["group_rows"].append(
                            (g_val_lbl, gcv, biw, g_fill_item, g_lim)
                        )

                make_card(host, cw, builder=_budgets).pack(
                    anchor="w", pady=(0, gap)
                )

            # 4) Nhiệm vụ ba mẹ giao
            active_tasks = [
                t
                for t in cur.tasks
                if str(t.get("status") or "")
                in ("assigned", "completed_pending", "approved")
            ]

            def _tasks(ti: Any, tiw: int) -> None:
                hdr = tk_mod.Frame(ti, bg=th.SURFACE)
                hdr.pack(fill="x", pady=(0, 10))
                tk_mod.Label(
                    hdr,
                    text="Nhiệm vụ ba mẹ giao",
                    bg=th.SURFACE,
                    fg=INK,
                    font=(font, 11, "bold"),
                ).pack(side="left")
                make_pill_badge(
                    hdr,
                    (
                        f"{open_tasks} việc cần làm"
                        if open_tasks > 0
                        else f"{len(active_tasks)} nhiệm vụ"
                    ),
                    bg_fill=LAVENDER,
                    fg_color=th.PRIMARY_INK,
                    parent_bg=th.SURFACE,
                    refs=page_refs,
                ).pack(side="right")
                if not active_tasks:
                    tk_mod.Label(
                        ti,
                        text="Hiện ba mẹ chưa giao nhiệm vụ thưởng giờ nào.",
                        bg=th.SURFACE,
                        fg=th.MUTED,
                        anchor="w",
                        font=(font, 9),
                    ).pack(fill="x", pady=4)
                    return
                for t_item in active_tasks:
                    t_id = int(t_item.get("id") or 0)
                    t_title = str(t_item.get("title") or "")
                    t_rew = int(t_item.get("reward_minutes") or 15)
                    t_st = str(t_item.get("status") or "")
                    t_desc = str(t_item.get("description") or "").strip()

                    def _t_row(
                        ri: Any,
                        _riw: int,
                        _tid: int = t_id,
                        _title: str = t_title,
                        _rew: int = t_rew,
                        _st: str = t_st,
                        _desc: str = t_desc,
                    ) -> None:
                        left = tk_mod.Frame(ri, bg=th.SOFT)
                        left.pack(side="left", fill="x", expand=True)
                        tk_mod.Label(
                            left,
                            text=f"{_title} (+{_rew} phút)",
                            bg=th.SOFT,
                            fg=INK,
                            anchor="w",
                            font=(font, 9, "bold"),
                        ).pack(fill="x")
                        if _desc:
                            tk_mod.Label(
                                left,
                                text=_desc,
                                bg=th.SOFT,
                                fg=th.MUTED,
                                anchor="w",
                                font=(font, 8),
                            ).pack(fill="x")
                        if _st == "assigned" and _tid > 0:

                            def _done_and_refresh(id_: int = _tid) -> None:
                                self._pipe_client.complete_task(id_)
                                refresh_all(fetch_remote=False)

                            make_pill_button(
                                ri,
                                "Đã hoàn thành",
                                _done_and_refresh,
                                bg_fill=MINT,
                                fg_color=th.SAFE_DARK,
                                hover_fill="#C6F0DF",
                                border=th.MINT_BORDER,
                                parent_bg=th.SOFT,
                                height_px=30,
                                pad_x=12,
                                font_size=8,
                                radius=15,
                                refs=page_refs,
                            ).pack(side="right")
                        elif _st == "approved":
                            make_pill_badge(
                                ri,
                                f"Đã thưởng +{_rew}p",
                                bg_fill=MINT,
                                fg_color=th.SAFE_DARK,
                                parent_bg=th.SOFT,
                                refs=page_refs,
                            ).pack(side="right")
                        else:
                            make_pill_badge(
                                ri,
                                "Chờ ba mẹ duyệt",
                                bg_fill=th.WARN_SOFT,
                                fg_color=th.WARN_INK,
                                parent_bg=th.SOFT,
                                refs=page_refs,
                            ).pack(side="right")

                    make_card(
                        ti,
                        tiw,
                        fill=th.SOFT,
                        border=th.BORDER,
                        parent_bg=th.SURFACE,
                        radius=12,
                        pad_x=14,
                        pad_y=10,
                        builder=_t_row,
                    ).pack(pady=(0, 6))

            make_card(host, cw, builder=_tasks).pack(
                anchor="w", pady=(0, gap)
            )

            # 5) Ứng dụng này ghi nhận gì về em? (2 hộp mở + 20-20-20)
            def _transparency(tr: Any, trw: int) -> None:
                hdr = tk_mod.Frame(tr, bg=th.SURFACE)
                hdr.pack(fill="x", pady=(0, 10))
                tk_mod.Label(
                    hdr,
                    text="Ứng dụng này ghi nhận gì về em?",
                    bg=th.SURFACE,
                    fg=INK,
                    font=(font, 11, "bold"),
                ).pack(side="left")
                make_pill_badge(
                    hdr,
                    "Công khai & An toàn",
                    bg_fill=MINT,
                    fg_color=th.SAFE_DARK,
                    parent_bg=th.SURFACE,
                    refs=page_refs,
                ).pack(side="right")

                split = tk_mod.Frame(tr, bg=th.SURFACE)
                split.pack(fill="x", pady=(0, 10))
                base_bw = (trw - 10) // 2
                rem_bw = trw - (base_bw * 2 + 10)

                for col_idx, (ic, ic_c, ttl, items, bg_c, bd_c) in enumerate(
                    (
                        (
                            "check",
                            th.SAFE_INK,
                            "Có ghi lại:",
                            cur.what_we_record,
                            th.MINT_SOFT,
                            th.MINT_BORDER,
                        ),
                        (
                            "ban",
                            th.PRIMARY,
                            "Không bao giờ xem:",
                            cur.what_we_never_record,
                            th.LAVENDER_SOFT,
                            th.BORDER_LAVENDER,
                        ),
                    )
                ):

                    def _box(
                        bi: Any,
                        biw: int,
                        _ic: str = ic,
                        _icc: str = ic_c,
                        _t: str = ttl,
                        _items: tuple[str, ...] = items,
                        _bg: str = bg_c,
                    ) -> None:
                        bh = tk_mod.Frame(bi, bg=_bg)
                        bh.pack(fill="x", pady=(0, 6))
                        i_img = get_icon_photo(_ic, _icc, 16, page_refs)
                        tk_mod.Label(bh, image=i_img, bg=_bg).pack(
                            side="left", padx=(0, 6)
                        )
                        tk_mod.Label(
                            bh,
                            text=_t,
                            bg=_bg,
                            fg=INK,
                            font=(font, 9, "bold"),
                        ).pack(side="left")
                        for line in _items:
                            tk_mod.Label(
                                bi,
                                text=f"• {line}",
                                bg=_bg,
                                fg=th.SUBTLE,
                                anchor="w",
                                justify="left",
                                wraplength=max(160, biw - 4),
                                font=(font, 8),
                            ).pack(fill="x", pady=(0, 3))

                    make_card(
                        split,
                        base_bw + (rem_bw if col_idx == 1 else 0),
                        fill=bg_c,
                        border=bd_c,
                        parent_bg=th.SURFACE,
                        radius=12,
                        pad_x=13,
                        pad_y=11,
                        builder=_box,
                    ).grid(
                        row=0,
                        column=col_idx,
                        padx=(0, 10) if col_idx == 0 else (0, 0),
                        sticky="nsew",
                    )

                def _eye_banner(ei: Any, eiw: int) -> None:
                    e_img = get_icon_photo("eye", th.WARN_INK, 18, page_refs)
                    tk_mod.Label(ei, image=e_img, bg=th.WARN_SOFT).pack(
                        side="left", padx=(0, 8)
                    )
                    tk_mod.Label(
                        ei,
                        text=(
                            "Nghỉ mắt 20-20-20: Cứ 20 phút hãy nhìn xa "
                            "6 mét trong 20 giây nhé!"
                        ),
                        bg=th.WARN_SOFT,
                        fg=th.WARN_INK,
                        anchor="w",
                        wraplength=max(200, eiw - 30),
                        font=(font, 9, "bold"),
                    ).pack(side="left", fill="x", expand=True)

                make_card(
                    tr,
                    trw,
                    fill=th.WARN_SOFT,
                    border=th.WARN_BORDER,
                    parent_bg=th.SURFACE,
                    radius=12,
                    pad_x=12,
                    pad_y=9,
                    builder=_eye_banner,
                ).pack()

            make_card(host, cw, builder=_transparency).pack(
                anchor="w", pady=(0, gap)
            )

            # 6) Quyền lợi của em
            def _rights(ri: Any, riw: int) -> None:
                tk_mod.Label(
                    ri,
                    text="Quyền lợi của em",
                    bg=th.SURFACE,
                    fg=INK,
                    anchor="w",
                    font=(font, 11, "bold"),
                ).pack(fill="x", pady=(0, 6))
                for line in cur.child_rights:
                    tk_mod.Label(
                        ri,
                        text=f"• {line}",
                        bg=th.SURFACE,
                        fg=th.SUBTLE,
                        anchor="w",
                        justify="left",
                        wraplength=max(240, riw - 6),
                        font=(font, 9),
                    ).pack(fill="x", pady=(0, 3))

            make_card(host, cw, builder=_rights).pack(
                anchor="w", pady=(0, gap)
            )

            # 7) Kênh an toàn luôn mở (NT6)
            def _nt6(ni: Any, niw: int) -> None:
                nh = tk_mod.Frame(ni, bg=th.MINT_SOFT)
                nh.pack(fill="x", pady=(0, 8))
                n_left = tk_mod.Frame(nh, bg=th.MINT_SOFT)
                n_left.pack(side="left", fill="x", expand=True)
                tk_mod.Label(
                    n_left,
                    text="Kênh an toàn luôn mở",
                    bg=th.MINT_SOFT,
                    fg=INK,
                    anchor="w",
                    font=(font, 11, "bold"),
                ).pack(fill="x")
                tk_mod.Label(
                    n_left,
                    text=(
                        "Tổng đài 111 miễn phí 24/7 và các trang dưới đây "
                        "luôn mở kể cả khi hết giờ."
                    ),
                    bg=th.MINT_SOFT,
                    fg=th.SUBTLE,
                    anchor="w",
                    wraplength=max(200, niw - 130),
                    font=(font, 8),
                ).pack(fill="x")
                make_pill_badge(
                    nh,
                    "Tổng đài 111",
                    bg_fill=MINT,
                    fg_color=th.SAFE_DARK,
                    border=th.MINT_BORDER,
                    parent_bg=th.MINT_SOFT,
                    height_px=28,
                    refs=page_refs,
                ).pack(side="right")

                chips = tk_mod.Frame(ni, bg=th.MINT_SOFT)
                chips.pack(fill="x")
                row_f = tk_mod.Frame(chips, bg=th.MINT_SOFT)
                row_f.pack(anchor="w")
                used_w = 0
                for dom in cur.emergency_sites:
                    est_w = len(dom) * 7 + 26
                    if used_w + est_w > niw and used_w > 0:
                        row_f = tk_mod.Frame(chips, bg=th.MINT_SOFT)
                        row_f.pack(anchor="w", pady=(5, 0))
                        used_w = 0
                    make_pill_badge(
                        row_f,
                        dom,
                        bg_fill=th.SURFACE,
                        fg_color=th.SAFE_INK,
                        border=th.MINT_BORDER,
                        parent_bg=th.MINT_SOFT,
                        height_px=25,
                        refs=page_refs,
                    ).pack(side="left", padx=(0, 6))
                    used_w += est_w + 6

            make_card(
                host,
                cw,
                fill=th.MINT_SOFT,
                border=th.MINT_BORDER,
                parent_bg=PAGE,
                radius=16,
                pad_x=16,
                pad_y=14,
                builder=_nt6,
            ).pack(anchor="w", pady=(0, gap))

        def build_requests_view(
            host: Any, cur: TransparencyContent, cw: int
        ) -> None:
            gap = 12
            # 1) Header Card

            def _hdr(hi: Any, _hiw: int) -> None:
                tk_mod.Label(
                    hi,
                    text="Yêu cầu của em",
                    bg=th.SURFACE,
                    fg=INK,
                    font=(font, 14, "bold"),
                ).pack(side="left")
                make_pill_badge(
                    hi,
                    "Gửi trực tiếp tới ba mẹ"
                    if cur.online
                    else "Lưu tạm (offline)",
                    bg_fill=MINT if cur.online else LAVENDER,
                    fg_color=th.SAFE_DARK if cur.online else th.PRIMARY_INK,
                    parent_bg=th.SURFACE,
                    refs=page_refs,
                ).pack(side="left", padx=(10, 0))

            make_card(host, cw, pad_y=12, builder=_hdr).pack(
                anchor="w", pady=(0, gap)
            )

            # 2) Inline Request Form Card (khớp child_view.html)
            def _form(fi: Any, fiw: int) -> None:
                tk_mod.Label(
                    fi,
                    text="Nhắn cho ba mẹ",
                    bg=th.SURFACE,
                    fg=INK,
                    anchor="w",
                    font=(font, 11, "bold"),
                ).pack(fill="x", pady=(0, 8))

                def make_rounded_entry(
                    parent: Any,
                    entry_w: int,
                    var: Any,
                ) -> None:
                    def _entry_box(ei: Any, _eiw: int) -> None:
                        ent = tk_mod.Entry(
                            ei,
                            textvariable=var,
                            font=(font, 10),
                            relief="flat",
                            bd=0,
                            highlightthickness=0,
                            bg=th.SOFT,
                            fg=INK,
                            insertbackground=th.PRIMARY,
                        )
                        ent.pack(fill="x", ipady=4)

                    make_card(
                        parent,
                        entry_w,
                        fill=th.SOFT,
                        border=th.BORDER_STRONG,
                        parent_bg=th.SURFACE,
                        radius=10,
                        pad_x=12,
                        pad_y=6,
                        builder=_entry_box,
                    ).pack(anchor="w", pady=(0, 8))

                is_more = self._req_mode == "more_time"

                def _set_mode(m: str) -> None:
                    self._req_mode = m
                    self._req_feedback = None
                    render_current_view()

                def _seg_bar(si: Any, siw: int) -> None:
                    half_w = (siw - 4) // 2
                    rem_hw = siw - 4 - half_w * 2
                    make_pill_button(
                        si,
                        "Xin thêm giờ",
                        lambda: _set_mode("more_time"),
                        bg_fill=th.SURFACE if is_more else th.MUTED_BG,
                        fg_color=th.PRIMARY_INK if is_more else th.SUBTLE,
                        hover_fill=th.SURFACE,
                        parent_bg=th.MUTED_BG,
                        height_px=34,
                        width_px=half_w,
                        radius=9,
                        refs=page_refs,
                    ).pack(side="left", padx=(0, 4))
                    make_pill_button(
                        si,
                        "Báo chặn nhầm",
                        lambda: _set_mode("unblock"),
                        bg_fill=th.SURFACE if not is_more else th.MUTED_BG,
                        fg_color=th.PRIMARY_INK if not is_more else th.SUBTLE,
                        hover_fill=th.SURFACE,
                        parent_bg=th.MUTED_BG,
                        height_px=34,
                        width_px=half_w + rem_hw,
                        radius=9,
                        refs=page_refs,
                    ).pack(side="left")

                make_card(
                    fi,
                    fiw,
                    fill=th.MUTED_BG,
                    border=None,
                    parent_bg=th.SURFACE,
                    radius=12,
                    pad_x=4,
                    pad_y=4,
                    builder=_seg_bar,
                ).pack(anchor="w", pady=(0, 10))

                mins_var = tk_mod.StringVar(value="15")
                subj_var = tk_mod.StringVar(value="")
                reason_var = tk_mod.StringVar(value="")

                if is_more:
                    chip_row = tk_mod.Frame(fi, bg=th.SURFACE)
                    chip_row.pack(fill="x", pady=(0, 8))
                    for m_val in ("10", "15", "30"):

                        def _pick_minutes(v: str = m_val) -> None:
                            mins_var.set(v)

                        make_pill_button(
                            chip_row,
                            f"+{m_val} phút",
                            _pick_minutes,
                            bg_fill=th.LAVENDER_SOFT,
                            fg_color=th.PRIMARY_INK,
                            hover_fill=LAVENDER,
                            border=th.BORDER_LAVENDER,
                            parent_bg=th.SURFACE,
                            height_px=30,
                            pad_x=13,
                            font_size=8,
                            radius=15,
                            refs=page_refs,
                        ).pack(side="left", padx=(0, 6))
                    tk_mod.Label(
                        fi,
                        text="Em cần thêm bao nhiêu phút? (1–180)",
                        bg=th.SURFACE,
                        fg=th.SUBTLE,
                        anchor="w",
                        font=(font, 8, "bold"),
                    ).pack(fill="x", pady=(0, 4))
                    make_rounded_entry(fi, fiw, mins_var)
                else:
                    tk_mod.Label(
                        fi,
                        text="Tên trang web hoặc phần mềm bị chặn nhầm",
                        bg=th.SURFACE,
                        fg=th.SUBTLE,
                        anchor="w",
                        font=(font, 8, "bold"),
                    ).pack(fill="x", pady=(0, 4))
                    make_rounded_entry(fi, fiw, subj_var)
                    tk_mod.Label(
                        fi,
                        text=(
                            "Ví dụ: khanacademy.org hoặc scratch.exe "
                            "(không dán cả đường dẫn https://...)"
                        ),
                        bg=th.SURFACE,
                        fg=th.MUTED,
                        anchor="w",
                        font=(font, 8),
                    ).pack(fill="x", pady=(0, 8))

                tk_mod.Label(
                    fi,
                    text="Lời nhắn gửi ba mẹ",
                    bg=th.SURFACE,
                    fg=th.SUBTLE,
                    anchor="w",
                    font=(font, 8, "bold"),
                ).pack(fill="x", pady=(0, 4))
                r_chips = tk_mod.Frame(fi, bg=th.SURFACE)
                r_chips.pack(fill="x", pady=(0, 6))
                preset = _MORE_TIME_CHIPS if is_more else _UNBLOCK_CHIPS
                for lbl_txt, full_txt in preset:

                    def _pick_reason(txt: str = full_txt) -> None:
                        reason_var.set(txt)

                    make_pill_button(
                        r_chips,
                        lbl_txt,
                        _pick_reason,
                        bg_fill=th.SOFT,
                        fg_color=th.SUBTLE,
                        hover_fill=LAVENDER,
                        border=th.BORDER,
                        parent_bg=th.SURFACE,
                        height_px=27,
                        pad_x=11,
                        font_size=8,
                        radius=13,
                        bold=False,
                        refs=page_refs,
                    ).pack(side="left", padx=(0, 6))
                make_rounded_entry(fi, fiw, reason_var)

                if self._req_feedback is not None:
                    fb_kind, fb_msg = self._req_feedback
                    is_ok = fb_kind == "ok"
                    tk_mod.Label(
                        fi,
                        text=fb_msg,
                        bg=MINT if is_ok else th.DANGER_SOFT,
                        fg=th.SAFE_DARK if is_ok else th.DANGER_INK,
                        anchor="w",
                        justify="left",
                        wraplength=max(240, fiw - 16),
                        padx=10,
                        pady=6,
                        font=(font, 8, "bold"),
                    ).pack(fill="x", pady=(0, 8))

                def _submit_inline() -> None:
                    try:
                        if is_more:
                            resp = self.submit_more_time(
                                mins_var.get(), reason_var.get(), silent=True
                            )
                        else:
                            resp = self.submit_false_block(
                                subj_var.get(), reason_var.get(), silent=True
                            )
                        if resp.get("ok"):
                            self._sent_mood_until = True
                            self._req_feedback = (
                                "ok",
                                "Đã lưu lời nhắn. Máy sẽ gửi khi kết nối "
                                "với máy chủ.",
                            )
                            self._fetch_transparency_data_async(
                                root, win, render_current_view, refresh=True
                            )
                        else:
                            self._req_feedback = (
                                "err",
                                str(resp.get("error") or "Chưa gửi được."),
                            )
                    except (ValueError, OSError) as exc:
                        self._req_feedback = ("err", str(exc))
                    render_sidebar()
                    render_current_view()

                make_pill_button(
                    fi,
                    "Gửi lời nhắn cho ba mẹ",
                    _submit_inline,
                    bg_fill=th.PRIMARY,
                    fg_color="#FFFFFF",
                    hover_fill=th.PRIMARY_HOVER,
                    parent_bg=th.SURFACE,
                    height_px=40,
                    width_px=fiw,
                    font_size=9,
                    radius=20,
                    refs=page_refs,
                ).pack(anchor="w")

            make_card(host, cw, builder=_form).pack(
                anchor="w", pady=(0, gap)
            )

            # 3) 4 Summary KPIs
            reqs = self._requests_cache
            cnt_p = sum(
                1
                for r in reqs
                if str(r.get("status") or "pending") == "pending"
            )
            cnt_a = sum(
                1 for r in reqs if str(r.get("status") or "") == "approved"
            )
            cnt_r = sum(
                1 for r in reqs if str(r.get("status") or "") == "rejected"
            )
            base_kw = (cw - gap * 3) // 4
            rem_kw = cw - (base_kw * 4 + gap * 3)
            s_row = tk_mod.Frame(host, bg=PAGE)
            s_row.pack(anchor="w", pady=(0, gap))
            for idx, (lbl, num, acc) in enumerate(
                (
                    ("Đang chờ", cnt_p, th.WARN_INK),
                    ("Đã duyệt", cnt_a, th.SAFE_INK),
                    ("Từ chối", cnt_r, th.DANGER_INK),
                    ("Tổng", len(reqs), th.PRIMARY_INK),
                )
            ):
                this_kw = base_kw + (rem_kw if idx == 3 else 0)

                def _skpi(
                    ki: Any,
                    _kw: int,
                    _l: str = lbl,
                    _n: int = num,
                    _c: str = acc,
                ) -> None:
                    tk_mod.Label(
                        ki,
                        text=_l,
                        bg=th.SURFACE,
                        fg=th.MUTED,
                        anchor="w",
                        font=(font, 8, "bold"),
                    ).pack(fill="x")
                    tk_mod.Label(
                        ki,
                        text=str(_n),
                        bg=th.SURFACE,
                        fg=_c,
                        anchor="w",
                        font=(font, 15, "bold"),
                    ).pack(fill="x")

                make_card(
                    s_row,
                    this_kw,
                    radius=14,
                    pad_x=13,
                    pad_y=10,
                    builder=_skpi,
                ).pack(side="left", padx=(0, gap) if idx < 3 else (0, 0))

            # 4) Filter Bar
            flt_row = tk_mod.Frame(host, bg=PAGE)
            flt_row.pack(anchor="w", pady=(0, 8))
            for f_key, f_lbl in (
                ("all", "Tất cả"),
                ("pending", "Chờ duyệt"),
                ("approved", "Đã duyệt"),
                ("rejected", "Từ chối"),
            ):
                active = self._req_filter == f_key

                def _set_flt(fk: str = f_key) -> None:
                    self._req_filter = fk
                    render_current_view()

                make_pill_button(
                    flt_row,
                    f_lbl,
                    _set_flt,
                    bg_fill=th.PRIMARY if active else th.SURFACE,
                    fg_color="#FFFFFF" if active else th.SUBTLE,
                    hover_fill=th.PRIMARY_HOVER if active else LAVENDER,
                    border=None if active else th.BORDER,
                    parent_bg=PAGE,
                    height_px=30,
                    pad_x=14,
                    font_size=8,
                    radius=15,
                    refs=page_refs,
                ).pack(side="left", padx=(0, 6))

            # 5) Request cards list
            filtered = th.filter_child_requests(reqs, self._req_filter)
            if not filtered:

                def _empty(ei: Any, _ew: int) -> None:
                    tk_mod.Label(
                        ei,
                        text="Chưa có yêu cầu nào phù hợp",
                        bg=th.SURFACE,
                        fg=INK,
                        font=(font, 10, "bold"),
                    ).pack(pady=(4, 2))
                    tk_mod.Label(
                        ei,
                        text=(
                            "Khi em gửi 'Xin thêm giờ' hoặc 'Báo chặn nhầm', "
                            "trạng thái duyệt của ba mẹ sẽ hiện tại đây."
                        ),
                        bg=th.SURFACE,
                        fg=th.MUTED,
                        font=(font, 8),
                    ).pack()

                make_card(host, cw, pad_y=20, builder=_empty).pack(
                    anchor="w", pady=(0, gap)
                )
                return

            for item in filtered:
                st = str(item.get("status") or "pending").lower()
                accent = (
                    th.TEAL
                    if st == "approved"
                    else th.DANGER
                    if st == "rejected"
                    else th.WARN
                )

                def _req_card(
                    ri: Any,
                    riw: int,
                    _it: Mapping[str, Any] = item,
                    _st: str = st,
                ) -> None:
                    top = tk_mod.Frame(ri, bg=th.SURFACE)
                    top.pack(fill="x", pady=(0, 6))
                    r_type = str(_it.get("request_type") or "more_time")
                    if r_type == "more_time":
                        t_txt = (
                            f"Xin thêm {_it.get('requested_minutes') or 15} "
                            "phút"
                        )
                        t_bg, t_fg = LAVENDER, th.PRIMARY_INK
                    else:
                        subj = str(_it.get("target_subject") or "")
                        t_txt = f"Báo chặn nhầm: {subj}"
                        t_bg, t_fg = th.WARN_SOFT, th.WARN_INK
                    make_pill_badge(
                        top,
                        t_txt,
                        bg_fill=t_bg,
                        fg_color=t_fg,
                        parent_bg=th.SURFACE,
                        refs=page_refs,
                    ).pack(side="left", padx=(0, 6))
                    if _st == "approved":
                        gm = _it.get("granted_minutes")
                        s_txt = f"Đã duyệt +{gm}p" if gm else "Đã duyệt"
                        s_bg, s_fg = MINT, th.SAFE_DARK
                    elif _st == "rejected":
                        s_txt, s_bg, s_fg = (
                            "Chưa đồng ý",
                            th.DANGER_SOFT,
                            th.DANGER_INK,
                        )
                    elif _it.get("synced") is False:
                        s_txt, s_bg, s_fg = (
                            "Chờ gửi lên máy chủ",
                            th.NEUTRAL_SOFT,
                            th.NEUTRAL_INK,
                        )
                    else:
                        s_txt, s_bg, s_fg = (
                            "Đang chờ duyệt",
                            th.WARN_SOFT,
                            th.WARN_INK,
                        )
                    make_pill_badge(
                        top,
                        s_txt,
                        bg_fill=s_bg,
                        fg_color=s_fg,
                        parent_bg=th.SURFACE,
                        refs=page_refs,
                    ).pack(side="left")
                    _, ts_str = th.format_iso_display(
                        _it.get("created_at"),
                        offset_minutes=cur.policy_tz_offset_minutes,
                    )
                    tk_mod.Label(
                        top,
                        text=ts_str,
                        bg=th.SURFACE,
                        fg=th.MUTED,
                        font=(font, 8),
                    ).pack(side="right")

                    def _rbox(
                        bi: Any,
                        biw: int,
                        _rsn: str = str(_it.get("reason") or ""),
                    ) -> None:
                        tk_mod.Label(
                            bi,
                            text=f"Lời nhắn: {_rsn or 'Không có lời nhắn.'}",
                            bg="#F4F2FF",
                            fg=INK,
                            anchor="w",
                            justify="left",
                            wraplength=max(200, biw - 4),
                            font=(font, 9),
                        ).pack(fill="x")

                    make_card(
                        ri,
                        riw,
                        fill="#F4F2FF",
                        border=None,
                        parent_bg=th.SURFACE,
                        radius=10,
                        pad_x=12,
                        pad_y=8,
                        builder=_rbox,
                    ).pack(pady=(0, 4))

                    p_resp = str(_it.get("parent_response") or "").strip()
                    if p_resp:
                        tk_mod.Label(
                            ri,
                            text=f"Phản hồi của ba mẹ: {p_resp}",
                            bg=th.SURFACE,
                            fg=th.SAFE_DARK
                            if _st == "approved"
                            else th.SUBTLE,
                            anchor="w",
                            wraplength=max(200, riw - 4),
                            font=(font, 8, "bold"),
                        ).pack(fill="x", pady=(2, 0))

                make_card(
                    host,
                    cw,
                    radius=14,
                    pad_x=16,
                    pad_y=12,
                    left_accent=accent,
                    builder=_req_card,
                ).pack(anchor="w", pady=(0, 8))

        def build_audit_view(
            host: Any, cur: TransparencyContent, cw: int
        ) -> None:
            gap = 12
            filtered = th.filter_audit_entries(
                self._audit_cache, self._audit_group
            )

            def _hdr(hi: Any, _hiw: int) -> None:
                top = tk_mod.Frame(hi, bg=th.SURFACE)
                top.pack(fill="x", pady=(0, 4))
                tk_mod.Label(
                    top,
                    text="Nhật ký thay đổi",
                    bg=th.SURFACE,
                    fg=INK,
                    font=(font, 14, "bold"),
                ).pack(side="left")
                make_pill_badge(
                    top,
                    f"{len(filtered)} bản ghi",
                    bg_fill=LAVENDER,
                    fg_color=th.PRIMARY_INK,
                    parent_bg=th.SURFACE,
                    refs=page_refs,
                ).pack(side="left", padx=(10, 0))
                tk_mod.Label(
                    hi,
                    text=(
                        "NT5 · Minh bạch hai chiều — ba mẹ và em cùng xem "
                        "chung lịch sử thay đổi quy tắc."
                    ),
                    bg=th.SURFACE,
                    fg=th.MUTED,
                    anchor="w",
                    font=(font, 8),
                ).pack(fill="x")

            make_card(host, cw, pad_y=12, builder=_hdr).pack(
                anchor="w", pady=(0, gap)
            )

            # Filter chips
            flt = tk_mod.Frame(host, bg=PAGE)
            flt.pack(anchor="w", pady=(0, 10))
            for g_key, g_lbl in (
                ("all", "Tất cả"),
                ("policy", "Quy tắc & giờ"),
                ("request", "Yêu cầu"),
                ("task", "Nhiệm vụ"),
                ("security", "Bảo vệ"),
            ):
                active = self._audit_group == g_key

                def _set_grp(gk: str = g_key) -> None:
                    self._audit_group = gk
                    render_current_view()

                make_pill_button(
                    flt,
                    g_lbl,
                    _set_grp,
                    bg_fill=th.PRIMARY if active else th.SURFACE,
                    fg_color="#FFFFFF" if active else th.SUBTLE,
                    hover_fill=th.PRIMARY_HOVER if active else LAVENDER,
                    border=None if active else th.BORDER,
                    parent_bg=PAGE,
                    height_px=30,
                    pad_x=13,
                    font_size=8,
                    radius=15,
                    refs=page_refs,
                ).pack(side="left", padx=(0, 6))

            if not filtered:

                def _empty(ei: Any, _ew: int) -> None:
                    msg = (
                        "Chưa có thay đổi nào phù hợp bộ lọc."
                        if cur.online and self._data_source == "live"
                        else (
                            "Chưa có bản ghi nhật ký lưu trên máy. Khi có "
                            "kết nối máy chủ, lịch sử sẽ tự động hiển thị."
                        )
                    )
                    tk_mod.Label(
                        ei,
                        text=msg,
                        bg=th.SURFACE,
                        fg=th.MUTED,
                        wraplength=max(240, cw - 60),
                        font=(font, 9),
                    ).pack(pady=6)

                make_card(host, cw, pad_y=20, builder=_empty).pack(
                    anchor="w", pady=(0, gap)
                )
                return

            if self._data_source != "live":
                tk_mod.Label(
                    host,
                    text="Đang hiển thị bản sao nhật ký đã lưu trên máy.",
                    bg=PAGE,
                    fg=th.MUTED,
                    anchor="w",
                    font=(font, 8),
                ).pack(anchor="w", pady=(0, 6))

            prev_day = ""
            for entry in filtered:
                info = th.format_audit_entry(
                    entry, offset_minutes=cur.policy_tz_offset_minutes
                )
                if info["day"] != prev_day:
                    tk_mod.Label(
                        host,
                        text=info["day"],
                        bg=PAGE,
                        fg=th.SUBTLE,
                        anchor="w",
                        font=(font, 9, "bold"),
                    ).pack(anchor="w", padx=22, pady=(6, 4))
                    prev_day = info["day"]

                row = tk_mod.Frame(host, bg=PAGE)
                row.pack(anchor="w", pady=(0, 6))
                dot_cv = tk_mod.Canvas(
                    row,
                    width=18,
                    height=58,
                    bg=PAGE,
                    highlightthickness=0,
                    bd=0,
                )
                dot_cv.create_line(
                    9, 0, 9, 58, fill=th.TIMELINE_LINE, width=2
                )
                dot_cv.create_oval(
                    4, 24, 14, 34, fill=th.TIMELINE_DOT, outline=""
                )
                dot_cv.pack(side="left", padx=(2, 4))

                def _aud_card(
                    ai: Any,
                    aiw: int,
                    _inf: dict[str, str] = info,
                ) -> None:
                    left = tk_mod.Frame(ai, bg=th.SURFACE)
                    left.pack(side="left", fill="x", expand=True)
                    tk_mod.Label(
                        left,
                        text=_inf["sentence"],
                        bg=th.SURFACE,
                        fg=INK,
                        anchor="w",
                        justify="left",
                        wraplength=max(200, aiw - 140),
                        font=(font, 9, "bold"),
                    ).pack(fill="x")
                    tk_mod.Label(
                        left,
                        text=_inf["meta"],
                        bg=th.SURFACE,
                        fg=th.MUTED,
                        anchor="w",
                        font=(font, 8),
                    ).pack(fill="x", pady=(2, 0))
                    t_bg, t_fg = th.TONE_COLORS.get(
                        _inf["tone"], (th.NEUTRAL_SOFT, th.NEUTRAL_INK)
                    )
                    make_pill_badge(
                        ai,
                        _inf["label"],
                        bg_fill=t_bg,
                        fg_color=t_fg,
                        parent_bg=th.SURFACE,
                        refs=page_refs,
                    ).pack(side="right", padx=(8, 0))

                make_card(
                    row,
                    max(300, cw - 24),
                    radius=12,
                    pad_x=14,
                    pad_y=10,
                    left_accent=th.PRIMARY,
                    builder=_aud_card,
                ).pack(side="left")

        rendering = [False]
        resize_job: list[Any] = [None]

        def render_current_view(*, preserve_scroll: bool = False) -> None:
            if rendering[0]:
                return
            rendering[0] = True
            saved_y = canvas.yview()[0] if preserve_scroll else 0.0
            try:
                old_children = list(view_frame.winfo_children())
                old_refs = list(page_refs)
                page_refs.clear()
                live_refs.clear()
                live_bar_refs.clear()
                cur = build_transparency_content(
                    self._status_provider() if self._status_provider else None
                )
                cw = content_width_px()
                next_wrap = tk_mod.Frame(view_frame, bg=PAGE)
                tk_mod.Frame(next_wrap, bg=PAGE, height=16).pack(fill="x")
                host = tk_mod.Frame(next_wrap, bg=PAGE)
                host.pack(anchor="w", padx=20)
                if self._active_tab == "requests":
                    build_requests_view(host, cur, cw)
                elif self._active_tab == "audit":
                    build_audit_view(host, cur, cw)
                else:
                    build_child_view(host, cur, cw)
                tk_mod.Frame(next_wrap, bg=PAGE, height=18).pack(fill="x")
                next_wrap.pack(fill="x")
                for ch in old_children:
                    ch.destroy()
                old_refs.clear()
                view_frame.update_idletasks()
                canvas.itemconfigure(view_item, width=cw + 40)
                canvas.configure(scrollregion=canvas.bbox("all"))
                if preserve_scroll and saved_y > 0.0:
                    canvas.yview_moveto(saved_y)
            finally:
                rendering[0] = False

        last_width = [0]

        def _apply_resize() -> None:
            resize_job[0] = None
            if self._active_win is win:
                render_current_view(preserve_scroll=True)

        def _on_canvas_resize(event: Any) -> None:
            if rendering[0]:
                return
            new_w = int(event.width)
            if abs(new_w - last_width[0]) < 18:
                return
            last_width[0] = new_w
            if resize_job[0] is not None:
                root.after_cancel(resize_job[0])
            resize_job[0] = root.after(120, _apply_resize)

        def _on_initial_fetch_done() -> None:
            render_sidebar()
            if self._active_tab in ("requests", "audit"):
                render_current_view(preserve_scroll=True)
            elif "kpi_pending_lbl" in live_refs:
                cur_c = build_transparency_content(
                    self._status_provider() if self._status_provider else None
                )
                p_cnt = max(
                    cur_c.pending_requests_count,
                    sum(
                        1
                        for r in self._requests_cache
                        if str(r.get("status") or "pending") == "pending"
                    ),
                )
                live_refs["kpi_pending_lbl"].configure(text=f"{p_cnt} yêu cầu")

        render_topbar_status()
        render_sidebar()
        render_current_view()
        last_width[0] = int(canvas.winfo_width() or 0)
        canvas.bind("<Configure>", _on_canvas_resize)
        self._fetch_transparency_data_async(
            root, win, _on_initial_fetch_done, refresh=False
        )

        provider = self._status_provider
        if provider is not None:
            prev_struct = _visual_structural_key(content)
            prev_text = _visual_text_key(content)
            prev_chrome = (
                content.online,
                content.policy_version,
                content.pending_requests_count,
            )

            def _poll_live() -> None:
                nonlocal prev_struct, prev_text, prev_chrome
                if self._active_win is not win:
                    return
                latest = build_transparency_content(provider())
                chrome_key = (
                    latest.online,
                    latest.policy_version,
                    latest.pending_requests_count,
                )
                if chrome_key != prev_chrome:
                    prev_chrome = chrome_key
                    render_topbar_status()
                    render_sidebar()
                struct_key = _visual_structural_key(latest)
                text_key = _visual_text_key(latest)
                if struct_key != prev_struct:
                    prev_struct = struct_key
                    prev_text = text_key
                    if self._active_tab == "child_view":
                        render_current_view(preserve_scroll=True)
                elif text_key != prev_text:
                    prev_text = text_key
                    if self._active_tab == "child_view":
                        _update_child_view_in_place(latest)
                root.after(1500, _poll_live)

            root.after(1500, _poll_live)

    def _render_tk_window(
        self,
        content: TransparencyContent,
        *,
        wait: bool = False,
        initial_tab: str = "child_view",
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
            if _is_real_tk(tk_mod):
                self._render_styled_tk(
                    tk_mod, root, content, initial_tab=initial_tab
                )
            else:
                self._render_simple_tk(
                    tk_mod, root, content, initial_tab=initial_tab
                )

        self._ui_dispatcher.submit(_open_toplevel, wait=wait)

    def open(
        self,
        status: Mapping[str, Any] | None = None,
        *,
        wait: bool = False,
        initial_tab: str = "child_view",
    ) -> TransparencyContent:
        """Mở cửa sổ đồng hành với dữ liệu mới nhất (không chặn Tray)."""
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
            self._render_tk_window(
                content, wait=wait, initial_tab=initial_tab
            )
        return content
