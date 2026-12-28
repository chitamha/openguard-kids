"""
Kiểm thử toàn diện cho [Bước 2b] (18/12/2026 — TV1 Thức):
- Đồng bộ LocalCache (unblock requested_minutes=0) -> HeartbeatClient ->
  POST /api/v1/requests & WebSocket CHILD_REQUEST_RESPONSE -> Tray UI.
- agent/ui/dialogs.py, transparency.py, tray.py (Fail-safe F5 khi không
  hiển thị được icon), agent/tray_app.py (Pipe bridge & HKCU autostart).
- agent/installer/uninstall_auth.py & uninstall_service.bat (xác thực mật
  khẩu phụ huynh, chặn child-view/IDOR, hủy ghép đôi & ghi audit F4).
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import threading
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Self

import pytest
import requests
import uvicorn
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy import event as sa_event
from sqlalchemy.orm import Session, sessionmaker

from agent.comm.tls_pinning import TlsPinningConfig
from agent.core.config import (
    ENV_MASTER_KEY,
    AgentConfig,
    AgentConfigManager,
    hash_uninstall_recovery_code,
)
from agent.installer import uninstall_auth as uninstall_mod
from agent.installer.uninstall_auth import (
    UNINSTALL_AUDIT_FILENAME,
    verify_parent_and_record_uninstall,
)
from agent.ipc.pipe_client import NamedPipeClient
from agent.ipc.pipe_server import IpcNotification, NamedPipeServer
from agent.service import AgentServiceCoordinator, _ServiceWebSocketClient
from agent.storage.local_cache import LocalCache
from agent.tray_app import (
    AUTOSTART_VALUE_NAME,
    TrayAppController,
    build_child_dashboard_url,
    configure_user_autostart,
    resolve_tray_python_executable,
)
from agent.tray_app import (
    main as tray_main,
)
from agent.ui import (
    COLOR_LOCKED,
    COLOR_OK,
    COLOR_WARN,
    EMERGENCY_SAFE_SITES,
    STARTUP_NOTICE_TITLE,
    DialogContent,
    DialogPresenter,
    SystemTrayIcon,
    TkUiDispatcher,
    TransparencyWindow,
    TrayVisibilityError,
    build_transparency_content,
    compute_effective_remaining,
    create_tray_icon_image,
    format_notification_dialog,
    format_remaining_text,
    format_remaining_tooltip,
    select_tray_status_color,
    validate_false_block_input,
    validate_more_time_input,
)
from server.app.api.v1.auth import login_rate_limiter
from server.app.core.config import Settings as ServerSettings
from server.app.core.tls import (
    build_uvicorn_tls_kwargs,
    generate_local_lab_ca_bundle,
)
from server.app.db.base import Base
from server.app.db.session import get_db, set_sqlite_pragma
from server.app.main import app
from server.app.models.user import User


def _mk_resp(status_code: int, payload: Any = None) -> Any:
    return type(
        "_Resp",
        (),
        {
            "status_code": status_code,
            "json": lambda _self: payload if payload is not None else {},
        },
    )()


def _fake_tk_bundle(
    *,
    ask_int: Any = 20,
    ask_strs: list[Any] | None = None,
) -> tuple[Any, Any, Any, list[str]]:
    events: list[str] = []
    buttons: list[Any] = []
    bindings: list[tuple[str, Any]] = []
    str_queue = list(ask_strs or [])
    status_updated = threading.Event()

    class _FakeWidget:
        def __init__(self, *_args: Any, **_kwargs: Any) -> None:
            events.append("widget")
            self.command = _kwargs.get("command")
            self.text = _kwargs.get("text")
            self.font = _kwargs.get("font")
            if self.command is not None:
                buttons.append(self)

        def configure(self, **kwargs: Any) -> None:
            if "text" in kwargs:
                text = kwargs["text"]
                self.text = text
                events.append(text)
                if text.startswith("Phiên bản quy tắc:"):
                    status_updated.set()

        def pack(self, *_args: Any, **_kwargs: Any) -> None:
            pass

        def bind(self, seq: str, cb: Any) -> None:
            bindings.append((seq, cb))

        grid = grid_columnconfigure = set = yview = pack
        pack_forget = itemconfigure = yview_scroll = pack

    class _FakeToplevel(_FakeWidget):
        def __init__(self, _parent: Any = None) -> None:
            events.append("toplevel")
            self.close_cb: Any = None

        def title(self, _text: str) -> None:
            pass

        def attributes(self, *_args: Any) -> None:
            pass

        def geometry(self, _geom: str) -> None:
            pass

        minsize = _FakeWidget.pack

        def winfo_screenwidth(self) -> int:
            return 1024

        def winfo_screenheight(self) -> int:
            return 768

        def protocol(self, _name: str, cb: Any) -> None:
            self.close_cb = cb

        def lift(self) -> None:
            events.append("lift")

        def focus_force(self) -> None:
            events.append("focus")

        def destroy(self) -> None:
            events.append("toplevel_destroy")

    class _FakeRoot:
        def __init__(self) -> None:
            events.append("tk_root")
            self._after_cbs: list[Any] = []
            self._alive = True

        def withdraw(self) -> None:
            pass

        def attributes(self, *_args: Any) -> None:
            pass

        def after(self, _ms: int, cb: Any) -> None:
            self._after_cbs.append(cb)

        def destroy(self) -> None:
            self._alive = False
            events.append("destroy")

        def mainloop(self) -> None:
            events.append("mainloop")
            wait_evt = threading.Event()
            while self._alive:
                batch = list(self._after_cbs)
                self._after_cbs.clear()
                for cb in batch:
                    cb()
                if self._alive:
                    wait_evt.wait(timeout=0.005)

    tk_mod = type(
        "_Tk",
        (),
        {
            "Tk": _FakeRoot,
            "Toplevel": _FakeToplevel,
            "Label": _FakeWidget,
            "status_updated": status_updated,
            "buttons": buttons,
            "bindings": bindings,
            "Frame": _FakeWidget,
            "Canvas": _FakeWidget,
            "Scrollbar": _FakeWidget,
            "Button": _FakeWidget,
        },
    )()
    msg_mod = type(
        "_Msg",
        (),
        {
            "showinfo": staticmethod(
                lambda t, _b, **_kw: events.append(f"info:{t}")
            ),
            "showwarning": staticmethod(
                lambda t, _b, **_kw: events.append(f"warn:{t}")
            ),
            "showerror": staticmethod(
                lambda t, _b, **_kw: events.append(f"err:{t}")
            ),
        },
    )()

    def _askstring(*_args: Any, **_kwargs: Any) -> Any:
        return str_queue.pop(0) if str_queue else None

    dlg_mod = type(
        "_Dlg",
        (),
        {
            "askinteger": staticmethod(lambda *_a, **_kw: ask_int),
            "askstring": staticmethod(_askstring),
        },
    )()
    return tk_mod, msg_mod, dlg_mod, events


def test_dialogs_transparency_and_validation(tmp_path: Path) -> None:
    """Kiểm thử format NT4, validate NT3, Tkinter giả lập & fallback."""
    assert format_remaining_text(None) == "Không giới hạn"
    assert format_remaining_text(0) == "Đã hết giờ"
    assert format_remaining_text(30) == "Dưới 1 phút"
    assert format_remaining_text(120) == "2 phút"
    assert format_remaining_text(3600) == "1 giờ"
    assert format_remaining_text(4500) == "1 giờ 15 phút"

    assert format_notification_dialog(
        {"kind": "warning", "title": "Còn 5 phút", "message": "Sắp hết giờ"}
    ).severity == "warning"
    grace_dlg = format_notification_dialog(
        {
            "kind": "grace_started",
            "message": "Chuẩn bị khóa",
            "metadata": {"grace_remaining_sec": 60},
        }
    )
    assert grace_dlg.message.count("60 giây") == 1
    grace_dedup = format_notification_dialog(
        {
            "kind": "grace_started",
            "message": "Đã hết hạn mức ngày! Còn 60 giây ân hạn để lưu bài.",
            "metadata": {"grace_remaining_sec": 60},
        }
    )
    assert grace_dedup.message.count("giây") == 1
    assert compute_effective_remaining(None) == (None, False)
    assert compute_effective_remaining(
        {"remaining_seconds": 7200, "curfew_remaining_seconds": 180}
    ) == (180.0, True)
    block_dlg = format_notification_dialog(
        {
            "kind": "block_reason",
            "actor": "Mẹ Lan",
            "metadata": {"subject": "tiktok.com", "block_type": "Trang web"},
        }
    )
    assert block_dlg.severity == "error"
    assert "Mẹ Lan" in block_dlg.format_body()
    assert format_notification_dialog(
        {"kind": "child_request_response", "title": "OK"}
    ).severity == "info"
    assert format_notification_dialog(
        {"kind": "child_request_response", "metadata": {"status": "invalid"}}
    ).severity == "error"
    assert format_notification_dialog(
        {"kind": "dns_tampered", "message": "Đã khôi phục"}
    ).severity == "warning"
    assert format_notification_dialog({"kind": "other"}).severity == "info"

    assert validate_more_time_input("25", " Học bài ") == (25, "Học bài")
    for bad_m in (True, "abc", 0, 181):
        with pytest.raises(ValueError):
            validate_more_time_input(bad_m, "OK")
    with pytest.raises(ValueError, match="lý do"):
        validate_more_time_input(10, "   ")
    with pytest.raises(ValueError, match="255"):
        validate_more_time_input(10, "a" * 256)

    assert validate_false_block_input(
        "https://khanacademy.org/math", "Trang học tập"
    ) == ("khanacademy.org", "Trang học tập")
    with pytest.raises(ValueError, match="lý do"):
        validate_false_block_input("khanacademy.org", "  ")
    with pytest.raises(ValueError, match="255"):
        validate_false_block_input("khanacademy.org", "a" * 256)

    # DialogPresenter qua single-thread TkUiDispatcher (1 tk.Tk() duy nhất)
    tk_mod, msg_mod, dlg_mod, ev = _fake_tk_bundle(
        ask_int=15, ask_strs=["Làm bài", "docs.python.org", "Học Python"]
    )
    shared_disp = TkUiDispatcher(
        tk_loader=lambda: (tk_mod, msg_mod, dlg_mod), poll_ms=10
    )
    presenter = DialogPresenter(ui_dispatcher=shared_disp)
    assert presenter.show_notification({"kind": "info", "title": "Hi"}).kind
    assert presenter.show_notification({"kind": "warning"}).severity == (
        "warning"
    )
    assert presenter.show_notification({"kind": "block_reason"}).severity == (
        "error"
    )
    assert presenter.prompt_more_time() == (15, "Làm bài")
    assert presenter.prompt_false_block() == ("docs.python.org", "Học Python")
    # Re-entrant submit ngay trên luồng OGK-TkUI không deadlock
    nested_res = shared_disp.submit(
        lambda *_a: shared_disp.submit(lambda *_b: "reentrant", wait=True),
        wait=True,
    )
    assert nested_res == "reentrant"
    # Non-blocking submit (wait=False) & exception propagation (wait=True)
    nb_done = threading.Event()
    assert shared_disp.submit(lambda *_a: nb_done.set(), wait=False) is None
    assert nb_done.wait(timeout=2.0) is True
    with pytest.raises(RuntimeError, match="ui boom"):
        shared_disp.submit(
            lambda *_a: (_ for _ in ()).throw(RuntimeError("ui boom")),
            wait=True,
        )
    assert ev.count("tk_root") == 1
    assert any(item.startswith("info:") for item in ev)
    assert any(item.startswith("warn:") for item in ev)
    assert any(item.startswith("err:") for item in ev)

    # Non-modal Toplevel (wait=False) không chặn hàng đợi TkUiDispatcher
    assert presenter.show_content(
        DialogContent("Cảnh báo 10p", "Sắp hết giờ", "OGK", "warning", "warn"),
        wait=False,
    ) is True
    shared_disp.submit(lambda *_a: None, wait=True)
    first_alert = presenter._active_alert_win
    assert first_alert is not None
    # Thay thế bằng cảnh báo 5p ngay cả khi cảnh báo 10p chưa đóng
    orig_destroy = first_alert.destroy
    first_alert.destroy = lambda: (_ for _ in ()).throw(
        RuntimeError("already closed")
    )
    assert presenter.show_content(
        DialogContent("Cảnh báo 5p", "Lưu bài", "OGK", "warning", "warn"),
        wait=False,
    ) is True
    shared_disp.submit(lambda *_a: None, wait=True)
    second_alert = presenter._active_alert_win
    assert second_alert is not None and second_alert is not first_alert
    first_alert.destroy = orig_destroy
    first_alert.close_cb()  # không xóa nhầm second_alert
    assert presenter._active_alert_win is second_alert
    second_alert.close_cb()
    assert presenter._active_alert_win is None

    # Hủy hộp thoại trả None
    cancel_tk = DialogPresenter(
        tk_loader=lambda: _fake_tk_bundle(ask_int=None)[:3]
    )
    assert cancel_tk.prompt_more_time() is None
    cancel_tk.close()
    cancel_reason_tk = DialogPresenter(
        tk_loader=lambda: _fake_tk_bundle(ask_int=10, ask_strs=[None])[:3]
    )
    assert cancel_reason_tk.prompt_more_time() is None
    cancel_reason_tk.close()
    cancel_fb = DialogPresenter(
        tk_loader=lambda: _fake_tk_bundle(ask_strs=[None])[:3]
    )
    assert cancel_fb.prompt_false_block() is None
    cancel_fb.close()
    cancel_fb_r = DialogPresenter(
        tk_loader=lambda: _fake_tk_bundle(ask_strs=["a.org", None])[:3]
    )
    assert cancel_fb_r.prompt_false_block() is None
    cancel_fb_r.close()

    def _boom_tk() -> tuple[Any, Any, Any]:
        raise RuntimeError("no DISPLAY")

    headless = DialogPresenter(tk_loader=_boom_tk)
    assert headless.show_content(
        DialogContent("T", "M", "Phụ huynh", "info", "info")
    ) is False
    headless.close()

    # TransparencyContent (kèm giờ giới nghiêm) & TransparencyWindow
    empty_content = build_transparency_content(None)
    assert len(empty_content.emergency_sites) == len(EMERGENCY_SAFE_SITES)
    assert "111.vn" in empty_content.emergency_sites
    full_content = build_transparency_content(
        {"remaining_seconds": 900, "policy_version": 3, "server_online": True}
    )
    assert "Đã dùng hôm nay" not in full_content.status_summary
    for elapsed, expected in [
        (0, "0 phút"), (29, "29 giây"), (90, "2 phút"), (6761, "1 giờ 53 phút")
    ]:
        usage = build_transparency_content(
            {"active_seconds": elapsed, "remaining_seconds": 900}
        )
        expected_line = f"Đã dùng hôm nay trên máy này: {expected}"
        assert expected_line in usage.status_summary
        assert "Thời gian còn lại hôm nay: 15 phút" in usage.status_summary
    assert "15 phút" in full_content.status_summary
    assert "v3" in full_content.status_summary
    curfew_content = build_transparency_content(
        {
            "remaining_seconds": 7200,
            "curfew_remaining_seconds": 180,
            "server_online": True,
        }
    )
    assert "3 phút (đến giờ nghỉ)" in curfew_content.status_summary

    # Nhánh mặc định _default_tk_loader / _default_tk_module (an toàn cả Linux)
    from agent.ui import dialogs as dlg_internal
    from agent.ui import transparency as tr_internal

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(
            dlg_internal.importlib,
            "import_module",
            lambda _name: tk_mod,
        )
        assert dlg_internal._default_tk_loader() == (tk_mod, tk_mod, tk_mod)
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(
            tr_internal.importlib,
            "import_module",
            lambda _name: tk_mod,
        )
        assert tr_internal._default_tk_module() is tk_mod

    import ctypes as ctypes_mod

    with pytest.MonkeyPatch.context() as mp:
        tr_internal._dashboard_font.cache_clear()
        mp.setattr(tr_internal.sys, "platform", "linux")
        assert tr_internal._dashboard_font() == "Segoe UI"

        gdi_ok = type(
            "_GdiOk",
            (),
            {"AddFontResourceExW": staticmethod(lambda *_a: 1)},
        )()
        wd_ok = type("_WdOk", (), {"gdi32": gdi_ok})()
        tr_internal._dashboard_font.cache_clear()
        mp.setattr(tr_internal.sys, "platform", "win32")
        mp.setattr(ctypes_mod, "windll", wd_ok, raising=False)
        assert tr_internal._dashboard_font() == "Be Vietnam Pro"

        gdi_zero = type(
            "_GdiZero",
            (),
            {"AddFontResourceExW": staticmethod(lambda *_a: 0)},
        )()
        wd_zero = type("_WdZero", (), {"gdi32": gdi_zero})()
        tr_internal._dashboard_font.cache_clear()
        mp.setattr(ctypes_mod, "windll", wd_zero, raising=False)
        assert tr_internal._dashboard_font() == "Segoe UI"
    tr_internal._dashboard_font.cache_clear()

    # Kiểm thử đồng bộ font Be Vietnam Pro cho dialogs & task prompt
    opt_calls: list[tuple[str, Any]] = []
    named_calls: list[tuple[str, str]] = []

    class _FakeNamedFont:
        def __init__(self, name: str) -> None:
            self._name = name

        def configure(self, **kwargs: Any) -> None:
            named_calls.append((self._name, str(kwargs.get("family"))))

    fake_font_mod = type(
        "_FontMod",
        (),
        {"nametofont": staticmethod(lambda n: _FakeNamedFont(n))},
    )()
    fake_tk_root = type(
        "_FontRoot",
        (),
        {
            "tk": object(),
            "option_add": staticmethod(
                lambda k, v: opt_calls.append((k, v))
            ),
        },
    )()
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(
            dlg_internal.importlib,
            "import_module",
            lambda name: (
                fake_font_mod if name == "tkinter.font" else tk_mod
            ),
        )
        dlg_internal._apply_tk_font_defaults(fake_tk_root, "Be Vietnam Pro")
    assert opt_calls == [("*Font", ("Be Vietnam Pro", 10))]
    assert len(named_calls) == len(dlg_internal._TK_NAMED_FONTS)
    assert all(fam == "Be Vietnam Pro" for _n, fam in named_calls)
    dlg_internal._apply_tk_font_defaults(object(), "Be Vietnam Pro")

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(
            tr_internal, "_dashboard_font", lambda: "Be Vietnam Pro"
        )
        assert dlg_internal._resolve_ui_font() == "Be Vietnam Pro"
        assert presenter.show_task_prompt(
            {
                "id": 7,
                "title": "Đọc sách",
                "description": "20 trang",
                "reward_minutes": 15,
            },
            lambda _tid: None,
            wait=True,
        )
        task_done_btn = [
            b for b in tk_mod.buttons if b.text == "Đã hoàn thành"
        ]
        later_btn = [b for b in tk_mod.buttons if b.text == "Để sau"]
        assert task_done_btn[-1].font == ("Be Vietnam Pro", 10, "bold")
        assert later_btn[-1].font == ("Be Vietnam Pro", 10)
        assert presenter.show_content(
            DialogContent("Alert", "Body", "OGK", "info", "info"),
            wait=False,
        )
        shared_disp.submit(lambda *_a: None, wait=True)
        alert_btn = [b for b in tk_mod.buttons if b.text == "Đã hiểu"]
        assert alert_btn[-1].font == ("Be Vietnam Pro", 10, "bold")

    cache = LocalCache(tmp_path / "tr.db")
    pipe_srv = NamedPipeServer(cache=cache)
    # Kiểm tra pipe_server từ chối reason > 255 ký tự (NT3)
    assert pipe_srv._handle_more_time_request(
        {"requested_minutes": 10, "reason": "r" * 256}
    )["ok"] is False
    assert pipe_srv._handle_false_block_request(
        {"target_subject": "edu.vn", "reason": "r" * 256}
    )["ok"] is False

    pipe_cli = NamedPipeClient(transport=pipe_srv.handle_raw_message)
    shown: list[DialogContent] = []
    dlg_mock = DialogPresenter(
        show_message_fn=shown.append,
        prompt_more_time_fn=lambda: (20, "Ôn thi"),
        prompt_false_block_fn=lambda: ("khanacademy.org", "Học toán"),
    )
    snapshot: dict[str, Any] = {}
    win = TransparencyWindow(
        pipe_cli,
        dlg_mock,
        status_provider=lambda: snapshot.copy(),
        ui_dispatcher=shared_disp,
    )
    assert "chờ kết nối" in win.open(wait=True).status_summary
    nav_btns = [
        b
        for b in tk_mod.buttons
        if b.text in ("Góc của bé", "Yêu cầu", "Nhật ký")
    ]
    assert [b.text for b in nav_btns] == ["Góc của bé", "Yêu cầu", "Nhật ký"]
    nav_btns[1].command()
    assert win._active_tab == "requests"
    nav_btns[2].command()
    assert win._active_tab == "audit"
    nav_btns[0].command()
    assert win._active_tab == "child_view"
    snapshot.update(
        active_seconds=6761,
        remaining_seconds=600,
        policy_version=2,
        tasks=[
            {
                "id": 9,
                "title": "Dọn bàn học",
                "reward_minutes": 10,
                "status": "assigned",
            }
        ],
    )
    assert tk_mod.status_updated.wait(timeout=2)
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(
            tr_internal, "_dashboard_font", lambda: "Be Vietnam Pro"
        )
        win._active_win.close_cb()
        win.open(wait=True)
    tr_task_btns = [b for b in tk_mod.buttons if b.text == "Đã hoàn thành"]
    assert tr_task_btns[-1].font == ("Be Vietnam Pro", 10, "bold")
    # Mở lần 2 khi cửa sổ đang mở sẽ lift/focus chứ không tạo Toplevel mới
    win.open(wait=True)
    updated = build_transparency_content(snapshot)
    assert updated.used_today in ev
    assert updated.remaining_today in ev
    assert updated.connection in ev
    assert "toplevel" in ev and "lift" in ev and "focus" in ev
    assert ev.count("tk_root") == 1
    win._active_win.close_cb()
    assert win._active_win is None
    shared_disp.stop()
    # Kiểm tra TransparencyWindow tự tạo & đóng dispatcher riêng
    own_win = TransparencyWindow(pipe_cli, dlg_mock, tk_loader=lambda: tk_mod)
    own_win.open(wait=True)
    own_win.close()
    assert win.submit_more_time(15, "Cần làm bài")["ok"] is True
    assert win.submit_false_block("https://edu.vn/bai1", "Học")["ok"] is True
    assert cache.list_pending_requests()[1]["requested_minutes"] == 0
    recent = cache.list_recent_requests(limit=10)
    assert len(recent) == 2
    assert recent[0]["synced"] is False
    tr_data = pipe_cli.get_transparency_data(refresh=False)
    assert tr_data["ok"] is True
    assert len(tr_data["requests"]) == 2
    # Kiểm tra helper theme / mascot / audit / request filtering
    from agent.ui import theme as th_mod

    assert th_mod.make_shield_badge(32).size == (32, 32)
    assert th_mod.make_rounded_rect(
        60,
        30,
        10,
        th_mod.SURFACE,
        border=th_mod.BORDER,
        left_accent=th_mod.TEAL,
    ).size == (60, 30)
    assert th_mod.make_gradient_rect(
        60, 14, 7, th_mod.TEAL, th_mod.PRIMARY
    ).size == (60, 14)
    for m_name in ("hello", "happy", "soon", "rest", "sent"):
        assert th_mod.make_may_mascot(m_name, 46, 38).size == (46, 38)
    for ic_name in (
        "child_view",
        "requests",
        "audit",
        "clock",
        "shield",
        "task",
        "check",
        "ban",
        "eye",
        "refresh",
    ):
        assert th_mod.make_nav_icon(ic_name, th_mod.PRIMARY, 18).size == (
            18,
            18,
        )
    req_sample = [
        {"status": "pending", "reason": "a"},
        {"status": "approved", "reason": "b"},
    ]
    assert len(th_mod.filter_child_requests(req_sample, "pending")) == 1
    assert len(th_mod.filter_child_requests(req_sample, "all")) == 2
    aud_sample = [
        {
            "action": "CREATE_CHILD_REQUEST",
            "new_value": json.dumps({"requested_minutes": 15}),
            "timestamp": "2026-12-22T05:00:00Z",
        },
        {
            "action": "UPDATE_POLICY",
            "old_value": json.dumps({"daily_limit_minutes": 90}),
            "new_value": json.dumps({"daily_limit_minutes": 120}),
            "timestamp": "2026-12-22T02:00:00Z",
        },
    ]
    assert len(th_mod.filter_audit_entries(aud_sample, "request")) == 1
    assert "xin thêm 15 phút" in th_mod.format_audit_entry(aud_sample[0])[
        "sentence"
    ]
    assert "90p → 120p" in th_mod.format_audit_entry(aud_sample[1])["sentence"]
    # Kiểm thử đồng bộ múi giờ chính sách (08:01 UTC -> 15:01 ở UTC+7)
    break_status = {
        "server_online": True,
        "parent_break_active": True,
        "parent_break_until": "2026-12-22T08:01:00Z",
        "policy_tz_offset_minutes": 420,
    }
    break_content = build_transparency_content(break_status)
    assert "15:01" in break_content.parent_break_text
    assert "UTC" not in break_content.parent_break_text
    assert "15:01" in format_remaining_tooltip(break_status)
    assert "UTC" not in format_remaining_tooltip(break_status)
    # Kiểm thử naive UTC (không đuôi Z) vẫn đổi đúng sang UTC+7
    assert th_mod.format_iso_policy_time(
        "2026-12-22T08:01:00", offset_minutes=420
    ) == ("22/12/2026", "15:01", "15:01 22/12/2026")
    # Kiểm thử khóa cấu trúc không đổi khi float giây nhảy (chống reload)
    c1 = build_transparency_content(
        {
            "server_online": True,
            "policy_version": 28,
            "active_seconds": 60.1,
            "remaining_seconds": 6000.9,
            "app_group_budgets": [
                {
                    "group_name": "games",
                    "label": "Trò chơi",
                    "used_seconds": 10.2,
                    "daily_limit_minutes": 45,
                }
            ],
        }
    )
    c2 = build_transparency_content(
        {
            "server_online": True,
            "policy_version": 28,
            "active_seconds": 65.8,
            "remaining_seconds": 5995.2,
            "app_group_budgets": [
                {
                    "group_name": "games",
                    "label": "Trò chơi",
                    "used_seconds": 15.9,
                    "daily_limit_minutes": 45,
                }
            ],
        }
    )
    assert tr_internal._visual_structural_key(
        c1
    ) == tr_internal._visual_structural_key(c2)

    rendered_cb: list[Any] = []
    win_custom = TransparencyWindow(
        pipe_cli,
        dlg_mock,
        ui_renderer=lambda c, cb1, cb2: rendered_cb.append((c, cb1, cb2)),
    )
    win_custom.open({"remaining_seconds": 300, "server_online": False})
    rendered_cb[0][1]()
    rendered_cb[0][2]()

    # Lỗi trả về ok=False từ Pipe & exception từ prompt
    err_cli = NamedPipeClient(
        transport=lambda _b: json.dumps({"ok": False, "error": "Pipe err"})
        .encode("utf-8")
    )
    err_dlg = DialogPresenter(
        show_message_fn=shown.append,
        prompt_more_time_fn=lambda: (_ for _ in ()).throw(
            ValueError("Bad input")
        ),
        prompt_false_block_fn=lambda: (_ for _ in ()).throw(
            OSError("Pipe down")
        ),
    )
    err_win = TransparencyWindow(err_cli, err_dlg)
    assert err_win.submit_more_time(10, "OK")["ok"] is False
    assert err_win.submit_false_block("a.org", "OK")["ok"] is False
    err_win._prompt_and_send_more_time()
    err_win._prompt_and_send_false_block()
    assert any(c.severity == "error" for c in shown)


def test_tray_icon_failsafe_and_controller(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Kiểm thử SystemTrayIcon, Fail-safe F5, TrayAppController & autostart."""
    assert select_tray_status_color(None) == COLOR_LOCKED
    assert select_tray_status_color({"manual_locked": True}) == COLOR_LOCKED
    assert select_tray_status_color({"remaining_seconds": 0}) == COLOR_LOCKED
    assert select_tray_status_color({"remaining_seconds": 300}) == COLOR_WARN
    assert select_tray_status_color({"remaining_seconds": 1200}) == COLOR_OK
    curfew_status = {
        "remaining_seconds": 7200,
        "curfew_remaining_seconds": 180,
        "server_online": True,
    }
    assert select_tray_status_color(curfew_status) == COLOR_WARN
    assert "3 phút (đến giờ nghỉ)" in format_remaining_tooltip(curfew_status)

    assert "kết nối" in format_remaining_tooltip(None)
    assert "tạm khóa" in format_remaining_tooltip({"manual_locked": True})
    assert "ngoài khung" in format_remaining_tooltip({"is_curfew_now": True})
    assert "(Offline)" in format_remaining_tooltip(
        {"remaining_seconds": 120, "server_online": False}
    )

    img = create_tray_icon_image(COLOR_OK, size=64)
    assert img.size == (64, 64)

    class _FakeMenuItem:
        def __init__(self, text: Any, action: Any, **_kw: Any) -> None:
            self.text = text
            self.action = action

    class _FakeIcon:
        def __init__(
            self,
            _name: str,
            icon: Any,
            title: str,
            menu: Any,
            *,
            stay_visible: bool = True,
            raise_on_run: bool = False,
            notify_fail: bool = False,
        ) -> None:
            self.icon = icon
            self.title = title
            self.menu = menu
            self.visible = False
            self.stopped = False
            self.notices: list[tuple[str, str]] = []
            self._stay_visible = stay_visible
            self._raise_on_run = raise_on_run
            self._notify_fail = notify_fail

        def update_menu(self) -> None:
            pass

        def notify(self, msg: str, title: str) -> None:
            if self._notify_fail:
                raise RuntimeError("toast disabled")
            self.notices.append((title, msg))

        def stop(self) -> None:
            self.stopped = True

        def run(self, *, setup: Any) -> None:
            if self._raise_on_run:
                raise RuntimeError("tray init crash")
            if self._stay_visible:
                setup(self)
            else:
                class _HiddenProxy:
                    def __init__(self, target: Any) -> None:
                        self._target = target

                    @property
                    def visible(self) -> bool:
                        return False

                    @visible.setter
                    def visible(self, _v: bool) -> None:
                        pass

                setup(_HiddenProxy(self))

    created_icons: list[_FakeIcon] = []

    def _make_pystray(
        *,
        stay_visible: bool = True,
        raise_on_run: bool = False,
        notify_fail: bool = False,
    ) -> Any:
        def _icon_cls(*args: Any) -> _FakeIcon:
            inst = _FakeIcon(
                *args,
                stay_visible=stay_visible,
                raise_on_run=raise_on_run,
                notify_fail=notify_fail,
            )
            created_icons.append(inst)
            return inst

        return type(
            "_Pystray",
            (),
            {
                "Menu": staticmethod(lambda *items: list(items)),
                "MenuItem": _FakeMenuItem,
                "Icon": staticmethod(_icon_cls),
            },
        )()

    # Normal run + menu callbacks + cached update_status + notify + stop
    cb_hits: list[str] = []
    factory_calls: list[str] = []

    def _make_img(color: str) -> Any:
        factory_calls.append(color)
        return create_tray_icon_image(color, size=16)

    tray = SystemTrayIcon(
        on_open_transparency=lambda: cb_hits.append("tr"),
        on_request_more_time=lambda: cb_hits.append("mt"),
        on_report_false_block=lambda: cb_hits.append("fb"),
        on_open_child_dashboard=lambda: cb_hits.append("db"),
        pystray_loader=lambda: _make_pystray(notify_fail=False),
        image_factory=_make_img,
    )
    assert tray.is_visible() is False
    tray.update_status({"remaining_seconds": 1800, "server_online": True})
    assert tray.notify("T", "M") is False
    tray.run({"remaining_seconds": 1800, "server_online": True})
    ic = created_icons[-1]
    assert tray.is_visible() is True
    assert ic.notices[0][0] == STARTUP_NOTICE_TITLE
    assert "30 phút" in ic.menu[0].text(ic.menu[0])
    for idx in (1, 2, 3, 4):
        ic.menu[idx].action()
    assert cb_hits == ["tr", "mt", "fb", "db"]
    # Cập nhật lặp lại không đổi trạng thái sẽ không vẽ lại icon
    tray.update_status({"remaining_seconds": 1800, "server_online": True})
    assert factory_calls == [COLOR_OK]
    tray.update_status({"remaining_seconds": 300, "server_online": True})
    assert "5 phút" in ic.title
    assert factory_calls == [COLOR_OK, COLOR_WARN]
    tray.stop()
    assert ic.stopped is True

    # Notify failure returns False safely
    tray_nf = SystemTrayIcon(pystray_loader=lambda: _make_pystray(
        notify_fail=True
    ))
    tray_nf.run({"remaining_seconds": 600})
    assert tray_nf.notify("X", "Y") is False

    # Fail-safe F5: icon.visible == False -> TrayVisibilityError
    failed_events: list[Exception] = []
    tray_hidden = SystemTrayIcon(
        on_visibility_failed=failed_events.append,
        pystray_loader=lambda: _make_pystray(stay_visible=False),
    )
    with pytest.raises(TrayVisibilityError):
        tray_hidden.run({"remaining_seconds": 600})
    assert len(failed_events) == 1

    # Fail-safe F5: icon.run raises -> wrapped TrayVisibilityError
    tray_crash = SystemTrayIcon(
        pystray_loader=lambda: _make_pystray(raise_on_run=True)
    )
    with pytest.raises(TrayVisibilityError):
        tray_crash.run({"remaining_seconds": 600})

    # Fail-safe F5: pystray import error
    from agent.ui import tray as tray_mod

    orig_import = tray_mod.importlib.import_module
    monkeypatch.setattr(
        tray_mod.importlib,
        "import_module",
        lambda name: (_ for _ in ()).throw(ImportError("no pystray"))
        if name == "pystray"
        else orig_import(name),
    )
    with pytest.raises(TrayVisibilityError):
        tray_mod._load_pystray_module()
    monkeypatch.setattr(tray_mod.importlib, "import_module", orig_import)

    # build_child_dashboard_url & configure_user_autostart
    assert build_child_dashboard_url("https://ogk.example.com/") == (
        "https://ogk.example.com/dashboard/child-view"
    )
    with pytest.raises(ValueError, match="server_url"):
        build_child_dashboard_url("ftp://bad")

    # resolve_tray_python_executable & configure_user_autostart (HKLM/HKCU)
    fake_bin = tmp_path / "pybin"
    fake_bin.mkdir()
    py_exe = fake_bin / "python.exe"
    pyw_exe = fake_bin / "pythonw.exe"
    py_exe.write_text("", encoding="utf-8")
    assert resolve_tray_python_executable(str(py_exe)) == str(py_exe)
    pyw_exe.write_text("", encoding="utf-8")
    assert resolve_tray_python_executable(str(py_exe)) == str(pyw_exe)

    reg_store: dict[tuple[str, str], str] = {}
    active_hive = {"name": ""}

    class _FakeKey:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_a: object) -> None:
            pass

    class _FakeWinreg:
        HKEY_LOCAL_MACHINE = "HKLM"
        HKEY_CURRENT_USER = "HKCU"
        REG_SZ = 1

        @staticmethod
        def CreateKey(root: Any, _path: str) -> _FakeKey:
            active_hive["name"] = str(root)
            return _FakeKey()

        @staticmethod
        def SetValueEx(_k: Any, name: str, _r: int, _t: int, val: str) -> None:
            reg_store[(active_hive["name"], name)] = val

        @staticmethod
        def DeleteValue(_k: Any, name: str) -> None:
            key = (active_hive["name"], name)
            if key not in reg_store:
                raise FileNotFoundError(name)
            del reg_store[key]

    with pytest.raises(ValueError, match="scope"):
        configure_user_autostart(True, scope="invalid")
    assert configure_user_autostart(
        True, python_exe=str(py_exe), winreg_loader=lambda: _FakeWinreg
    )
    assert ("HKLM", AUTOSTART_VALUE_NAME) in reg_store
    assert "pythonw.exe" in reg_store[("HKLM", AUTOSTART_VALUE_NAME)]
    assert configure_user_autostart(
        True, scope="user", winreg_loader=lambda: _FakeWinreg
    )
    assert ("HKCU", AUTOSTART_VALUE_NAME) in reg_store
    assert configure_user_autostart(False, winreg_loader=lambda: _FakeWinreg)
    assert reg_store == {}
    assert configure_user_autostart(False, winreg_loader=lambda: _FakeWinreg)
    assert (
        configure_user_autostart(
            True,
            winreg_loader=lambda: (_ for _ in ()).throw(ImportError("linux")),
        )
        is False
    )
    from agent import tray_app as tray_app_mod

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(
            tray_app_mod.importlib,
            "import_module",
            lambda _name: _FakeWinreg,
        )
        assert tray_app_mod._default_winreg_loader() is _FakeWinreg

    # TrayAppController tests
    with pytest.raises(ValueError, match="poll_interval_sec"):
        TrayAppController(poll_interval_sec=0)

    cache = LocalCache(tmp_path / "ctrl.db")
    srv = NamedPipeServer(
        cache=cache,
        status_provider=lambda: {
            "remaining_seconds": 900,
            "server_online": True,
            "server_url": "https://ogk.example.com",
        },
    )
    srv.push_notification(
        IpcNotification(
            kind="warning", title="Còn 10p", message="Lưu bài nhé"
        )
    )
    srv.push_block_reason(
        subject="tiktok.com",
        block_type="Trang web",
        reason="Bị chặn",
        actor="Phụ huynh",
    )
    cli = NamedPipeClient(transport=srv.handle_raw_message)
    shown_msgs: list[DialogContent] = []
    opened_urls: list[str] = []
    dlg = DialogPresenter(
        show_message_fn=shown_msgs.append,
        prompt_more_time_fn=lambda: (15, "Xin thêm"),
        prompt_false_block_fn=lambda: ("edu.vn", "Học tập"),
    )
    tr_win = TransparencyWindow(
        cli,
        dlg,
        ui_renderer=lambda c, _a, _b: shown_msgs.append(
            DialogContent(c.title, c.status_summary, "OGK", "info", "info")
        ),
    )
    ctrl_tray = SystemTrayIcon(pystray_loader=lambda: _make_pystray())
    ctrl = TrayAppController(
        pipe_client=cli,
        dialog_presenter=dlg,
        transparency_window=tr_win,
        tray_icon=ctrl_tray,
        browser_opener=opened_urls.append,
        poll_interval_sec=0.05,
    )
    assert ctrl.run(max_polls=1) == 0
    # Trước khi _icon sẵn sàng, notify() trả False -> fallback dialog
    assert any(m.kind == "block_reason" for m in shown_msgs)
    # Khi _icon đang hoạt động và notify() trả True, chặn web không bật dialog
    shown_msgs.clear()
    srv.push_block_reason(
        subject="youtube.com",
        block_type="Trang web",
        reason="Bị chặn",
        actor="Phụ huynh",
    )
    ctrl.poll_once()
    assert not any(m.kind == "block_reason" for m in shown_msgs)
    assert ctrl.last_status is not None
    assert ctrl.open_transparency().title
    assert ctrl.handle_request_more_time() is not None
    assert ctrl.handle_report_false_block() is not None
    assert ctrl.open_child_dashboard() == (
        "https://ogk.example.com/dashboard/child-view"
    )
    # Thông báo chặn web vượt 63 ký tự được cắt gọn + fallback dialog khi fail
    long_title = "Đã chặn (Trang web): " + "a" * 80 + ".example.com"
    assert tray.notify(long_title, "m" * 300) is True
    assert len(created_icons[0].notices[-1][0]) == 63
    assert len(created_icons[0].notices[-1][1]) == 255
    from agent.ui.tray import _truncate_win32_text

    assert _truncate_win32_text("abc", 1) == "a"
    monkeypatch.setattr(ctrl_tray, "notify", lambda *_a: False)
    shown_before = len(shown_msgs)
    ctrl._handle_notification(
        {
            "kind": "block_reason",
            "title": long_title,
            "message": "Bị chặn",
            "actor": "Phụ huynh",
            "metadata": {"block_type": "Trang web"},
        }
    )
    assert len(shown_msgs) == shown_before + 1

    # _dispatch_menu_action chạy luồng phụ & bắt lỗi an toàn
    default_ctrl = TrayAppController(
        pipe_client=cli,
        dialog_presenter=dlg,
        transparency_window=tr_win,
    )
    th_ok = default_ctrl._dispatch_menu_action("ok", lambda: "done")
    th_ok.join(timeout=2.0)
    th_err = default_ctrl._dispatch_menu_action(
        "err", lambda: (_ for _ in ()).throw(RuntimeError("menu boom"))
    )
    th_err.join(timeout=2.0)
    # Trigger lambda bindings inside default SystemTrayIcon menu
    def_tray_pystray = SystemTrayIcon(
        on_open_transparency=lambda: None,
        on_request_more_time=lambda: default_ctrl._dispatch_menu_action(
            "m", lambda: None
        ),
        on_report_false_block=lambda: default_ctrl._dispatch_menu_action(
            "f", lambda: None
        ),
        pystray_loader=lambda: _make_pystray(),
    )
    def_tray_pystray.run({"remaining_seconds": 600})
    assert default_ctrl._tray._on_request_more_time is not None
    assert default_ctrl._tray._on_report_false_block is not None
    default_ctrl._tray._on_request_more_time()
    default_ctrl._tray._on_report_false_block()

    # Lỗi update_status & menu callbacks (ValueError/OSError) bị bắt an toàn
    monkeypatch.setattr(
        ctrl_tray,
        "update_status",
        lambda _s: (_ for _ in ()).throw(RuntimeError("handle lost")),
    )
    assert ctrl.poll_once() is not None
    monkeypatch.setattr(
        ctrl,
        "poll_once",
        lambda: (_ for _ in ()).throw(RuntimeError("unexpected")),
    )
    ctrl._stop_event.clear()
    ctrl._poll_loop(max_polls=1)
    # Watchdog F5: icon mất visible sau khi ready -> dừng an toàn & exit 1
    ctrl._tray_ready = True
    monkeypatch.setattr(ctrl_tray, "is_visible", lambda: False)
    ctrl._stop_event.clear()
    ctrl._visibility_failed = False
    ctrl._poll_loop(max_polls=2)
    assert ctrl._stop_event.is_set()
    assert ctrl._visibility_failed is True

    # Run() trả exit code 1 khi watchdog phát hiện mất icon lúc đang chạy
    wd_tray = SystemTrayIcon(pystray_loader=lambda: _make_pystray())
    wd_ctrl = TrayAppController(
        pipe_client=cli,
        dialog_presenter=dlg,
        transparency_window=tr_win,
        tray_icon=wd_tray,
        poll_interval_sec=0.01,
    )
    monkeypatch.setattr(wd_tray, "is_visible", lambda: False)

    def run_until_watchdog_stops(
        *, startup_status: Any, on_ready: Any
    ) -> None:
        # Like the real tray loop, stay alive until the watchdog stops it.
        on_ready()
        assert wd_ctrl._stop_event.wait(timeout=3)

    monkeypatch.setattr(wd_tray, "run", run_until_watchdog_stops)
    assert wd_ctrl.run(max_polls=1) == 1
    err_pipe = NamedPipeClient(
        transport=lambda _b: (_ for _ in ()).throw(OSError("pipe offline"))
    )
    err_ctrl = TrayAppController(
        pipe_client=err_pipe,
        dialog_presenter=dlg,
        transparency_window=TransparencyWindow(err_pipe, dlg),
        tray_icon=ctrl_tray,
    )
    assert err_ctrl.handle_request_more_time() is None
    assert err_ctrl.handle_report_false_block() is None
    ctrl.stop()
    ctrl._stop_event.clear()
    monkeypatch.setattr(ctrl, "poll_once", lambda: {"remaining_seconds": 60})
    ctrl._poll_loop(max_polls=2)
    ctrl._stop_event.clear()
    waiter = threading.Thread(
        target=ctrl._stop_event.wait, args=(2.0,), daemon=True
    )
    waiter.start()
    ctrl._poll_thread = waiter
    ctrl.stop()
    assert not waiter.is_alive()

    # Cancel actions return None & pipe failure updates status to None
    cancel_dlg = DialogPresenter(
        prompt_more_time_fn=lambda: None,
        prompt_false_block_fn=lambda: None,
    )
    broken_cli = NamedPipeClient(
        transport=lambda _b: (_ for _ in ()).throw(OSError("no pipe"))
    )
    fail_tray = SystemTrayIcon(
        pystray_loader=lambda: _make_pystray(stay_visible=False)
    )
    fail_ctrl = TrayAppController(
        pipe_client=broken_cli,
        dialog_presenter=cancel_dlg,
        tray_icon=fail_tray,
        poll_interval_sec=0.05,
    )
    assert fail_ctrl.handle_request_more_time() is None
    assert fail_ctrl.handle_report_false_block() is None
    assert fail_ctrl.poll_once() is None
    assert fail_ctrl.run(max_polls=1) == 1

    # Default tray_icon triggers _on_visibility_failed & joins alive poll
    monkeypatch.setattr(
        tray_mod.importlib,
        "import_module",
        lambda name: (_ for _ in ()).throw(ImportError("no pystray"))
        if name == "pystray"
        else orig_import(name),
    )
    default_fail_ctrl = TrayAppController(
        pipe_client=broken_cli,
        dialog_presenter=cancel_dlg,
        poll_interval_sec=0.5,
    )
    assert default_fail_ctrl.run(max_polls=None) == 1
    default_fail_ctrl.stop()
    # Kiểm chứng finally join poll_thread đang chạy khi tray.run() kết thúc
    slow_poll_started = threading.Event()
    slow_poll_calls = {"n": 0}

    def _slow_poll() -> dict[str, Any] | None:
        slow_poll_calls["n"] += 1
        if slow_poll_calls["n"] >= 2:
            slow_poll_started.set()
            threading.Event().wait(timeout=0.1)
        return {"remaining_seconds": 60}

    monkeypatch.setattr(tray_mod.importlib, "import_module", orig_import)
    join_ctrl = TrayAppController(
        pipe_client=broken_cli,
        dialog_presenter=cancel_dlg,
        tray_icon=SystemTrayIcon(pystray_loader=lambda: _make_pystray()),
        poll_interval_sec=0.05,
    )
    monkeypatch.setattr(join_ctrl, "poll_once", _slow_poll)
    assert join_ctrl.run(max_polls=1) == 0
    assert slow_poll_started.is_set() is True

    # NamedPipe reply missing status key keeps previous status
    no_stat_cli = NamedPipeClient(
        transport=lambda _b: json.dumps({"ok": True}).encode("utf-8")
    )
    ns_ctrl = TrayAppController(pipe_client=no_stat_cli)
    assert ns_ctrl.poll_once() is None
    assert ns_ctrl._transparency._status_provider is not None
    assert ns_ctrl._transparency._status_provider() is None

    # CLI tray_main flags
    monkeypatch.setattr(
        "agent.tray_app.configure_user_autostart",
        lambda _en, *, scope=None: True,
    )
    assert tray_main(["--install-autostart", "--scope", "machine"]) == 0
    assert tray_main(["--remove-autostart"]) == 0
    monkeypatch.setattr(
        "agent.tray_app.TrayAppController.poll_once",
        lambda _self: {"remaining_seconds": 60},
    )
    assert tray_main(["--once"]) == 0
    monkeypatch.setattr(
        "agent.tray_app.TrayAppController.run", lambda _self: 0
    )
    assert tray_main([]) == 0


def test_local_cache_unblock_and_service_request_sync(
    tmp_path: Path,
) -> None:
    """Kiểm thử LocalCache unblock=0 & coordinator.flush_child_requests."""
    cache = LocalCache(tmp_path / "hb_req.db")
    with pytest.raises(ValueError, match="boolean"):
        cache.enqueue_child_request("more_time", "x", requested_minutes=True)
    with pytest.raises(ValueError, match="0 for unblock"):
        cache.enqueue_child_request("unblock", "x", requested_minutes=15)

    r_mt = cache.enqueue_child_request("more_time", "Học bài")
    r_ub = cache.enqueue_child_request(
        "unblock", "Trang học", target_subject="khanacademy.org"
    )
    rows = cache.list_pending_requests()
    assert rows[0]["id"] == r_mt and rows[0]["requested_minutes"] == 15
    assert rows[1]["id"] == r_ub and rows[1]["requested_minutes"] == 0

    mgr = AgentConfigManager(
        tmp_path / "cfg.json",
        protect_fn=lambda d: d,
        unprotect_fn=lambda d: d,
        env={},
    )

    def _mk_coord(
        c: LocalCache,
        *,
        http_get: Any = None,
        http_post: Any = None,
        enroll_client: Any = None,
    ) -> AgentServiceCoordinator:
        return AgentServiceCoordinator(
            data_dir=tmp_path / "svc",
            config_manager=mgr,
            cache=c,
            http_get=http_get,
            http_post=http_post,
            enroll_client=enroll_client,
            acl_applier=lambda _p: None,
            manage_dns_proxy=False,
            manage_comm=False,
            device_fingerprint="a" * 64,
        )

    assert _mk_coord(cache).flush_child_requests().requests_synced == 0

    mgr.save(
        AgentConfig(
            server_url="http://127.0.0.1:8000",
            device_id="dev_sync",
            access_token="tok_sync",
        )
    )
    empty_cache = LocalCache(tmp_path / "empty.db")
    assert _mk_coord(empty_cache).flush_child_requests().requests_synced == 0

    # 201 OK, 422 drop (+ thông báo NT3), 401 -> refresh -> 201, 500/net stop
    responses = iter([
        _mk_resp(201),
        _mk_resp(
            422,
            {"detail": [{"loc": ["query", "payload"], "type": "missing"}]},
        ),
        _mk_resp(
            422,
            {
                "detail": [
                    {"loc": ["body", "target_subject"], "type": "value_error"}
                ]
            },
        ),
    ])
    coord_422 = _mk_coord(cache, http_post=lambda *_a, **_kw: next(responses))
    res_retry = coord_422.flush_child_requests()
    assert res_retry.requests_synced == 1
    assert res_retry.stopped_on_error
    assert res_retry.requests_dropped == 0
    assert [row["id"] for row in cache.list_pending_requests()] == [r_ub]
    assert not coord_422.pipe_server._notifications

    res_ok = coord_422.flush_child_requests()
    assert res_ok.requests_synced == 0
    assert res_ok.requests_dropped == 1
    assert "422" in res_ok.error
    assert any(
        "chưa hợp lệ" in n.title for n in coord_422.pipe_server._notifications
    )

    # Chống bão popup DNS theo cooldown nhưng vẫn ghi đủ event_queue
    mono_dns = {"now": 100.0}
    dns_coord = AgentServiceCoordinator(
        data_dir=tmp_path / "dns_cd",
        config_manager=mgr,
        cache=LocalCache(tmp_path / "dns_cd.db"),
        acl_applier=lambda _p: None,
        manage_dns_proxy=False,
        manage_comm=False,
        block_notice_cooldown_sec=20.0,
        mono_clock=lambda: mono_dns["now"],
    )
    dns_coord._dns_proxy._record_blocked("tiktok.com", "A", "blacklist")
    dns_coord._dns_proxy._record_blocked("tiktok.com", "A", "blacklist")
    assert dns_coord._collect_dns_blocked_events() == 2
    assert dns_coord.cache.count_pending_events() == 2
    assert len(dns_coord.pipe_server._notifications) == 1
    mono_dns["now"] = 125.0
    dns_coord._dns_proxy._record_blocked("tiktok.com", "A", "blacklist")
    assert dns_coord._collect_dns_blocked_events() == 1
    assert len(dns_coord.pipe_server._notifications) == 2
    dns_coord._block_notice_cooldown_sec = 0.0
    dns_coord._dns_proxy._record_blocked("tiktok.com", "A", "blacklist")
    assert dns_coord._collect_dns_blocked_events() == 1
    assert len(dns_coord.pipe_server._notifications) == 3

    cache.enqueue_child_request("more_time", "Thử 401", requested_minutes=10)
    r401_iter = iter([_mk_resp(401), _mk_resp(201)])
    fake_enroll = type(
        "_Enroll",
        (),
        {
            "refresh_tokens": lambda _s: AgentConfig(
                server_url="http://127.0.0.1:8000",
                device_id="dev_sync",
                access_token="tok_new",
            )
        },
    )()
    res_401 = _mk_coord(
        cache,
        http_post=lambda *_a, **_kw: next(r401_iter),
        enroll_client=fake_enroll,
    ).flush_child_requests()
    assert res_401.requests_synced == 1

    cache.enqueue_child_request("more_time", "Thử 500", requested_minutes=10)
    res_500 = _mk_coord(
        cache, http_post=lambda *_a, **_kw: _mk_resp(500)
    ).flush_child_requests()
    assert res_500.stopped_on_error is True

    res_net = _mk_coord(
        cache,
        http_post=lambda *_a, **_kw: (_ for _ in ()).throw(
            requests.ConnectionError("offline")
        ),
    ).flush_child_requests()
    assert res_net.stopped_on_error is True

    # sync_cloud_health() tự xả hàng đợi yêu cầu khi enrolled
    coord_sync = _mk_coord(
        cache,
        http_get=lambda *_a, **_kw: _mk_resp(
            200,
            {"status": "healthy", "timestamp": "2026-12-18T00:00:00Z"},
        ),
        http_post=lambda *_a, **_kw: _mk_resp(201),
    )
    coord_sync._heartbeat_client = type(
        "_StubHB",
        (),
        {"as_comm_sync_callback": lambda _s: (lambda _c: None)},
    )()
    assert coord_sync.sync_cloud_health() is True
    assert cache.count_pending_requests() == 0


def test_e2e_child_request_ws_response_and_safe_uninstall(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E2E thật với FastAPI app: NT3 /requests + WS response + F4 uninstall."""
    db_file = tmp_path / "e2e_2b.db"
    eng = create_engine(
        f"sqlite:///{db_file}", connect_args={"check_same_thread": False}
    )
    sa_event.listen(eng, "connect", set_sqlite_pragma)
    Base.metadata.create_all(bind=eng)
    sf = sessionmaker(autocommit=False, autoflush=False, bind=eng)

    def _override_db() -> Iterator[Session]:
        with sf() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    login_rate_limiter.clear()
    try:
        with TestClient(app, base_url="https://testserver") as client:
            p_email = "parent_2b@ogk.vn"
            p_pwd = "StrongPassword#2026"
            p2_email = "other_2b@ogk.vn"
            cv_email = "childview_2b@ogk.vn"
            for em in (p_email, p2_email, cv_email):
                xff_ip = f"10.0.0.{uuid.uuid4().int % 200 + 1}"
                assert client.post(
                    "/api/v1/auth/register",
                    json={"email": em, "password": p_pwd, "full_name": em},
                    headers={"X-Forwarded-For": xff_ip},
                ).status_code == 201
            with sf() as db:
                cv_row = db.query(User).filter(User.email == cv_email).first()
                assert cv_row is not None
                cv_row.role = "child-view"
                db.commit()

            p_tok = client.post(
                "/api/v1/auth/login",
                json={"email": p_email, "password": p_pwd},
            ).json()["access_token"]
            client.cookies.clear()
            p_hdrs = {"Authorization": f"Bearer {p_tok}"}
            child_id = int(
                client.post(
                    "/api/v1/policy/children",
                    json={"name": "Be Na", "age": 10},
                    headers=p_hdrs,
                ).json()["id"]
            )
            pin = client.post(
                "/api/v1/enroll/pin",
                json={"child_id": child_id, "device_name": "Na-PC"},
                headers=p_hdrs,
            ).json()["pin_code"]
            fp = "f" * 64
            pair = client.post(
                "/api/v1/enroll/pair",
                json={
                    "pin_code": pin,
                    "device_fingerprint": fp,
                    "hostname": "Na-PC",
                    "os_version": "Windows 11",
                },
            ).json()

            data_dir = tmp_path / "agent_data"
            cfg_mgr = AgentConfigManager(
                data_dir / "config.json",
                protect_fn=lambda d: d,
                unprotect_fn=lambda d: d,
                env={},
            )
            cfg_mgr.save(
                AgentConfig(
                    server_url="https://testserver",
                    device_id=pair["device_id"],
                    access_token=pair["access_token"],
                    refresh_token=pair["refresh_token"],
                    hmac_secret=pair["hmac_secret"],
                )
            )

            # 1) Tray UI -> Pipe -> LocalCache -> Heartbeat -> POST /requests
            def _post_adapter(
                url: str, *, headers: Any = None, json: Any = None, **_kw: Any
            ) -> Any:
                path = url.replace("https://testserver", "")
                return client.post(path, headers=headers, json=json)

            def _get_adapter(
                url: str, *, headers: Any = None, **_kw: Any
            ) -> Any:
                path = url.replace("https://testserver", "")
                return client.get(path, headers=headers)

            def _del_adapter(
                url: str, *, headers: Any = None, **_kw: Any
            ) -> Any:
                path = url.replace("https://testserver", "")
                return client.delete(path, headers=headers)

            cache = LocalCache(data_dir / "agent.db")
            coord = AgentServiceCoordinator(
                data_dir=data_dir,
                config_manager=cfg_mgr,
                cache=cache,
                http_post=_post_adapter,
                acl_applier=lambda _p: None,
                manage_dns_proxy=False,
                manage_comm=True,
                device_fingerprint=fp,
            )
            # Load the paired config before IPC so the first request cannot
            # trigger a live WebSocket connection to the in-process server.
            coord.bootstrap()
            pipe_cli = NamedPipeClient(
                transport=coord.pipe_server.handle_raw_message
            )
            shown: list[DialogContent] = []
            dlg = DialogPresenter(show_message_fn=shown.append)
            tr = TransparencyWindow(pipe_cli, dlg)
            assert tr.submit_more_time(20, "Lam bai tap")["ok"] is True
            t1 = coord._last_req_flush_thread
            assert tr.submit_false_block("khanacademy.org", "Hoc Toan")["ok"]
            t2 = coord._last_req_flush_thread
            assert t1 is not None and t2 is not None
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
            coord._flush_child_requests_once()

            reqs = client.get(
                f"/api/v1/requests?child_id={child_id}", headers=p_hdrs
            ).json()["items"]
            assert len(reqs) == 2
            # Trigger branch lỗi an toàn của _flush_child_requests_once
            monkeypatch.setattr(
                coord,
                "flush_child_requests",
                lambda: (_ for _ in ()).throw(RuntimeError("boom")),
            )
            coord._flush_child_requests_once()
            mt_row = next(r for r in reqs if r["request_type"] == "more_time")
            ub_row = next(r for r in reqs if r["request_type"] == "unblock")
            assert ub_row["requested_minutes"] == 0

            resolved = client.post(
                f"/api/v1/requests/{mt_row['id']}/resolve",
                json={
                    "decision": "approved",
                    "granted_minutes": 25,
                    "parent_response": "Hoc tot nhe",
                },
                headers=p_hdrs,
            ).json()
            assert resolved["granted_minutes"] == 25

            # 2) WS client -> handle_server_event -> Pipe -> Tray popup
            assert isinstance(coord._get_ws_client(), _ServiceWebSocketClient)
            assert not coord._get_ws_client().is_running
            ws_events: list[dict[str, Any]] = []
            ws_cli = _ServiceWebSocketClient(
                cfg_mgr,
                lambda _m: {"status": "EXECUTED"},
                on_server_event=coord.handle_server_event,
            )
            ws_msg = json.dumps(
                {
                    "type": "CHILD_REQUEST_RESPONSE",
                    "request_id": mt_row["id"],
                    "request_type": "more_time",
                    "decision": "approved",
                    "granted_minutes": 25,
                    "parent_response": "Hoc tot nhe",
                }
            )
            asyncio.run(ws_cli.process_raw_message(ws_msg))
            assert asyncio.run(
                ws_cli.process_raw_message(ws_msg.encode("utf-8"))
            ) is None
            assert asyncio.run(ws_cli.process_raw_message(b"{bad")) is None
            assert asyncio.run(
                ws_cli.process_raw_message(json.dumps({"type": "PONG"}))
            ) is None
            for payload in (
                {"type": "IGNORED"},
                {
                    "type": "CHILD_REQUEST_RESPONSE",
                    "request_type": "unblock",
                    "decision": "approved",
                    "target_subject": "khanacademy.org",
                },
                {
                    "type": "CHILD_REQUEST_RESPONSE",
                    "request_type": "more_time",
                    "decision": "rejected",
                },
                {
                    "type": "CHILD_REQUEST_RESPONSE",
                    "request_type": "unblock",
                    "decision": "rejected",
                    "target_subject": "game.com",
                },
            ):
                coord.handle_server_event(payload)

            async def _async_ev(msg: Any) -> None:
                ws_events.append(dict(msg))
                raise RuntimeError("handler error isolated")

            ws_err = _ServiceWebSocketClient(
                cfg_mgr,
                lambda _m: {"status": "EXECUTED"},
                on_server_event=_async_ev,
            )
            assert (
                asyncio.run(
                    ws_err.process_raw_message(
                        json.dumps({"type": "CHILD_REQUEST_RESPONSE"})
                    )
                )
                is None
            )
            assert len(ws_events) == 1

            ctrl = TrayAppController(
                pipe_client=pipe_cli, dialog_presenter=dlg
            )
            assert ctrl.poll_once() is not None
            assert any("25 phút" in item.title for item in shown)

            # 3) Safe uninstall verification against real FastAPI app
            login_rate_limiter.clear()
            assert (
                verify_parent_and_record_uninstall(
                    "", "", data_dir=data_dir, config_manager=cfg_mgr
                ).authorized
                is False
            )
            assert (
                verify_parent_and_record_uninstall(
                    p_email,
                    "WrongPassword#999",
                    data_dir=data_dir,
                    config_manager=cfg_mgr,
                    http_post=_post_adapter,
                    http_delete=_del_adapter,
                ).authorized
                is False
            )
            assert (
                verify_parent_and_record_uninstall(
                    cv_email,
                    p_pwd,
                    data_dir=data_dir,
                    config_manager=cfg_mgr,
                    http_post=_post_adapter,
                    http_delete=_del_adapter,
                ).authorized
                is False
            )
            assert (
                verify_parent_and_record_uninstall(
                    p2_email,
                    p_pwd,
                    data_dir=data_dir,
                    config_manager=cfg_mgr,
                    http_post=_post_adapter,
                    http_delete=_del_adapter,
                ).authorized
                is False
            )
            assert (
                verify_parent_and_record_uninstall(
                    p_email,
                    p_pwd,
                    data_dir=data_dir,
                    config_manager=cfg_mgr,
                    http_post=_post_adapter,
                    http_delete=lambda *_a, **_kw: (_ for _ in ()).throw(
                        requests.ConnectionError("drop")
                    ),
                ).authorized
                is False
            )
            ok_un = verify_parent_and_record_uninstall(
                p_email,
                p_pwd,
                data_dir=data_dir,
                config_manager=cfg_mgr,
                http_post=_post_adapter,
                http_delete=_del_adapter,
            )
            assert ok_un.authorized is True and ok_un.server_unpaired is True
            audit_log = (data_dir / UNINSTALL_AUDIT_FILENAME).read_text(
                encoding="utf-8"
            )
            assert p_pwd not in audit_log and "LEGAL_UNINSTALL" in audit_log
            # Server đã ghi nhận UNPAIR_DEVICE
            server_aud = client.get(
                f"/api/v1/audit?child_id={child_id}&action=UNPAIR_DEVICE",
                headers=p_hdrs,
            ).json()
            assert server_aud["total"] >= 1

            # Thiết bị đã unpair trước trên Dashboard:
            # phụ huynh sở hữu gỡ được nhờ GET /audit; phụ huynh khác bị chặn
            already_res = verify_parent_and_record_uninstall(
                p_email,
                p_pwd,
                data_dir=data_dir,
                config_manager=cfg_mgr,
                http_post=_post_adapter,
                http_delete=_del_adapter,
                http_get=_get_adapter,
            )
            assert (
                already_res.authorized is True
                and already_res.server_unpaired is True
            )
            idor_after = verify_parent_and_record_uninstall(
                p2_email,
                p_pwd,
                data_dir=data_dir,
                config_manager=cfg_mgr,
                http_post=_post_adapter,
                http_delete=_del_adapter,
                http_get=_get_adapter,
            )
            assert idor_after.authorized is False

            # Offline recovery: chặn thiếu/sai mã; cho phép đúng PBKDF2
            assert (
                verify_parent_and_record_uninstall(
                    p_email,
                    p_pwd,
                    data_dir=tmp_path / "empty_un",
                    http_post=lambda *_a, **_kw: (_ for _ in ()).throw(
                        requests.ConnectionError("offline")
                    ),
                ).authorized
                is False
            )
            rec_dir = tmp_path / "rec_un"
            rec_mgr = AgentConfigManager(
                rec_dir / "config.json",
                protect_fn=lambda d: d,
                unprotect_fn=lambda d: d,
                env={},
            )
            rec_mgr.save(
                AgentConfig(
                    server_url="https://testserver",
                    device_id="dev_rec",
                    uninstall_recovery_hash=hash_uninstall_recovery_code(
                        "MySafeCode#99", iterations=1000
                    ),
                )
            )
            assert (
                verify_parent_and_record_uninstall(
                    "fake@ogk.vn",
                    "x",
                    data_dir=rec_dir,
                    config_manager=rec_mgr,
                    recovery_code="WrongCode",
                    http_post=lambda *_a, **_kw: (_ for _ in ()).throw(
                        requests.ConnectionError("offline")
                    ),
                ).authorized
                is False
            )
            rec_ok = verify_parent_and_record_uninstall(
                p_email,
                "x",
                data_dir=rec_dir,
                config_manager=rec_mgr,
                recovery_code="MySafeCode#99",
                http_post=lambda *_a, **_kw: (_ for _ in ()).throw(
                    requests.ConnectionError("offline")
                ),
            )
            assert (
                rec_ok.authorized is True and rec_ok.offline_recovery is True
            )

            # config.json hỏng: đọc HKLM machine_env, chống IDOR theo hostname
            corrupt_dir = tmp_path / "corrupt_un"
            corrupt_dir.mkdir(parents=True, exist_ok=True)
            (corrupt_dir / "config.json").write_text(
                "{broken json", encoding="utf-8"
            )
            # Phụ huynh lạ (IDOR) bị chặn khi mất device_id
            idor_corrupt = verify_parent_and_record_uninstall(
                p2_email,
                p_pwd,
                data_dir=corrupt_dir,
                machine_env={"OGK_SERVER_URL": "https://testserver"},
                hostname="Na-PC",
                http_post=_post_adapter,
                http_delete=_del_adapter,
                http_get=_get_adapter,
            )
            assert idor_corrupt.authorized is False

            # Phụ huynh sở hữu đã unpair trước -> khớp hostname trên /audit
            corrupt_res = verify_parent_and_record_uninstall(
                p_email,
                p_pwd,
                data_dir=corrupt_dir,
                machine_env={"OGK_SERVER_URL": "https://testserver"},
                hostname="Na-PC",
                http_post=_post_adapter,
                http_delete=_del_adapter,
                http_get=_get_adapter,
            )
            assert (
                corrupt_res.authorized is True
                and corrupt_res.config_corrupted is True
            )

            # [2B-3] HKLM chứa OGK_SERVER_SPKI_PIN sai định dạng -> fail-closed
            bad_pin_res = verify_parent_and_record_uninstall(
                p_email,
                p_pwd,
                data_dir=corrupt_dir,
                machine_env={
                    "OGK_SERVER_URL": "https://testserver",
                    "OGK_SERVER_SPKI_PIN": "INVALID_PIN_VALUE",
                },
                hostname="Na-PC",
                http_post=_post_adapter,
                http_delete=_del_adapter,
                http_get=_get_adapter,
            )
            assert (
                bad_pin_res.authorized is False
                and bad_pin_res.config_corrupted is True
                and "OGK_SERVER_SPKI_PIN" in bad_pin_res.reason
            )

            # [2B-3] HKLM chứa OGK_SERVER_URL sai định dạng -> fallback default
            bad_url_res = verify_parent_and_record_uninstall(
                p_email,
                p_pwd,
                data_dir=corrupt_dir,
                machine_env={
                    "OGK_SERVER_URL": "ftp://bad",
                    "OGK_SERVER_SPKI_PIN": "sha256/" + "A" * 43 + "=",
                },
                hostname="Na-PC",
                http_post=_post_adapter,
                http_delete=_del_adapter,
                http_get=_get_adapter,
            )
            assert bad_url_res.config_corrupted is True

            # Route /dashboard/child-view đã có sẵn trên origin/main -> 200 OK
            assert client.get("/dashboard/child-view").status_code == 200

            # Env poison OGK_FAIL_MODE=broken_value KHÔNG làm corrupt config
            env_dir = tmp_path / "env_poison_un"
            env_mgr = AgentConfigManager(
                env_dir / "config.json",
                protect_fn=lambda d: d,
                unprotect_fn=lambda d: d,
                env={"OGK_FAIL_MODE": "broken_value"},
            )
            env_mgr.save(
                AgentConfig(
                    server_url="https://testserver",
                    device_id="dev_poison",
                )
            )
            poison_res = verify_parent_and_record_uninstall(
                p2_email,
                p_pwd,
                data_dir=env_dir,
                config_manager=env_mgr,
                http_post=_post_adapter,
                http_delete=_del_adapter,
                http_get=_get_adapter,
            )
            assert (
                poison_res.authorized is False
                and poison_res.config_corrupted is False
                and poison_res.device_id == "dev_poison"
            )

            # DPAPI token hỏng -> vẫn cứu hộ device_id & server_url trên đĩa
            salvage_dir = tmp_path / "salvage_un"
            salvage_dir.mkdir(parents=True, exist_ok=True)
            (salvage_dir / "config.json").write_text(
                json.dumps(
                    {
                        "server_url": "https://testserver",
                        "device_id": "dev_salvage",
                        "access_token": "aesgcm_dpapi:not-valid!!!",
                    }
                ),
                encoding="utf-8",
            )
            salvage_res = verify_parent_and_record_uninstall(
                p2_email,
                p_pwd,
                data_dir=salvage_dir,
                http_post=_post_adapter,
                http_delete=_del_adapter,
                http_get=_get_adapter,
            )
            assert (
                salvage_res.authorized is False
                and salvage_res.config_corrupted is True
                and salvage_res.device_id == "dev_salvage"
            )

            # _read_machine_env & _verify_corrupted_device_ownership branches
            class _FakeRegKey:
                def __enter__(self) -> Self:
                    return self

                def __exit__(self, *_a: object) -> None:
                    pass

            class _FakeUninstallWinreg:
                HKEY_LOCAL_MACHINE = "HKLM"

                @staticmethod
                def OpenKey(_h: Any, _p: str) -> _FakeRegKey:
                    return _FakeRegKey()

                @staticmethod
                def QueryValueEx(_k: Any, name: str) -> tuple[str, int]:
                    if name == "OGK_SERVER_URL":
                        return ("https://reg.ogk.example", 1)
                    if name == "OGK_CA_BUNDLE":
                        return ("   ", 1)
                    raise FileNotFoundError(name)

            assert uninstall_mod._read_machine_env(
                lambda: _FakeUninstallWinreg
            ) == {"OGK_SERVER_URL": "https://reg.ogk.example"}
            assert (
                uninstall_mod._read_machine_env(
                    lambda: (_ for _ in ()).throw(ImportError("linux"))
                )
                == {}
            )
            with pytest.MonkeyPatch.context() as mp:
                mp.setattr(
                    uninstall_mod.importlib,
                    "import_module",
                    lambda _n: _FakeUninstallWinreg,
                )
                assert uninstall_mod._default_winreg_loader() is (
                    _FakeUninstallWinreg
                )

            # Active device matched by hostname -> DELETE 200 vs DELETE 500
            assert uninstall_mod._verify_corrupted_device_ownership(
                "https://x",
                "tok",
                "my-pc",
                tls_config=TlsPinningConfig(verify_tls=False),
                timeout_sec=1.0,
                http_post=None,
                http_delete=lambda *_a, **_kw: _mk_resp(200),
                http_get=lambda *_a, **_kw: _mk_resp(
                    200,
                    [
                        "bad",
                        {"hostname": "other-pc", "device_id": "d0"},
                        {"hostname": "MY-PC", "device_id": "d_hit"},
                    ],
                ),
            ) == (True, "d_hit", True, False)
            assert uninstall_mod._verify_corrupted_device_ownership(
                "https://x",
                "tok",
                "my-pc",
                tls_config=TlsPinningConfig(verify_tls=False),
                timeout_sec=1.0,
                http_post=None,
                http_delete=lambda *_a, **_kw: _mk_resp(500),
                http_get=lambda *_a, **_kw: _mk_resp(
                    200, [{"hostname": "my-pc", "device_id": "d_hit"}]
                ),
            ) == (False, "d_hit", False, False)
            assert uninstall_mod._verify_corrupted_device_ownership(
                "https://x",
                "tok",
                "my-pc",
                tls_config=TlsPinningConfig(verify_tls=False),
                timeout_sec=1.0,
                http_post=None,
                http_delete=None,
                http_get=lambda url, **_kw: (
                    _mk_resp(200, [])
                    if "/enroll/devices" in url
                    else _mk_resp(
                        200,
                        {
                            "items": [
                                "not-dict",
                                {"action": "OTHER"},
                                {"action": "UNPAIR_DEVICE", "old_value": "{"},
                                {"action": "UNPAIR_DEVICE", "old_value": "[]"},
                                {
                                    "action": "UNPAIR_DEVICE",
                                    "old_value": json.dumps(
                                        {
                                            "hostname": "other",
                                            "device_id": "d1",
                                        }
                                    ),
                                },
                            ]
                        },
                    )
                ),
            ) == (False, None, False, False)
            assert uninstall_mod._verify_corrupted_device_ownership(
                "https://x",
                "tok",
                "my-pc",
                tls_config=TlsPinningConfig(verify_tls=False),
                timeout_sec=1.0,
                http_post=None,
                http_delete=None,
                http_get=lambda *_a, **_kw: (_ for _ in ()).throw(
                    requests.ConnectionError("net down")
                ),
            ) == (False, None, False, False)

            # Kiểm tra các nhánh phụ của _is_device_not_found_403 & audit
            assert uninstall_mod._is_device_not_found_403(_mk_resp(500)) is (
                False
            )
            assert uninstall_mod._is_device_not_found_403(
                type(
                    "_BadJson",
                    (),
                    {
                        "status_code": 403,
                        "json": lambda _s: (_ for _ in ()).throw(
                            ValueError("not json")
                        ),
                    },
                )()
            ) is False
            assert uninstall_mod._verify_already_unpaired_via_audit(
                "https://x",
                "t",
                "d1",
                tls_config=TlsPinningConfig(verify_tls=False),
                timeout_sec=1.0,
                http_get=lambda *_a, **_kw: _mk_resp(500),
            ) is False
            assert uninstall_mod._verify_already_unpaired_via_audit(
                "https://x",
                "t",
                "d1",
                tls_config=TlsPinningConfig(verify_tls=False),
                timeout_sec=1.0,
                http_get=lambda *_a, **_kw: (_ for _ in ()).throw(
                    requests.ConnectionError("drop")
                ),
            ) is False
            assert uninstall_mod._verify_already_unpaired_via_audit(
                "https://x",
                "t",
                "d1",
                tls_config=TlsPinningConfig(verify_tls=False),
                timeout_sec=1.0,
                http_get=lambda *_a, **_kw: _mk_resp(200, {"items": "bad"}),
            ) is False
            assert uninstall_mod._verify_already_unpaired_via_audit(
                "https://x",
                "t",
                "d1",
                tls_config=TlsPinningConfig(verify_tls=False),
                timeout_sec=1.0,
                http_get=lambda *_a, **_kw: _mk_resp(
                    200,
                    {
                        "items": [
                            "not-dict",
                            {"action": "OTHER"},
                            {"action": "UNPAIR_DEVICE", "old_value": "{bad"},
                        ]
                    },
                ),
            ) is False

            # Live HTTPS _send_http path with Local Lab CA
            login_rate_limiter.clear()
            cert_info = generate_local_lab_ca_bundle(tmp_path / "u_certs")
            tls_kwargs = build_uvicorn_tls_kwargs(
                ServerSettings(
                    SSL_CERTFILE=cert_info["fullchain_path"],
                    SSL_KEYFILE=cert_info["server_key_path"],
                    SSL_CA_CERTS=cert_info["ca_cert_path"],
                )
            )
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.bind(("127.0.0.1", 0))
                sock.listen(8)
                port = sock.getsockname()[1]
                srv = uvicorn.Server(
                    uvicorn.Config(
                        app,
                        host="127.0.0.1",
                        port=port,
                        log_level="critical",
                        **tls_kwargs,
                    )
                )
                th = threading.Thread(
                    target=srv.run, kwargs={"sockets": [sock]}, daemon=True
                )
                th.start()
                try:
                    live_mgr = AgentConfigManager(
                        tmp_path / "live_un" / "config.json",
                        protect_fn=lambda d: d,
                        unprotect_fn=lambda d: d,
                        env={},
                    )
                    live_mgr.save(
                        AgentConfig(
                            server_url=f"https://localhost:{port}",
                            device_id=None,
                            ca_bundle_path=cert_info["ca_cert_path"],
                            server_spki_pin=cert_info["ca_spki_pin"],
                        )
                    )
                    live_res = verify_parent_and_record_uninstall(
                        p_email,
                        p_pwd,
                        data_dir=tmp_path / "live_un",
                        config_manager=live_mgr,
                    )
                    assert live_res.authorized is True
                    # Direct GET & DELETE branch in _send_http with pinned sess
                    get_live = uninstall_mod._send_http(
                        "GET",
                        f"https://localhost:{port}/health",
                        tls_config=TlsPinningConfig.for_local_lab_ca(
                            cert_info["ca_cert_path"],
                            pinned_spki_sha256=(cert_info["ca_spki_pin"],),
                        ),
                        timeout_sec=5.0,
                        http_post=None,
                        http_delete=None,
                    )
                    assert get_live.status_code == 200
                    del_live = uninstall_mod._send_http(
                        "DELETE",
                        f"https://localhost:{port}/health",
                        tls_config=TlsPinningConfig.for_local_lab_ca(
                            cert_info["ca_cert_path"],
                            pinned_spki_sha256=(cert_info["ca_spki_pin"],),
                        ),
                        timeout_sec=5.0,
                        http_post=None,
                        http_delete=None,
                    )
                    assert del_live.status_code == 405
                    live_coord = AgentServiceCoordinator(
                        data_dir=tmp_path / "live_un",
                        config_manager=live_mgr,
                        cache=LocalCache(tmp_path / "live_un" / "a.db"),
                        acl_applier=lambda _p: None,
                        manage_dns_proxy=False,
                        manage_comm=False,
                    )
                    live_coord.bootstrap()
                    post_live = live_coord._post_child_request_http(
                        live_mgr.load(),
                        f"https://localhost:{port}/health",
                        {},
                        {},
                    )
                    assert post_live.status_code == 405
                finally:
                    srv.should_exit = True
                    th.join(timeout=5.0)

            # Uninstall CLI & _safe_logout network error tolerance
            monkeypatch.setenv(ENV_MASTER_KEY, os.urandom(32).hex())
            uninstall_mod._safe_logout(
                "https://x",
                "tok",
                tls_config=TlsPinningConfig(verify_tls=False),
                timeout_sec=1.0,
                http_post=lambda *_a, **_kw: (_ for _ in ()).throw(
                    requests.ConnectionError("gone")
                ),
            )
            monkeypatch.setattr(
                "agent.installer.uninstall_auth.getpass.getpass",
                lambda _p: p_pwd,
            )
            monkeypatch.setattr(
                "agent.installer.uninstall_auth."
                "verify_parent_and_record_uninstall",
                lambda *_a, **_kw: type(
                    "_R", (), {"authorized": True, "reason": "ok"}
                )(),
            )
            assert uninstall_mod.main(["--email", p_email]) == 0
            monkeypatch.setattr(
                "agent.installer.uninstall_auth."
                "verify_parent_and_record_uninstall",
                lambda *_a, **_kw: type(
                    "_R", (), {"authorized": False, "reason": "nope"}
                )(),
            )
            assert uninstall_mod.main(["--email", p_email]) == 1
            # Reject removed --server-url flag & forward env recovery code
            with pytest.raises(SystemExit) as exc_info:
                uninstall_mod.main(
                    ["--server-url", "http://127.0.0.1:9999"]
                )
            assert exc_info.value.code == 2
            captured_rec: dict[str, Any] = {}

            def _cap_un(*_a: Any, **kw: Any) -> Any:
                captured_rec["code"] = kw.get("recovery_code")
                return type("_R", (), {"authorized": True, "reason": "ok"})()

            monkeypatch.setattr(
                "agent.installer.uninstall_auth."
                "verify_parent_and_record_uninstall",
                _cap_un,
            )
            monkeypatch.setenv(
                uninstall_mod.ENV_UNINSTALL_RECOVERY_CODE, "My!Secret!99"
            )
            assert uninstall_mod.main(["--email", p_email]) == 0
            assert captured_rec["code"] == "My!Secret!99"

            # Verify install_service.bat & uninstall_service.bat hardened
            inst_dir = (
                Path(__file__).resolve().parent.parent.parent
                / "agent"
                / "installer"
            )
            install_text = (inst_dir / "install_service.bat").read_text(
                encoding="utf-8"
            )
            assert "DisableDelayedExpansion" in install_text
            assert "--spki-pin" in install_text
            assert "--ca-bundle" in install_text
            assert "--recovery-code" in install_text
            assert "USERPROFILE" in install_text
            assert "--install-autostart --scope machine" in install_text
            bat_text = (inst_dir / "uninstall_service.bat").read_text(
                encoding="utf-8"
            )
            assert "%*" not in bat_text
            assert "DisableDelayedExpansion" in bat_text
            assert "--server-url" not in bat_text
            assert "OGK_UNINSTALL_RECOVERY_CODE" in bat_text
            for token in (
                "net session",
                "agent.installer.uninstall_auth",
                "agent.tray_app --remove-autostart",
                "--recovery-code",
                "sc.exe failure",
                "sc.exe failureflag",
                "sc.exe stop",
                "STOPPED",
                "sc.exe delete",
                "setup_dns.ps1",
                "-Mode Rollback",
                "uninstall_audit.log",
                "OGK_TLS_SPKI_PINS",
                "OGK_TLS_PIN_MODE",
                "OGK_VERIFY_TLS",
                "OGK_POLICY_TZ_OFFSET",
            ):
                assert token in bat_text
    finally:
        app.dependency_overrides.pop(get_db, None)
        login_rate_limiter.clear()
        eng.dispose()
