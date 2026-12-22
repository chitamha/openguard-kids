"""Cross-platform unit tests achieving 100% coverage for transparency UI."""

from __future__ import annotations

import sys
import threading
import types
from collections.abc import Callable
from typing import Any

import pytest

from agent.ui.dialogs import DialogPresenter
from agent.ui.transparency import (
    TransparencyWindow,
    _compute_mascot_mood,
    _visual_text_key,
    build_transparency_content,
)


class _FakeFont:
    def __init__(self, **_kw: Any) -> None:
        pass

    def measure(self, text: str) -> int:
        return max(12, len(str(text)) * 7)


class _FakeVar:
    def __init__(self, value: str = "") -> None:
        self._val = value

    def get(self) -> str:
        return self._val

    def set(self, value: str) -> None:
        self._val = str(value)


class _FakeRoot:
    def __init__(self) -> None:
        self.after_jobs: list[tuple[int, int, Callable[[], None]]] = []
        self.cancelled: set[int] = set()
        self._next_id = 1

    def after(self, ms: int, fn: Callable[[], None]) -> int:
        jid = self._next_id
        self._next_id += 1
        self.after_jobs.append((jid, ms, fn))
        return jid

    def after_cancel(self, jid: int) -> None:
        self.cancelled.add(jid)

    def flush_after(self, *, max_ms: int | None = None) -> None:
        jobs = list(self.after_jobs)
        self.after_jobs.clear()
        for jid, ms, fn in jobs:
            if jid in self.cancelled:
                continue
            if max_ms is not None and ms > max_ms:
                self.after_jobs.append((jid, ms, fn))
                continue
            fn()


class _FakeWidget:
    def __init__(
        self,
        parent: Any = None,
        registry: list[_FakeWidget] | None = None,
        **kw: Any,
    ) -> None:
        self.parent = parent
        self.opts: dict[str, Any] = dict(kw)
        self.children: list[_FakeWidget] = []
        self.bindings: dict[str, list[Callable[[Any], Any]]] = {}
        self.items: dict[int, dict[str, Any]] = {}
        self.destroyed = False
        self._next_item = 1
        self._yview = (0.0, 0.5)
        self.bbox_h = 1200
        self.canvas_w = 780
        self.canvas_h = 500
        if parent is not None and hasattr(parent, "children"):
            parent.children.append(self)
        if registry is not None:
            registry.append(self)

    def pack(self, *_a: Any, **_kw: Any) -> None:
        pass

    def pack_propagate(self, *_a: Any) -> None:
        pass

    def grid(self, *_a: Any, **_kw: Any) -> None:
        pass

    def configure(self, **kw: Any) -> None:
        self.opts.update(kw)

    def update_idletasks(self) -> None:
        pass

    def winfo_children(self) -> list[_FakeWidget]:
        return [c for c in self.children if not c.destroyed]

    def winfo_reqheight(self) -> int:
        return 48

    def winfo_width(self) -> int:
        return self.canvas_w

    def winfo_height(self) -> int:
        return self.canvas_h

    def winfo_screenwidth(self) -> int:
        return 1280

    def winfo_screenheight(self) -> int:
        return 800

    def title(self, _t: str) -> None:
        pass

    def geometry(self, _g: str) -> None:
        pass

    def minsize(self, _w: int, _h: int) -> None:
        pass

    def iconphoto(self, *_a: Any) -> None:
        pass

    def protocol(self, _name: str, _fn: Callable[[], None]) -> None:
        pass

    def lift(self) -> None:
        pass

    def focus_force(self) -> None:
        pass

    set = pack

    def bind(self, seq: str, fn: Callable[[Any], Any]) -> None:
        self.bindings.setdefault(seq, []).append(fn)

    def create_image(self, *_a: Any, **kw: Any) -> int:
        iid = self._next_item
        self._next_item += 1
        self.items[iid] = {"kind": "image", **kw}
        return iid

    def create_text(self, *_a: Any, **kw: Any) -> int:
        iid = self._next_item
        self._next_item += 1
        self.items[iid] = {"kind": "text", **kw}
        return iid

    def create_oval(self, *_a: Any, **kw: Any) -> int:
        iid = self._next_item
        self._next_item += 1
        self.items[iid] = {"kind": "oval", **kw}
        return iid

    def create_line(self, *_a: Any, **kw: Any) -> int:
        iid = self._next_item
        self._next_item += 1
        self.items[iid] = {"kind": "line", **kw}
        return iid

    def create_window(self, *_a: Any, **kw: Any) -> int:
        iid = self._next_item
        self._next_item += 1
        self.items[iid] = {"kind": "window", **kw}
        return iid

    def itemconfigure(self, iid: int, **kw: Any) -> None:
        if iid in self.items:
            self.items[iid].update(kw)

    def delete(self, iid: int) -> None:
        self.items.pop(iid, None)

    def bbox(self, *_a: Any) -> tuple[int, int, int, int] | None:
        if self.bbox_h <= 0:
            return None
        return (0, 0, self.canvas_w, self.bbox_h)

    def yview(self) -> tuple[float, float]:
        return self._yview

    def yview_scroll(self, delta: int, _unit: str) -> None:
        y = max(0.0, min(1.0, self._yview[0] + delta * 0.01))
        self._yview = (y, min(1.0, y + 0.5))

    def yview_moveto(self, frac: float) -> None:
        self._yview = (frac, min(1.0, frac + 0.5))

    def destroy(self) -> None:
        self.destroyed = True
        if self.parent is not None and hasattr(self.parent, "children"):
            self.parent.children = [
                c for c in self.parent.children if c is not self
            ]


def _make_fake_tk(
    widgets: list[_FakeWidget],
    entries: list[_FakeWidget],
) -> Any:
    def _mk(parent: Any = None, **kw: Any) -> _FakeWidget:
        return _FakeWidget(parent, widgets, **kw)

    def _mk_entry(parent: Any = None, **kw: Any) -> _FakeWidget:
        w = _FakeWidget(parent, widgets, **kw)
        entries.append(w)
        return w

    return types.SimpleNamespace(
        Toplevel=_mk,
        Frame=_mk,
        Label=_mk,
        Canvas=_mk,
        Entry=_mk_entry,
        Button=_mk,
        Scrollbar=_mk,
        StringVar=_FakeVar,
        PhotoImage=object,
    )


class _InlineDispatcher:
    def __init__(self, tk_mod: Any, root: _FakeRoot) -> None:
        self._tk_mod = tk_mod
        self._root = root

    def submit(
        self, fn: Callable[..., Any], *, wait: bool = False
    ) -> None:
        assert isinstance(wait, bool)
        fn(self._tk_mod, None, None, self._root)


def _find_canvas_with_text(
    widgets: list[_FakeWidget], text: str
) -> _FakeWidget:
    return next(
        w
        for w in reversed(widgets)
        if not w.destroyed
        and any(
            it.get("kind") == "text" and it.get("text") == text
            for it in w.items.values()
        )
    )


def _click_canvas(
    widgets: list[_FakeWidget], text: str, *, hover: bool = False
) -> None:
    cv = _find_canvas_with_text(widgets, text)
    if hover:
        for fn in cv.bindings.get("<Enter>", ()):
            fn(types.SimpleNamespace())
        for fn in cv.bindings.get("<Leave>", ()):
            fn(types.SimpleNamespace())
    for fn in cv.bindings.get("<Button-1>", ()):
        fn(types.SimpleNamespace())


def _wait_for_fetch(
    _win: TransparencyWindow,
    root: _FakeRoot,
    gate: threading.Event | None = None,
) -> None:
    fetch_threads = [
        thd
        for thd in list(threading.enumerate())
        if thd.name == "OGK-TransparencyFetch"
    ]
    if gate is not None:
        gate.set()
    for thd in fetch_threads:
        thd.join(timeout=2.0)
    root.flush_after(max_ms=0)


def test_helpers_and_simple_tk_requests_audit() -> None:
    # _compute_mascot_mood rest branch & _visual_text_key with limit/budgets.
    assert (
        _compute_mascot_mood(
            break_active=False,
            manual_locked=True,
            is_curfew=False,
            eff_sec=600.0,
            used_sec=100.0,
        )
        == "rest"
    )
    tc = build_transparency_content(
        {
            "effective_limit_seconds": 3600,
            "active_seconds": 1800,
            "app_group_budgets": [{"group_name": "g", "used_seconds": 120}],
        }
    )
    assert _visual_text_key(tc)[2] == 50

    # _render_simple_tk requests & audit loops.
    widgets: list[_FakeWidget] = []
    root = _FakeRoot()
    simple_tk = types.SimpleNamespace(
        Toplevel=lambda p=None, **kw: _FakeWidget(p, widgets, **kw),
        Frame=lambda p=None, **kw: _FakeWidget(p, widgets, **kw),
        Label=lambda p=None, **kw: _FakeWidget(p, widgets, **kw),
        Button=lambda p=None, **kw: _FakeWidget(p, widgets, **kw),
    )

    class _PipeSimple:
        pass

    dlg = DialogPresenter(
        show_message_fn=lambda _c: None,
        prompt_more_time_fn=lambda: None,
        prompt_false_block_fn=lambda: None,
    )
    disp = _InlineDispatcher(simple_tk, root)
    win = TransparencyWindow(
        _PipeSimple(),  # type: ignore[arg-type]
        dlg,
        ui_dispatcher=disp,  # type: ignore[arg-type]
    )
    win._requests_cache = [{"reason": "Need 10m", "request_type": "more_time"}]
    win._audit_cache = [{"action": "LOCK_NOW", "timestamp": ""}]
    win.open(initial_tab="requests", wait=True)
    win._active_win = None
    win.open(initial_tab="audit", wait=True)
    win.close()


def test_styled_tk_full_flows(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_tkfont = types.SimpleNamespace(Font=_FakeFont)
    monkeypatch.setitem(sys.modules, "tkinter.font", fake_tkfont)
    fake_imagetk = types.SimpleNamespace(PhotoImage=lambda img: img)
    monkeypatch.setitem(sys.modules, "PIL.ImageTk", fake_imagetk)

    widgets: list[_FakeWidget] = []
    entries: list[_FakeWidget] = []
    root = _FakeRoot()
    tk_mod = _make_fake_tk(widgets, entries)
    disp = _InlineDispatcher(tk_mod, root)

    status: dict[str, Any] = {
        "server_online": True,
        "policy_version": 3,
        "parent_break_active": True,
        "parent_break_until": "2099-01-01T00:00:00Z",
        "safesearch_enforced": False,
        "effective_limit_seconds": 3600,
        "remaining_seconds": 3000,
        "active_seconds": 600,
        "bonus_seconds": 120,
        "pending_requests": 2,
        "app_group_budgets": [
            {
                "group_name": "study",
                "label": "Học tập",
                "daily_limit_minutes": None,
                "used_seconds": 300,
            },
            {
                "group_name": "game",
                "label": "Trò chơi",
                "daily_limit_minutes": 10,
                "used_seconds": 590,
            },
        ],
        "tasks": [
            {
                "id": 1,
                "title": "Toán",
                "description": "Trang 10",
                "reward_minutes": 15,
                "status": "assigned",
            },
            {
                "id": 2,
                "title": "Văn",
                "reward_minutes": 10,
                "status": "completed_pending",
            },
            {
                "id": 3,
                "title": "Anh",
                "reward_minutes": 20,
                "status": "approved",
            },
        ],
    }

    fetch_mode = {"mode": "empty"}
    submit_mode = {"mode": "ok"}
    completed_tasks: list[int] = []
    web_opened: list[bool] = []
    fetch_entered = threading.Event()
    fetch_gate = threading.Event()

    class _FakePipe:
        def get_transparency_data(
            self, *, refresh: bool = False
        ) -> dict[str, Any]:
            assert isinstance(refresh, bool)
            if not fetch_entered.is_set():
                fetch_entered.set()
                fetch_gate.wait(timeout=2.0)
            if fetch_mode["mode"] == "error":
                raise OSError("offline")
            if fetch_mode["mode"] == "empty":
                return {
                    "ok": True,
                    "requests": [],
                    "audit_logs": [],
                    "source": "live",
                }
            return {
                "ok": True,
                "source": "live",
                "requests": [
                    {
                        "id": 1,
                        "request_type": "more_time",
                        "requested_minutes": 15,
                        "reason": "Homework",
                        "status": "pending",
                        "synced": True,
                        "created_at": "2026-12-22T05:00:00Z",
                    },
                    {
                        "id": 2,
                        "request_type": "unblock",
                        "target_subject": "khan.org",
                        "reason": "Study",
                        "status": "pending",
                        "synced": False,
                        "created_at": "2026-12-22T05:01:00Z",
                    },
                    {
                        "id": 3,
                        "request_type": "more_time",
                        "requested_minutes": 10,
                        "granted_minutes": 10,
                        "reason": "Read",
                        "status": "approved",
                        "parent_response": "OK!",
                        "created_at": "2026-12-21T05:00:00Z",
                    },
                    {
                        "id": 4,
                        "request_type": "unblock",
                        "target_subject": "game.test",
                        "reason": "Play",
                        "status": "rejected",
                        "parent_response": "Later",
                        "created_at": "2026-12-21T04:00:00Z",
                    },
                ],
                "audit_logs": [
                    {
                        "id": 1,
                        "action": "UPDATE_POLICY",
                        "timestamp": "2026-12-22T05:00:00Z",
                    },
                    {
                        "id": 2,
                        "action": "LOCK_NOW",
                        "timestamp": "2026-12-21T05:00:00Z",
                    },
                ],
            }

        def request_more_time(
            self, *, requested_minutes: int, reason: str
        ) -> dict[str, Any]:
            assert requested_minutes > 0 and reason
            if submit_mode["mode"] == "raise":
                raise OSError("pipe down")
            if submit_mode["mode"] == "fail":
                return {"ok": False, "error": "Denied"}
            return {"ok": True}

        def report_false_block(
            self, *, target_subject: str, reason: str
        ) -> dict[str, Any]:
            assert target_subject and reason
            if submit_mode["mode"] == "fail":
                return {"ok": False, "error": "Denied"}
            return {"ok": True}

        def complete_task(self, task_id: int) -> dict[str, Any]:
            completed_tasks.append(task_id)
            return {"ok": True}

    dlg = DialogPresenter(
        show_message_fn=lambda _c: None,
        prompt_more_time_fn=lambda: None,
        prompt_false_block_fn=lambda: None,
    )
    win = TransparencyWindow(
        _FakePipe(),  # type: ignore[arg-type]
        dlg,
        status_provider=lambda: dict(status),
        ui_dispatcher=disp,  # type: ignore[arg-type]
        on_open_child_dashboard=lambda: web_opened.append(True),
    )

    # Open styled window & exercise already-open branch.
    win.open(wait=True)
    win.open(wait=True)
    assert fetch_entered.wait(timeout=2.0)
    _wait_for_fetch(win, root, fetch_gate)

    # Already-loading skip branch in _fetch_transparency_data_async.
    win._data_loading = True
    win._fetch_transparency_data_async(
        root, win._active_win, lambda: None, refresh=True
    )
    win._data_loading = False

    # Exercise topbar Refresh, sidebar web button, task Done button.
    _click_canvas(widgets, "Làm mới", hover=True)
    _wait_for_fetch(win, root)
    _click_canvas(widgets, "Mở trang Web")
    assert web_opened == [True]
    _click_canvas(widgets, "Đã hoàn thành")
    assert completed_tasks == [1]

    # Trigger re-entrant render & resize guards while rendering[0] is True.
    main_cv = next(
        w for w in widgets if "<Configure>" in w.bindings and not w.destroyed
    )
    cfg_fn = main_cv.bindings["<Configure>"][0]
    guard_once = {"done": False}
    real_update = _FakeWidget.update_idletasks

    def _reentrant_update(self_w: _FakeWidget) -> None:
        real_update(self_w)
        if not guard_once["done"] and self_w.opts.get("bg") == "#F8F9FD":
            guard_once["done"] = True
            cfg_fn(types.SimpleNamespace(width=900))
            _click_canvas(widgets, "Làm mới")

    monkeypatch.setattr(_FakeWidget, "update_idletasks", _reentrant_update)
    _click_canvas(widgets, "Làm mới")
    monkeypatch.setattr(_FakeWidget, "update_idletasks", real_update)

    # MouseWheel & PageUp/PageDown bindings on toplevel window.
    top = win._active_win
    wheel_fn = top.bindings["<MouseWheel>"][0]
    wheel_fn(types.SimpleNamespace(delta=0))
    main_cv.bbox_h = 0
    wheel_fn(types.SimpleNamespace(delta=-120))
    main_cv.bbox_h = 100
    wheel_fn(types.SimpleNamespace(delta=-120))
    main_cv.bbox_h = 1400
    wheel_fn(types.SimpleNamespace(delta=-120))
    wheel_fn(types.SimpleNamespace(delta=120))
    top.bindings["<Prior>"][0](types.SimpleNamespace())
    top.bindings["<Next>"][0](types.SimpleNamespace())

    # Resize debounce (<18 skip, >=18 cancel + apply).
    cfg_fn(types.SimpleNamespace(width=main_cv.canvas_w + 5))
    cfg_fn(types.SimpleNamespace(width=560))
    cfg_fn(types.SimpleNamespace(width=520))
    main_cv.canvas_w = 520  # forces 2-column KPI grid & wraps NT6 chips
    root.flush_after(max_ms=200)

    # _poll_live: text updates across <75%, 75%, 95%, 0%, and chrome states.
    for used_s, g_used in [(1200, 120), (2800, 0), (3500, 600), (0, 60)]:
        status["active_seconds"] = used_s
        status["remaining_seconds"] = max(0, 3600 - used_s)
        status["app_group_budgets"][1]["used_seconds"] = g_used
        root.flush_after(max_ms=2000)

    # Also cover content_width_px cw <= 100 fallback.
    main_cv.canvas_w = 50
    cfg_fn(types.SimpleNamespace(width=50))
    root.flush_after(max_ms=200)

    # Force >300 cached photos to trigger photo_cache.clear().
    for w_val in range(560, 1080, 22):
        main_cv.canvas_w = w_val
        cfg_fn(types.SimpleNamespace(width=w_val))
        root.flush_after(max_ms=200)

    # Structural transitions for _compute_rem_heading branches.
    status.update(
        {
            "parent_break_active": False,
            "manual_locked": True,
            "tasks": [],
            "pending_requests": 0,
        }
    )
    root.flush_after(max_ms=2000)
    status.update({"manual_locked": False, "is_curfew_now": True})
    root.flush_after(max_ms=2000)
    status.update(
        {
            "is_curfew_now": False,
            "active_seconds": 4000,
            "remaining_seconds": 0,
        }
    )
    root.flush_after(max_ms=2000)
    status.update(
        {"active_seconds": 3000, "remaining_seconds": 600}
    )  # < 15 min
    root.flush_after(max_ms=2000)
    status.update(
        {
            "effective_limit_seconds": None,
            "remaining_seconds": None,
            "active_seconds": 100,
        }
    )
    root.flush_after(max_ms=2000)

    # Click hero CTA to exercise switch_tab(..., req_mode="more_time").
    _click_canvas(widgets, "Nhắn cho ba mẹ")
    _wait_for_fetch(win, root)
    _click_canvas(widgets, "+30 phút")
    _click_canvas(widgets, "Làm nốt bài tập ạ")
    submit_mode["mode"] = "ok"
    _click_canvas(widgets, "Gửi lời nhắn cho ba mẹ")
    _wait_for_fetch(win, root)
    submit_mode["mode"] = "fail"
    entries[-1].opts["textvariable"].set("Xin them gio")
    _click_canvas(widgets, "Gửi lời nhắn cho ba mẹ")
    submit_mode["mode"] = "raise"
    entries[-1].opts["textvariable"].set("Xin them gio")
    _click_canvas(widgets, "Gửi lời nhắn cho ba mẹ")

    # Toggle to Báo chặn nhầm & submit (ok & fail).
    _click_canvas(widgets, "Báo chặn nhầm")
    entries[-2].opts["textvariable"].set("khanacademy.org")
    _click_canvas(widgets, "Trang bài học ạ")
    submit_mode["mode"] = "fail"
    _click_canvas(widgets, "Gửi lời nhắn cho ba mẹ")
    entries[-2].opts["textvariable"].set("khanacademy.org")
    entries[-1].opts["textvariable"].set("Study")
    submit_mode["mode"] = "ok"
    _click_canvas(widgets, "Gửi lời nhắn cho ba mẹ")
    _wait_for_fetch(win, root)

    # Populate requests & audit caches (live + filter chips).
    fetch_mode["mode"] = "rich"
    _click_canvas(widgets, "Làm mới")
    _wait_for_fetch(win, root)
    for flt in ("Chờ duyệt", "Đã duyệt", "Từ chối", "Tất cả"):
        _click_canvas(widgets, flt)

    # Switch to Audit tab (empty live, cached empty, then rich timeline).
    _click_canvas(widgets, "Nhật ký", hover=True)
    _wait_for_fetch(win, root)
    for grp in ("Quy tắc & giờ", "Yêu cầu", "Nhiệm vụ", "Bảo vệ", "Tất cả"):
        _click_canvas(widgets, grp)
    win._data_source = "cache"
    _click_canvas(widgets, "Tất cả")
    win._audit_cache = []
    _click_canvas(widgets, "Tất cả")
    fetch_mode["mode"] = "error"
    _click_canvas(widgets, "Làm mới")
    _wait_for_fetch(win, root)

    # Switch to child_view without web button & trigger _poll_live after close.
    win._on_open_child_dashboard = None
    _click_canvas(widgets, "Góc của bé")
    top.bindings["<Escape>"][0](types.SimpleNamespace())
    assert win._active_win is None
    root.flush_after(max_ms=2000)

    # Open directly on Requests tab so _on_initial_fetch_done takes tab branch.
    win.open(initial_tab="requests", wait=True)
    _wait_for_fetch(win, root)
    assert win._active_win is not None
    win._active_win.destroy()
    win._active_win = None

    # Clean up any leftover background fetch threads.
    threading.Event().wait(0.05)
    win.close()
