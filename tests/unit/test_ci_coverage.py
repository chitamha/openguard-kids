"""Targeted cross-platform unit tests covering remaining CI coverage gaps."""

from __future__ import annotations

import base64
import datetime as dt
import json
import secrets
import threading
import time
import types
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import requests
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy import event as sa_event
from sqlalchemy.orm import Session, sessionmaker

from agent.comm.heartbeat import build_policy_signing_payload
from agent.core.config import AgentConfig, AgentConfigManager
from agent.core.group_budget import AppGroupBudgetTracker
from agent.core.time_tracker import TimeTracker
from agent.enforcers.app_blocker import AppBlocker
from agent.installer.uninstall_auth import verify_parent_and_record_uninstall
from agent.ipc.pipe_server import MAX_IPC_MESSAGE_BYTES, NamedPipeServer
from agent.network.http_proxy import LocalHTTPProxy
from agent.service import (
    STATE_KEY_CACHED_AUDIT,
    STATE_KEY_CACHED_REQUESTS,
    STATE_KEY_GROUP_USAGE,
    STATE_KEY_PARENT_BREAK_UNTIL,
    STATE_KEY_PENDING_TASK_COMPLETIONS,
    AgentServiceCoordinator,
    _parse_iso_to_epoch,
)
from agent.storage.local_cache import LocalCache
from agent.tray_app import TrayAppController
from agent.ui import theme as th
from agent.ui.dialogs import DialogPresenter
from server.app.api.v1.auth import login_rate_limiter
from server.app.api.v1.enroll import enrollment_pin_store
from server.app.api.v1.policy import (
    _parse_app_group_budgets,
    _parse_url_filter_rules,
)
from server.app.api.v1.tasks import RewardTaskCreateRequest
from server.app.api.v1.ws import _validate_ws_command_params, manager
from server.app.core.bonus_time import (
    get_active_parent_break_until,
    get_bonus_minutes_for_date,
    record_bonus_grant,
    to_naive_utc,
)
from server.app.schemas.auth import (
    USER_ROLE_ADMIN,
    USER_ROLE_CHILD_VIEW,
)
from server.app.core.security import (
    hash_password,
)
from server.app.core.totp import (
    compute_totp_code,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_totp_secret,
    verify_totp_code,
)
from server.app.db.base import Base
from server.app.db.session import get_db, set_sqlite_pragma
from server.app.main import app
from server.app.models.child import Child
from server.app.models.pending_command import enqueue
from server.app.models.user import User
from server.app.schemas.policy import (
    AppGroupBudgetItem,
    UrlFilterRuleItem,
    build_policy_signing_payload as build_server_signing_payload,
)


def _xor_protect(data: bytes) -> bytes:
    return bytes(b ^ 0x5A for b in data)


def _fake_resp(status: int, data: Any = None) -> Any:
    return types.SimpleNamespace(
        status_code=status,
        json=lambda: data if data is not None else {},
    )


@pytest.fixture
def isolated_server(
    tmp_path: Path,
) -> Iterator[tuple[TestClient, sessionmaker[Session]]]:
    """Isolated SQLite DB for server API/WS coverage tests."""
    db_file = tmp_path / "ci_srv.db"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
    )
    sa_event.listen(engine, "connect", set_sqlite_pragma)
    Base.metadata.create_all(bind=engine)
    session_local = sessionmaker(
        autocommit=False, autoflush=False, bind=engine
    )

    def _override_db() -> Iterator[Session]:
        with session_local() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    login_rate_limiter.clear()
    enrollment_pin_store.clear()
    manager.active_agents.clear()
    manager.dashboards_by_parent.clear()
    manager.dashboard_meta.clear()
    manager.agent_meta.clear()
    try:
        with TestClient(app, base_url="https://testserver") as client:
            yield client, session_local
    finally:
        manager.active_agents.clear()
        manager.dashboards_by_parent.clear()
        manager.dashboard_meta.clear()
        manager.agent_meta.clear()
        login_rate_limiter.clear()
        enrollment_pin_store.clear()
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()


def _reg_login(
    client: TestClient, email: str, password: str = "StrongPass!2026"
) -> tuple[dict[str, str], dict[str, Any]]:
    r1 = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password, "full_name": "Parent CI"},
    )
    assert r1.status_code == 201, r1.text
    r2 = client.post(
        "/api/v1/auth/login", json={"email": email, "password": password}
    )
    assert r2.status_code == 200, r2.text
    data = r2.json()
    return {"Authorization": f"Bearer {data['access_token']}"}, data["user"]


def _new_child(
    client: TestClient, headers: dict[str, str], name: str = "Be An"
) -> dict[str, Any]:
    res = client.post(
        "/api/v1/policy/children",
        headers=headers,
        json={"name": name, "age": 10},
    )
    assert res.status_code == 201, res.text
    return res.json()


def _pair_dev(
    client: TestClient, headers: dict[str, str], child_id: int
) -> tuple[dict[str, Any], str]:
    pin_res = client.post(
        "/api/v1/enroll/pin",
        headers=headers,
        json={"child_id": child_id, "device_name": "CI PC"},
    )
    assert pin_res.status_code == 200, pin_res.text
    fp = secrets.token_hex(32)
    pair = client.post(
        "/api/v1/enroll/pair",
        json={
            "pin_code": pin_res.json()["pin_code"],
            "device_fingerprint": fp,
            "hostname": "CI-PC",
            "os_version": "Windows 11",
        },
    )
    assert pair.status_code == 200, pair.text
    return pair.json(), fp


# ---------------------------------------------------------------------------
# Small Agent module coverage gaps
# ---------------------------------------------------------------------------
def test_agent_small_module_gaps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # heartbeat.py: url_filter_rules canonical signing payload.
    signed = build_policy_signing_payload(
        {
            "child_id": 1,
            "policy_version": 1,
            "daily_limit_minutes": 60,
            "weekend_limit_minutes": 90,
            "schedule_matrix": "1" * 336,
            "safesearch_enforced": True,
            "url_filter_rules": [
                {"host": "YouTube.COM.", "path_prefix": "/shorts"},
                "ignored",
            ],
        }
    )
    assert signed["url_filter_rules"] == [
        {"host": "youtube.com", "path_prefix": "/shorts"}
    ]

    # group_budget.py: invalid rows, pause, restore_usage edge cases.
    gb = AppGroupBudgetTracker()
    gb.configure(
        [
            "not-a-mapping",  # type: ignore[list-item]
            {"group_name": "   "},
            {
                "group_name": "games",
                "daily_limit_minutes": 5,
                "apps": ["game.exe"],
            },
        ]
    )
    gb.restore_usage({"games": "bad", "other": 10})
    gb.restore_usage({"games": 400.0})
    assert gb.get_blocked_apps() == {"game.exe"}
    gb.set_paused(True)
    assert gb.is_paused is True
    assert gb.get_blocked_apps() == set()
    assert gb.get_exceeded_reasons() == {}

    # time_tracker.py: set_bonus_seconds & paused tick().
    tt = TimeTracker(idle_provider=lambda: 0.0, daily_limit_sec=60.0)
    with pytest.raises(ValueError):
        tt.set_bonus_seconds(-1.0)
    tt.set_bonus_seconds(300.0)
    assert tt.bonus_seconds == 300.0
    tt.set_paused(True)
    assert tt.is_paused is True
    snap = tt.tick()
    assert snap.is_idle is True
    assert snap.is_limit_exceeded is False

    # app_blocker.py: lazy-hash fast path in blocklist mode (no hashes/pairs).
    bad_exe = tmp_path / "bad.exe"
    bad_exe.write_bytes(b"MZ-fake")
    good_exe = tmp_path / "good.exe"
    good_exe.write_bytes(b"MZ-good")
    missing_exe = tmp_path / "missing.exe"

    class _FakeProc:
        def __init__(self, pid: int, name: str, exe: str) -> None:
            self.info = {"pid": pid, "name": name, "exe": exe}
            self.terminated = False

        def kill(self) -> None:
            self.terminated = True

    procs = [
        _FakeProc(99990, "good.exe", str(good_exe)),
        _FakeProc(99991, "bad.exe", str(missing_exe)),
        _FakeProc(99992, "bad.exe", str(bad_exe)),
    ]
    monkeypatch.setattr(
        "agent.enforcers.app_blocker.psutil.process_iter",
        lambda _attrs: procs,
    )
    blocker = AppBlocker(mode="blocklist")
    blocker.configure_policy(
        mode="blocklist",
        app_rules=[{"name": "bad.exe", "mode": "block"}],
    )
    violations = blocker.scan_once()
    assert [v.pid for v in violations] == [99992]
    assert procs[2].terminated is True

    # uninstall_auth.py: totp_code forwarded in login body.
    cfg_mgr = AgentConfigManager(
        tmp_path / "u_cfg.json",
        protect_fn=_xor_protect,
        unprotect_fn=_xor_protect,
        env={},
    )
    cfg_mgr.save(
        AgentConfig(
            server_url="https://api.example.com",
            device_id="dev-1",
            child_id=1,
            access_token="tok",
            refresh_token="ref",
            hmac_secret="sec",
        )
    )
    captured_bodies: list[dict[str, Any]] = []

    def _fake_post(
        url: str, *, json: dict[str, Any] | None = None, **_kw: Any
    ) -> Any:
        captured_bodies.append(dict(json or {}))
        return _fake_resp(401, {"detail": "bad"})

    res = verify_parent_and_record_uninstall(
        "p@example.com",
        "pw",
        data_dir=tmp_path,
        config_manager=cfg_mgr,
        totp_code=" 123456 ",
        http_post=_fake_post,
    )
    assert res.authorized is False
    assert captured_bodies[0]["totp_code"] == "123456"

    # local_cache.py: list_recent_requests(limit <= 0).
    cache = LocalCache(tmp_path / "ci.db")
    with pytest.raises(ValueError):
        cache.list_recent_requests(limit=0)

    # pipe_server.py: transparency provider trimming + invalid task_id checks.
    huge_text = "x" * 10000
    pipe = NamedPipeServer(
        cache=cache,
        transparency_data_provider=lambda _refresh: {
            "requests": [
                {"id": i, "reason": huge_text} for i in range(25)
            ],
            "audit_logs": [
                {"id": i, "action": "UPDATE_POLICY", "new_value": huge_text}
                for i in range(30)
            ],
            "source": "live",
        },
    )
    td = pipe.handle_request(
        {"action": "GET_TRANSPARENCY_DATA", "refresh": True}
    )
    assert td["ok"] is True
    assert td["source"] == "live"
    assert len(json.dumps(td, ensure_ascii=False).encode("utf-8")) <= (
        MAX_IPC_MESSAGE_BYTES - 1024
    )
    assert pipe.handle_request({"action": "COMPLETE_TASK", "task_id": True})[
        "ok"
    ] is False
    assert pipe.handle_request({"action": "COMPLETE_TASK", "task_id": "bad"})[
        "ok"
    ] is False
    assert pipe.handle_request({"action": "COMPLETE_TASK", "task_id": 0})[
        "ok"
    ] is False


def test_tray_dialogs_and_theme_gaps() -> None:
    # tray_app.py: task_assigned notification invokes _on_task_done.
    completed_ids: list[int] = []
    done_ev = threading.Event()
    captured_cb: list[Any] = []

    class _FakePipeCli:
        def complete_task(self, tid: int) -> dict[str, Any]:
            completed_ids.append(tid)
            done_ev.set()
            return {"ok": True}

    class _FakeTray:
        def notify(self, _t: str, _m: str) -> bool:
            return True

    class _FakeDialogs:
        def show_task_prompt(
            self, _meta: Any, on_complete: Any
        ) -> bool:
            captured_cb.append(on_complete)
            return True

    ctrl = TrayAppController(
        pipe_client=_FakePipeCli(),  # type: ignore[arg-type]
        tray_icon=_FakeTray(),  # type: ignore[arg-type]
        dialog_presenter=_FakeDialogs(),  # type: ignore[arg-type]
    )
    ctrl._handle_notification(
        {
            "kind": "task_assigned",
            "title": "New Task",
            "message": "Read book",
            "metadata": {"id": 9, "title": "Read book"},
        }
    )
    assert len(captured_cb) == 1
    captured_cb[0](9)
    assert done_ev.wait(timeout=2.0)
    assert completed_ids == [9]

    # dialogs.py: custom show_task_prompt_fn, default Tk done click, fallback.
    seen_custom: list[int] = []
    custom_dlg = DialogPresenter(
        show_task_prompt_fn=lambda task, cb: cb(int(task["id"]))
    )
    assert custom_dlg.show_task_prompt({"id": 5}, seen_custom.append) is True
    assert seen_custom == [5]
    custom_dlg.close()

    btns: list[Any] = []

    class _W:
        def __init__(self, *_a: Any, **kw: Any) -> None:
            self.command = kw.get("command")
            if self.command is not None:
                btns.append(self)

        def pack(self, *_a: Any, **_kw: Any) -> None:
            pass

        title = attributes = configure = lift = destroy = pack

    fake_tk = types.SimpleNamespace(
        Toplevel=_W, Label=_W, Frame=_W, Button=_W
    )

    class _InlineDisp:
        def submit(self, fn: Any, *, wait: bool = False) -> None:
            assert wait is True
            fn(fake_tk, None, None, object())

    clicked: list[int] = []
    tk_dlg = DialogPresenter(
        ui_dispatcher=_InlineDisp()  # type: ignore[arg-type]
    )
    assert tk_dlg.show_task_prompt(
        {"id": 12, "title": "Math", "description": "p.10"},
        clicked.append,
        wait=True,
    )
    btns[0].command()
    assert clicked == [12]

    class _FailDisp:
        def submit(self, _fn: Any, *, wait: bool = False) -> None:
            raise RuntimeError(f"no display {wait}")

    fail_dlg = DialogPresenter(
        ui_dispatcher=_FailDisp()  # type: ignore[arg-type]
    )
    assert fail_dlg.show_task_prompt({"id": 1}, lambda _i: None) is False

    # theme.py: hex 3-char, bordered gradient, mascot moods, JSON/ISO/audit.
    assert th.hex_to_rgb("#abc") == (0xAA, 0xBB, 0xCC)
    grad = th.make_gradient_rect(
        40, 20, 6, "#FFFFFF", "#EAE6F8", border="#8066D5", border_width=2
    )
    assert grad.size == (40, 20)
    for mood in ("happy", "soon", "rest", "hello", "sent"):
        assert th.make_may_mascot(mood, 90, 74).size == (90, 74)
    assert th.safe_parse_json({"k": 1}) == {"k": 1}
    assert th.safe_parse_json(None) is None
    assert th.safe_parse_json("{bad") is None
    assert th.safe_parse_json("[1,2]") is None
    assert th.format_iso_policy_time("") == ("Khác", "", "Vừa xong")
    assert th.format_iso_policy_time("2026-12-22T05:00:00Z")[1] == "12:00"
    assert th.format_iso_policy_time("2026-12-22T05:00:00")[1] == "12:00"
    assert th.format_iso_policy_time("bad-date")[0] == "Gần đây"

    audit_cases = [
        {
            "action": "UPDATE_POLICY",
            "old_value": json.dumps(
                {
                    "daily_limit_minutes": 60,
                    "weekend_limit_minutes": 90,
                    "safesearch_enforced": True,
                    "schedule_matrix": [[0]],
                }
            ),
            "new_value": json.dumps(
                {
                    "daily_limit_minutes": 45,
                    "weekend_limit_minutes": 60,
                    "safesearch_enforced": False,
                    "schedule_matrix": [[1]],
                }
            ),
            "timestamp": "2026-12-22T05:00:00Z",
        },
        {"action": "GRANT_TIME", "new_value": json.dumps({"minutes": 20})},
        {"action": "LOCK_NOW"},
        {"action": "UNLOCK"},
        {
            "action": "CREATE_DOMAIN_RULE",
            "new_value": json.dumps(
                {"domain": "a.test", "access_mode": "block"}
            ),
        },
        {
            "action": "CREATE_CHILD_REQUEST",
            "new_value": json.dumps({"requested_minutes": 15}),
        },
        {
            "action": "CREATE_CHILD_REQUEST",
            "new_value": json.dumps({"target_subject": "khan.org"}),
        },
        {"action": "CREATE_CHILD_REQUEST", "new_value": "{}"},
        {
            "action": "RESOLVE_CHILD_REQUEST_APPROVED",
            "new_value": json.dumps({"granted_minutes": 10}),
        },
        {
            "action": "RESOLVE_CHILD_REQUEST_APPROVED",
            "new_value": json.dumps({"target_subject": "khan.org"}),
        },
        {"action": "RESOLVE_CHILD_REQUEST_REJECTED"},
        {
            "action": "PARENT_BREAK_START",
            "new_value": json.dumps({"duration_minutes": 60}),
        },
        {"action": "PARENT_BREAK_END"},
        {
            "action": "ASSIGN_TASK",
            "new_value": json.dumps({"title": "Read", "reward_minutes": 15}),
        },
        {
            "action": "COMPLETE_TASK",
            "new_value": json.dumps({"title": "Read"}),
        },
        {
            "action": "RESOLVE_TASK_APPROVED",
            "new_value": json.dumps({"title": "Read", "granted_minutes": 15}),
        },
        {
            "action": "RESOLVE_TASK_REJECTED",
            "new_value": json.dumps({"title": "Read"}),
        },
        {"action": "CUSTOM_UNKNOWN"},
    ]
    for entry in audit_cases:
        out = th.format_audit_entry(entry)
        assert out["sentence"]


# ---------------------------------------------------------------------------
# agent/service.py coverage gaps
# ---------------------------------------------------------------------------
def test_agent_service_coverage_gaps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _parse_iso_to_epoch("   ") is None
    assert _parse_iso_to_epoch("not-iso") is None
    assert _parse_iso_to_epoch("2026-12-22T05:00:00Z") is not None
    assert _parse_iso_to_epoch("2026-12-22T05:00:00") is not None

    cfg_mgr = AgentConfigManager(
        tmp_path / "svc_cfg.json",
        protect_fn=_xor_protect,
        unprotect_fn=_xor_protect,
        env={},
    )
    cfg_mgr.save(
        AgentConfig(
            server_url="https://api.guard.test",
            device_id="dev-svc",
            child_id=1,
            access_token="tok-1",
            refresh_token="ref-1",
            hmac_secret="sec-1",
        )
    )
    from agent.service import (
        STATE_KEY_ACTIVE_DATE,
        STATE_KEY_ACTIVE_SECONDS,
    )

    cache = LocalCache(tmp_path / "svc.db")
    cache.bind_device("dev-svc", 1)
    today_iso = dt.datetime.now().date().isoformat()
    cache.set_state(STATE_KEY_ACTIVE_DATE, today_iso)
    cache.set_state(STATE_KEY_ACTIVE_SECONDS, "12")
    cache.set_state(STATE_KEY_GROUP_USAGE, "{bad-json")
    cache.set_state(STATE_KEY_PARENT_BREAK_UNTIL, "2099-01-01T00:00:00Z")
    cache.set_state(STATE_KEY_PENDING_TASK_COMPLETIONS, "{bad-json")

    http_p = LocalHTTPProxy(port=0)
    mono = [100.0]

    def _fake_get(url: str, headers: Any = None, timeout: float = 8.0) -> Any:
        assert timeout == 8.0
        if "/requests" in url:
            if headers["Authorization"] == "Bearer tok-1":
                return _fake_resp(401)
            return _fake_resp(200, {"items": [{"id": 1, "reason": "ok"}]})
        return _fake_resp(200, {"items": [{"id": 2, "action": "UNLOCK"}]})

    def _fake_post(
        url: str,
        *,
        headers: Any = None,
        json: Any = None,
        **_kw: Any,
    ) -> Any:
        assert isinstance(json, dict)
        if url.endswith("/tasks/10/complete"):
            if headers["Authorization"] == "Bearer tok-1":
                return _fake_resp(401)
            return _fake_resp(200)
        if url.endswith("/tasks/11/complete"):
            return _fake_resp(500)
        raise requests.RequestException("offline")

    coord = AgentServiceCoordinator(
        data_dir=tmp_path,
        config_manager=cfg_mgr,
        cache=cache,
        http_proxy=http_p,
        manage_dns_proxy=False,
        manage_http_proxy=True,
        manage_comm=False,
        http_get=_fake_get,
        http_post=_fake_post,
        mono_clock=lambda: mono[0],
    )
    assert coord.group_tracker is not None
    assert coord.http_proxy is http_p
    coord.bootstrap()
    assert coord.is_parent_break_active() is True
    # Force expired break path.
    coord._parent_break_until = 1.0
    assert coord.is_parent_break_active() is False
    # Expired break in bootstrap path & valid pending tasks json.
    cache.set_state(STATE_KEY_PARENT_BREAK_UNTIL, "2020-01-01T00:00:00Z")
    cache.set_state(
        STATE_KEY_PENDING_TASK_COMPLETIONS,
        json.dumps([{"task_id": 10, "child_note": "done"}]),
    )
    coord.bootstrap()
    assert coord.is_parent_break_active() is False

    # apply_policy updates http_proxy lists & url rules.
    coord.apply_policy(
        {
            "daily_limit_minutes": 60,
            "weekend_limit_minutes": 90,
            "schedule_matrix": "1" * 336,
            "safesearch_enforced": True,
            "whitelist_domains": ["ok.test"],
            "blocked_domains": ["no.test"],
            "quota_limited_domains": ["q.test"],
            "schedule_limited_domains": ["s.test"],
            "url_filter_rules": [
                {"host": "video.test", "path_prefix": "/shorts"}
            ],
        },
        persist=False,
    )
    coord._reset_profile_runtime()

    # _upsert_local_task invalid/replace + handle_server_event branches.
    coord._upsert_local_task({"id": "bad"})
    coord.handle_server_event(
        {"type": "TASK_ASSIGNED", "id": 10, "title": "Math"}
    )
    coord.handle_server_event(
        {"type": "TASK_ASSIGNED", "id": 10, "title": "Math v2"}
    )
    coord.handle_server_event(
        {"type": "TASK_COMPLETED", "id": 10, "status": "completed_pending"}
    )
    coord.handle_server_event(
        {
            "type": "TASK_RESOLVED",
            "id": 10,
            "status": "approved",
            "granted_minutes": 15,
            "title": "Math",
            "parent_note": "Good job",
        }
    )
    coord.handle_server_event(
        {
            "type": "TASK_RESOLVED",
            "id": 10,
            "status": "rejected",
            "title": "Math",
        }
    )
    coord.handle_server_event({"type": "UNKNOWN_EVENT"})

    # _on_complete_task_ipc with live comm thread mocked.
    coord._manage_comm = True
    coord._comm_sync_fn = None
    coord._pending_task_completions = []
    coord._on_complete_task_ipc(10, "finished")
    # Wait briefly for background flush thread.
    time.sleep(0.1)

    # Direct flush_task_completions covering 401 refresh, 500, exception, <=0.
    coord._manage_comm = False
    assert coord.flush_task_completions(config=AgentConfig()) == 0
    coord._pending_task_completions = []
    assert coord.flush_task_completions() == 0
    refreshed_cfg = AgentConfig(
        server_url="https://api.guard.test",
        device_id="dev-svc",
        child_id=1,
        access_token="tok-2",
        refresh_token="ref-2",
        hmac_secret="sec-1",
    )
    monkeypatch.setattr(coord, "_refresh_tokens", lambda: refreshed_cfg)
    coord._pending_task_completions = [
        {"task_id": 0, "child_note": ""},
        {"task_id": 10, "child_note": "ok"},
        {"task_id": 11, "child_note": "retry"},
        {"task_id": 12, "child_note": "err"},
    ]
    assert coord.flush_task_completions(config=cfg_mgr.load()) == 1

    # _flush_task_completions_safe swallows errors.
    monkeypatch.setattr(
        coord,
        "flush_task_completions",
        lambda: (_ for _ in ()).throw(RuntimeError("boom")),
    )
    coord._flush_task_completions_safe()

    # _collect_dns_blocked_events & run_once http_proxy hooks.
    http_p._record_blocked("bad.test", "HTTP", "blacklist")
    assert coord._collect_dns_blocked_events() == 1
    coord.run_once()

    # _start_monitoring OSError on http_proxy + _stop_auxiliary_services.
    coord._manage_http_proxy = True
    monkeypatch.setattr(
        http_p,
        "start",
        lambda **_kw: (_ for _ in ()).throw(OSError("port busy")),
    )
    coord._start_monitoring()
    coord._stop_auxiliary_services(timeout_sec=0.2)

    # _reconcile_commands bonus_minutes_today + assigned_tasks.
    class _HbFake:
        def exchange(self, cfg: Any, _u: int, _s: str, _a: list[str]) -> Any:
            return cfg, {
                "bonus_minutes_today": 20,
                "assigned_tasks": [{"id": 77, "title": "HW"}],
                "pending_commands": [],
                "policy_changed": False,
            }

    coord._heartbeat_client = _HbFake()  # type: ignore[assignment]
    coord._reconcile_commands(cfg_mgr.load())
    assert coord._time_tracker.bonus_seconds == 1200.0

    # _get_json_http default requests path (with & without custom TLS).
    from agent import service as svc_mod

    monkeypatch.setattr(
        svc_mod, "_DEFAULT_REQUESTS_GET", lambda *_a, **_kw: _fake_resp(200)
    )
    coord._http_get = svc_mod._DEFAULT_REQUESTS_GET
    coord._tls_config = types.SimpleNamespace(  # type: ignore[assignment]
        has_custom_tls=False, verify_tls=True
    )
    assert (
        coord._get_json_http(cfg_mgr.load(), "https://x/y", {}).status_code
        == 200
    )
    coord._tls_config = types.SimpleNamespace(  # type: ignore[assignment]
        has_custom_tls=True, verify_tls=True
    )

    class _Sess:
        def __enter__(self) -> _Sess:
            return self

        def __exit__(self, *_a: Any) -> None:
            pass

        def get(self, *_a: Any, **_kw: Any) -> Any:
            return _fake_resp(200)

    monkeypatch.setattr(
        svc_mod, "build_pinned_requests_session", lambda _c: _Sess()
    )
    assert (
        coord._get_json_http(cfg_mgr.load(), "https://x/y", {}).status_code
        == 200
    )

    # get_transparency_data: live with 401 refresh, unsynced merge, cache err.
    coord._http_get = _fake_get
    cache.enqueue_child_request("more_time", "Please", requested_minutes=10)
    td_live = coord.get_transparency_data(refresh=True)
    assert td_live["source"] == "live"
    assert td_live["requests"][0]["id"].startswith("local-")
    assert td_live["audit_logs"][0]["action"] == "UNLOCK"

    # Device changed during 401 refresh -> fallback to cache.
    changed_cfg = AgentConfig(
        server_url="https://api.guard.test",
        device_id="dev-OTHER",
        child_id=9,
        access_token="tok-3",
        refresh_token="ref-3",
        hmac_secret="sec-3",
    )
    monkeypatch.setattr(coord, "_refresh_tokens", lambda: changed_cfg)
    td_fallback = coord.get_transparency_data(refresh=True)
    assert td_fallback["source"] == "cache"
    assert td_fallback["audit_logs"][0]["action"] == "UNLOCK"

    # _load_cached_json_list empty, invalid JSON & non-list JSON.
    assert coord._load_cached_json_list("missing_state_key") == []
    cache.set_state(STATE_KEY_CACHED_REQUESTS, "{bad")
    assert coord._load_cached_json_list(STATE_KEY_CACHED_REQUESTS) == []
    cache.set_state(STATE_KEY_CACHED_AUDIT, "{}")
    assert coord._load_cached_json_list(STATE_KEY_CACHED_AUDIT) == []


# ---------------------------------------------------------------------------
# Server coverage gaps (core, schemas, auth, policy, tasks, ws validator)
# ---------------------------------------------------------------------------
def test_server_core_schemas_and_ws_validation(
    isolated_server: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, session_local = isolated_server
    p_hdrs, _ = _reg_login(client, "bonus.ci@example.com")
    c_obj = _new_child(client, p_hdrs, "Bonus Kid")
    cid = int(c_obj["id"])

    # bonus_time.py
    assert to_naive_utc(None) is None
    naive_dt = dt.datetime(2026, 12, 22, 10, 0, 0)
    assert to_naive_utc(naive_dt) == naive_dt
    with session_local() as db:
        assert (
            record_bonus_grant(db, child_id=cid, minutes=0, source="test")
            is None
        )
        g1 = record_bonus_grant(
            db,
            child_id=cid,
            minutes=10,
            source="test",
            command_id="dup_cmd_1",
            policy_date="2026-12-22",
        )
        g2 = record_bonus_grant(
            db,
            child_id=cid,
            minutes=10,
            source="test",
            command_id="dup_cmd_1",
            policy_date="2026-12-22",
        )
        assert g1 is not None and g2 is not None and g1.id == g2.id
        assert (
            get_bonus_minutes_for_date(db, cid, target_date="2026-12-22") == 10
        )
        future_c = Child(
            parent_id=1,
            name="Future",
            age=10,
            parent_break_until=dt.datetime.now(dt.UTC).replace(tzinfo=None)
            + dt.timedelta(hours=1),
        )
        past_c = Child(
            parent_id=1,
            name="Past",
            age=10,
            parent_break_until=dt.datetime(2020, 1, 1),
        )
        assert get_active_parent_break_until(future_c) is not None
        assert get_active_parent_break_until(past_c) is None

    # totp.py
    sec = generate_totp_secret()
    with pytest.raises(ValueError):
        compute_totp_code("   ")
    with pytest.raises(ValueError):
        compute_totp_code("%%%INVALID%%%")
    with pytest.raises(ValueError):
        compute_totp_code(sec, period=0)
    assert verify_totp_code(sec, "") is None
    assert verify_totp_code(sec, "12") is None
    assert verify_totp_code(sec, "123456", for_time=0.0, window=1) is None
    assert decrypt_totp_secret(None) is None
    assert decrypt_totp_secret("plain:abc") is None
    short_b64 = base64.b64encode(b"1234").decode("ascii")
    with pytest.raises(ValueError):
        decrypt_totp_secret(f"aesgcm:{short_b64}")
    enc = encrypt_totp_secret(sec, master_secret="m1")
    with pytest.raises(ValueError):
        decrypt_totp_secret(enc, master_secret="m2")

    # schemas/policy.py
    canon = build_server_signing_payload(
        child_id=1,
        policy_version=1,
        daily_limit_minutes=60,
        weekend_limit_minutes=60,
        schedule_matrix="1" * 336,
        blocked_app_hashes=[],
        whitelist_domains=[],
        blocked_domains=[],
        quota_limited_domains=[],
        schedule_limited_domains=[],
        safesearch_enforced=True,
        url_filter_rules=[
            {"host": "YouTube.com.", "path_prefix": "/shorts"}
        ],
    )
    assert canon["url_filter_rules"] == [
        {"host": "youtube.com", "path_prefix": "/shorts"}
    ]
    with pytest.raises(ValidationError):
        AppGroupBudgetItem(group_name="bad/name")
    item = AppGroupBudgetItem(group_name="ok", apps=["  ", "app.exe"])
    assert item.apps == ["app.exe"]
    with pytest.raises(ValidationError):
        AppGroupBudgetItem(group_name="ok", apps=["c:/app.exe"])
    with pytest.raises(ValidationError):
        UrlFilterRuleItem(host="https://bad.com", path_prefix="/x")
    with pytest.raises(ValidationError):
        UrlFilterRuleItem(host="good.com", path_prefix="bad path")
    rule = UrlFilterRuleItem(
        host="good.com.", path_prefix="shorts", notes="  note "
    )
    assert rule.host == "good.com"
    assert rule.path_prefix == "/shorts"
    assert rule.notes == "note"

    # policy.py JSON helper fallbacks
    assert _parse_app_group_budgets("{}") == []
    assert _parse_url_filter_rules("{}") == []

    # tasks.py validator blank title
    with pytest.raises(ValidationError):
        RewardTaskCreateRequest(child_id=1, title="   ")

    # ws.py PAUSE_CONTROLS validation
    assert (
        _validate_ws_command_params(
            "PAUSE_CONTROLS", {"duration_minutes": 999}
        )
        is not None
    )
    assert (
        _validate_ws_command_params("PAUSE_CONTROLS", {"until": 123})
        is not None
    )
    assert (
        _validate_ws_command_params(
            "PAUSE_CONTROLS",
            {"duration_minutes": 30, "until": "2026-12-22T10:00:00Z"},
        )
        is None
    )


def test_server_auth_policy_tasks_and_ws_endpoints(
    isolated_server: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, session_local = isolated_server
    p1_hdrs, p1_user = _reg_login(client, "p1.ci@example.com")
    p2_hdrs, _ = _reg_login(client, "p2.ci@example.com")
    child = _new_child(client, p1_hdrs, "Be CI")
    dev, dev_fp = _pair_dev(client, p1_hdrs, child["id"])
    dev_hdrs = {
        "Authorization": f"Bearer {dev['access_token']}",
        "X-Device-Fingerprint": dev_fp,
    }

    # --- auth.py TOTP error & lock branches ---
    assert (
        client.post(
            "/api/v1/auth/totp/enable",
            headers=p1_hdrs,
            json={"totp_code": "000000"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/v1/auth/totp/verify",
            headers=p1_hdrs,
            json={"totp_code": "000000"},
        ).status_code
        == 400
    )
    secret = client.post("/api/v1/auth/totp/setup", headers=p1_hdrs).json()[
        "secret"
    ]
    assert (
        client.post(
            "/api/v1/auth/totp/enable",
            headers=p1_hdrs,
            json={"totp_code": "000000"},
        ).status_code
        == 401
    )
    code = compute_totp_code(secret)
    assert (
        client.post(
            "/api/v1/auth/totp/enable",
            headers=p1_hdrs,
            json={"totp_code": code},
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/v1/auth/totp/verify",
            headers=p1_hdrs,
            json={"totp_code": "000000"},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/v1/auth/totp/disable",
            headers=p1_hdrs,
            json={"password": "WrongPassword!1", "totp_code": code},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/v1/auth/totp/disable",
            headers=p1_hdrs,
            json={"password": "StrongPass!2026", "totp_code": "000000"},
        ).status_code
        == 401
    )
    for _ in range(6):
        login_rate_limiter.record_failure(
            f"totp:{p1_user['email']}", ip_address="testclient"
        )
    assert (
        client.post(
            "/api/v1/auth/totp/verify",
            headers=p1_hdrs,
            json={"totp_code": code},
        ).status_code
        == 429
    )
    login_rate_limiter.clear()

    # --- policy.py parent-break start/stop with active paired device ---
    assert (
        client.post(
            f"/api/v1/policy/{child['id']}/parent-break",
            headers=p1_hdrs,
            json={"duration_minutes": 30, "reason": "Test break"},
        ).status_code
        == 200
    )
    assert (
        client.delete(
            f"/api/v1/policy/{child['id']}/parent-break", headers=p1_hdrs
        ).status_code
        == 200
    )

    # --- tasks.py list/complete/resolve/delete coverage ---
    other_child = _new_child(client, p2_hdrs, "Other Kid")
    t1 = client.post(
        "/api/v1/tasks",
        headers=p1_hdrs,
        json={"child_id": child["id"], "title": "Task 1"},
    ).json()
    t2 = client.post(
        "/api/v1/tasks",
        headers=p1_hdrs,
        json={"child_id": child["id"], "title": "Task 2"},
    ).json()
    t_other = client.post(
        "/api/v1/tasks",
        headers=p2_hdrs,
        json={"child_id": other_child["id"], "title": "Other Task"},
    ).json()

    # Create child_view (linked & unlinked) and admin users directly.
    with session_local() as db:
        cv_none = User(
            email="cvnone@example.com",
            password_hash=hash_password("Pass!123456"),
            full_name="CV None",
            role=USER_ROLE_CHILD_VIEW,
            linked_child_id=None,
        )
        cv_linked = User(
            email="cvlinked@example.com",
            password_hash=hash_password("Pass!123456"),
            full_name="CV Linked",
            role=USER_ROLE_CHILD_VIEW,
            linked_child_id=child["id"],
        )
        adm = User(
            email="adm@example.com",
            password_hash=hash_password("Pass!123456"),
            full_name="Admin",
            role=USER_ROLE_ADMIN,
        )
        db.add_all([cv_none, cv_linked, adm])
        db.commit()

    def _login_hdr(email: str) -> dict[str, str]:
        r = client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": "Pass!123456"},
        )
        assert r.status_code == 200, r.text
        return {"Authorization": f"Bearer {r.json()['access_token']}"}

    cv_none_hdr = _login_hdr("cvnone@example.com")
    cv_linked_hdr = _login_hdr("cvlinked@example.com")
    adm_hdr = _login_hdr("adm@example.com")

    assert (
        len(
            client.get(
                f"/api/v1/tasks?child_id={child['id']}", headers=p1_hdrs
            ).json()
        )
        == 2
    )
    assert len(client.get("/api/v1/tasks", headers=dev_hdrs).json()) == 2
    assert client.get("/api/v1/tasks", headers=cv_none_hdr).json() == []
    assert len(client.get("/api/v1/tasks", headers=cv_linked_hdr).json()) == 2
    assert len(client.get("/api/v1/tasks", headers=adm_hdr).json()) == 3
    assert len(client.get("/api/v1/tasks", headers=p1_hdrs).json()) == 2
    assert (
        len(
            client.get(
                "/api/v1/tasks?status=assigned", headers=p1_hdrs
            ).json()
        )
        == 2
    )
    assert (
        client.get("/api/v1/tasks?status=bogus", headers=p1_hdrs).status_code
        == 422
    )

    assert (
        client.post(
            "/api/v1/tasks/999999/complete", headers=dev_hdrs, json={}
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/api/v1/tasks/{t_other['id']}/complete",
            headers=dev_hdrs,
            json={},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/tasks/{t1['id']}/complete",
            headers=cv_linked_hdr,
            json={"child_note": "done"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/tasks/{t1['id']}/complete",
            headers=cv_linked_hdr,
            json={"child_note": "dup"},
        ).status_code
        == 409
    )
    with session_local() as db:
        enqueue(db, dev["device_id"], "PURGE_LOCAL_DATA", {"scope": "all"})
        db.commit()
    assert (
        client.post(
            f"/api/v1/tasks/{t2['id']}/complete", headers=dev_hdrs, json={}
        ).status_code
        == 409
    )
    assert (
        client.post(
            f"/api/v1/tasks/{t2['id']}/resolve",
            headers=p1_hdrs,
            json={"decision": "approved"},
        ).status_code
        == 409
    )

    assert (
        client.post(
            "/api/v1/tasks/999999/resolve",
            headers=p1_hdrs,
            json={"decision": "approved"},
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/api/v1/tasks/{t1['id']}/resolve",
            headers=p2_hdrs,
            json={"decision": "approved"},
        ).status_code
        == 403
    )
    assert (
        client.delete("/api/v1/tasks/999999", headers=p1_hdrs).status_code
        == 404
    )
    assert (
        client.delete(
            f"/api/v1/tasks/{t2['id']}", headers=p1_hdrs
        ).status_code
        == 200
    )

    # --- ws.py GRANT_TIME auto command_id, PAUSE_CONTROLS, RESUME_CONTROLS ---
    with client.websocket_connect(
        f"/ws/commands?client_type=dashboard&device_id={dev['device_id']}",
        headers=p1_hdrs,
    ) as ws:
        ws.send_json(
            {
                "action": "GRANT_TIME",
                "params": {"minutes": 10, "reason": "WS auto id"},
            }
        )
        assert ws.receive_json()["data"]["status"] == "AGENT_OFFLINE"
        ws.send_json(
            {
                "action": "PAUSE_CONTROLS",
                "params": {"duration_minutes": 45},
            }
        )
        assert ws.receive_json()["data"]["status"] == "AGENT_OFFLINE"
        ws.send_json({"action": "RESUME_CONTROLS", "params": {}})
        assert ws.receive_json()["data"]["status"] == "AGENT_OFFLINE"
