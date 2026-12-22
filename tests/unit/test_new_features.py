"""
Tests covering all 7 bug fixes and newly added features:
1. Bonus time quota sync (Server DB -> reports/policy/heartbeat -> Agent).
2. Schedule preset hover jitter fix (static layout height & scrollbar-gutter).
3. Per-app-group independent budgets (study unlimited vs games 45 min).
4. Reward tasks e2e (assign -> agent popup -> complete -> approve/reject).
5. Local HTTP/HTTPS proxy path filter (NT2/NT4/NT6 + MITM leaf cert + pause).
6. 2-hour parent break (pause controls, audit log, auto-resume, early end).
7. IP-based rate limits on mutation endpoints + RFC 6238 TOTP parent auth.
"""

from __future__ import annotations

import datetime as dt
import secrets
import socket
import ssl
import time
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from agent.comm.heartbeat import (
    compute_policy_hmac_sha256,
    verify_policy_hmac_sha256,
)
from agent.core.config import AgentConfig, AgentConfigManager
from agent.core.group_budget import AppGroupBudgetTracker
from agent.core.time_tracker import TimeTracker
from agent.ipc.pipe_client import NamedPipeClient
from agent.ipc.pipe_server import InMemoryPipeChannel, NamedPipeServer
from agent.network.dns_proxy import LocalDNSProxy
from agent.network.http_proxy import LocalHTTPProxy, UrlPathRule
from agent.service import AgentServiceCoordinator
from agent.storage.local_cache import LocalCache
from agent.ui.transparency import build_transparency_content
from agent.ui.tray import (
    COLOR_OK,
    format_remaining_tooltip,
    select_tray_status_color,
)
from server.app.api.v1.auth import login_rate_limiter
from server.app.api.v1.enroll import enrollment_pin_store
from server.app.core.totp import compute_totp_code
from server.app.main import app


@pytest.fixture(autouse=True)
def _clean_limiters() -> Any:
    login_rate_limiter.clear()
    enrollment_pin_store.clear()
    yield
    login_rate_limiter.clear()
    enrollment_pin_store.clear()


def _xor_protect(data: bytes) -> bytes:
    return bytes(b ^ 0x5A for b in data)


def _register_and_login(
    client: TestClient,
    email: str,
    password: str = "StrongPass!2026",
    full_name: str = "Phụ Huynh Test",
) -> tuple[dict[str, str], dict[str, Any]]:
    client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password, "full_name": full_name},
    )
    res = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert res.status_code == 200, res.text
    data = res.json()
    headers = {"Authorization": f"Bearer {data['access_token']}"}
    return headers, data["user"]


def _create_child(
    client: TestClient,
    headers: dict[str, str],
    name: str = "Bé Minh",
    age: int = 10,
) -> dict[str, Any]:
    res = client.post(
        "/api/v1/policy/children",
        headers=headers,
        json={"name": name, "age": age},
    )
    assert res.status_code == 201, res.text
    return res.json()


def _pair_device(
    client: TestClient,
    parent_headers: dict[str, str],
    child_id: int,
    fp_hex: str | None = None,
) -> tuple[dict[str, Any], str]:
    pin_res = client.post(
        "/api/v1/enroll/pin",
        headers=parent_headers,
        json={"child_id": child_id, "device_name": "Child PC"},
    )
    assert pin_res.status_code == 200, pin_res.text
    pin = pin_res.json()["pin_code"]
    fingerprint = fp_hex or secrets.token_hex(32)
    pair_res = client.post(
        "/api/v1/enroll/pair",
        json={
            "pin_code": pin,
            "device_fingerprint": fingerprint,
            "hostname": "MINH-PC",
            "os_version": "Windows 11",
        },
    )
    assert pair_res.status_code == 200, pair_res.text
    return pair_res.json(), fingerprint


# ---------------------------------------------------------------------------
# Item 1: Bonus time quota synchronization
# ---------------------------------------------------------------------------
def test_bonus_time_syncs_across_reports_policy_heartbeat_and_agent(
    tmp_path: Path,
) -> None:
    client = TestClient(app)
    email = f"bonus_{time.time_ns()}@example.com"
    headers, _ = _register_and_login(client, email)
    child = _create_child(client, headers)
    dev, dev_fp = _pair_device(client, headers, child["id"])
    dev_headers = {
        "Authorization": f"Bearer {dev['access_token']}",
        "X-Device-Fingerprint": dev_fp,
    }

    # Base policy = 60 min
    pol_upd = client.put(
        f"/api/v1/policy/{child['id']}",
        headers=headers,
        json={"daily_limit_minutes": 60, "weekend_limit_minutes": 60},
    )
    assert pol_upd.status_code == 200

    # Child asks more_time (15 min) and parent approves
    req_res = client.post(
        "/api/v1/requests",
        headers=dev_headers,
        json={
            "request_type": "more_time",
            "requested_minutes": 15,
            "reason": "Lam not bai tap",
        },
    )
    assert req_res.status_code == 201
    req_id = req_res.json()["id"]
    resolve_res = client.post(
        f"/api/v1/requests/{req_id}/resolve",
        headers=headers,
        json={"decision": "approved", "granted_minutes": 15},
    )
    assert resolve_res.status_code == 200

    # Report, Policy, and Heartbeat must all show 15 bonus min (effective = 75)
    rep_res = client.get(
        f"/api/v1/reports/children/{child['id']}/daily", headers=headers
    )
    assert rep_res.status_code == 200
    rep = rep_res.json()
    assert rep["bonus_minutes"] == 15
    assert rep["effective_daily_limit_minutes"] == 75

    pol_get = client.get(f"/api/v1/policy/{child['id']}", headers=headers)
    assert pol_get.status_code == 200
    assert pol_get.json()["bonus_minutes_today"] == 15

    hb_res = client.post(
        "/api/v1/heartbeat",
        headers=dev_headers,
        json={
            "status": "active",
            "quota_used_sec": 2100,
            "policy_version": pol_get.json()["policy_version"],
            "acknowledged": [],
        },
    )
    assert hb_res.status_code == 200
    assert hb_res.json()["bonus_minutes_today"] == 15

    # Reconcile GRANT_TIME + bonus_minutes_today without double counting
    cfg_mgr = AgentConfigManager(
        tmp_path / "config.json",
        protect_fn=_xor_protect,
        unprotect_fn=_xor_protect,
        env={},
    )
    cfg_mgr.save(
        AgentConfig(
            server_url="http://testserver",
            device_id=dev["device_id"],
            child_id=child["id"],
            access_token=dev["access_token"],
            refresh_token=dev["refresh_token"],
            hmac_secret=dev["hmac_secret"],
        )
    )
    cache = LocalCache(tmp_path / "agent.db")
    tracker = TimeTracker(idle_provider=lambda: 0.0, daily_limit_sec=3600.0)

    class _FakeHb:
        def exchange(
            self, cfg: Any, used: int, st: str, ack: list[str]
        ) -> Any:
            r = client.post(
                "/api/v1/heartbeat",
                headers=dev_headers,
                json={
                    "status": st,
                    "quota_used_sec": used,
                    "policy_version": 0,
                    "acknowledged": ack,
                },
            )
            return cfg, r.json()

    coord = AgentServiceCoordinator(
        data_dir=tmp_path,
        config_manager=cfg_mgr,
        cache=cache,
        time_tracker=tracker,
        heartbeat_client=_FakeHb(),  # type: ignore[arg-type]
        manage_dns_proxy=False,
        manage_comm=False,
    )
    coord.bootstrap()
    coord.apply_policy(pol_get.json(), persist=True)
    tracker.restore_state(active_seconds=2100.0, bonus_seconds=0.0)
    coord._reconcile_commands(cfg_mgr.load())
    # Must be 900s (15m), NOT 1800s (30m)
    assert tracker.bonus_seconds == 900.0
    assert tracker.effective_limit_seconds == 4500.0
    assert tracker.remaining_seconds == 2400.0


# ---------------------------------------------------------------------------
# Item 2: Dashboard hover jitter fix
# ---------------------------------------------------------------------------
def test_dashboard_hover_jitter_css_and_template() -> None:
    root = Path(__file__).resolve().parents[2]
    css = (root / "dashboard" / "static" / "css" / "style.css").read_text(
        encoding="utf-8"
    )
    html = (root / "dashboard" / "templates" / "dashboard.html").read_text(
        encoding="utf-8"
    )
    assert "scrollbar-gutter: stable" in css
    assert "min-height: 2.75rem" in css
    assert ".matrix-ghost-banner.is-active" in css
    assert (
        'id="matrix-ghost-preview-banner" class="matrix-ghost-banner"' in html
    )
    assert "ghostBanner.classList.add('is-active')" in html
    assert "ghostBanner.classList.remove('is-active')" in html
    assert "ghostBanner.classList.add('hidden')" not in html
    assert "border-width: 1.5px" not in css.split(
        ".matrix-day-tab.has-ghost-diff"
    )[1].split("}")[0]


# ---------------------------------------------------------------------------
# Item 3: Per-app-group independent budgets + HMAC
# ---------------------------------------------------------------------------
def test_app_group_budgets_two_independent_counters_and_hmac() -> None:
    tracker = AppGroupBudgetTracker()
    tracker.configure(
        [
            {
                "group_name": "study",
                "label": "Học tập",
                "daily_limit_minutes": None,
                "apps": ["winword.exe", "scratch.exe"],
            },
            {
                "group_name": "games",
                "label": "Trò chơi",
                "daily_limit_minutes": 45,
                "apps": ["robloxplayerbeta.exe", "game.exe"],
            },
        ]
    )
    # Study runs for 90 minutes: games must stay at 0 and nothing blocked
    exceeded = tracker.tick("winword.exe", 5400.0, is_active=True)
    assert exceeded == []
    assert tracker.get_blocked_apps() == set()
    snap = {row["group_name"]: row for row in tracker.snapshot()}
    assert snap["study"]["used_seconds"] == 5400.0
    assert snap["study"]["daily_limit_minutes"] is None
    assert snap["games"]["used_seconds"] == 0.0

    # Games runs for 30 minutes: still under 45 min
    assert tracker.tick("game.exe", 1800.0, is_active=True) == []
    assert tracker.get_blocked_apps() == set()

    # Games runs another 15 minutes: hits 45 min -> ONLY game apps blocked
    assert tracker.tick("robloxplayerbeta.exe", 900.0, is_active=True) == [
        "games"
    ]
    assert tracker.get_blocked_apps() == {"robloxplayerbeta.exe", "game.exe"}
    assert "winword.exe" not in tracker.get_blocked_apps()
    assert "scratch.exe" not in tracker.get_blocked_apps()
    reasons = tracker.get_exceeded_reasons()
    assert "45 phút" in reasons["game.exe"]

    # Verify HMAC signature on Server policy with app_group_budgets
    client = TestClient(app)
    headers, _ = _register_and_login(client, f"grp_{time.time_ns()}@ex.com")
    child = _create_child(client, headers)
    dev, _dev_fp = _pair_device(client, headers, child["id"])
    pol_res = client.put(
        f"/api/v1/policy/{child['id']}",
        headers=headers,
        json={
            "app_group_budgets": [
                {
                    "group_name": "study",
                    "label": "Học tập",
                    "daily_limit_minutes": None,
                    "apps": ["winword.exe"],
                },
                {
                    "group_name": "games",
                    "label": "Trò chơi",
                    "daily_limit_minutes": 45,
                    "apps": ["game.exe"],
                },
            ]
        },
    )
    assert pol_res.status_code == 200, pol_res.text
    pol_data = pol_res.json()
    assert verify_policy_hmac_sha256(pol_data, dev["hmac_secret"])
    expected_hmac = compute_policy_hmac_sha256(pol_data, dev["hmac_secret"])
    assert expected_hmac == pol_data["hmac_signature"]


# ---------------------------------------------------------------------------
# Item 4: Reward tasks end-to-end
# ---------------------------------------------------------------------------
def test_reward_task_lifecycle_and_anti_idor(tmp_path: Path) -> None:
    client = TestClient(app)
    p1_headers, _ = _register_and_login(
        client, f"p1_{time.time_ns()}@example.com"
    )
    p2_headers, _ = _register_and_login(
        client, f"p2_{time.time_ns()}@example.com"
    )
    child = _create_child(client, p1_headers)
    dev, dev_fp = _pair_device(client, p1_headers, child["id"])
    dev_headers = {
        "Authorization": f"Bearer {dev['access_token']}",
        "X-Device-Fingerprint": dev_fp,
    }

    # Parent assigns a task (default reward_minutes=15)
    create_res = client.post(
        "/api/v1/tasks",
        headers=p1_headers,
        json={
            "child_id": child["id"],
            "title": "Làm xong bài tập Toán",
            "description": "Trang 25-26",
        },
    )
    assert create_res.status_code == 201, create_res.text
    task = create_res.json()
    assert task["reward_minutes"] == 15
    assert task["status"] == "assigned"

    # Anti-IDOR: another parent cannot list or resolve this task
    assert (
        client.get(
            f"/api/v1/tasks?child_id={child['id']}", headers=p2_headers
        ).status_code
        == 403
    )
    # Parent cannot spoof child complete button
    assert (
        client.post(
            f"/api/v1/tasks/{task['id']}/complete",
            headers=p1_headers,
            json={"child_note": ""},
        ).status_code
        == 403
    )

    # Agent receives task via heartbeat & emits task_assigned notification
    cache = LocalCache(tmp_path / "agent.db")
    pipe_srv = NamedPipeServer(cache=cache)
    received_ipc: list[int] = []
    coord = AgentServiceCoordinator(
        data_dir=tmp_path,
        cache=cache,
        pipe_server=pipe_srv,
        manage_dns_proxy=False,
        manage_comm=False,
    )
    coord.handle_server_event({"type": "TASK_ASSIGNED", **task})
    sync = pipe_srv.handle_request(
        {"action": "SYNC_USER_STATE", "idle_seconds": 0}
    )
    assert any(n["kind"] == "task_assigned" for n in sync["notifications"])

    # IPC COMPLETE_TASK works cleanly
    pipe_srv._on_complete_task = lambda tid, _note: received_ipc.append(tid)
    pipe_cli = NamedPipeClient(transport=InMemoryPipeChannel(pipe_srv))
    assert pipe_cli.complete_task(task["id"])["ok"] is True
    assert received_ipc == [task["id"]]

    # Child marks completed on Server API
    comp_res = client.post(
        f"/api/v1/tasks/{task['id']}/complete",
        headers=dev_headers,
        json={"child_note": "Em đã làm xong ạ"},
    )
    assert comp_res.status_code == 200
    assert comp_res.json()["status"] == "completed_pending"

    # Parent approves with 15 min bonus -> synced to reports
    res_ok = client.post(
        f"/api/v1/tasks/{task['id']}/resolve",
        headers=p1_headers,
        json={"decision": "approved", "reward_minutes": 15},
    )
    assert res_ok.status_code == 200
    assert res_ok.json()["granted_minutes"] == 15
    rep = client.get(
        f"/api/v1/reports/children/{child['id']}/daily", headers=p1_headers
    ).json()
    assert rep["bonus_minutes"] == 15

    # Reject path
    t2 = client.post(
        "/api/v1/tasks",
        headers=p1_headers,
        json={"child_id": child["id"], "title": "Dọn bàn học"},
    ).json()
    client.post(
        f"/api/v1/tasks/{t2['id']}/complete", headers=dev_headers, json={}
    )
    res_rej = client.post(
        f"/api/v1/tasks/{t2['id']}/resolve",
        headers=p1_headers,
        json={"decision": "rejected", "parent_note": "Chưa gọn lắm"},
    )
    assert res_rej.status_code == 200
    assert res_rej.json()["granted_minutes"] == 0
    rep2 = client.get(
        f"/api/v1/reports/children/{child['id']}/daily", headers=p1_headers
    ).json()
    assert rep2["bonus_minutes"] == 15


# ---------------------------------------------------------------------------
# Item 5: Local HTTP/HTTPS Proxy path filtering + NT2 + NT4 + NT6 + Pause
# ---------------------------------------------------------------------------
def _make_test_ca() -> tuple[bytes, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.UTC)
    subject = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "OGK Test Local CA")]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ),
    )


def test_local_http_proxy_path_filter_nt2_nt4_nt6_and_pause() -> None:
    proxy = LocalHTTPProxy(
        host="127.0.0.1",
        port=0,
        url_rules=[
            UrlPathRule("youtube.com", "/shorts/", "Tạm hạn chế Shorts")
        ],
        blacklist=["blocked.example"],
    )
    # NT6 invariant
    assert proxy.check_request("111.vn", "/shorts/help") == (None, "")
    assert proxy.check_request("tongdai111.vn", "/anything") == (None, "")
    # Path rule match vs non-match
    assert proxy.check_request("www.youtube.com", "/shorts/abc123")[0] == (
        "url_path"
    )
    assert proxy.check_request("www.youtube.com", "/watch?v=123") == (None, "")

    # Live HTTP proxy returns 403 Vietnamese NT4 HTML and logs FQDN only
    proxy.start(background=True)
    assert proxy.wait_until_ready(timeout=2.0)
    try:
        sock = socket.create_connection(
            ("127.0.0.1", proxy.bound_port), timeout=3.0
        )
        with sock:
            sock.sendall(
                b"GET http://www.youtube.com/shorts/secret?tok=1 HTTP/1.1\r\n"
                b"Host: www.youtube.com\r\n\r\n"
            )
            raw = sock.recv(4096).decode("utf-8", errors="replace")
        assert "403 Forbidden" in raw
        assert "Be Vietnam Pro" in raw
        assert "111.vn" in raw
        assert "/shorts/secret" not in raw
        events = proxy.drain_blocked_events()
        assert len(events) == 1
        assert events[0].subject == "www.youtube.com"
        assert "shorts" not in events[0].subject
        assert "tok" not in str(events[0].to_event_payload())

        # Parent break pauses filtering
        proxy.set_paused(True)
        assert proxy.check_request("www.youtube.com", "/shorts/abc") == (
            None,
            "",
        )
        assert proxy.check_request("blocked.example", "/") == (None, "")
        proxy.set_paused(False)
        assert proxy.check_request("blocked.example", "/")[0] == "blacklist"
    finally:
        proxy.stop()

    # Optional MITM leaf cert generation sanity
    ca_cert, ca_key = _make_test_ca()
    mitm_proxy = LocalHTTPProxy(
        host="127.0.0.1",
        port=0,
        url_rules=[UrlPathRule("example.com", "/blocked/")],
        mitm_ca_cert=ca_cert,
        mitm_ca_key=ca_key,
    )
    assert mitm_proxy._should_mitm_host("example.com") is True
    assert mitm_proxy._should_mitm_host("111.vn") is False
    ctx = mitm_proxy._build_leaf_ssl_context("example.com")
    assert isinstance(ctx, ssl.SSLContext)


# ---------------------------------------------------------------------------
# Item 6: 2-hour Parent Break Mode
# ---------------------------------------------------------------------------
def test_parent_break_mode_pauses_all_controls_and_resumes(
    tmp_path: Path,
) -> None:
    client = TestClient(app)
    headers, _ = _register_and_login(client, f"brk_{time.time_ns()}@ex.com")
    child = _create_child(client, headers)

    # Start 2-hour parent break
    start_res = client.post(
        f"/api/v1/policy/{child['id']}/parent-break",
        headers=headers,
        json={"duration_minutes": 120, "reason": "Gia đình dùng chung máy"},
    )
    assert start_res.status_code == 200, start_res.text
    b_data = start_res.json()
    assert b_data["active"] is True
    assert b_data["remaining_seconds"] == 7200

    # Audit log recorded
    logs = client.get(
        f"/api/v1/policy/{child['id']}/audit-logs", headers=headers
    ).json()
    assert any(row["action"] == "PARENT_BREAK_START" for row in logs)

    # Agent pauses TimeTracker, group tracker, DNS proxy, and HTTP proxy
    mono = [100.0]
    cache = LocalCache(tmp_path / "agent.db")
    dns = LocalDNSProxy(blacklist=["tiktok.com"])
    http_p = LocalHTTPProxy(blacklist=["tiktok.com"])
    tracker = TimeTracker(
        idle_provider=lambda: 0.0,
        daily_limit_sec=60.0,
        clock=lambda: mono[0],
    )
    coord = AgentServiceCoordinator(
        data_dir=tmp_path,
        cache=cache,
        time_tracker=tracker,
        dns_proxy=dns,
        http_proxy=http_p,
        manage_dns_proxy=False,
        manage_comm=False,
        mono_clock=lambda: mono[0],
    )
    coord.handle_remote_command(
        {
            "action": "PAUSE_CONTROLS",
            "params": {"duration_minutes": 120},
            "command_id": "cmd_brk_1",
        }
    )
    assert coord.is_parent_break_active() is True
    assert dns.get_block_reason("tiktok.com") is None
    assert http_p.check_request("tiktok.com", "/") == (None, "")
    snap = coord.get_status_snapshot()
    assert select_tray_status_color(snap) == COLOR_OK
    assert "Đang tạm nghỉ" in format_remaining_tooltip(snap)
    tc = build_transparency_content(snap)
    assert tc.parent_break_active is True

    # Time does not advance while paused
    mono[0] += 300.0
    cycle = coord.run_once()
    assert cycle["parent_break_active"] is True
    assert tracker.active_seconds == 0.0

    # Manual early resume
    coord.handle_remote_command(
        {"action": "RESUME_CONTROLS", "command_id": "cmd_res_1"}
    )
    assert coord.is_parent_break_active() is False
    assert dns.get_block_reason("tiktok.com") == "blacklist"
    assert http_p.check_request("tiktok.com", "/")[0] == "blacklist"

    stop_res = client.delete(
        f"/api/v1/policy/{child['id']}/parent-break", headers=headers
    )
    assert stop_res.status_code == 200
    assert stop_res.json()["active"] is False
    logs2 = client.get(
        f"/api/v1/policy/{child['id']}/audit-logs", headers=headers
    ).json()
    assert any(row["action"] == "PARENT_BREAK_END" for row in logs2)


# ---------------------------------------------------------------------------
# Item 7: IP Rate Limits + RFC 6238 TOTP
# ---------------------------------------------------------------------------
def test_totp_setup_enable_login_replay_verify_and_disable() -> None:
    client = TestClient(app)
    email = f"totp_{time.time_ns()}@example.com"
    pw = "StrongPass!2026"
    headers, user = _register_and_login(client, email, password=pw)
    assert user["totp_enabled"] is False

    # Setup TOTP
    setup_res = client.post("/api/v1/auth/totp/setup", headers=headers)
    assert setup_res.status_code == 200, setup_res.text
    secret = setup_res.json()["secret"]
    assert setup_res.json()["otpauth_uri"].startswith("otpauth://totp/")

    # Enable with valid code
    valid_code = compute_totp_code(secret)
    en_res = client.post(
        "/api/v1/auth/totp/enable",
        headers=headers,
        json={"totp_code": valid_code},
    )
    assert en_res.status_code == 200
    assert en_res.json()["totp_enabled"] is True

    # Login without TOTP -> 401 TOTP_REQUIRED (no failure counted)
    no_totp = client.post(
        "/api/v1/auth/login", json={"email": email, "password": pw}
    )
    assert no_totp.status_code == 401
    assert no_totp.json()["detail"]["error_code"] == "TOTP_REQUIRED"

    # Login with valid TOTP -> 200
    ok_login = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": pw, "totp_code": valid_code},
    )
    assert ok_login.status_code == 200
    new_headers = {
        "Authorization": f"Bearer {ok_login.json()['access_token']}"
    }

    # Replay of same code in same 30s window -> rejected
    replay = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": pw, "totp_code": valid_code},
    )
    assert replay.status_code == 401
    assert replay.json()["detail"]["error_code"] == "INVALID_TOTP_CODE"

    # Verify endpoint works
    ver_ok = client.post(
        "/api/v1/auth/totp/verify",
        headers=new_headers,
        json={"totp_code": valid_code},
    )
    assert ver_ok.status_code == 200
    assert ver_ok.json()["valid"] is True

    # Disable TOTP requires password + code
    dis_res = client.post(
        "/api/v1/auth/totp/disable",
        headers=new_headers,
        json={"password": pw, "totp_code": valid_code},
    )
    assert dis_res.status_code == 200
    assert dis_res.json()["totp_enabled"] is False


def test_ip_rate_limit_on_totp_setup_returns_429() -> None:
    client = TestClient(app)
    email = f"rl_{time.time_ns()}@example.com"
    headers, _ = _register_and_login(client, email)
    statuses = [
        client.post("/api/v1/auth/totp/setup", headers=headers).status_code
        for _ in range(12)
    ]
    assert 429 in statuses
