"""
Bộ kiểm thử đơn vị cho tầng giao tiếp Agent <-> Cloud VPS (TV2 - 05/12/2026):
- agent/comm/enroll_client.py (OGK_SERVER_URL, SHA-256 fingerprint, PIN 8 số)
- agent/comm/heartbeat.py (nhịp tim 60s, UTC ClockGuard, HMAC-SHA256, batch)
- agent/comm/ws_client.py (WSS/WS xuyên NAT, exponential backoff, ACK < 5s)
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import sys
import threading
import time
import types
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any, Self

import pytest
import requests
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy import event as sa_event
from sqlalchemy.orm import Session, sessionmaker

from agent.comm import (
    AgentWebSocketClient,
    EnrollClient,
    EnrollmentError,
    HeartbeatClient,
    PolicyIntegrityError,
    build_policy_signing_payload,
    compute_backoff_seconds,
    compute_device_fingerprint,
    compute_policy_hmac_sha256,
    default_os_version,
    is_valid_hmac_hex,
    validate_pin_code,
    verify_policy_hmac_sha256,
)
from agent.comm import enroll_client as enroll_mod
from agent.comm import ws_client as ws_mod
from agent.core.clock_guard import ClockGuard
from agent.core.config import AgentConfig, AgentConfigManager
from agent.storage.local_cache import LocalCache
from server.app.api.v1.auth import login_rate_limiter
from server.app.api.v1.enroll import enrollment_pin_store
from server.app.core.security import sign_hmac_sha256
from server.app.db.base import Base
from server.app.db.session import get_db, set_sqlite_pragma
from server.app.main import app


def _xor_protect(data: bytes) -> bytes:
    return bytes(b ^ 0x5A for b in data)


class _FakeResponse:
    def __init__(
        self, status_code: int, body: Any = None, bad_json: bool = False
    ) -> None:
        self.status_code = status_code
        self._body = body
        self._bad_json = bad_json

    def json(self) -> Any:
        if self._bad_json:
            raise ValueError("Invalid JSON")
        return self._body


def _make_cfg_manager(
    tmp_path: Path, env: Mapping[str, str] | None = None
) -> AgentConfigManager:
    return AgentConfigManager(
        tmp_path / "config.json",
        protect_fn=_xor_protect,
        unprotect_fn=_xor_protect,
        env=env or {},
    )


def _sample_policy(secret: str, version: int = 2) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": version,
        "child_id": 7,
        "policy_version": version,
        "daily_limit_minutes": 90,
        "weekend_limit_minutes": 150,
        "schedule_matrix": "1" * 336,
        "blocked_app_hashes": ["a1" * 32],
        "safesearch_enforced": True,
        "blocked_domains": ["tiktok.com"],
        "whitelist_domains": ["111.vn"],
    }
    base["hmac_signature"] = sign_hmac_sha256(
        build_policy_signing_payload(base), secret_key=secret
    )
    return base


def test_enroll_client_helpers_errors_and_persistence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Kiểm tra PIN 8 số, fingerprint SHA-256, pair Cloud/Local & refresh."""
    assert validate_pin_code(" 01234567 ") == "01234567"
    with pytest.raises(ValueError, match="8 numeric"):
        validate_pin_code("12345")
    with pytest.raises(ValueError, match="8 numeric"):
        validate_pin_code("1234abcd")

    # _read_windows_machine_guid (Windows OK, OSError, POSIX)
    class _FakeKey:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

    fake_winreg = types.SimpleNamespace(
        HKEY_LOCAL_MACHINE=1,
        OpenKey=lambda _h, _p: _FakeKey(),
        QueryValueEx=lambda _k, _v: ("GUID-1234", 1),
    )
    monkeypatch.setitem(sys.modules, "winreg", fake_winreg)
    assert enroll_mod._read_windows_machine_guid(os_name="nt") == "GUID-1234"

    bad_winreg = types.SimpleNamespace(
        HKEY_LOCAL_MACHINE=1,
        OpenKey=lambda _h, _p: (_ for _ in ()).throw(OSError("denied")),
    )
    monkeypatch.setitem(sys.modules, "winreg", bad_winreg)
    assert enroll_mod._read_windows_machine_guid(os_name="nt") == ""
    assert enroll_mod._read_windows_machine_guid(os_name="posix") == ""

    fp1 = compute_device_fingerprint(
        machine_guid="abc",
        hostname="PC-AN",
        mac_address="001122334455",
        cpu_arch="AMD64",
        system_name="Windows",
    )
    fp2 = compute_device_fingerprint(
        machine_guid="ABC",
        hostname="pc-an",
        mac_address="001122334455",
        cpu_arch="amd64",
        system_name="windows",
    )
    assert fp1 == fp2 and len(fp1) == 64 and fp1 != "0" * 64
    assert len(compute_device_fingerprint()) == 64
    assert len(default_os_version()) > 0

    with pytest.raises(ValueError, match="timeout_sec"):
        EnrollClient(timeout_sec=0)

    monkeypatch.setenv("PROGRAMDATA", str(tmp_path))
    _ = EnrollClient()

    cfg_mgr = _make_cfg_manager(
        tmp_path, env={"OGK_SERVER_URL": "https://ogk.myvps.vn"}
    )
    captured_calls: list[tuple[str, dict[str, Any]]] = []

    def _ok_post(
        url: str, *, json: dict[str, Any], **_kw: Any
    ) -> _FakeResponse:
        captured_calls.append((url, json))
        if url.endswith("/enroll/pair"):
            return _FakeResponse(
                200,
                {
                    "device_id": "dev_abc123",
                    "child_id": 3,
                    "hostname": json["hostname"],
                    "os_version": json["os_version"],
                    "access_token": "acc_1",
                    "refresh_token": "ref_1",
                    "expires_in": 900,
                    "policy_version": 2,
                    "hmac_secret": "shared_hmac_secret",
                },
            )
        return _FakeResponse(
            200,
            {
                "access_token": "acc_2",
                "refresh_token": "ref_2",
                "hmac_secret": "shared_hmac_secret",
            },
        )

    client = EnrollClient(cfg_mgr, http_post=_ok_post)
    with pytest.raises(EnrollmentError) as missing_ref:
        client.refresh_tokens()
    assert missing_ref.value.error_code == "MISSING_REFRESH_TOKEN"

    res = client.pair("84920153")
    assert res.device_id == "dev_abc123"
    assert res.server_url == "https://ogk.myvps.vn"
    assert res.hmac_secret == "shared_hmac_secret"
    assert captured_calls[0][0] == "https://ogk.myvps.vn/api/v1/enroll/pair"

    saved = cfg_mgr.load()
    assert saved.access_token == "acc_1"
    assert saved.refresh_token == "ref_1"
    raw_json = (tmp_path / "config.json").read_text(encoding="utf-8")
    assert "dpapi:" in raw_json and "acc_1" not in raw_json

    # Refresh token có device_fingerprint
    refreshed = client.refresh_tokens(device_fingerprint=fp1)
    assert refreshed.access_token == "acc_2"
    assert refreshed.refresh_token == "ref_2"

    # A different enrollment must never inherit the previous signing key.
    client_no_hmac = EnrollClient(
        cfg_mgr,
        http_post=lambda _u, **_kw: _FakeResponse(
            200,
            {
                "device_id": "dev_local",
                "child_id": 4,
                "access_token": "acc_l",
                "refresh_token": "ref_l",
            },
        ),
    )
    res_local = client_no_hmac.pair(
        "11223344",
        server_url="http://127.0.0.1:8000/",
        device_fingerprint=fp1,
        hostname="LAPTOP",
        os_version="Windows 11",
    )
    assert res_local.server_url == "http://127.0.0.1:8000"
    assert res_local.hmac_secret is None
    assert cfg_mgr.load().hmac_secret is None
    stale_client = EnrollClient(
        cfg_mgr,
        http_post=lambda *_a, **_kw: _FakeResponse(
            200, {"device_id": "dev_abc123"}
        ),
    )
    with pytest.raises(EnrollmentError, match="Device changed"):
        stale_client.refresh_tokens()

    # Các nhánh lỗi mạng, HTTP error detail (dict/str/bad json), payload thiếu
    def _raise_net(_u: str, **_kw: Any) -> Any:
        raise requests.ConnectionError("offline")

    with pytest.raises(EnrollmentError) as e_net:
        EnrollClient(cfg_mgr, http_post=_raise_net).pair("11223344")
    assert e_net.value.error_code == "SERVER_UNREACHABLE"

    with pytest.raises(EnrollmentError) as e_dict:
        EnrollClient(
            cfg_mgr,
            http_post=lambda _u, **_kw: _FakeResponse(
                400,
                {
                    "detail": {
                        "error_code": "PIN_EXPIRED_OR_INVALID",
                        "message": "Expired",
                    }
                },
            ),
        ).pair("11223344")
    assert e_dict.value.error_code == "PIN_EXPIRED_OR_INVALID"
    assert e_dict.value.status_code == 400

    with pytest.raises(EnrollmentError, match="plain detail"):
        EnrollClient(
            cfg_mgr,
            http_post=lambda _u, **_kw: _FakeResponse(
                409, {"detail": "plain detail"}
            ),
        ).pair("11223344")

    with pytest.raises(EnrollmentError, match="HTTP 502"):
        EnrollClient(
            cfg_mgr,
            http_post=lambda _u, **_kw: _FakeResponse(502, bad_json=True),
        ).pair("11223344")

    with pytest.raises(EnrollmentError, match="Invalid JSON"):
        EnrollClient(
            cfg_mgr,
            http_post=lambda _u, **_kw: _FakeResponse(200, bad_json=True),
        ).pair("11223344")

    with pytest.raises(EnrollmentError, match="JSON object"):
        EnrollClient(
            cfg_mgr,
            http_post=lambda _u, **_kw: _FakeResponse(200, ["not-dict"]),
        ).pair("11223344")

    with pytest.raises(EnrollmentError) as e_inc:
        EnrollClient(
            cfg_mgr,
            http_post=lambda _u, **_kw: _FakeResponse(200, {"device_id": "d"}),
        ).pair("11223344")
    assert e_inc.value.error_code == "INCOMPLETE_ENROLL_RESPONSE"

    with pytest.raises(EnrollmentError) as e_ref_inc:
        EnrollClient(
            cfg_mgr,
            http_post=lambda _u, **_kw: _FakeResponse(200, {}),
        ).refresh_tokens()
    assert e_ref_inc.value.error_code == "INCOMPLETE_REFRESH_RESPONSE"


def test_heartbeat_hmac_clock_policy_batch_and_loop(tmp_path: Path) -> None:
    """Kiểm tra nhịp tim 60s, khớp HMAC server, ClockGuard & batch retry."""
    secret = "super_hmac_secret_key_2026_test"
    policy_v2 = _sample_policy(secret, version=2)

    assert is_valid_hmac_hex(123) is False
    assert is_valid_hmac_hex("xyz") is False
    with pytest.raises(ValueError, match="empty"):
        compute_policy_hmac_sha256(policy_v2, "")
    assert verify_policy_hmac_sha256(policy_v2, secret) is True
    assert verify_policy_hmac_sha256(policy_v2, "") is False
    assert (
        verify_policy_hmac_sha256({"hmac_signature": "a" * 64}, secret)
        is False
    )

    tampered = dict(policy_v2, daily_limit_minutes=999)
    assert verify_policy_hmac_sha256(tampered, secret) is False
    tampered_domain = dict(policy_v2, blocked_domains=["evil.example"])
    assert verify_policy_hmac_sha256(tampered_domain, secret) is False
    tampered_wl = dict(policy_v2, whitelist_domains=["fake.example"])
    assert verify_policy_hmac_sha256(tampered_wl, secret) is False

    cfg_mgr = _make_cfg_manager(tmp_path)
    cache = LocalCache(tmp_path / "agent.db")

    with pytest.raises(ValueError, match="interval_sec"):
        HeartbeatClient(cfg_mgr, cache, interval_sec=0)
    with pytest.raises(ValueError, match="timeout_sec"):
        HeartbeatClient(cfg_mgr, cache, timeout_sec=-1)

    # Chưa enroll -> sync_policy trả None, flush_events trả 0
    unenrolled = HeartbeatClient(cfg_mgr, cache)
    assert unenrolled.interval_sec == 60.0
    assert unenrolled.sync_policy() is None
    assert unenrolled.flush_events().batches_sent == 0

    cfg_mgr.save(
        AgentConfig(
            server_url="https://ogk.myvps.vn",
            device_id="dev_01",
            access_token="expired_tok",
            refresh_token="ref_tok",
            hmac_secret=secret,
        )
    )
    cache.enqueue_event("web_blocked", "tiktok.com")

    clock_tamper_hits: list[Any] = []
    policy_updates: list[dict[str, Any]] = []
    guard = ClockGuard(
        cache=cache,
        wall_clock=lambda: 1_764_921_600.0,  # 2025-12-05T08:00:00Z
        monotonic_clock=lambda: 100.0,
    )

    state: dict[str, Any] = {
        "policy_calls": 0,
        "batch_calls": 0,
        "health_mode": "ok",
    }

    def _fake_get(url: str, **kw: Any) -> _FakeResponse:
        if url.endswith("/health"):
            mode = state["health_mode"]
            if mode == "http503":
                return _FakeResponse(503, {})
            if mode == "neterr":
                raise requests.Timeout("timed out")
            if mode == "nondict":
                return _FakeResponse(200, [])
            if mode == "unhealthy":
                return _FakeResponse(200, {"status": "unhealthy"})
            if mode == "tamper":
                return _FakeResponse(
                    200,
                    {
                        "status": "healthy",
                        "timestamp": "2025-12-05T11:00:00Z",
                    },
                )
            return _FakeResponse(
                200,
                {
                    "status": "healthy",
                    "timestamp": "2025-12-05T08:00:05Z",
                },
            )
        state["policy_calls"] += 1
        auth = kw["headers"]["Authorization"]
        if auth == "Bearer expired_tok":
            return _FakeResponse(401, {})
        assert kw["headers"]["X-Device-Fingerprint"] == "a1" * 32
        return _FakeResponse(200, policy_v2)

    def _fake_post(_url: str, **kw: Any) -> _FakeResponse:
        state["batch_calls"] += 1
        assert kw["json"]["idempotency_key"]
        return _FakeResponse(
            200, {"status": "ACCEPTED", "deduplicated": False}
        )

    def _refresh() -> AgentConfig:
        return cfg_mgr.update_tokens(
            access_token="fresh_tok", refresh_token="ref_tok_2"
        )

    hb = HeartbeatClient(
        cfg_mgr,
        cache,
        clock_guard=guard,
        interval_sec=0.005,
        device_fingerprint="A1" * 32,
        http_get=_fake_get,
        http_post=_fake_post,
        refresh_token_fn=_refresh,
        on_policy_updated=policy_updates.append,
        on_clock_tamper=clock_tamper_hits.append,
    )

    # Nhịp tim đầy đủ: /health OK -> 401 refresh -> lưu policy v2 -> ack event
    res = hb.run_once()
    assert res.server_online is True
    assert res.policy_updated is True
    assert res.policy_version == 2
    assert res.policy_rejected is False
    assert res.flush_result.batches_sent == 1
    assert res.flush_result.events_acked == 1
    assert len(policy_updates) == 1
    assert cache.count_pending_events() == 0

    # Gọi lại cùng version -> không ghi lại (policy_updated=False)
    res_same = hb.run_once()
    assert res_same.policy_updated is False
    # Force reload
    assert hb.sync_policy(force=True) is not None

    # Các nhánh lỗi /health
    for mode in ("http503", "neterr", "nondict", "unhealthy"):
        state["health_mode"] = mode
        r_bad = hb.run_once()
        assert r_bad.server_online is False and r_bad.error
    state["health_mode"] = "tamper"
    assert hb.check_health_and_sync_clock()[0] is True
    assert len(clock_tamper_hits) == 1
    state["health_mode"] = "ok"

    # Policy bị sửa giả mạo -> TỪ CHỐI lưu vào local_cache
    bad_pol = dict(_sample_policy(secret, version=3), daily_limit_minutes=777)
    hb_tamper = HeartbeatClient(
        cfg_mgr,
        cache,
        clock_guard=guard,
        http_get=lambda u, **_kw: (
            _FakeResponse(200, {"status": "healthy"})
            if u.endswith("/health")
            else _FakeResponse(200, bad_pol)
        ),
        http_post=_fake_post,
    )
    r_rej = hb_tamper.run_once()
    assert r_rej.policy_rejected is True
    assert cache.get_policy_version() == 2

    # Lỗi HTTP / non-dict khi tải policy
    hb_pol_err = HeartbeatClient(
        cfg_mgr,
        cache,
        clock_guard=guard,
        http_get=lambda u, **_kw: (
            _FakeResponse(200, {"status": "healthy"})
            if u.endswith("/health")
            else _FakeResponse(500, {})
        ),
        http_post=_fake_post,
    )
    assert "HTTP 500" in hb_pol_err.run_once().error
    hb_pol_list = HeartbeatClient(
        cfg_mgr,
        cache,
        clock_guard=guard,
        http_get=lambda _u, **_kw: _FakeResponse(200, ["bad"]),
        http_post=_fake_post,
    )
    with pytest.raises(ValueError, match="JSON object"):
        hb_pol_list.sync_policy()

    # Thiếu hmac_secret: require_hmac=True từ chối, require_hmac=False kiểm hex
    cfg_no_sec = _make_cfg_manager(tmp_path / "nosec")
    cfg_no_sec.save(
        AgentConfig(
            server_url="https://ogk.myvps.vn",
            device_id="dev_02",
            access_token="tok",
            hmac_secret=None,
        )
    )
    cache2 = LocalCache(tmp_path / "nosec.db")
    pol_v1 = _sample_policy(secret, version=1)
    hb_strict = HeartbeatClient(
        cfg_no_sec,
        cache2,
        require_hmac=True,
        http_get=lambda _u, **_kw: _FakeResponse(200, pol_v1),
    )
    with pytest.raises(PolicyIntegrityError, match="Missing hmac_secret"):
        hb_strict.sync_policy()

    hb_relaxed = HeartbeatClient(
        cfg_no_sec,
        cache2,
        require_hmac=False,
        http_get=lambda _u, **_kw: _FakeResponse(
            200, dict(pol_v1, hmac_signature="not-hex")
        ),
    )
    with pytest.raises(PolicyIntegrityError, match="invalid SHA-256 hex"):
        hb_relaxed.sync_policy()

    hb_relaxed_ok = HeartbeatClient(
        cfg_no_sec,
        cache2,
        require_hmac=False,
        http_get=lambda _u, **_kw: _FakeResponse(200, pol_v1),
    )
    assert hb_relaxed_ok.sync_policy() is not None

    # Flush events: lỗi mạng & 422 giữ idempotency_key, dedup & bad json
    cache.enqueue_event("app_usage", "code.exe", duration_sec=60)
    first_peek = cache.peek_pending_batch()
    assert first_peek is not None
    expected_key = first_peek[0]

    hb_net = HeartbeatClient(
        cfg_mgr,
        cache,
        http_get=lambda _u, **_kw: _FakeResponse(200, {"status": "healthy"}),
        http_post=lambda _u, **_kw: (_ for _ in ()).throw(OSError("down")),
    )
    r_flush_net = hb_net.flush_events()
    assert r_flush_net.stopped_on_error is True
    assert cache.count_pending_events() == 1

    seen_keys: list[str] = []

    def _reject_503(_u: str, **kw: Any) -> _FakeResponse:
        seen_keys.append(kw["json"]["idempotency_key"])
        return _FakeResponse(503, {})

    hb_503 = HeartbeatClient(
        cfg_mgr,
        cache,
        http_get=lambda u, **_kw: (
            _FakeResponse(200, {"status": "healthy"})
            if u.endswith("/health")
            else _FakeResponse(200, policy_v2)
        ),
        http_post=_reject_503,
    )
    r_503 = hb_503.run_once()
    assert "HTTP 503" in r_503.error
    assert seen_keys == [expected_key]

    hb_dedup = HeartbeatClient(
        cfg_mgr,
        cache,
        http_post=lambda _u, **_kw: _FakeResponse(200, {"deduplicated": True}),
    )
    r_dup = hb_dedup.flush_events()
    assert r_dup.deduplicated_batches == 1 and r_dup.events_acked == 1

    # Chống tắc hàng đợi (Head-of-line blocking) khi gặp HTTP 422:
    # 1) Lô 1 phần tử lỗi -> drop & tiếp tục đẩy lô hợp lệ phía sau
    rejected_log: list[tuple[str, int, str]] = []
    cache.enqueue_event("dns_tampered", "network_adapter", duration_sec=0)
    cache.enqueue_event("web_blocked", "tiktok.com", duration_sec=0)

    def _post_422_single(_u: str, **kw: Any) -> _FakeResponse:
        evs = kw["json"]["events"]
        if any(e["event_type"] == "dns_tampered" for e in evs):
            return _FakeResponse(422, {})
        return _FakeResponse(200, {})

    hb_422_single = HeartbeatClient(
        cfg_mgr,
        cache,
        http_post=_post_422_single,
        on_batch_rejected=lambda k, evs, m: rejected_log.append(
            (k, len(evs), m)
        ),
    )
    r_s = hb_422_single.flush_events(batch_limit=1)
    assert r_s.stopped_on_error is False
    assert r_s.events_dropped == 1 and r_s.events_acked == 1
    assert "HTTP 422" in r_s.error and len(rejected_log) == 1
    assert cache.count_pending_events() == 0

    # 2) Lô trộn lỗi + hợp lệ -> salvage cứu sự kiện hợp lệ (dedup & bad JSON)
    cache.enqueue_event("dns_tampered", "network_adapter", duration_sec=0)
    cache.enqueue_event("web_blocked", "tiktok.com", duration_sec=0)
    cache.enqueue_event("web_usage", "wikipedia.org", duration_sec=10)

    def _post_422_mixed(_u: str, **kw: Any) -> _FakeResponse:
        evs = kw["json"]["events"]
        if len(evs) > 1 or evs[0]["event_type"] == "dns_tampered":
            return _FakeResponse(422, {})
        if evs[0]["event_type"] == "web_blocked":
            return _FakeResponse(200, {"deduplicated": True})
        return _FakeResponse(200, bad_json=True)

    hb_422_mix = HeartbeatClient(cfg_mgr, cache, http_post=_post_422_mixed)
    r_mix = hb_422_mix.flush_events(batch_limit=10)
    assert r_mix.stopped_on_error is False
    assert r_mix.batches_sent == 1 and r_mix.events_acked == 2
    assert r_mix.deduplicated_batches == 1 and r_mix.events_dropped == 1
    assert cache.count_pending_events() == 0

    # 3) Salvage gặp lỗi tạm thời (503 / OSError) -> giữ batch để retry an toàn
    cache.enqueue_event("dns_tampered", "network_adapter", duration_sec=0)
    cache.enqueue_event("web_blocked", "tiktok.com", duration_sec=0)
    hb_422_503 = HeartbeatClient(
        cfg_mgr,
        cache,
        http_post=lambda _u, **kw: (
            _FakeResponse(422, {})
            if len(kw["json"]["events"]) > 1
            else _FakeResponse(503, {})
        ),
    )
    r_m503 = hb_422_503.flush_events(batch_limit=10)
    assert r_m503.stopped_on_error is True and "HTTP 503" in r_m503.error
    assert cache.count_pending_events() == 2

    def _post_422_then_err(_u: str, **kw: Any) -> _FakeResponse:
        if len(kw["json"]["events"]) > 1:
            return _FakeResponse(422, {})
        raise OSError("salvage down")

    hb_422_err = HeartbeatClient(cfg_mgr, cache, http_post=_post_422_then_err)
    assert hb_422_err.flush_events(batch_limit=10).stopped_on_error is True
    assert hb_422_mix.flush_events(batch_limit=10).events_dropped == 1

    cache.enqueue_event("web_usage", "wikipedia.org", duration_sec=30)
    hb_bad_json_ack = HeartbeatClient(
        cfg_mgr,
        cache,
        http_post=lambda _u, **_kw: _FakeResponse(200, bad_json=True),
    )
    assert hb_bad_json_ack.flush_events().events_acked == 1

    # as_comm_sync_callback & background loop
    cb_err = hb_pol_err.as_comm_sync_callback()
    assert cb_err(cfg_mgr.load()) is None
    cb_ok = hb.as_comm_sync_callback()
    assert cb_ok(cfg_mgr.load()) is None

    # /health timestamp sai định dạng không làm sập nhịp tim
    hb_bad_ts = HeartbeatClient(
        cfg_mgr,
        cache,
        clock_guard=guard,
        http_get=lambda _u, **_kw: _FakeResponse(
            200, {"status": "healthy", "timestamp": "not-a-timestamp"}
        ),
    )
    ok_ts, clk_ts, err_ts = hb_bad_ts.check_health_and_sync_clock()
    assert ok_ts is True and clk_ts is None and err_ts == ""

    # EnrollmentError (RuntimeError) khi refresh 401 được bắt an toàn
    def _fail_refresh() -> AgentConfig:
        raise EnrollmentError("refresh failed", status_code=401)

    hb_ref_err = HeartbeatClient(
        cfg_mgr,
        cache,
        http_get=lambda u, **_kw: (
            _FakeResponse(200, {"status": "healthy"})
            if u.endswith("/health")
            else _FakeResponse(401, {})
        ),
        http_post=lambda _u, **_kw: _FakeResponse(200, {}),
        refresh_token_fn=_fail_refresh,
    )
    assert "refresh failed" in hb_ref_err.run_once().error
    assert hb_ref_err.as_comm_sync_callback()(cfg_mgr.load()) is None

    # as_comm_sync_callback dùng token mới nhất sau refresh khi flush_events
    cache.enqueue_event("web_usage", "khanacademy.org", duration_sec=15)
    seen_post_auth: list[str] = []
    pol_calls = {"n": 0}

    def _get_refresh_once(_u: str, **_kw: Any) -> _FakeResponse:
        pol_calls["n"] += 1
        if pol_calls["n"] == 1:
            return _FakeResponse(401, {})
        return _FakeResponse(200, policy_v2)

    def _save_rotated_token() -> AgentConfig:
        return cfg_mgr.update_tokens(
            access_token="rotated_tok", refresh_token="rotated_ref"
        )

    def _capture_post(_u: str, **kw: Any) -> _FakeResponse:
        seen_post_auth.append(str(kw["headers"]["Authorization"]))
        return _FakeResponse(200, {})

    stale_cfg = cfg_mgr.load()
    hb_rot = HeartbeatClient(
        cfg_mgr,
        cache,
        http_get=_get_refresh_once,
        http_post=_capture_post,
        refresh_token_fn=_save_rotated_token,
    )
    assert hb_rot.as_comm_sync_callback()(stale_cfg) is None
    assert seen_post_auth == ["Bearer rotated_tok"]

    assert hb.run_loop(max_cycles=2) == 2
    hb.start()
    hb.start()
    assert hb.is_running is True
    time.sleep(0.02)
    hb.stop(timeout_sec=1.0)
    assert hb.is_running is False
    hb.stop(timeout_sec=1.0)


def test_ws_client_backoff_commands_ack_and_thread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Kiểm tra WSS/WS xuyên NAT, backoff nối lại, PONG UTC & ACK < 5s."""
    assert compute_backoff_seconds(1024, max_delay=10.0) == 10.0
    assert compute_backoff_seconds(0, base_delay=1.0, max_delay=10.0) == 1.0
    assert compute_backoff_seconds(2, base_delay=1.0, max_delay=10.0) == 4.0
    assert compute_backoff_seconds(5, base_delay=1.0, max_delay=10.0) == 10.0
    with pytest.raises(ValueError, match="non-negative"):
        compute_backoff_seconds(-1)

    fake_ws_mod = types.SimpleNamespace(connect=lambda url, **kw: (url, kw))
    monkeypatch.setitem(sys.modules, "websockets", fake_ws_mod)
    assert (
        ws_mod._default_ws_connect("wss://x", ping_interval=5)[0] == "wss://x"
    )

    cfg_mgr = _make_cfg_manager(tmp_path)
    cfg_mgr.save(
        AgentConfig(
            server_url="https://ogk.myvps.vn",
            device_id="dev_ws_1",
            access_token="jwt_dev",
        )
    )
    with pytest.raises(ValueError, match="ping_interval_sec"):
        AgentWebSocketClient(cfg_mgr, lambda _m: {}, ping_interval_sec=0)
    with pytest.raises(ValueError, match="backoff"):
        AgentWebSocketClient(
            cfg_mgr, lambda _m: {}, backoff_base_sec=5, backoff_max_sec=2
        )
    with pytest.raises(ValueError, match="backoff_factor"):
        AgentWebSocketClient(cfg_mgr, lambda _m: {}, backoff_factor=0.5)

    guard = ClockGuard(
        wall_clock=lambda: 1_764_921_600.0, monotonic_clock=lambda: 10.0
    )
    received: list[str] = []
    statuses: list[str] = []

    def _sync_handler(msg: Mapping[str, Any]) -> Mapping[str, Any]:
        action = str(msg["action"])
        received.append(action)
        if action == "UNLOCK":
            raise RuntimeError("unlock error")
        return {"command_id": msg.get("command_id", ""), "status": "EXECUTED"}

    client = AgentWebSocketClient(
        cfg_mgr,
        _sync_handler,
        clock_guard=guard,
        verify_tls=False,
        on_status_change=statuses.append,
    )
    assert client.status == "DISCONNECTED"
    cfg = cfg_mgr.load()
    wss_kw = client.build_connect_kwargs(cfg, cfg.ws_commands_url())
    assert (
        "ssl" in wss_kw
        and wss_kw["additional_headers"]["Authorization"] == "Bearer jwt_dev"
    )
    client_verify = AgentWebSocketClient(
        cfg_mgr, _sync_handler, verify_tls=True
    )
    assert "ssl" in client_verify.build_connect_kwargs(
        cfg, "wss://ogk.myvps.vn/ws/commands"
    )
    assert "ssl" not in client_verify.build_connect_kwargs(
        AgentConfig(server_url="http://127.0.0.1:8000"),
        "ws://127.0.0.1:8000/ws/commands",
    )

    async def _exercise_messages() -> None:
        assert await client.process_raw_message(b"not-json") is None
        assert await client.process_raw_message("[1, 2]") is None
        assert (
            await client.process_raw_message(
                json.dumps(
                    {"type": "PONG", "server_time": "2025-12-05T08:00:02Z"}
                )
            )
            is None
        )
        assert (
            await client.process_raw_message(json.dumps({"type": "INFO"}))
            is None
        )

        bad_ack = await client.process_raw_message(
            json.dumps({"action": "DROP_ALL", "command_id": "c0"})
        )
        assert bad_ack is not None
        assert json.loads(bad_ack)["status"] == "FAILED"

        lock_ack = await client.process_raw_message(
            json.dumps(
                {
                    "type": "EMERGENCY_COMMAND",
                    "action": "LOCK_NOW",
                    "params": {"command_id": "c1", "reason": "Bedtime"},
                }
            )
        )
        assert lock_ack is not None
        parsed_lock = json.loads(lock_ack)
        assert parsed_lock["type"] == "ACK"
        assert parsed_lock["status"] == "EXECUTED"
        assert parsed_lock["execution_latency_ms"] < 5000.0

        err_ack = await client.process_raw_message(
            json.dumps({"action": "UNLOCK", "command_id": "c2"})
        )
        assert err_ack is not None
        assert json.loads(err_ack)["status"] == "FAILED"

        # Async handler + SLA warning (>= 5000ms)
        async def _async_handler(_m: Mapping[str, Any]) -> dict[str, Any]:
            return {"status": "EXECUTED", "execution_latency_ms": 6000.0}

        async_client = AgentWebSocketClient(cfg_mgr, _async_handler)
        slow_ack = await async_client.process_raw_message(
            json.dumps({"action": "GRANT_TIME", "command_id": "c3"})
        )
        assert slow_ack is not None
        assert json.loads(slow_ack)["execution_latency_ms"] == 6000.0

        purge_ack = await async_client.process_raw_message(
            json.dumps({"action": "PURGE_LOCAL_DATA", "command_id": "c4"})
        )
        assert purge_ack is not None
        assert json.loads(purge_ack)["status"] == "EXECUTED"

    asyncio.run(_exercise_messages())
    assert received == ["LOCK_NOW", "UNLOCK"]

    # Giả lập rớt mạng (attempt 1) -> reconnect -> PING -> nhận lệnh -> stop
    sent_frames: list[str] = []
    connect_calls = {"n": 0}
    stop_evt_box: dict[str, asyncio.Event] = {}

    class _FakeWS:
        def __init__(self) -> None:
            self._step = 0

        async def recv(self) -> str:
            self._step += 1
            if self._step == 2:
                return json.dumps(
                    {"action": "SYNC_POLICY", "command_id": "cs"}
                )
            if self._step >= 3:
                stop_evt_box["evt"].set()
            pending: asyncio.Future[str] = (
                asyncio.get_running_loop().create_future()
            )
            return await pending

        async def send(self, frame: str) -> None:
            sent_frames.append(frame)

    @contextlib.asynccontextmanager
    async def _fake_connect(_url: str, **_kw: Any) -> Any:
        connect_calls["n"] += 1
        if connect_calls["n"] == 1:
            raise OSError("Wi-Fi switched")
        yield _FakeWS()

    async def _run_reconnect() -> None:
        evt = asyncio.Event()
        stop_evt_box["evt"] = evt
        rc_client = AgentWebSocketClient(
            cfg_mgr,
            lambda m: {
                "status": "EXECUTED",
                "command_id": m.get("command_id", ""),
            },
            connect_fn=_fake_connect,
            ping_interval_sec=0.01,
            backoff_base_sec=0.01,
            backoff_max_sec=0.05,
            on_status_change=statuses.append,
        )
        attempts = await rc_client.run(stop_event=evt, max_attempts=5)
        assert attempts == 2
        assert rc_client.reconnect_count == 1

        # max_attempts dừng ngay khi toàn lỗi
        fail_client = AgentWebSocketClient(
            cfg_mgr,
            lambda _m: {"status": "EXECUTED"},
            connect_fn=_always_fail_connect,
            ping_interval_sec=0.01,
            backoff_base_sec=0.005,
            backoff_max_sec=0.01,
        )
        assert await fail_client.run(max_attempts=2) == 2

        # Pre-hit max_attempts=0
        assert await fail_client.run(max_attempts=0) == 0

    @contextlib.asynccontextmanager
    async def _always_fail_connect(_url: str, **_kw: Any) -> Any:
        raise OSError("offline")
        yield  # pragma: no cover

    asyncio.run(_run_reconnect())
    assert any('"PING"' in f for f in sent_frames)
    assert any('"ACK"' in f and '"cs"' in f for f in sent_frames)

    # Background thread start/stop
    reconnecting = threading.Event()
    bg_client = AgentWebSocketClient(
        cfg_mgr,
        lambda _m: {"status": "EXECUTED"},
        connect_fn=_always_fail_connect,
        ping_interval_sec=0.05,
        backoff_base_sec=0.05,
        backoff_max_sec=0.1,
        on_status_change=lambda status: (
            reconnecting.set() if status == "RECONNECTING" else None
        ),
    )
    bg_client.start()
    bg_client.start()
    assert bg_client.is_running is True
    try:
        assert reconnecting.wait(5)
    finally:
        bg_client.stop(timeout_sec=5.0)
    assert bg_client.is_running is False


def test_ws_stop_during_loop_creation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    creating = threading.Event()
    release = threading.Event()
    new_loop = asyncio.new_event_loop

    def delayed_loop() -> asyncio.AbstractEventLoop:
        creating.set()
        release.wait(5)
        return new_loop()

    monkeypatch.setattr(asyncio, "new_event_loop", delayed_loop)
    statuses: list[str] = []
    client = AgentWebSocketClient(
        _make_cfg_manager(tmp_path),
        lambda _: {},
        on_status_change=statuses.append,
    )
    client.start()
    try:
        assert creating.wait(5)
        client.stop(timeout_sec=0)
        assert client.is_running
    finally:
        release.set()
    worker = client._thread
    assert worker is not None
    worker.join(timeout=5)
    assert not worker.is_alive()
    assert statuses == ["DISCONNECTED"]


def test_ws_client_jwt_refresh_on_auth_rejection(tmp_path: Path) -> None:
    """Kiểm tra nhận diện lỗi auth WS & tự động refresh JWT sau 15 phút."""
    cfg_mgr = _make_cfg_manager(tmp_path)
    cfg_mgr.save(
        AgentConfig(
            server_url="https://ogk.myvps.vn",
            device_id="dev_ws_auth",
            access_token="jwt_dev",
            refresh_token="ref_old",
        )
    )

    class _AuthErr(Exception):
        def __init__(self, **attrs: Any) -> None:
            super().__init__("auth rejected")
            for key, val in attrs.items():
                setattr(self, key, val)

    assert ws_mod._is_ws_auth_error(_AuthErr(status_code=401)) is True
    assert (
        ws_mod._is_ws_auth_error(
            _AuthErr(response=types.SimpleNamespace(status_code=403))
        )
        is True
    )
    assert (
        ws_mod._is_ws_auth_error(
            _AuthErr(rcvd=types.SimpleNamespace(code=1008))
        )
        is True
    )
    assert ws_mod._is_ws_auth_error(_AuthErr(code=4401)) is True
    assert ws_mod._is_ws_auth_error(OSError("network")) is False

    seen_ws_auth: list[str] = []
    refresh_calls = {"n": 0}

    def _rotate_ws_jwt() -> AgentConfig:
        refresh_calls["n"] += 1
        return cfg_mgr.update_tokens(
            access_token="jwt_refreshed", refresh_token="ref_new"
        )

    async def _run_jwt_refresh_ws() -> None:
        stop_auth = asyncio.Event()

        class _AuthAwareWS:
            async def recv(self) -> str:
                stop_auth.set()
                pending: asyncio.Future[str] = (
                    asyncio.get_running_loop().create_future()
                )
                return await pending

            async def send(self, _frame: str) -> None:
                return None  # pragma: no cover

        @contextlib.asynccontextmanager
        async def _auth_connect(_url: str, **kw: Any) -> Any:
            auth_hdr = str(
                kw.get("additional_headers", {}).get("Authorization", "")
            )
            seen_ws_auth.append(auth_hdr)
            if auth_hdr != "Bearer jwt_refreshed":
                raise _AuthErr(rcvd=types.SimpleNamespace(code=1008))
            yield _AuthAwareWS()

        auth_client = AgentWebSocketClient(
            cfg_mgr,
            lambda _m: {"status": "EXECUTED"},
            connect_fn=_auth_connect,
            refresh_token_fn=_rotate_ws_jwt,
            ping_interval_sec=0.05,
            backoff_base_sec=0.005,
            backoff_max_sec=0.01,
        )
        attempts = await auth_client.run(stop_event=stop_auth, max_attempts=3)
        assert attempts == 2
        assert refresh_calls["n"] == 1
        assert seen_ws_auth == ["Bearer jwt_dev", "Bearer jwt_refreshed"]

        # Nhánh refresh_token_fn=None và refresh_token_fn ném lỗi đều an toàn
        @contextlib.asynccontextmanager
        async def _always_1008(_url: str, **_kw: Any) -> Any:
            raise _AuthErr(code=1008)
            yield  # pragma: no cover

        no_ref_client = AgentWebSocketClient(
            cfg_mgr,
            lambda _m: {"status": "EXECUTED"},
            connect_fn=_always_1008,
            ping_interval_sec=0.05,
            backoff_base_sec=0.005,
            backoff_max_sec=0.01,
        )
        assert await no_ref_client.run(max_attempts=1) == 1

        def _broken_refresh() -> AgentConfig:
            raise RuntimeError("refresh endpoint down")

        err_ref_client = AgentWebSocketClient(
            cfg_mgr,
            lambda _m: {"status": "EXECUTED"},
            connect_fn=_always_1008,
            refresh_token_fn=_broken_refresh,
            ping_interval_sec=0.05,
            backoff_base_sec=0.005,
            backoff_max_sec=0.01,
        )
        assert await err_ref_client.run(max_attempts=1) == 1

    asyncio.run(_run_jwt_refresh_ws())


def test_comm_end_to_end_against_fastapi_server(tmp_path: Path) -> None:
    """Tích hợp EnrollClient + HeartbeatClient với FastAPI server thật."""
    db_file = tmp_path / "e2e_comm.db"
    engine = create_engine(
        f"sqlite:///{db_file}", connect_args={"check_same_thread": False}
    )
    sa_event.listen(engine, "connect", set_sqlite_pragma)
    Base.metadata.create_all(bind=engine)
    SessionLocalTest = sessionmaker(
        autocommit=False, autoflush=False, bind=engine
    )

    def _override_db() -> Iterator[Session]:
        with SessionLocalTest() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    login_rate_limiter.clear()
    enrollment_pin_store.clear()
    try:
        with TestClient(app, base_url="https://cloud.test") as tc:
            tc.post(
                "/api/v1/auth/register",
                json={
                    "email": "comm_parent@test.vn",
                    "password": "StrongPassword123!",
                    "full_name": "Parent Comm",
                },
            )
            tok = tc.post(
                "/api/v1/auth/login",
                json={
                    "email": "comm_parent@test.vn",
                    "password": "StrongPassword123!",
                },
            ).json()["access_token"]
            p_hdrs = {"Authorization": f"Bearer {tok}"}
            child_id = tc.post(
                "/api/v1/policy/children",
                json={"name": "Be Minh", "age": 11},
                headers=p_hdrs,
            ).json()["id"]
            pin = tc.post(
                "/api/v1/enroll/pin",
                json={"child_id": child_id, "device_name": "PC Minh"},
                headers=p_hdrs,
            ).json()["pin_code"]

            tc.post(
                "/api/v1/domains",
                json={
                    "domain": "tiktok.com",
                    "category": "social_media",
                    "is_blocked": True,
                    "is_whitelist": False,
                },
                headers=p_hdrs,
            )
            cfg_mgr = _make_cfg_manager(
                tmp_path, env={"OGK_SERVER_URL": "https://cloud.test"}
            )
            enroll = EnrollClient(
                cfg_mgr,
                http_post=lambda u, json=None, **_kw: tc.post(
                    u.replace("https://cloud.test", ""), json=json
                ),
            )
            paired = enroll.pair(pin)
            assert paired.device_id.startswith("dev_")
            assert paired.hmac_secret is not None
            assert len(paired.hmac_secret) == 64

            cache = LocalCache(tmp_path / "agent_e2e.db")
            cache.enqueue_event("web_blocked", "tiktok.com")
            hb = HeartbeatClient(
                cfg_mgr,
                cache,
                http_get=lambda u, headers=None, **_kw: tc.get(
                    u.replace("https://cloud.test", ""), headers=headers
                ),
                http_post=lambda u, headers=None, json=None, **_kw: tc.post(
                    u.replace("https://cloud.test", ""),
                    headers=headers,
                    json=json,
                ),
            )
            beat = hb.run_once()
            assert beat.server_online is True
            assert beat.policy_updated is True
            assert beat.policy_rejected is False
            assert beat.flush_result.events_acked == 1
            cached_pol = cache.load_policy()
            assert cached_pol is not None
            assert "tiktok.com" in cached_pol["blocked_domains"]

            # Kiểm tra resolve_default_tls_config và X-Device-Fingerprint WS
            from agent.comm.tls_pinning import (
                LETS_ENCRYPT_ISRG_ROOT_X1_SPKI,
                CertificatePinningError,
                resolve_default_tls_config,
            )

            assert resolve_default_tls_config(verify_tls=False).verify_tls is (
                False
            )
            with pytest.raises(CertificatePinningError):
                resolve_default_tls_config(
                    env={"OGK_TLS_PIN_MODE": "strict_peer"}
                )
            env_tls = resolve_default_tls_config(
                env={
                    "OGK_TLS_PIN_MODE": "strict_peer",
                    "OGK_TLS_SPKI_PINS": LETS_ENCRYPT_ISRG_ROOT_X1_SPKI,
                }
            )
            assert env_tls.pin_mode == "strict_peer"
            fp_ws = AgentWebSocketClient(
                cfg_mgr,
                lambda _m: {"status": "EXECUTED"},
                device_fingerprint="AA" * 32,
            )
            fp_kw = fp_ws.build_connect_kwargs(
                cfg_mgr.load(), cfg_mgr.load().ws_commands_url()
            )
            assert fp_kw["additional_headers"]["X-Device-Fingerprint"] == (
                "aa" * 32
            )
    finally:
        login_rate_limiter.clear()
        enrollment_pin_store.clear()
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()
