"""
Integration Test 5 — Chế độ Ngoại tuyến, Chống lùi đồng hồ & Dồn hàng đợi:
- Agent khởi động ngoại tuyến với cached_policy đã ký HMAC.
- Mạng đứt -> fail_open tiếp tục bảo vệ, fail_closed tự khóa khi quá hạn.
- Trẻ lùi đồng hồ -> ClockGuard khóa lại; trẻ đổi DNS -> AdapterGuard giật
  về 127.0.0.1 và xếp hàng đợi dns_tampered.
- Khi có mạng trở lại -> HeartbeatClient xả sạch hàng đợi lên Server (HTTP 200,
  không 422), khử trùng idempotent và lên báo cáo Reports / F3 đầy đủ.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import requests
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy import event as sa_event
from sqlalchemy.orm import Session, sessionmaker

from agent.comm.enroll_client import EnrollClient
from agent.comm.heartbeat import HeartbeatClient
from agent.core.clock_guard import ClockGuard
from agent.core.config import AgentConfigManager
from agent.enforcers.lock import ScreenLocker
from agent.network.adapter_guard import AdapterGuard
from agent.network.dns_proxy import LocalDNSProxy
from agent.network.windows_enforcer import CommandResult
from agent.service import STATE_KEY_LAST_ONLINE_UTC, AgentServiceCoordinator
from agent.storage.acl_manager import AclResult
from agent.storage.local_cache import LocalCache
from server.app.api.v1.auth import login_rate_limiter
from server.app.db.base import Base
from server.app.db.session import get_db, set_sqlite_pragma
from server.app.main import app
from server.app.models.audit_log import AuditLog
from server.app.models.event import Event
from server.app.models.event_batch import EventBatch


class _MutableClock:
    def __init__(self, wall_ts: float, mono_ts: float = 100.0) -> None:
        self.wall_ts = wall_ts
        self.mono_ts = mono_ts

    def wall(self) -> float:
        return self.wall_ts

    def mono(self) -> float:
        return self.mono_ts


class _MockDnsEnforcer:
    def __init__(self, initial: list[str]) -> None:
        self.servers = list(initial)
        self.flushed = 0

    def list_active_adapters(self) -> list[str]:
        return ["Wi-Fi"]

    def get_adapter_dns_servers(self, _name: str) -> list[str]:
        return list(self.servers)

    def get_adapter_dns_v6_servers(self, _name: str) -> list[str]:
        return []

    def set_adapter_dns(self, _name: str) -> CommandResult:
        self.servers = ["127.0.0.1"]
        return CommandResult(True, ("netsh",), 0, "ok")

    def set_adapter_dns_v6(self, _name: str) -> CommandResult:
        return CommandResult(True, ("netsh",), 0, "ok")

    def flush_dns_cache(self) -> CommandResult:
        self.flushed += 1
        return CommandResult(True, ("ipconfig", "/flushdns"), 0, "ok")


@pytest.mark.parametrize("mode", ["fail_open", "fail_closed"])
def test_integration_offline_resilience_tamper_recovery_and_batch_sync(
    tmp_path: Path,
    mode: str,
) -> None:
    """Kiểm thử chịu lỗi ngoại tuyến (M5/M6) & đồng bộ phục hồi lên Server."""
    db_file = tmp_path / "offline_it.db"
    engine = create_engine(
        f"sqlite:///{db_file}", connect_args={"check_same_thread": False}
    )
    sa_event.listen(engine, "connect", set_sqlite_pragma)
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(
        autocommit=False, autoflush=False, bind=engine
    )

    def _override_db() -> Iterator[Session]:
        with session_factory() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    login_rate_limiter.clear()

    try:
        with TestClient(app, base_url="https://testserver") as client:
            client.post(
                "/api/v1/auth/register",
                json={
                    "email": "it_offline@ogk.vn",
                    "password": "StrongPassword123!",
                    "full_name": "Parent Offline",
                },
            )
            p_tok = client.post(
                "/api/v1/auth/login",
                json={
                    "email": "it_offline@ogk.vn",
                    "password": "StrongPassword123!",
                },
            ).json()["access_token"]
            client.cookies.clear()
            p_hdrs = {"Authorization": f"Bearer {p_tok}"}

            child_id = int(
                client.post(
                    "/api/v1/policy/children",
                    json={"name": "Be Khoa", "age": 12},
                    headers=p_hdrs,
                ).json()["id"]
            )
            rule = client.post(
                f"/api/v1/domains?child_id={child_id}",
                headers=p_hdrs,
                json={
                    "domain": "offline.example.com",
                    "category": "social_media",
                    "is_blocked": True,
                },
            )
            assert rule.status_code == 201
            pin = client.post(
                "/api/v1/enroll/pin",
                json={"child_id": child_id, "device_name": "Khoa-PC"},
                headers=p_hdrs,
            ).json()["pin_code"]
            fp = "e" * 64
            cfg_mgr = AgentConfigManager(
                tmp_path / "agent" / "config.json",
                protect_fn=lambda value: value,
                unprotect_fn=lambda value: value,
                env={
                    "OGK_SERVER_URL": "https://testserver",
                    "OGK_FAIL_MODE": mode,
                    "OGK_OFFLINE_MAX_DAYS": "3",
                },
            )
            EnrollClient(
                cfg_mgr,
                http_post=lambda url, json=None, **_kw: client.post(
                    url.replace("https://testserver", ""), json=json
                ),
                fingerprint_fn=lambda: fp,
            ).pair(pin)

            clock = _MutableClock(datetime.now(UTC).timestamp(), 100.0)
            cache = LocalCache(tmp_path / "agent" / "agent.db")
            guard = ClockGuard(
                cache=cache,
                wall_clock=clock.wall,
                monotonic_clock=clock.mono,
            )

            locks: list[bool] = []

            def _do_lock() -> bool:
                locks.append(True)
                return True

            locker = ScreenLocker(lock_fn=_do_lock)

            online_state = {"up": True}

            def _get_switch(
                url: str, headers: dict[str, str] | None = None, **_kw: Any
            ) -> Any:
                if not online_state["up"]:
                    raise requests.ConnectionError("Cloud unreachable")
                return client.get(
                    url.replace("https://testserver", ""), headers=headers
                )

            attempts: list[dict[str, Any]] = []

            def _post_switch(
                url: str,
                headers: dict[str, str] | None = None,
                json: Any = None,
                **_kw: Any,
            ) -> Any:
                if not online_state["up"]:
                    raise requests.ConnectionError("Cloud unreachable")
                response = client.post(
                    url.replace("https://testserver", ""),
                    headers=headers,
                    json=json,
                )

                if url.endswith("/events/batch"):
                    assert response.status_code == 200
                    attempts.append(response.json())
                    if len(attempts) == 1:
                        raise requests.ConnectionError("ACK lost after commit")
                return response

            hb = HeartbeatClient(
                cfg_mgr,
                cache,
                clock_guard=guard,
                device_fingerprint=fp,
                http_get=_get_switch,
                http_post=_post_switch,
            )
            enforcer = _MockDnsEnforcer(["8.8.8.8"])

            def new_agent() -> AgentServiceCoordinator:
                return AgentServiceCoordinator(
                    data_dir=tmp_path / "agent",
                    config_manager=cfg_mgr,
                    cache=cache,
                    clock_guard=guard,
                    dns_proxy=LocalDNSProxy(
                        port=0,
                        resolve_safesearch_target=False,
                        auto_whitelist_server=False,
                    ),
                    screen_locker=locker,
                    heartbeat_client=hb,
                    http_get=_get_switch,
                    acl_applier=lambda d: AclResult(
                        True, str(d), ("ok",), 0, "ok"
                    ),
                    manage_dns_proxy=False,
                )

            coord = new_agent()
            # 1. Đồng bộ online ban đầu thành công
            coord.bootstrap()
            assert coord.sync_cloud_health() is True
            assert cache.load_policy() is not None

            # Cold start without network access.
            online_state["up"] = False
            coord = new_agent()
            assert not coord.dns_proxy.is_blocked("offline.example.com")
            coord.bootstrap()
            assert not coord.sync_cloud_health()
            assert coord.dns_proxy.is_blocked("offline.example.com")
            assert not locks
            adapter_guard = AdapterGuard(
                enforcer=enforcer,  # type: ignore[arg-type]
                on_tamper=coord._on_dns_tamper,
            )

            clock.wall_ts -= 1800.0
            clock.mono_ts += 15.0
            assert coord.sync_cloud_health() is False

            step_res = coord.run_once()
            assert step_res["clock_tampered"] is True
            assert step_res["locked"] is True
            assert len(locks) >= 1

            records = adapter_guard.check_once()
            assert records[0].restored is True
            assert enforcer.servers == ["127.0.0.1"]
            assert enforcer.set_adapter_dns_v6("Wi-Fi").ok is True
            offline_flush = hb.flush_events(cfg_mgr.load())
            assert offline_flush.events_acked == 0
            assert cache.count_pending_events() >= 2

            pending = cache.peek_pending_batch()
            assert pending is not None
            key, events = pending
            assert len(events) == cache.count_pending_events()
            assert {"clock_tampered", "dns_tampered"} <= {
                item["event_type"] for item in events
            }
            before = len(locks)
            stale_ts = (datetime.now(UTC) - timedelta(days=5)).timestamp()
            cache.set_float_state(STATE_KEY_LAST_ONLINE_UTC, stale_ts)
            assert coord.sync_cloud_health() is False
            if mode == "fail_closed":
                assert len(locks) == before + 1
            else:
                assert len(locks) == before
                assert any(
                    n.kind == "offline_expired"
                    for n in coord.pipe_server._notifications
                )

            queued = cache.count_pending_events()
            # 3. Khôi phục mạng -> Heartbeat tự xả sạch clock_tampered &
            # dns_tampered lên /api/v1/events/batch (không 422)
            online_state["up"] = True
            clock.wall_ts += 1860.0
            clock.mono_ts += 60.0
            assert coord.sync_cloud_health() is True
            assert attempts[0]["accepted_count"] == len(events)
            assert cache.peek_pending_batch() == pending
            with session_factory() as db:
                assert (
                    db.query(Event).filter_by(event_type="locked").count()
                    == 1
                )
                alerts = db.query(AuditLog).filter_by(target_child_id=child_id)
                assert {
                    row.action
                    for row in alerts.filter(
                        AuditLog.action.like("TECHNICAL_ALERT_%")
                    )
                } == {
                    "TECHNICAL_ALERT_CLOCK_TAMPERED",
                    "TECHNICAL_ALERT_DNS_TAMPERED",
                }
            retry = hb.flush_events(cfg_mgr.load())
            assert retry.deduplicated_batches == 1
            assert attempts[1]["accepted_count"] == 0
            assert [a["idempotency_key"] for a in attempts[:2]] == [key, key]
            assert cache.count_pending_events() == 0
            with session_factory() as db:
                assert (
                    db.query(EventBatch).filter_by(idempotency_key=key).count()
                    == 1
                )
                assert db.query(Event).count() == queued - 2
                assert db.query(AuditLog).filter(
                    AuditLog.target_child_id == child_id,
                    AuditLog.action.like("TECHNICAL_ALERT_%"),
                ).count() == 2

            rep = client.get(
                f"/api/v1/reports/children/{child_id}?period=week",
                headers=p_hdrs,
            )
            assert rep.status_code == 200
            rep_body = rep.json()
            assert rep_body["tamper_alert_count"] >= 2
            assert rep_body["nt2_compliant"] is True
    finally:
        login_rate_limiter.clear()
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()
