"""
Integration Test 3 — Lệnh Khẩn cấp Real-time qua WebSocket (/ws/commands):
- Kết nối đồng thời Agent WS (kèm X-Device-Fingerprint) và Dashboard WS.
- Thực thi LOCK_NOW, UNLOCK, GRANT_TIME, SYNC_POLICY và PURGE_LOCAL_DATA
  trên AgentServiceCoordinator thật, đối chiếu ACK & độ trễ SLA < 5000ms.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy import event as sa_event
from sqlalchemy.orm import Session, sessionmaker

from agent.core.clock_guard import ClockGuard
from agent.core.config import AgentConfigManager
from agent.enforcers.lock import ScreenLocker
from agent.network.dns_proxy import LocalDNSProxy
from agent.service import AgentServiceCoordinator
from agent.storage.acl_manager import AclResult
from agent.storage.local_cache import LocalCache
from scripts.measure_ws import measure
from server.app.api.v1.auth import login_rate_limiter
from server.app.db.base import Base
from server.app.db.session import get_db, set_sqlite_pragma
from server.app.main import app


def test_integration_ws_emergency_commands_and_purge_flow(
    tmp_path: Path,
) -> None:
    """Kiểm thử end-to-end kênh WS khẩn cấp giữa Dashboard, Server & Agent."""
    db_file = tmp_path / "ws_it.db"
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
                    "email": "it_ws@ogk.vn",
                    "password": "StrongPassword123!",
                    "full_name": "Parent WS",
                },
            )
            p_tok = client.post(
                "/api/v1/auth/login",
                json={
                    "email": "it_ws@ogk.vn",
                    "password": "StrongPassword123!",
                },
            ).json()["access_token"]
            client.cookies.clear()
            p_hdrs = {"Authorization": f"Bearer {p_tok}"}

            child_id = int(
                client.post(
                    "/api/v1/policy/children",
                    json={"name": "Be Linh", "age": 10},
                    headers=p_hdrs,
                ).json()["id"]
            )
            pin = client.post(
                "/api/v1/enroll/pin",
                json={"child_id": child_id, "device_name": "Linh-PC"},
                headers=p_hdrs,
            ).json()["pin_code"]
            fp = "d" * 64
            pair = client.post(
                "/api/v1/enroll/pair",
                json={
                    "pin_code": pin,
                    "device_fingerprint": fp,
                    "hostname": "LINH-PC",
                },
            ).json()
            device_id = pair["device_id"]
            a_hdrs = {
                "Authorization": f"Bearer {pair['access_token']}",
                "X-Device-Fingerprint": fp,
            }

            locks_called: list[bool] = []

            def _do_lock() -> bool:
                locks_called.append(True)
                return True

            locker = ScreenLocker(lock_fn=_do_lock)

            cfg_mgr = AgentConfigManager(
                tmp_path / "agent" / "config.json",
                env={"OGK_SERVER_URL": "https://testserver"},
            )
            cache = LocalCache(tmp_path / "agent" / "agent.db")
            coord = AgentServiceCoordinator(
                data_dir=tmp_path / "agent",
                config_manager=cfg_mgr,
                cache=cache,
                clock_guard=ClockGuard(cache=cache),
                dns_proxy=LocalDNSProxy(
                    port=0,
                    resolve_safesearch_target=False,
                    auto_whitelist_server=False,
                ),
                screen_locker=locker,
                http_get=lambda url, **_kw: client.get(
                    url.replace("https://testserver", "")
                ),
                acl_applier=lambda d: AclResult(
                    True, str(d), ("ok",), 0, "ok"
                ),
                manage_dns_proxy=False,
            )
            coord.bootstrap()
            init_pol = client.get(
                f"/api/v1/policy/{child_id}", headers=p_hdrs
            ).json()
            coord.apply_policy(init_pol)
            cache.enqueue_event("app_usage", "word.exe", duration_sec=60)

            with (
                client.websocket_connect(
                    f"/ws/commands?client_type=agent&device_id={device_id}",
                    headers=a_hdrs,
                ) as agent_ws,
                client.websocket_connect(
                    f"/ws/commands?client_type=dashboard"
                    f"&device_id={device_id}",
                    headers=p_hdrs,
                ) as dash_ws,
            ):
                for action, params in (
                    (
                        "LOCK_NOW",
                        {"reason": "Gio di ngu", "command_id": "w1"},
                    ),
                    ("UNLOCK", {"command_id": "w2"}),
                    (
                        "GRANT_TIME",
                        {"extra_minutes": 15, "command_id": "w3"},
                    ),
                    ("SYNC_POLICY", {"command_id": "w4"}),
                ):
                    dash_ws.send_text(
                        json.dumps(
                            {
                                "device_id": device_id,
                                "action": action,
                                "params": params,
                            }
                        )
                    )
                    dispatch_ack = json.loads(dash_ws.receive_text())
                    assert dispatch_ack["type"] == "DISPATCH_RESULT"
                    assert dispatch_ack["data"]["status"] == "SENT"

                    cmd_frame: dict[str, Any] = json.loads(
                        agent_ws.receive_text()
                    )
                    assert cmd_frame["action"] == action
                    agent_ack = coord.handle_remote_command(cmd_frame)
                    assert agent_ack["status"] == "EXECUTED"
                    assert agent_ack["execution_latency_ms"] < 5000.0
                    agent_ws.send_text(json.dumps(agent_ack))
                    dash_ack = json.loads(dash_ws.receive_text())
                    assert dash_ack["type"] == "AGENT_ACK"
                    assert dash_ack["status"] == "EXECUTED"

                assert locks_called == [True]
                rem = coord.get_status_snapshot()["remaining_seconds"]
                assert rem is not None and rem >= 4500.0

                audit_actions = {
                    entry["action"]
                    for entry in client.get(
                        f"/api/v1/policy/{child_id}/audit-logs",
                        headers=p_hdrs,
                    ).json()
                }
                assert {
                    "LOCK_NOW",
                    "UNLOCK",
                    "GRANT_TIME",
                    "SYNC_POLICY",
                } <= audit_actions

                class SocketAdapter:
                    def __init__(self, socket: Any) -> None:
                        self.send = socket.send_text
                        self.socket = socket

                    def recv(self, timeout: int) -> str:
                        return self.socket.receive_text()

                metrics = measure(
                    SocketAdapter(dash_ws),
                    SocketAdapter(agent_ws),
                    coord,
                    device_id,
                )
                for metric in ("delivery_ms", "ack_ms"):
                    values = sorted(metrics[metric]["samples"])
                    assert len(values) == 30
                    assert metrics[metric]["p95"] == values[28]

                # DELETE /api/v1/events/children/{id} -> phát PURGE_LOCAL_DATA
                erase_res = client.delete(
                    f"/api/v1/events/children/{child_id}",
                    headers=p_hdrs,
                )
                assert erase_res.status_code == 200
                purge_frame = json.loads(agent_ws.receive_text())
                assert purge_frame["action"] == "PURGE_LOCAL_DATA"
                purge_ack = coord.handle_remote_command(purge_frame)
                assert purge_ack["status"] == "EXECUTED"
                assert cache.count_pending_events() == 0
    finally:
        login_rate_limiter.clear()
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()


def test_measure_rejects_wrong_command_and_failed_ack() -> None:
    dashboard = Mock()
    agent = Mock()
    coord = Mock()
    agent.recv.return_value = "{}"
    with pytest.raises(ValueError, match="Unexpected device command"):
        measure(dashboard, agent, coord, "test")
    coord.handle_remote_command.assert_not_called()

    def receive(timeout: int) -> str:
        frame = json.loads(dashboard.send.call_args.args[0])
        frame["command_id"] = frame["params"]["command_id"]
        return json.dumps(frame)

    agent.recv.side_effect = receive
    coord.handle_remote_command.return_value = {}
    dashboard.recv.side_effect = [
        '{"type":"DISPATCH_RESULT","data":{"status":"AGENT_OFFLINE"}}',
        '{"type":"AGENT_ACK","status":"FAILED"}',
    ]
    with pytest.raises(ValueError, match="Invalid dispatch or ACK"):
        measure(dashboard, agent, coord, "test")
