"""
Unit Tests for Real-Time Emergency WebSocket Channel (PoC 3 & Security W3).
Meets Requirement:
- Emergency commands (Lock screen, Unlock, Grant +15m) executed in < 5s.
- Strict JWT authentication (Header / HttpOnly Cookie) & anti-IDOR ownership.
- Safe handling of non-object JSON payloads & guaranteed socket cleanup.
"""

import asyncio
import json
import time
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy import event as sa_event
from sqlalchemy.orm import Session, sessionmaker
from starlette.websockets import WebSocketDisconnect

from server.app.api.v1.auth import ACCESS_COOKIE_NAME, login_rate_limiter
from server.app.api.v1.enroll import enrollment_pin_store
from server.app.api.v1.ws import (
    ConnectionManager,
    _authenticate_agent_ws,
    _is_agent_session_valid,
    _is_dashboard_session_valid,
    _is_payload_expired,
    _validate_ws_command_params,
    manager,
)
from server.app.db.base import Base, utc_now
from server.app.db.session import get_db, set_sqlite_pragma
from server.app.main import app
from server.app.models.audit_log import AuditLog
from server.app.models.auth_session import AuthSession
from server.app.models.device import Device

FP_WS_1 = "1a" * 32
FP_WS_2 = "2b" * 32
FP_WS_3 = "3c" * 32


@pytest.fixture
def ws_env(
    tmp_path: Path,
) -> Iterator[tuple[TestClient, dict[str, str], str, dict[str, str]]]:
    """Create isolated SQLite WAL DB with paired Parent A + Device A."""
    db_file = tmp_path / "ws_test.db"
    test_engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
    )
    sa_event.listen(test_engine, "connect", set_sqlite_pragma)
    Base.metadata.create_all(bind=test_engine)
    TestSessionLocal = sessionmaker(
        autocommit=False, autoflush=False, bind=test_engine
    )

    def override_get_db() -> Iterator[Session]:
        with TestSessionLocal() as db:
            yield db

    app.dependency_overrides[get_db] = override_get_db
    login_rate_limiter.clear()
    enrollment_pin_store.clear()
    manager.active_agents.clear()
    manager.dashboards_by_parent.clear()
    manager.dashboard_meta.clear()
    manager.agent_meta.clear()
    try:
        with TestClient(app, base_url="https://testserver") as client:
            parent_hdrs, dev_id, agent_hdrs = _enroll_family(
                client,
                email="ws.parent.a@ogk.vn",
                child_name="Be An",
                fingerprint=FP_WS_1,
                hostname="AN-PC",
            )
            client.cookies.clear()
            yield client, parent_hdrs, dev_id, agent_hdrs
    finally:
        manager.active_agents.clear()
        manager.dashboards_by_parent.clear()
        manager.dashboard_meta.clear()
        manager.agent_meta.clear()
        login_rate_limiter.clear()
        enrollment_pin_store.clear()
        app.dependency_overrides.pop(get_db, None)
        test_engine.dispose()


def _enroll_family(
    client: TestClient,
    *,
    email: str,
    child_name: str,
    fingerprint: str,
    hostname: str,
) -> tuple[dict[str, str], str, dict[str, str]]:
    reg_res = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "StrongPassword123!",
            "full_name": "WS Parent",
        },
    )
    assert reg_res.status_code == 201
    login_res = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "StrongPassword123!"},
    )
    assert login_res.status_code == 200
    parent_token = login_res.json()["access_token"]
    parent_hdrs = {"Authorization": f"Bearer {parent_token}"}

    child_res = client.post(
        "/api/v1/policy/children",
        json={"name": child_name, "age": 10},
        headers=parent_hdrs,
    )
    assert child_res.status_code == 201
    child_id = int(child_res.json()["id"])

    pin_res = client.post(
        "/api/v1/enroll/pin",
        json={"child_id": child_id, "device_name": hostname},
        headers=parent_hdrs,
    )
    assert pin_res.status_code == 200
    pair_res = client.post(
        "/api/v1/enroll/pair",
        json={
            "pin_code": pin_res.json()["pin_code"],
            "device_fingerprint": fingerprint,
            "hostname": hostname,
        },
    )
    assert pair_res.status_code == 200
    pair_body = pair_res.json()
    agent_hdrs = {
        "Authorization": f"Bearer {pair_body['access_token']}",
        "X-Device-Fingerprint": fingerprint,
    }
    return parent_hdrs, str(pair_body["device_id"]), agent_hdrs


def test_websocket_ping_pong_and_cookie_auth(
    ws_env: tuple[TestClient, dict[str, str], str, dict[str, str]],
) -> None:
    """Verify WebSocket keep-alive ping/pong via Bearer and HttpOnly Cookie."""
    client, parent_hdrs, device_id, agent_hdrs = ws_env

    with client.websocket_connect(
        f"/ws/commands?client_type=agent&device_id={device_id}",
        headers=agent_hdrs,
    ) as ws:
        ws.send_text(json.dumps({"type": "PING"}))
        response = json.loads(ws.receive_text())
        assert response["type"] == "PONG"
        assert "server_time" in response
        # Unknown message type on agent channel is safely ignored
        ws.send_text(json.dumps({"type": "NOOP"}))
        ws.send_text(json.dumps({"type": "PING"}))
        assert json.loads(ws.receive_text())["type"] == "PONG"

    # Authenticate Dashboard using HttpOnly Cookie (same-origin browser flow)
    raw_parent_jwt = parent_hdrs["Authorization"].split(" ", 1)[1]
    client.cookies.set(ACCESS_COOKIE_NAME, raw_parent_jwt)
    with client.websocket_connect(
        f"/ws/commands?client_type=dashboard&device_id={device_id}",
    ) as dash_ws:
        dash_ws.send_text(json.dumps({"type": "PING"}))
        response = json.loads(dash_ws.receive_text())
        assert response["type"] == "PONG"
        assert "server_time" in response
    client.cookies.clear()


def test_websocket_emergency_lock_command_flow(
    ws_env: tuple[TestClient, dict[str, str], str, dict[str, str]],
) -> None:
    """Full 2-way LOCK_NOW emergency command and ACK latency (< 50ms)."""
    client, parent_hdrs, device_id, agent_hdrs = ws_env

    with (
        client.websocket_connect(
            f"/ws/commands?client_type=agent&device_id={device_id}",
            headers=agent_hdrs,
        ) as agent_ws,
        client.websocket_connect(
            f"/ws/commands?client_type=dashboard&device_id={device_id}",
            headers=parent_hdrs,
        ) as dash_ws,
    ):
        start_time = time.perf_counter()
        lock_payload = {
            "device_id": device_id,
            "action": "LOCK_NOW",
            "params": {
                "reason": "Đến giờ đi ngủ",
                "grace_period_sec": 30,
                "command_id": "cmd_lock_101",
            },
        }
        dash_ws.send_text(json.dumps(lock_payload))

        dispatch_res = json.loads(dash_ws.receive_text())
        assert dispatch_res["type"] == "DISPATCH_RESULT"
        assert dispatch_res["data"]["action"] == "LOCK_NOW"
        assert dispatch_res["data"]["status"] == "SENT"
        assert dispatch_res["data"]["delivered_count"] == 1
        assert dispatch_res["data"]["dispatch_latency_ms"] < 5000.0
        assert dispatch_res["data"]["dispatch_latency_ms"] < 50.0

        agent_msg = json.loads(agent_ws.receive_text())
        assert agent_msg["type"] == "EMERGENCY_COMMAND"
        assert agent_msg["action"] == "LOCK_NOW"
        assert agent_msg["command_id"] == "cmd_lock_101"
        assert agent_msg["params"]["reason"] == "Đến giờ đi ngủ"
        assert agent_msg["params"]["grace_period_sec"] == 30

        exec_latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
        assert exec_latency_ms < 5000.0
        assert exec_latency_ms < 50.0
        agent_ws.send_text(
            json.dumps(
                {
                    "type": "ACK",
                    "command_id": "cmd_lock_101",
                    "execution_latency_ms": exec_latency_ms,
                    "status": "SUCCESS",
                }
            )
        )

        ack_broadcast = json.loads(dash_ws.receive_text())
        assert ack_broadcast["type"] == "AGENT_ACK"
        assert ack_broadcast["device_id"] == device_id
        assert ack_broadcast["command_id"] == "cmd_lock_101"
        assert ack_broadcast["status"] == "SUCCESS"
        assert ack_broadcast["execution_latency_ms"] < 50.0

    # Lệnh WS phải ghi vào audit_logs phục vụ minh bạch NT5
    child_id = int(
        client.get("/api/v1/policy/children", headers=parent_hdrs).json()[0][
            "id"
        ]
    )
    audit_res = client.get(
        f"/api/v1/policy/{child_id}/audit-logs", headers=parent_hdrs
    )
    assert audit_res.status_code == 200
    ws_logs = [e for e in audit_res.json() if e["action"] == "LOCK_NOW"]
    assert len(ws_logs) == 1
    assert ws_logs[0]["actor_email"] == "ws.parent.a@ogk.vn"
    assert device_id in ws_logs[0]["new_value"]


def test_websocket_emergency_grant_time_command(
    ws_env: tuple[TestClient, dict[str, str], str, dict[str, str]],
) -> None:
    """Verify GRANT_TIME emergency command dispatch."""
    client, parent_hdrs, device_id, agent_hdrs = ws_env

    with (
        client.websocket_connect(
            f"/ws/commands?client_type=agent&device_id={device_id}",
            headers=agent_hdrs,
        ) as agent_ws,
        client.websocket_connect(
            f"/ws/commands?client_type=dashboard&device_id={device_id}",
            headers=parent_hdrs,
        ) as dash_ws,
    ):
        grant_payload = {
            "device_id": device_id,
            "action": "GRANT_TIME",
            "params": {
                "minutes": 15,
                "reason": "Thưởng thêm giờ học tập",
                "command_id": "cmd_grant_202",
            },
        }
        dash_ws.send_text(json.dumps(grant_payload))

        dispatch_res = json.loads(dash_ws.receive_text())
        assert dispatch_res["data"]["action"] == "GRANT_TIME"
        assert dispatch_res["data"]["status"] == "SENT"
        assert dispatch_res["data"]["dispatch_latency_ms"] < 50.0

        agent_msg = json.loads(agent_ws.receive_text())
        assert agent_msg["action"] == "GRANT_TIME"
        assert agent_msg["params"]["minutes"] == 15
        assert agent_msg["params"]["extra_minutes"] == 15

    child_id = int(
        client.get("/api/v1/policy/children", headers=parent_hdrs).json()[0][
            "id"
        ]
    )
    logs = client.get(
        f"/api/v1/policy/{child_id}/audit-logs", headers=parent_hdrs
    ).json()
    grant_logs = [e for e in logs if e["action"] == "GRANT_TIME"]
    assert len(grant_logs) == 1
    assert '"minutes": 15' in grant_logs[0]["new_value"]


def test_websocket_agent_offline_handling(
    ws_env: tuple[TestClient, dict[str, str], str, dict[str, str]],
) -> None:
    """Verify Dashboard is notified when owned Agent is offline."""
    client, parent_hdrs, device_id, _ = ws_env

    with client.websocket_connect(
        f"/ws/commands?client_type=dashboard&device_id={device_id}",
        headers=parent_hdrs,
    ) as dash_ws:
        dash_ws.send_text(
            json.dumps(
                {
                    "device_id": device_id,
                    "action": "LOCK_NOW",
                    "params": {},
                }
            )
        )
        dispatch_res = json.loads(dash_ws.receive_text())
        assert dispatch_res["data"]["status"] == "AGENT_OFFLINE"
        assert dispatch_res["data"]["delivered_count"] == 0


def test_websocket_emergency_unlock_command_flow(
    ws_env: tuple[TestClient, dict[str, str], str, dict[str, str]],
) -> None:
    """Verify full 2-way UNLOCK emergency command and ACK flow (< 50ms)."""
    client, parent_hdrs, device_id, agent_hdrs = ws_env

    with (
        client.websocket_connect(
            f"/ws/commands?client_type=agent&device_id={device_id}",
            headers=agent_hdrs,
        ) as agent_ws,
    ):
        # Agent sends ACK while no Dashboard is connected -> handled cleanly
        agent_ws.send_text(
            json.dumps(
                {
                    "type": "ACK",
                    "command_id": "cmd_no_dash",
                    "execution_latency_ms": 1.0,
                    "status": "EXECUTED",
                }
            )
        )

        with client.websocket_connect(
            f"/ws/commands?client_type=dashboard&device_id={device_id}",
            headers=parent_hdrs,
        ) as dash_ws:
            start_time = time.perf_counter()
            dash_ws.send_text(
                json.dumps(
                    {
                        "device_id": device_id,
                        "action": "UNLOCK",
                        "command_id": "cmd_unlock_102",
                        "params": {
                            "reason": "Phụ huynh mở khóa cho bé học bài"
                        },
                    }
                )
            )

            dispatch_res = json.loads(dash_ws.receive_text())
            assert dispatch_res["data"]["action"] == "UNLOCK"
            assert dispatch_res["data"]["status"] == "SENT"
            assert dispatch_res["data"]["dispatch_latency_ms"] < 50.0

            agent_msg = json.loads(agent_ws.receive_text())
            assert agent_msg["action"] == "UNLOCK"
            assert agent_msg["command_id"] == "cmd_unlock_102"
            assert (
                agent_msg["params"]["reason"]
                == "Phụ huynh mở khóa cho bé học bài"
            )

            exec_latency_ms = round(
                (time.perf_counter() - start_time) * 1000, 2
            )
            assert exec_latency_ms < 50.0
            agent_ws.send_text(
                json.dumps(
                    {
                        "type": "ACK",
                        "command_id": "cmd_unlock_102",
                        "execution_latency_ms": exec_latency_ms,
                        "status": "EXECUTED",
                    }
                )
            )

            ack_broadcast = json.loads(dash_ws.receive_text())
            assert ack_broadcast["type"] == "AGENT_ACK"
            assert ack_broadcast["command_id"] == "cmd_unlock_102"
            assert ack_broadcast["status"] == "EXECUTED"


def test_websocket_emergency_extend_time_command(
    ws_env: tuple[TestClient, dict[str, str], str, dict[str, str]],
) -> None:
    """Verify EXTEND_TIME emergency command and ACK flow (< 50ms)."""
    client, parent_hdrs, device_id, agent_hdrs = ws_env

    with (
        client.websocket_connect(
            f"/ws/commands?client_type=agent&device_id={device_id}",
            headers=agent_hdrs,
        ) as agent_ws,
        client.websocket_connect(
            f"/ws/commands?client_type=dashboard&device_id={device_id}",
            headers=parent_hdrs,
        ) as dash_ws,
    ):
        dash_ws.send_text(
            json.dumps(
                {
                    "device_id": device_id,
                    "action": "EXTEND_TIME",
                    "params": {
                        "minutes": 15,
                        "reason": "Thưởng thêm giờ học tập",
                        "command_id": "cmd_extend_201",
                    },
                }
            )
        )
        dispatch_res = json.loads(dash_ws.receive_text())
        assert dispatch_res["data"]["action"] == "EXTEND_TIME"
        assert dispatch_res["data"]["status"] == "SENT"
        assert dispatch_res["data"]["dispatch_latency_ms"] < 50.0

        agent_msg = json.loads(agent_ws.receive_text())
        assert agent_msg["action"] == "EXTEND_TIME"
        assert agent_msg["params"]["minutes"] == 15
        assert agent_msg["params"]["extra_minutes"] == 15

        agent_ws.send_text(
            json.dumps(
                {
                    "type": "ACK",
                    "command_id": "cmd_extend_201",
                    "execution_latency_ms": 5.0,
                    "status": "SUCCESS",
                }
            )
        )
        ack_broadcast = json.loads(dash_ws.receive_text())
        assert ack_broadcast["command_id"] == "cmd_extend_201"


def test_websocket_error_handling_non_object_json_and_socket_cleanup(
    ws_env: tuple[TestClient, dict[str, str], str, dict[str, str]],
) -> None:
    """Verify malformed/non-object JSON & non-dict params never crash/leak."""
    client, parent_hdrs, device_id, agent_hdrs = ws_env

    with client.websocket_connect(
        f"/ws/commands?client_type=dashboard&device_id={device_id}",
        headers=parent_hdrs,
    ) as dash_ws:
        dash_ws.send_text("{not-valid-json")
        err_json = json.loads(dash_ws.receive_text())
        assert err_json["type"] == "ERROR"
        assert err_json["error_code"] == "INVALID_JSON"

        # Non-object JSON ("[]", "123", "null") must return ERROR, not crash
        for non_obj in ("[]", "123", "null", '"plain"'):
            dash_ws.send_text(non_obj)
            err_payload = json.loads(dash_ws.receive_text())
            assert err_payload["type"] == "ERROR"
            assert err_payload["error_code"] == "INVALID_PAYLOAD"

        # Non-object params must return INVALID_PARAMS
        dash_ws.send_text(
            json.dumps(
                {
                    "device_id": device_id,
                    "action": "LOCK_NOW",
                    "params": ["not-a-dict"],
                }
            )
        )
        err_params = json.loads(dash_ws.receive_text())
        assert err_params["type"] == "ERROR"
        assert err_params["error_code"] == "INVALID_PARAMS"

        dash_ws.send_text(
            json.dumps({"device_id": device_id, "action": "UNKNOWN_ACTION"})
        )
        err_action = json.loads(dash_ws.receive_text())
        assert err_action["type"] == "ERROR"
        assert err_action["error_code"] == "UNSUPPORTED_ACTION"

    # Guaranteed socket cleanup after exit
    assert len(manager.active_dashboards) == 0

    with client.websocket_connect(
        f"/ws/commands?client_type=agent&device_id={device_id}",
        headers=agent_hdrs,
    ) as agent_ws:
        agent_ws.send_text("{not-valid-json")
        err_agent = json.loads(agent_ws.receive_text())
        assert err_agent["type"] == "ERROR"
        assert err_agent["error_code"] == "INVALID_JSON"

        agent_ws.send_text("[]")
        err_list = json.loads(agent_ws.receive_text())
        assert err_list["type"] == "ERROR"
        assert err_list["error_code"] == "INVALID_PAYLOAD"

    assert len(manager.active_agents) == 0


def test_websocket_auth_rejection_idor_and_ack_isolation(
    ws_env: tuple[TestClient, dict[str, str], str, dict[str, str]],
) -> None:
    """Verify strict JWT auth, anti-IDOR ownership, and ACK isolation."""
    client, parent_a_hdrs, dev_a_id, agent_a_hdrs = ws_env
    parent_b_hdrs, dev_b_id, agent_b_hdrs = _enroll_family(
        client,
        email="ws.parent.b@ogk.vn",
        child_name="Be Binh",
        fingerprint=FP_WS_2,
        hostname="BINH-PC",
    )
    _, dev_a2_id, _ = _enroll_family_second_device(
        client, parent_a_hdrs, FP_WS_3
    )
    client.cookies.clear()

    # 1. Reject unauthenticated, bad token, wrong client_type, wrong role
    rejected_cases: list[tuple[str, dict[str, str]]] = [
        (f"/ws/commands?client_type=dashboard&device_id={dev_a_id}", {}),
        (
            f"/ws/commands?client_type=dashboard&device_id={dev_a_id}",
            {"Authorization": "Bearer   "},
        ),
        (
            f"/ws/commands?client_type=dashboard&device_id={dev_a_id}",
            {"Authorization": "Bearer invalid-jwt"},
        ),
        (
            f"/ws/commands?client_type=dashboard&device_id={dev_a_id}",
            agent_a_hdrs,
        ),
        (
            f"/ws/commands?client_type=dashboard&device_id={dev_a_id}",
            parent_b_hdrs,
        ),
        (f"/ws/commands?client_type=agent&device_id={dev_a_id}", {}),
        (
            f"/ws/commands?client_type=agent&device_id={dev_a_id}",
            {"Authorization": "Bearer invalid-jwt"},
        ),
        (
            f"/ws/commands?client_type=agent&device_id={dev_a_id}",
            parent_a_hdrs,
        ),
        (
            f"/ws/commands?client_type=agent&device_id={dev_b_id}",
            agent_a_hdrs,
        ),
        (
            f"/ws/commands?client_type=unknown&device_id={dev_a_id}",
            parent_a_hdrs,
        ),
    ]
    for url, hdrs in rejected_cases:
        with (
            pytest.raises(WebSocketDisconnect) as exc_info,
            client.websocket_connect(url, headers=hdrs),
        ):
            pass  # pragma: no cover
        assert exc_info.value.code == 1008

    # 2. Mid-session IDOR attempt + ACK isolation across Parent A & Parent B
    with (
        client.websocket_connect(
            f"/ws/commands?client_type=agent&device_id={dev_a_id}",
            headers=agent_a_hdrs,
        ) as agent_a_ws,
        client.websocket_connect(
            f"/ws/commands?client_type=agent&device_id={dev_b_id}",
            headers=agent_b_hdrs,
        ) as agent_b_ws,
        client.websocket_connect(
            f"/ws/commands?client_type=dashboard&device_id={dev_a_id}",
            headers=parent_a_hdrs,
        ) as dash_a1_ws,
        client.websocket_connect(
            f"/ws/commands?client_type=dashboard&device_id={dev_a2_id}",
            headers=parent_a_hdrs,
        ) as dash_a2_ws,
        client.websocket_connect(
            f"/ws/commands?client_type=dashboard&device_id={dev_b_id}",
            headers=parent_b_hdrs,
        ) as dash_b_ws,
    ):
        assert len(manager.active_dashboards) == 3

        # Parent B tries to target Parent A's dev_a_id inside command frame
        dash_b_ws.send_text(
            json.dumps({"device_id": dev_a_id, "action": "LOCK_NOW"})
        )
        forbidden = json.loads(dash_b_ws.receive_text())
        assert forbidden["type"] == "ERROR"
        assert forbidden["error_code"] == "FORBIDDEN_DEVICE"

        # Agent A emits ACK -> both of Parent A's tabs receive it, NOT Parent B
        agent_a_ws.send_text(
            json.dumps(
                {
                    "type": "ACK",
                    "command_id": "cmd_a_only",
                    "execution_latency_ms": 4.2,
                    "status": "EXECUTED",
                }
            )
        )
        assert (
            json.loads(dash_a1_ws.receive_text())["command_id"] == "cmd_a_only"
        )
        assert (
            json.loads(dash_a2_ws.receive_text())["command_id"] == "cmd_a_only"
        )

        # Verify dash_b_ws queue has NO leaked ACK from Agent A (receives PONG)
        dash_b_ws.send_text(json.dumps({"type": "PING"}))
        pong_b = json.loads(dash_b_ws.receive_text())
        assert pong_b["type"] == "PONG"

        # Agent B remains untouched and responsive
        agent_b_ws.send_text(json.dumps({"type": "PING"}))
        assert json.loads(agent_b_ws.receive_text())["type"] == "PONG"

    # Cross-origin cookie WS handshake (CSWSH) bị từ chối với 1008
    raw_parent_a_jwt = parent_a_hdrs["Authorization"].split(" ", 1)[1]
    client.cookies.set(ACCESS_COOKIE_NAME, raw_parent_a_jwt)
    with (
        pytest.raises(WebSocketDisconnect) as cswsh_exc,
        client.websocket_connect(
            f"/ws/commands?client_type=dashboard&device_id={dev_a_id}",
            headers={"Origin": "https://evil.example"},
        ),
    ):
        pass  # pragma: no cover
    assert cswsh_exc.value.code == 1008
    client.cookies.clear()

    # Sau khi phụ huynh logout, token cũ bị từ chối trên WebSocket (1008)
    logout_res = client.post("/api/v1/auth/logout", headers=parent_a_hdrs)
    assert logout_res.status_code == 200
    with (
        pytest.raises(WebSocketDisconnect) as revoked_ws_exc,
        client.websocket_connect(
            f"/ws/commands?client_type=dashboard&device_id={dev_a_id}",
            headers=parent_a_hdrs,
        ),
    ):
        pass  # pragma: no cover
    assert revoked_ws_exc.value.code == 1008

    # Kiểm tra trực tiếp AuditLog model cũng ghi đúng cho mọi lệnh WS
    override_fn = app.dependency_overrides[get_db]
    db_gen = override_fn()
    db_sess = next(db_gen)
    try:
        actions = {row[0] for row in db_sess.query(AuditLog.action).all()}
        assert "LOGOUT_PARENT" in actions
    finally:
        db_gen.close()


def _enroll_family_second_device(
    client: TestClient, parent_hdrs: dict[str, str], fingerprint: str
) -> tuple[int, str, dict[str, str]]:
    children = client.get("/api/v1/policy/children", headers=parent_hdrs)
    child_id = int(children.json()[0]["id"])
    pin_res = client.post(
        "/api/v1/enroll/pin",
        json={"child_id": child_id, "device_name": "SECOND-PC"},
        headers=parent_hdrs,
    )
    pair_res = client.post(
        "/api/v1/enroll/pair",
        json={
            "pin_code": pin_res.json()["pin_code"],
            "device_fingerprint": fingerprint,
            "hostname": "SECOND-PC",
        },
    )
    body = pair_res.json()
    return (
        child_id,
        str(body["device_id"]),
        {"Authorization": f"Bearer {body['access_token']}"},
    )


def test_connection_manager_prunes_dead_sockets() -> None:
    """Verify ConnectionManager cleans up broken Agent & Dashboard sockets."""

    class BrokenWebSocket:
        async def accept(self) -> None:
            return None

        async def send_text(self, _data: str) -> None:
            raise ConnectionError("Broken pipe")

    class HealthyWebSocket:
        def __init__(self) -> None:
            self.sent: list[str] = []

        async def accept(self) -> None:
            return None

        async def send_text(self, data: str) -> None:
            self.sent.append(data)

    async def exercise_cleanup() -> None:
        mgr = ConnectionManager()
        dead_agent = BrokenWebSocket()
        live_agent = HealthyWebSocket()
        dead_dash = BrokenWebSocket()
        live_dash = HealthyWebSocket()

        await mgr.connect_agent(
            dead_agent,  # type: ignore[arg-type]
            "dev_clean",
        )
        await mgr.connect_agent(
            live_agent,  # type: ignore[arg-type]
            "dev_clean",
        )
        await mgr.connect_dashboard(
            dead_dash,  # type: ignore[arg-type]
            101,
        )
        await mgr.connect_dashboard(
            live_dash,  # type: ignore[arg-type]
            101,
        )

        res = await mgr.send_emergency_command(
            "dev_clean", "SYNC_POLICY", {"command_id": "cmd_sync_1"}
        )
        assert res["status"] == "SENT"
        assert res["delivered_count"] == 1
        assert len(mgr.active_agents["dev_clean"]) == 1
        assert len(live_agent.sent) == 1

        await mgr.send_to_parent_dashboards(
            101, {"type": "AGENT_ACK", "command_id": "cmd_sync_1"}
        )
        assert len(mgr.active_dashboards) == 1
        assert len(live_dash.sent) == 1

    asyncio.run(exercise_cleanup())


def test_ws_command_param_validation_and_live_errors(
    ws_env: tuple[TestClient, dict[str, str], str, dict[str, str]],
) -> None:
    """Validate bounds on WebSocket command params and live error frame."""
    client, parent_hdrs, dev_id, _ = ws_env

    too_many = {f"k{i}": i for i in range(17)}
    assert "Too many" in (_validate_ws_command_params("PING", too_many) or "")
    too_big = {"blob": "x" * 4100}
    assert "size limit" in (_validate_ws_command_params("PING", too_big) or "")
    assert "reason" in (
        _validate_ws_command_params("LOCK_NOW", {"reason": 123}) or ""
    )
    assert "reason" in (
        _validate_ws_command_params("LOCK_NOW", {"reason": "r" * 256}) or ""
    )
    assert "command_id" in (
        _validate_ws_command_params("LOCK_NOW", {"command_id": 123}) or ""
    )
    assert "command_id" in (
        _validate_ws_command_params("LOCK_NOW", {"command_id": "c" * 101})
        or ""
    )
    for bad_grace in (True, -1, 301, "10"):
        assert "grace_period_sec" in (
            _validate_ws_command_params(
                "LOCK_NOW", {"grace_period_sec": bad_grace}
            )
            or ""
        )
    for bad_min in (0, 181, True, "15"):
        assert "minutes" in (
            _validate_ws_command_params("GRANT_TIME", {"minutes": bad_min})
            or ""
        )
    assert "must match" in (
        _validate_ws_command_params(
            "EXTEND_TIME", {"minutes": 15, "extra_minutes": 30}
        )
        or ""
    )
    assert (
        _validate_ws_command_params("PURGE_LOCAL_DATA", {"scope": "all"})
        is None
    )
    for bad_scope in ("everything", 123):
        assert "scope" in (
            _validate_ws_command_params(
                "PURGE_LOCAL_DATA", {"scope": bad_scope}
            )
            or ""
        )

    with client.websocket_connect(
        f"/ws/commands?client_type=dashboard&device_id={dev_id}",
        headers=parent_hdrs,
    ) as dash_ws:
        dash_ws.send_text(
            json.dumps(
                {
                    "type": "EMERGENCY_COMMAND",
                    "action": "GRANT_TIME",
                    "params": {"minutes": 999},
                }
            )
        )
        err = json.loads(dash_ws.receive_text())
        assert err["type"] == "ERROR"
        assert err["error_code"] == "INVALID_PARAMS"


def test_ws_revocation_unpair_and_profile_erase(
    ws_env: tuple[TestClient, dict[str, str], str, dict[str, str]],
) -> None:
    """Verify proactive WS close and in-loop revocation enforcement."""
    client, parent_hdrs, dev_id, agent_hdrs = ws_env

    # 1. Proactive Dashboard disconnect when parent logs out
    with client.websocket_connect(
        f"/ws/commands?client_type=dashboard&device_id={dev_id}",
        headers=parent_hdrs,
    ) as dash_ws:
        dash_ws.send_text(json.dumps({"type": "PING"}))
        assert json.loads(dash_ws.receive_text())["type"] == "PONG"
        logout_res = client.post("/api/v1/auth/logout", headers=parent_hdrs)
        assert logout_res.status_code == 200
        with pytest.raises(WebSocketDisconnect) as dash_exc:
            dash_ws.receive_text()
        assert dash_exc.value.code == 1008

    # Re-login Parent A to get a fresh active session
    login_2 = client.post(
        "/api/v1/auth/login",
        json={
            "email": "ws.parent.a@ogk.vn",
            "password": "StrongPassword123!",
        },
    )
    assert login_2.status_code == 200
    tok_2 = login_2.json()["access_token"]
    parent_hdrs_2 = {"Authorization": f"Bearer {tok_2}"}

    # 2. In-loop Dashboard & Agent session validation
    assert _is_payload_expired({}) is False
    db_gen = app.dependency_overrides[get_db]()
    db: Session = next(db_gen)
    try:
        assert (
            _is_dashboard_session_valid(db, {"exp": time.time() - 5})
            is False
        )
        assert (
            _is_agent_session_valid(db, dev_id, {"exp": time.time() - 5})
            is False
        )
    finally:
        db_gen.close()

    with client.websocket_connect(
        f"/ws/commands?client_type=dashboard&device_id={dev_id}",
        headers=parent_hdrs_2,
    ) as dash_ws_2:
        db_gen = app.dependency_overrides[get_db]()
        db = next(db_gen)
        try:
            db.query(AuthSession).update({"revoked_at": utc_now()})
            db.commit()
        finally:
            db_gen.close()
        dash_ws_2.send_text(json.dumps({"type": "PING"}))
        with pytest.raises(WebSocketDisconnect) as exc_in_loop:
            dash_ws_2.receive_text()
        assert exc_in_loop.value.code == 1008

    login_3 = client.post(
        "/api/v1/auth/login",
        json={
            "email": "ws.parent.a@ogk.vn",
            "password": "StrongPassword123!",
        },
    )
    assert login_3.status_code == 200
    tok_3 = login_3.json()["access_token"]
    parent_hdrs_3 = {"Authorization": f"Bearer {tok_3}"}

    with client.websocket_connect(
        f"/ws/commands?client_type=agent&device_id={dev_id}",
        headers=agent_hdrs,
    ) as agent_ws:
        db_gen = app.dependency_overrides[get_db]()
        db = next(db_gen)
        try:
            db.query(Device).filter(Device.device_id == dev_id).update(
                {"is_active": False}
            )
            db.commit()
        finally:
            db_gen.close()
        agent_ws.send_text(json.dumps({"type": "PING"}))
        with pytest.raises(WebSocketDisconnect) as agent_exc:
            agent_ws.receive_text()
        assert agent_exc.value.code == 1008

    # Re-enable device & verify proactive close on unpair_device
    db_gen = app.dependency_overrides[get_db]()
    db = next(db_gen)
    try:
        db.query(Device).filter(Device.device_id == dev_id).update(
            {"is_active": True}
        )
        db.commit()
    finally:
        db_gen.close()

    with client.websocket_connect(
        f"/ws/commands?client_type=agent&device_id={dev_id}",
        headers=agent_hdrs,
    ) as agent_ws_unpair:
        unpair_res = client.delete(
            f"/api/v1/enroll/devices/{dev_id}", headers=parent_hdrs_3
        )
        assert unpair_res.status_code == 200
        with pytest.raises(WebSocketDisconnect) as unpair_exc:
            agent_ws_unpair.receive_text()
        assert unpair_exc.value.code == 1008

    # 3. Proactive Agent close on erase_child_data(delete_profile=True)
    p2_hdrs, dev2_id, ag2_hdrs = _enroll_family(
        client,
        email="ws.erase.prof@ogk.vn",
        child_name="Be Erase",
        fingerprint=FP_WS_2,
        hostname="ERASE-PC",
    )
    child2_id = int(
        client.get("/api/v1/policy/children", headers=p2_hdrs).json()[0]["id"]
    )
    with client.websocket_connect(
        f"/ws/commands?client_type=agent&device_id={dev2_id}",
        headers=ag2_hdrs,
    ) as ag2_ws:
        erase_res = client.delete(
            f"/api/v1/events/children/{child2_id}?delete_profile=true",
            headers=p2_hdrs,
        )
        assert erase_res.status_code == 200
        purge_msg = json.loads(ag2_ws.receive_text())
        assert purge_msg["action"] == "PURGE_LOCAL_DATA"
        assert purge_msg["params"]["scope"] == "all"
        with pytest.raises(WebSocketDisconnect) as erase_exc:
            ag2_ws.receive_text()
        assert erase_exc.value.code == 1008

    # 4. Proactive Agent close on delete_child_profile & orphan child guard
    p3_hdrs, dev3_id, ag3_hdrs = _enroll_family(
        client,
        email="ws.del.prof@ogk.vn",
        child_name="Be PolicyDel",
        fingerprint=FP_WS_3,
        hostname="DEL-PC",
    )
    child3_id = int(
        client.get("/api/v1/policy/children", headers=p3_hdrs).json()[0]["id"]
    )
    with client.websocket_connect(
        f"/ws/commands?client_type=agent&device_id={dev3_id}",
        headers=ag3_hdrs,
    ) as ag3_ws:
        del_res = client.delete(
            f"/api/v1/policy/children/{child3_id}", headers=p3_hdrs
        )
        assert del_res.status_code == 200
        with pytest.raises(WebSocketDisconnect) as del_exc:
            ag3_ws.receive_text()
        assert del_exc.value.code == 1008

    # _authenticate_agent_ws returns None if Child row is missing in DB
    p4_hdrs, dev4_id, ag4_hdrs = _enroll_family(
        client,
        email="ws.orphan.child@ogk.vn",
        child_name="Be Orphan",
        fingerprint="4d" * 32,
        hostname="ORPHAN-PC",
    )
    child4_id = int(
        client.get("/api/v1/policy/children", headers=p4_hdrs).json()[0]["id"]
    )
    db_gen = app.dependency_overrides[get_db]()
    db = next(db_gen)
    try:
        db.execute(text("PRAGMA foreign_keys = OFF"))
        db.execute(
            text("DELETE FROM children WHERE id = :cid"), {"cid": child4_id}
        )
        db.commit()
        db.execute(text("PRAGMA foreign_keys = ON"))
        fake_ws: Any = SimpleNamespace(
            headers={
                "authorization": ag4_hdrs["Authorization"],
                "x-device-fingerprint": "4d" * 32,
            }
        )
        assert _authenticate_agent_ws(fake_ws, db, dev4_id) is None
    finally:
        db_gen.close()
