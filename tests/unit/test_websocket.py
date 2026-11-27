"""
Unit Tests for Real-Time Emergency WebSocket Channel (PoC 3).
Meets Requirement: Emergency commands (Lock screen, Unlock, Grant +15m)
dispatched and executed in < 5 seconds.
(Also verifies EXTEND_TIME, SYNC_POLICY, error handling,
and < 50ms local PoC latency.)
"""

import asyncio
import json
import time

from fastapi.testclient import TestClient

from server.app.api.v1.ws import ConnectionManager
from server.app.main import app

client = TestClient(app)


def test_websocket_ping_pong():
    """Verify WebSocket keep-alive ping/pong for Agent."""
    with client.websocket_connect(
        "/ws/commands?client_type=agent&device_id=test_dev_01"
    ) as ws:
        ws.send_text(json.dumps({"type": "PING"}))
        response = json.loads(ws.receive_text())
        assert response["type"] == "PONG"
        assert "server_time" in response

    with client.websocket_connect(
        "/ws/commands?client_type=dashboard&device_id=test_dev_01"
    ) as dash_ws:
        dash_ws.send_text(json.dumps({"type": "PING"}))
        response = json.loads(dash_ws.receive_text())
        assert response["type"] == "PONG"
        assert "server_time" in response


def test_websocket_emergency_lock_command_flow():
    """
    Full 2-way Emergency Command verification:
    1. Agent connects and listens for commands.
    2. Parent Dashboard connects and triggers 'LOCK_NOW'.
    3. Server delivers command to Agent with latency measurement
       (< 5s requirement).
    4. Agent responds with ACK.
    5. Dashboard receives AGENT_ACK broadcast.
    """
    device_id = "test_dev_lock_01"

    with (
        client.websocket_connect(
            f"/ws/commands?client_type=agent&device_id={device_id}"
        ) as agent_ws,
        client.websocket_connect(
            f"/ws/commands?client_type=dashboard&device_id={device_id}"
        ) as dash_ws,
    ):
        # Dashboard sends LOCK_NOW command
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

        # Dashboard receives dispatch result
        dispatch_res = json.loads(dash_ws.receive_text())
        assert dispatch_res["type"] == "DISPATCH_RESULT"
        assert dispatch_res["data"]["action"] == "LOCK_NOW"
        assert dispatch_res["data"]["status"] == "SENT"
        assert dispatch_res["data"]["delivered_count"] == 1
        assert (
            dispatch_res["data"]["dispatch_latency_ms"] < 5000.0
        )  # Must be < 5s
        assert (
            dispatch_res["data"]["dispatch_latency_ms"] < 50.0
        )  # PoC target < 50ms

        # Agent receives emergency command
        agent_msg = json.loads(agent_ws.receive_text())
        assert agent_msg["type"] == "EMERGENCY_COMMAND"
        assert agent_msg["action"] == "LOCK_NOW"
        assert agent_msg["command_id"] == "cmd_lock_101"
        assert agent_msg["params"]["reason"] == "Đến giờ đi ngủ"
        assert agent_msg["params"]["grace_period_sec"] == 30

        # Agent sends ACK back to Server
        exec_latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
        assert exec_latency_ms < 5000.0  # Must be < 5 seconds
        assert exec_latency_ms < 50.0  # PoC target < 50ms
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

        # Dashboard receives broadcasted AGENT_ACK
        ack_broadcast = json.loads(dash_ws.receive_text())
        assert ack_broadcast["type"] == "AGENT_ACK"
        assert ack_broadcast["device_id"] == device_id
        assert ack_broadcast["command_id"] == "cmd_lock_101"
        assert ack_broadcast["status"] == "SUCCESS"
        assert ack_broadcast["execution_latency_ms"] < 5000.0
        assert ack_broadcast["execution_latency_ms"] < 50.0


def test_websocket_emergency_grant_time_command():
    """Verify GRANT_TIME emergency command dispatch."""
    device_id = "test_dev_grant_01"

    with (
        client.websocket_connect(
            f"/ws/commands?client_type=agent&device_id={device_id}"
        ) as agent_ws,
        client.websocket_connect(
            f"/ws/commands?client_type=dashboard&device_id={device_id}"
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

        # Dashboard dispatch result
        dispatch_res = json.loads(dash_ws.receive_text())
        assert dispatch_res["data"]["action"] == "GRANT_TIME"
        assert dispatch_res["data"]["status"] == "SENT"
        assert dispatch_res["data"]["dispatch_latency_ms"] < 50.0

        # Agent receives command
        agent_msg = json.loads(agent_ws.receive_text())
        assert agent_msg["action"] == "GRANT_TIME"
        assert agent_msg["params"]["minutes"] == 15
        assert agent_msg["params"]["extra_minutes"] == 15


def test_websocket_agent_offline_handling():
    """Verify Dashboard is notified when Agent is offline."""
    with client.websocket_connect(
        "/ws/commands?client_type=dashboard&device_id=offline_device"
    ) as dash_ws:
        dash_ws.send_text(
            json.dumps(
                {
                    "device_id": "offline_device",
                    "action": "LOCK_NOW",
                    "params": {},
                }
            )
        )
        dispatch_res = json.loads(dash_ws.receive_text())
        assert dispatch_res["data"]["status"] == "AGENT_OFFLINE"
        assert dispatch_res["data"]["delivered_count"] == 0


def test_websocket_emergency_unlock_command_flow():
    """Verify full 2-way UNLOCK emergency command and ACK flow (< 50ms)."""
    device_id = "test_dev_unlock_01"

    with (
        client.websocket_connect(
            f"/ws/commands?client_type=agent&device_id={device_id}"
        ) as agent_ws,
        client.websocket_connect(
            f"/ws/commands?client_type=dashboard&device_id={device_id}"
        ) as dash_ws,
    ):
        start_time = time.perf_counter()
        dash_ws.send_text(
            json.dumps(
                {
                    "device_id": device_id,
                    "action": "UNLOCK",
                    "command_id": "cmd_unlock_102",
                    "params": {"reason": "Phụ huynh mở khóa cho bé học bài"},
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
            agent_msg["params"]["reason"] == "Phụ huynh mở khóa cho bé học bài"
        )

        exec_latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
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


def test_websocket_emergency_extend_time_command():
    """Verify EXTEND_TIME emergency command and ACK flow (< 50ms)."""
    device_id = "test_dev_extend_01"

    with (
        client.websocket_connect(
            f"/ws/commands?client_type=agent&device_id={device_id}"
        ) as agent_ws,
        client.websocket_connect(
            f"/ws/commands?client_type=dashboard&device_id={device_id}"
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


def test_websocket_error_handling_invalid_json_and_unsupported_action():
    """Verify invalid JSON and unsupported actions return
    structured ERROR frames.
    """
    with client.websocket_connect(
        "/ws/commands?client_type=dashboard&device_id=err_dev"
    ) as dash_ws:
        dash_ws.send_text("{not-valid-json")
        err_json = json.loads(dash_ws.receive_text())
        assert err_json["type"] == "ERROR"
        assert err_json["error_code"] == "INVALID_JSON"

        dash_ws.send_text(
            json.dumps({"device_id": "err_dev", "action": "UNKNOWN_ACTION"})
        )
        err_action = json.loads(dash_ws.receive_text())
        assert err_action["type"] == "ERROR"
        assert err_action["error_code"] == "UNSUPPORTED_ACTION"

    with client.websocket_connect(
        "/ws/commands?client_type=agent&device_id=err_dev"
    ) as agent_ws:
        agent_ws.send_text("{not-valid-json")
        err_agent = json.loads(agent_ws.receive_text())
        assert err_agent["type"] == "ERROR"
        assert err_agent["error_code"] == "INVALID_JSON"


def test_connection_manager_prunes_dead_sockets():
    """Verify ConnectionManager cleans up broken Agent and
    Dashboard sockets during dispatch/broadcast.
    """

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
        await mgr.connect_dashboard(dead_dash)  # type: ignore[arg-type]
        await mgr.connect_dashboard(live_dash)  # type: ignore[arg-type]

        res = await mgr.send_emergency_command(
            "dev_clean", "SYNC_POLICY", {"command_id": "cmd_sync_1"}
        )
        assert res["status"] == "SENT"
        assert res["delivered_count"] == 1
        assert len(mgr.active_agents["dev_clean"]) == 1
        assert len(live_agent.sent) == 1

        await mgr.broadcast_to_dashboards(
            {"type": "AGENT_ACK", "command_id": "cmd_sync_1"}
        )
        assert len(mgr.active_dashboards) == 1
        assert len(live_dash.sent) == 1

    asyncio.run(exercise_cleanup())
