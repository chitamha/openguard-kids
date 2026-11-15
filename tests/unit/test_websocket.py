"""
Unit Tests for Real-Time Emergency WebSocket Channel (PoC 3).
Responsible: TV3 - Tâm
Meets Requirement: Emergency commands (Lock screen, Unlock, Grant +15m) dispatched and executed in < 5 seconds.
"""
import json
import time
import pytest
from fastapi.testclient import TestClient
from server.app.main import app

client = TestClient(app)


def test_websocket_ping_pong():
    """Verify WebSocket keep-alive ping/pong for Agent."""
    with client.websocket_connect("/ws/commands?client_type=agent&device_id=test_dev_01") as ws:
        ws.send_text(json.dumps({"type": "PING"}))
        response = json.loads(ws.receive_text())
        assert response["type"] == "PONG"
        assert "server_time" in response


def test_websocket_emergency_lock_command_flow():
    """
    Full 2-way Emergency Command verification:
    1. Agent connects and listens for commands.
    2. Parent Dashboard connects and triggers 'LOCK_NOW'.
    3. Server delivers command to Agent with latency measurement (< 5s requirement).
    4. Agent responds with ACK.
    5. Dashboard receives AGENT_ACK broadcast.
    """
    device_id = "test_dev_lock_01"

    with client.websocket_connect(f"/ws/commands?client_type=agent&device_id={device_id}") as agent_ws:
        with client.websocket_connect(f"/ws/commands?client_type=dashboard&device_id={device_id}") as dash_ws:
            # Dashboard sends LOCK_NOW command
            start_time = time.time()
            lock_payload = {
                "device_id": device_id,
                "action": "LOCK_NOW",
                "params": {
                    "reason": "Đến giờ đi ngủ",
                    "grace_period_sec": 30,
                    "command_id": "cmd_lock_101"
                }
            }
            dash_ws.send_text(json.dumps(lock_payload))

            # Dashboard receives dispatch result
            dispatch_res = json.loads(dash_ws.receive_text())
            assert dispatch_res["type"] == "DISPATCH_RESULT"
            assert dispatch_res["data"]["action"] == "LOCK_NOW"
            assert dispatch_res["data"]["status"] == "SENT"
            assert dispatch_res["data"]["delivered_count"] == 1
            assert dispatch_res["data"]["dispatch_latency_ms"] < 5000.0  # Must be < 5s

            # Agent receives emergency command
            agent_msg = json.loads(agent_ws.receive_text())
            assert agent_msg["type"] == "EMERGENCY_COMMAND"
            assert agent_msg["action"] == "LOCK_NOW"
            assert agent_msg["params"]["reason"] == "Đến giờ đi ngủ"
            assert agent_msg["params"]["grace_period_sec"] == 30

            # Agent sends ACK back to Server
            exec_latency_ms = round((time.time() - start_time) * 1000, 2)
            assert exec_latency_ms < 5000.0  # Must be < 5 seconds
            agent_ws.send_text(json.dumps({
                "type": "ACK",
                "command_id": "cmd_lock_101",
                "execution_latency_ms": exec_latency_ms,
                "status": "SUCCESS"
            }))

            # Dashboard receives broadcasted AGENT_ACK
            ack_broadcast = json.loads(dash_ws.receive_text())
            assert ack_broadcast["type"] == "AGENT_ACK"
            assert ack_broadcast["device_id"] == device_id
            assert ack_broadcast["command_id"] == "cmd_lock_101"
            assert ack_broadcast["status"] == "SUCCESS"
            assert ack_broadcast["execution_latency_ms"] < 5000.0


def test_websocket_emergency_grant_time_command():
    """Verify GRANT_TIME emergency command dispatch."""
    device_id = "test_dev_grant_01"

    with client.websocket_connect(f"/ws/commands?client_type=agent&device_id={device_id}") as agent_ws:
        with client.websocket_connect(f"/ws/commands?client_type=dashboard&device_id={device_id}") as dash_ws:
            grant_payload = {
                "device_id": device_id,
                "action": "GRANT_TIME",
                "params": {
                    "minutes": 15,
                    "reason": "Thưởng thêm giờ học tập",
                    "command_id": "cmd_grant_202"
                }
            }
            dash_ws.send_text(json.dumps(grant_payload))

            # Dashboard dispatch result
            dispatch_res = json.loads(dash_ws.receive_text())
            assert dispatch_res["data"]["action"] == "GRANT_TIME"
            assert dispatch_res["data"]["status"] == "SENT"

            # Agent receives command
            agent_msg = json.loads(agent_ws.receive_text())
            assert agent_msg["action"] == "GRANT_TIME"
            assert agent_msg["params"]["minutes"] == 15


def test_websocket_agent_offline_handling():
    """Verify Dashboard is notified when Agent is offline."""
    with client.websocket_connect("/ws/commands?client_type=dashboard&device_id=offline_device") as dash_ws:
        dash_ws.send_text(json.dumps({
            "device_id": "offline_device",
            "action": "LOCK_NOW",
            "params": {}
        }))
        dispatch_res = json.loads(dash_ws.receive_text())
        assert dispatch_res["data"]["status"] == "AGENT_OFFLINE"
        assert dispatch_res["data"]["delivered_count"] == 0
