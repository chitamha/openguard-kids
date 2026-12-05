"""
WebSocket Real-Time Emergency Command Hub (RFC 6455).
Responsible: TV3 - Tâm
Meets Requirement: Emergency commands (Lock screen, Unlock, Grant +15m)
executed in < 5 seconds.
"""

import json
import time
from datetime import UTC, datetime

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect

router = APIRouter()

SUPPORTED_ACTIONS = {
    "LOCK_NOW",
    "UNLOCK",
    "EXTEND_TIME",
    "GRANT_TIME",
    "SYNC_POLICY",
}


class ConnectionManager:
    """Manages active Agent and Dashboard WebSocket connections."""

    def __init__(self) -> None:
        self.active_agents: dict[str, list[WebSocket]] = {}
        self.active_dashboards: list[WebSocket] = []

    async def connect_agent(
        self, websocket: WebSocket, device_id: str
    ) -> None:
        await websocket.accept()
        if device_id not in self.active_agents:
            self.active_agents[device_id] = []
        self.active_agents[device_id].append(websocket)

    def disconnect_agent(self, websocket: WebSocket, device_id: str) -> None:
        if device_id in self.active_agents:
            if websocket in self.active_agents[device_id]:
                self.active_agents[device_id].remove(websocket)
            if not self.active_agents[device_id]:
                del self.active_agents[device_id]

    async def connect_dashboard(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active_dashboards.append(websocket)

    def disconnect_dashboard(self, websocket: WebSocket) -> None:
        if websocket in self.active_dashboards:
            self.active_dashboards.remove(websocket)

    @staticmethod
    def _normalize_params(action: str, params: dict | None) -> dict:
        normalized = dict(params) if params else {}
        if action in {"EXTEND_TIME", "GRANT_TIME"}:
            minutes = normalized.get(
                "minutes", normalized.get("extra_minutes")
            )
            if minutes is not None:
                normalized.setdefault("minutes", minutes)
                normalized.setdefault("extra_minutes", minutes)
        return normalized

    async def send_emergency_command(
        self,
        device_id: str,
        action: str,
        params: dict | None = None,
    ) -> dict:
        start_time = time.perf_counter()
        normalized_params = self._normalize_params(action, params)
        payload: dict = {
            "type": "EMERGENCY_COMMAND",
            "action": action,
            "params": normalized_params,
            "timestamp": datetime.now(UTC).isoformat(),
            "server_dispatch_epoch": time.time(),
        }
        if "command_id" in normalized_params:
            payload["command_id"] = normalized_params["command_id"]

        delivered_count = 0
        if device_id in self.active_agents:
            dead_sockets: list[WebSocket] = []
            serialized = json.dumps(payload)
            for ws in self.active_agents[device_id]:
                try:
                    await ws.send_text(serialized)
                    delivered_count += 1
                except Exception:
                    dead_sockets.append(ws)
            for ws in dead_sockets:
                self.disconnect_agent(ws, device_id)

        elapsed_ms = (time.perf_counter() - start_time) * 1000
        return {
            "action": action,
            "device_id": device_id,
            "delivered_count": delivered_count,
            "dispatch_latency_ms": round(elapsed_ms, 2),
            "status": "SENT" if delivered_count > 0 else "AGENT_OFFLINE",
        }

    async def broadcast_to_dashboards(self, message: dict) -> None:
        dead_dashboards: list[WebSocket] = []
        serialized = json.dumps(message)
        for ws in self.active_dashboards:
            try:
                await ws.send_text(serialized)
            except Exception:
                dead_dashboards.append(ws)
        for ws in dead_dashboards:
            self.disconnect_dashboard(ws)


manager = ConnectionManager()


@router.websocket("/ws/commands")
async def websocket_endpoint(
    websocket: WebSocket,
    client_type: str = Query("agent"),
    device_id: str = Query("default_device"),
) -> None:
    if client_type == "dashboard":
        await manager.connect_dashboard(websocket)
        try:
            while True:
                data = await websocket.receive_text()
                try:
                    msg = json.loads(data)
                except json.JSONDecodeError:
                    await websocket.send_text(
                        json.dumps(
                            {
                                "type": "ERROR",
                                "error_code": "INVALID_JSON",
                                "message": "Invalid JSON payload.",
                            }
                        )
                    )
                    continue

                if msg.get("type") == "PING":
                    await websocket.send_text(
                        json.dumps(
                            {
                                "type": "PONG",
                                "server_time": datetime.now(UTC).isoformat(),
                            }
                        )
                    )
                    continue

                target_device = msg.get("device_id", device_id)
                action = msg.get("action", "LOCK_NOW")
                if action not in SUPPORTED_ACTIONS:
                    await websocket.send_text(
                        json.dumps(
                            {
                                "type": "ERROR",
                                "error_code": "UNSUPPORTED_ACTION",
                                "action": action,
                            }
                        )
                    )
                    continue

                params = dict(msg.get("params") or {})
                if "command_id" in msg and "command_id" not in params:
                    params["command_id"] = msg["command_id"]

                res = await manager.send_emergency_command(
                    target_device, action, params
                )
                await websocket.send_text(
                    json.dumps(
                        {
                            "type": "DISPATCH_RESULT",
                            "data": res,
                        }
                    )
                )
        except WebSocketDisconnect:
            manager.disconnect_dashboard(websocket)
    else:
        await manager.connect_agent(websocket, device_id)
        try:
            while True:
                data = await websocket.receive_text()
                try:
                    msg = json.loads(data)
                except json.JSONDecodeError:
                    await websocket.send_text(
                        json.dumps(
                            {
                                "type": "ERROR",
                                "error_code": "INVALID_JSON",
                                "message": "Invalid JSON payload.",
                            }
                        )
                    )
                    continue

                msg_type = msg.get("type", "")
                if msg_type == "PING":
                    await websocket.send_text(
                        json.dumps(
                            {
                                "type": "PONG",
                                "server_time": datetime.now(UTC).isoformat(),
                            }
                        )
                    )
                elif msg_type == "ACK":
                    await manager.broadcast_to_dashboards(
                        {
                            "type": "AGENT_ACK",
                            "device_id": device_id,
                            "command_id": msg.get("command_id"),
                            "execution_latency_ms": msg.get(
                                "execution_latency_ms", 0
                            ),
                            "status": msg.get("status", "SUCCESS"),
                        }
                    )
        except WebSocketDisconnect:
            manager.disconnect_agent(websocket, device_id)
