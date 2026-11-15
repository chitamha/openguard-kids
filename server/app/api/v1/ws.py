"""
WebSocket Real-Time Emergency Command Hub (RFC 6455).
Responsible: TV3 - Tâm
Meets Requirement: Emergency commands (Lock screen, Unlock, Grant +15m) executed in < 5 seconds.
"""
import json
import time
from typing import Dict, List, Optional
from fastapi import APIRouter, WebSocket, WebSocketDisconnect, Query
from datetime import datetime

router = APIRouter()


class ConnectionManager:
    def __init__(self):
        self.active_agents: Dict[str, List[WebSocket]] = {}
        self.active_dashboards: List[WebSocket] = []

    async def connect_agent(self, websocket: WebSocket, device_id: str):
        await websocket.accept()
        if device_id not in self.active_agents:
            self.active_agents[device_id] = []
        self.active_agents[device_id].append(websocket)

    def disconnect_agent(self, websocket: WebSocket, device_id: str):
        if device_id in self.active_agents:
            if websocket in self.active_agents[device_id]:
                self.active_agents[device_id].remove(websocket)
            if not self.active_agents[device_id]:
                del self.active_agents[device_id]

    async def connect_dashboard(self, websocket: WebSocket):
        await websocket.accept()
        self.active_dashboards.append(websocket)

    def disconnect_dashboard(self, websocket: WebSocket):
        if websocket in self.active_dashboards:
            self.active_dashboards.remove(websocket)

    async def send_emergency_command(self, device_id: str, action: str, params: Optional[dict] = None) -> dict:
        start_time = time.time()
        payload = {
            "type": "EMERGENCY_COMMAND",
            "action": action,
            "params": params if params else {},
            "timestamp": datetime.utcnow().isoformat(),
            "server_dispatch_epoch": start_time
        }
        delivered_count = 0
        if device_id in self.active_agents:
            dead_sockets = []
            for ws in self.active_agents[device_id]:
                try:
                    await ws.send_text(json.dumps(payload))
                    delivered_count += 1
                except Exception:
                    dead_sockets.append(ws)
            for ws in dead_sockets:
                self.disconnect_agent(ws, device_id)

        elapsed_ms = (time.time() - start_time) * 1000
        return {
            "action": action,
            "device_id": device_id,
            "delivered_count": delivered_count,
            "dispatch_latency_ms": round(elapsed_ms, 2),
            "status": "SENT" if delivered_count > 0 else "AGENT_OFFLINE"
        }

    async def broadcast_to_dashboards(self, message: dict):
        dead_dashboards = []
        for ws in self.active_dashboards:
            try:
                await ws.send_text(json.dumps(message))
            except Exception:
                dead_dashboards.append(ws)
        for ws in dead_dashboards:
            self.disconnect_dashboard(ws)


manager = ConnectionManager()


@router.websocket("/ws/commands")
async def websocket_endpoint(
    websocket: WebSocket,
    client_type: str = Query("agent"),
    device_id: str = Query("default_device")
):
    if client_type == "dashboard":
        await manager.connect_dashboard(websocket)
        try:
            while True:
                data = await websocket.receive_text()
                msg = json.loads(data)
                target_device = msg.get("device_id", device_id)
                action = msg.get("action", "LOCK_NOW")
                params = msg.get("params", {})
                res = await manager.send_emergency_command(target_device, action, params)
                await websocket.send_text(json.dumps({
                    "type": "DISPATCH_RESULT",
                    "data": res
                }))
        except WebSocketDisconnect:
            manager.disconnect_dashboard(websocket)
    else:
        await manager.connect_agent(websocket, device_id)
        try:
            while True:
                data = await websocket.receive_text()
                msg = json.loads(data)
                msg_type = msg.get("type", "")
                if msg_type == "PING":
                    await websocket.send_text(json.dumps({
                        "type": "PONG",
                        "server_time": datetime.utcnow().isoformat()
                    }))
                elif msg_type == "ACK":
                    await manager.broadcast_to_dashboards({
                        "type": "AGENT_ACK",
                        "device_id": device_id,
                        "command_id": msg.get("command_id"),
                        "execution_latency_ms": msg.get("execution_latency_ms", 0),
                        "status": msg.get("status", "SUCCESS")
                    })
        except WebSocketDisconnect:
            manager.disconnect_agent(websocket, device_id)
