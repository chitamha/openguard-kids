"""
WebSocket Real-Time Emergency Command Hub (RFC 6455).
Responsible: TV3 - Tâm
Meets Requirement: Emergency commands (Lock screen, Unlock, Grant +15m)
executed in < 5 seconds.
"""

import json
import time
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from sqlalchemy.orm import Session

from server.app.api.v1.auth import (
    ACCESS_COOKIE_NAME,
    _decode_access_payload,
    _resolve_parent_from_payload,
    record_audit_log,
    resolve_device_from_payload,
)
from server.app.core.security import (
    extract_client_ip,
    is_same_origin_request,
)
from server.app.db.session import get_db
from server.app.models.child import Child
from server.app.models.device import Device
from server.app.schemas.auth import USER_ROLE_ADMIN

router = APIRouter()

SUPPORTED_ACTIONS = {
    "LOCK_NOW",
    "UNLOCK",
    "EXTEND_TIME",
    "GRANT_TIME",
    "SYNC_POLICY",
    "PURGE_LOCAL_DATA",
}


class ConnectionManager:
    """Manages active Agent and Parent-scoped Dashboard WebSocket sockets."""

    def __init__(self) -> None:
        self.active_agents: dict[str, list[WebSocket]] = {}
        self.dashboards_by_parent: dict[int, list[WebSocket]] = {}

    @property
    def active_dashboards(self) -> list[WebSocket]:
        """Return flattened list of all active Dashboard sockets."""
        return [
            ws
            for sockets in self.dashboards_by_parent.values()
            for ws in sockets
        ]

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

    async def connect_dashboard(
        self, websocket: WebSocket, parent_id: int
    ) -> None:
        await websocket.accept()
        if parent_id not in self.dashboards_by_parent:
            self.dashboards_by_parent[parent_id] = []
        self.dashboards_by_parent[parent_id].append(websocket)

    def disconnect_dashboard(
        self, websocket: WebSocket, parent_id: int
    ) -> None:
        if parent_id in self.dashboards_by_parent:
            if websocket in self.dashboards_by_parent[parent_id]:
                self.dashboards_by_parent[parent_id].remove(websocket)
            if not self.dashboards_by_parent[parent_id]:
                del self.dashboards_by_parent[parent_id]

    @staticmethod
    def _normalize_params(
        action: str, params: dict[str, Any] | None
    ) -> dict[str, Any]:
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
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        start_time = time.perf_counter()
        normalized_params = self._normalize_params(action, params)
        payload: dict[str, Any] = {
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

    async def send_to_parent_dashboards(
        self, parent_id: int, message: dict[str, Any]
    ) -> None:
        """Send AGENT_ACK only to Dashboard sockets of the owning parent."""
        sockets = list(self.dashboards_by_parent.get(parent_id, ()))
        if not sockets:
            return
        dead_dashboards: list[WebSocket] = []
        serialized = json.dumps(message)
        for ws in sockets:
            try:
                await ws.send_text(serialized)
            except Exception:
                dead_dashboards.append(ws)
        for ws in dead_dashboards:
            self.disconnect_dashboard(ws, parent_id)

    async def send_to_device(
        self, device_id: str, message: dict[str, Any]
    ) -> bool:
        """Send a real-time JSON message to active sockets of a device."""
        sockets = list(self.active_agents.get(device_id, ()))
        if not sockets:
            return False
        dead_sockets: list[WebSocket] = []
        serialized = json.dumps(message)
        delivered = 0
        for ws in sockets:
            try:
                await ws.send_text(serialized)
                delivered += 1
            except Exception:
                dead_sockets.append(ws)
        for ws in dead_sockets:
            self.disconnect_agent(ws, device_id)
        return delivered > 0


manager = ConnectionManager()


def _extract_ws_token(websocket: WebSocket) -> tuple[str | None, bool]:
    """Extract JWT from Bearer header or HttpOnly cookie with source flag."""
    auth_header = websocket.headers.get("authorization", "").strip()
    if auth_header.lower().startswith("bearer "):
        return (auth_header[7:].strip() or None), False
    cookie_token = websocket.cookies.get(ACCESS_COOKIE_NAME, "").strip()
    return (cookie_token or None), bool(cookie_token)


def _get_owned_device_child_id(
    db: Session,
    parent_id: int,
    device_id: str,
    *,
    role: str = "parent",
) -> int | None:
    """Verify device belongs to parent or admin and return child_id."""
    query = (
        db.query(Device.child_id)
        .join(Child, Device.child_id == Child.id)
        .filter(Device.device_id == device_id)
    )
    if role != USER_ROLE_ADMIN:
        query = query.filter(Child.parent_id == parent_id)
    row = query.first()
    db.rollback()
    return int(row[0]) if row is not None else None


async def _send_ws_error(
    websocket: WebSocket, error_code: str, message: str, **extra: Any
) -> None:
    frame: dict[str, Any] = {
        "type": "ERROR",
        "error_code": error_code,
        "message": message,
        **extra,
    }
    await websocket.send_text(json.dumps(frame))


def _authenticate_dashboard_ws(
    websocket: WebSocket, db: Session, device_id: str
) -> tuple[int, str, str] | None:
    """Validate Parent/Admin JWT, Origin (CSWSH), and device ownership."""
    token, used_cookie = _extract_ws_token(websocket)
    if not token:
        return None
    if used_cookie and not is_same_origin_request(websocket):
        return None
    try:
        payload = _decode_access_payload(token)
        parent = _resolve_parent_from_payload(db, payload)
    except HTTPException:
        db.rollback()
        return None
    parent_id = parent.id
    parent_email = parent.email
    parent_role = parent.role
    if (
        _get_owned_device_child_id(
            db, parent_id, device_id, role=parent_role
        )
        is None
    ):
        return None
    return parent_id, parent_email, parent_role


def _authenticate_agent_ws(
    websocket: WebSocket, db: Session, device_id: str
) -> tuple[str, int] | None:
    """Validate Device JWT, fingerprint, and device_id before accepting WS."""
    token, _ = _extract_ws_token(websocket)
    if not token:
        return None
    fp_header = websocket.headers.get("x-device-fingerprint")
    try:
        payload = _decode_access_payload(token)
        device = resolve_device_from_payload(
            db, payload, device_fingerprint_header=fp_header
        )
    except HTTPException:
        db.rollback()
        return None

    if device.device_id != device_id:
        db.rollback()
        return None

    child = db.query(Child).filter(Child.id == device.child_id).first()
    assert child is not None
    owner_parent_id = child.parent_id
    approved_device_id = device.device_id
    db.rollback()
    return approved_device_id, owner_parent_id


@router.websocket("/ws/commands")
async def websocket_endpoint(
    websocket: WebSocket,
    db: Annotated[Session, Depends(get_db)],
    client_type: str = Query("agent"),
    device_id: str = Query("default_device"),
) -> None:
    if client_type == "dashboard":
        parent_identity = _authenticate_dashboard_ws(websocket, db, device_id)
        if parent_identity is None:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return
        parent_id, parent_email, parent_role = parent_identity

        await manager.connect_dashboard(websocket, parent_id)
        try:
            while True:
                data = await websocket.receive_text()
                try:
                    msg = json.loads(data)
                except json.JSONDecodeError:
                    await _send_ws_error(
                        websocket, "INVALID_JSON", "Invalid JSON payload."
                    )
                    continue

                if not isinstance(msg, dict):
                    await _send_ws_error(
                        websocket,
                        "INVALID_PAYLOAD",
                        "JSON payload must be an object.",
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

                target_device = str(msg.get("device_id") or device_id)
                target_child_id = _get_owned_device_child_id(
                    db, parent_id, target_device, role=parent_role
                )
                if target_child_id is None:
                    await _send_ws_error(
                        websocket,
                        "FORBIDDEN_DEVICE",
                        "Target device does not belong to current parent.",
                    )
                    continue

                action = str(msg.get("action", "LOCK_NOW"))
                if action not in SUPPORTED_ACTIONS:
                    await _send_ws_error(
                        websocket,
                        "UNSUPPORTED_ACTION",
                        "Unsupported command action.",
                        action=action,
                    )
                    continue

                raw_params = msg.get("params")
                if raw_params is not None and not isinstance(raw_params, dict):
                    await _send_ws_error(
                        websocket,
                        "INVALID_PARAMS",
                        "Command params must be a JSON object.",
                    )
                    continue

                params = dict(raw_params) if raw_params else {}
                if "command_id" in msg and "command_id" not in params:
                    params["command_id"] = msg["command_id"]

                res = await manager.send_emergency_command(
                    target_device, action, params
                )
                audit_payload = {
                    "device_id": target_device,
                    "status": res["status"],
                    **manager._normalize_params(action, params),
                }
                record_audit_log(
                    db,
                    actor_id=parent_id,
                    actor_email=parent_email,
                    action=action,
                    target_child_id=target_child_id,
                    new_value=json.dumps(audit_payload, ensure_ascii=False),
                    ip_address=extract_client_ip(websocket),
                )
                db.commit()
                await websocket.send_text(
                    json.dumps(
                        {
                            "type": "DISPATCH_RESULT",
                            "data": res,
                        }
                    )
                )
        except WebSocketDisconnect:
            pass
        finally:
            manager.disconnect_dashboard(websocket, parent_id)
    elif client_type == "agent":
        agent_identity = _authenticate_agent_ws(websocket, db, device_id)
        if agent_identity is None:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return
        approved_device_id, owner_parent_id = agent_identity

        await manager.connect_agent(websocket, approved_device_id)
        try:
            while True:
                data = await websocket.receive_text()
                try:
                    msg = json.loads(data)
                except json.JSONDecodeError:
                    await _send_ws_error(
                        websocket, "INVALID_JSON", "Invalid JSON payload."
                    )
                    continue

                if not isinstance(msg, dict):
                    await _send_ws_error(
                        websocket,
                        "INVALID_PAYLOAD",
                        "JSON payload must be an object.",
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
                    await manager.send_to_parent_dashboards(
                        owner_parent_id,
                        {
                            "type": "AGENT_ACK",
                            "device_id": approved_device_id,
                            "command_id": msg.get("command_id"),
                            "execution_latency_ms": msg.get(
                                "execution_latency_ms", 0
                            ),
                            "status": msg.get("status", "SUCCESS"),
                        },
                    )
        except WebSocketDisconnect:
            pass
        finally:
            manager.disconnect_agent(websocket, approved_device_id)
    else:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
