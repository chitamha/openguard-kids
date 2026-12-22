"""
WebSocket Real-Time Emergency Command Hub (RFC 6455).
Responsible: TV3 - Tâm
Meets Requirement: Emergency commands (Lock screen, Unlock, Grant +15m)
executed in < 5 seconds.
"""

import contextlib
import json
import logging
import time
import uuid
from datetime import UTC, datetime, timedelta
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
from server.app.core.bonus_time import record_bonus_grant, to_naive_utc
from server.app.core.security import (
    extract_client_ip,
    is_same_origin_request,
)
from server.app.db.base import utc_now
from server.app.db.session import get_db
from server.app.models.child import Child
from server.app.models.device import Device
from server.app.models.pending_command import acknowledge, enqueue
from server.app.schemas.auth import USER_ROLE_ADMIN

logger = logging.getLogger(__name__)
router = APIRouter()

SUPPORTED_ACTIONS = {
    "LOCK_NOW",
    "UNLOCK",
    "EXTEND_TIME",
    "GRANT_TIME",
    "SYNC_POLICY",
    "PURGE_LOCAL_DATA",
    "PAUSE_CONTROLS",
    "RESUME_CONTROLS",
}
MAX_WS_PARAM_KEYS = 16
MAX_WS_PARAM_BYTES = 4096
MAX_WS_MINUTES = 180
MAX_WS_PAUSE_MINUTES = 480
MAX_WS_GRACE_SECONDS = 300


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_ws_command_params(
    action: str, params: dict[str, Any]
) -> str | None:
    if len(params) > MAX_WS_PARAM_KEYS:
        return "Too many command parameters."
    if len(json.dumps(params, ensure_ascii=False, default=str)) > (
        MAX_WS_PARAM_BYTES
    ):
        return "Command parameters exceed size limit."
    reason = params.get("reason")
    if reason is not None and (
        not isinstance(reason, str) or len(reason) > 255
    ):
        return "reason must be a string up to 255 characters."
    cmd_id = params.get("command_id")
    if cmd_id is not None and (
        not isinstance(cmd_id, str) or len(cmd_id) > 100
    ):
        return "command_id must be a string up to 100 characters."
    if action == "LOCK_NOW" and params.get("grace_period_sec") is not None:
        grace = params["grace_period_sec"]
        if not _is_strict_int(grace) or not (
            0 <= grace <= MAX_WS_GRACE_SECONDS
        ):
            return "grace_period_sec must be an integer between 0 and 300."
    if action in {"GRANT_TIME", "EXTEND_TIME"}:
        raw_m = params.get("minutes")
        raw_e = params.get("extra_minutes")
        for val in (raw_m, raw_e):
            if val is not None and (
                not _is_strict_int(val) or not (1 <= val <= MAX_WS_MINUTES)
            ):
                return "minutes must be an integer between 1 and 180."
        if raw_m is not None and raw_e is not None and raw_m != raw_e:
            return "minutes and extra_minutes must match."
    if action == "PAUSE_CONTROLS":
        dur = params.get("duration_minutes")
        if dur is not None and (
            not _is_strict_int(dur) or not (1 <= dur <= MAX_WS_PAUSE_MINUTES)
        ):
            return "duration_minutes must be an integer between 1 and 480."
        until = params.get("until")
        if until is not None and (
            not isinstance(until, str) or len(until) > 64
        ):
            return "until must be an ISO timestamp string."
    if action == "PURGE_LOCAL_DATA" and params.get("scope") is not None:
        scope = params["scope"]
        if (
            not isinstance(scope, str)
            or scope.strip().lower() not in {"queues_only", "all"}
        ):
            return "scope must be 'queues_only' or 'all'."
    return None


class ConnectionManager:
    """Manages active Agent and Parent-scoped Dashboard WebSocket sockets."""

    def __init__(self) -> None:
        self.active_agents: dict[str, list[WebSocket]] = {}
        self.dashboards_by_parent: dict[int, list[WebSocket]] = {}
        self.dashboard_meta: dict[WebSocket, dict[str, Any]] = {}
        self.agent_meta: dict[WebSocket, dict[str, Any]] = {}

    @property
    def active_dashboards(self) -> list[WebSocket]:
        """Return flattened list of all active Dashboard sockets."""
        return [
            ws
            for sockets in self.dashboards_by_parent.values()
            for ws in sockets
        ]

    async def connect_agent(
        self,
        websocket: WebSocket,
        device_id: str,
        *,
        jti: str | None = None,
        exp: float | None = None,
    ) -> None:
        await websocket.accept()
        if device_id not in self.active_agents:
            self.active_agents[device_id] = []
        self.active_agents[device_id].append(websocket)
        self.agent_meta[websocket] = {
            "device_id": device_id,
            "jti": jti,
            "exp": exp,
        }

    def disconnect_agent(self, websocket: WebSocket, device_id: str) -> None:
        self.agent_meta.pop(websocket, None)
        if device_id in self.active_agents:
            if websocket in self.active_agents[device_id]:
                self.active_agents[device_id].remove(websocket)
            if not self.active_agents[device_id]:
                del self.active_agents[device_id]

    async def connect_dashboard(
        self,
        websocket: WebSocket,
        parent_id: int,
        *,
        role: str = "parent",
        sid: str | None = None,
        jti: str | None = None,
        exp: float | None = None,
    ) -> None:
        await websocket.accept()
        if parent_id not in self.dashboards_by_parent:
            self.dashboards_by_parent[parent_id] = []
        self.dashboards_by_parent[parent_id].append(websocket)
        self.dashboard_meta[websocket] = {
            "user_id": parent_id,
            "role": role,
            "sid": sid,
            "jti": jti,
            "exp": exp,
        }

    def disconnect_dashboard(
        self, websocket: WebSocket, parent_id: int
    ) -> None:
        self.dashboard_meta.pop(websocket, None)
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
                    logger.debug("WebSocket send failed", exc_info=True)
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
        """Send event to owning parent and any connected admin dashboards."""
        targets: list[tuple[WebSocket, int]] = [
            (ws, parent_id)
            for ws in self.dashboards_by_parent.get(parent_id, ())
        ]
        seen = {id(ws) for ws, _ in targets}
        for ws, meta in list(self.dashboard_meta.items()):
            if meta.get("role") == USER_ROLE_ADMIN and id(ws) not in seen:
                targets.append((ws, int(meta["user_id"])))
                seen.add(id(ws))
        if not targets:
            return
        dead_dashboards: list[tuple[WebSocket, int]] = []
        serialized = json.dumps(message)
        for ws, owner_uid in targets:
            try:
                await ws.send_text(serialized)
            except Exception:
                logger.debug("WebSocket send failed", exc_info=True)
                dead_dashboards.append((ws, owner_uid))
        for ws, owner_uid in dead_dashboards:
            self.disconnect_dashboard(ws, owner_uid)

    async def close_revoked_dashboards(
        self,
        *,
        sids: set[str] | None = None,
        jtis: set[str] | None = None,
    ) -> int:
        """Close active Dashboard sockets whose session or JWT was revoked."""
        closed = 0
        for ws, meta in list(self.dashboard_meta.items()):
            if (sids and meta.get("sid") in sids) or (
                jtis and meta.get("jti") in jtis
            ):
                self.disconnect_dashboard(ws, int(meta["user_id"]))
                with contextlib.suppress(Exception):
                    await ws.close(code=status.WS_1008_POLICY_VIOLATION)
                closed += 1
        return closed

    async def close_device_sockets(self, device_id: str) -> int:
        """Close active Agent sockets for an unpaired/deleted device."""
        sockets = list(self.active_agents.get(device_id, ()))
        for ws in sockets:
            self.disconnect_agent(ws, device_id)
            with contextlib.suppress(Exception):
                await ws.close(code=status.WS_1008_POLICY_VIOLATION)
        return len(sockets)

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
                logger.debug("WebSocket send failed", exc_info=True)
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
        .filter(Device.device_id == device_id, Device.is_active.is_(True))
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


def _is_payload_expired(payload: dict[str, object]) -> bool:
    raw_exp = payload.get("exp")
    if isinstance(raw_exp, (int, float)):
        return time.time() >= float(raw_exp)
    return False


def _authenticate_dashboard_ws(
    websocket: WebSocket, db: Session, device_id: str
) -> tuple[int, str, str, dict[str, object]] | None:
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
    return parent_id, parent_email, parent_role, payload


def _is_dashboard_session_valid(
    db: Session, payload: dict[str, object]
) -> bool:
    if _is_payload_expired(payload):
        return False
    try:
        _resolve_parent_from_payload(db, payload)
        db.rollback()
        return True
    except HTTPException:
        db.rollback()
        return False


def _authenticate_agent_ws(
    websocket: WebSocket, db: Session, device_id: str
) -> tuple[str, int, dict[str, object]] | None:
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
    if child is None:
        db.rollback()
        return None
    owner_parent_id = child.parent_id
    approved_device_id = device.device_id
    db.rollback()
    return approved_device_id, owner_parent_id, payload


def _is_agent_session_valid(
    db: Session, device_id: str, payload: dict[str, object]
) -> bool:
    if _is_payload_expired(payload):
        return False
    try:
        device = resolve_device_from_payload(db, payload)
        ok = device.device_id == device_id
        db.rollback()
        return ok
    except HTTPException:
        db.rollback()
        return False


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
        parent_id, parent_email, parent_role, dash_payload = parent_identity
        raw_exp = dash_payload.get("exp")
        await manager.connect_dashboard(
            websocket,
            parent_id,
            role=parent_role,
            sid=str(dash_payload.get("sid") or "") or None,
            jti=str(dash_payload.get("jti") or "") or None,
            exp=(
                float(raw_exp)
                if isinstance(raw_exp, (int, float))
                else None
            ),
        )
        try:
            while True:
                data = await websocket.receive_text()
                if not _is_dashboard_session_valid(db, dash_payload):
                    await websocket.close(
                        code=status.WS_1008_POLICY_VIOLATION
                    )
                    break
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

                param_err = _validate_ws_command_params(action, params)
                if param_err is not None:
                    await _send_ws_error(
                        websocket, "INVALID_PARAMS", param_err
                    )
                    continue

                if action in {"GRANT_TIME", "EXTEND_TIME"}:
                    if not params.get("command_id"):
                        params["command_id"] = f"cmd_ws_{uuid.uuid4().hex}"
                    granted_mins = params.get(
                        "minutes", params.get("extra_minutes", 0)
                    )
                    if isinstance(granted_mins, int) and granted_mins > 0:
                        record_bonus_grant(
                            db,
                            child_id=target_child_id,
                            minutes=granted_mins,
                            source="ws_grant",
                            command_id=str(params["command_id"]),
                            actor_id=parent_id,
                            reason=str(params.get("reason") or ""),
                        )
                elif action == "PAUSE_CONTROLS":
                    dur_mins = int(params.get("duration_minutes") or 120)
                    now_naive = to_naive_utc(utc_now())
                    assert now_naive is not None
                    until_dt = now_naive + timedelta(minutes=dur_mins)
                    params.setdefault("duration_minutes", dur_mins)
                    params.setdefault("until", until_dt.isoformat() + "Z")
                    child_row = (
                        db.query(Child)
                        .filter(Child.id == target_child_id)
                        .first()
                    )
                    if child_row is not None:
                        child_row.parent_break_until = until_dt
                elif action == "RESUME_CONTROLS":
                    child_row = (
                        db.query(Child)
                        .filter(Child.id == target_child_id)
                        .first()
                    )
                    if child_row is not None:
                        child_row.parent_break_until = None

                enqueue(db, target_device, action, params)
                db.commit()
                res = await manager.send_emergency_command(
                    target_device, action, params
                )
                if action != "SYNC_POLICY":
                    res["queued"] = res["status"] == "AGENT_OFFLINE"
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
        approved_device_id, owner_parent_id, agent_payload = agent_identity
        raw_exp = agent_payload.get("exp")
        await manager.connect_agent(
            websocket,
            approved_device_id,
            jti=str(agent_payload.get("jti") or "") or None,
            exp=(
                float(raw_exp)
                if isinstance(raw_exp, (int, float))
                else None
            ),
        )
        try:
            while True:
                data = await websocket.receive_text()
                if not _is_agent_session_valid(
                    db, approved_device_id, agent_payload
                ):
                    await websocket.close(
                        code=status.WS_1008_POLICY_VIOLATION
                    )
                    break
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
                    cid = msg.get("command_id")
                    is_done = (
                        msg.get("status") == "EXECUTED"
                        and isinstance(cid, str)
                    )
                    if is_done:
                        acknowledge(db, approved_device_id, [str(cid)])
                        db.commit()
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
