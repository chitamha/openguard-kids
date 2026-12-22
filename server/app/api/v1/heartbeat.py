"""Reconcile device commands before accepting offline uploads."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from server.app.api.v1.auth import get_current_device
from server.app.core.bonus_time import (
    get_active_parent_break_until,
    get_bonus_minutes_for_date,
)
from server.app.db.base import utc_now
from server.app.db.session import get_db
from server.app.models.child import Child
from server.app.models.device import Device
from server.app.models.pending_command import PendingCommand, acknowledge
from server.app.models.policy import Policy
from server.app.models.task import RewardTask

router = APIRouter(tags=["Device heartbeat"])


class Heartbeat(BaseModel):
    status: str = Field(min_length=1, max_length=32)
    quota_used_sec: int = Field(ge=0)
    policy_version: int = Field(ge=0)
    acknowledged: list[str] = Field(default_factory=list, max_length=100)


@router.post("/heartbeat")
def heartbeat(
    body: Heartbeat,
    device: Annotated[Device, Depends(get_current_device)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    now = utc_now()
    device.last_heartbeat = now
    acknowledge(db, device.device_id, body.acknowledged)
    pending = db.query(PendingCommand).filter_by(device_id=device.device_id)
    pending.filter(PendingCommand.expires <= now).delete(
        synchronize_session=False
    )
    rows = (
        pending.order_by(
            (PendingCommand.action == "PURGE_LOCAL_DATA").desc(),
            PendingCommand.id,
        )
        .limit(100)
        .all()
    )
    latest = (
        db.query(Policy.version)
        .filter_by(child_id=device.child_id)
        .order_by(Policy.version.desc())
        .first()
    )
    version = latest[0] if latest else 0
    child_row = db.query(Child).filter(Child.id == device.child_id).first()
    active_break = get_active_parent_break_until(child_row, now_utc=now)
    bonus_today = get_bonus_minutes_for_date(db, device.child_id)
    task_rows = (
        db.query(RewardTask)
        .filter(
            RewardTask.child_id == device.child_id,
            RewardTask.status.in_(("assigned", "completed_pending")),
        )
        .order_by(RewardTask.id.desc())
        .limit(50)
        .all()
    )
    result = {
        "child_id": device.child_id,
        "server_time": now.isoformat().replace("+00:00", "Z"),
        "policy_version": version,
        "policy_changed": version != body.policy_version,
        "bonus_minutes_today": bonus_today,
        "parent_break_until": (
            active_break.isoformat() + "Z"
            if active_break is not None
            else None
        ),
        "assigned_tasks": [
            {
                "id": t.id,
                "child_id": t.child_id,
                "title": t.title,
                "description": t.description,
                "reward_minutes": t.reward_minutes,
                "status": t.status,
                "child_note": t.child_note,
                "created_at": t.created_at.isoformat(),
                "completed_at": (
                    t.completed_at.isoformat()
                    if t.completed_at is not None
                    else None
                ),
            }
            for t in task_rows
        ],
        "pending_commands": [
            {
                "action": row.action,
                "command_id": row.command_id,
                "params": row.params,
            }
            for row in rows
        ],
    }
    db.commit()
    return result
