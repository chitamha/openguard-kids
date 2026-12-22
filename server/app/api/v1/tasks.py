"""
API Nhiệm vụ thưởng giờ giữa phụ huynh và trẻ em (Item 4):
- POST /api/v1/tasks: phụ huynh giao nhiệm vụ (mặc định thưởng 15 phút)
- GET /api/v1/tasks: liệt kê nhiệm vụ theo quyền (chống IDOR)
- POST /api/v1/tasks/{task_id}/complete: trẻ báo đã hoàn thành
- POST /api/v1/tasks/{task_id}/resolve: phụ huynh Đồng ý / Từ chối
- DELETE /api/v1/tasks/{task_id}: phụ huynh xóa nhiệm vụ
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.orm import Session

from server.app.api.v1.auth import (
    authorize_child_read_or_403,
    get_current_actor,
    get_current_parent,
    get_owned_child_or_403,
    record_audit_log,
)
from server.app.api.v1.ws import manager
from server.app.core.bonus_time import record_bonus_grant
from server.app.core.config import settings
from server.app.core.rate_limit import limiter
from server.app.core.security import extract_client_ip
from server.app.db.base import utc_now
from server.app.db.session import get_db
from server.app.models.child import Child
from server.app.models.device import Device
from server.app.models.pending_command import enqueue, purge_pending
from server.app.models.task import RewardTask
from server.app.models.user import User
from server.app.schemas.auth import (
    USER_ROLE_ADMIN,
    USER_ROLE_CHILD_VIEW,
    USER_ROLE_PARENT,
)

router = APIRouter(prefix="/tasks", tags=["Reward Tasks"])

VALID_TASK_STATUSES = frozenset(
    {"assigned", "completed_pending", "approved", "rejected"}
)


class RewardTaskCreateRequest(BaseModel):
    """Payload phụ huynh tạo nhiệm vụ thưởng giờ cho trẻ."""

    model_config = ConfigDict(extra="forbid")

    child_id: int = Field(..., ge=1)
    title: str = Field(..., min_length=1, max_length=150)
    description: str = Field(default="", max_length=1000)
    reward_minutes: int = Field(default=15, ge=1, le=180)

    @field_validator("title")
    @classmethod
    def validate_title(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Tiêu đề nhiệm vụ không được để trống.")
        return cleaned

    @field_validator("description")
    @classmethod
    def strip_description(cls, value: str) -> str:
        return value.strip()


class RewardTaskCompleteRequest(BaseModel):
    """Payload trẻ báo đã hoàn thành nhiệm vụ."""

    model_config = ConfigDict(extra="forbid")

    child_note: str = Field(default="", max_length=255)

    @field_validator("child_note")
    @classmethod
    def strip_note(cls, value: str) -> str:
        return value.strip()


class RewardTaskResolveRequest(BaseModel):
    """Payload phụ huynh duyệt Đồng ý hoặc Từ chối nhiệm vụ."""

    model_config = ConfigDict(extra="forbid")

    decision: Literal["approved", "rejected"]
    reward_minutes: int | None = Field(default=None, ge=1, le=180)
    parent_note: str = Field(default="", max_length=255)

    @field_validator("parent_note")
    @classmethod
    def strip_note(cls, value: str) -> str:
        return value.strip()


class RewardTaskResponse(BaseModel):
    """Thông tin nhiệm vụ thưởng giờ trả về qua API."""

    id: int
    child_id: int
    parent_id: int
    title: str
    description: str
    reward_minutes: int
    granted_minutes: int | None = None
    status: str
    child_note: str
    parent_note: str
    created_at: datetime
    completed_at: datetime | None = None
    resolved_at: datetime | None = None
    dispatch_results: list[dict[str, Any]] = Field(default_factory=list)

    model_config = ConfigDict(from_attributes=True)


def _task_ws_payload(
    event_type: str, task: RewardTask, child_name: str = ""
) -> dict[str, Any]:
    return {
        "type": event_type,
        "task_id": task.id,
        "id": task.id,
        "child_id": task.child_id,
        "child_name": child_name,
        "title": task.title,
        "description": task.description,
        "reward_minutes": task.reward_minutes,
        "granted_minutes": task.granted_minutes,
        "status": task.status,
        "child_note": task.child_note,
        "parent_note": task.parent_note,
        "created_at": task.created_at.isoformat(),
        "completed_at": (
            task.completed_at.isoformat()
            if task.completed_at is not None
            else None
        ),
        "resolved_at": (
            task.resolved_at.isoformat()
            if task.resolved_at is not None
            else None
        ),
    }


def _active_device_ids(db: Session, child_id: int) -> list[str]:
    rows = (
        db.query(Device.device_id)
        .filter(Device.child_id == child_id, Device.is_active.is_(True))
        .all()
    )
    return [str(r[0]) for r in rows]


@router.post(
    "",
    response_model=RewardTaskResponse,
    status_code=status.HTTP_201_CREATED,
)
@limiter.limit(settings.TASKS_WRITE_RATE_LIMIT)
async def create_reward_task(
    payload: RewardTaskCreateRequest,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> RewardTaskResponse:
    """Phụ huynh giao nhiệm vụ mới kèm mức thưởng phút (mặc định 15p)."""
    child = get_owned_child_or_403(db, payload.child_id, current_user)
    task = RewardTask(
        child_id=child.id,
        parent_id=child.parent_id,
        title=payload.title,
        description=payload.description,
        reward_minutes=payload.reward_minutes,
        status="assigned",
    )
    db.add(task)
    db.flush()
    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="ASSIGN_TASK",
        target_child_id=child.id,
        new_value=json.dumps(
            {
                "task_id": task.id,
                "title": task.title,
                "reward_minutes": task.reward_minutes,
            },
            ensure_ascii=False,
        ),
        ip_address=extract_client_ip(request),
    )
    dev_ids = _active_device_ids(db, child.id)
    db.commit()
    db.refresh(task)

    ws_event = _task_ws_payload("TASK_ASSIGNED", task, child.name)
    for dev_id in dev_ids:
        await manager.send_to_device(dev_id, ws_event)
    await manager.send_to_parent_dashboards(child.parent_id, ws_event)
    return RewardTaskResponse.model_validate(task)


@router.get("", response_model=list[RewardTaskResponse])
def list_reward_tasks(
    actor: Annotated[
        tuple[User | None, Device | None], Depends(get_current_actor)
    ],
    db: Annotated[Session, Depends(get_db)],
    child_id: Annotated[int | None, Query(gt=0)] = None,
    status_filter: Annotated[
        str | None, Query(alias="status", max_length=24)
    ] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[RewardTaskResponse]:
    """Liệt kê nhiệm vụ theo quyền sở hữu (chống IDOR)."""
    user, device = actor
    query = db.query(RewardTask)
    if child_id is not None:
        authorize_child_read_or_403(db, child_id, actor)
        query = query.filter(RewardTask.child_id == child_id)
    elif device is not None:
        query = query.filter(RewardTask.child_id == device.child_id)
    else:
        assert user is not None
        if user.role == USER_ROLE_CHILD_VIEW:
            if user.linked_child_id is None:
                return []
            query = query.filter(
                RewardTask.child_id == user.linked_child_id
            )
        elif user.role != USER_ROLE_ADMIN:
            query = query.join(
                Child, RewardTask.child_id == Child.id
            ).filter(Child.parent_id == user.id)

    if status_filter is not None:
        cleaned = status_filter.strip().lower()
        if cleaned not in VALID_TASK_STATUSES:
            raise HTTPException(
                status_code=422,
                detail={
                    "error_code": "INVALID_TASK_STATUS",
                    "message": "Trạng thái nhiệm vụ không hợp lệ.",
                },
            )
        query = query.filter(RewardTask.status == cleaned)

    rows = (
        query.order_by(RewardTask.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return [RewardTaskResponse.model_validate(row) for row in rows]


@router.post("/{task_id}/complete", response_model=RewardTaskResponse)
@limiter.limit(settings.TASKS_WRITE_RATE_LIMIT)
async def complete_reward_task(
    task_id: int,
    payload: RewardTaskCompleteRequest,
    request: Request,
    actor: Annotated[
        tuple[User | None, Device | None], Depends(get_current_actor)
    ],
    db: Annotated[Session, Depends(get_db)],
) -> RewardTaskResponse:
    """Trẻ nhấn 'Đã hoàn thành' từ Agent hoặc Góc của bé để báo phụ huynh."""
    user, device = actor
    task = db.query(RewardTask).filter(RewardTask.id == task_id).first()
    if task is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error_code": "TASK_NOT_FOUND",
                "message": "Không tìm thấy nhiệm vụ.",
            },
        )
    if device is not None:
        if purge_pending(db, device.device_id):
            raise HTTPException(409, "PURGE_REQUIRED")
        if device.child_id != task.child_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "error_code": "CHILD_PROFILE_NOT_FOUND",
                    "message": (
                        "Thiết bị không có quyền thao tác nhiệm vụ này."
                    ),
                },
            )
        child = db.query(Child).filter(Child.id == task.child_id).first()
        assert child is not None
        actor_id = child.parent_id
        actor_email = f"device:{device.device_id}"
    else:
        assert user is not None
        if user.role == USER_ROLE_PARENT:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "error_code": "FORBIDDEN_ROLE",
                    "message": (
                        "Chỉ trẻ em hoặc thiết bị của trẻ mới được đánh dấu "
                        "đã hoàn thành nhiệm vụ."
                    ),
                },
            )
        child = authorize_child_read_or_403(db, task.child_id, actor)
        actor_id = user.id
        actor_email = user.email

    if task.status != "assigned":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error_code": "TASK_NOT_ASSIGNED",
                "message": "Nhiệm vụ này đã được báo hoàn thành hoặc xử lý.",
            },
        )

    task.status = "completed_pending"
    task.completed_at = utc_now()
    task.child_note = payload.child_note
    record_audit_log(
        db,
        actor_id=actor_id,
        actor_email=actor_email,
        action="COMPLETE_TASK",
        target_child_id=child.id,
        old_value=json.dumps({"status": "assigned"}, ensure_ascii=False),
        new_value=json.dumps(
            {
                "task_id": task.id,
                "title": task.title,
                "status": task.status,
            },
            ensure_ascii=False,
        ),
        ip_address=extract_client_ip(request),
    )
    dev_ids = _active_device_ids(db, child.id)
    db.commit()
    db.refresh(task)

    ws_event = _task_ws_payload("TASK_COMPLETED", task, child.name)
    await manager.send_to_parent_dashboards(child.parent_id, ws_event)
    for dev_id in dev_ids:
        await manager.send_to_device(dev_id, ws_event)
    return RewardTaskResponse.model_validate(task)


@router.post("/{task_id}/resolve", response_model=RewardTaskResponse)
@limiter.limit(settings.TASKS_WRITE_RATE_LIMIT)
async def resolve_reward_task(
    task_id: int,
    payload: RewardTaskResolveRequest,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> RewardTaskResponse:
    """Phụ huynh xác nhận Đồng ý (thưởng giờ) hoặc Từ chối nhiệm vụ."""
    task = db.query(RewardTask).filter(RewardTask.id == task_id).first()
    if task is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error_code": "TASK_NOT_FOUND",
                "message": "Không tìm thấy nhiệm vụ.",
            },
        )
    child = get_owned_child_or_403(db, task.child_id, current_user)
    if task.status != "completed_pending":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error_code": "TASK_NOT_READY_FOR_REVIEW",
                "message": (
                    "Chỉ duyệt được nhiệm vụ trẻ đã nhấn Đã hoàn thành."
                ),
            },
        )

    old_status = task.status
    task.status = payload.decision
    task.parent_note = payload.parent_note
    task.resolved_at = utc_now()

    granted = 0
    if payload.decision == "approved":
        granted = payload.reward_minutes or task.reward_minutes or 15
        record_bonus_grant(
            db,
            child_id=child.id,
            minutes=granted,
            source="task_reward",
            command_id=f"task:{task.id}",
            actor_id=current_user.id,
            reason=f"Thưởng nhiệm vụ: {task.title}",
        )
    task.granted_minutes = granted

    dev_ids = _active_device_ids(db, child.id)
    cmd_params: dict[str, Any] | None = None
    if granted > 0:
        cmd_params = {
            "minutes": granted,
            "extra_minutes": granted,
            "task_id": task.id,
            "reason": f"Thưởng hoàn thành nhiệm vụ: {task.title}",
            "command_id": f"cmd_task_{task.id}",
        }
        for dev_id in dev_ids:
            enqueue(db, dev_id, "GRANT_TIME", cmd_params)

    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action=f"RESOLVE_TASK_{payload.decision.upper()}",
        target_child_id=child.id,
        old_value=json.dumps({"status": old_status}, ensure_ascii=False),
        new_value=json.dumps(
            {
                "task_id": task.id,
                "title": task.title,
                "status": task.status,
                "granted_minutes": granted,
            },
            ensure_ascii=False,
        ),
        ip_address=extract_client_ip(request),
    )
    db.commit()
    db.refresh(task)

    dispatches: list[dict[str, Any]] = []
    ws_event = _task_ws_payload("TASK_RESOLVED", task, child.name)
    for dev_id in dev_ids:
        if cmd_params is not None:
            dispatches.append(
                await manager.send_emergency_command(
                    device_id=dev_id,
                    action="GRANT_TIME",
                    params=cmd_params,
                )
            )
        await manager.send_to_device(dev_id, ws_event)
    await manager.send_to_parent_dashboards(child.parent_id, ws_event)
    resp = RewardTaskResponse.model_validate(task)
    return resp.model_copy(update={"dispatch_results": dispatches})


@router.delete("/{task_id}")
@limiter.limit(settings.TASKS_WRITE_RATE_LIMIT)
async def delete_reward_task(
    task_id: int,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Phụ huynh xóa nhiệm vụ đã giao."""
    task = db.query(RewardTask).filter(RewardTask.id == task_id).first()
    if task is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error_code": "TASK_NOT_FOUND",
                "message": "Không tìm thấy nhiệm vụ.",
            },
        )
    child = get_owned_child_or_403(db, task.child_id, current_user)
    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="DELETE_TASK",
        target_child_id=child.id,
        old_value=json.dumps(
            {
                "task_id": task.id,
                "title": task.title,
                "status": task.status,
            },
            ensure_ascii=False,
        ),
        ip_address=extract_client_ip(request),
    )
    db.delete(task)
    db.commit()
    return {"message": "Đã xóa nhiệm vụ.", "task_id": task_id}
