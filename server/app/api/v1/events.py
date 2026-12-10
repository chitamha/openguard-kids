"""
API Thu thập sự kiện theo lô Idempotent & Quyền riêng tư trẻ em (NT2, F3):
- POST /api/v1/events/batch: nhận sự kiện theo lô, khử trùng qua
  idempotency_key, từ chối 422 mọi payload vi phạm NT2 (URL path/query,
  tiêu đề cửa sổ, keylogger, screenshot)
- GET /api/v1/events/children/{child_id}: xem thống kê và sự kiện gần đây
  (phụ huynh hoặc thiết bị của trẻ theo NT5)
- DELETE /api/v1/events/children/{child_id} và /my-data: API 'Xóa toàn bộ
  dữ liệu của con tôi' tuân thủ F3 và Nghị định 13/2023/NĐ-CP
"""

import json
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from server.app.api.v1.auth import (
    get_current_actor,
    get_current_device,
    get_current_parent,
    get_owned_child_or_403,
    record_audit_log,
)
from server.app.api.v1.ws import manager
from server.app.core.security import extract_client_ip
from server.app.db.base import utc_now
from server.app.db.session import get_db
from server.app.models.child import Child
from server.app.models.device import Device
from server.app.models.event import Event
from server.app.models.event_batch import EventBatch
from server.app.models.request import ChildRequest
from server.app.models.user import User
from server.app.schemas.event import (
    ACTIVE_EVENT_TYPES,
    APP_BLOCKED_EVENT_TYPES,
    WEB_BLOCKED_EVENT_TYPES,
    ChildEventsSummaryResponse,
    EraseChildDataResponse,
    EventBatchRequest,
    EventBatchResponse,
    EventResponse,
)

router = APIRouter(prefix="/events", tags=["Telemetry Events & Privacy"])


def _duplicate_batch_response(
    idempotency_key: str, device: Device
) -> EventBatchResponse:
    return EventBatchResponse(
        status="DUPLICATE_BATCH_IGNORED",
        code="DUPLICATE_BATCH_IGNORED",
        idempotency_key=idempotency_key,
        device_id=device.device_id,
        child_id=device.child_id,
        accepted_count=0,
        deduplicated=True,
    )


def _delete_data_for_child_ids(
    db: Session, child_ids: list[int]
) -> tuple[int, int, int]:
    if not child_ids:
        return 0, 0, 0
    deleted_events = int(
        db.query(Event)
        .filter(Event.child_id.in_(child_ids))
        .delete(synchronize_session=False)
    )
    deleted_batches = int(
        db.query(EventBatch)
        .filter(EventBatch.child_id.in_(child_ids))
        .delete(synchronize_session=False)
    )
    deleted_requests = int(
        db.query(ChildRequest)
        .filter(ChildRequest.child_id.in_(child_ids))
        .delete(synchronize_session=False)
    )
    return deleted_events, deleted_batches, deleted_requests


@router.post("/batch", response_model=EventBatchResponse)
def ingest_event_batch(
    payload: EventBatchRequest,
    device: Annotated[Device, Depends(get_current_device)],
    db: Annotated[Session, Depends(get_db)],
) -> EventBatchResponse:
    """Tiếp nhận lô sự kiện chuẩn NT2 và khử trùng qua idempotency_key."""
    if payload.device_id is not None and payload.device_id != device.device_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error_code": "DEVICE_MISMATCH",
                "message": (
                    "device_id trong payload không khớp thiết bị đã xác thực."
                ),
            },
        )

    existing_batch = (
        db.query(EventBatch)
        .filter(
            EventBatch.device_id == device.device_id,
            EventBatch.idempotency_key == payload.idempotency_key,
        )
        .first()
    )
    if existing_batch is not None:
        return _duplicate_batch_response(payload.idempotency_key, device)

    now_utc = utc_now()
    batch = EventBatch(
        idempotency_key=payload.idempotency_key,
        device_id=device.device_id,
        child_id=device.child_id,
        event_count=len(payload.events),
        created_at=now_utc,
    )
    db.add(batch)
    for item in payload.events:
        event_ts = item.timestamp if item.timestamp is not None else now_utc
        db.add(
            Event(
                device_id=device.device_id,
                child_id=device.child_id,
                event_type=item.event_type,
                subject=item.subject,
                duration_sec=item.duration_sec,
                timestamp=event_ts,
            )
        )
    device.last_heartbeat = now_utc

    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        return _duplicate_batch_response(payload.idempotency_key, device)

    return EventBatchResponse(
        status="ACCEPTED",
        code="BATCH_RECORDED",
        idempotency_key=payload.idempotency_key,
        device_id=device.device_id,
        child_id=device.child_id,
        accepted_count=len(payload.events),
        deduplicated=False,
    )


@router.get("/children/{child_id}", response_model=ChildEventsSummaryResponse)
def get_child_events_summary(
    child_id: int,
    actor: Annotated[
        tuple[User | None, Device | None], Depends(get_current_actor)
    ],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    event_type: Annotated[str | None, Query(max_length=50)] = None,
) -> ChildEventsSummaryResponse:
    """Xem thống kê và nhật ký sự kiện NT2 của trẻ (cho phụ huynh/trẻ)."""
    parent_user, device = actor
    if device is not None:
        if device.child_id != child_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "error_code": "CHILD_PROFILE_NOT_FOUND",
                    "message": (
                        "Thiết bị không có quyền xem dữ liệu trẻ khác."
                    ),
                },
            )
    else:
        assert parent_user is not None
        get_owned_child_or_403(db, child_id, parent_user.id)

    base_query = db.query(Event).filter(Event.child_id == child_id)
    if event_type is not None:
        cleaned_type = event_type.strip().lower()
        base_query = base_query.filter(Event.event_type == cleaned_type)

    total_events = base_query.count()
    total_active_seconds = int(
        db.query(func.coalesce(func.sum(Event.duration_sec), 0))
        .filter(
            Event.child_id == child_id,
            Event.event_type.in_(ACTIVE_EVENT_TYPES),
        )
        .scalar()
        or 0
    )
    blocked_attempts = (
        db.query(Event)
        .filter(
            Event.child_id == child_id,
            Event.event_type.in_(
                WEB_BLOCKED_EVENT_TYPES | APP_BLOCKED_EVENT_TYPES
            ),
        )
        .count()
    )
    recent_events = (
        base_query.order_by(Event.timestamp.desc(), Event.id.desc())
        .limit(limit)
        .all()
    )

    return ChildEventsSummaryResponse(
        child_id=child_id,
        total_events=total_events,
        total_active_seconds=total_active_seconds,
        blocked_attempts=blocked_attempts,
        events=[EventResponse.model_validate(ev) for ev in recent_events],
    )


async def _notify_agents_purge_queue(
    device_ids: list[str], *, delete_profile: bool = False
) -> None:
    """Đẩy tín hiệu PURGE_LOCAL_DATA để Agent xóa hàng đợi sự kiện cục bộ."""
    scope = "all" if delete_profile else "queues_only"
    for dev_id in device_ids:
        await manager.send_emergency_command(
            device_id=dev_id,
            action="PURGE_LOCAL_DATA",
            params={
                "scope": scope,
                "command_id": f"cmd_purge_{uuid.uuid4().hex[:10]}",
            },
        )


@router.delete(
    "/children/{child_id}", response_model=EraseChildDataResponse
)
async def erase_child_data(
    child_id: int,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
    delete_profile: Annotated[bool, Query()] = False,
) -> EraseChildDataResponse:
    """API 'Xóa toàn bộ dữ liệu của con tôi' cho một hồ sơ trẻ (F3)."""
    child = get_owned_child_or_403(db, child_id, current_user.id)
    active_dev_ids = [
        str(row[0])
        for row in db.query(Device.device_id)
        .filter(Device.child_id == child.id, Device.is_active.is_(True))
        .all()
    ]
    deleted_events, deleted_batches, deleted_requests = (
        _delete_data_for_child_ids(db, [child.id])
    )
    if delete_profile:
        db.delete(child)

    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="ERASE_CHILD_DATA",
        target_child_id=child.id,
        old_value=json.dumps(
            {
                "deleted_events": deleted_events,
                "deleted_batches": deleted_batches,
                "deleted_requests": deleted_requests,
                "deleted_profile": delete_profile,
            },
            ensure_ascii=False,
        ),
        ip_address=extract_client_ip(request),
    )
    db.commit()
    await _notify_agents_purge_queue(
        active_dev_ids, delete_profile=delete_profile
    )
    return EraseChildDataResponse(
        message="Đã xóa vĩnh viễn toàn bộ dữ liệu hoạt động của con.",
        child_id=child_id,
        deleted_events=deleted_events,
        deleted_batches=deleted_batches,
        deleted_requests=deleted_requests,
        deleted_profile=delete_profile,
    )


@router.delete("/my-data", response_model=EraseChildDataResponse)
async def erase_all_my_children_data(
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> EraseChildDataResponse:
    """API 'Xóa toàn bộ dữ liệu của con tôi' cho tất cả trẻ của phụ huynh."""
    child_ids = [
        int(row[0])
        for row in db.query(Child.id)
        .filter(Child.parent_id == current_user.id)
        .all()
    ]
    active_dev_ids = (
        [
            str(row[0])
            for row in db.query(Device.device_id)
            .filter(
                Device.child_id.in_(child_ids),
                Device.is_active.is_(True),
            )
            .all()
        ]
        if child_ids
        else []
    )
    deleted_events, deleted_batches, deleted_requests = (
        _delete_data_for_child_ids(db, child_ids)
    )
    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="ERASE_ALL_CHILDREN_DATA",
        old_value=json.dumps(
            {
                "child_ids": child_ids,
                "deleted_events": deleted_events,
                "deleted_batches": deleted_batches,
                "deleted_requests": deleted_requests,
            },
            ensure_ascii=False,
        ),
        ip_address=extract_client_ip(request),
    )
    db.commit()
    await _notify_agents_purge_queue(active_dev_ids, delete_profile=False)
    return EraseChildDataResponse(
        message="Đã xóa vĩnh viễn toàn bộ dữ liệu hoạt động của các con.",
        child_id=None,
        deleted_events=deleted_events,
        deleted_batches=deleted_batches,
        deleted_requests=deleted_requests,
        deleted_profile=False,
    )
