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
from datetime import date, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from server.app.api.v1.auth import (
    authorize_child_read_or_403,
    get_current_actor,
    get_current_device,
    get_current_parent,
    get_owned_child_or_403,
    record_audit_log,
)
from server.app.api.v1.ws import manager
from server.app.core.config import settings
from server.app.core.rate_limit import limiter
from server.app.core.security import extract_client_ip
from server.app.db.base import utc_now
from server.app.db.session import get_db
from server.app.models.audit_log import AuditLog
from server.app.models.child import Child
from server.app.models.device import Device
from server.app.models.event import Event
from server.app.models.event_batch import EventBatch
from server.app.models.pending_command import (
    enqueue,
    mark_removed,
    purge_pending,
)
from server.app.models.policy import Policy
from server.app.models.request import ChildRequest
from server.app.models.user import User
from server.app.schemas.auth import USER_ROLE_CHILD_VIEW
from server.app.schemas.event import (
    ACTIVE_EVENT_TYPES,
    ACTIVITY_EVENT_TYPES,
    APP_BLOCKED_EVENT_TYPES,
    LEGACY_EVENT_TYPES,
    SECURITY_ALERT_EVENT_TYPES,
    TECHNICAL_AUDIT_ACTIONS,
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
    db.query(AuditLog).filter(
        AuditLog.target_child_id.in_(child_ids),
        AuditLog.action.in_(TECHNICAL_AUDIT_ACTIONS),
    ).delete(synchronize_session=False)
    return deleted_events, deleted_batches, deleted_requests


@router.post("/batch", response_model=EventBatchResponse)
def ingest_event_batch(
    payload: EventBatchRequest,
    request: Request,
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

    if purge_pending(db, device.device_id):
        raise HTTPException(409, "PURGE_REQUIRED")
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
    child_row = db.query(Child).filter(Child.id == device.child_id).first()
    cutoff = (
        child_row.last_purged_at.replace(tzinfo=None)
        if child_row is not None and child_row.last_purged_at is not None
        else None
    )
    latest_pol = (
        db.query(Policy.id)
        .filter(Policy.child_id == device.child_id)
        .order_by(Policy.version.desc(), Policy.id.desc())
        .first()
    )
    active_policy_id = int(latest_pol[0]) if latest_pol is not None else None

    supplied = {e.policy_id for e in payload.events if e.policy_id is not None}
    if supplied:
        owned = db.query(Policy.id).filter(
            Policy.child_id == device.child_id, Policy.id.in_(supplied)
        ).count()
        if owned != len(supplied):
            raise HTTPException(422, "INVALID_EVENT_POLICY")

    accepted = 0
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
        ts_naive = (
            event_ts.replace(tzinfo=None)
            if event_ts.tzinfo is not None
            else event_ts
        )
        if cutoff is not None and ts_naive < cutoff:
            continue
        resolved_pid = (
            item.policy_id
            if item.policy_id is not None
            else active_policy_id
        )
        if item.event_type in SECURITY_ALERT_EVENT_TYPES and child_row:
            alert = record_audit_log(
                db,
                actor_id=child_row.parent_id,
                actor_email=f"device:{device.device_id}",
                action=f"TECHNICAL_ALERT_{item.event_type.upper()}",
                target_child_id=device.child_id,
                new_value=json.dumps(
                    {"subject": item.subject, "policy_id": resolved_pid},
                    ensure_ascii=False,
                ),
                ip_address=extract_client_ip(request),
            )
            alert.timestamp = ts_naive
        else:
            db.add(
                Event(
                    device_id=device.device_id,
                    child_id=device.child_id,
                    event_type=LEGACY_EVENT_TYPES.get(
                        item.event_type, item.event_type
                    ),
                    subject=item.subject,
                    duration_sec=item.duration_sec,
                    policy_id=resolved_pid,
                    timestamp=event_ts,
                )
            )
        accepted += 1
    batch.event_count = accepted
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
        accepted_count=accepted,
        deduplicated=False,
    )


@router.get("/children/{child_id}", response_model=ChildEventsSummaryResponse)
def get_child_events_summary(
    child_id: int,
    actor: Annotated[
        tuple[User | None, Device | None], Depends(get_current_actor)
    ],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=2000)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    event_type: Annotated[str | None, Query(max_length=50)] = None,
    start_date: Annotated[date | None, Query()] = None,
    end_date: Annotated[date | None, Query()] = None,
    tz_offset_minutes: Annotated[int, Query(ge=-720, le=840)] = (
        settings.policy_offset_minutes
    ),
    activity_only: Annotated[bool, Query()] = False,
) -> ChildEventsSummaryResponse:
    """Xem thống kê và nhật ký sự kiện NT2 của trẻ (hỗ trợ lọc ngày/trang)."""
    authorize_child_read_or_403(db, child_id, actor)

    tz_delta = timedelta(minutes=tz_offset_minutes)
    base_query = db.query(Event).filter(Event.child_id == child_id)
    if start_date is not None:
        start_utc = (
            datetime(start_date.year, start_date.month, start_date.day)
            - tz_delta
        )
        base_query = base_query.filter(Event.timestamp >= start_utc)
    if end_date is not None:
        end_utc = (
            datetime(end_date.year, end_date.month, end_date.day)
            + timedelta(days=1)
            - tz_delta
        )
        base_query = base_query.filter(Event.timestamp < end_utc)

    period_query = base_query
    if activity_only:
        base_query = base_query.filter(
            Event.event_type.in_(ACTIVITY_EVENT_TYPES)
        )
    if event_type is not None:
        cleaned_type = event_type.strip().lower()
        canonical = LEGACY_EVENT_TYPES.get(cleaned_type, cleaned_type)
        compatible_types = {canonical} | {
            old for old, new in LEGACY_EVENT_TYPES.items() if new == canonical
        }
        base_query = base_query.filter(Event.event_type.in_(compatible_types))
    total_events = base_query.count()
    total_active_seconds = int(
        period_query.with_entities(
            func.coalesce(func.sum(Event.duration_sec), 0)
        )
        .filter(Event.event_type.in_(ACTIVE_EVENT_TYPES))
        .scalar()
        or 0
    )
    blocked_attempts = (
        period_query.filter(
            Event.event_type.in_(
                WEB_BLOCKED_EVENT_TYPES | APP_BLOCKED_EVENT_TYPES
            ),
        )
        .count()
    )
    technical_alerts = (
        period_query.filter(
            Event.event_type.in_(SECURITY_ALERT_EVENT_TYPES),
        )
        .count()
    )
    audit_query = db.query(AuditLog).filter(
        AuditLog.target_child_id == child_id,
        AuditLog.action.in_(TECHNICAL_AUDIT_ACTIONS),
        # Legacy alerts were stored both as events and as audit rows.
        AuditLog.ip_address != "device-telemetry",
    )
    if start_date is not None:
        audit_query = audit_query.filter(AuditLog.timestamp >= start_utc)
    if end_date is not None:
        audit_query = audit_query.filter(AuditLog.timestamp < end_utc)
    technical_alerts += audit_query.count()
    recent_events = (
        base_query.order_by(Event.timestamp.desc(), Event.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    return ChildEventsSummaryResponse(
        child_id=child_id,
        total_events=total_events,
        total_active_seconds=total_active_seconds,
        blocked_attempts=blocked_attempts,
        technical_alerts=technical_alerts,
        limit=limit,
        offset=offset,
        events=[EventResponse.model_validate(ev) for ev in recent_events],
    )


def _stage_purge(
    db: Session, device_ids: list[str], *, delete_profile: bool = False
) -> dict[str, dict[str, Any]]:
    commands = {}
    for dev_id in device_ids:
        params = {
            "scope": "all" if delete_profile else "queues_only",
            "command_id": f"cmd_purge_{uuid.uuid4().hex}",
        }
        if not delete_profile:
            enqueue(db, dev_id, "PURGE_LOCAL_DATA", params)
        commands[dev_id] = params
    return commands


async def _notify_agents_purge_queue(
    commands: dict[str, dict[str, Any]]
) -> None:
    for dev_id, params in commands.items():
        await manager.send_emergency_command(
            device_id=dev_id, action="PURGE_LOCAL_DATA", params=params
        )


@router.delete(
    "/children/{child_id}", response_model=EraseChildDataResponse
)
@limiter.limit(settings.EVENTS_ERASE_RATE_LIMIT)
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
        mark_removed(db, active_dev_ids)
        db.query(AuditLog).filter(
            AuditLog.target_child_id == child.id
        ).delete(synchronize_session=False)
        db.query(User).filter(
            User.linked_child_id == child.id, User.role == USER_ROLE_CHILD_VIEW
        ).delete(synchronize_session=False)
        db.delete(child)
    else:
        child.last_purged_at = utc_now()

    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="ERASE_CHILD_DATA",
        target_child_id=None if delete_profile else child.id,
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
    commands = _stage_purge(db, active_dev_ids, delete_profile=delete_profile)
    db.commit()
    await _notify_agents_purge_queue(commands)
    if delete_profile:
        for dev_id in active_dev_ids:
            await manager.close_device_sockets(dev_id)
    return EraseChildDataResponse(
        message="Đã xóa vĩnh viễn toàn bộ dữ liệu hoạt động của con.",
        child_id=child_id,
        deleted_events=deleted_events,
        deleted_batches=deleted_batches,
        deleted_requests=deleted_requests,
        deleted_profile=delete_profile,
    )


@router.delete("/my-data", response_model=EraseChildDataResponse)
@limiter.limit(settings.EVENTS_ERASE_RATE_LIMIT)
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
    if child_ids:
        now_purge = utc_now()
        db.query(Child).filter(Child.id.in_(child_ids)).update(
            {Child.last_purged_at: now_purge}, synchronize_session=False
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
    commands = _stage_purge(db, active_dev_ids)
    db.commit()
    await _notify_agents_purge_queue(commands)
    return EraseChildDataResponse(
        message="Đã xóa vĩnh viễn toàn bộ dữ liệu hoạt động của các con.",
        child_id=None,
        deleted_events=deleted_events,
        deleted_batches=deleted_batches,
        deleted_requests=deleted_requests,
        deleted_profile=False,
    )
