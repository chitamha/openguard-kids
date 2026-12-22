"""
API Quản lý Hồ sơ Trẻ em & Chính sách ký số HMAC-SHA256 (F1, F4, F5, NT5):
- CRUD hồ sơ trẻ em gắn kiểm tra quyền sở hữu chống IDOR ở tầng DB
- Cập nhật Quota ngày thường/cuối tuần, Ma trận 7x48 (336-bit) nén/giải nén
- Tăng policy_version, ký/xác minh HMAC-SHA256 chống giả mạo
- Ghi nhận audit_logs (NT5) kèm IP thực từ X-Forwarded-For
- Đẩy lệnh SYNC_POLICY tức thời qua WebSocket tới toàn bộ thiết bị của trẻ
"""

import json
import uuid
from datetime import timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from server.app.api.v1.auth import (
    authorize_child_read_or_403,
    get_current_actor,
    get_current_parent,
    get_current_user,
    get_owned_child_or_403,
    record_audit_log,
)
from server.app.api.v1.ws import manager
from server.app.core.bonus_time import (
    get_active_parent_break_until,
    get_bonus_minutes_for_date,
    to_naive_utc,
)
from server.app.core.config import settings
from server.app.core.domain_seed import (
    collect_child_domain_lists,
    default_policy_limits_for_age,
    seed_domains_from_file,
)
from server.app.core.rate_limit import limiter
from server.app.core.security import (
    derive_child_hmac_secret,
    extract_client_ip,
    hash_password,
    sign_hmac_sha256,
    verify_hmac_sha256,
)
from server.app.db.base import utc_now
from server.app.db.session import get_db
from server.app.models.audit_log import AuditLog
from server.app.models.child import Child
from server.app.models.device import Device
from server.app.models.pending_command import enqueue, mark_removed
from server.app.models.policy import Policy
from server.app.models.user import User
from server.app.schemas.auth import (
    USER_ROLE_ADMIN,
    USER_ROLE_CHILD_VIEW,
    UserResponse,
)
from server.app.schemas.policy import (
    TOTAL_SCHEDULE_BITS,
    AuditLogResponse,
    ChildCreateRequest,
    ChildResponse,
    ChildUpdateRequest,
    ChildViewAccountRequest,
    ParentBreakRequest,
    ParentBreakResponse,
    PolicyResponse,
    PolicyUpdateRequest,
    build_policy_signing_payload,
    compress_schedule_matrix,
)

router = APIRouter(prefix="/policy", tags=["Policy & Child Profiles"])


def _parse_blocked_hashes(raw_hashes: str) -> list[str]:
    loaded = json.loads(raw_hashes or "[]")
    if not isinstance(loaded, list):
        return []
    return [str(item) for item in loaded]


def _parse_app_rules(raw_rules: str | None) -> list[dict[str, Any]]:
    loaded = json.loads(raw_rules or "[]")
    if not isinstance(loaded, list):
        return []
    return [dict(item) for item in loaded if isinstance(item, dict)]


def _parse_app_group_budgets(raw_budgets: str | None) -> list[dict[str, Any]]:
    loaded = json.loads(raw_budgets or "[]")
    if not isinstance(loaded, list):
        return []
    return [dict(item) for item in loaded if isinstance(item, dict)]


def _parse_url_filter_rules(raw_rules: str | None) -> list[dict[str, Any]]:
    loaded = json.loads(raw_rules or "[]")
    if not isinstance(loaded, list):
        return []
    return [dict(item) for item in loaded if isinstance(item, dict)]


def _child_to_response(child: Child) -> ChildResponse:
    return ChildResponse(
        id=child.id,
        parent_id=child.parent_id,
        name=child.name,
        age=child.age,
        parent_break_until=get_active_parent_break_until(child),
        created_at=child.created_at,
    )


def _policy_snapshot(policy: Policy) -> dict[str, Any]:
    hashes = _parse_blocked_hashes(policy.blocked_app_hashes)
    mode = (policy.app_control_mode or "blocklist").strip().lower()
    rules = _parse_app_rules(policy.app_rules)
    budgets = _parse_app_group_budgets(policy.app_group_budgets)
    url_rules = _parse_url_filter_rules(policy.url_filter_rules)
    return build_policy_signing_payload(
        child_id=policy.child_id,
        policy_version=policy.version,
        daily_limit_minutes=policy.daily_limit_minutes,
        weekend_limit_minutes=policy.weekend_limit_minutes,
        schedule_matrix=policy.schedule_matrix,
        blocked_app_hashes=hashes,
        safesearch_enforced=policy.safesearch_enforced,
        app_control_mode=mode,
        app_rules=rules,
        app_group_budgets=budgets,
        url_filter_rules=url_rules,
    )


def create_signed_policy_row(
    db: Session,
    *,
    child_id: int,
    version: int = 1,
    daily_limit_minutes: int = 120,
    weekend_limit_minutes: int = 180,
    schedule_matrix: str = "1" * TOTAL_SCHEDULE_BITS,
    blocked_app_hashes: list[str] | None = None,
    app_control_mode: str = "blocklist",
    app_rules: list[dict[str, Any]] | None = None,
    app_group_budgets: list[dict[str, Any]] | None = None,
    url_filter_rules: list[dict[str, Any]] | None = None,
    safesearch_enforced: bool = True,
) -> Policy:
    """Tạo và ký số HMAC-SHA256 một bản ghi Policy mới trong DB."""
    hashes = list(blocked_app_hashes) if blocked_app_hashes is not None else []
    clean_mode = (app_control_mode or "blocklist").strip().lower()
    rules = list(app_rules) if app_rules is not None else []
    budgets = list(app_group_budgets) if app_group_budgets is not None else []
    url_rules = list(url_filter_rules) if url_filter_rules is not None else []
    signing_payload = build_policy_signing_payload(
        child_id=child_id,
        policy_version=version,
        daily_limit_minutes=daily_limit_minutes,
        weekend_limit_minutes=weekend_limit_minutes,
        schedule_matrix=schedule_matrix,
        blocked_app_hashes=hashes,
        safesearch_enforced=safesearch_enforced,
        app_control_mode=clean_mode,
        app_rules=rules,
        app_group_budgets=budgets,
        url_filter_rules=url_rules,
    )
    child_secret = derive_child_hmac_secret(child_id)
    signature = sign_hmac_sha256(signing_payload, secret_key=child_secret)
    policy = Policy(
        child_id=child_id,
        version=version,
        daily_limit_minutes=daily_limit_minutes,
        weekend_limit_minutes=weekend_limit_minutes,
        schedule_matrix=schedule_matrix,
        blocked_app_hashes=json.dumps(hashes),
        app_control_mode=clean_mode,
        app_rules=json.dumps(rules, ensure_ascii=False),
        app_group_budgets=json.dumps(budgets, ensure_ascii=False),
        url_filter_rules=json.dumps(url_rules, ensure_ascii=False),
        safesearch_enforced=safesearch_enforced,
        hmac_signature=signature,
    )
    db.add(policy)
    return policy


def ensure_latest_policy(db: Session, child_id: int) -> Policy:
    """Lấy bản Policy mới nhất hoặc khởi tạo bản mặc định theo tuổi trẻ."""
    policy = (
        db.query(Policy)
        .filter(Policy.child_id == child_id)
        .order_by(Policy.version.desc(), Policy.id.desc())
        .first()
    )
    if policy is None:
        child = db.query(Child).filter(Child.id == child_id).first()
        daily_limit, weekend_limit = default_policy_limits_for_age(
            child.age if child is not None else None
        )
        policy = create_signed_policy_row(
            db,
            child_id=child_id,
            daily_limit_minutes=daily_limit,
            weekend_limit_minutes=weekend_limit,
        )
        db.commit()
        db.refresh(policy)
    _verified_snapshot(policy)
    return policy


def _verified_snapshot(policy: Policy) -> dict[str, Any]:
    """Never copy an unverified policy into a newly signed revision."""
    snapshot = _policy_snapshot(policy)
    child_secret = derive_child_hmac_secret(policy.child_id)
    if not verify_hmac_sha256(
        snapshot, policy.hmac_signature, secret_key=child_secret
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error_code": "POLICY_INTEGRITY_ERROR",
                "message": (
                    "Chữ ký HMAC-SHA256 của chính sách không hợp lệ."
                ),
            },
        )
    return snapshot


def _verify_and_build_policy_response(
    db: Session,
    policy: Policy,
    sync_dispatch: list[dict[str, Any]] | None = None,
) -> PolicyResponse:
    snapshot = _verified_snapshot(policy)
    child_secret = derive_child_hmac_secret(policy.child_id)
    (
        blocked_domains,
        whitelist_domains,
        quota_limited_domains,
        schedule_limited_domains,
    ) = collect_child_domain_lists(db, policy.child_id)
    app_mode = (policy.app_control_mode or "blocklist").strip().lower()
    app_rules = _parse_app_rules(policy.app_rules)
    app_group_budgets = _parse_app_group_budgets(policy.app_group_budgets)
    url_filter_rules = _parse_url_filter_rules(policy.url_filter_rules)
    wire_payload = build_policy_signing_payload(
        child_id=policy.child_id,
        policy_version=policy.version,
        daily_limit_minutes=policy.daily_limit_minutes,
        weekend_limit_minutes=policy.weekend_limit_minutes,
        schedule_matrix=policy.schedule_matrix,
        blocked_app_hashes=snapshot["blocked_app_hashes"],
        blocked_domains=blocked_domains,
        whitelist_domains=whitelist_domains,
        quota_limited_domains=quota_limited_domains,
        schedule_limited_domains=schedule_limited_domains,
        safesearch_enforced=policy.safesearch_enforced,
        app_control_mode=app_mode,
        app_rules=app_rules,
        app_group_budgets=app_group_budgets,
        url_filter_rules=url_filter_rules,
    )
    wire_signature = sign_hmac_sha256(wire_payload, secret_key=child_secret)
    child_row = db.query(Child).filter(Child.id == policy.child_id).first()
    active_break = get_active_parent_break_until(child_row)
    bonus_today = get_bonus_minutes_for_date(db, policy.child_id)

    return PolicyResponse(
        id=policy.id,
        child_id=policy.child_id,
        policy_version=policy.version,
        daily_limit_minutes=policy.daily_limit_minutes,
        weekend_limit_minutes=policy.weekend_limit_minutes,
        schedule_matrix=policy.schedule_matrix,
        schedule_matrix_compressed=compress_schedule_matrix(
            policy.schedule_matrix
        ),
        blocked_app_hashes=snapshot["blocked_app_hashes"],
        app_control_mode=app_mode,
        app_rules=app_rules,
        app_group_budgets=app_group_budgets,
        url_filter_rules=url_filter_rules,
        safesearch_enforced=policy.safesearch_enforced,
        hmac_signature=wire_signature,
        updated_at=policy.updated_at,
        parent_break_until=active_break,
        bonus_minutes_today=bonus_today,
        blocked_domains=blocked_domains,
        whitelist_domains=whitelist_domains,
        quota_limited_domains=quota_limited_domains,
        schedule_limited_domains=schedule_limited_domains,
        sync_dispatch=sync_dispatch or [],
    )


@router.post(
    "/children",
    response_model=ChildResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_child_profile(
    payload: ChildCreateRequest,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> ChildResponse:
    """Tạo hồ sơ trẻ em mới kèm chính sách mặc định đã ký HMAC-SHA256."""
    child = Child(
        parent_id=current_user.id,
        name=payload.name,
        age=payload.age,
    )
    db.add(child)
    db.flush()

    daily_limit, weekend_limit = default_policy_limits_for_age(child.age)
    create_signed_policy_row(
        db,
        child_id=child.id,
        version=1,
        daily_limit_minutes=daily_limit,
        weekend_limit_minutes=weekend_limit,
    )
    if payload.auto_seed_domains:
        seed_domains_from_file(
            db,
            child_id=child.id,
            parent_id=current_user.id,
            child_age=child.age,
        )
    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="CREATE_CHILD_PROFILE",
        target_child_id=child.id,
        new_value=json.dumps(
            {"name": child.name, "age": child.age}, ensure_ascii=False
        ),
        ip_address=extract_client_ip(request),
    )
    db.commit()
    db.refresh(child)
    return _child_to_response(child)


@router.get("/children", response_model=list[ChildResponse])
def list_child_profiles(
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> list[ChildResponse]:
    """Liệt kê hồ sơ trẻ theo 3 vai trò (parent/child-view/admin)."""
    query = db.query(Child)
    if current_user.role == USER_ROLE_CHILD_VIEW:
        if current_user.linked_child_id is None:
            return []
        query = query.filter(Child.id == current_user.linked_child_id)
    elif current_user.role != USER_ROLE_ADMIN:
        query = query.filter(Child.parent_id == current_user.id)
    children = query.order_by(Child.id.asc()).all()
    return [_child_to_response(c) for c in children]


@router.get("/children/{child_id}", response_model=ChildResponse)
def get_child_profile(
    child_id: int,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> ChildResponse:
    """Lấy chi tiết một hồ sơ trẻ (chống IDOR ở tầng DB)."""
    child = authorize_child_read_or_403(db, child_id, (current_user, None))
    return _child_to_response(child)


@router.put("/children/{child_id}", response_model=ChildResponse)
def update_child_profile(
    child_id: int,
    payload: ChildUpdateRequest,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> ChildResponse:
    """Cập nhật tên/độ tuổi hồ sơ trẻ (chống IDOR) và ghi audit_logs."""
    child = get_owned_child_or_403(db, child_id, current_user.id)
    old_data = {"name": child.name, "age": child.age}

    if payload.name is not None:
        child.name = payload.name
    if payload.age is not None:
        child.age = payload.age

    new_data = {"name": child.name, "age": child.age}
    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="UPDATE_CHILD_PROFILE",
        target_child_id=child.id,
        old_value=json.dumps(old_data, ensure_ascii=False),
        new_value=json.dumps(new_data, ensure_ascii=False),
        ip_address=extract_client_ip(request),
    )
    db.commit()
    db.refresh(child)
    return _child_to_response(child)


@router.delete("/children/{child_id}")
async def delete_child_profile(
    child_id: int,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Xóa hồ sơ trẻ (chống IDOR) và ghi nhật ký audit_logs."""
    child = get_owned_child_or_403(db, child_id, current_user.id)
    device_ids = [
        str(row[0])
        for row in db.query(Device.device_id)
        .filter(Device.child_id == child.id)
        .all()
    ]
    old_data = {"name": child.name, "age": child.age}
    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="DELETE_CHILD_PROFILE",
        target_child_id=child.id,
        old_value=json.dumps(old_data, ensure_ascii=False),
        ip_address=extract_client_ip(request),
    )
    mark_removed(db, device_ids)
    db.delete(child)
    db.commit()
    for dev_id in device_ids:
        await manager.close_device_sockets(dev_id)
    return {"message": "Đã xóa hồ sơ trẻ.", "child_id": child_id}


@router.get("/current", response_model=PolicyResponse)
def get_current_policy(
    actor: Annotated[
        tuple[User | None, Device | None], Depends(get_current_actor)
    ],
    db: Annotated[Session, Depends(get_db)],
    child_id: Annotated[int | None, Query(gt=0)] = None,
) -> PolicyResponse:
    """Lấy chính sách hiệu lực đã ký HMAC-SHA256 cho Agent hoặc Phụ huynh."""
    parent_user, device = actor
    if device is not None:
        if child_id is not None and child_id != device.child_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "error_code": "CHILD_PROFILE_NOT_FOUND",
                    "message": (
                        "Thiết bị không có quyền truy cập hồ sơ trẻ khác."
                    ),
                },
            )
        target_child_id = device.child_id
    else:
        assert parent_user is not None
        if child_id is None and parent_user.role == USER_ROLE_CHILD_VIEW:
            if parent_user.linked_child_id is None:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail={
                        "error_code": "CHILD_PROFILE_NOT_FOUND",
                        "message": (
                            "Không tìm thấy hồ sơ trẻ thuộc quyền quản lý."
                        ),
                    },
                )
            child_id = parent_user.linked_child_id
        if child_id is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "error_code": "CHILD_ID_REQUIRED",
                    "message": "Cần truyền tham số child_id.",
                },
            )
        authorize_child_read_or_403(db, child_id, actor)
        target_child_id = child_id

    policy = ensure_latest_policy(db, target_child_id)
    return _verify_and_build_policy_response(db, policy)


@router.get("/{child_id}", response_model=PolicyResponse)
def get_child_policy(
    child_id: int,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> PolicyResponse:
    """Lấy chính sách hiện tại của hồ sơ trẻ (chống IDOR)."""
    authorize_child_read_or_403(db, child_id, (current_user, None))
    policy = ensure_latest_policy(db, child_id)
    return _verify_and_build_policy_response(db, policy)


@router.put("/{child_id}", response_model=PolicyResponse)
@limiter.limit(settings.POLICY_WRITE_RATE_LIMIT)
async def update_child_policy(
    child_id: int,
    payload: PolicyUpdateRequest,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> PolicyResponse:
    """Cập nhật chính sách trẻ, tăng version, ký HMAC, ghi NT5 & đẩy WS."""
    child = get_owned_child_or_403(db, child_id, current_user.id)
    current = ensure_latest_policy(db, child.id)
    old_snapshot = _policy_snapshot(current)

    daily_limit = (
        payload.daily_limit_minutes
        if payload.daily_limit_minutes is not None
        else current.daily_limit_minutes
    )
    weekend_limit = (
        payload.weekend_limit_minutes
        if payload.weekend_limit_minutes is not None
        else current.weekend_limit_minutes
    )
    schedule_matrix = (
        str(payload.schedule_matrix)
        if payload.schedule_matrix is not None
        else current.schedule_matrix
    )
    blocked_hashes = (
        payload.blocked_app_hashes
        if payload.blocked_app_hashes is not None
        else old_snapshot["blocked_app_hashes"]
    )
    app_mode = (
        payload.app_control_mode
        if payload.app_control_mode is not None
        else (current.app_control_mode or "blocklist")
    )
    app_rules = (
        [item.model_dump() for item in payload.app_rules]
        if payload.app_rules is not None
        else _parse_app_rules(current.app_rules)
    )
    app_group_budgets = (
        [item.model_dump() for item in payload.app_group_budgets]
        if payload.app_group_budgets is not None
        else _parse_app_group_budgets(current.app_group_budgets)
    )
    url_filter_rules = (
        [item.model_dump() for item in payload.url_filter_rules]
        if payload.url_filter_rules is not None
        else _parse_url_filter_rules(current.url_filter_rules)
    )
    safesearch = (
        payload.safesearch_enforced
        if payload.safesearch_enforced is not None
        else current.safesearch_enforced
    )

    new_version = current.version + 1
    new_policy = create_signed_policy_row(
        db,
        child_id=child.id,
        version=new_version,
        daily_limit_minutes=daily_limit,
        weekend_limit_minutes=weekend_limit,
        schedule_matrix=schedule_matrix,
        blocked_app_hashes=blocked_hashes,
        app_control_mode=app_mode,
        app_rules=app_rules,
        app_group_budgets=app_group_budgets,
        url_filter_rules=url_filter_rules,
        safesearch_enforced=safesearch,
    )
    db.flush()

    new_snapshot = _policy_snapshot(new_policy)
    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="UPDATE_POLICY",
        target_child_id=child.id,
        old_value=json.dumps(old_snapshot, ensure_ascii=False),
        new_value=json.dumps(new_snapshot, ensure_ascii=False),
        ip_address=extract_client_ip(request),
    )
    db.commit()
    db.refresh(new_policy)

    response = _verify_and_build_policy_response(db, new_policy)
    active_devices = (
        db.query(Device)
        .filter(Device.child_id == child.id, Device.is_active.is_(True))
        .all()
    )
    dispatch_results: list[dict[str, Any]] = []
    for dev in active_devices:
        dispatch_res = await manager.send_emergency_command(
            device_id=dev.device_id,
            action="SYNC_POLICY",
            params={
                "child_id": child.id,
                "policy_version": new_policy.version,
                "hmac_signature": response.hmac_signature,
                "command_id": f"cmd_sync_{uuid.uuid4().hex[:10]}",
            },
        )
        dispatch_results.append(dispatch_res)

    return response.model_copy(update={"sync_dispatch": dispatch_results})


@router.post("/{child_id}/parent-break", response_model=ParentBreakResponse)
@limiter.limit(settings.PARENT_BREAK_RATE_LIMIT)
async def start_parent_break(
    child_id: int,
    payload: ParentBreakRequest,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> ParentBreakResponse:
    """Bật chế độ tạm nghỉ của phụ huynh (tạm dừng kiểm soát mặc định 2h)."""
    child = get_owned_child_or_403(db, child_id, current_user)
    now_naive = to_naive_utc(utc_now())
    assert now_naive is not None
    until_dt = now_naive + timedelta(minutes=payload.duration_minutes)
    until_iso = until_dt.isoformat() + "Z"
    child.parent_break_until = until_dt

    dev_ids = [
        str(row[0])
        for row in db.query(Device.device_id)
        .filter(Device.child_id == child.id, Device.is_active.is_(True))
        .all()
    ]
    cmd_params: dict[str, Any] = {
        "duration_minutes": payload.duration_minutes,
        "until": until_iso,
        "reason": payload.reason,
        "command_id": f"cmd_break_{uuid.uuid4().hex[:12]}",
    }
    for dev_id in dev_ids:
        enqueue(db, dev_id, "PAUSE_CONTROLS", cmd_params)

    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="PARENT_BREAK_START",
        target_child_id=child.id,
        new_value=json.dumps(
            {
                "duration_minutes": payload.duration_minutes,
                "parent_break_until": until_iso,
                "reason": payload.reason,
            },
            ensure_ascii=False,
        ),
        ip_address=extract_client_ip(request),
    )
    db.commit()

    dispatches: list[dict[str, Any]] = []
    for dev_id in dev_ids:
        dispatches.append(
            await manager.send_emergency_command(
                device_id=dev_id,
                action="PAUSE_CONTROLS",
                params=cmd_params,
            )
        )
    await manager.send_to_parent_dashboards(
        child.parent_id,
        {
            "type": "PARENT_BREAK_UPDATED",
            "child_id": child.id,
            "active": True,
            "parent_break_until": until_iso,
            "remaining_seconds": payload.duration_minutes * 60,
        },
    )
    return ParentBreakResponse(
        child_id=child.id,
        active=True,
        parent_break_until=until_dt,
        remaining_seconds=payload.duration_minutes * 60,
        dispatch_results=dispatches,
    )


@router.delete(
    "/{child_id}/parent-break", response_model=ParentBreakResponse
)
@limiter.limit(settings.PARENT_BREAK_RATE_LIMIT)
async def stop_parent_break(
    child_id: int,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> ParentBreakResponse:
    """Kết thúc sớm chế độ tạm nghỉ và bật lại toàn bộ kiểm soát."""
    child = get_owned_child_or_403(db, child_id, current_user)
    old_until = (
        child.parent_break_until.isoformat() + "Z"
        if child.parent_break_until is not None
        else None
    )
    child.parent_break_until = None

    dev_ids = [
        str(row[0])
        for row in db.query(Device.device_id)
        .filter(Device.child_id == child.id, Device.is_active.is_(True))
        .all()
    ]
    cmd_params: dict[str, Any] = {
        "reason": "Phụ huynh đã bật lại kiểm soát",
        "command_id": f"cmd_resume_{uuid.uuid4().hex[:12]}",
    }
    for dev_id in dev_ids:
        enqueue(db, dev_id, "RESUME_CONTROLS", cmd_params)

    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="PARENT_BREAK_END",
        target_child_id=child.id,
        old_value=json.dumps(
            {"parent_break_until": old_until}, ensure_ascii=False
        ),
        new_value=json.dumps(
            {"parent_break_until": None}, ensure_ascii=False
        ),
        ip_address=extract_client_ip(request),
    )
    db.commit()

    dispatches: list[dict[str, Any]] = []
    for dev_id in dev_ids:
        dispatches.append(
            await manager.send_emergency_command(
                device_id=dev_id,
                action="RESUME_CONTROLS",
                params=cmd_params,
            )
        )
    await manager.send_to_parent_dashboards(
        child.parent_id,
        {
            "type": "PARENT_BREAK_UPDATED",
            "child_id": child.id,
            "active": False,
            "parent_break_until": None,
            "remaining_seconds": 0,
        },
    )
    return ParentBreakResponse(
        child_id=child.id,
        active=False,
        parent_break_until=None,
        remaining_seconds=0,
        dispatch_results=dispatches,
    )


@router.post(
    "/children/{child_id}/child-view-account",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
def upsert_child_view_account(
    child_id: int,
    payload: ChildViewAccountRequest,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> UserResponse:
    """Cấp hoặc cập nhật tài khoản child-view cho hồ sơ trẻ theo NT5."""
    child = get_owned_child_or_403(db, child_id, current_user)
    email = payload.email.strip().lower()
    if "@" not in email or "." not in email.split("@", 1)[1]:
        raise HTTPException(
            status_code=422,
            detail={
                "error_code": "INVALID_EMAIL",
                "message": "Email tài khoản trẻ không hợp lệ.",
            },
        )
    existing = db.query(User).filter(User.email == email).first()
    if existing is not None:
        if (
            existing.role != USER_ROLE_CHILD_VIEW
            or existing.linked_child_id != child.id
        ):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "error_code": "EMAIL_ALREADY_EXISTS",
                    "message": "Email đã được dùng cho tài khoản khác.",
                },
            )
        existing.password_hash = hash_password(payload.password)
        if payload.full_name.strip():
            existing.full_name = payload.full_name.strip()
        target_account = existing
        audit_action = "UPDATE_CHILD_VIEW_ACCOUNT"
    else:
        target_account = User(
            email=email,
            password_hash=hash_password(payload.password),
            full_name=payload.full_name.strip() or child.name,
            role=USER_ROLE_CHILD_VIEW,
            linked_child_id=child.id,
        )
        db.add(target_account)
        db.flush()
        audit_action = "CREATE_CHILD_VIEW_ACCOUNT"

    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action=audit_action,
        target_child_id=child.id,
        new_value=json.dumps(
            {"email": email, "linked_child_id": child.id},
            ensure_ascii=False,
        ),
        ip_address=extract_client_ip(request),
    )
    db.commit()
    db.refresh(target_account)
    return UserResponse.model_validate(target_account)


@router.get("/{child_id}/audit-logs", response_model=list[AuditLogResponse])
def get_child_audit_logs(
    child_id: int,
    actor: Annotated[
        tuple[User | None, Device | None], Depends(get_current_actor)
    ],
    db: Annotated[Session, Depends(get_db)],
) -> list[AuditLogResponse]:
    """Lấy lịch sử thay đổi luật theo NT5 cho phụ huynh hoặc trẻ của hồ sơ."""
    authorize_child_read_or_403(db, child_id, actor)

    logs = (
        db.query(AuditLog)
        .filter(AuditLog.target_child_id == child_id)
        .order_by(AuditLog.id.desc())
        .all()
    )
    return [AuditLogResponse.model_validate(entry) for entry in logs]
