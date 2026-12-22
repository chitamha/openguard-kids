"""
API Quản lý & Phê duyệt Yêu cầu 'Xin thêm giờ' / 'Báo chặn nhầm' (NT3, F4):
- POST /api/v1/requests: trẻ/thiết bị tạo yêu cầu, đẩy CHILD_REQUEST_CREATED
- GET /api/v1/requests: liệt kê yêu cầu theo 3 vai trò & thiết bị (chống IDOR)
- POST /api/v1/requests/{request_id}/resolve: phụ huynh/admin duyệt hoặc từ
  chối, ghi AuditLog và đẩy phản hồi qua WebSocket (CHILD_REQUEST_RESPONSE,
  GRANT_TIME, SYNC_POLICY).
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import (
    AliasChoices,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)
from sqlalchemy.orm import Session

from server.app.api.v1.auth import (
    authorize_child_read_or_403,
    get_current_actor,
    get_current_parent,
    get_owned_child_or_403,
    record_audit_log,
)
from server.app.api.v1.policy import (
    _parse_app_group_budgets,
    _parse_app_rules,
    _parse_blocked_hashes,
    _parse_url_filter_rules,
    _verify_and_build_policy_response,
    create_signed_policy_row,
    ensure_latest_policy,
)
from server.app.api.v1.ws import manager
from server.app.core.bonus_time import record_bonus_grant
from server.app.core.config import settings
from server.app.core.domain_seed import collect_child_domain_lists
from server.app.core.rate_limit import limiter
from server.app.core.security import extract_client_ip
from server.app.db.base import utc_now
from server.app.db.session import get_db
from server.app.models.child import Child
from server.app.models.device import Device
from server.app.models.domain_rule import DomainRule
from server.app.models.pending_command import enqueue, purge_pending
from server.app.models.request import ChildRequest
from server.app.models.user import User
from server.app.schemas.auth import USER_ROLE_ADMIN, USER_ROLE_CHILD_VIEW
from server.app.schemas.domain import (
    EMERGENCY_CATEGORY,
    is_protected_nt6_domain,
    normalize_domain_pattern,
)
from server.app.schemas.event import (
    _BINARY_NAME_PATTERN,
    _FORBIDDEN_SUBJECT_CHARS,
    _FQDN_PATTERN,
    _scan_forbidden_nt2_keys,
)

router = APIRouter(prefix="/requests", tags=["Child Requests (NT3)"])

VALID_STATUSES = frozenset({"pending", "approved", "rejected"})
_BINARY_SUFFIXES = (".exe", ".msi", ".bat", ".cmd", ".lnk")
_HEX_DIGITS = frozenset("0123456789abcdef")


def _is_sha256_subject(subject: str) -> bool:
    return len(subject) == 64 and all(ch in _HEX_DIGITS for ch in subject)


def _clean_subject(raw_subject: str) -> str:
    cleaned = raw_subject.strip().lower()
    if (
        not cleaned
        or len(cleaned) > 255
        or " " in cleaned
        or ".." in cleaned
        or any(ch in _FORBIDDEN_SUBJECT_CHARS for ch in cleaned)
    ):
        raise ValueError(
            "Vi phạm NT2: target_subject chỉ được là FQDN hoặc tên tệp."
        )
    candidate = cleaned.removeprefix("*.")
    if _BINARY_NAME_PATTERN.match(cleaned) or _FQDN_PATTERN.match(candidate):
        return cleaned
    raise ValueError("target_subject không đúng định dạng FQDN/binary.")


def _is_domain_subject(subject: str) -> bool:
    if _is_sha256_subject(subject):
        return False
    candidate = subject.removeprefix("*.")
    return (
        "." in candidate
        and not subject.endswith(_BINARY_SUFFIXES)
        and _FQDN_PATTERN.match(candidate) is not None
    )


class ChildRequestCreateRequest(BaseModel):
    """Payload trẻ gửi yêu cầu 'more_time' hoặc 'unblock' (tuân thủ NT2)."""

    model_config = ConfigDict(extra="forbid")

    child_id: int | None = Field(default=None, ge=1)
    request_type: Literal["more_time", "unblock"]
    reason: str = Field(default="", max_length=255)
    requested_minutes: int = Field(default=0, ge=0, le=180)
    target_subject: str = Field(default="", max_length=255)

    @model_validator(mode="before")
    @classmethod
    def reject_nt2_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            _scan_forbidden_nt2_keys(data)
        return data

    @field_validator("reason")
    @classmethod
    def strip_reason(cls, value: str) -> str:
        return value.strip()

    @model_validator(mode="after")
    def check_contract(self) -> ChildRequestCreateRequest:
        if self.request_type == "more_time":
            if not 1 <= self.requested_minutes <= 180:
                raise ValueError("requested_minutes phải từ 1 đến 180.")
            if self.target_subject.strip():
                self.target_subject = _clean_subject(self.target_subject)
            else:
                self.target_subject = ""
            return self
        if self.requested_minutes != 0:
            raise ValueError("Yêu cầu 'unblock' để requested_minutes = 0.")
        self.target_subject = _clean_subject(self.target_subject)
        return self


class ChildRequestResolveRequest(BaseModel):
    """Payload phụ huynh duyệt hoặc từ chối yêu cầu NT3."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    decision: Literal["approved", "rejected"] = Field(
        validation_alias=AliasChoices("decision", "status")
    )
    parent_response: str = Field(default="", max_length=255)
    granted_minutes: int | None = Field(default=None, ge=1, le=180)

    @field_validator("parent_response")
    @classmethod
    def strip_response(cls, value: str) -> str:
        return value.strip()


class ChildRequestResponse(BaseModel):
    """Thông tin chi tiết yêu cầu trả về qua API."""

    id: int
    child_id: int
    request_type: str
    reason: str
    requested_minutes: int
    granted_minutes: int | None = None
    target_subject: str
    status: str
    parent_response: str
    created_at: datetime
    resolved_at: datetime | None = None
    dispatch_results: list[dict[str, Any]] = Field(default_factory=list)

    model_config = ConfigDict(from_attributes=True)


class ChildRequestListResponse(BaseModel):
    """Danh sách yêu cầu có phân trang."""

    total: int
    limit: int
    offset: int
    items: list[ChildRequestResponse]


def _has_covering_restriction(
    db: Session, *, child_id: int, domain: str
) -> bool:
    """Kiểm tra tên miền có đang bị luật cha hoặc wildcard chặn hay không."""
    clean = domain.removeprefix("*.")
    parts = clean.split(".")
    ancestors = {".".join(parts[i:]) for i in range(1, len(parts) - 1)}
    candidates: set[str] = {clean if domain.startswith("*.") else f"*.{clean}"}
    for anc in ancestors:
        candidates.add(anc)
        candidates.add(f"*.{anc}")

    blocked, _wl, quota_lim, sched_lim = collect_child_domain_lists(
        db, child_id
    )
    restricted = {d.lower() for d in (*blocked, *quota_lim, *sched_lim)}
    return bool(candidates & restricted)


def _apply_unblock_domain(
    db: Session, *, child: Child, domain: str
) -> tuple[int, str]:
    norm = normalize_domain_pattern(domain)
    nt6 = is_protected_nt6_domain(norm)
    use_whitelist = nt6 or _has_covering_restriction(
        db, child_id=child.id, domain=norm
    )
    target_mode = "whitelist" if use_whitelist else "allow"
    rule = (
        db.query(DomainRule)
        .filter(DomainRule.child_id == child.id, DomainRule.domain == norm)
        .first()
    )
    if rule is None:
        db.add(
            DomainRule(
                parent_id=child.parent_id,
                child_id=child.id,
                domain=norm,
                category=EMERGENCY_CATEGORY if nt6 else "uncategorized",
                access_mode=target_mode,
                is_blocked=False,
                is_whitelist=use_whitelist,
                notes="Mở chặn theo yêu cầu của trẻ",
            )
        )
    else:
        rule.access_mode = target_mode
        rule.is_blocked = False
        rule.is_whitelist = use_whitelist or rule.is_whitelist

    current = ensure_latest_policy(db, child.id)
    new_policy = create_signed_policy_row(
        db,
        child_id=child.id,
        version=current.version + 1,
        daily_limit_minutes=current.daily_limit_minutes,
        weekend_limit_minutes=current.weekend_limit_minutes,
        schedule_matrix=current.schedule_matrix,
        blocked_app_hashes=_parse_blocked_hashes(current.blocked_app_hashes),
        app_control_mode=current.app_control_mode or "blocklist",
        app_rules=_parse_app_rules(current.app_rules),
        app_group_budgets=_parse_app_group_budgets(current.app_group_budgets),
        url_filter_rules=_parse_url_filter_rules(current.url_filter_rules),
        safesearch_enforced=current.safesearch_enforced,
    )
    db.flush()
    resp = _verify_and_build_policy_response(db, new_policy)
    return new_policy.version, resp.hmac_signature


def _apply_unblock_app(
    db: Session, *, child: Child, target_subject: str
) -> tuple[int, str]:
    """Gỡ chặn ứng dụng theo tên tệp hoặc SHA-256 và cập nhật Policy ký số."""
    target = target_subject.strip().lower()
    current = ensure_latest_policy(db, child.id)
    hashes = _parse_blocked_hashes(current.blocked_app_hashes)
    rules = _parse_app_rules(current.app_rules)
    app_mode = current.app_control_mode or "blocklist"

    if _is_sha256_subject(target):
        hashes = [h for h in hashes if h.lower() != target]
        updated_rules: list[dict[str, Any]] = []
        matched = False
        for rule in rules:
            r_sha = str(rule.get("sha256") or "").strip().lower()
            if r_sha == target:
                matched = True
                updated_rules.append(
                    {
                        **rule,
                        "mode": "allow",
                        "notes": "Mở chặn theo yêu cầu của trẻ",
                    }
                )
            else:
                updated_rules.append(rule)
        if not matched:
            updated_rules.append(
                {
                    "name": "",
                    "sha256": target,
                    "mode": "allow",
                    "notes": "Mở chặn theo yêu cầu của trẻ",
                }
            )
    else:
        matched_shas: set[str] = set()
        updated_rules = []
        matched = False
        for rule in rules:
            r_name = str(rule.get("name") or "").strip().lower()
            r_sha = str(rule.get("sha256") or "").strip().lower()
            if r_name == target:
                matched = True
                if r_sha:
                    matched_shas.add(r_sha)
                updated_rules.append(
                    {
                        **rule,
                        "mode": "allow",
                        "notes": "Mở chặn theo yêu cầu của trẻ",
                    }
                )
            else:
                updated_rules.append(rule)
        if matched_shas:
            hashes = [h for h in hashes if h.lower() not in matched_shas]
        if not matched:
            updated_rules.append(
                {
                    "name": target,
                    "sha256": None,
                    "mode": "allow",
                    "notes": "Mở chặn theo yêu cầu của trẻ",
                }
            )

    new_policy = create_signed_policy_row(
        db,
        child_id=child.id,
        version=current.version + 1,
        daily_limit_minutes=current.daily_limit_minutes,
        weekend_limit_minutes=current.weekend_limit_minutes,
        schedule_matrix=current.schedule_matrix,
        blocked_app_hashes=hashes,
        app_control_mode=app_mode,
        app_rules=updated_rules,
        app_group_budgets=_parse_app_group_budgets(current.app_group_budgets),
        url_filter_rules=_parse_url_filter_rules(current.url_filter_rules),
        safesearch_enforced=current.safesearch_enforced,
    )
    db.flush()
    resp = _verify_and_build_policy_response(db, new_policy)
    return new_policy.version, resp.hmac_signature


@router.post(
    "",
    response_model=ChildRequestResponse,
    status_code=status.HTTP_201_CREATED,
)
@limiter.limit(settings.REQUESTS_WRITE_RATE_LIMIT)
async def create_child_request(
    payload: ChildRequestCreateRequest,
    request: Request,
    actor: Annotated[
        tuple[User | None, Device | None], Depends(get_current_actor)
    ],
    db: Annotated[Session, Depends(get_db)],
) -> ChildRequestResponse:
    """Trẻ/thiết bị tạo yêu cầu NT3 và thông báo tức thời qua WebSocket."""
    user, device = actor
    if device is not None:
        if purge_pending(db, device.device_id):
            raise HTTPException(409, "PURGE_REQUIRED")
        cid = (
            payload.child_id
            if payload.child_id is not None
            else device.child_id
        )
        child = authorize_child_read_or_403(db, cid, actor)
        actor_id, actor_email = child.parent_id, f"device:{device.device_id}"
    else:
        assert user is not None
        target_cid = payload.child_id
        if target_cid is None and user.role == USER_ROLE_CHILD_VIEW:
            target_cid = user.linked_child_id
        if target_cid is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "error_code": "CHILD_ID_REQUIRED",
                    "message": "Cần truyền tham số child_id.",
                },
            )
        child = authorize_child_read_or_403(db, target_cid, actor)
        actor_id, actor_email = user.id, user.email

    req_row = ChildRequest(
        child_id=child.id,
        request_type=payload.request_type,
        reason=payload.reason,
        requested_minutes=payload.requested_minutes,
        target_subject=payload.target_subject,
        status="pending",
        parent_response="",
    )
    db.add(req_row)
    db.flush()
    record_audit_log(
        db,
        actor_id=actor_id,
        actor_email=actor_email,
        action="CREATE_CHILD_REQUEST",
        target_child_id=child.id,
        new_value=json.dumps(
            {
                "request_id": req_row.id,
                "request_type": req_row.request_type,
                "requested_minutes": req_row.requested_minutes,
                "target_subject": req_row.target_subject,
            },
            ensure_ascii=False,
        ),
        ip_address=extract_client_ip(request),
    )
    db.commit()
    db.refresh(req_row)

    await manager.send_to_parent_dashboards(
        child.parent_id,
        {
            "type": "CHILD_REQUEST_CREATED",
            "request_id": req_row.id,
            "child_id": req_row.child_id,
            "child_name": child.name,
            "request_type": req_row.request_type,
            "requested_minutes": req_row.requested_minutes,
            "target_subject": req_row.target_subject,
            "reason": req_row.reason,
            "status": req_row.status,
            "created_at": req_row.created_at.isoformat(),
        },
    )
    return ChildRequestResponse.model_validate(req_row)


@router.get("", response_model=ChildRequestListResponse)
def list_requests(
    actor: Annotated[
        tuple[User | None, Device | None], Depends(get_current_actor)
    ],
    db: Annotated[Session, Depends(get_db)],
    child_id: Annotated[int | None, Query(gt=0)] = None,
    status_filter: Annotated[
        str | None, Query(alias="status", max_length=20)
    ] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ChildRequestListResponse:
    """Liệt kê yêu cầu NT3 theo quyền sở hữu (3 vai trò + thiết bị)."""
    user, device = actor
    query = db.query(ChildRequest)
    if child_id is not None:
        authorize_child_read_or_403(db, child_id, actor)
        query = query.filter(ChildRequest.child_id == child_id)
    elif device is not None:
        query = query.filter(ChildRequest.child_id == device.child_id)
    else:
        assert user is not None
        if user.role == USER_ROLE_CHILD_VIEW:
            if user.linked_child_id is None:
                return ChildRequestListResponse(
                    total=0, limit=limit, offset=offset, items=[]
                )
            query = query.filter(
                ChildRequest.child_id == user.linked_child_id
            )
        elif user.role != USER_ROLE_ADMIN:
            query = query.join(
                Child, ChildRequest.child_id == Child.id
            ).filter(Child.parent_id == user.id)

    if status_filter is not None:
        cleaned = status_filter.strip().lower()
        if cleaned not in VALID_STATUSES:
            raise HTTPException(
                status_code=422,
                detail={
                    "error_code": "INVALID_REQUEST_STATUS",
                    "message": "status phải là pending/approved/rejected.",
                },
            )
        query = query.filter(ChildRequest.status == cleaned)

    total = int(query.count())
    rows = (
        query.order_by(ChildRequest.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return ChildRequestListResponse(
        total=total,
        limit=limit,
        offset=offset,
        items=[ChildRequestResponse.model_validate(row) for row in rows],
    )


@router.post("/{request_id}/resolve", response_model=ChildRequestResponse)
@limiter.limit(settings.REQUESTS_WRITE_RATE_LIMIT)
async def resolve_child_request(
    request_id: int,
    payload: ChildRequestResolveRequest,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> ChildRequestResponse:
    """Phụ huynh/admin duyệt hoặc từ chối yêu cầu NT3 và đẩy WebSocket."""
    req_row = (
        db.query(ChildRequest).filter(ChildRequest.id == request_id).first()
    )
    if req_row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error_code": "REQUEST_NOT_FOUND",
                "message": "Không tìm thấy yêu cầu.",
            },
        )
    child = get_owned_child_or_403(db, req_row.child_id, current_user)
    if req_row.status != "pending":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error_code": "REQUEST_ALREADY_RESOLVED",
                "message": "Yêu cầu này đã được xử lý trước đó.",
            },
        )

    old_value = json.dumps({"status": req_row.status}, ensure_ascii=False)
    req_row.status = payload.decision
    req_row.parent_response = payload.parent_response
    req_row.resolved_at = utc_now()

    granted = 0
    sync_meta: tuple[int, str] | None = None
    if payload.decision == "approved":
        if req_row.request_type == "more_time":
            granted = payload.granted_minutes or req_row.requested_minutes
        elif _is_domain_subject(req_row.target_subject):
            sync_meta = _apply_unblock_domain(
                db, child=child, domain=req_row.target_subject
            )
        elif req_row.target_subject.strip():
            sync_meta = _apply_unblock_app(
                db, child=child, target_subject=req_row.target_subject
            )
    req_row.granted_minutes = granted

    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action=f"RESOLVE_CHILD_REQUEST_{payload.decision.upper()}",
        target_child_id=child.id,
        old_value=old_value,
        new_value=json.dumps(
            {
                "request_id": req_row.id,
                "status": req_row.status,
                "granted_minutes": granted,
                "target_subject": req_row.target_subject,
            },
            ensure_ascii=False,
        ),
        ip_address=extract_client_ip(request),
    )
    dev_rows = (
        db.query(Device.device_id)
        .filter(Device.child_id == child.id, Device.is_active.is_(True))
        .all()
    )
    grants: dict[str, dict[str, Any]] = {}
    if granted > 0:
        record_bonus_grant(
            db,
            child_id=child.id,
            minutes=granted,
            source="request_approved",
            command_id=f"req:{req_row.id}",
            actor_id=current_user.id,
            reason=req_row.reason or "Phụ huynh duyệt yêu cầu thêm giờ",
        )
        for (dev_id,) in dev_rows:
            grants[dev_id] = {
                "minutes": granted,
                "request_id": req_row.id,
                "command_id": f"cmd_req_{uuid.uuid4().hex}",
            }
            enqueue(db, dev_id, "GRANT_TIME", grants[dev_id])
    db.commit()
    db.refresh(req_row)

    ws_event = {
        "type": "CHILD_REQUEST_RESPONSE",
        "request_id": req_row.id,
        "child_id": req_row.child_id,
        "request_type": req_row.request_type,
        "status": req_row.status,
        "decision": req_row.status,
        "granted_minutes": granted,
        "target_subject": req_row.target_subject,
        "parent_response": req_row.parent_response,
        "resolved_at": (
            req_row.resolved_at.isoformat()
            if req_row.resolved_at is not None
            else None
        ),
    }
    dispatches: list[dict[str, Any]] = []
    for (dev_id,) in dev_rows:
        if granted > 0:
            dispatches.append(
                await manager.send_emergency_command(
                    device_id=str(dev_id),
                    action="GRANT_TIME",
                    params=grants[dev_id],
                )
            )
        if sync_meta is not None:
            dispatches.append(
                await manager.send_emergency_command(
                    device_id=str(dev_id),
                    action="SYNC_POLICY",
                    params={
                        "child_id": child.id,
                        "policy_version": sync_meta[0],
                        "hmac_signature": sync_meta[1],
                        "request_id": req_row.id,
                        "command_id": f"cmd_reqsync_{uuid.uuid4().hex[:10]}",
                    },
                )
            )
        await manager.send_to_device(str(dev_id), ws_event)

    await manager.send_to_parent_dashboards(child.parent_id, ws_event)
    resp = ChildRequestResponse.model_validate(req_row)
    return resp.model_copy(update={"dispatch_results": dispatches})
