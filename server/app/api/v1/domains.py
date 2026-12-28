"""
API Quản lý Danh mục 6 nhóm Tên miền & Bảo vệ Whitelist tối thượng NT6 (F2).
Phân hệ: server/app/api/v1/domains.py (TV2 - Phú).

Tuân thủ:
- F2: CRUD đầy đủ cho 6 nhóm tên miền chuẩn (education, kids_entertainment,
  social_media, online_games, harmful_content, uncategorized) cô lập theo
  từng hồ sơ trẻ (child_id) kèm chế độ allow/block/whitelist/quota_limited/
  schedule_limited và nạp seed JSON theo độ tuổi.
- NT2: Chỉ lưu FQDN thuần hoặc wildcard '*.domain.com', từ chối URL/path/query.
- NT5: Ghi nhật ký kiểm toán audit_logs cho mọi thao tác thêm/sửa/xóa/seed.
- NT6: Bảo vệ tuyệt đối 7 tên miền cứu nạn khẩn cấp (111.vn, tongdai111.vn,
  hoctructuyen.tongdai111.vn, bocongan.gov.vn, moh.gov.vn, khonggianmang.vn,
  unicef.org) — cấm chặn, cấm gỡ whitelist, cấm xóa (HTTP 403).
"""

from __future__ import annotations

import json
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from shared.nt6 import is_protected_host

from server.app.api.v1.auth import (
    authorize_child_read_or_403,
    get_current_parent,
    get_current_user,
    get_owned_child_or_403,
    record_audit_log,
)
from server.app.api.v1.policy import (
    _parse_app_group_budgets,
    _parse_app_rules,
    _parse_url_filter_rules,
    _policy_snapshot,
    _verify_and_build_policy_response,
    create_signed_policy_row,
    ensure_latest_policy,
)
from server.app.api.v1.ws import manager
from server.app.core.domain_seed import (
    DEFAULT_SEED_FILE,
    seed_domains_from_file,
)
from server.app.core.security import extract_client_ip
from server.app.db.session import get_db
from server.app.models.child import Child
from server.app.models.device import Device
from server.app.models.domain_rule import DomainRule
from server.app.models.policy import Policy
from server.app.models.user import User
from server.app.schemas.auth import USER_ROLE_ADMIN, USER_ROLE_CHILD_VIEW
from server.app.schemas.domain import (
    CATEGORY_LABELS,
    DOMAIN_CATEGORIES,
    EMERGENCY_CATEGORY,
    PERMANENT_NT6_WHITELIST,
    DomainCategoriesResponse,
    DomainCategoryInfo,
    DomainRuleCreateRequest,
    DomainRuleResponse,
    DomainRuleUpdateRequest,
    DomainSeedResponse,
    is_protected_nt6_domain,
    resolve_access_mode_and_flags,
)

__all__ = ["DEFAULT_SEED_FILE", "router", "seed_domains_from_file"]

router = APIRouter(prefix="/domains", tags=["Domain Categories & NT6"])


def _to_response(rule: DomainRule) -> DomainRuleResponse:
    protected_host = is_protected_host(rule.domain.removeprefix("*."))
    mode = rule.access_mode or (
        "whitelist"
        if rule.is_whitelist
        else ("block" if rule.is_blocked else "allow")
    )
    return DomainRuleResponse(
        id=rule.id,
        child_id=rule.child_id,
        domain=rule.domain,
        category=rule.category,
        access_mode="whitelist" if protected_host else mode,
        is_blocked=rule.is_blocked and not protected_host,
        is_whitelist=rule.is_whitelist or protected_host,
        is_nt6_protected=is_protected_nt6_domain(rule.domain),
        notes=rule.notes,
        created_at=rule.created_at,
    )


def _raise_nt6_protected(domain: str, detail_msg: str) -> None:
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail={
            "error_code": "NT6_WHITELIST_PROTECTED",
            "domain": domain,
            "message": detail_msg,
        },
    )


def _resolve_target_child(
    db: Session,
    current_user: User,
    child_id: int | None,
    *,
    read_only: bool = False,
) -> Child | None:
    if child_id is not None:
        if read_only:
            return authorize_child_read_or_403(
                db, child_id, (current_user, None)
            )
        return get_owned_child_or_403(
            db, child_id=child_id, parent_id=current_user
        )
    if current_user.role == USER_ROLE_CHILD_VIEW:
        if current_user.linked_child_id is None:
            return None
        return (
            db.query(Child)
            .filter(Child.id == current_user.linked_child_id)
            .first()
        )
    if current_user.role == USER_ROLE_ADMIN and read_only:
        return None
    return (
        db.query(Child)
        .filter(Child.parent_id == current_user.id)
        .order_by(Child.id.asc())
        .first()
    )


def _apply_scope_filter(
    query: Any,
    *,
    parent_id: int,
    child: Child | None,
) -> Any:
    if child is not None:
        return query.filter(DomainRule.child_id == child.id)
    return query.filter(
        DomainRule.child_id.is_(None),
        DomainRule.parent_id == parent_id,
    )


def _get_rule_or_404(
    db: Session,
    rule_id: int,
    current_user: User,
    *,
    for_write: bool = False,
) -> DomainRule:
    rule = db.query(DomainRule).filter(DomainRule.id == rule_id).first()
    if rule is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error_code": "DOMAIN_RULE_NOT_FOUND",
                "message": "Không tìm thấy luật tên miền.",
            },
        )
    if current_user.role == USER_ROLE_ADMIN:
        return rule
    if current_user.role == USER_ROLE_CHILD_VIEW:
        if (
            current_user.linked_child_id is None
            or rule.child_id != current_user.linked_child_id
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "error_code": "FORBIDDEN_DOMAIN_RULE",
                    "message": (
                        "Không có quyền truy cập luật tên miền của nhà khác."
                    ),
                },
            )
        return rule
    owner_parent_id = rule.parent_id
    if owner_parent_id is None and rule.child_id is not None:
        child = db.query(Child).filter(Child.id == rule.child_id).first()
        owner_parent_id = child.parent_id if child is not None else None
    if (for_write and owner_parent_id is None) or (
        owner_parent_id is not None and owner_parent_id != current_user.id
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error_code": "FORBIDDEN_DOMAIN_RULE",
                "message": (
                    "Không có quyền truy cập luật tên miền của nhà khác."
                ),
            },
        )
    return rule


def _assert_not_contradictory(is_blocked: bool, is_whitelist: bool) -> None:
    if is_blocked and is_whitelist:
        raise HTTPException(
            status_code=422,
            detail={
                "error_code": "CONFLICTING_DOMAIN_FLAGS",
                "message": (
                    "Một tên miền không thể vừa is_blocked=true vừa "
                    "is_whitelist=true."
                ),
            },
        )


async def _bump_policies_and_dispatch_sync(
    db: Session,
    *,
    parent_id: int,
    child_id: int | None,
) -> list[dict[str, Any]]:
    """Tăng Policy.version cho trẻ chịu ảnh hưởng và đẩy SYNC_POLICY."""
    if child_id is not None:
        children = db.query(Child).filter(Child.id == child_id).all()
    else:
        children = (
            db.query(Child)
            .filter(Child.parent_id == parent_id)
            .order_by(Child.id.asc())
            .all()
        )
    bumped: list[tuple[int, Policy]] = []
    for child in children:
        current = ensure_latest_policy(db, child.id)
        snapshot = _policy_snapshot(current)
        new_policy = create_signed_policy_row(
            db,
            child_id=child.id,
            version=current.version + 1,
            daily_limit_minutes=current.daily_limit_minutes,
            weekend_limit_minutes=current.weekend_limit_minutes,
            schedule_matrix=current.schedule_matrix,
            blocked_app_hashes=snapshot["blocked_app_hashes"],
            app_control_mode=current.app_control_mode,
            app_rules=_parse_app_rules(current.app_rules),
            app_group_budgets=_parse_app_group_budgets(
                current.app_group_budgets
            ),
            url_filter_rules=_parse_url_filter_rules(
                current.url_filter_rules
            ),
            safesearch_enforced=current.safesearch_enforced,
        )
        bumped.append((child.id, new_policy))

    if bumped:
        db.commit()

    dispatch_results: list[dict[str, Any]] = []
    for target_cid, new_policy in bumped:
        db.refresh(new_policy)
        policy_resp = _verify_and_build_policy_response(db, new_policy)
        active_devices = (
            db.query(Device)
            .filter(Device.child_id == target_cid, Device.is_active.is_(True))
            .all()
        )
        for dev in active_devices:
            dispatch_res = await manager.send_emergency_command(
                device_id=dev.device_id,
                action="SYNC_POLICY",
                params={
                    "child_id": target_cid,
                    "policy_version": new_policy.version,
                    "hmac_signature": policy_resp.hmac_signature,
                    "command_id": f"cmd_sync_{uuid.uuid4().hex[:10]}",
                },
            )
            dispatch_results.append(dispatch_res)
    return dispatch_results


@router.get("/categories", response_model=DomainCategoriesResponse)
def list_domain_categories(
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    child_id: Annotated[int | None, Query(gt=0)] = None,
) -> DomainCategoriesResponse:
    """Liệt kê 6 nhóm danh mục tên miền chuẩn và miền NT6 theo trẻ."""
    child = _resolve_target_child(
        db, current_user, child_id, read_only=True
    )
    if current_user.role == USER_ROLE_CHILD_VIEW and child is None:
        count_map: dict[str, int] = {}
    else:
        base_query = db.query(DomainRule.category, func.count(DomainRule.id))
        if not (current_user.role == USER_ROLE_ADMIN and child is None):
            base_query = _apply_scope_filter(
                base_query, parent_id=current_user.id, child=child
            )
        rows = base_query.group_by(DomainRule.category).all()
        count_map = {str(cat): int(cnt) for cat, cnt in rows}
    categories = [
        DomainCategoryInfo(
            category=cat,
            label=CATEGORY_LABELS[cat],
            count=count_map.get(cat, 0),
        )
        for cat in (*DOMAIN_CATEGORIES, EMERGENCY_CATEGORY)
    ]
    total = sum(count_map.values())
    return DomainCategoriesResponse(
        categories=categories,
        permanent_nt6_whitelist=sorted(PERMANENT_NT6_WHITELIST),
        total_rules=total,
    )


@router.get("", response_model=list[DomainRuleResponse])
def list_domain_rules(
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    child_id: Annotated[int | None, Query(gt=0)] = None,
    category: Annotated[str | None, Query(max_length=50)] = None,
    access_mode: Annotated[str | None, Query(max_length=24)] = None,
    is_blocked: Annotated[bool | None, Query()] = None,
    is_whitelist: Annotated[bool | None, Query()] = None,
    search: Annotated[str | None, Query(max_length=100)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 250,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[DomainRuleResponse]:
    """Liệt kê danh sách luật tên miền theo trẻ và bộ lọc."""
    child = _resolve_target_child(
        db, current_user, child_id, read_only=True
    )
    if current_user.role == USER_ROLE_CHILD_VIEW and child is None:
        return []
    query = db.query(DomainRule)
    if not (current_user.role == USER_ROLE_ADMIN and child is None):
        query = _apply_scope_filter(
            query, parent_id=current_user.id, child=child
        )
    if category is not None:
        query = query.filter(DomainRule.category == category.strip().lower())
    if access_mode is not None:
        query = query.filter(
            DomainRule.access_mode == access_mode.strip().lower()
        )
    if is_blocked is not None:
        query = query.filter(DomainRule.is_blocked.is_(is_blocked))
    if is_whitelist is not None:
        query = query.filter(DomainRule.is_whitelist.is_(is_whitelist))
    if search is not None and search.strip():
        needle = f"%{search.strip().lower()}%"
        query = query.filter(DomainRule.domain.ilike(needle))
    rules = (
        query.order_by(DomainRule.category.asc(), DomainRule.domain.asc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return [_to_response(rule) for rule in rules]


@router.get("/{rule_id}", response_model=DomainRuleResponse)
def get_domain_rule(
    rule_id: int,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> DomainRuleResponse:
    """Lấy chi tiết một luật tên miền theo id."""
    return _to_response(_get_rule_or_404(db, rule_id, current_user))


@router.post(
    "",
    response_model=DomainRuleResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_domain_rule(
    payload: DomainRuleCreateRequest,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
    child_id: Annotated[int | None, Query(gt=0)] = None,
) -> DomainRuleResponse:
    """Thêm mới luật tên miền cho trẻ; từ chối 403 nếu chặn Whitelist NT6."""
    if (
        payload.child_id is not None
        and child_id is not None
        and payload.child_id != child_id
    ):
        raise HTTPException(
            status_code=422,
            detail={
                "error_code": "CONFLICTING_CHILD_ID",
                "message": "child_id ở query và body không trùng khớp.",
            },
        )
    req_child_id = (
        payload.child_id if payload.child_id is not None else child_id
    )
    child = _resolve_target_child(db, current_user, req_child_id)

    has_mode = "access_mode" in payload.model_fields_set and (
        payload.access_mode is not None
    )
    eff_blocked = (
        False
        if has_mode and "is_blocked" not in payload.model_fields_set
        else payload.is_blocked
    )
    eff_whitelist = (
        False
        if has_mode and "is_whitelist" not in payload.model_fields_set
        else payload.is_whitelist
    )
    _assert_not_contradictory(eff_blocked, eff_whitelist)
    mode, eff_blocked, eff_whitelist = resolve_access_mode_and_flags(
        access_mode=payload.access_mode,
        is_blocked=eff_blocked,
        is_whitelist=eff_whitelist,
    )
    if has_mode:
        if "is_blocked" in payload.model_fields_set and (
            payload.is_blocked != eff_blocked
        ):
            _assert_not_contradictory(True, True)
        if "is_whitelist" in payload.model_fields_set and (
            payload.is_whitelist != eff_whitelist
        ):
            _assert_not_contradictory(True, True)

    if is_protected_nt6_domain(payload.domain) and (
        eff_blocked or not eff_whitelist
    ):
        _raise_nt6_protected(
            payload.domain,
            "Vi phạm NT6: Không được phép chặn hoặc tắt whitelist cho tên "
            "miền cứu nạn khẩn cấp 111.",
        )

    owner_parent_id = child.parent_id if child is not None else current_user.id
    existing = _apply_scope_filter(
        db.query(DomainRule).filter(DomainRule.domain == payload.domain),
        parent_id=owner_parent_id,
        child=child,
    ).first()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error_code": "DOMAIN_ALREADY_EXISTS",
                "message": f"Tên miền '{payload.domain}' đã tồn tại.",
            },
        )

    scoped_child_id = child.id if child is not None else None
    rule = DomainRule(
        parent_id=owner_parent_id,
        child_id=scoped_child_id,
        domain=payload.domain,
        category=payload.category,
        access_mode=mode,
        is_blocked=eff_blocked,
        is_whitelist=eff_whitelist,
        notes=payload.notes,
    )
    db.add(rule)
    db.flush()
    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="CREATE_DOMAIN_RULE",
        target_child_id=scoped_child_id,
        new_value=json.dumps(
            {
                "child_id": scoped_child_id,
                "domain": rule.domain,
                "category": rule.category,
                "access_mode": rule.access_mode,
                "is_blocked": rule.is_blocked,
                "is_whitelist": rule.is_whitelist,
            },
            ensure_ascii=False,
        ),
        ip_address=extract_client_ip(request),
    )
    db.commit()
    db.refresh(rule)
    await _bump_policies_and_dispatch_sync(
        db, parent_id=owner_parent_id, child_id=scoped_child_id
    )
    return _to_response(rule)


@router.put("/{rule_id}", response_model=DomainRuleResponse)
async def update_domain_rule(
    rule_id: int,
    payload: DomainRuleUpdateRequest,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> DomainRuleResponse:
    """Cập nhật luật tên miền và bảo vệ danh mục NT6."""
    rule = _get_rule_or_404(db, rule_id, current_user, for_write=True)
    new_domain = rule.domain if payload.domain is None else payload.domain
    new_category = (
        rule.category if payload.category is None else payload.category
    )
    new_notes = rule.notes if payload.notes is None else payload.notes

    if payload.access_mode is not None:
        new_mode, new_blocked, new_whitelist = resolve_access_mode_and_flags(
            access_mode=payload.access_mode,
            is_blocked=False,
            is_whitelist=False,
        )
        if payload.is_blocked is not None and (
            payload.is_blocked != new_blocked
        ):
            _assert_not_contradictory(True, True)
        if payload.is_whitelist is not None and (
            payload.is_whitelist != new_whitelist
        ):
            _assert_not_contradictory(True, True)
    else:
        new_blocked = (
            rule.is_blocked
            if payload.is_blocked is None
            else payload.is_blocked
        )
        new_whitelist = (
            rule.is_whitelist
            if payload.is_whitelist is None
            else payload.is_whitelist
        )
        _assert_not_contradictory(new_blocked, new_whitelist)
        if (
            rule.access_mode in ("quota_limited", "schedule_limited")
            and payload.is_blocked is None
            and payload.is_whitelist is None
        ):
            new_mode = rule.access_mode
        else:
            new_mode, new_blocked, new_whitelist = (
                resolve_access_mode_and_flags(
                    access_mode=None,
                    is_blocked=new_blocked,
                    is_whitelist=new_whitelist,
                )
            )

    if is_protected_nt6_domain(rule.domain) and new_domain != rule.domain:
        _raise_nt6_protected(
            rule.domain,
            "Vi phạm NT6: Không được đổi tên miền được bảo vệ.",
        )
    if is_protected_nt6_domain(new_domain) and (
        new_blocked or not new_whitelist
    ):
        _raise_nt6_protected(
            new_domain,
            "Vi phạm NT6: Không được chặn hoặc gỡ whitelist tên miền cứu "
            "nạn khẩn cấp 111.",
        )

    if new_domain != rule.domain:
        conflict_q = db.query(DomainRule).filter(
            DomainRule.domain == new_domain,
            DomainRule.id != rule.id,
        )
        if rule.child_id is not None:
            conflict_q = conflict_q.filter(
                DomainRule.child_id == rule.child_id
            )
        else:
            conflict_q = conflict_q.filter(
                DomainRule.child_id.is_(None),
                DomainRule.parent_id == rule.parent_id,
            )
        if conflict_q.first() is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "error_code": "DOMAIN_ALREADY_EXISTS",
                    "message": f"Tên miền '{new_domain}' đã tồn tại.",
                },
            )

    old_snapshot = {
        "domain": rule.domain,
        "category": rule.category,
        "access_mode": rule.access_mode,
        "is_blocked": rule.is_blocked,
        "is_whitelist": rule.is_whitelist,
        "notes": rule.notes,
    }
    rule.domain = new_domain
    rule.category = new_category
    rule.access_mode = new_mode
    rule.is_blocked = new_blocked
    rule.is_whitelist = new_whitelist
    rule.notes = new_notes

    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="UPDATE_DOMAIN_RULE",
        target_child_id=rule.child_id,
        old_value=json.dumps(old_snapshot, ensure_ascii=False),
        new_value=json.dumps(
            {
                "domain": rule.domain,
                "category": rule.category,
                "access_mode": rule.access_mode,
                "is_blocked": rule.is_blocked,
                "is_whitelist": rule.is_whitelist,
                "notes": rule.notes,
            },
            ensure_ascii=False,
        ),
        ip_address=extract_client_ip(request),
    )
    db.commit()
    db.refresh(rule)
    await _bump_policies_and_dispatch_sync(
        db,
        parent_id=(
            rule.parent_id
            if rule.parent_id is not None
            else current_user.id
        ),
        child_id=rule.child_id,
    )
    return _to_response(rule)


@router.delete("/{rule_id}")
async def delete_domain_rule(
    rule_id: int,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Xóa luật tên miền ngoài danh mục NT6."""
    rule = _get_rule_or_404(db, rule_id, current_user, for_write=True)
    if is_protected_nt6_domain(rule.domain):
        _raise_nt6_protected(
            rule.domain,
            "Vi phạm NT6: Không thể xóa tên miền được bảo vệ.",
        )

    deleted_domain = rule.domain
    target_child_id = rule.child_id
    owner_parent_id = (
        rule.parent_id if rule.parent_id is not None else current_user.id
    )
    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="DELETE_DOMAIN_RULE",
        target_child_id=target_child_id,
        old_value=json.dumps(
            {"domain": rule.domain, "category": rule.category},
            ensure_ascii=False,
        ),
        ip_address=extract_client_ip(request),
    )
    db.delete(rule)
    db.commit()
    await _bump_policies_and_dispatch_sync(
        db, parent_id=owner_parent_id, child_id=target_child_id
    )
    return {
        "message": "Đã xóa luật tên miền.",
        "id": rule_id,
        "domain": deleted_domain,
    }


@router.post("/seed", response_model=DomainSeedResponse)
async def seed_domain_rules(
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
    child_id: Annotated[int | None, Query(gt=0)] = None,
) -> DomainSeedResponse:
    """Nạp bộ dữ liệu >= 200 tên miền 6 nhóm + 7 NT6 (idempotent theo trẻ)."""
    child = _resolve_target_child(db, current_user, child_id)
    scoped_child_id = child.id if child is not None else None
    owner_parent_id = (
        child.parent_id if child is not None else current_user.id
    )
    child_age = child.age if child is not None else None
    inserted, skipped = seed_domains_from_file(
        db,
        child_id=scoped_child_id,
        parent_id=owner_parent_id,
        child_age=child_age,
    )
    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="SEED_DOMAIN_RULES",
        target_child_id=scoped_child_id,
        new_value=json.dumps(
            {
                "child_id": scoped_child_id,
                "inserted": inserted,
                "skipped": skipped,
            },
            ensure_ascii=False,
        ),
        ip_address=extract_client_ip(request),
    )
    db.commit()
    if inserted > 0:
        await _bump_policies_and_dispatch_sync(
            db, parent_id=owner_parent_id, child_id=scoped_child_id
        )
    total = int(
        _apply_scope_filter(
            db.query(func.count(DomainRule.id)),
            parent_id=owner_parent_id,
            child=child,
        ).scalar()
        or 0
    )
    return DomainSeedResponse(
        inserted=inserted,
        skipped=skipped,
        nt6_protected_count=len(PERMANENT_NT6_WHITELIST),
        total_rules=total,
    )
