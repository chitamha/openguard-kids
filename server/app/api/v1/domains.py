"""
API Quản lý Danh mục 6 nhóm Tên miền & Bảo vệ Whitelist tối thượng NT6 (F2).
Phân hệ: server/app/api/v1/domains.py (TV2 - Phú).

Tuân thủ:
- F2: CRUD đầy đủ cho 6 nhóm tên miền chuẩn (education, kids_entertainment,
  social_media, online_games, doh_bypass, harmful_content) kèm nạp seed JSON.
- NT2: Chỉ lưu FQDN thuần hoặc wildcard '*.domain.com', từ chối URL/path/query.
- NT5: Ghi nhật ký kiểm toán audit_logs cho mọi thao tác thêm/sửa/xóa/seed.
- NT6: Bảo vệ tuyệt đối 7 tên miền cứu nạn khẩn cấp (111.vn, tongdai111.vn,
  hoctructuyen.tongdai111.vn, bocongan.gov.vn, moh.gov.vn, khonggianmang.vn,
  unicef.org) — cấm chặn, cấm gỡ whitelist, cấm xóa (HTTP 403).
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from server.app.api.v1.auth import get_current_parent, record_audit_log
from server.app.api.v1.policy import (
    _policy_snapshot,
    _verify_and_build_policy_response,
    create_signed_policy_row,
    ensure_latest_policy,
)
from server.app.api.v1.ws import manager
from server.app.core.security import extract_client_ip
from server.app.db.session import get_db
from server.app.models.child import Child
from server.app.models.device import Device
from server.app.models.domain_rule import DomainRule
from server.app.models.policy import Policy
from server.app.models.user import User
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
    normalize_domain_pattern,
)

DEFAULT_SEED_FILE: Path = (
    Path(__file__).resolve().parents[2] / "seeds" / "sample_domains.json"
)
_BLOCKED_SEED_ACTIONS: frozenset[str] = frozenset(
    {"BLOCK_BY_DEFAULT", "BLOCK_DOH"}
)
# Các tên miền mặc định do SafeSearch CNAME quản lý (tránh sinkhole 0.0.0.0)
_SAFESEARCH_MANAGED_SEED_DOMAINS: frozenset[str] = frozenset(
    {
        "youtube.com",
        "www.youtube.com",
        "m.youtube.com",
        "youtubei.googleapis.com",
        "google.com",
        "www.google.com",
        "bing.com",
        "www.bing.com",
        "duckduckgo.com",
        "www.duckduckgo.com",
    }
)

router = APIRouter(prefix="/domains", tags=["Domain Categories & NT6"])


def _to_response(rule: DomainRule) -> DomainRuleResponse:
    return DomainRuleResponse(
        id=rule.id,
        domain=rule.domain,
        category=rule.category,
        is_blocked=rule.is_blocked,
        is_whitelist=rule.is_whitelist,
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


def _get_rule_or_404(db: Session, rule_id: int) -> DomainRule:
    rule = db.query(DomainRule).filter(DomainRule.id == rule_id).first()
    if rule is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error_code": "DOMAIN_RULE_NOT_FOUND",
                "message": "Không tìm thấy luật tên miền.",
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
) -> list[dict[str, Any]]:
    """Tăng Policy.version cho mọi hồ sơ trẻ và đẩy SYNC_POLICY qua WS."""
    children = db.query(Child).order_by(Child.id.asc()).all()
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
            safesearch_enforced=current.safesearch_enforced,
        )
        bumped.append((child.id, new_policy))

    if bumped:
        db.commit()

    dispatch_results: list[dict[str, Any]] = []
    for child_id, new_policy in bumped:
        db.refresh(new_policy)
        policy_resp = _verify_and_build_policy_response(db, new_policy)
        active_devices = (
            db.query(Device)
            .filter(Device.child_id == child_id, Device.is_active.is_(True))
            .all()
        )
        for dev in active_devices:
            dispatch_res = await manager.send_emergency_command(
                device_id=dev.device_id,
                action="SYNC_POLICY",
                params={
                    "child_id": child_id,
                    "policy_version": new_policy.version,
                    "hmac_signature": policy_resp.hmac_signature,
                    "command_id": f"cmd_sync_{uuid.uuid4().hex[:10]}",
                },
            )
            dispatch_results.append(dispatch_res)
    return dispatch_results


@router.get("/categories", response_model=DomainCategoriesResponse)
def list_domain_categories(
    _current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> DomainCategoriesResponse:
    """Liệt kê 6 nhóm danh mục tên miền chuẩn & 7 miền NT6 bất biến."""
    rows = (
        db.query(DomainRule.category, func.count(DomainRule.id))
        .group_by(DomainRule.category)
        .all()
    )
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
    _current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
    category: Annotated[str | None, Query(max_length=50)] = None,
    is_blocked: Annotated[bool | None, Query()] = None,
    is_whitelist: Annotated[bool | None, Query()] = None,
    search: Annotated[str | None, Query(max_length=100)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 250,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[DomainRuleResponse]:
    """Liệt kê danh sách luật tên miền hỗ trợ lọc theo nhóm/trạng thái."""
    query = db.query(DomainRule)
    if category is not None:
        query = query.filter(DomainRule.category == category.strip().lower())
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
    _current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> DomainRuleResponse:
    """Lấy chi tiết một luật tên miền theo id."""
    return _to_response(_get_rule_or_404(db, rule_id))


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
) -> DomainRuleResponse:
    """Thêm mới luật tên miền; từ chối 403 nếu cố chặn Whitelist NT6."""
    if is_protected_nt6_domain(payload.domain) and (
        payload.is_blocked or not payload.is_whitelist
    ):
        _raise_nt6_protected(
            payload.domain,
            "Vi phạm NT6: Không được phép chặn hoặc tắt whitelist cho tên "
            "miền cứu nạn khẩn cấp 111.",
        )
    _assert_not_contradictory(payload.is_blocked, payload.is_whitelist)

    existing = (
        db.query(DomainRule)
        .filter(DomainRule.domain == payload.domain)
        .first()
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error_code": "DOMAIN_ALREADY_EXISTS",
                "message": f"Tên miền '{payload.domain}' đã tồn tại.",
            },
        )

    rule = DomainRule(
        domain=payload.domain,
        category=payload.category,
        is_blocked=payload.is_blocked,
        is_whitelist=payload.is_whitelist,
        notes=payload.notes,
    )
    db.add(rule)
    db.flush()
    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="CREATE_DOMAIN_RULE",
        new_value=json.dumps(
            {
                "domain": rule.domain,
                "category": rule.category,
                "is_blocked": rule.is_blocked,
                "is_whitelist": rule.is_whitelist,
            },
            ensure_ascii=False,
        ),
        ip_address=extract_client_ip(request),
    )
    db.commit()
    db.refresh(rule)
    await _bump_policies_and_dispatch_sync(db)
    return _to_response(rule)


@router.put("/{rule_id}", response_model=DomainRuleResponse)
async def update_domain_rule(
    rule_id: int,
    payload: DomainRuleUpdateRequest,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> DomainRuleResponse:
    """Cập nhật luật tên miền; bảo vệ bất biến 7 miền NT6."""
    rule = _get_rule_or_404(db, rule_id)
    new_domain = rule.domain if payload.domain is None else payload.domain
    new_category = (
        rule.category if payload.category is None else payload.category
    )
    new_blocked = (
        rule.is_blocked if payload.is_blocked is None else payload.is_blocked
    )
    new_whitelist = (
        rule.is_whitelist
        if payload.is_whitelist is None
        else payload.is_whitelist
    )
    new_notes = rule.notes if payload.notes is None else payload.notes

    if is_protected_nt6_domain(rule.domain) and new_domain != rule.domain:
        _raise_nt6_protected(
            rule.domain,
            "Vi phạm NT6: Không được đổi tên miền cứu nạn khẩn cấp 111.",
        )
    if is_protected_nt6_domain(new_domain) and (
        new_blocked or not new_whitelist
    ):
        _raise_nt6_protected(
            new_domain,
            "Vi phạm NT6: Không được chặn hoặc gỡ whitelist tên miền cứu "
            "nạn khẩn cấp 111.",
        )
    _assert_not_contradictory(new_blocked, new_whitelist)

    if new_domain != rule.domain:
        conflict = (
            db.query(DomainRule)
            .filter(DomainRule.domain == new_domain, DomainRule.id != rule.id)
            .first()
        )
        if conflict is not None:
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
        "is_blocked": rule.is_blocked,
        "is_whitelist": rule.is_whitelist,
        "notes": rule.notes,
    }
    rule.domain = new_domain
    rule.category = new_category
    rule.is_blocked = new_blocked
    rule.is_whitelist = new_whitelist
    rule.notes = new_notes

    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="UPDATE_DOMAIN_RULE",
        old_value=json.dumps(old_snapshot, ensure_ascii=False),
        new_value=json.dumps(
            {
                "domain": rule.domain,
                "category": rule.category,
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
    await _bump_policies_and_dispatch_sync(db)
    return _to_response(rule)


@router.delete("/{rule_id}")
async def delete_domain_rule(
    rule_id: int,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Xóa một luật tên miền; cấm xóa 7 miền Whitelist tối thượng NT6."""
    rule = _get_rule_or_404(db, rule_id)
    if is_protected_nt6_domain(rule.domain):
        _raise_nt6_protected(
            rule.domain,
            "Vi phạm NT6: Không thể xóa tên miền cứu nạn khẩn cấp 111.",
        )

    deleted_domain = rule.domain
    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="DELETE_DOMAIN_RULE",
        old_value=json.dumps(
            {"domain": rule.domain, "category": rule.category},
            ensure_ascii=False,
        ),
        ip_address=extract_client_ip(request),
    )
    db.delete(rule)
    db.commit()
    await _bump_policies_and_dispatch_sync(db)
    return {
        "message": "Đã xóa luật tên miền.",
        "id": rule_id,
        "domain": deleted_domain,
    }


def seed_domains_from_file(
    db: Session,
    seed_path: Path = DEFAULT_SEED_FILE,
    *,
    prefer_safesearch: bool = True,
) -> tuple[int, int]:
    """Nạp idempotent bộ dữ liệu mẫu (>= 200 domain + 7 NT6) vào DB."""
    if not seed_path.is_file():
        raise FileNotFoundError(f"Seed file not found: {seed_path}")
    with open(seed_path, encoding="utf-8") as handle:
        data: dict[str, Any] = json.load(handle)

    existing_domains = {
        str(row[0]).lower() for row in db.query(DomainRule.domain).all()
    }
    inserted = 0
    skipped = 0

    for entry in data.get("permanent_whitelist", []):
        dom = normalize_domain_pattern(str(entry["domain"]))
        if dom in existing_domains:
            skipped += 1
            continue
        db.add(
            DomainRule(
                domain=dom,
                category=EMERGENCY_CATEGORY,
                is_blocked=False,
                is_whitelist=True,
                notes=str(entry.get("description", ""))[:255],
            )
        )
        existing_domains.add(dom)
        inserted += 1

    for entry in data.get("test_domains", []):
        dom = normalize_domain_pattern(str(entry["domain"]))
        if dom in existing_domains:
            skipped += 1
            continue
        cat = str(entry.get("category", "")).strip().lower()
        action = str(entry.get("action", "")).strip().upper()
        is_nt6 = is_protected_nt6_domain(dom)
        defer_to_safesearch = (
            prefer_safesearch and dom in _SAFESEARCH_MANAGED_SEED_DOMAINS
        )
        db.add(
            DomainRule(
                domain=dom,
                category=EMERGENCY_CATEGORY if is_nt6 else cat,
                is_blocked=(
                    False
                    if (is_nt6 or defer_to_safesearch)
                    else action in _BLOCKED_SEED_ACTIONS
                ),
                is_whitelist=is_nt6,
                notes=str(entry.get("description", ""))[:255],
            )
        )
        existing_domains.add(dom)
        inserted += 1

    return inserted, skipped


@router.post("/seed", response_model=DomainSeedResponse)
async def seed_domain_rules(
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> DomainSeedResponse:
    """Nạp bộ dữ liệu >= 200 tên miền 6 nhóm + 7 NT6 (idempotent)."""
    inserted, skipped = seed_domains_from_file(db)
    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="SEED_DOMAIN_RULES",
        new_value=json.dumps(
            {"inserted": inserted, "skipped": skipped}, ensure_ascii=False
        ),
        ip_address=extract_client_ip(request),
    )
    db.commit()
    if inserted > 0:
        await _bump_policies_and_dispatch_sync(db)
    total = int(db.query(func.count(DomainRule.id)).scalar() or 0)
    return DomainSeedResponse(
        inserted=inserted,
        skipped=skipped,
        nt6_protected_count=len(PERMANENT_NT6_WHITELIST),
        total_rules=total,
    )
