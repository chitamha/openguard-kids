"""
Tiện ích nạp danh mục tên miền mẫu và tổng hợp luật theo trẻ (F2, NT6).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sqlalchemy import or_
from sqlalchemy.orm import Session

from shared.nt6 import PROTECTED_DOMAINS, is_protected_host

from server.app.models.child import Child
from server.app.models.domain_rule import DomainRule
from server.app.schemas.domain import (
    EMERGENCY_CATEGORY,
    is_protected_nt6_domain,
    normalize_domain_pattern,
)

DEFAULT_SEED_FILE: Path = (
    Path(__file__).resolve().parents[1] / "seeds" / "sample_domains.json"
)
_BLOCKED_SEED_ACTIONS: frozenset[str] = frozenset(
    {"BLOCK_BY_DEFAULT", "BLOCK_DOH"}
)
# Các tên miền mặc định do SafeSearch CNAME quản lý (tránh sinkhole 0.0.0.0)
SAFESEARCH_MANAGED_SEED_DOMAINS: frozenset[str] = frozenset(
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


def default_policy_limits_for_age(age: int | None) -> tuple[int, int]:
    """Trả về (daily_limit_minutes, weekend_limit_minutes) theo nhóm tuổi."""
    if age is not None and 6 <= age <= 11:
        return (60, 90)
    return (120, 180)


def _derive_seed_rule_flags(
    *,
    domain: str,
    category: str,
    action: str,
    child_age: int | None,
    prefer_safesearch: bool,
) -> tuple[str, bool, bool]:
    if is_protected_nt6_domain(domain):
        return ("whitelist", False, True)
    if prefer_safesearch and domain in SAFESEARCH_MANAGED_SEED_DOMAINS:
        return ("allow", False, False)
    if category == "uncategorized":
        if child_age is not None and 6 <= child_age <= 11:
            return ("block", True, False)
        if action in _BLOCKED_SEED_ACTIONS:
            return ("block", True, False)
        return ("allow", False, False)
    if action in _BLOCKED_SEED_ACTIONS:
        return ("block", True, False)
    if action == "QUOTA_LIMITED":
        return ("quota_limited", False, False)
    if action == "ALLOW_WITH_SCHEDULE":
        return ("schedule_limited", False, False)
    return ("allow", False, False)


def seed_domains_from_file(
    db: Session,
    seed_path: Path = DEFAULT_SEED_FILE,
    *,
    prefer_safesearch: bool = True,
    child_id: int | None = None,
    parent_id: int | None = None,
    child_age: int | None = None,
) -> tuple[int, int]:
    """Nạp idempotent bộ dữ liệu mẫu (>= 200 domain + 7 NT6) theo trẻ."""
    if not seed_path.is_file():
        raise FileNotFoundError(f"Seed file not found: {seed_path}")
    with open(seed_path, encoding="utf-8") as handle:
        data: dict[str, Any] = json.load(handle)

    scope_query = db.query(DomainRule.domain)
    if child_id is not None:
        scope_query = scope_query.filter(DomainRule.child_id == child_id)
    elif parent_id is not None:
        scope_query = scope_query.filter(
            DomainRule.child_id.is_(None),
            DomainRule.parent_id == parent_id,
        )
    else:
        scope_query = scope_query.filter(
            DomainRule.child_id.is_(None),
            DomainRule.parent_id.is_(None),
        )
    existing_domains = {str(row[0]).lower() for row in scope_query.all()}

    inserted = 0
    skipped = 0

    for entry in data.get("permanent_whitelist", []):
        dom = normalize_domain_pattern(str(entry["domain"]))
        if dom in existing_domains:
            skipped += 1
            continue
        db.add(
            DomainRule(
                parent_id=parent_id,
                child_id=child_id,
                domain=dom,
                category=EMERGENCY_CATEGORY,
                access_mode="whitelist",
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
        raw_cat = str(entry.get("category", "")).strip().lower()
        cat = "harmful_content" if raw_cat == "doh_bypass" else raw_cat
        action = str(entry.get("action", "")).strip().upper()
        is_nt6 = is_protected_nt6_domain(dom)
        mode, is_blk, is_wl = _derive_seed_rule_flags(
            domain=dom,
            category=cat,
            action=action,
            child_age=child_age,
            prefer_safesearch=prefer_safesearch,
        )
        db.add(
            DomainRule(
                parent_id=parent_id,
                child_id=child_id,
                domain=dom,
                category=EMERGENCY_CATEGORY if is_nt6 else cat,
                access_mode=mode,
                is_blocked=is_blk,
                is_whitelist=is_wl,
                notes=str(entry.get("description", ""))[:255],
            )
        )
        existing_domains.add(dom)
        inserted += 1

    return inserted, skipped


def collect_child_domain_lists(
    db: Session,
    child_id: int,
) -> tuple[list[str], list[str], list[str], list[str]]:
    """Tổng hợp 4 danh sách domain hiệu lực cho 1 trẻ từ bảng domain_rules."""
    child = db.query(Child).filter(Child.id == child_id).first()
    parent_id = child.parent_id if child is not None else None
    global_filter = (
        (DomainRule.parent_id == parent_id) | DomainRule.parent_id.is_(None)
        if parent_id is not None
        else DomainRule.parent_id.is_(None)
    )
    rows = (
        db.query(DomainRule)
        .filter(
            or_(
                DomainRule.child_id == child_id,
                (DomainRule.child_id.is_(None) & global_filter),
            )
        )
        .order_by(DomainRule.id.asc())
        .all()
    )

    effective: dict[str, DomainRule] = {}
    for row in rows:
        key = row.domain.lower()
        prev = effective.get(key)
        # Quy tắc gắn riêng child_id luôn ưu tiên hơn quy tắc mặc định
        if prev is None or (
            row.child_id == child_id and prev.child_id is None
        ):
            effective[key] = row

    blocked: list[str] = []
    whitelist: set[str] = set(PROTECTED_DOMAINS)
    quota_limited: list[str] = []
    schedule_limited: list[str] = []
    for dom in sorted(effective):
        rule = effective[dom]
        mode = (rule.access_mode or "").strip().lower()
        if is_protected_host(dom.removeprefix("*.")):
            continue
        if rule.is_whitelist or mode == "whitelist":
            whitelist.add(rule.domain)
        elif rule.is_blocked or mode == "block":
            blocked.append(rule.domain)
        elif mode == "quota_limited":
            quota_limited.append(rule.domain)
        elif mode == "schedule_limited":
            schedule_limited.append(rule.domain)
    return blocked, sorted(whitelist), quota_limited, schedule_limited
