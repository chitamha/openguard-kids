"""
Shared helpers for daily bonus time grants and parent break mode.
Single source of truth used by ws, requests, tasks, policy, heartbeat, reports.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta

from sqlalchemy import func
from sqlalchemy.orm import Session

from server.app.core.config import settings
from server.app.db.base import utc_now
from server.app.models.bonus_grant import BonusGrant
from server.app.models.child import Child


def to_naive_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is not None:
        return value.replace(tzinfo=None)
    return value


def policy_date_str(
    now_utc: datetime | None = None,
    *,
    tz_offset_minutes: int | None = None,
) -> str:
    """Return YYYY-MM-DD in policy timezone."""
    offset = (
        settings.policy_offset_minutes
        if tz_offset_minutes is None
        else int(tz_offset_minutes)
    )
    anchor = utc_now() if now_utc is None else now_utc
    anchor_naive = to_naive_utc(anchor)
    assert anchor_naive is not None
    return (anchor_naive + timedelta(minutes=offset)).date().isoformat()


def record_bonus_grant(
    db: Session,
    *,
    child_id: int,
    minutes: int,
    source: str,
    command_id: str | None = None,
    actor_id: int | None = None,
    reason: str = "",
    policy_date: str | None = None,
) -> BonusGrant | None:
    """Persist an idempotent daily bonus time grant (returns None if dup)."""
    clean_mins = int(minutes)
    if clean_mins <= 0:
        return None
    clean_cmd_id = command_id.strip() if command_id else None
    if clean_cmd_id:
        existing = (
            db.query(BonusGrant)
            .filter(BonusGrant.command_id == clean_cmd_id)
            .first()
        )
        if existing is not None:
            return existing
    target_date = policy_date or policy_date_str()
    grant = BonusGrant(
        child_id=child_id,
        policy_date=target_date,
        minutes=clean_mins,
        source=source.strip() or "ws_grant",
        command_id=clean_cmd_id,
        actor_id=actor_id,
        reason=reason.strip()[:255],
    )
    db.add(grant)
    db.flush()
    return grant


def get_bonus_minutes_for_date(
    db: Session,
    child_id: int,
    target_date: date | str | None = None,
    *,
    tz_offset_minutes: int | None = None,
) -> int:
    """Sum granted bonus minutes for a child on the given policy date."""
    if isinstance(target_date, date):
        date_str = target_date.isoformat()
    elif isinstance(target_date, str) and target_date.strip():
        date_str = target_date.strip()
    else:
        date_str = policy_date_str(tz_offset_minutes=tz_offset_minutes)
    total = (
        db.query(func.coalesce(func.sum(BonusGrant.minutes), 0))
        .filter(
            BonusGrant.child_id == child_id,
            BonusGrant.policy_date == date_str,
        )
        .scalar()
    )
    return max(0, int(total or 0))


def get_active_parent_break_until(
    child: Child | None,
    *,
    now_utc: datetime | None = None,
) -> datetime | None:
    """Return parent_break_until if currently active in UTC, else None."""
    if child is None or child.parent_break_until is None:
        return None
    now_naive = to_naive_utc(utc_now() if now_utc is None else now_utc)
    until_naive = to_naive_utc(child.parent_break_until)
    assert now_naive is not None and until_naive is not None
    if until_naive > now_naive:
        return until_naive
    return None
