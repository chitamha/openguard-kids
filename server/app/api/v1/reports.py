"""
API Thống kê Thời lượng Sử dụng & Bảng xếp hạng Top 10 (F3, NT2, NT5).
Phân hệ: server/app/api/v1/reports.py (TV2 - Phú).

Tuân thủ:
- F3 (Bắt buộc): Tổng hợp thời lượng sử dụng theo ngày/tuần, Top 10 ứng dụng,
  Top 10 tên miền, tổng số lần bị chặn (web_blocked + app_blocked).
- NT2: Chỉ tổng hợp metadata chuẩn (subject = binary / FQDN thuần).
- NT5: Cho phép cả phụ huynh (chủ hồ sơ) lẫn thiết bị của chính trẻ xem
  báo cáo minh bạch hai chiều; chặn IDOR với mã 403.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from server.app.api.v1.auth import (
    authorize_child_read_or_403,
    get_current_actor,
)
from server.app.core.bonus_time import (
    get_active_parent_break_until,
    get_bonus_minutes_for_date,
)
from server.app.core.config import settings
from server.app.db.base import utc_now
from server.app.db.session import get_db
from server.app.models.audit_log import AuditLog
from server.app.models.child import Child
from server.app.models.device import Device
from server.app.models.event import Event
from server.app.models.policy import Policy
from server.app.models.user import User
from server.app.schemas.event import (
    ACTIVE_EVENT_TYPES,
    APP_BLOCKED_EVENT_TYPES,
    APP_EVENT_TYPES,
    SECURITY_ALERT_EVENT_TYPES,
    TECHNICAL_AUDIT_ACTIONS,
    WEB_BLOCKED_EVENT_TYPES,
    WEB_EVENT_TYPES,
)
from server.app.schemas.report import (
    ChildReportResponse,
    DailyUsagePoint,
    ReportPeriod,
    TopSubjectItem,
)

router = APIRouter(prefix="/reports", tags=["Reports & Analytics (F3)"])

APP_USAGE_EVENT_TYPES: frozenset[str] = (
    APP_EVENT_TYPES - APP_BLOCKED_EVENT_TYPES
)
WEB_USAGE_EVENT_TYPES: frozenset[str] = (
    WEB_EVENT_TYPES - WEB_BLOCKED_EVENT_TYPES
)
_MULTIPART_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "edu.vn",
        "gov.vn",
        "com.vn",
        "net.vn",
        "org.vn",
        "info.vn",
        "ac.vn",
        "co.uk",
        "org.uk",
        "ac.uk",
        "com.au",
        "edu.au",
        "co.jp",
        "ne.jp",
    }
)


def to_second_level_domain(raw_domain: str) -> str:
    """Rút gọn FQDN về tên miền cấp hai (hỗ trợ .edu.vn, .co.uk...)."""
    host = raw_domain.strip().lower()
    host = host.removeprefix("*.")
    host = host.rstrip(".")
    parts = [part for part in host.split(".") if part]
    if len(parts) <= 2:
        return host
    tail2 = ".".join(parts[-2:])
    if tail2 in _MULTIPART_PUBLIC_SUFFIXES:
        return ".".join(parts[-3:])
    return tail2


def _resolve_authorized_child(
    db: Session,
    child_id: int,
    actor: tuple[User | None, Device | None],
) -> Child:
    """Xác thực quyền truy cập báo cáo (phụ huynh sở hữu hoặc chính trẻ)."""
    _parent_user, device = actor
    if device is not None:
        if device.child_id != child_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "error_code": "CHILD_PROFILE_NOT_FOUND",
                    "message": (
                        "Thiết bị không có quyền xem báo cáo của trẻ khác."
                    ),
                },
            )
        child = db.query(Child).filter(Child.id == child_id).first()
        if child is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={
                    "error_code": "CHILD_PROFILE_NOT_FOUND",
                    "message": "Không tìm thấy hồ sơ trẻ.",
                },
            )
        return child
    return authorize_child_read_or_403(db, child_id, actor)


def _rank_subjects(
    buckets: dict[str, list[int]],
    top_n: int,
    *,
    by_blocked: bool = False,
) -> list[TopSubjectItem]:
    """Xếp hạng Top N subject theo thời lượng hoặc số lượt chặn."""
    if by_blocked:
        ordered = sorted(
            buckets.items(),
            key=lambda item: (-item[1][2], -item[1][1], item[0]),
        )
    else:
        ordered = sorted(
            buckets.items(),
            key=lambda item: (-item[1][0], -item[1][1], item[0]),
        )
    return [
        TopSubjectItem(
            subject=subj,
            total_seconds=vals[0],
            total_minutes=round(vals[0] / 60.0, 2),
            event_count=vals[1],
            blocked_count=vals[2],
        )
        for subj, vals in ordered[:top_n]
    ]


def build_child_report(
    db: Session,
    child: Child,
    *,
    period: Literal["day", "week"] = "week",
    target_date: date | None = None,
    days: int | None = None,
    top_n: int = 10,
    tz_offset_minutes: int = 0,
) -> ChildReportResponse:
    """Tổng hợp báo cáo sử dụng ngày/tuần và Top N theo múi giờ chính sách."""
    tz_delta = timedelta(minutes=int(tz_offset_minutes))
    anchor = (
        (utc_now() + tz_delta).date() if target_date is None else target_date
    )
    if days is not None:
        span_days = days
        resolved_period: ReportPeriod = "custom"
    elif period == "day":
        span_days = 1
        resolved_period = "day"
    else:
        span_days = 7
        resolved_period = "week"

    start_day = anchor - timedelta(days=span_days - 1)
    start_dt = (
        datetime(start_day.year, start_day.month, start_day.day) - tz_delta
    )
    end_dt_exclusive = (
        datetime(anchor.year, anchor.month, anchor.day)
        + timedelta(days=1)
        - tz_delta
    )

    events = (
        db.query(Event)
        .filter(
            Event.child_id == child.id,
            Event.timestamp >= start_dt,
            Event.timestamp < end_dt_exclusive,
        )
        .order_by(Event.timestamp.asc(), Event.id.asc())
        .all()
    )

    policy = (
        db.query(Policy)
        .filter(Policy.child_id == child.id)
        .order_by(Policy.version.desc(), Policy.id.desc())
        .first()
    )
    daily_limit = policy.daily_limit_minutes if policy is not None else 120
    weekend_limit = policy.weekend_limit_minutes if policy is not None else 180
    bonus_minutes = get_bonus_minutes_for_date(db, child.id, anchor)
    active_base_limit = (
        weekend_limit if anchor.weekday() >= 5 else daily_limit
    )
    effective_daily_limit = active_base_limit + bonus_minutes
    active_break = get_active_parent_break_until(child)

    # [active_sec, web_blocked, app_blocked]
    day_buckets: dict[str, list[int]] = {}
    for offset in range(span_days):
        day_key = (start_day + timedelta(days=offset)).isoformat()
        day_buckets[day_key] = [0, 0, 0]

    # [total_sec, event_count, blocked_count]
    app_buckets: dict[str, list[int]] = {}
    domain_buckets: dict[str, list[int]] = {}
    blocked_domain_buckets: dict[str, list[int]] = {}
    app_blocked_by_subject: dict[str, int] = {}
    web_blocked_by_domain: dict[str, int] = {}

    total_active_seconds = 0
    web_blocked_total = 0
    app_blocked_total = 0
    tamper_alert_total = db.query(AuditLog).filter(
        AuditLog.target_child_id == child.id,
        AuditLog.action.in_(TECHNICAL_AUDIT_ACTIONS),
        AuditLog.ip_address != "device-telemetry",
        AuditLog.timestamp >= start_dt,
        AuditLog.timestamp < end_dt_exclusive,
    ).count()

    for ev in events:
        day_key = (ev.timestamp + tz_delta).date().isoformat()
        d_bucket = day_buckets[day_key]
        dur = max(0, int(ev.duration_sec))
        etype = ev.event_type

        if etype in ACTIVE_EVENT_TYPES:
            d_bucket[0] += dur
            total_active_seconds += dur
        elif etype in WEB_BLOCKED_EVENT_TYPES:
            d_bucket[1] += 1
            web_blocked_total += 1
        elif etype in APP_BLOCKED_EVENT_TYPES:
            d_bucket[2] += 1
            app_blocked_total += 1
        elif etype in SECURITY_ALERT_EVENT_TYPES:
            tamper_alert_total += 1

        # App transitions without elapsed time belong only in the timeline.
        if (
            etype in APP_USAGE_EVENT_TYPES
            and dur > 0
            and ev.subject != "device"
        ):
            bucket = app_buckets.setdefault(ev.subject, [0, 0, 0])
            bucket[0] += dur
            bucket[1] += 1
        elif etype in APP_BLOCKED_EVENT_TYPES:
            app_blocked_by_subject[ev.subject] = (
                app_blocked_by_subject.get(ev.subject, 0) + 1
            )
        elif etype in WEB_USAGE_EVENT_TYPES:
            dom = to_second_level_domain(ev.subject)
            bucket = domain_buckets.setdefault(dom, [0, 0, 0])
            bucket[0] += dur
            bucket[1] += 1
        elif etype in WEB_BLOCKED_EVENT_TYPES:
            dom = to_second_level_domain(ev.subject)
            web_blocked_by_domain[dom] = web_blocked_by_domain.get(dom, 0) + 1
            b_dom = blocked_domain_buckets.setdefault(dom, [0, 0, 0])
            b_dom[1] += 1
            b_dom[2] += 1

    for subj, vals in app_buckets.items():
        vals[2] = app_blocked_by_subject.get(subj, 0)
    for dom, vals in domain_buckets.items():
        vals[2] = web_blocked_by_domain.get(dom, 0)

    daily_usage = [
        DailyUsagePoint(
            date=day_key,
            active_seconds=vals[0],
            active_minutes=round(vals[0] / 60.0, 2),
            blocked_count=vals[1] + vals[2],
            web_blocked_count=vals[1],
            app_blocked_count=vals[2],
        )
        for day_key, vals in day_buckets.items()
    ]

    total_active_minutes = round(total_active_seconds / 60.0, 2)
    avg_daily_minutes = round(total_active_minutes / span_days, 2)

    return ChildReportResponse(
        child_id=child.id,
        child_name=child.name,
        period=resolved_period,
        start_date=start_day.isoformat(),
        end_date=anchor.isoformat(),
        days=span_days,
        total_active_seconds=total_active_seconds,
        total_active_minutes=total_active_minutes,
        avg_daily_active_minutes=avg_daily_minutes,
        total_blocked=web_blocked_total + app_blocked_total,
        web_blocked_count=web_blocked_total,
        app_blocked_count=app_blocked_total,
        tamper_alert_count=tamper_alert_total,
        total_events=len(events),
        daily_limit_minutes=daily_limit,
        weekend_limit_minutes=weekend_limit,
        bonus_minutes=bonus_minutes,
        effective_daily_limit_minutes=effective_daily_limit,
        parent_break_until=(
            active_break.isoformat() + "Z"
            if active_break is not None
            else None
        ),
        daily_usage=daily_usage,
        top_apps=_rank_subjects(app_buckets, top_n),
        top_domains=_rank_subjects(domain_buckets, top_n),
        top_blocked_domains=_rank_subjects(
            blocked_domain_buckets, top_n, by_blocked=True
        ),
        nt2_compliant=True,
    )


@router.get("/children/{child_id}", response_model=ChildReportResponse)
def get_child_report(
    child_id: int,
    actor: Annotated[
        tuple[User | None, Device | None], Depends(get_current_actor)
    ],
    db: Annotated[Session, Depends(get_db)],
    period: Annotated[Literal["day", "week"], Query()] = "week",
    target_date: Annotated[date | None, Query()] = None,
    days: Annotated[int | None, Query(ge=1, le=90)] = None,
    top_n: Annotated[int, Query(ge=1, le=50)] = 10,
    tz_offset_minutes: Annotated[int, Query(ge=-720, le=840)] = (
        settings.policy_offset_minutes
    ),
) -> ChildReportResponse:
    """Trả về báo cáo thống kê theo ngày/tuần/tùy chọn (Top 10 app/domain)."""
    child = _resolve_authorized_child(db, child_id, actor)
    return build_child_report(
        db,
        child,
        period=period,
        target_date=target_date,
        days=days,
        top_n=top_n,
        tz_offset_minutes=tz_offset_minutes,
    )


@router.get("/children/{child_id}/daily", response_model=ChildReportResponse)
def get_child_daily_report(
    child_id: int,
    actor: Annotated[
        tuple[User | None, Device | None], Depends(get_current_actor)
    ],
    db: Annotated[Session, Depends(get_db)],
    target_date: Annotated[date | None, Query()] = None,
    top_n: Annotated[int, Query(ge=1, le=50)] = 10,
    tz_offset_minutes: Annotated[int, Query(ge=-720, le=840)] = (
        settings.policy_offset_minutes
    ),
) -> ChildReportResponse:
    """Lối tắt trả về báo cáo hoạt động trong 1 ngày."""
    child = _resolve_authorized_child(db, child_id, actor)
    return build_child_report(
        db,
        child,
        period="day",
        target_date=target_date,
        top_n=top_n,
        tz_offset_minutes=tz_offset_minutes,
    )


@router.get("/children/{child_id}/weekly", response_model=ChildReportResponse)
def get_child_weekly_report(
    child_id: int,
    actor: Annotated[
        tuple[User | None, Device | None], Depends(get_current_actor)
    ],
    db: Annotated[Session, Depends(get_db)],
    target_date: Annotated[date | None, Query()] = None,
    top_n: Annotated[int, Query(ge=1, le=50)] = 10,
    tz_offset_minutes: Annotated[int, Query(ge=-720, le=840)] = (
        settings.policy_offset_minutes
    ),
) -> ChildReportResponse:
    """Lối tắt trả về báo cáo hoạt động 7 ngày gần nhất."""
    child = _resolve_authorized_child(db, child_id, actor)
    return build_child_report(
        db,
        child,
        period="week",
        target_date=target_date,
        top_n=top_n,
        tz_offset_minutes=tz_offset_minutes,
    )
