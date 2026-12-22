"""
Tác vụ nền định kỳ xóa vĩnh viễn dữ liệu sự kiện quá 90 ngày
(Tuân thủ Nghị định 13/2023/NĐ-CP về bảo vệ dữ liệu cá nhân trẻ em).
"""

import asyncio
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from server.app.core.config import settings
from server.app.db.base import utc_now
from server.app.db.session import SessionLocal
from server.app.models.audit_log import AuditLog
from server.app.models.event import Event
from server.app.models.event_batch import EventBatch
from server.app.models.pending_command import PendingCommand, ProfileRemoval
from server.app.models.request import ChildRequest

logger = logging.getLogger("OGK-Cleanup")


@dataclass(frozen=True)
class CleanupReport:
    """Kết quả một lượt dọn dẹp dữ liệu hết hạn lưu trữ 90 ngày."""

    deleted_events: int
    deleted_batches: int
    cutoff_utc: datetime
    deleted_requests: int = 0
    deleted_commands: int = 0
    deleted_child_audits: int = 0


def _to_utc_aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def purge_expired_events(
    db: Session,
    *,
    retention_days: int = settings.EVENT_RETENTION_DAYS,
    now: datetime | None = None,
) -> CleanupReport:
    """Xóa vĩnh viễn sự kiện và khóa khử trùng cũ hơn retention_days ngày."""
    if retention_days < 1:
        raise ValueError("retention_days must be at least 1.")

    current_utc = utc_now() if now is None else _to_utc_aware(now)
    cutoff_utc = current_utc - timedelta(days=retention_days)
    # SQLite lưu DateTime ở dạng UTC naive nên cắt tzinfo khi so sánh SQL
    cutoff_naive = cutoff_utc.replace(tzinfo=None)

    deleted_events = int(
        db.query(Event)
        .filter(Event.timestamp < cutoff_naive)
        .delete(synchronize_session=False)
    )
    deleted_batches = int(
        db.query(EventBatch)
        .filter(EventBatch.created_at < cutoff_naive)
        .delete(synchronize_session=False)
    )
    deleted_requests = int(
        db.query(ChildRequest)
        .filter(ChildRequest.created_at < cutoff_naive)
        .delete(synchronize_session=False)
    )
    deleted_child_audits = db.query(AuditLog).filter(
        AuditLog.target_child_id.is_not(None),
        AuditLog.timestamp < cutoff_naive,
    ).delete(synchronize_session=False)
    now_naive = current_utc.replace(tzinfo=None)
    db.query(ProfileRemoval).filter(
        ProfileRemoval.created_at < cutoff_naive
    ).delete(synchronize_session=False)
    deleted_commands = int(
        db.query(PendingCommand)
        .filter(
            PendingCommand.expires.is_not(None),
            PendingCommand.expires <= now_naive,
        )
        .delete(synchronize_session=False)
    )
    db.commit()
    return CleanupReport(
        deleted_events=deleted_events,
        deleted_batches=deleted_batches,
        cutoff_utc=cutoff_utc,
        deleted_requests=deleted_requests,
        deleted_commands=deleted_commands,
        deleted_child_audits=deleted_child_audits,
    )


def run_cleanup_once(
    session_factory: Callable[[], Session] = SessionLocal,
    *,
    retention_days: int = settings.EVENT_RETENTION_DAYS,
    now: datetime | None = None,
) -> CleanupReport:
    """Mở phiên CSDL độc lập, dọn dẹp dữ liệu quá hạn và đóng an toàn."""
    with session_factory() as db:
        report = purge_expired_events(
            db, retention_days=retention_days, now=now
        )
    if report.deleted_events or report.deleted_batches:
        logger.info(
            "Retention cleanup purged %d events and %d batches before %s.",
            report.deleted_events,
            report.deleted_batches,
            report.cutoff_utc.isoformat(),
        )
    return report


async def run_periodic_cleanup(
    stop_event: asyncio.Event,
    *,
    interval_seconds: float = float(settings.CLEANUP_INTERVAL_SECONDS),
    retention_days: int = settings.EVENT_RETENTION_DAYS,
    session_factory: Callable[[], Session] = SessionLocal,
) -> None:
    """Vòng lặp tác vụ nền định kỳ xóa vĩnh viễn sự kiện quá 90 ngày."""
    while not stop_event.is_set():
        try:
            run_cleanup_once(
                session_factory=session_factory,
                retention_days=retention_days,
            )
        except Exception:
            logger.exception("Failed to execute 90-day retention cleanup.")
        try:
            await asyncio.wait_for(
                stop_event.wait(), timeout=interval_seconds
            )
        except TimeoutError:
            continue
