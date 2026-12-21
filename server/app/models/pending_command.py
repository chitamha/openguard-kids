"""Durable, device-scoped outbox shared by WebSocket and heartbeat."""

from datetime import datetime, timedelta
from hashlib import sha256
from typing import Any
from uuid import uuid4

from sqlalchemy import JSON, DateTime, ForeignKey, UniqueConstraint
from sqlalchemy.orm import Mapped, Session, mapped_column

from server.app.db.base import Base, utc_now


class ProfileRemoval(Base):
    """Receipt survives cascading deletes. Store no child data or tokens."""

    __tablename__ = "profile_removals"
    device_digest: Mapped[str] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(default=utc_now)

    @staticmethod
    def digest(device_id: str) -> str:
        return sha256(device_id.encode()).hexdigest()


def mark_removed(db: Session, devices: list[str]) -> None:
    for device in devices:
        db.add(ProfileRemoval(device_digest=ProfileRemoval.digest(device)))


class PendingCommand(Base):
    __tablename__ = "pending_commands"
    __table_args__ = (UniqueConstraint("device_id", "command_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[str] = mapped_column(
        ForeignKey("devices.device_id", ondelete="CASCADE"), index=True
    )
    command_id: Mapped[str]
    action: Mapped[str]
    params: Mapped[dict[str, Any]] = mapped_column(JSON)
    expires: Mapped[datetime | None] = mapped_column(DateTime)


def enqueue(
    db: Session, device_id: str, action: str, params: dict[str, Any]
) -> None:
    """Stage before commit. Only the latest lock intent remains relevant."""
    if action == "SYNC_POLICY":
        return  # Heartbeat always reconciles the latest policy.
    cid = params.get("command_id") or uuid4().hex
    params["command_id"] = cid
    query = db.query(PendingCommand).filter_by(device_id=device_id)
    if query.filter_by(command_id=cid).first():
        return
    if action in {"LOCK_NOW", "UNLOCK", "EXTEND_TIME", "GRANT_TIME"}:
        query.filter(PendingCommand.action.in_(["LOCK_NOW", "UNLOCK"])).delete(
            synchronize_session=False
        )
    expires = None
    if action != "PURGE_LOCAL_DATA":
        expires = utc_now() + timedelta(minutes=15)
    db.add(
        PendingCommand(
            device_id=device_id,
            command_id=cid,
            action=action,
            params=params,
            expires=expires,
        )
    )
    db.flush()


def acknowledge(db: Session, device_id: str, ids: list[str]) -> None:
    if ids:
        db.query(PendingCommand).filter(
            PendingCommand.device_id == device_id,
            PendingCommand.command_id.in_(ids),
        ).delete(synchronize_session=False)


def purge_pending(db: Session, device_id: str) -> bool:
    return (
        db.query(PendingCommand.id)
        .filter_by(device_id=device_id, action="PURGE_LOCAL_DATA")
        .first()
        is not None
    )
