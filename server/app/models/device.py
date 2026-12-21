"""
Device entity model.
"""

from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from server.app.db.base import Base, utc_now


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True, autoincrement=True
    )
    device_id: Mapped[str] = mapped_column(
        String(64), unique=True, index=True, nullable=False
    )
    child_id: Mapped[int] = mapped_column(
        ForeignKey("children.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    hostname: Mapped[str] = mapped_column(String(100), nullable=False)
    fingerprint_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    os_version: Mapped[str] = mapped_column(
        String(100), default="Windows 11 x64", nullable=False
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean, default=True, nullable=False
    )
    last_heartbeat: Mapped[datetime] = mapped_column(
        DateTime, default=utc_now, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=utc_now, nullable=False
    )

    child = relationship("Child", back_populates="devices")
    events = relationship(
        "Event", back_populates="device", cascade="all, delete-orphan"
    )
