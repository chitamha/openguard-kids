"""
Activity Event Log model.
STRICT COMPLIANCE: NT2 (Data Minimization) & Decree 13/2023/ND-CP.
Only stores metadata: binary name, 2nd-level domain, duration, timestamp.
ABSOLUTELY NO full URLs, NO window titles, NO keystrokes, NO screenshots.
"""

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from server.app.db.base import Base, utc_now


class Event(Base):
    __tablename__ = "events"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True, autoincrement=True
    )
    device_id: Mapped[str] = mapped_column(
        ForeignKey("devices.device_id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    child_id: Mapped[int] = mapped_column(
        ForeignKey("children.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    event_type: Mapped[str] = mapped_column(String(50), nullable=False)
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    duration_sec: Mapped[int] = mapped_column(
        Integer, default=0, nullable=False
    )
    policy_id: Mapped[int | None] = mapped_column(
        Integer, index=True, nullable=True
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime, default=utc_now, index=True, nullable=False
    )

    device = relationship("Device", back_populates="events")
    child = relationship("Child", back_populates="events")
