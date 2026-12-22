"""
Bonus time grant model for syncing granted extra minutes across Server,
Web Dashboard, Child View, and Desktop Agent.
"""

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from server.app.db.base import Base, utc_now


class BonusGrant(Base):
    __tablename__ = "bonus_time_grants"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True, autoincrement=True
    )
    child_id: Mapped[int] = mapped_column(
        ForeignKey("children.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    policy_date: Mapped[str] = mapped_column(
        String(10), index=True, nullable=False
    )
    minutes: Mapped[int] = mapped_column(Integer, nullable=False)
    source: Mapped[str] = mapped_column(
        String(32), default="ws_grant", nullable=False
    )
    command_id: Mapped[str | None] = mapped_column(
        String(120), unique=True, nullable=True
    )
    actor_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    reason: Mapped[str] = mapped_column(
        String(255), default="", nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=utc_now, nullable=False
    )

    child = relationship("Child", back_populates="bonus_grants")
