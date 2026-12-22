"""
Parent-assigned reward task entity model.
Allows parents to assign tasks with time rewards (default 15 min);
children mark tasks completed from the Agent or Child View;
parents approve or reject to automatically grant bonus time.
"""

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from server.app.db.base import Base, utc_now


class RewardTask(Base):
    __tablename__ = "reward_tasks"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True, autoincrement=True
    )
    child_id: Mapped[int] = mapped_column(
        ForeignKey("children.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    parent_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    title: Mapped[str] = mapped_column(String(150), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    reward_minutes: Mapped[int] = mapped_column(
        Integer, default=15, nullable=False
    )
    granted_minutes: Mapped[int | None] = mapped_column(
        Integer, default=None, nullable=True
    )
    status: Mapped[str] = mapped_column(
        String(24), default="assigned", index=True, nullable=False
    )
    child_note: Mapped[str] = mapped_column(
        String(255), default="", nullable=False
    )
    parent_note: Mapped[str] = mapped_column(
        String(255), default="", nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=utc_now, nullable=False
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime, default=None, nullable=True
    )
    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime, default=None, nullable=True
    )

    child = relationship("Child", back_populates="reward_tasks")
