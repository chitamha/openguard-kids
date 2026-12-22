"""
Child profile entity model.
"""

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from server.app.db.base import Base, utc_now


class Child(Base):
    __tablename__ = "children"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True, autoincrement=True
    )
    parent_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    age: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=utc_now, nullable=False
    )
    last_purged_at: Mapped[datetime | None] = mapped_column(
        DateTime, nullable=True
    )
    parent_break_until: Mapped[datetime | None] = mapped_column(
        DateTime, nullable=True
    )

    parent = relationship("User", back_populates="children")
    devices = relationship(
        "Device", back_populates="child", cascade="all, delete-orphan"
    )
    policies = relationship(
        "Policy", back_populates="child", cascade="all, delete-orphan"
    )
    events = relationship(
        "Event", back_populates="child", cascade="all, delete-orphan"
    )
    requests = relationship(
        "ChildRequest", back_populates="child", cascade="all, delete-orphan"
    )
    domain_rules = relationship(
        "DomainRule", back_populates="child", cascade="all, delete-orphan"
    )
    bonus_grants = relationship(
        "BonusGrant", back_populates="child", cascade="all, delete-orphan"
    )
    reward_tasks = relationship(
        "RewardTask", back_populates="child", cascade="all, delete-orphan"
    )
