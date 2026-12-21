"""
Domain filtering rule model.
"""

from datetime import datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from server.app.db.base import Base, utc_now


class DomainRule(Base):
    __tablename__ = "domain_rules"
    __table_args__ = (
        UniqueConstraint(
            "child_id",
            "domain",
            name="uq_domain_rules_child_domain",
        ),
    )

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True, autoincrement=True
    )
    parent_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=True,
    )
    child_id: Mapped[int | None] = mapped_column(
        ForeignKey("children.id", ondelete="CASCADE"),
        index=True,
        nullable=True,
    )
    domain: Mapped[str] = mapped_column(
        String(255), index=True, nullable=False
    )
    category: Mapped[str] = mapped_column(String(50), nullable=False)
    access_mode: Mapped[str] = mapped_column(
        String(24), default="block", nullable=False
    )
    is_blocked: Mapped[bool] = mapped_column(
        Boolean, default=True, nullable=False
    )
    is_whitelist: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False
    )
    notes: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=utc_now, nullable=False
    )

    child = relationship("Child", back_populates="domain_rules")
