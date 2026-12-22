"""
Policy entity model.
"""

from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from server.app.db.base import Base, utc_now


class Policy(Base):
    __tablename__ = "policies"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True, autoincrement=True
    )
    child_id: Mapped[int] = mapped_column(
        ForeignKey("children.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    daily_limit_minutes: Mapped[int] = mapped_column(
        Integer, default=120, nullable=False
    )
    weekend_limit_minutes: Mapped[int] = mapped_column(
        Integer, default=180, nullable=False
    )
    schedule_matrix: Mapped[str] = mapped_column(
        String(336), default="1" * 336, nullable=False
    )
    blocked_app_hashes: Mapped[str] = mapped_column(
        Text, default="[]", nullable=False
    )
    app_control_mode: Mapped[str] = mapped_column(
        String(24), default="blocklist", nullable=False
    )
    app_rules: Mapped[str] = mapped_column(
        Text, default="[]", nullable=False
    )
    app_group_budgets: Mapped[str] = mapped_column(
        Text, default="[]", nullable=False
    )
    url_filter_rules: Mapped[str] = mapped_column(
        Text, default="[]", nullable=False
    )
    safesearch_enforced: Mapped[bool] = mapped_column(
        Boolean, default=True, nullable=False
    )
    hmac_signature: Mapped[str] = mapped_column(
        String(64), default="", nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=utc_now, onupdate=utc_now, nullable=False
    )

    child = relationship("Child", back_populates="policies")
