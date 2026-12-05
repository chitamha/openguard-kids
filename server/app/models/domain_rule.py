"""
Domain filtering rule model.
"""

from datetime import datetime
from sqlalchemy import Integer, String, DateTime, Boolean
from sqlalchemy.orm import Mapped, mapped_column
from server.app.db.base import Base, utc_now


class DomainRule(Base):
    __tablename__ = "domain_rules"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True, autoincrement=True
    )
    domain: Mapped[str] = mapped_column(
        String(255), unique=True, index=True, nullable=False
    )
    category: Mapped[str] = mapped_column(String(50), nullable=False)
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
