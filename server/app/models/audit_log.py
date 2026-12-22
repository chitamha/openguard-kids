"""
Audit Log entity model.
COMPLIANCE: NT5 (Bi-directional Transparency & Accountability).
Logs policy adjustments made by parents so both parent and child can inspect.
"""

from datetime import datetime

from sqlalchemy import DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from server.app.db.base import Base, utc_now


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True, autoincrement=True
    )
    actor_id: Mapped[int] = mapped_column(Integer, nullable=False)
    actor_email: Mapped[str] = mapped_column(String(255), nullable=False)
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    target_child_id: Mapped[int] = mapped_column(Integer, nullable=True)
    old_value: Mapped[str] = mapped_column(Text, default="", nullable=False)
    new_value: Mapped[str] = mapped_column(Text, default="", nullable=False)
    ip_address: Mapped[str] = mapped_column(
        String(50), default="127.0.0.1", nullable=False
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime, default=utc_now, index=True, nullable=False
    )
