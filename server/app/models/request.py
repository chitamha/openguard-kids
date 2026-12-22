"""
Child Request entity model.
COMPLIANCE: NT3 (Child Voice - 'Xin thêm giờ' & 'Báo chặn nhầm').
"""

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from server.app.db.base import Base, utc_now


class ChildRequest(Base):
    __tablename__ = "child_requests"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True, autoincrement=True
    )
    child_id: Mapped[int] = mapped_column(
        ForeignKey("children.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    request_type: Mapped[str] = mapped_column(String(50), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    requested_minutes: Mapped[int] = mapped_column(
        Integer, default=15, nullable=False
    )
    granted_minutes: Mapped[int | None] = mapped_column(
        Integer, default=None, nullable=True
    )
    target_subject: Mapped[str] = mapped_column(
        String(255), default="", nullable=False
    )
    status: Mapped[str] = mapped_column(
        String(20), default="pending", nullable=False
    )
    parent_response: Mapped[str] = mapped_column(
        Text, default="", nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=utc_now, nullable=False
    )
    resolved_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)

    child = relationship("Child", back_populates="requests")
