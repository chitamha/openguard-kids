"""
Auth session and token revocation models (F5):
- AuthSession: tracks parent web sessions with a strict 12-hour lifetime
  and immediate server-side revocation on logout.
- RevokedToken: tracks invalidated JWT IDs (jti) for logout / token rotation.
"""

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from server.app.db.base import Base, utc_now


class AuthSession(Base):
    """Phiên đăng nhập phụ huynh phía máy chủ (hạn 12 giờ, hủy khi logout)."""

    __tablename__ = "auth_sessions"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True, autoincrement=True
    )
    session_id: Mapped[str] = mapped_column(
        String(64), unique=True, index=True, nullable=False
    )
    user_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=utc_now, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime, index=True, nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime, nullable=True
    )


class RevokedToken(Base):
    """Danh sách JWT jti đã bị thu hồi (đăng xuất / xoay vòng refresh)."""

    __tablename__ = "revoked_tokens"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True, autoincrement=True
    )
    jti: Mapped[str] = mapped_column(
        String(64), unique=True, index=True, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime, index=True, nullable=False
    )
    revoked_at: Mapped[datetime] = mapped_column(
        DateTime, default=utc_now, nullable=False
    )
