"""
SQLAlchemy 2.0 Base Declarative Model.
"""

from datetime import UTC, datetime

from sqlalchemy.orm import DeclarativeBase


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp for ORM column defaults."""
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass
