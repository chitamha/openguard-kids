"""
Database engine and session management with SQLite WAL
(Write-Ahead Logging) mode.
"""

from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from server.app.core.config import settings

engine = create_engine(
    settings.SQLALCHEMY_DATABASE_URL,
    connect_args={"check_same_thread": False},
    echo=False,
)


@event.listens_for(engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    """Hàm set_sqlite_pragma chạy tự động mỗi khi mở kết nối DB."""
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL;")  # Bật chế độ WAL
    cursor.execute(
        "PRAGMA synchronous=NORMAL;"
    )  # Tối ưu tốc độ ghi an toàn trong WAL
    cursor.execute(
        "PRAGMA foreign_keys=ON;"
    )  # Bắt buộc SQLite kiểm tra khóa ngoại và ON DELETE CASCADE
    cursor.close()


SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db():
    """Dùng để cấp và đóng session DB cho từng API request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
