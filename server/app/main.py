"""
Main FastAPI Application Entrypoint.
"""

from datetime import UTC, datetime

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.orm import Session

import server.app.models  # noqa: F401
from server.app.api.v1.auth import router as auth_router
from server.app.api.v1.domains import router as domains_router
from server.app.api.v1.ws import router as ws_router
from server.app.core.config import settings
from server.app.db.base import Base
from server.app.db.session import engine, get_db

# Ensure all database tables exist
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description=(
        "Hệ thống máy chủ điều phối OpenGuard Kids (OGK) — Tuần 1 PoC Sprint"
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router, prefix=settings.API_V1_STR)
app.include_router(domains_router, prefix=settings.API_V1_STR)
app.include_router(ws_router)


@app.get("/")
def read_root():
    return {
        "message": "OpenGuard Kids Server is running.",
        "docs_url": "/docs",
        "health_check": "/health",
    }


@app.get("/health")
# Endpoint GET /health truy vấn PRAGMA journal_mode;
# để xác nhận DB đang ở trạng thái "wal" và trả về 200 OK.
def health_check(db: Session = Depends(get_db)):
    try:
        result = db.execute(text("PRAGMA journal_mode;")).scalar()
        wal_status = str(result).lower()
        return {
            "status": "healthy",
            "app_name": settings.PROJECT_NAME,
            "version": settings.VERSION,
            "database": {
                "engine": "sqlite3",
                "journal_mode": wal_status,
                "is_wal_active": wal_status == "wal",
                "status": "connected",
            },
            "timestamp": datetime.now(UTC).isoformat(),
        }
    except Exception as e:
        return {
            "status": "unhealthy",
            "error": str(e),
            "timestamp": datetime.now(UTC).isoformat(),
        }
