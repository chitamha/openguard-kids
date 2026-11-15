"""
Main FastAPI Application Entrypoint.
Responsible: TV3 - Tâm
"""
from datetime import datetime
from fastapi import FastAPI, Depends
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.orm import Session

from server.app.core.config import settings
from server.app.db.session import engine, get_db
from server.app.db.base import Base
import server.app.models  # noqa: F401
from server.app.api.v1.ws import router as ws_router

# Ensure all database tables exist
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="Hệ thống máy chủ điều phối OpenGuard Kids (OGK) — Tuần 1 PoC Sprint"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)

app.include_router(ws_router)


@app.get("/")
def read_root():
    return {
        "message": "OpenGuard Kids Server is running.",
        "docs_url": "/docs",
        "health_check": "/health"
    }


@app.get("/health")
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
                "status": "connected"
            },
            "timestamp": datetime.utcnow().isoformat()
        }
    except Exception as e:
        return {
            "status": "unhealthy",
            "error": str(e),
            "timestamp": datetime.utcnow().isoformat()
        }
