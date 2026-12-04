"""
Main FastAPI Application Entrypoint.
Supports local HTTP development and HTTPS Cloud VPS behind Reverse Proxy.
"""

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime

from fastapi import Depends, FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.orm import Session

import server.app.models  # noqa: F401
from server.app.api.v1.auth import router as auth_router
from server.app.api.v1.enroll import router as enroll_router
from server.app.api.v1.policy import router as policy_router
from server.app.api.v1.ws import router as ws_router
from server.app.core.config import settings
from server.app.core.security import extract_client_ip
from server.app.db.base import Base
from server.app.db.session import engine, get_db

# Ensure all database tables exist
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description=(
        "Hệ thống máy chủ điều phối OpenGuard Kids (OGK) — F1, F4, F5, NT5"
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def attach_proxy_client_ip(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    """Resolve real client IP behind Reverse Proxy (X-Forwarded-For)."""
    request.state.client_ip = extract_client_ip(request)
    return await call_next(request)


app.include_router(auth_router, prefix=settings.API_V1_STR)
app.include_router(enroll_router, prefix=settings.API_V1_STR)
app.include_router(policy_router, prefix=settings.API_V1_STR)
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


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "server.app.main:app",
        host=settings.HOST,
        port=settings.PORT,
        proxy_headers=settings.TRUST_PROXY_HEADERS,
        forwarded_allow_ips="*",
    )
