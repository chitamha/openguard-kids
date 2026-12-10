"""
Main FastAPI Application Entrypoint.
Supports local HTTP development and HTTPS Cloud VPS behind Reverse Proxy.
"""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime

from fastapi import Depends, FastAPI, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import text
from sqlalchemy.orm import Session

import server.app.models  # noqa: F401
from server.app.api.v1.auth import router as auth_router
from server.app.api.v1.domains import router as domains_router
from server.app.api.v1.enroll import router as enroll_router
from server.app.api.v1.events import router as events_router
from server.app.api.v1.export import router as export_router
from server.app.api.v1.policy import router as policy_router
from server.app.api.v1.reports import router as reports_router
from server.app.api.v1.ws import router as ws_router
from server.app.core.cleanup_tasks import run_periodic_cleanup
from server.app.core.config import ROOT_DIR, settings
from server.app.core.security import extract_client_ip
from server.app.db.base import Base
from server.app.db.session import (
    engine,
    ensure_domain_rules_migration,
    get_db,
)

DASHBOARD_DIR = ROOT_DIR / "dashboard"
TEMPLATES_DIR = DASHBOARD_DIR / "templates"
STATIC_DIR = DASHBOARD_DIR / "static"

# Ensure all database tables exist and upgrade legacy schema
Base.metadata.create_all(bind=engine)
ensure_domain_rules_migration(engine)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Run 90-day event retention cleanup task while the server is active."""
    stop_event = asyncio.Event()
    cleanup_task = asyncio.create_task(
        run_periodic_cleanup(
            stop_event,
            interval_seconds=float(settings.CLEANUP_INTERVAL_SECONDS),
            retention_days=settings.EVENT_RETENTION_DAYS,
        )
    )
    try:
        yield
    finally:
        stop_event.set()
        await cleanup_task


app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description=(
        "Hệ thống máy chủ điều phối OpenGuard Kids (OGK) — "
        "F1, F3, F4, F5, NT2, NT5"
    ),
    lifespan=lifespan,
)

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
app.mount(
    "/dashboard/static",
    StaticFiles(directory=str(STATIC_DIR)),
    name="dashboard-static",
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
app.include_router(domains_router, prefix=settings.API_V1_STR)
app.include_router(enroll_router, prefix=settings.API_V1_STR)
app.include_router(events_router, prefix=settings.API_V1_STR)
app.include_router(export_router, prefix=settings.API_V1_STR)
app.include_router(policy_router, prefix=settings.API_V1_STR)
app.include_router(reports_router, prefix=settings.API_V1_STR)
app.include_router(ws_router)


@app.get("/")
def read_root():
    return {
        "message": "OpenGuard Kids Server is running.",
        "docs_url": "/docs",
        "health_check": "/health",
        "dashboard_url": "/dashboard",
    }


@app.get("/dashboard", response_class=HTMLResponse, include_in_schema=False)
@app.get("/dashboard/", response_class=HTMLResponse, include_in_schema=False)
def render_dashboard_page(request: Request) -> HTMLResponse:
    """Render Web Dashboard điều khiển thiết bị và ma trận 7x48."""
    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "app_name": settings.PROJECT_NAME,
            "retention_days": settings.EVENT_RETENTION_DAYS,
        },
    )


@app.get(
    "/dashboard/reports", response_class=HTMLResponse, include_in_schema=False
)
def render_reports_page(request: Request) -> HTMLResponse:
    """Render trang Báo cáo & Biểu đồ thống kê hoạt động (F3)."""
    return templates.TemplateResponse(
        request,
        "reports.html",
        {
            "app_name": settings.PROJECT_NAME,
            "retention_days": settings.EVENT_RETENTION_DAYS,
        },
    )


@app.get(
    "/dashboard/domains", response_class=HTMLResponse, include_in_schema=False
)
def render_domains_page(request: Request) -> HTMLResponse:
    """Render trang Quản lý 6 nhóm Tên miền, SafeSearch & Whitelist NT6."""
    return templates.TemplateResponse(
        request,
        "domains.html",
        {
            "app_name": settings.PROJECT_NAME,
            "retention_days": settings.EVENT_RETENTION_DAYS,
        },
    )


@app.get(
    "/dashboard/login", response_class=HTMLResponse, include_in_schema=False
)
def render_login_page(request: Request) -> HTMLResponse:
    """Render trang đăng nhập / đăng ký tài khoản phụ huynh."""
    return templates.TemplateResponse(
        request,
        "login.html",
        {"app_name": settings.PROJECT_NAME},
    )


@app.get("/login", include_in_schema=False)
def redirect_login() -> RedirectResponse:
    """Chuyển hướng đường dẫn /login về /dashboard/login."""
    return RedirectResponse(
        url="/dashboard/login", status_code=status.HTTP_302_FOUND
    )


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
