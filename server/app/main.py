"""
Main FastAPI Application Entrypoint.
Supports local HTTP development and HTTPS Cloud VPS behind Reverse Proxy.
"""

import asyncio
import hmac
import logging
import mimetypes
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Annotated

from fastapi import Depends, FastAPI, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from slowapi.errors import RateLimitExceeded
from sqlalchemy import text
from sqlalchemy.orm import Session

import server.app.models  # noqa: F401
from server.app.api.v1.audit import router as audit_router
from server.app.api.v1.auth import (
    ACCESS_COOKIE_NAME,
    CSRF_COOKIE_NAME,
    CSRF_HEADER_NAME,
    REFRESH_COOKIE_NAME,
)
from server.app.api.v1.auth import (
    router as auth_router,
)
from server.app.api.v1.domains import router as domains_router
from server.app.api.v1.enroll import router as enroll_router
from server.app.api.v1.events import router as events_router
from server.app.api.v1.export import router as export_router
from server.app.api.v1.heartbeat import router as heartbeat_router
from server.app.api.v1.policy import router as policy_router
from server.app.api.v1.reports import router as reports_router
from server.app.api.v1.requests import router as requests_router
from server.app.api.v1.tasks import router as tasks_router
from server.app.api.v1.ws import router as ws_router
from server.app.core.cleanup_tasks import run_periodic_cleanup
from server.app.core.config import ROOT_DIR, settings
from server.app.core.rate_limit import (
    limiter,
    rate_limit_exceeded_handler,
)
from server.app.core.security import (
    extract_client_ip,
    is_https_request,
    is_same_origin_request,
)
from server.app.core.tls import build_uvicorn_tls_kwargs
from server.app.db.session import get_db, initialize_database

logger = logging.getLogger(__name__)
DASHBOARD_DIR = ROOT_DIR / "dashboard"
TEMPLATES_DIR = DASHBOARD_DIR / "templates"
STATIC_DIR = DASHBOARD_DIR / "static"

# Ensure all database tables exist and upgrade legacy schema
initialize_database()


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
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, rate_limit_exceeded_handler)

_CSRF_UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_CSRF_TOKEN_EXEMPT_PATHS = frozenset(
    {
        f"{settings.API_V1_STR}/auth/login",
        f"{settings.API_V1_STR}/auth/register",
        f"{settings.API_V1_STR}/enroll/pair",
        f"{settings.API_V1_STR}/enroll/refresh",
    }
)

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
templates.env.globals["policy_offset"] = settings.policy_offset_minutes
mimetypes.add_type("font/woff2", ".woff2")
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
async def csrf_protect_middleware(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    """Chống CSRF cho thao tác ghi dùng Cookie (Origin + Double-Submit)."""
    if request.method.upper() in _CSRF_UNSAFE_METHODS:
        if not is_same_origin_request(request):
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={
                    "detail": {
                        "error_code": "CSRF_ORIGIN_MISMATCH",
                        "message": (
                            "Nguồn gốc yêu cầu (Origin/Referer) "
                            "không hợp lệ."
                        ),
                    }
                },
            )

        path = request.url.path
        has_auth_cookie = bool(
            request.cookies.get(ACCESS_COOKIE_NAME)
            or request.cookies.get(REFRESH_COOKIE_NAME)
        )
        auth_hdr = request.headers.get("authorization", "").strip()
        has_bearer = auth_hdr.lower().startswith("bearer ") and bool(
            auth_hdr[7:].strip()
        )
        is_refresh_route = path == f"{settings.API_V1_STR}/auth/refresh"
        requires_csrf_token = (
            path not in _CSRF_TOKEN_EXEMPT_PATHS
            and has_auth_cookie
            and (is_refresh_route or not has_bearer)
        )
        if requires_csrf_token:
            csrf_cookie = request.cookies.get(CSRF_COOKIE_NAME, "").strip()
            csrf_header = request.headers.get(CSRF_HEADER_NAME, "").strip()
            if (
                not csrf_cookie
                or not csrf_header
                or not hmac.compare_digest(csrf_cookie, csrf_header)
            ):
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={
                        "detail": {
                            "error_code": "CSRF_VALIDATION_FAILED",
                            "message": (
                                "Thiếu hoặc sai mã chống giả mạo CSRF."
                            ),
                        }
                    },
                )
    return await call_next(request)


@app.middleware("http")
async def attach_proxy_client_ip(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    """Resolve real client IP behind Reverse Proxy (X-Forwarded-For)."""
    request.state.client_ip = extract_client_ip(request)
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    if is_https_request(request):
        response.headers.setdefault(
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains",
        )
    return response


app.include_router(audit_router, prefix=settings.API_V1_STR)
app.include_router(auth_router, prefix=settings.API_V1_STR)
app.include_router(domains_router, prefix=settings.API_V1_STR)
app.include_router(enroll_router, prefix=settings.API_V1_STR)
app.include_router(events_router, prefix=settings.API_V1_STR)
app.include_router(heartbeat_router, prefix=settings.API_V1_STR)
app.include_router(export_router, prefix=settings.API_V1_STR)
app.include_router(policy_router, prefix=settings.API_V1_STR)
app.include_router(reports_router, prefix=settings.API_V1_STR)
app.include_router(requests_router, prefix=settings.API_V1_STR)
app.include_router(tasks_router, prefix=settings.API_V1_STR)
app.include_router(ws_router)


@app.get("/")
def read_root():
    return {
        "message": "OpenGuard Kids Server is running.",
        "docs_url": "/docs",
        "health_check": "/health",
        "dashboard_url": "/dashboard",
    }


def _render_dashboard_template(
    request: Request, template_name: str
) -> HTMLResponse:
    """Render một trang Jinja2 trong Web Dashboard kèm cấu hình chung."""
    return templates.TemplateResponse(
        request,
        template_name,
        {
            "app_name": settings.PROJECT_NAME,
            "retention_days": settings.EVENT_RETENTION_DAYS,
        },
    )


@app.get("/dashboard", response_class=HTMLResponse, include_in_schema=False)
@app.get("/dashboard/", response_class=HTMLResponse, include_in_schema=False)
def render_dashboard_page(request: Request) -> HTMLResponse:
    """Render Web Dashboard điều khiển thiết bị và ma trận 7x48."""
    return _render_dashboard_template(request, "dashboard.html")


@app.get(
    "/dashboard/reports", response_class=HTMLResponse, include_in_schema=False
)
def render_reports_page(request: Request) -> HTMLResponse:
    """Render trang Báo cáo & Biểu đồ thống kê hoạt động (F3)."""
    return _render_dashboard_template(request, "reports.html")


@app.get(
    "/dashboard/domains", response_class=HTMLResponse, include_in_schema=False
)
def render_domains_page(request: Request) -> HTMLResponse:
    """Render trang Quản lý 6 nhóm Tên miền, SafeSearch & Whitelist NT6."""
    return _render_dashboard_template(request, "domains.html")


@app.get(
    "/dashboard/requests", response_class=HTMLResponse, include_in_schema=False
)
def render_requests_page(request: Request) -> HTMLResponse:
    """Render trang Phê duyệt Yêu cầu 'Xin thêm giờ' & 'Báo chặn nhầm'."""
    return _render_dashboard_template(request, "requests.html")


@app.get(
    "/dashboard/audit", response_class=HTMLResponse, include_in_schema=False
)
def render_audit_page(request: Request) -> HTMLResponse:
    """Render trang Nhật ký Minh bạch & Kiểm toán cấu hình (NT5, F4)."""
    return _render_dashboard_template(request, "audit.html")


@app.get(
    "/dashboard/child-view",
    response_class=HTMLResponse,
    include_in_schema=False,
)
@app.get(
    "/dashboard/child_view",
    response_class=HTMLResponse,
    include_in_schema=False,
)
def render_child_view_page(request: Request) -> HTMLResponse:
    """Render Màn hình minh bạch cho trẻ em 'Hôm nay em đã dùng gì'."""
    return _render_dashboard_template(request, "child_view.html")


@app.get(
    "/dashboard/timeline", response_class=HTMLResponse, include_in_schema=False
)
def render_timeline_page(request: Request) -> HTMLResponse:
    """Render trang Dòng thời gian (Swimlanes) theo chuẩn NT2."""
    return _render_dashboard_template(request, "timeline.html")


@app.get(
    "/dashboard/block", response_class=HTMLResponse, include_in_schema=False
)
def render_block_page(request: Request) -> HTMLResponse:
    """Render màn hình thông báo tạm khóa thân thiện & minh bạch."""
    return _render_dashboard_template(request, "block.html")


@app.get(
    "/dashboard/login", response_class=HTMLResponse, include_in_schema=False
)
def render_login_page(request: Request) -> HTMLResponse:
    """Render trang đăng nhập / đăng ký tài khoản phụ huynh."""
    return _render_dashboard_template(request, "login.html")


@app.get("/login", include_in_schema=False)
def redirect_login() -> RedirectResponse:
    """Chuyển hướng đường dẫn /login về /dashboard/login."""
    return RedirectResponse(
        url="/dashboard/login", status_code=status.HTTP_302_FOUND
    )


@app.get("/health")
# Endpoint GET /health truy vấn PRAGMA journal_mode;
# để xác nhận DB đang ở trạng thái "wal" và trả về 200 OK.
def health_check(db: Annotated[Session, Depends(get_db)]):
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
        logger.debug("Database health check failed", exc_info=True)
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "status": "unhealthy",
                "error": str(e),
                "timestamp": datetime.now(UTC).isoformat(),
            },
        )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "server.app.main:app",
        host=settings.HOST,
        port=settings.PORT,
        proxy_headers=settings.TRUST_PROXY_HEADERS,
        forwarded_allow_ips=settings.FORWARDED_ALLOW_IPS,
        **build_uvicorn_tls_kwargs(settings),
    )
