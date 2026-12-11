"""
Cấu hình bộ giới hạn tốc độ theo địa chỉ IP bằng slowapi (F5).
"""

from fastapi import Request, status
from fastapi.responses import JSONResponse
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded

from server.app.core.security import extract_client_ip

limiter = Limiter(key_func=extract_client_ip)


async def rate_limit_exceeded_handler(
    request: Request,
    exc: Exception,
) -> JSONResponse:
    """Trả phản hồi HTTP 429 thống nhất khi vượt ngưỡng slowapi theo IP."""
    detail_str = getattr(exc, "detail", str(exc))
    if isinstance(exc, RateLimitExceeded):
        detail_str = str(exc.detail)
    return JSONResponse(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        headers={"Retry-After": "60"},
        content={
            "detail": {
                "error_code": "IP_RATE_LIMITED",
                "message": (
                    "Quá nhiều yêu cầu từ địa chỉ IP của bạn. "
                    "Vui lòng thử lại sau."
                ),
                "limit": detail_str,
            }
        },
    )
