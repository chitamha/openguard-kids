"""
API Xác thực Phụ huynh bảo mật cao (F5):
- Đăng ký, đăng nhập phụ huynh với mật khẩu băm Argon2id
- Cấp phát JWT Access Token (15 phút) & Refresh Token (7 ngày) trong Cookie
  HttpOnly; SameSite=Lax; Secure (cấu hình được HTTPS VPS vs HTTP Local)
- Giới hạn tốc độ đăng nhập (Rate Limit): khóa tài khoản 15 phút khi sai
  quá 5 lần liên tiếp để chống tấn công vét cạn (Brute-force)
- Hỗ trợ X-Forwarded-For sau Reverse Proxy để ghi đúng IP vào audit_logs
"""

import hmac
import math
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated

from fastapi import (
    APIRouter,
    Cookie,
    Depends,
    Header,
    HTTPException,
    Request,
    Response,
    status,
)
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from server.app.core.config import settings
from server.app.core.security import (
    TokenError,
    TokenExpiredError,
    create_access_token,
    create_refresh_token,
    decode_token,
    extract_client_ip,
    hash_password,
    verify_password,
)
from server.app.db.session import get_db
from server.app.models.audit_log import AuditLog
from server.app.models.child import Child
from server.app.models.device import Device
from server.app.models.user import User
from server.app.schemas.auth import (
    LoginRequest,
    RegisterRequest,
    TokenResponse,
    UserResponse,
)

ACCESS_COOKIE_NAME = "access_token"
REFRESH_COOKIE_NAME = "refresh_token"
# Chuỗi băm Argon2id giả lập dùng khi email không tồn tại để chống dò thời gian
_DUMMY_ARGON2_HASH = (
    "$argon2id$v=19$m=65536,t=3,p=4$"
    "SzbjS0DFcNO6DMkAD2YJnw$"
    "aEaZMAh2dIWfythb6h+9Xkm/Z5XXQCxZaMEiRmg8QkM"
)

router = APIRouter(prefix="/auth", tags=["Authentication"])
_bearer_scheme = HTTPBearer(auto_error=False)


@dataclass
class _AttemptState:
    failures: int = 0
    locked_until: float | None = None


class LoginRateLimiter:
    """Bộ đếm trong bộ nhớ chống tấn công vét cạn theo từng tài khoản."""

    def __init__(
        self,
        max_attempts: int = settings.AUTH_MAX_FAILED_ATTEMPTS,
        lockout_seconds: int = settings.AUTH_LOCKOUT_MINUTES * 60,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_attempts = max_attempts
        self.lockout_seconds = lockout_seconds
        self._clock = clock
        self._attempts: dict[str, _AttemptState] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _normalize_key(identifier: str) -> str:
        return identifier.strip().lower()

    def is_locked(self, identifier: str) -> tuple[bool, int]:
        """Trả về (đang_bị_khóa, số_giây_còn_lại) của một tài khoản."""
        key = self._normalize_key(identifier)
        now = self._clock()
        with self._lock:
            state = self._attempts.get(key)
            if state is None or state.locked_until is None:
                return False, 0
            remaining = state.locked_until - now
            if remaining <= 0:
                # Hết 15 phút khóa: xóa trạng thái để cho phép thử lại
                del self._attempts[key]
                return False, 0
            return True, max(1, math.ceil(remaining))

    def record_failure(self, identifier: str) -> tuple[int, bool]:
        """Ghi nhận một lần đăng nhập sai; khóa 15 phút khi chạm ngưỡng."""
        key = self._normalize_key(identifier)
        now = self._clock()
        with self._lock:
            state = self._attempts.get(key)
            if state is None:
                state = _AttemptState()
                self._attempts[key] = state
            state.failures += 1
            if state.failures >= self.max_attempts:
                state.locked_until = now + self.lockout_seconds
                return state.failures, True
            return state.failures, False

    def reset_account(self, identifier: str) -> None:
        """Đặt lại bộ đếm lỗi liên tiếp sau khi đăng nhập thành công."""
        key = self._normalize_key(identifier)
        with self._lock:
            self._attempts.pop(key, None)

    def clear(self) -> None:
        """Xóa toàn bộ bộ đếm (chủ yếu dùng để làm sạch giữa các unit test)."""
        with self._lock:
            self._attempts.clear()


login_rate_limiter = LoginRateLimiter()


def record_audit_log(
    db: Session,
    *,
    actor_id: int,
    actor_email: str,
    action: str,
    ip_address: str,
    target_child_id: int | None = None,
    old_value: str = "",
    new_value: str = "",
) -> AuditLog:
    """Tạo bản ghi AuditLog tuân thủ NT5 kèm địa chỉ IP thực."""
    entry = AuditLog(
        actor_id=actor_id,
        actor_email=actor_email,
        action=action,
        target_child_id=target_child_id,
        old_value=old_value,
        new_value=new_value,
        ip_address=ip_address,
    )
    db.add(entry)
    return entry


def get_owned_child_or_403(
    db: Session, child_id: int, parent_id: int
) -> Child:
    """Truy vấn hồ sơ trẻ theo cặp (child_id, parent_id) để chống IDOR."""
    child = (
        db.query(Child)
        .filter(Child.id == child_id, Child.parent_id == parent_id)
        .first()
    )
    if child is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error_code": "CHILD_PROFILE_NOT_FOUND",
                "message": (
                    "Không tìm thấy hồ sơ trẻ thuộc quyền quản lý của bạn."
                ),
            },
        )
    return child


def _set_auth_cookies(
    response: Response, access_token: str, refresh_token: str
) -> None:
    # Lưu token trong Cookie HttpOnly; SameSite; Secure theo cấu hình VPS/Local
    response.set_cookie(
        key=ACCESS_COOKIE_NAME,
        value=access_token,
        max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
    )
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=refresh_token,
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path=f"{settings.API_V1_STR}/auth",
    )


def _clear_auth_cookies(response: Response) -> None:
    response.delete_cookie(
        key=ACCESS_COOKIE_NAME,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
    )
    response.delete_cookie(
        key=REFRESH_COOKIE_NAME,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path=f"{settings.API_V1_STR}/auth",
    )


def _issue_token_response(user: User, response: Response) -> TokenResponse:
    claims = {"email": user.email, "role": user.role}
    access_token = create_access_token(user.id, extra_claims=claims)
    refresh_token = create_refresh_token(user.id, extra_claims=claims)
    _set_auth_cookies(response, access_token, refresh_token)
    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=UserResponse.model_validate(user),
    )


def _extract_raw_access_token(
    credentials: HTTPAuthorizationCredentials | None,
    access_cookie: str | None,
) -> str:
    token: str | None = None
    if credentials is not None and credentials.credentials:
        token = credentials.credentials
    elif access_cookie:
        token = access_cookie

    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "NOT_AUTHENTICATED",
                "message": "Thiếu thông tin xác thực.",
            },
        )
    return token


def _decode_access_payload(token: str) -> dict[str, object]:
    try:
        return decode_token(token, expected_type="access")
    except TokenExpiredError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "TOKEN_EXPIRED",
                "message": "Phiên đăng nhập đã hết hạn.",
            },
        ) from exc
    except TokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_TOKEN",
                "message": "Token không hợp lệ.",
            },
        ) from exc


def _resolve_parent_from_payload(
    db: Session, payload: dict[str, object]
) -> User:
    role = payload.get("role")
    if role not in (None, "parent", "admin"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_TOKEN",
                "message": "Token không hợp lệ cho tài khoản phụ huynh.",
            },
        )

    try:
        user_id = int(str(payload["sub"]))
    except (TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_TOKEN",
                "message": "Token không hợp lệ.",
            },
        ) from exc

    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_TOKEN",
                "message": "Tài khoản không tồn tại.",
            },
        )
    return user


def resolve_device_from_payload(
    db: Session,
    payload: dict[str, object],
    device_fingerprint_header: str | None = None,
) -> Device:
    """Giải quyết và kiểm định danh tính thiết bị từ JWT claims và DB."""
    if payload.get("role") != "device":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_TOKEN",
                "message": "Token không hợp lệ cho thiết bị.",
            },
        )

    device_id = str(payload.get("sub", ""))
    claim_device_id = str(payload.get("device_id", ""))
    claim_fp = str(payload.get("fingerprint_hash", "")).lower()
    claim_child_id = payload.get("child_id")

    if not device_id or device_id != claim_device_id or not claim_fp:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_TOKEN",
                "message": "Token thiết bị thiếu thông tin định danh.",
            },
        )

    device = (
        db.query(Device)
        .filter(Device.device_id == device_id, Device.is_active.is_(True))
        .first()
    )
    if device is None or device.child_id != claim_child_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_TOKEN",
                "message": "Thiết bị không tồn tại hoặc đã bị hủy liên kết.",
            },
        )

    if not hmac.compare_digest(device.fingerprint_hash.lower(), claim_fp):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error_code": "DEVICE_FINGERPRINT_MISMATCH",
                "message": "Dấu vân tay phần cứng thiết bị không khớp.",
            },
        )

    if device_fingerprint_header is not None:
        cleaned_header = device_fingerprint_header.strip().lower()
        if not hmac.compare_digest(
            device.fingerprint_hash.lower(), cleaned_header
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "error_code": "DEVICE_FINGERPRINT_MISMATCH",
                    "message": "Dấu vân tay phần cứng gửi lên không khớp.",
                },
            )

    return device


def get_current_parent(
    db: Annotated[Session, Depends(get_db)],
    credentials: Annotated[
        HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)
    ] = None,
    access_cookie: Annotated[
        str | None, Cookie(alias=ACCESS_COOKIE_NAME)
    ] = None,
) -> User:
    """Lấy thông tin phụ huynh hiện tại từ Bearer header hoặc Cookie."""
    token = _extract_raw_access_token(credentials, access_cookie)
    payload = _decode_access_payload(token)
    return _resolve_parent_from_payload(db, payload)


def get_current_actor(
    db: Annotated[Session, Depends(get_db)],
    credentials: Annotated[
        HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)
    ] = None,
    access_cookie: Annotated[
        str | None, Cookie(alias=ACCESS_COOKIE_NAME)
    ] = None,
    x_device_fingerprint: Annotated[
        str | None, Header(alias="X-Device-Fingerprint")
    ] = None,
) -> tuple[User | None, Device | None]:
    """Xác thực chủ thể hiện tại (phụ huynh hoặc thiết bị đã ghép đôi)."""
    token = _extract_raw_access_token(credentials, access_cookie)
    payload = _decode_access_payload(token)
    if payload.get("role") == "device":
        device = resolve_device_from_payload(
            db, payload, device_fingerprint_header=x_device_fingerprint
        )
        return None, device
    user = _resolve_parent_from_payload(db, payload)
    return user, None


def get_current_device(
    db: Annotated[Session, Depends(get_db)],
    credentials: Annotated[
        HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)
    ] = None,
    access_cookie: Annotated[
        str | None, Cookie(alias=ACCESS_COOKIE_NAME)
    ] = None,
    x_device_fingerprint: Annotated[
        str | None, Header(alias="X-Device-Fingerprint")
    ] = None,
) -> Device:
    """Xác thực thiết bị Agent đã ghép đôi từ JWT access token."""
    token = _extract_raw_access_token(credentials, access_cookie)
    payload = _decode_access_payload(token)
    return resolve_device_from_payload(
        db, payload, device_fingerprint_header=x_device_fingerprint
    )


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
def register_parent(
    payload: RegisterRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> UserResponse:
    """Đăng ký tài khoản phụ huynh mới với mật khẩu băm Argon2id."""
    existing = db.query(User).filter(User.email == payload.email).first()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error_code": "EMAIL_ALREADY_EXISTS",
                "message": "Email đã được đăng ký.",
            },
        )

    user = User(
        email=payload.email,
        password_hash=hash_password(payload.password),
        full_name=payload.full_name,
        role="parent",
    )
    db.add(user)
    db.flush()
    record_audit_log(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="REGISTER_PARENT",
        ip_address=extract_client_ip(request),
        new_value="role=parent",
    )
    db.commit()
    db.refresh(user)
    return UserResponse.model_validate(user)


@router.post("/login", response_model=TokenResponse)
def login_parent(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
) -> TokenResponse:
    """Xác thực phụ huynh, gắn JWT Cookie HttpOnly và áp dụng Rate Limit."""
    locked, retry_after = login_rate_limiter.is_locked(payload.email)
    if locked:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(retry_after)},
            detail={
                "error_code": "ACCOUNT_LOCKED",
                "message": (
                    "Tài khoản tạm bị khóa 15 phút do đăng nhập sai quá 5 lần."
                ),
                "retry_after_seconds": retry_after,
            },
        )

    user = db.query(User).filter(User.email == payload.email).first()
    if user is None:
        # Vẫn chạy băm giả lập để tránh lộ thông tin tài khoản qua thời gian
        verify_password(payload.password, _DUMMY_ARGON2_HASH)
        login_rate_limiter.record_failure(payload.email)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_CREDENTIALS",
                "message": "Email hoặc mật khẩu không chính xác.",
            },
        )

    if not verify_password(payload.password, user.password_hash):
        login_rate_limiter.record_failure(payload.email)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_CREDENTIALS",
                "message": "Email hoặc mật khẩu không chính xác.",
            },
        )

    login_rate_limiter.reset_account(payload.email)
    record_audit_log(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="LOGIN_SUCCESS",
        ip_address=extract_client_ip(request),
    )
    db.commit()
    return _issue_token_response(user, response)


@router.post("/refresh", response_model=TokenResponse)
def refresh_tokens(
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    refresh_token: Annotated[
        str | None, Cookie(alias=REFRESH_COOKIE_NAME)
    ] = None,
) -> TokenResponse:
    """Làm mới Access và Refresh Token từ Cookie HttpOnly refresh_token."""
    if not refresh_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "MISSING_REFRESH_TOKEN",
                "message": "Thiếu refresh token.",
            },
        )

    try:
        payload = decode_token(refresh_token, expected_type="refresh")
        user_id = int(payload["sub"])
    except TokenExpiredError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "TOKEN_EXPIRED",
                "message": "Refresh token đã hết hạn.",
            },
        ) from exc
    except (TokenError, TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_TOKEN",
                "message": "Refresh token không hợp lệ.",
            },
        ) from exc

    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_TOKEN",
                "message": "Tài khoản không tồn tại.",
            },
        )

    return _issue_token_response(user, response)


@router.post("/logout")
def logout_parent(response: Response) -> dict[str, str]:
    """Xóa các cookie xác thực khi phụ huynh đăng xuất."""
    _clear_auth_cookies(response)
    return {"message": "Đăng xuất thành công."}


@router.get("/me", response_model=UserResponse)
def get_me(
    current_user: Annotated[User, Depends(get_current_parent)],
) -> UserResponse:
    """Trả về hồ sơ tài khoản phụ huynh đang đăng nhập."""
    return UserResponse.model_validate(current_user)
