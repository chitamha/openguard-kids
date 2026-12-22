"""
API Xác thực Phụ huynh bảo mật cao (F5):
- Đăng ký, đăng nhập phụ huynh với mật khẩu băm Argon2id
- Cấp phát JWT Access Token (15 phút) & Refresh Token trong phiên 12 giờ
  kèm Cookie HttpOnly; SameSite=Lax; Secure (auto HTTPS / explicit VPS/Local)
- Giới hạn tốc độ đăng nhập (Rate Limit) theo cả tài khoản (email) và IP
  (LoginRateLimiter + slowapi): khóa tạm 15 phút khi sai quá 5 lần
- Hủy phiên phía máy chủ khi /logout (AuthSession + RevokedToken)
- Bảo vệ chống CSRF bằng Double-Submit Cookie (ogk_csrf_token + X-CSRF-Token)
- Hỗ trợ X-Forwarded-For sau Reverse Proxy để ghi đúng IP vào audit_logs
"""

import hmac
import math
import secrets
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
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
from server.app.core.rate_limit import limiter
from server.app.core.security import (
    TokenError,
    TokenExpiredError,
    create_access_token,
    create_refresh_token,
    decode_token,
    decode_token_allow_expired,
    extract_client_ip,
    hash_password,
    resolve_cookie_secure,
    verify_password,
)
from server.app.core.totp import (
    TOTP_ISSUER,
    build_otpauth_uri,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_totp_secret,
    verify_totp_code,
)
from server.app.db.base import utc_now
from server.app.db.session import get_db
from server.app.models.audit_log import AuditLog
from server.app.models.auth_session import AuthSession, RevokedToken
from server.app.models.child import Child
from server.app.models.device import Device
from server.app.models.user import User
from server.app.schemas.auth import (
    USER_ROLE_ADMIN,
    USER_ROLE_CHILD_VIEW,
    USER_ROLE_PARENT,
    VALID_USER_ROLES,
    LoginRequest,
    RegisterRequest,
    TokenResponse,
    TotpCodeRequest,
    TotpDisableRequest,
    TotpSetupResponse,
    TotpStatusResponse,
    TotpVerifyResponse,
    UserResponse,
)

ACCESS_COOKIE_NAME = "access_token"
REFRESH_COOKIE_NAME = "refresh_token"
CSRF_COOKIE_NAME = "ogk_csrf_token"
CSRF_HEADER_NAME = "X-CSRF-Token"

# Chuỗi băm Argon2id giả lập dùng khi email không tồn tại để chống dò thời gian
_DUMMY_ARGON2_HASH = (
    "$argon2id$v=19$m=65536,t=3,p=4$"
    "SzbjS0DFcNO6DMkAD2YJnw$"
    "aEaZMAh2dIWfythb6h+9Xkm/Z5XXQCxZaMEiRmg8QkM"
)

router = APIRouter(prefix="/auth", tags=["Authentication"])
_bearer_scheme = HTTPBearer(auto_error=False)


def _to_naive_utc(value: datetime) -> datetime:
    if value.tzinfo is not None:
        return value.astimezone(UTC).replace(tzinfo=None)
    return value


@dataclass
class _AttemptState:
    failures: int = 0
    locked_until: float | None = None


class LoginRateLimiter:
    """Bộ đếm trong bộ nhớ chống vét cạn theo từng tài khoản và địa chỉ IP."""

    def __init__(
        self,
        max_attempts: int = settings.AUTH_MAX_FAILED_ATTEMPTS,
        lockout_seconds: int = settings.AUTH_LOCKOUT_MINUTES * 60,
        ip_max_attempts: int = settings.AUTH_IP_MAX_FAILED_ATTEMPTS,
        clock: Callable[[], float] = time.monotonic,
        on_clear: Callable[[], None] | None = None,
        max_tracked_keys: int = 10_000,
    ) -> None:
        self.max_attempts = max_attempts
        self.lockout_seconds = lockout_seconds
        self.ip_max_attempts = ip_max_attempts
        self.max_tracked_keys = max(1, int(max_tracked_keys))
        self._clock = clock
        self._on_clear = on_clear
        self._attempts: dict[str, _AttemptState] = {}
        self._ip_attempts: dict[str, _AttemptState] = {}
        self._ip_failed_emails: dict[str, set[str]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _normalize_key(identifier: str) -> str:
        return identifier.strip().lower()

    def _check_bucket_locked_locked(
        self,
        bucket: dict[str, _AttemptState],
        key: str,
        now: float,
    ) -> tuple[bool, int]:
        state = bucket.get(key)
        if state is None or state.locked_until is None:
            return False, 0
        remaining = state.locked_until - now
        if remaining <= 0:
            del bucket[key]
            return False, 0
        return True, max(1, math.ceil(remaining))

    def check_lock(
        self,
        identifier: str,
        ip_address: str | None = None,
    ) -> tuple[bool, int, str]:
        """Trả về (đang_bị_khóa, số_giây_còn_lại, phạm_vi 'email'|'ip'|'')."""
        email_key = self._normalize_key(identifier)
        now = self._clock()
        with self._lock:
            email_locked, email_rem = self._check_bucket_locked_locked(
                self._attempts, email_key, now
            )
            if email_locked:
                return True, email_rem, "email"
            if ip_address:
                ip_key = self._normalize_key(ip_address)
                ip_locked, ip_rem = self._check_bucket_locked_locked(
                    self._ip_attempts, ip_key, now
                )
                if ip_locked:
                    return True, ip_rem, "ip"
                if ip_key not in self._ip_attempts:
                    self._ip_failed_emails.pop(ip_key, None)
            return False, 0, ""

    def is_locked(
        self,
        identifier: str,
        ip_address: str | None = None,
    ) -> tuple[bool, int]:
        """Trả về (đang_bị_khóa, số_giây_còn_lại) theo tài khoản hoặc IP."""
        locked, remaining, _ = self.check_lock(
            identifier, ip_address=ip_address
        )
        return locked, remaining

    def _prune_expired_and_cap_locked(
        self,
        bucket: dict[str, _AttemptState],
        key: str,
        now: float,
        *,
        is_ip_bucket: bool = False,
    ) -> None:
        expired = [
            k
            for k, st in bucket.items()
            if st.locked_until is not None and st.locked_until <= now
        ]
        for k in expired:
            del bucket[k]
            if is_ip_bucket:
                self._ip_failed_emails.pop(k, None)
        while key not in bucket and len(bucket) >= self.max_tracked_keys:
            oldest = next(iter(bucket))
            del bucket[oldest]
            if is_ip_bucket:
                self._ip_failed_emails.pop(oldest, None)

    def _record_bucket_failure_locked(
        self,
        bucket: dict[str, _AttemptState],
        key: str,
        limit: int,
        now: float,
        *,
        is_ip_bucket: bool = False,
    ) -> tuple[int, bool]:
        self._prune_expired_and_cap_locked(
            bucket, key, now, is_ip_bucket=is_ip_bucket
        )
        state = bucket.get(key)
        if state is None:
            state = _AttemptState()
            bucket[key] = state
        state.failures += 1
        if state.failures >= limit:
            state.locked_until = now + self.lockout_seconds
            return state.failures, True
        return state.failures, False

    def record_failure(
        self,
        identifier: str,
        ip_address: str | None = None,
    ) -> tuple[int, bool]:
        """Ghi nhận một lần đăng nhập sai theo email và IP; khóa 15 phút."""
        email_key = self._normalize_key(identifier)
        now = self._clock()
        with self._lock:
            failures, email_locked = self._record_bucket_failure_locked(
                self._attempts, email_key, self.max_attempts, now
            )
            ip_locked = False
            if ip_address:
                ip_key = self._normalize_key(ip_address)
                self._ip_failed_emails.setdefault(ip_key, set()).add(
                    email_key
                )
                _, ip_locked = self._record_bucket_failure_locked(
                    self._ip_attempts,
                    ip_key,
                    self.ip_max_attempts,
                    now,
                    is_ip_bucket=True,
                )
            return failures, (email_locked or ip_locked)

    def reset_account(
        self,
        identifier: str,
        ip_address: str | None = None,
    ) -> None:
        """Đặt lại bộ đếm lỗi sau khi đăng nhập thành công."""
        email_key = self._normalize_key(identifier)
        with self._lock:
            self._attempts.pop(email_key, None)
            if ip_address:
                ip_key = self._normalize_key(ip_address)
                failed_set = self._ip_failed_emails.get(ip_key)
                if failed_set is not None and failed_set <= {email_key}:
                    self._ip_attempts.pop(ip_key, None)
                    self._ip_failed_emails.pop(ip_key, None)

    def clear(self) -> None:
        """Xóa toàn bộ bộ đếm (chủ yếu dùng để làm sạch giữa các unit test)."""
        with self._lock:
            self._attempts.clear()
            self._ip_attempts.clear()
            self._ip_failed_emails.clear()
        if self._on_clear is not None:
            self._on_clear()


_totp_replay_lock = threading.Lock()
_last_login_totp_step: dict[int, int] = {}


def _clear_totp_replay_cache() -> None:
    with _totp_replay_lock:
        _last_login_totp_step.clear()


def _on_rate_limiter_clear() -> None:
    limiter.reset()
    _clear_totp_replay_cache()


login_rate_limiter = LoginRateLimiter(on_clear=_on_rate_limiter_clear)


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


def _raise_child_forbidden(
    message: str = "Không tìm thấy hồ sơ trẻ thuộc quyền quản lý của bạn.",
) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail={
            "error_code": "CHILD_PROFILE_NOT_FOUND",
            "message": message,
        },
    )


def get_owned_child_or_403(
    db: Session, child_id: int, parent_id: User | int
) -> Child:
    """Kiểm tra quyền quản lý hồ sơ trẻ (chỉ parent sở hữu hoặc admin)."""
    actor = (
        parent_id
        if isinstance(parent_id, User)
        else db.query(User).filter(User.id == parent_id).first()
    )
    if actor is None:
        raise _raise_child_forbidden()
    if actor.role == USER_ROLE_ADMIN:
        child = db.query(Child).filter(Child.id == child_id).first()
    elif actor.role == USER_ROLE_PARENT:
        child = (
            db.query(Child)
            .filter(Child.id == child_id, Child.parent_id == actor.id)
            .first()
        )
    else:
        raise _raise_child_forbidden()
    if child is None:
        raise _raise_child_forbidden()
    return child


def authorize_child_read_or_403(
    db: Session,
    child_id: int,
    actor: tuple[User | None, Device | None],
) -> Child:
    """Kiểm tra quyền đọc dữ liệu trẻ cho 3 vai trò User hoặc Device."""
    user, device = actor
    if device is not None:
        if device.child_id != child_id:
            raise _raise_child_forbidden(
                "Thiết bị không có quyền truy cập hồ sơ trẻ khác."
            )
        child = db.query(Child).filter(Child.id == child_id).first()
        if child is None:
            raise _raise_child_forbidden()
        return child
    if user is None:
        raise _raise_child_forbidden()
    if user.role == USER_ROLE_CHILD_VIEW:
        if user.linked_child_id != child_id:
            raise _raise_child_forbidden(
                "Không tìm thấy hồ sơ trẻ thuộc quyền quản lý."
            )
        child = db.query(Child).filter(Child.id == child_id).first()
        if child is None:
            raise _raise_child_forbidden()
        return child
    return get_owned_child_or_403(db, child_id, user)


def _create_parent_session(db: Session, user_id: int) -> AuthSession:
    now_naive = _to_naive_utc(utc_now())
    session = AuthSession(
        session_id=uuid.uuid4().hex,
        user_id=user_id,
        created_at=now_naive,
        expires_at=now_naive
        + timedelta(hours=settings.PARENT_SESSION_EXPIRE_HOURS),
    )
    db.add(session)
    db.flush()
    return session


def _revoke_jti(
    db: Session, jti: str | None, expires_at: datetime | None = None
) -> None:
    if not jti:
        return
    if any(isinstance(obj, RevokedToken) and obj.jti == jti for obj in db.new):
        return
    exists = db.query(RevokedToken.id).filter(RevokedToken.jti == jti).first()
    if exists is not None:
        return
    exp_naive = (
        _to_naive_utc(expires_at)
        if expires_at is not None
        else _to_naive_utc(utc_now())
        + timedelta(hours=settings.PARENT_SESSION_EXPIRE_HOURS)
    )
    db.add(RevokedToken(jti=jti, expires_at=exp_naive))


def ensure_token_active(db: Session, payload: dict[str, object]) -> None:
    """Kiểm tra token chưa bị thu hồi (/logout) và phiên 12h còn hiệu lực."""
    jti = payload.get("jti")
    if isinstance(jti, str) and jti:
        revoked = (
            db.query(RevokedToken.id)
            .filter(RevokedToken.jti == jti)
            .first()
        )
        if revoked is not None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={
                    "error_code": "TOKEN_REVOKED",
                    "message": "Phiên đăng nhập đã được đăng xuất.",
                },
            )

    sid = payload.get("sid")
    if isinstance(sid, str) and sid:
        session = (
            db.query(AuthSession)
            .filter(AuthSession.session_id == sid)
            .first()
        )
        now_naive = _to_naive_utc(utc_now())
        if (
            session is None
            or session.revoked_at is not None
            or _to_naive_utc(session.expires_at) <= now_naive
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={
                    "error_code": "SESSION_REVOKED",
                    "message": (
                        "Phiên đăng nhập đã hết hạn (12h) hoặc đã đăng xuất."
                    ),
                },
            )


def _set_auth_cookies(
    response: Response,
    access_token: str,
    refresh_token: str,
    csrf_token: str,
    *,
    access_max_age: int,
    refresh_max_age: int,
    secure: bool,
) -> None:
    # Lưu token trong Cookie HttpOnly; SameSite; Secure + Double-Submit CSRF
    response.set_cookie(
        key=ACCESS_COOKIE_NAME,
        value=access_token,
        max_age=access_max_age,
        httponly=True,
        secure=secure,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
    )
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=refresh_token,
        max_age=refresh_max_age,
        httponly=True,
        secure=secure,
        samesite=settings.COOKIE_SAMESITE,
        path=f"{settings.API_V1_STR}/auth",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        max_age=refresh_max_age,
        httponly=False,
        secure=secure,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
    )


def _clear_auth_cookies(response: Response, *, secure: bool) -> None:
    response.delete_cookie(
        key=ACCESS_COOKIE_NAME,
        httponly=True,
        secure=secure,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
    )
    response.delete_cookie(
        key=REFRESH_COOKIE_NAME,
        httponly=True,
        secure=secure,
        samesite=settings.COOKIE_SAMESITE,
        path=f"{settings.API_V1_STR}/auth",
    )
    response.delete_cookie(
        key=CSRF_COOKIE_NAME,
        httponly=False,
        secure=secure,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
    )


def _issue_token_response(
    user: User,
    response: Response,
    request: Request | None = None,
    *,
    session: AuthSession,
) -> TokenResponse:
    now_naive = _to_naive_utc(utc_now())
    raw_remaining = (
        _to_naive_utc(session.expires_at) - now_naive
    ).total_seconds()
    max_session_sec = settings.PARENT_SESSION_EXPIRE_HOURS * 3600
    remaining_sec = max(1, min(max_session_sec, math.ceil(raw_remaining)))
    access_ttl_sec = min(
        settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60, remaining_sec
    )
    claims = {
        "email": user.email,
        "role": user.role,
        "sid": session.session_id,
    }
    access_token = create_access_token(
        user.id,
        extra_claims=claims,
        expires_delta=timedelta(seconds=access_ttl_sec),
    )
    refresh_token = create_refresh_token(
        user.id,
        extra_claims=claims,
        expires_delta=timedelta(seconds=remaining_sec),
    )
    csrf_token = secrets.token_urlsafe(32)
    _set_auth_cookies(
        response,
        access_token,
        refresh_token,
        csrf_token,
        access_max_age=access_ttl_sec,
        refresh_max_age=remaining_sec,
        secure=resolve_cookie_secure(request),
    )
    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=access_ttl_sec,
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


def _resolve_user_from_payload(
    db: Session, payload: dict[str, object]
) -> User:
    role = payload.get("role")
    if role is not None and role not in VALID_USER_ROLES:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_TOKEN",
                "message": "Token không hợp lệ cho tài khoản người dùng.",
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

    ensure_token_active(db, payload)
    user = db.query(User).filter(User.id == user_id).first()
    if user is None or user.role not in VALID_USER_ROLES:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_TOKEN",
                "message": "Tài khoản không tồn tại hoặc không hợp lệ.",
            },
        )
    if role is not None and role != user.role:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_TOKEN",
                "message": "Quyền trong token không khớp tài khoản.",
            },
        )
    return user


def _resolve_parent_from_payload(
    db: Session, payload: dict[str, object]
) -> User:
    user = _resolve_user_from_payload(db, payload)
    if user.role not in (USER_ROLE_PARENT, USER_ROLE_ADMIN):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error_code": "INSUFFICIENT_ROLE",
                "message": (
                    "Tài khoản chế độ xem của trẻ không có quyền quản lý."
                ),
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
    ensure_token_active(db, payload)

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


def get_current_user(
    db: Annotated[Session, Depends(get_db)],
    credentials: Annotated[
        HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)
    ] = None,
    access_cookie: Annotated[
        str | None, Cookie(alias=ACCESS_COOKIE_NAME)
    ] = None,
) -> User:
    """Lấy thông tin người dùng hiện tại (parent, child-view hoặc admin)."""
    token = _extract_raw_access_token(credentials, access_cookie)
    payload = _decode_access_payload(token)
    return _resolve_user_from_payload(db, payload)


def get_current_parent(
    db: Annotated[Session, Depends(get_db)],
    credentials: Annotated[
        HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)
    ] = None,
    access_cookie: Annotated[
        str | None, Cookie(alias=ACCESS_COOKIE_NAME)
    ] = None,
) -> User:
    """Lấy thông tin phụ huynh/admin hiện tại từ Bearer header hoặc Cookie."""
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
    """Xác thực chủ thể hiện tại (người dùng hoặc thiết bị đã ghép đôi)."""
    token = _extract_raw_access_token(credentials, access_cookie)
    payload = _decode_access_payload(token)
    if payload.get("role") == "device":
        device = resolve_device_from_payload(
            db, payload, device_fingerprint_header=x_device_fingerprint
        )
        return None, device
    user = _resolve_user_from_payload(db, payload)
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
@limiter.limit(settings.AUTH_REGISTER_RATE_LIMIT)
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
@limiter.limit(settings.AUTH_IP_RATE_LIMIT)
def login_parent(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
) -> TokenResponse:
    """Xác thực phụ huynh, tạo phiên 12h, gắn Cookie & Rate Limit email/IP."""
    client_ip = extract_client_ip(request)
    locked, retry_after, lock_scope = login_rate_limiter.check_lock(
        payload.email, ip_address=client_ip
    )
    if locked:
        error_code = (
            "IP_RATE_LIMITED" if lock_scope == "ip" else "ACCOUNT_LOCKED"
        )
        msg = (
            "Địa chỉ IP tạm bị khóa 15 phút do đăng nhập sai quá nhiều lần."
            if lock_scope == "ip"
            else "Tài khoản tạm bị khóa 15 phút do đăng nhập sai quá 5 lần."
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(retry_after)},
            detail={
                "error_code": error_code,
                "message": msg,
                "retry_after_seconds": retry_after,
            },
        )

    user = db.query(User).filter(User.email == payload.email).first()
    if user is None:
        # Vẫn chạy băm giả lập để tránh lộ thông tin tài khoản qua thời gian
        verify_password(payload.password, _DUMMY_ARGON2_HASH)
        login_rate_limiter.record_failure(payload.email, ip_address=client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_CREDENTIALS",
                "message": "Email hoặc mật khẩu không chính xác.",
            },
        )

    if not verify_password(payload.password, user.password_hash):
        login_rate_limiter.record_failure(payload.email, ip_address=client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_CREDENTIALS",
                "message": "Email hoặc mật khẩu không chính xác.",
            },
        )

    if user.totp_enabled:
        raw_code = (payload.totp_code or "").strip()
        if not raw_code:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={
                    "error_code": "TOTP_REQUIRED",
                    "message": (
                        "Tài khoản đã bật xác thực 2 bước. "
                        "Vui lòng nhập mã TOTP 6 chữ số."
                    ),
                },
            )
        secret = decrypt_totp_secret(user.totp_secret_encrypted)
        matched_step = (
            verify_totp_code(secret, raw_code) if secret else None
        )
        with _totp_replay_lock:
            last_step = _last_login_totp_step.get(user.id)
            replayed = (
                matched_step is not None
                and last_step is not None
                and matched_step <= last_step
            )
            if matched_step is not None and not replayed:
                _last_login_totp_step[user.id] = matched_step
        if matched_step is None or replayed:
            login_rate_limiter.record_failure(
                payload.email, ip_address=client_ip
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={
                    "error_code": "INVALID_TOTP_CODE",
                    "message": (
                        "Mã TOTP không hợp lệ hoặc đã được sử dụng."
                    ),
                },
            )

    login_rate_limiter.reset_account(payload.email, ip_address=client_ip)
    session = _create_parent_session(db, user.id)
    record_audit_log(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="LOGIN_SUCCESS",
        ip_address=client_ip,
    )
    db.commit()
    return _issue_token_response(user, response, request, session=session)


@router.post("/refresh", response_model=TokenResponse)
@limiter.limit(settings.AUTH_REFRESH_RATE_LIMIT)
def refresh_tokens(
    request: Request,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    refresh_token: Annotated[
        str | None, Cookie(alias=REFRESH_COOKIE_NAME)
    ] = None,
) -> TokenResponse:
    """Làm mới Access/Refresh Token trong hạn phiên 12h từ Cookie HttpOnly."""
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

    ensure_token_active(db, payload)
    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_TOKEN",
                "message": "Tài khoản không tồn tại.",
            },
        )

    sid = payload.get("sid")
    session: AuthSession | None = None
    if isinstance(sid, str) and sid:
        session = (
            db.query(AuthSession)
            .filter(AuthSession.session_id == sid)
            .first()
        )
    if session is None:
        session = _create_parent_session(db, user.id)

    old_jti = payload.get("jti")
    old_exp = payload.get("exp")
    exp_dt = (
        datetime.fromtimestamp(int(old_exp), tz=UTC)
        if isinstance(old_exp, (int, float))
        else None
    )
    _revoke_jti(
        db,
        old_jti if isinstance(old_jti, str) else None,
        exp_dt,
    )
    db.commit()
    return _issue_token_response(user, response, request, session=session)


@router.post("/logout")
async def logout_parent(
    request: Request,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    credentials: Annotated[
        HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)
    ] = None,
    access_cookie: Annotated[
        str | None, Cookie(alias=ACCESS_COOKIE_NAME)
    ] = None,
    refresh_cookie: Annotated[
        str | None, Cookie(alias=REFRESH_COOKIE_NAME)
    ] = None,
) -> dict[str, str]:
    """Hủy phiên đăng nhập phía máy chủ và xóa cookie xác thực."""
    tokens: list[str] = []
    if credentials is not None and credentials.credentials:
        tokens.append(credentials.credentials)
    if access_cookie:
        tokens.append(access_cookie)
    if refresh_cookie:
        tokens.append(refresh_cookie)

    now_naive = _to_naive_utc(utc_now())
    actor_id: int | None = None
    actor_email: str = ""
    revoked_sids: set[str] = set()
    seen_jtis: set[str] = set()

    for tok in tokens:
        try:
            claims = decode_token_allow_expired(tok)
        except TokenError:
            continue
        jti = claims.get("jti")
        if isinstance(jti, str) and jti and jti not in seen_jtis:
            seen_jtis.add(jti)
            raw_exp = claims.get("exp")
            exp_dt = (
                datetime.fromtimestamp(int(raw_exp), tz=UTC)
                if isinstance(raw_exp, (int, float))
                else None
            )
            _revoke_jti(db, jti, exp_dt)
        sid = claims.get("sid")
        if isinstance(sid, str) and sid and sid not in revoked_sids:
            revoked_sids.add(sid)
            db.query(AuthSession).filter(
                AuthSession.session_id == sid,
                AuthSession.revoked_at.is_(None),
            ).update({"revoked_at": now_naive}, synchronize_session=False)
        if actor_id is None:
            try:
                actor_id = int(str(claims["sub"]))
                actor_email = str(claims.get("email") or "")
            except (TypeError, ValueError):
                pass

    if actor_id is not None and actor_email:
        record_audit_log(
            db,
            actor_id=actor_id,
            actor_email=actor_email,
            action="LOGOUT_PARENT",
            ip_address=extract_client_ip(request),
        )
    db.commit()
    _clear_auth_cookies(response, secure=resolve_cookie_secure(request))
    if revoked_sids or seen_jtis:
        from server.app.api.v1.ws import manager

        await manager.close_revoked_dashboards(
            sids=revoked_sids, jtis=seen_jtis
        )
    return {"message": "Đăng xuất thành công."}


@router.get("/me", response_model=UserResponse)
def get_me(
    current_user: Annotated[User, Depends(get_current_user)],
) -> UserResponse:
    """Trả về hồ sơ tài khoản đang đăng nhập (parent/child-view/admin)."""
    return UserResponse.model_validate(current_user)


def _check_totp_lock_or_429(email: str, client_ip: str) -> str:
    bucket_key = f"totp:{email}"
    locked, retry_after, _scope = login_rate_limiter.check_lock(
        bucket_key, ip_address=client_ip
    )
    if locked:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={"Retry-After": str(retry_after)},
            detail={
                "error_code": "TOTP_RATE_LIMITED",
                "message": (
                    "Thử sai mã TOTP quá nhiều lần. "
                    "Vui lòng đợi 15 phút."
                ),
                "retry_after_seconds": retry_after,
            },
        )
    return bucket_key


@router.post("/totp/setup", response_model=TotpSetupResponse)
@limiter.limit(settings.AUTH_TOTP_RATE_LIMIT)
def setup_parent_totp(
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> TotpSetupResponse:
    """Khởi tạo khóa bí mật TOTP mới (lưu mã hóa AES-256-GCM tạm thời)."""
    secret = generate_totp_secret()
    current_user.totp_pending_secret_encrypted = encrypt_totp_secret(secret)
    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="TOTP_SETUP_INITIATED",
        ip_address=extract_client_ip(request),
    )
    db.commit()
    uri = build_otpauth_uri(secret, current_user.email, issuer=TOTP_ISSUER)
    return TotpSetupResponse(
        secret=secret,
        otpauth_uri=uri,
        issuer=TOTP_ISSUER,
        account_email=current_user.email,
        totp_enabled=bool(current_user.totp_enabled),
    )


@router.post("/totp/enable", response_model=TotpStatusResponse)
@limiter.limit(settings.AUTH_TOTP_RATE_LIMIT)
def enable_parent_totp(
    payload: TotpCodeRequest,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> TotpStatusResponse:
    """Xác nhận mã TOTP từ ứng dụng xác thực và kích hoạt 2FA."""
    client_ip = extract_client_ip(request)
    bucket_key = _check_totp_lock_or_429(current_user.email, client_ip)
    pending = decrypt_totp_secret(current_user.totp_pending_secret_encrypted)
    if not pending:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error_code": "TOTP_NOT_INITIALIZED",
                "message": "Vui lòng bấm Khởi tạo TOTP trước khi kích hoạt.",
            },
        )
    if verify_totp_code(pending, payload.totp_code) is None:
        login_rate_limiter.record_failure(bucket_key, ip_address=client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_TOTP_CODE",
                "message": "Mã TOTP 6 chữ số không chính xác.",
            },
        )
    current_user.totp_secret_encrypted = encrypt_totp_secret(pending)
    current_user.totp_pending_secret_encrypted = None
    current_user.totp_enabled = True
    login_rate_limiter.reset_account(bucket_key, ip_address=client_ip)
    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="TOTP_ENABLED",
        ip_address=client_ip,
    )
    db.commit()
    return TotpStatusResponse(
        totp_enabled=True,
        message="Đã bật xác thực 2 bước (TOTP) cho tài khoản phụ huynh.",
    )


@router.post("/totp/verify", response_model=TotpVerifyResponse)
@limiter.limit(settings.AUTH_TOTP_RATE_LIMIT)
def verify_parent_totp(
    payload: TotpCodeRequest,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
) -> TotpVerifyResponse:
    """Xác minh mã TOTP 6 chữ số cho các thao tác nhạy cảm của phụ huynh."""
    client_ip = extract_client_ip(request)
    bucket_key = _check_totp_lock_or_429(current_user.email, client_ip)
    if not current_user.totp_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error_code": "TOTP_NOT_ENABLED",
                "message": "Tài khoản chưa bật xác thực 2 bước TOTP.",
            },
        )
    secret = decrypt_totp_secret(current_user.totp_secret_encrypted)
    if not secret or verify_totp_code(secret, payload.totp_code) is None:
        login_rate_limiter.record_failure(bucket_key, ip_address=client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_TOTP_CODE",
                "message": "Mã TOTP không hợp lệ.",
            },
        )
    login_rate_limiter.reset_account(bucket_key, ip_address=client_ip)
    return TotpVerifyResponse(
        valid=True,
        message="Xác thực TOTP thành công.",
    )


@router.post("/totp/disable", response_model=TotpStatusResponse)
@limiter.limit(settings.AUTH_TOTP_RATE_LIMIT)
def disable_parent_totp(
    payload: TotpDisableRequest,
    request: Request,
    current_user: Annotated[User, Depends(get_current_parent)],
    db: Annotated[Session, Depends(get_db)],
) -> TotpStatusResponse:
    """Tắt TOTP (yêu cầu nhập đúng mật khẩu và mã TOTP hiện tại)."""
    client_ip = extract_client_ip(request)
    bucket_key = _check_totp_lock_or_429(current_user.email, client_ip)
    if not verify_password(payload.password, current_user.password_hash):
        login_rate_limiter.record_failure(bucket_key, ip_address=client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_CREDENTIALS",
                "message": "Mật khẩu hiện tại không chính xác.",
            },
        )
    secret = decrypt_totp_secret(current_user.totp_secret_encrypted)
    if not current_user.totp_enabled or not secret or (
        verify_totp_code(secret, payload.totp_code) is None
    ):
        login_rate_limiter.record_failure(bucket_key, ip_address=client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_TOTP_CODE",
                "message": "Mã TOTP không hợp lệ.",
            },
        )
    current_user.totp_enabled = False
    current_user.totp_secret_encrypted = None
    current_user.totp_pending_secret_encrypted = None
    with _totp_replay_lock:
        _last_login_totp_step.pop(current_user.id, None)
    login_rate_limiter.reset_account(bucket_key, ip_address=client_ip)
    record_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="TOTP_DISABLED",
        ip_address=client_ip,
    )
    db.commit()
    return TotpStatusResponse(
        totp_enabled=False,
        message="Đã tắt xác thực 2 bước (TOTP).",
    )
