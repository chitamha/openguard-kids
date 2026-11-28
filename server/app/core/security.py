"""
Các tiện ích bảo mật cho máy chủ OpenGuard Kids (F5):
- Băm và xác thực mật khẩu bằng thuật toán Argon2id
- Ký và giải mã JWT Access Token (15 phút) và Refresh Token (7 ngày)
"""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from argon2 import PasswordHasher, Type
from argon2.exceptions import (
    InvalidHashError,
    VerificationError,
    VerifyMismatchError,
)
from jose import ExpiredSignatureError, JWTError, jwt

from server.app.core.config import settings

# Ép buộc dùng biến thể Argon2id nhằm chống tấn công brute-force GPU/ASIC
_password_hasher = PasswordHasher(type=Type.ID)


class TokenError(Exception):
    """Ngoại lệ cơ sở cho các lỗi xác thực JWT."""


class TokenExpiredError(TokenError):
    """Ngoại lệ khi JWT token đã quá thời hạn sử dụng."""


class InvalidTokenError(TokenError):
    """Ngoại lệ khi JWT token sai định dạng, chữ ký hoặc sai loại."""


def hash_password(password: str) -> str:
    """Băm mật khẩu dạng văn bản thuần bằng Argon2id."""
    if not password:
        raise ValueError("Password must not be empty.")
    return _password_hasher.hash(password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Đối chiếu mật khẩu thuần với chuỗi băm Argon2id."""
    if not plain_password or not password_hash:
        return False
    try:
        return _password_hasher.verify(password_hash, plain_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def _create_token(
    subject: str | int,
    token_type: str,
    expires_delta: timedelta,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    now = datetime.now(UTC)
    payload: dict[str, Any] = dict(extra_claims) if extra_claims else {}
    # Gắn jti duy nhất và loại token để tránh dùng nhầm refresh làm access
    payload.update(
        {
            "sub": str(subject),
            "type": token_type,
            "iat": int(now.timestamp()),
            "exp": now + expires_delta,
            "jti": uuid.uuid4().hex,
        }
    )
    encoded: str = jwt.encode(
        payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM
    )
    return encoded


def create_access_token(
    subject: str | int,
    extra_claims: dict[str, Any] | None = None,
    expires_delta: timedelta | None = None,
) -> str:
    """Ký JWT Access Token ngắn hạn (mặc định 15 phút)."""
    delta = (
        expires_delta
        if expires_delta is not None
        else timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    return _create_token(subject, "access", delta, extra_claims)


def create_refresh_token(
    subject: str | int,
    extra_claims: dict[str, Any] | None = None,
    expires_delta: timedelta | None = None,
) -> str:
    """Ký JWT Refresh Token dài hạn (mặc định 7 ngày)."""
    delta = (
        expires_delta
        if expires_delta is not None
        else timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    )
    return _create_token(subject, "refresh", delta, extra_claims)


def decode_token(
    token: str, expected_type: str | None = None
) -> dict[str, Any]:
    """Giải mã và kiểm tra chữ ký, thời hạn cùng loại của JWT token."""
    try:
        payload: dict[str, Any] = jwt.decode(
            token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM]
        )
    except ExpiredSignatureError as exc:
        raise TokenExpiredError("Token has expired.") from exc
    except JWTError as exc:
        raise InvalidTokenError("Invalid token.") from exc

    if not payload.get("sub"):
        raise InvalidTokenError("Token subject is missing.")

    if expected_type is not None and payload.get("type") != expected_type:
        raise InvalidTokenError("Unexpected token type.")

    return payload
