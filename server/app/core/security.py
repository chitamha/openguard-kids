"""
Các tiện ích bảo mật cho máy chủ OpenGuard Kids (F5):
- Băm và xác thực mật khẩu bằng thuật toán Argon2id
- Ký và giải mã JWT Access Token (15 phút) và Refresh Token (7 ngày)
- Ký và xác minh toàn vẹn dữ liệu bằng HMAC-SHA256 (chống sửa đổi chính sách)
- Trích xuất địa chỉ IP thực của client sau Reverse Proxy (X-Forwarded-For)
"""

import hashlib
import hmac
import ipaddress
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from argon2 import PasswordHasher, Type
from argon2.exceptions import (
    InvalidHashError,
    VerificationError,
    VerifyMismatchError,
)
from jose import ExpiredSignatureError, JWTError, jwt
from starlette.requests import HTTPConnection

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
    token: str,
    expected_type: str | None = None,
    *,
    verify_exp: bool = True,
) -> dict[str, Any]:
    """Giải mã và kiểm tra chữ ký, thời hạn cùng loại của JWT token."""
    try:
        payload: dict[str, Any] = jwt.decode(
            token,
            settings.SECRET_KEY,
            algorithms=[settings.ALGORITHM],
            options={"verify_exp": verify_exp},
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


def decode_token_allow_expired(
    token: str, expected_type: str | None = None
) -> dict[str, Any]:
    """Giải mã JWT đã ký ngay cả khi hết hạn để phục vụ hủy phiên logout."""
    return decode_token(token, expected_type=expected_type, verify_exp=False)


def _canonicalize_hmac_message(payload: dict[str, Any] | str | bytes) -> bytes:
    """Chuẩn hóa thông điệp đầu vào thành byte ổn định để ký HMAC-SHA256."""
    if isinstance(payload, bytes):
        return payload
    if isinstance(payload, str):
        return payload.encode("utf-8")
    clean_payload = {
        key: value
        for key, value in payload.items()
        if key != "hmac_signature"
    }
    serialized = json.dumps(
        clean_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return serialized.encode("utf-8")


def sign_hmac_sha256(
    payload: dict[str, Any] | str | bytes,
    secret_key: str | None = None,
) -> str:
    """Ký chữ ký toàn vẹn HMAC-SHA256 (64 ký tự hex thường)."""
    key = settings.SECRET_KEY if secret_key is None else secret_key
    if not key:
        raise ValueError("HMAC secret key must not be empty.")
    message = _canonicalize_hmac_message(payload)
    return hmac.new(
        key.encode("utf-8"), message, hashlib.sha256
    ).hexdigest()


def verify_hmac_sha256(
    payload: dict[str, Any] | str | bytes,
    signature: str,
    secret_key: str | None = None,
) -> bool:
    """Xác minh chữ ký HMAC-SHA256 theo thời gian hằng để chống dò kênh bên."""
    if not signature or not isinstance(signature, str):
        return False
    expected = sign_hmac_sha256(payload, secret_key=secret_key)
    return hmac.compare_digest(expected, signature.strip().lower())


def derive_child_hmac_secret(
    child_id: int,
    secret_key: str | None = None,
) -> str:
    """Dẫn xuất khóa HMAC-SHA256 riêng cho hồ sơ trẻ (không lộ SECRET_KEY)."""
    base_key = settings.SECRET_KEY if secret_key is None else secret_key
    if not base_key:
        raise ValueError("HMAC master secret key must not be empty.")
    context = f"ogk-policy-hmac-v1:child:{child_id}".encode("utf-8")
    return hmac.new(
        base_key.encode("utf-8"), context, hashlib.sha256
    ).hexdigest()


_HEX_CHARS = frozenset("0123456789abcdef")


def normalize_sha256_hex(
    value: str, *, reject_all_zero: bool = False
) -> str:
    """Chuẩn hóa và kiểm định chuỗi băm SHA-256 (64 ký tự hex thường)."""
    cleaned = value.strip().lower()
    if len(cleaned) != 64 or any(ch not in _HEX_CHARS for ch in cleaned):
        raise ValueError("Invalid SHA-256 hex digest.")
    if reject_all_zero and cleaned == "0" * 64:
        raise ValueError("All-zero SHA-256 digest is not allowed.")
    return cleaned


def _parse_ip_candidate(raw: str) -> str | None:
    """Chuẩn hóa ứng viên IP từ header proxy (hỗ trợ IPv4/IPv6 kèm port)."""
    candidate = raw.strip().strip('"').strip("'")
    if not candidate:
        return None
    if candidate.startswith("[") and "]" in candidate:
        candidate = candidate[1:candidate.index("]")]
    elif candidate.count(":") == 1 and "." in candidate:
        candidate = candidate.split(":", 1)[0]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


_INTERNAL_PROXY_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
)


def _is_internal_proxy_ip(ip_str: str) -> bool:
    addr = ipaddress.ip_address(ip_str)
    return any(addr in net for net in _INTERNAL_PROXY_NETS)


def _is_trusted_proxy_peer(request: HTTPConnection) -> bool:
    """Chỉ tin cậy header Proxy từ mạng nội bộ tin cậy hoặc TestClient."""
    client = getattr(request, "client", None)
    if not settings.TRUST_PROXY_HEADERS or client is None:
        return False
    raw_host = (getattr(client, "host", None) or "").strip()
    if raw_host == "testclient":
        return True
    peer_ip = _parse_ip_candidate(raw_host)
    return peer_ip is not None and _is_internal_proxy_ip(peer_ip)


def extract_client_ip(request: HTTPConnection) -> str:
    """Lấy IP thực sau Reverse Proxy (ưu tiên X-Real-IP, chống giả mạo XFF)."""
    if _is_trusted_proxy_peer(request):
        real_ip = request.headers.get("x-real-ip", "")
        if real_ip:
            parsed_real = _parse_ip_candidate(real_ip)
            if parsed_real is not None:
                return parsed_real

        forwarded_for = request.headers.get("x-forwarded-for", "")
        if forwarded_for:
            valid_ips: list[str] = []
            for part in forwarded_for.split(","):
                parsed_xff = _parse_ip_candidate(part)
                if parsed_xff is not None:
                    valid_ips.append(parsed_xff)
            for candidate in reversed(valid_ips):
                if not _is_internal_proxy_ip(candidate):
                    return candidate
            if valid_ips:
                return valid_ips[-1]

    if request.client is not None and request.client.host:
        parsed = _parse_ip_candidate(request.client.host)
        if parsed is not None:
            return parsed

    return "127.0.0.1"


def is_https_request(request: HTTPConnection | None) -> bool:
    """Xác định request hiện tại có đi qua HTTPS (trực tiếp hoặc Proxy)."""
    if request is None:
        return False
    if _is_trusted_proxy_peer(request):
        forwarded_proto = (
            request.headers.get("x-forwarded-proto", "")
            .split(",")[0]
            .strip()
            .lower()
        )
        if forwarded_proto:
            return forwarded_proto == "https"
    return request.url.scheme.lower() == "https"


def resolve_cookie_secure(request: HTTPConnection | None = None) -> bool:
    """Quyết định cờ Secure của Cookie theo cấu hình hoặc giao thức."""
    if isinstance(settings.COOKIE_SECURE, bool):
        return settings.COOKIE_SECURE
    return is_https_request(request)


def _normalize_scheme_host(raw_url: str) -> tuple[str, str] | None:
    cleaned = raw_url.strip()
    if not cleaned or cleaned.lower() == "null":
        return None
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    if scheme not in {"http", "https"} or not netloc:
        return None
    if scheme == "http" and netloc.endswith(":80"):
        netloc = netloc[:-3]
    elif scheme == "https" and netloc.endswith(":443"):
        netloc = netloc[:-4]
    return scheme, netloc


def is_same_origin_request(request: HTTPConnection) -> bool:
    """Kiểm tra Origin/Referer khớp máy chủ hoặc CORS_ORIGINS (chống CSRF)."""
    raw_origin = request.headers.get("origin")
    candidate = raw_origin.strip() if raw_origin is not None else ""
    if raw_origin is None:
        candidate = request.headers.get("referer", "").strip()
        if not candidate:
            return True

    parsed_candidate = _normalize_scheme_host(candidate)
    if parsed_candidate is None:
        return False

    for allowed in settings.CORS_ORIGINS:
        if _normalize_scheme_host(allowed) == parsed_candidate:
            return True

    scheme = "https" if is_https_request(request) else "http"
    host = ""
    if _is_trusted_proxy_peer(request):
        host = (
            request.headers.get("x-forwarded-host", "")
            .split(",")[0]
            .strip()
        )
    if not host:
        host = request.headers.get("host", "").strip()
    if not host:
        host = request.url.netloc

    expected = _normalize_scheme_host(f"{scheme}://{host}")
    return expected is not None and parsed_candidate == expected
