"""
RFC 6238 TOTP helper (zero extra dependencies) with AES-256-GCM at-rest
encryption for parent 2FA secrets.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import secrets
import struct
import time
from urllib.parse import quote

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from server.app.core.config import settings

TOTP_PERIOD_SECONDS = 30
TOTP_DIGITS = 6
TOTP_ISSUER = "OpenGuard Kids"
_NONCE_BYTES = 12


def _derive_totp_storage_key(master_secret: str | None = None) -> bytes:
    raw = settings.SECRET_KEY if master_secret is None else master_secret
    return hashlib.sha256(f"ogk-totp-v1:{raw}".encode()).digest()


def generate_totp_secret(num_bytes: int = 20) -> str:
    """Sinh khóa bí mật Base32 chuẩn RFC 6238 (không padding '=')."""
    return (
        base64.b32encode(secrets.token_bytes(num_bytes))
        .decode("ascii")
        .rstrip("=")
    )


def _decode_base32_secret(secret: str) -> bytes:
    cleaned = secret.strip().replace(" ", "").upper()
    if not cleaned:
        raise ValueError("TOTP secret must not be empty.")
    pad_len = (-len(cleaned)) % 8
    try:
        return base64.b32decode(cleaned + ("=" * pad_len), casefold=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid Base32 TOTP secret.") from exc


def compute_totp_code(
    secret: str,
    for_time: float | None = None,
    *,
    period: int = TOTP_PERIOD_SECONDS,
    digits: int = TOTP_DIGITS,
) -> str:
    """Tính mã TOTP 6 chữ số theo RFC 6238 (HMAC-SHA1)."""
    if period <= 0:
        raise ValueError("period must be positive.")
    key = _decode_base32_secret(secret)
    ts = time.time() if for_time is None else float(for_time)
    counter = int(ts // period)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


def verify_totp_code(
    secret: str,
    code: str,
    *,
    for_time: float | None = None,
    window: int = 1,
    period: int = TOTP_PERIOD_SECONDS,
    digits: int = TOTP_DIGITS,
) -> int | None:
    """Trả về step counter khớp theo thời gian hằng, hoặc None nếu sai."""
    if not code or not isinstance(code, str):
        return None
    cleaned = code.strip().replace(" ", "")
    if len(cleaned) != digits or not cleaned.isdigit():
        return None
    ts = time.time() if for_time is None else float(for_time)
    base_step = int(ts // period)
    matched_step: int | None = None
    for delta in range(-window, window + 1):
        step = base_step + delta
        if step < 0:
            continue
        candidate = compute_totp_code(
            secret,
            for_time=step * period,
            period=period,
            digits=digits,
        )
        if hmac.compare_digest(candidate, cleaned):
            matched_step = step
    return matched_step


def build_otpauth_uri(
    secret: str,
    account_email: str,
    issuer: str = TOTP_ISSUER,
) -> str:
    """Tạo URI otpauth:// tương thích Google/Microsoft Authenticator."""
    label = f"{quote(issuer)}:{quote(account_email.strip().lower())}"
    params = (
        f"secret={quote(secret.strip().upper())}"
        f"&issuer={quote(issuer)}"
        f"&digits={TOTP_DIGITS}"
        f"&period={TOTP_PERIOD_SECONDS}"
    )
    return f"otpauth://totp/{label}?{params}"


def encrypt_totp_secret(
    secret: str, *, master_secret: str | None = None
) -> str:
    """Mã hóa khóa TOTP bằng AES-256-GCM trước khi lưu SQLite."""
    key = _derive_totp_storage_key(master_secret)
    nonce = os.urandom(_NONCE_BYTES)
    cipher = AESGCM(key).encrypt(nonce, secret.encode("utf-8"), b"ogk-totp")
    return "aesgcm:" + base64.b64encode(nonce + cipher).decode("ascii")


def decrypt_totp_secret(
    stored: str | None, *, master_secret: str | None = None
) -> str | None:
    """Giải mã khóa TOTP đã lưu AES-256-GCM trong SQLite."""
    if not stored:
        return None
    if not stored.startswith("aesgcm:"):
        return None
    raw = base64.b64decode(stored[7:].encode("ascii"), validate=True)
    if len(raw) <= _NONCE_BYTES:
        raise ValueError("Corrupted encrypted TOTP secret.")
    nonce, cipher = raw[:_NONCE_BYTES], raw[_NONCE_BYTES:]
    key = _derive_totp_storage_key(master_secret)
    try:
        plain = AESGCM(key).decrypt(nonce, cipher, b"ogk-totp")
    except InvalidTag as exc:
        raise ValueError("TOTP secret decryption failed.") from exc
    return plain.decode("utf-8")
