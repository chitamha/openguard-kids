"""
OpenGuard Kids - Cấu hình Agent, OGK_SERVER_URL & bảo mật AES-GCM + DPAPI (F5).

Tuân thủ:
- Không hardcode localhost: hỗ trợ linh hoạt Cloud VPS (https://.../wss://)
  lẫn Local (http://127.0.0.1:8000/ws://) qua biến môi trường OGK_SERVER_URL.
- F5: Mã hóa token thiết bị và bí mật HMAC-SHA256 khi lưu xuống đĩa bằng
  AES-256-GCM với khóa ngẫu nhiên bọc bởi Windows DPAPI (CryptProtectData /
  CryptUnprotectData) hoặc biến môi trường OGK_MASTER_KEY.
- Hỗ trợ cấu hình offline_max_days (xử lý hết hạn chính sách theo fail_mode)
  và múi giờ chính sách cố định (chống Timezone Bypass).
"""

from __future__ import annotations

import base64
import binascii
import ctypes
import hashlib
import hmac
import json
import logging
import os
import struct
import threading
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from agent.storage.acl_manager import apply_directory_acl
from agent.storage.local_cache import default_data_dir

logger = logging.getLogger("OGK-Config")

ENV_SERVER_URL: str = "OGK_SERVER_URL"
ENV_FAIL_MODE: str = "OGK_FAIL_MODE"
ENV_OFFLINE_MAX_DAYS: str = "OGK_OFFLINE_MAX_DAYS"
ENV_POLICY_TZ_OFFSET: str = "OGK_POLICY_TZ_OFFSET"
ENV_MASTER_KEY: str = "OGK_MASTER_KEY"
ENV_SERVER_SPKI_PIN: str = "OGK_SERVER_SPKI_PIN"
ENV_TLS_SPKI_PINS: str = "OGK_TLS_SPKI_PINS"
ENV_CA_BUNDLE: str = "OGK_CA_BUNDLE"
ENV_TLS_PIN_MODE: str = "OGK_TLS_PIN_MODE"
ENV_VERIFY_TLS: str = "OGK_VERIFY_TLS"

DEFAULT_SERVER_URL: str = "http://127.0.0.1:8000"
DEFAULT_OFFLINE_MAX_DAYS: int = 7
DEFAULT_POLICY_TZ_OFFSET_HOURS: int = 7
DEFAULT_TLS_PIN_MODE: str = "ca_or_peer"
VALID_FAIL_MODES: tuple[str, ...] = ("fail_open", "fail_closed")
VALID_TLS_PIN_MODES: tuple[str, ...] = ("ca_or_peer", "strict_peer")
FAIL_MODE_RATIONALE: dict[str, str] = {
    "fail_open": (
        "Sau khi quá hạn offline_max_days, giữ nguyên chính sách đệm gần nhất "
        "và báo cảnh báo cho trẻ/phụ huynh để không làm gián đoạn việc học "
        "khi máy tính mất mạng dài ngày hoặc Server bảo trì."
    ),
    "fail_closed": (
        "Sau khi quá hạn offline_max_days (hoặc chưa có chính sách đệm), "
        "tự động khóa màn hình để ngăn trẻ cố tình ngắt mạng nhằm vô hiệu "
        "hóa cập nhật luật mới."
    ),
}

CRYPTPROTECT_UI_FORBIDDEN: int = 0x01
CRYPTPROTECT_LOCAL_MACHINE: int = 0x04
DPAPI_PREFIX: str = "dpapi:"
AESGCM_DPAPI_PREFIX: str = "aesgcm_dpapi:"
AESGCM_ENV_PREFIX: str = "aesgcm_env:"
_AES_KEY_BYTES: int = 32
_AES_NONCE_BYTES: int = 12
_AES_TAG_BYTES: int = 16
_MAX_WRAPPED_DEK_BYTES: int = 0xFFFF
RECOVERY_HASH_PREFIX: str = "pbkdf2_sha256$"
_RECOVERY_PBKDF2_ITERATIONS: int = 200_000
_RECOVERY_SALT_BYTES: int = 16
_MIN_RECOVERY_CODE_LENGTH: int = 8
_SECONDS_PER_DAY: float = 86_400.0
_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdef")
_TRUE_STRINGS: frozenset[str] = frozenset({"1", "true", "yes", "on"})
_FALSE_STRINGS: frozenset[str] = frozenset({"0", "false", "no", "off"})


class DATA_BLOB(ctypes.Structure):
    """Cấu trúc Win32 CRYPTOAPI_BLOB dùng cho CryptProtectData/Unprotect."""

    _fields_ = [
        ("cbData", ctypes.c_ulong),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


class _Win32DpapiLibs:
    """Bọc WinDLL(crypt32/kernel32, use_last_error=True) chuẩn Win64."""

    _use_ctypes_last_error: bool = True

    def __init__(self, crypt32: Any, kernel32: Any) -> None:
        self.crypt32 = crypt32
        self.kernel32 = kernel32


def _get_windll() -> Any:
    """Trả về cặp WinDLL(use_last_error=True) trên Windows hoặc None."""
    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        return None
    return _Win32DpapiLibs(
        crypt32=win_dll("crypt32", use_last_error=True),
        kernel32=win_dll("kernel32", use_last_error=True),
    )


def _configure_dpapi_prototypes(dll: Any) -> None:
    """Khai báo argtypes/restype chuẩn Win64 cho CryptProtectData."""
    crypt32 = dll.crypt32
    kernel32 = dll.kernel32
    blob_ptr = ctypes.POINTER(DATA_BLOB)
    if hasattr(crypt32.CryptProtectData, "argtypes"):
        crypt32.CryptProtectData.argtypes = [
            blob_ptr,
            ctypes.c_wchar_p,
            blob_ptr,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            blob_ptr,
        ]
        crypt32.CryptProtectData.restype = ctypes.c_int
    if hasattr(crypt32.CryptUnprotectData, "argtypes"):
        crypt32.CryptUnprotectData.argtypes = [
            blob_ptr,
            ctypes.POINTER(ctypes.c_wchar_p),
            blob_ptr,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            blob_ptr,
        ]
        crypt32.CryptUnprotectData.restype = ctypes.c_int
    if hasattr(kernel32.LocalFree, "argtypes"):
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p


def _bytes_to_blob(data: bytes) -> tuple[DATA_BLOB, Any]:
    """Đóng gói bytes thành DATA_BLOB kèm buffer giữ tham chiếu bộ nhớ."""
    size = len(data)
    buf = ctypes.create_string_buffer(data, max(1, size))
    blob = DATA_BLOB(
        cbData=size,
        pbData=ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)),
    )
    return blob, buf


def _clear_last_error(dll: Any) -> None:
    """Đặt lại mã lỗi Win32 của thread trước khi gọi API DPAPI."""
    if bool(getattr(dll, "_use_ctypes_last_error", False)):
        set_err = getattr(ctypes, "set_last_error", None)
        if callable(set_err):
            set_err(0)


def _format_dpapi_error(op_name: str, dll: Any) -> str:
    """Đính kèm mã lỗi Win32 LastError chính xác khi gọi DPAPI thất bại."""
    code = 0
    if bool(getattr(dll, "_use_ctypes_last_error", False)):
        get_ctypes_err = getattr(ctypes, "get_last_error", None)
        if callable(get_ctypes_err):
            code = int(get_ctypes_err())
    else:
        get_err = getattr(getattr(dll, "kernel32", None), "GetLastError", None)
        if callable(get_err):
            code = int(get_err())
    if code != 0:
        return f"Win32 {op_name} failed (winerror={code})."
    return f"Win32 {op_name} failed."


def dpapi_protect(
    plaintext: bytes,
    *,
    local_machine: bool = True,
    entropy: bytes | None = None,
    windll: Any | None = None,
) -> bytes:
    """Mã hóa dữ liệu nhạy cảm bằng Windows DPAPI (CryptProtectData)."""
    dll = _get_windll() if windll is None else windll
    if dll is None:
        raise OSError("ctypes.windll is not available on this platform.")
    _configure_dpapi_prototypes(dll)

    flags = CRYPTPROTECT_UI_FORBIDDEN
    if local_machine:
        flags |= CRYPTPROTECT_LOCAL_MACHINE

    in_blob, _buf = _bytes_to_blob(plaintext)
    if entropy is not None:
        ent_blob, _ent_buf = _bytes_to_blob(entropy)
        ent_ref: Any = ctypes.byref(ent_blob)
    else:
        ent_ref = None
    out_blob = DATA_BLOB()
    _clear_last_error(dll)
    ok = int(
        dll.crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            None,
            ent_ref,
            None,
            None,
            flags,
            ctypes.byref(out_blob),
        )
    )
    if ok == 0:
        raise OSError(_format_dpapi_error("CryptProtectData", dll))

    try:
        protected = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            dll.kernel32.LocalFree(out_blob.pbData)
    return protected


def dpapi_unprotect(
    ciphertext: bytes,
    *,
    entropy: bytes | None = None,
    windll: Any | None = None,
) -> bytes:
    """Giải mã dữ liệu đã bảo vệ bởi Windows DPAPI (CryptUnprotectData)."""
    dll = _get_windll() if windll is None else windll
    if dll is None:
        raise OSError("ctypes.windll is not available on this platform.")
    _configure_dpapi_prototypes(dll)

    in_blob, _buf = _bytes_to_blob(ciphertext)
    if entropy is not None:
        ent_blob, _ent_buf = _bytes_to_blob(entropy)
        ent_ref: Any = ctypes.byref(ent_blob)
    else:
        ent_ref = None
    out_blob = DATA_BLOB()
    _clear_last_error(dll)
    ok = int(
        dll.crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            ent_ref,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
    )
    if ok == 0:
        raise OSError(_format_dpapi_error("CryptUnprotectData", dll))

    try:
        plaintext = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            dll.kernel32.LocalFree(out_blob.pbData)
    return plaintext


def hash_uninstall_recovery_code(
    raw_code: str,
    *,
    iterations: int = _RECOVERY_PBKDF2_ITERATIONS,
) -> str:
    """Băm mã khôi phục gỡ cài đặt offline bằng PBKDF2-HMAC-SHA256."""
    cleaned = raw_code.strip()
    if len(cleaned) < _MIN_RECOVERY_CODE_LENGTH:
        raise ValueError(
            "Recovery code must be at least "
            f"{_MIN_RECOVERY_CODE_LENGTH} characters."
        )
    if iterations < 1:
        raise ValueError("PBKDF2 iterations must be >= 1.")
    salt = os.urandom(_RECOVERY_SALT_BYTES)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        cleaned.encode("utf-8"),
        salt,
        int(iterations),
    )
    salt_b64 = base64.b64encode(salt).decode("ascii")
    digest_b64 = base64.b64encode(digest).decode("ascii")
    return f"{RECOVERY_HASH_PREFIX}{int(iterations)}${salt_b64}${digest_b64}"


def verify_uninstall_recovery_code(
    raw_code: str,
    stored_hash: str | None,
) -> bool:
    """Kiểm tra constant-time mã khôi phục gỡ cài đặt offline."""
    cleaned = raw_code.strip()
    if not cleaned or not stored_hash:
        return False
    parts = stored_hash.strip().split("$")
    if len(parts) != 4 or f"{parts[0]}$" != RECOVERY_HASH_PREFIX:
        return False
    try:
        iterations = int(parts[1])
        salt = base64.b64decode(parts[2].encode("ascii"), validate=True)
        expected = base64.b64decode(parts[3].encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return False
    if iterations < 1 or not salt or not expected:
        return False
    actual = hashlib.pbkdf2_hmac(
        "sha256",
        cleaned.encode("utf-8"),
        salt,
        iterations,
    )
    return hmac.compare_digest(actual, expected)


def _b64decode_strict(raw_b64: str, label: str) -> bytes:
    """Giải mã Base64 nghiêm ngặt (từ chối ký tự rác ngoài bảng Base64)."""
    try:
        return base64.b64decode(raw_b64.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise ValueError(f"Invalid base64 encoding for {label}.") from exc


def _coerce_int_option(raw: Any, field_name: str) -> int:
    """Chuyển đổi cấu hình số nguyên từ JSON/ENV và từ chối kiểu bool."""
    if raw is True or raw is False:
        raise ValueError(f"{field_name} must not be a boolean.")
    return int(raw)


def _coerce_bool_option(raw: Any, field_name: str) -> bool:
    """Chuyển đổi cấu hình boolean từ JSON/ENV an toàn."""
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        cleaned = raw.strip().lower()
        if cleaned in _TRUE_STRINGS:
            return True
        if cleaned in _FALSE_STRINGS:
            return False
    raise ValueError(f"{field_name} must be a boolean.")


def normalize_spki_pin_value(raw: str) -> str:
    """Chuẩn hóa SPKI pin SHA-256 về dạng RFC 7469 'sha256/<base64>'."""
    cleaned = raw.strip()
    if cleaned.lower().startswith("sha256/"):
        b64_part = cleaned[7:].strip()
        try:
            decoded = base64.b64decode(b64_part, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError(f"Invalid base64 SPKI pin: {raw!r}") from exc
        if len(decoded) != _AES_KEY_BYTES:
            raise ValueError("SPKI SHA-256 pin must decode to 32 bytes.")
        return "sha256/" + base64.b64encode(decoded).decode("ascii")

    hex_part = (
        cleaned[7:].strip()
        if cleaned.lower().startswith("sha256:")
        else cleaned
    )
    hex_lower = hex_part.lower()
    if len(hex_lower) == 64 and all(ch in _HEX_CHARS for ch in hex_lower):
        digest = bytes.fromhex(hex_lower)
        return "sha256/" + base64.b64encode(digest).decode("ascii")
    raise ValueError(f"Unsupported SPKI SHA-256 pin format: {raw!r}")


def parse_spki_pins(raw: str | None) -> tuple[str, ...]:
    """Tách, chuẩn hóa và khử trùng chuỗi SPKI pin ngăn cách dấu phẩy."""
    if raw is None:
        return ()
    normalized = [
        normalize_spki_pin_value(part)
        for part in str(raw).split(",")
        if part.strip()
    ]
    return tuple(dict.fromkeys(normalized))


def _parse_master_key(raw: str) -> bytes:
    """Giải mã khóa AES-256 (32 byte) từ chuỗi hex 64 ký tự hoặc Base64."""
    cleaned = raw.strip()
    if len(cleaned) == 64:
        try:
            return bytes.fromhex(cleaned)
        except ValueError:
            pass
    try:
        decoded = base64.b64decode(cleaned.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise ValueError(
            "OGK_MASTER_KEY must be a valid 32-byte hex or base64 key."
        ) from exc
    if len(decoded) != _AES_KEY_BYTES:
        raise ValueError("OGK_MASTER_KEY must decode to exactly 32 bytes.")
    return decoded


def _parse_server_url(url: str) -> tuple[str, str]:
    """Chuẩn hóa URL Server và trích xuất hostname hợp lệ."""
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("OGK_SERVER_URL must not be empty.")

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(
            "OGK_SERVER_URL must be a valid http:// or https:// URL."
        )
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(
            "OGK_SERVER_URL must not contain embedded user credentials."
        )
    if parsed.query or parsed.fragment:
        raise ValueError(
            "OGK_SERVER_URL must not contain query or fragment parts."
        )

    host = parsed.hostname.lower()
    netloc_host = f"[{host}]" if ":" in host else host
    netloc = (
        f"{netloc_host}:{parsed.port}"
        if parsed.port is not None
        else netloc_host
    )
    path = parsed.path.rstrip("/")
    if path.lower().endswith("/api/v1"):
        path = path[:-7]

    normalized = f"{scheme}://{netloc}{path}"
    return normalized, host


def normalize_server_url(url: str) -> str:
    """Chuẩn hóa URL máy chủ (Cloud VPS hoặc Local) bỏ dấu '/' cuối."""
    normalized, _hostname = _parse_server_url(url)
    return normalized


def extract_server_hostname(server_url: str) -> str:
    """Lấy tên miền/IP của Cloud Server để miễn chặn trong DNS Proxy."""
    _normalized, hostname = _parse_server_url(server_url)
    return hostname


def build_ws_commands_url(server_url: str, device_id: str) -> str:
    """Chuyển đổi http/https sang ws/wss cho kênh lệnh WebSocket."""
    normalized = normalize_server_url(server_url)
    parsed = urllib.parse.urlsplit(normalized)
    ws_scheme = "wss" if parsed.scheme == "https" else "ws"
    base_path = parsed.path.rstrip("/")
    query = urllib.parse.urlencode(
        {"client_type": "agent", "device_id": device_id}
    )
    return f"{ws_scheme}://{parsed.netloc}{base_path}/ws/commands?{query}"


@dataclass
class AgentConfig:
    """Cấu hình vận hành và thông tin định danh/token của Windows Agent."""

    server_url: str = DEFAULT_SERVER_URL
    device_id: str | None = None
    access_token: str | None = None
    refresh_token: str | None = None
    hmac_secret: str | None = None
    fail_mode: str = "fail_open"
    offline_max_days: int = DEFAULT_OFFLINE_MAX_DAYS
    policy_timezone_offset_hours: int = DEFAULT_POLICY_TZ_OFFSET_HOURS
    server_spki_pin: str | None = None
    ca_bundle_path: str | None = None
    tls_pin_mode: str = DEFAULT_TLS_PIN_MODE
    verify_tls: bool = True
    uninstall_recovery_hash: str | None = None
    child_id: int | None = None

    def __post_init__(self) -> None:
        """Chuẩn hóa URL máy chủ, fail_mode, offline_max_days và TLS pin."""
        self.server_url = normalize_server_url(self.server_url)
        mode = self.fail_mode.strip().lower().replace("-", "_")
        if mode not in VALID_FAIL_MODES:
            raise ValueError(
                f"fail_mode must be one of {VALID_FAIL_MODES}."
            )
        self.fail_mode = mode

        max_days = _coerce_int_option(
            self.offline_max_days, "offline_max_days"
        )
        if max_days < 1:
            raise ValueError("offline_max_days must be >= 1.")
        self.offline_max_days = max_days

        tz_hours = _coerce_int_option(
            self.policy_timezone_offset_hours,
            "policy_timezone_offset_hours",
        )
        if not -12 <= tz_hours <= 14:
            raise ValueError(
                "policy_timezone_offset_hours must be between -12 and 14."
            )
        self.policy_timezone_offset_hours = tz_hours

        pins = parse_spki_pins(self.server_spki_pin)
        self.server_spki_pin = ",".join(pins) if pins else None

        if self.ca_bundle_path is not None:
            cleaned_ca = self.ca_bundle_path.strip()
            self.ca_bundle_path = cleaned_ca or None

        pin_mode = self.tls_pin_mode.strip().lower()
        if pin_mode not in VALID_TLS_PIN_MODES:
            raise ValueError(
                f"tls_pin_mode must be one of {VALID_TLS_PIN_MODES}."
            )
        self.tls_pin_mode = pin_mode
        self.verify_tls = _coerce_bool_option(self.verify_tls, "verify_tls")
        if self.uninstall_recovery_hash is not None:
            cleaned_rec = self.uninstall_recovery_hash.strip()
            self.uninstall_recovery_hash = cleaned_rec or None

    @property
    def policy_timezone(self) -> timezone:
        """Trả về múi giờ cố định áp dụng cho ScheduleMatrix (chống lách)."""
        return timezone(timedelta(hours=self.policy_timezone_offset_hours))

    @property
    def server_spki_pins(self) -> tuple[str, ...]:
        """Trả về tuple các pin SPKI SHA-256 đã chuẩn hóa."""
        return parse_spki_pins(self.server_spki_pin)

    @property
    def fail_mode_rationale(self) -> str:
        """Trả về lý giải bảo mật của chính sách hết hạn offline hiện hành."""
        return FAIL_MODE_RATIONALE[self.fail_mode]

    @property
    def has_tls_pinning_settings(self) -> bool:
        """True nếu config khai báo rõ CA/SPKI/mode hoặc tắt verify_tls."""
        return (
            not self.verify_tls
            or bool(self.server_spki_pin)
            or bool(self.ca_bundle_path)
            or self.tls_pin_mode != DEFAULT_TLS_PIN_MODE
        )

    def is_offline_policy_expired(
        self,
        last_online_utc: float | None,
        now_utc: float,
    ) -> bool:
        """Kiểm tra chính sách đệm đã quá offline_max_days hay chưa."""
        if last_online_utc is None:
            return False
        max_offline_sec = float(self.offline_max_days) * _SECONDS_PER_DAY
        return (float(now_utc) - float(last_online_utc)) > max_offline_sec

    def to_tls_env_overrides(self) -> dict[str, str]:
        """Xuất dict biến môi trường OGK_* tương thích tls_pinning.py."""
        env_map: dict[str, str] = {
            ENV_VERIFY_TLS: "true" if self.verify_tls else "false",
            ENV_TLS_PIN_MODE: self.tls_pin_mode,
        }
        if self.ca_bundle_path:
            env_map[ENV_CA_BUNDLE] = self.ca_bundle_path
        if self.server_spki_pin:
            env_map[ENV_TLS_SPKI_PINS] = self.server_spki_pin
        return env_map

    @property
    def api_base_url(self) -> str:
        """Trả về base URL REST API v1 của máy chủ điều phối."""
        return f"{self.server_url}/api/v1"

    @property
    def is_https(self) -> bool:
        """Trả về True nếu Agent đang kết nối qua HTTPS/WSS (Cloud VPS)."""
        return self.server_url.startswith("https://")

    def same_binding(self, other: AgentConfig) -> bool:
        return (
            self.server_url == other.server_url
            and self.device_id == other.device_id
            and self.child_id == other.child_id
        )

    @property
    def is_enrolled(self) -> bool:
        """Trả về True khi thiết bị đã ghép đôi và có access_token."""
        return bool(self.device_id and self.access_token)

    @property
    def server_hostname(self) -> str:
        """Trả về hostname của Server để đưa vào danh sách miễn chặn."""
        return extract_server_hostname(self.server_url)

    def ws_commands_url(self, default_device_id: str = "unpaired") -> str:
        """Sinh URL WebSocket (/ws/commands) tương ứng với server_url."""
        return build_ws_commands_url(
            self.server_url, self.device_id or default_device_id
        )


def _default_acl_applier_for(
    config_path: Path,
    *,
    os_name: str | None = None,
) -> Callable[[str | Path], Any] | None:
    """Mặc định khóa ACL NTFS khi lưu vào default_data_dir() trên Windows."""
    eff_os = os.name if os_name is None else os_name
    if eff_os == "nt" and config_path.parent.resolve() == (
        default_data_dir().resolve()
    ):
        return apply_directory_acl
    return None


class AgentConfigManager:
    """Nạp và lưu cấu hình Agent xuống JSON có mã hóa AES-GCM + DPAPI."""

    def __init__(
        self,
        config_path: str | Path | None = None,
        *,
        protect_fn: Callable[[bytes], bytes] | None = None,
        unprotect_fn: Callable[[bytes], bytes] | None = None,
        env: Mapping[str, str] | None = None,
        allow_legacy_plaintext: bool = False,
        acl_applier: Callable[[str | Path], Any] | None = None,
    ) -> None:
        """Khởi tạo trình quản lý cấu hình với file đích và hàm DPAPI."""
        self._config_path: Path = (
            default_data_dir() / "config.json"
            if config_path is None
            else Path(config_path)
        )
        self._protect_fn: Callable[[bytes], bytes] = (
            dpapi_protect if protect_fn is None else protect_fn
        )
        self._unprotect_fn: Callable[[bytes], bytes] = (
            dpapi_unprotect if unprotect_fn is None else unprotect_fn
        )
        self._env: Mapping[str, str] = os.environ if env is None else env
        self._allow_legacy_plaintext = bool(allow_legacy_plaintext)
        self._acl_applier = (
            _default_acl_applier_for(self._config_path)
            if acl_applier is None
            else acl_applier
        )
        self._lock = threading.RLock()

    @property
    def config_path(self) -> Path:
        """Trả về đường dẫn tệp config.json đang quản lý."""
        return self._config_path

    def _encrypt_secret(
        self,
        raw_value: str | None,
        *,
        field_name: str = "",
    ) -> str | None:
        """Mã hóa bí mật bằng AES-256-GCM (khóa bọc DPAPI hoặc ENV)."""
        if not raw_value:
            return None
        plaintext = raw_value.encode("utf-8")
        aad = field_name.encode("utf-8") if field_name else None
        nonce = os.urandom(_AES_NONCE_BYTES)

        env_master = self._env.get(ENV_MASTER_KEY, "").strip()
        if env_master:
            key = _parse_master_key(env_master)
            cipher = AESGCM(key).encrypt(nonce, plaintext, aad)
            blob = nonce + cipher
            encoded = base64.b64encode(blob).decode("ascii")
            return f"{AESGCM_ENV_PREFIX}{encoded}"

        dek = os.urandom(_AES_KEY_BYTES)
        cipher = AESGCM(dek).encrypt(nonce, plaintext, aad)
        wrapped_dek = self._protect_fn(dek)
        if not 0 < len(wrapped_dek) <= _MAX_WRAPPED_DEK_BYTES:
            raise ValueError("Invalid DPAPI wrapped DEK length.")
        envelope = (
            struct.pack(">H", len(wrapped_dek)) + wrapped_dek + nonce + cipher
        )
        encoded = base64.b64encode(envelope).decode("ascii")
        return f"{AESGCM_DPAPI_PREFIX}{encoded}"

    def _decrypt_secret(
        self,
        stored_value: Any,
        *,
        field_name: str = "",
    ) -> str | None:
        """Giải mã aesgcm_dpapi:/aesgcm_env:/dpapi:; chặn plaintext cũ."""
        if stored_value is None:
            return None
        text = str(stored_value)
        if not text:
            return None
        aad = field_name.encode("utf-8") if field_name else None

        if text.startswith(AESGCM_DPAPI_PREFIX):
            raw_b64 = text[len(AESGCM_DPAPI_PREFIX):]
            envelope = _b64decode_strict(raw_b64, "aesgcm_dpapi secret")
            if len(envelope) < 2:
                raise ValueError("Corrupted aesgcm_dpapi envelope header.")
            (wrap_len,) = struct.unpack(">H", envelope[:2])
            min_len = 2 + wrap_len + _AES_NONCE_BYTES + _AES_TAG_BYTES
            if wrap_len == 0 or len(envelope) < min_len:
                raise ValueError("Corrupted aesgcm_dpapi envelope payload.")
            wrapped_dek = envelope[2:2 + wrap_len]
            nonce_start = 2 + wrap_len
            nonce_end = nonce_start + _AES_NONCE_BYTES
            nonce = envelope[nonce_start:nonce_end]
            cipher = envelope[nonce_end:]
            dek = self._unprotect_fn(wrapped_dek)
            try:
                plain = AESGCM(dek).decrypt(nonce, cipher, aad)
            except InvalidTag as exc:
                raise ValueError(
                    "AES-GCM secret authentication failed."
                ) from exc
            return plain.decode("utf-8")

        if text.startswith(AESGCM_ENV_PREFIX):
            raw_key = self._env.get(ENV_MASTER_KEY, "").strip()
            if not raw_key:
                raise ValueError(
                    "Missing OGK_MASTER_KEY to decrypt aesgcm_env secret."
                )
            key = _parse_master_key(raw_key)
            raw_b64 = text[len(AESGCM_ENV_PREFIX):]
            blob = _b64decode_strict(raw_b64, "aesgcm_env secret")
            if len(blob) < _AES_NONCE_BYTES + _AES_TAG_BYTES:
                raise ValueError("Corrupted aesgcm_env payload.")
            try:
                plain = AESGCM(key).decrypt(
                    blob[:_AES_NONCE_BYTES], blob[_AES_NONCE_BYTES:], aad
                )
            except InvalidTag as exc:
                raise ValueError(
                    "AES-GCM secret authentication failed."
                ) from exc
            return plain.decode("utf-8")

        if text.startswith(DPAPI_PREFIX):
            raw_b64 = text[len(DPAPI_PREFIX):]
            cipher = _b64decode_strict(raw_b64, "dpapi secret")
            return self._unprotect_fn(cipher).decode("utf-8")

        label = field_name or "secret"
        if not self._allow_legacy_plaintext:
            raise ValueError(
                f"Unencrypted legacy secret rejected for '{label}'."
            )
        logger.warning(
            "Loaded unencrypted legacy secret for '%s'; call save() to "
            "upgrade to AES-GCM.",
            label,
        )
        return text

    def _read_disk_dict(self) -> dict[str, Any]:
        """Đọc đối tượng JSON cấu hình gốc từ đĩa (không trộn ENV)."""
        if not self._config_path.exists():
            return {}
        raw_text = self._config_path.read_text(encoding="utf-8")
        parsed = json.loads(raw_text)
        if isinstance(parsed, dict):
            return parsed
        raise ValueError("Agent config JSON must be an object.")

    def _build_config(
        self,
        data: Mapping[str, Any],
        *,
        apply_env: bool,
    ) -> AgentConfig:
        """Dựng AgentConfig từ dữ liệu JSON kèm ghi đè ENV nếu bật."""
        env_url = (
            self._env.get(ENV_SERVER_URL, "").strip() if apply_env else ""
        )
        server_url = env_url or str(
            data.get("server_url") or DEFAULT_SERVER_URL
        )

        env_mode = (
            self._env.get(ENV_FAIL_MODE, "").strip() if apply_env else ""
        )
        fail_mode = env_mode or str(data.get("fail_mode") or "fail_open")

        env_days = (
            self._env.get(ENV_OFFLINE_MAX_DAYS, "").strip()
            if apply_env
            else ""
        )
        raw_days = data.get("offline_max_days")
        offline_raw: Any = (
            env_days
            if env_days
            else (DEFAULT_OFFLINE_MAX_DAYS if raw_days is None else raw_days)
        )
        offline_max_days = _coerce_int_option(
            offline_raw, "offline_max_days"
        )

        env_tz = (
            self._env.get(ENV_POLICY_TZ_OFFSET, "").strip()
            if apply_env
            else ""
        )
        raw_tz = data.get("policy_timezone_offset_hours")
        tz_raw: Any = (
            env_tz
            if env_tz
            else (
                DEFAULT_POLICY_TZ_OFFSET_HOURS if raw_tz is None else raw_tz
            )
        )
        policy_tz_offset = _coerce_int_option(
            tz_raw, "policy_timezone_offset_hours"
        )

        env_spki = (
            (
                self._env.get(ENV_SERVER_SPKI_PIN, "").strip()
                or self._env.get(ENV_TLS_SPKI_PINS, "").strip()
            )
            if apply_env
            else ""
        )
        raw_pin = data.get("server_spki_pin")
        server_spki_pin = env_spki or (
            str(raw_pin).strip() if raw_pin else None
        )

        env_ca = (
            self._env.get(ENV_CA_BUNDLE, "").strip() if apply_env else ""
        )
        raw_ca = data.get("ca_bundle_path")
        ca_bundle_path = env_ca or (str(raw_ca).strip() if raw_ca else None)

        env_pin_mode = (
            self._env.get(ENV_TLS_PIN_MODE, "").strip() if apply_env else ""
        )
        tls_pin_mode = env_pin_mode or str(
            data.get("tls_pin_mode") or DEFAULT_TLS_PIN_MODE
        )

        env_verify = (
            self._env.get(ENV_VERIFY_TLS, "").strip() if apply_env else ""
        )
        raw_verify = data.get("verify_tls")
        verify_raw: Any = (
            env_verify
            if env_verify
            else (True if raw_verify is None else raw_verify)
        )
        verify_tls = _coerce_bool_option(verify_raw, "verify_tls")

        device_raw = data.get("device_id")
        device_id = str(device_raw).strip() if device_raw else None

        return AgentConfig(
            server_url=server_url,
            device_id=device_id,
            child_id=int(data.get("child_id") or 0) or None,
            access_token=self._decrypt_secret(
                data.get("access_token"), field_name="access_token"
            ),
            refresh_token=self._decrypt_secret(
                data.get("refresh_token"), field_name="refresh_token"
            ),
            hmac_secret=self._decrypt_secret(
                data.get("hmac_secret"), field_name="hmac_secret"
            ),
            fail_mode=fail_mode,
            offline_max_days=offline_max_days,
            policy_timezone_offset_hours=policy_tz_offset,
            server_spki_pin=server_spki_pin,
            ca_bundle_path=ca_bundle_path,
            tls_pin_mode=tls_pin_mode,
            verify_tls=verify_tls,
            uninstall_recovery_hash=self._decrypt_secret(
                data.get("uninstall_recovery_hash"),
                field_name="uninstall_recovery_hash",
            ),
        )

    def read_public_disk_config(self) -> tuple[AgentConfig, bool]:
        """Đọc an toàn các trường không mã hóa trên đĩa (bỏ qua DPAPI/ENV)."""
        with self._lock:
            try:
                data = self._read_disk_dict()
            except (OSError, ValueError, json.JSONDecodeError):
                return AgentConfig(), True

        corrupted = False
        defaults: dict[str, Any] = {
            "server_url": DEFAULT_SERVER_URL,
            "device_id": None,
            "fail_mode": "fail_open",
            "offline_max_days": DEFAULT_OFFLINE_MAX_DAYS,
            "policy_timezone_offset_hours": DEFAULT_POLICY_TZ_OFFSET_HOURS,
            "server_spki_pin": None,
            "ca_bundle_path": None,
            "tls_pin_mode": DEFAULT_TLS_PIN_MODE,
            "verify_tls": True,
        }
        resolved: dict[str, Any] = dict(defaults)

        for field_name, default_val in defaults.items():
            raw = data.get(field_name)
            if raw is None:
                continue
            try:
                if field_name == "server_url":
                    resolved[field_name] = normalize_server_url(str(raw))
                elif field_name == "device_id":
                    resolved[field_name] = str(raw).strip() or None
                elif field_name == "fail_mode":
                    mode = str(raw).strip().lower().replace("-", "_")
                    if mode not in VALID_FAIL_MODES:
                        raise ValueError("invalid fail_mode")
                    resolved[field_name] = mode
                elif field_name == "offline_max_days":
                    days = _coerce_int_option(raw, "offline_max_days")
                    if days < 1:
                        raise ValueError("invalid offline_max_days")
                    resolved[field_name] = days
                elif field_name == "policy_timezone_offset_hours":
                    tz_val = _coerce_int_option(
                        raw, "policy_timezone_offset_hours"
                    )
                    if not -12 <= tz_val <= 14:
                        raise ValueError("invalid policy_tz")
                    resolved[field_name] = tz_val
                elif field_name == "server_spki_pin":
                    pins = parse_spki_pins(str(raw))
                    resolved[field_name] = ",".join(pins) if pins else None
                elif field_name == "ca_bundle_path":
                    resolved[field_name] = str(raw).strip() or None
                elif field_name == "tls_pin_mode":
                    pm = str(raw).strip().lower()
                    if pm not in VALID_TLS_PIN_MODES:
                        raise ValueError("invalid tls_pin_mode")
                    resolved[field_name] = pm
                elif field_name == "verify_tls":
                    resolved[field_name] = _coerce_bool_option(
                        raw, "verify_tls"
                    )
            except (ValueError, TypeError):
                corrupted = True
                resolved[field_name] = default_val

        return AgentConfig(**resolved), corrupted

    def load(self, *, apply_env: bool = True) -> AgentConfig:
        """Đọc cấu hình từ đĩa, tùy chọn áp dụng ghi đè từ ENV."""
        with self._lock:
            data = self._read_disk_dict()
        return self._build_config(data, apply_env=apply_env)

    def save(self, config: AgentConfig) -> Path:
        """Lưu cấu hình an toàn (atomic replace) với AES-GCM + DPAPI."""
        payload = {
            "server_url": config.server_url,
            "device_id": config.device_id,
            "child_id": config.child_id,
            "access_token": self._encrypt_secret(
                config.access_token, field_name="access_token"
            ),
            "refresh_token": self._encrypt_secret(
                config.refresh_token, field_name="refresh_token"
            ),
            "hmac_secret": self._encrypt_secret(
                config.hmac_secret, field_name="hmac_secret"
            ),
            "fail_mode": config.fail_mode,
            "offline_max_days": config.offline_max_days,
            "policy_timezone_offset_hours": (
                config.policy_timezone_offset_hours
            ),
            "server_spki_pin": config.server_spki_pin,
            "ca_bundle_path": config.ca_bundle_path,
            "tls_pin_mode": config.tls_pin_mode,
            "verify_tls": config.verify_tls,
            "uninstall_recovery_hash": self._encrypt_secret(
                config.uninstall_recovery_hash,
                field_name="uninstall_recovery_hash",
            ),
        }
        serialized = json.dumps(payload, indent=2, ensure_ascii=False)
        with self._lock:
            self._config_path.parent.mkdir(parents=True, exist_ok=True)
            if self._acl_applier is not None:
                acl_res = self._acl_applier(self._config_path.parent)
                if getattr(acl_res, "applied", True) is False:
                    logger.warning(
                        "ACL not applied to %s: %s",
                        self._config_path.parent,
                        getattr(acl_res, "message", "unknown"),
                    )
            tmp_path = self._config_path.with_suffix(".json.tmp")
            tmp_path.write_text(serialized, encoding="utf-8")
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, self._config_path)
        return self._config_path

    def update_tokens(
        self,
        *,
        device_id: str | None = None,
        access_token: str | None = None,
        refresh_token: str | None = None,
        hmac_secret: str | None = None,
    ) -> AgentConfig:
        """Cập nhật và lưu token mà không ghi đè URL/mode tạm từ ENV."""
        with self._lock:
            disk_cfg = self._build_config(
                self._read_disk_dict(), apply_env=False
            )
            if device_id is not None:
                disk_cfg.device_id = device_id
            if access_token is not None:
                disk_cfg.access_token = access_token
            if refresh_token is not None:
                disk_cfg.refresh_token = refresh_token
            if hmac_secret is not None:
                disk_cfg.hmac_secret = hmac_secret
            self.save(disk_cfg)
            return self.load()
