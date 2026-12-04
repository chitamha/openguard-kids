"""
OpenGuard Kids - Cấu hình Agent, OGK_SERVER_URL & bảo mật DPAPI (F1, F5).

Tuân thủ:
- Không hardcode localhost: hỗ trợ linh hoạt Cloud VPS (https://.../wss://)
  lẫn Local (http://127.0.0.1:8000/ws://) qua biến môi trường OGK_SERVER_URL.
- F5: Mã hóa token thiết bị và bí mật HMAC-SHA256 khi lưu xuống đĩa bằng
  Windows DPAPI (CryptProtectData / CryptUnprotectData).
"""

from __future__ import annotations

import base64
import ctypes
from dataclasses import dataclass
import json
import os
from pathlib import Path
import threading
from typing import Any, Callable, Mapping
import urllib.parse

from agent.storage.local_cache import default_data_dir

ENV_SERVER_URL: str = "OGK_SERVER_URL"
ENV_FAIL_MODE: str = "OGK_FAIL_MODE"
DEFAULT_SERVER_URL: str = "http://127.0.0.1:8000"
VALID_FAIL_MODES: tuple[str, ...] = ("fail_open", "fail_closed")

CRYPTPROTECT_UI_FORBIDDEN: int = 0x01
CRYPTPROTECT_LOCAL_MACHINE: int = 0x04
DPAPI_PREFIX: str = "dpapi:"


class DATA_BLOB(ctypes.Structure):
    """Cấu trúc Win32 CRYPTOAPI_BLOB dùng cho CryptProtectData/Unprotect."""

    _fields_ = [
        ("cbData", ctypes.c_ulong),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def _get_windll() -> Any:
    """Trả về ctypes.windll trên Windows hoặc None ở hệ điều hành khác."""
    return getattr(ctypes, "windll", None)


def _bytes_to_blob(data: bytes) -> tuple[DATA_BLOB, Any]:
    """Đóng gói bytes thành DATA_BLOB kèm buffer giữ tham chiếu bộ nhớ."""
    size = len(data)
    buf = ctypes.create_string_buffer(data, max(1, size))
    blob = DATA_BLOB(
        cbData=size,
        pbData=ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)),
    )
    return blob, buf


def dpapi_protect(
    plaintext: bytes,
    *,
    local_machine: bool = True,
    windll: Any | None = None,
) -> bytes:
    """Mã hóa dữ liệu nhạy cảm bằng Windows DPAPI (CryptProtectData)."""
    dll = _get_windll() if windll is None else windll
    if dll is None:
        raise OSError("ctypes.windll is not available on this platform.")

    flags = CRYPTPROTECT_UI_FORBIDDEN
    if local_machine:
        flags |= CRYPTPROTECT_LOCAL_MACHINE

    in_blob, _buf = _bytes_to_blob(plaintext)
    out_blob = DATA_BLOB()
    ok = int(
        dll.crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            None,
            None,
            None,
            None,
            flags,
            ctypes.byref(out_blob),
        )
    )
    if ok == 0:
        raise OSError("Win32 CryptProtectData failed.")

    try:
        protected = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            dll.kernel32.LocalFree(out_blob.pbData)
    return protected


def dpapi_unprotect(
    ciphertext: bytes,
    *,
    windll: Any | None = None,
) -> bytes:
    """Giải mã dữ liệu đã bảo vệ bởi Windows DPAPI (CryptUnprotectData)."""
    dll = _get_windll() if windll is None else windll
    if dll is None:
        raise OSError("ctypes.windll is not available on this platform.")

    in_blob, _buf = _bytes_to_blob(ciphertext)
    out_blob = DATA_BLOB()
    ok = int(
        dll.crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
    )
    if ok == 0:
        raise OSError("Win32 CryptUnprotectData failed.")

    try:
        plaintext = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            dll.kernel32.LocalFree(out_blob.pbData)
    return plaintext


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
    if parsed.query or parsed.fragment:
        raise ValueError(
            "OGK_SERVER_URL must not contain query or fragment parts."
        )

    path = parsed.path.rstrip("/")
    if path.lower().endswith("/api/v1"):
        path = path[:-7]

    normalized = f"{scheme}://{parsed.netloc}{path}"
    return normalized, parsed.hostname.lower()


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

    def __post_init__(self) -> None:
        """Chuẩn hóa URL máy chủ và kiểm tra chế độ xử lý sự cố."""
        self.server_url = normalize_server_url(self.server_url)
        mode = self.fail_mode.strip().lower()
        if mode not in VALID_FAIL_MODES:
            raise ValueError(
                f"fail_mode must be one of {VALID_FAIL_MODES}."
            )
        self.fail_mode = mode

    @property
    def api_base_url(self) -> str:
        """Trả về base URL REST API v1 của máy chủ điều phối."""
        return f"{self.server_url}/api/v1"

    @property
    def is_https(self) -> bool:
        """Trả về True nếu Agent đang kết nối qua HTTPS/WSS (Cloud VPS)."""
        return self.server_url.startswith("https://")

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


class AgentConfigManager:
    """Nạp và lưu cấu hình Agent xuống JSON có mã hóa bí mật qua DPAPI."""

    def __init__(
        self,
        config_path: str | Path | None = None,
        *,
        protect_fn: Callable[[bytes], bytes] | None = None,
        unprotect_fn: Callable[[bytes], bytes] | None = None,
        env: Mapping[str, str] | None = None,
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
        self._lock = threading.RLock()

    @property
    def config_path(self) -> Path:
        """Trả về đường dẫn tệp config.json đang quản lý."""
        return self._config_path

    def _encrypt_secret(self, raw_value: str | None) -> str | None:
        """Mã hóa chuỗi bí mật sang định dạng dpapi:<base64>."""
        if not raw_value:
            return None
        cipher = self._protect_fn(raw_value.encode("utf-8"))
        encoded = base64.b64encode(cipher).decode("ascii")
        return f"{DPAPI_PREFIX}{encoded}"

    def _decrypt_secret(self, stored_value: Any) -> str | None:
        """Giải mã chuỗi bí mật dpapi:<base64> hoặc giữ nguyên chuỗi rỗng."""
        if stored_value is None:
            return None
        text = str(stored_value)
        if not text:
            return None
        if text.startswith(DPAPI_PREFIX):
            raw_b64 = text[len(DPAPI_PREFIX):]
            cipher = base64.b64decode(raw_b64.encode("ascii"))
            return self._unprotect_fn(cipher).decode("utf-8")
        return text

    def load(self) -> AgentConfig:
        """Đọc cấu hình từ đĩa và áp dụng ghi đè từ biến môi trường."""
        data: dict[str, Any] = {}
        with self._lock:
            if self._config_path.exists():
                raw_text = self._config_path.read_text(encoding="utf-8")
                parsed = json.loads(raw_text)
                if not isinstance(parsed, dict):
                    raise ValueError("Agent config JSON must be an object.")
                data = parsed

        env_url = self._env.get(ENV_SERVER_URL, "").strip()
        server_url = env_url or str(
            data.get("server_url") or DEFAULT_SERVER_URL
        )

        env_mode = self._env.get(ENV_FAIL_MODE, "").strip()
        fail_mode = env_mode or str(data.get("fail_mode") or "fail_open")

        device_raw = data.get("device_id")
        device_id = str(device_raw).strip() if device_raw else None

        return AgentConfig(
            server_url=server_url,
            device_id=device_id,
            access_token=self._decrypt_secret(data.get("access_token")),
            refresh_token=self._decrypt_secret(data.get("refresh_token")),
            hmac_secret=self._decrypt_secret(data.get("hmac_secret")),
            fail_mode=fail_mode,
        )

    def save(self, config: AgentConfig) -> Path:
        """Lưu cấu hình xuống đĩa với các trường bí mật mã hóa DPAPI."""
        payload = {
            "server_url": config.server_url,
            "device_id": config.device_id,
            "access_token": self._encrypt_secret(config.access_token),
            "refresh_token": self._encrypt_secret(config.refresh_token),
            "hmac_secret": self._encrypt_secret(config.hmac_secret),
            "fail_mode": config.fail_mode,
        }
        with self._lock:
            self._config_path.parent.mkdir(parents=True, exist_ok=True)
            self._config_path.write_text(
                json.dumps(payload, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        return self._config_path

    def update_tokens(
        self,
        *,
        device_id: str | None = None,
        access_token: str | None = None,
        refresh_token: str | None = None,
        hmac_secret: str | None = None,
    ) -> AgentConfig:
        """Cập nhật và lưu an toàn thông tin ghép đôi / token thiết bị."""
        with self._lock:
            current = self.load()
            if device_id is not None:
                current.device_id = device_id
            if access_token is not None:
                current.access_token = access_token
            if refresh_token is not None:
                current.refresh_token = refresh_token
            if hmac_secret is not None:
                current.hmac_secret = hmac_secret
            self.save(current)
            return current
