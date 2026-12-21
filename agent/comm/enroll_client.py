"""
OpenGuard Kids - Client ghép đôi thiết bị bằng mã PIN 8 số (F4, F5).
Phân hệ: agent/comm/enroll_client.py (TV2 - Phú).

Tuân thủ:
- Đọc OGK_SERVER_URL linh hoạt từ agent/core/config.py (Cloud VPS https://...
  hoặc Local fallback http://127.0.0.1:8000, không hardcode localhost).
- Băm định danh phần cứng (device_fingerprint) bằng SHA-256 (64 ký tự hex
  thường, khác all-zero) không chứa dữ liệu cá nhân (NT2).
- Gửi mã PIN 8 số lên POST /api/v1/enroll/pair, lưu device_id & JWT
  Access/Refresh Token (+ hmac_secret nếu có) an toàn qua Windows DPAPI.
"""

from __future__ import annotations

import hashlib
import importlib
import os
import platform
import socket
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from typing import Any

import requests

from agent.comm.tls_pinning import (
    TlsPinningConfig,
    build_pinned_requests_session,
    resolve_default_tls_config,
)
from agent.core.config import (
    AgentConfig,
    AgentConfigManager,
    normalize_server_url,
)

DEFAULT_REQUEST_TIMEOUT_SEC: float = 10.0


class EnrollmentError(RuntimeError):
    """Ngoại lệ khi ghép đôi thiết bị hoặc làm mới token thất bại."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        error_code: str = "ENROLLMENT_FAILED",
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code


@dataclass(frozen=True)
class EnrollResult:
    """Thông tin thiết bị và trạng thái ghép đôi nhận từ /enroll/pair."""

    device_id: str
    child_id: int
    hostname: str
    os_version: str
    access_token: str
    refresh_token: str
    expires_in: int
    policy_version: int
    server_url: str
    device_fingerprint: str
    hmac_secret: str | None = None


def validate_pin_code(pin_code: str) -> str:
    """Chuẩn hóa và kiểm tra mã PIN ghép đôi đúng 8 chữ số."""
    cleaned = pin_code.strip()
    if len(cleaned) != 8 or not cleaned.isdigit():
        raise ValueError("PIN code must be exactly 8 numeric digits.")
    return cleaned


def _read_windows_machine_guid(os_name: str | None = None) -> str:
    """Đọc MachineGuid của Windows Registry (trả rỗng trên non-Windows)."""
    effective_os = os.name if os_name is None else os_name
    if effective_os != "nt":
        return ""
    try:
        winreg = importlib.import_module("winreg")
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Cryptography",
        ) as key:
            value, _reg_type = winreg.QueryValueEx(key, "MachineGuid")
            return str(value).strip()
    except OSError:
        return ""


def compute_device_fingerprint(
    *,
    machine_guid: str | None = None,
    hostname: str | None = None,
    mac_address: str | None = None,
    cpu_arch: str | None = None,
    system_name: str | None = None,
) -> str:
    """Băm SHA-256 (64 hex thường) định danh phần cứng ổn định của máy trẻ."""
    parts = [
        (
            _read_windows_machine_guid()
            if machine_guid is None
            else machine_guid.strip()
        ),
        (socket.gethostname() if hostname is None else hostname.strip()),
        (f"{uuid.getnode():012x}" if mac_address is None else mac_address),
        (platform.machine() if cpu_arch is None else cpu_arch.strip()),
        (platform.system() if system_name is None else system_name.strip()),
    ]
    raw_material = "|".join(item.lower() for item in parts)
    return hashlib.sha256(raw_material.encode("utf-8")).hexdigest()


def default_os_version() -> str:
    """Trả về chuỗi mô tả hệ điều hành ngắn gọn gửi khi ghép đôi."""
    summary = f"{platform.system()} {platform.release()} {platform.machine()}"
    cleaned = " ".join(summary.split())
    return cleaned[:100] or "Windows 11 x64"


def _extract_error_detail(resp: Any) -> tuple[str, str]:
    """Trích xuất (error_code, message) từ phản hồi lỗi FastAPI."""
    try:
        body = resp.json()
    except ValueError:
        body = None
    if isinstance(body, Mapping):
        detail = body.get("detail")
        if isinstance(detail, Mapping):
            code = str(detail.get("error_code") or "ENROLLMENT_FAILED")
            msg = str(detail.get("message") or f"HTTP {resp.status_code}")
            return code, msg
        if detail is not None:
            return "ENROLLMENT_FAILED", str(detail)
    return "ENROLLMENT_FAILED", f"Server returned HTTP {resp.status_code}"


class EnrollClient:
    """Client ghép đôi PIN 8 số & làm mới JWT thiết bị qua HTTPS/HTTP."""

    def __init__(
        self,
        config_manager: AgentConfigManager | None = None,
        *,
        http_post: Callable[..., Any] | None = None,
        timeout_sec: float = DEFAULT_REQUEST_TIMEOUT_SEC,
        verify_tls: bool = True,
        tls_config: TlsPinningConfig | None = None,
        fingerprint_fn: Callable[[], str] = compute_device_fingerprint,
        hostname_fn: Callable[[], str] = socket.gethostname,
        os_version_fn: Callable[[], str] = default_os_version,
    ) -> None:
        """Khởi tạo EnrollClient kết nối cấu hình DPAPI của Agent."""
        if timeout_sec <= 0:
            raise ValueError("timeout_sec must be positive.")
        self._config_manager = (
            AgentConfigManager() if config_manager is None else config_manager
        )
        self._custom_http_post = http_post is not None
        self._http_post = requests.post if http_post is None else http_post
        self._timeout_sec = float(timeout_sec)
        resolved_tls = resolve_default_tls_config(
            tls_config, verify_tls=bool(verify_tls)
        )
        self._tls_config = resolved_tls
        self._verify_tls = resolved_tls.verify_tls
        self._fingerprint_fn = fingerprint_fn
        self._hostname_fn = hostname_fn
        self._os_version_fn = os_version_fn

    def _post_json(
        self,
        url: str,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Gửi POST JSON an toàn tới Cloud VPS / Local Server."""
        try:
            if (
                not self._custom_http_post
                and self._tls_config is not None
                and self._tls_config.has_custom_tls
            ):
                with build_pinned_requests_session(self._tls_config) as sess:
                    resp = sess.post(
                        url,
                        json=dict(payload),
                        timeout=self._timeout_sec,
                    )
            else:
                resp = self._http_post(
                    url,
                    json=dict(payload),
                    timeout=self._timeout_sec,
                    verify=self._verify_tls,
                )
        except (requests.RequestException, OSError) as exc:
            raise EnrollmentError(
                f"Cannot reach server ({url}): {exc}",
                error_code="SERVER_UNREACHABLE",
            ) from exc

        status_code = int(resp.status_code)
        if status_code != 200:
            code, msg = _extract_error_detail(resp)
            raise EnrollmentError(
                msg, status_code=status_code, error_code=code
            )

        try:
            data = resp.json()
        except ValueError as exc:
            raise EnrollmentError(
                "Invalid JSON response from server.",
                status_code=status_code,
                error_code="INVALID_RESPONSE",
            ) from exc

        if not isinstance(data, dict):
            raise EnrollmentError(
                "Server response must be a JSON object.",
                status_code=status_code,
                error_code="INVALID_RESPONSE",
            )
        return data

    def pair(
        self,
        pin_code: str,
        *,
        server_url: str | None = None,
        device_fingerprint: str | None = None,
        hostname: str | None = None,
        os_version: str | None = None,
        hmac_secret: str | None = None,
    ) -> EnrollResult:
        """Gửi mã PIN 8 số + device_fingerprint tới POST /enroll/pair."""
        clean_pin = validate_pin_code(pin_code)
        current_cfg = self._config_manager.load()
        target_url = (
            normalize_server_url(server_url)
            if server_url is not None
            else current_cfg.server_url
        )
        fp = (
            self._fingerprint_fn()
            if device_fingerprint is None
            else device_fingerprint.strip().lower()
        )
        host = (
            self._hostname_fn().strip()
            if hostname is None
            else hostname.strip()
        ) or "WINDOWS-PC"
        os_ver = (
            self._os_version_fn().strip()
            if os_version is None
            else os_version.strip()
        ) or "Windows 11 x64"

        endpoint = f"{target_url}/api/v1/enroll/pair"
        data = self._post_json(
            endpoint,
            {
                "pin_code": clean_pin,
                "device_fingerprint": fp,
                "hostname": host[:100],
                "os_version": os_ver[:100],
            },
        )

        device_id = str(data.get("device_id") or "").strip()
        access_token = str(data.get("access_token") or "").strip()
        refresh_token = str(data.get("refresh_token") or "").strip()
        if not device_id or not access_token or not refresh_token:
            raise EnrollmentError(
                "Enrollment response missing device_id or JWT tokens.",
                status_code=200,
                error_code="INCOMPLETE_ENROLL_RESPONSE",
            )

        resolved_hmac = (
            str(data["hmac_secret"]).strip()
            if data.get("hmac_secret")
            else hmac_secret
        )
        updated_cfg = replace(
            current_cfg,
            server_url=target_url,
            device_id=device_id,
            child_id=int(data.get("child_id") or 0) or None,
            access_token=access_token,
            refresh_token=refresh_token,
            hmac_secret=resolved_hmac,
        )
        self._config_manager.save(updated_cfg)

        return EnrollResult(
            device_id=device_id,
            child_id=int(data.get("child_id", 0)),
            hostname=str(data.get("hostname") or host),
            os_version=str(data.get("os_version") or os_ver),
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in=int(data.get("expires_in", 900)),
            policy_version=int(data.get("policy_version", 1)),
            server_url=target_url,
            device_fingerprint=fp,
            hmac_secret=updated_cfg.hmac_secret,
        )

    def refresh_tokens(
        self,
        *,
        device_fingerprint: str | None = None,
    ) -> AgentConfig:
        """Làm mới cặp JWT Access/Refresh Token qua POST /enroll/refresh."""
        current_cfg = self._config_manager.load()
        if not current_cfg.refresh_token:
            raise EnrollmentError(
                "No refresh_token saved for this device.",
                error_code="MISSING_REFRESH_TOKEN",
            )
        payload: dict[str, Any] = {"refresh_token": current_cfg.refresh_token}
        if device_fingerprint is not None:
            payload["device_fingerprint"] = device_fingerprint.strip().lower()

        endpoint = f"{current_cfg.api_base_url}/enroll/refresh"
        data = self._post_json(endpoint, payload)
        if (
            data.get("device_id", current_cfg.device_id)
            != current_cfg.device_id
            or not current_cfg.same_binding(self._config_manager.load())
        ):
            raise EnrollmentError("Device changed during token refresh.")
        new_access = str(data.get("access_token") or "").strip()
        new_refresh = str(data.get("refresh_token") or "").strip()
        if not new_access or not new_refresh:
            raise EnrollmentError(
                "Refresh response missing rotated JWT tokens.",
                status_code=200,
                error_code="INCOMPLETE_REFRESH_RESPONSE",
            )
        new_hmac = (
            str(data["hmac_secret"]).strip()
            if data.get("hmac_secret")
            else None
        )
        return self._config_manager.update_tokens(
            access_token=new_access,
            refresh_token=new_refresh,
            hmac_secret=new_hmac,
        )
