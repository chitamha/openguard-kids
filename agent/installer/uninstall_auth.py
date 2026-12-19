"""
OpenGuard Kids - Xác thực phụ huynh & ghi nhận gỡ cài đặt hợp pháp (F4, F5).
Phân hệ: agent/installer/uninstall_auth.py (TV1 - Thức).

Tuân thủ:
- Yêu cầu đúng email/mật khẩu phụ huynh (hoặc admin) trước khi gỡ Service.
- Chặn tài khoản child-view và chặn phụ huynh không sở hữu thiết bị (IDOR).
- Ghi nhận sự kiện gỡ hợp pháp lên Server (DELETE /api/v1/enroll/devices/{id}
  -> AuditLog UNPAIR_DEVICE) và tệp nhật ký cục bộ uninstall_audit.log
  (tuyệt đối không lưu mật khẩu hay token).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import UTC, datetime
import getpass
import json
import os
from pathlib import Path
import sys
from typing import Any, Callable, Sequence

import requests

_REPO_ROOT = str(Path(__file__).resolve().parent.parent.parent)
if _REPO_ROOT not in sys.path:  # pragma: no cover
    sys.path.insert(0, _REPO_ROOT)

from agent.comm.tls_pinning import (  # noqa: E402
    TlsPinningConfig,
    build_pinned_requests_session,
    resolve_default_tls_config,
)
from agent.core.config import (  # noqa: E402
    DEFAULT_SERVER_URL,
    ENV_SERVER_URL,
    AgentConfig,
    AgentConfigManager,
    verify_uninstall_recovery_code,
)
from agent.storage.local_cache import default_data_dir  # noqa: E402

UNINSTALL_AUDIT_FILENAME: str = "uninstall_audit.log"
ALLOWED_UNINSTALL_ROLES: frozenset[str] = frozenset({"parent", "admin"})
DEFAULT_TIMEOUT_SEC: float = 10.0


@dataclass(frozen=True)
class UninstallAuthResult:
    """Kết quả xác thực phụ huynh cho thao tác gỡ cài đặt an toàn (F4)."""

    authorized: bool
    reason: str
    parent_email: str
    device_id: str | None
    server_unpaired: bool
    offline_recovery: bool = False
    config_corrupted: bool = False


def append_local_uninstall_audit(
    data_dir: Path,
    *,
    parent_email: str,
    device_id: str | None,
    server_unpaired: bool,
    offline_recovery: bool,
    config_corrupted: bool = False,
    already_unpaired: bool = False,
) -> Path:
    """Ghi sự kiện gỡ cài đặt hợp pháp (không lưu mật khẩu/token)."""
    data_dir.mkdir(parents=True, exist_ok=True)
    log_path = data_dir / UNINSTALL_AUDIT_FILENAME
    entry = {
        "timestamp": (
            datetime.now(UTC)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        ),
        "event": "LEGAL_UNINSTALL",
        "parent_email": parent_email.strip().lower(),
        "device_id": device_id,
        "server_unpaired": bool(server_unpaired),
        "offline_recovery": bool(offline_recovery),
        "config_corrupted": bool(config_corrupted),
        "already_unpaired": bool(already_unpaired),
    }
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return log_path


def _send_http(
    method: str,
    url: str,
    *,
    tls_config: TlsPinningConfig,
    timeout_sec: float,
    http_post: Callable[..., Any] | None,
    http_delete: Callable[..., Any] | None,
    http_get: Callable[..., Any] | None = None,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
) -> Any:
    """Gửi GET/POST/DELETE qua TLS pinning thật hoặc mock được inject."""
    if method == "GET" and http_get is not None:
        return http_get(url, headers=headers, timeout=timeout_sec)
    if method == "POST" and http_post is not None:
        return http_post(
            url,
            headers=headers,
            json=json_body,
            timeout=timeout_sec,
        )
    if method == "DELETE" and http_delete is not None:
        return http_delete(url, headers=headers, timeout=timeout_sec)

    with build_pinned_requests_session(tls_config) as sess:
        if method == "GET":
            return sess.get(url, headers=headers, timeout=timeout_sec)
        if method == "POST":
            return sess.post(
                url,
                headers=headers,
                json=json_body,
                timeout=timeout_sec,
            )
        return sess.delete(url, headers=headers, timeout=timeout_sec)


def _is_device_not_found_403(resp: Any) -> bool:
    """Kiểm tra phản hồi DELETE 403 có đúng mã DEVICE_NOT_FOUND không."""
    if int(resp.status_code) != 403:
        return False
    try:
        payload = resp.json()
    except ValueError:
        return False
    detail = payload.get("detail") if isinstance(payload, dict) else None
    return (
        isinstance(detail, dict)
        and detail.get("error_code") == "DEVICE_NOT_FOUND"
    )


def _verify_already_unpaired_via_audit(
    api_base_url: str,
    access_token: str,
    device_id: str,
    *,
    tls_config: TlsPinningConfig,
    timeout_sec: float,
    http_get: Callable[..., Any] | None,
) -> bool:
    """Xác minh chống IDOR qua GET /audit?action=UNPAIR_DEVICE."""
    audit_url = f"{api_base_url}/audit?action=UNPAIR_DEVICE&limit=200"
    try:
        resp = _send_http(
            "GET",
            audit_url,
            tls_config=tls_config,
            timeout_sec=timeout_sec,
            http_post=None,
            http_delete=None,
            http_get=http_get,
            headers={"Authorization": f"Bearer {access_token}"},
        )
        if int(resp.status_code) != 200:
            return False
        payload = resp.json()
    except (requests.RequestException, OSError, ValueError):
        return False

    items = payload.get("items") if isinstance(payload, dict) else None
    if not isinstance(items, list):
        return False
    for row in items:
        if not isinstance(row, dict):
            continue
        if str(row.get("action") or "").upper() != "UNPAIR_DEVICE":
            continue
        try:
            old_data = json.loads(str(row.get("old_value") or "{}"))
        except ValueError:
            continue
        if (
            isinstance(old_data, dict)
            and str(old_data.get("device_id") or "") == device_id
        ):
            return True
    return False


def _safe_logout(
    base_api_url: str,
    access_token: str,
    *,
    tls_config: TlsPinningConfig,
    timeout_sec: float,
    http_post: Callable[..., Any] | None,
) -> None:
    """Thu hồi phiên phụ huynh tạm sau khi kiểm tra quyền gỡ."""
    try:
        _send_http(
            "POST",
            f"{base_api_url}/auth/logout",
            tls_config=tls_config,
            timeout_sec=timeout_sec,
            http_post=http_post,
            http_delete=None,
            headers={"Authorization": f"Bearer {access_token}"},
        )
    except (requests.RequestException, OSError):
        return


def verify_parent_and_record_uninstall(
    email: str,
    password: str,
    *,
    data_dir: str | Path | None = None,
    config_manager: AgentConfigManager | None = None,
    tls_config: TlsPinningConfig | None = None,
    recovery_code: str | None = None,
    server_url_override: str | None = None,
    http_post: Callable[..., Any] | None = None,
    http_delete: Callable[..., Any] | None = None,
    http_get: Callable[..., Any] | None = None,
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
) -> UninstallAuthResult:
    """Xác thực mật khẩu phụ huynh (hoặc mã khôi phục PBKDF2) & ghi audit."""
    clean_email = email.strip().lower()
    if not clean_email or not password:
        return UninstallAuthResult(
            authorized=False,
            reason="Cần nhập đầy đủ email và mật khẩu phụ huynh.",
            parent_email=clean_email,
            device_id=None,
            server_unpaired=False,
        )

    eff_dir = default_data_dir() if data_dir is None else Path(data_dir)
    mgr = (
        AgentConfigManager(eff_dir / "config.json")
        if config_manager is None
        else config_manager
    )
    config_corrupted = False
    try:
        cfg = mgr.load()
    except (OSError, ValueError, json.JSONDecodeError):
        config_corrupted = True
        fallback_url = (
            (server_url_override or "").strip()
            or os.environ.get(ENV_SERVER_URL, "").strip()
            or DEFAULT_SERVER_URL
        )
        cfg = AgentConfig(server_url=fallback_url)

    tls_env = (
        cfg.to_tls_env_overrides() if cfg.has_tls_pinning_settings else None
    )
    eff_tls = resolve_default_tls_config(tls_config=tls_config, env=tls_env)
    login_url = f"{cfg.api_base_url}/auth/login"

    try:
        login_resp = _send_http(
            "POST",
            login_url,
            tls_config=eff_tls,
            timeout_sec=timeout_sec,
            http_post=http_post,
            http_delete=http_delete,
            json_body={"email": clean_email, "password": password},
        )
    except (requests.RequestException, OSError) as exc:
        if (
            recovery_code is not None
            and verify_uninstall_recovery_code(
                recovery_code, cfg.uninstall_recovery_hash
            )
        ):
            append_local_uninstall_audit(
                eff_dir,
                parent_email=clean_email,
                device_id=cfg.device_id,
                server_unpaired=False,
                offline_recovery=True,
                config_corrupted=config_corrupted,
            )
            return UninstallAuthResult(
                authorized=True,
                reason="Đã xác thực mã khôi phục ngoại tuyến hợp lệ.",
                parent_email=clean_email,
                device_id=cfg.device_id,
                server_unpaired=False,
                offline_recovery=True,
                config_corrupted=config_corrupted,
            )
        return UninstallAuthResult(
            authorized=False,
            reason=f"Không thể kết nối máy chủ để xác thực phụ huynh: {exc}",
            parent_email=clean_email,
            device_id=cfg.device_id,
            server_unpaired=False,
            config_corrupted=config_corrupted,
        )

    if int(login_resp.status_code) != 200:
        return UninstallAuthResult(
            authorized=False,
            reason=(
                "Email hoặc mật khẩu phụ huynh không chính xác "
                f"(HTTP {login_resp.status_code})."
            ),
            parent_email=clean_email,
            device_id=cfg.device_id,
            server_unpaired=False,
            config_corrupted=config_corrupted,
        )

    payload = login_resp.json()
    access_token = str(payload.get("access_token") or "")
    user_info = payload.get("user") or {}
    role = str(user_info.get("role") or "").strip().lower()
    if not access_token or role not in ALLOWED_UNINSTALL_ROLES:
        if access_token:
            _safe_logout(
                cfg.api_base_url,
                access_token,
                tls_config=eff_tls,
                timeout_sec=timeout_sec,
                http_post=http_post,
            )
        return UninstallAuthResult(
            authorized=False,
            reason="Chỉ tài khoản phụ huynh hoặc admin mới được gỡ ứng dụng.",
            parent_email=clean_email,
            device_id=cfg.device_id,
            server_unpaired=False,
            config_corrupted=config_corrupted,
        )

    server_unpaired = False
    already_unpaired = False
    if cfg.device_id:
        del_url = f"{cfg.api_base_url}/enroll/devices/{cfg.device_id}"
        try:
            del_resp = _send_http(
                "DELETE",
                del_url,
                tls_config=eff_tls,
                timeout_sec=timeout_sec,
                http_post=http_post,
                http_delete=http_delete,
                headers={"Authorization": f"Bearer {access_token}"},
            )
        except (requests.RequestException, OSError) as exc:
            _safe_logout(
                cfg.api_base_url,
                access_token,
                tls_config=eff_tls,
                timeout_sec=timeout_sec,
                http_post=http_post,
            )
            return UninstallAuthResult(
                authorized=False,
                reason=f"Lỗi khi ghi nhận gỡ thiết bị trên máy chủ: {exc}",
                parent_email=clean_email,
                device_id=cfg.device_id,
                server_unpaired=False,
                config_corrupted=config_corrupted,
            )

        del_code = int(del_resp.status_code)
        if del_code == 200:
            server_unpaired = True
        elif (
            _is_device_not_found_403(del_resp)
            and (
                http_get is not None
                or (http_post is None and http_delete is None)
            )
            and _verify_already_unpaired_via_audit(
                cfg.api_base_url,
                access_token,
                cfg.device_id,
                tls_config=eff_tls,
                timeout_sec=timeout_sec,
                http_get=http_get,
            )
        ):
            server_unpaired = True
            already_unpaired = True
        else:
            _safe_logout(
                cfg.api_base_url,
                access_token,
                tls_config=eff_tls,
                timeout_sec=timeout_sec,
                http_post=http_post,
            )
            return UninstallAuthResult(
                authorized=False,
                reason=(
                    "Không có quyền gỡ thiết bị này hoặc thiết bị đã lỗi "
                    f"(HTTP {del_code})."
                ),
                parent_email=clean_email,
                device_id=cfg.device_id,
                server_unpaired=False,
                config_corrupted=config_corrupted,
            )

    _safe_logout(
        cfg.api_base_url,
        access_token,
        tls_config=eff_tls,
        timeout_sec=timeout_sec,
        http_post=http_post,
    )
    append_local_uninstall_audit(
        eff_dir,
        parent_email=clean_email,
        device_id=cfg.device_id,
        server_unpaired=server_unpaired,
        offline_recovery=False,
        config_corrupted=config_corrupted,
        already_unpaired=already_unpaired,
    )
    return UninstallAuthResult(
        authorized=True,
        reason="Đã xác thực phụ huynh và ghi nhận sự kiện gỡ cài đặt.",
        parent_email=clean_email,
        device_id=cfg.device_id,
        server_unpaired=server_unpaired,
        config_corrupted=config_corrupted,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI xác thực mật khẩu phụ huynh phục vụ uninstall_service.bat."""
    parser = argparse.ArgumentParser(
        description="Xác thực phụ huynh trước khi gỡ OpenGuard Kids Agent"
    )
    parser.add_argument(
        "--data-dir",
        default=None,
        help="Thư mục dữ liệu Agent (mặc định ProgramData\\OpenGuardKids)",
    )
    parser.add_argument(
        "--email",
        default=None,
        help="Email tài khoản phụ huynh (nếu bỏ trống sẽ hỏi trực tiếp)",
    )
    parser.add_argument(
        "--server-url",
        default=None,
        help="URL máy chủ dự phòng khi config.json bị hỏng",
    )
    parser.add_argument(
        "--recovery-code",
        default=None,
        help="Mã khôi phục gỡ cài đặt ngoại tuyến (PBKDF2)",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    parent_email = (
        args.email if args.email is not None else input("Email phụ huynh: ")
    )
    parent_password = getpass.getpass("Mat khau phu huynh: ")
    result = verify_parent_and_record_uninstall(
        parent_email,
        parent_password,
        data_dir=args.data_dir,
        recovery_code=args.recovery_code,
        server_url_override=args.server_url,
    )
    if result.authorized:
        print(f"[OK] {result.reason}")
        return 0
    print(f"[TU CHOI] {result.reason}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
