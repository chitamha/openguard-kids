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
from agent.core.config import AgentConfigManager  # noqa: E402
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


def append_local_uninstall_audit(
    data_dir: Path,
    *,
    parent_email: str,
    device_id: str | None,
    server_unpaired: bool,
    offline_recovery: bool,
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
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
) -> Any:
    """Gửi POST/DELETE qua TLS pinning thật hoặc mock được inject."""
    custom_fn = http_post if method == "POST" else http_delete
    if custom_fn is not None:
        if method == "POST":
            return custom_fn(
                url,
                headers=headers,
                json=json_body,
                timeout=timeout_sec,
            )
        return custom_fn(url, headers=headers, timeout=timeout_sec)

    with build_pinned_requests_session(tls_config) as sess:
        if method == "POST":
            return sess.post(
                url,
                headers=headers,
                json=json_body,
                timeout=timeout_sec,
            )
        return sess.delete(url, headers=headers, timeout=timeout_sec)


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
    allow_offline_recovery: bool = False,
    http_post: Callable[..., Any] | None = None,
    http_delete: Callable[..., Any] | None = None,
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
) -> UninstallAuthResult:
    """Xác thực mật khẩu phụ huynh, hủy ghép đôi & ghi audit gỡ hợp pháp."""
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
    cfg = mgr.load()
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
        if allow_offline_recovery:
            append_local_uninstall_audit(
                eff_dir,
                parent_email=clean_email,
                device_id=cfg.device_id,
                server_unpaired=False,
                offline_recovery=True,
            )
            return UninstallAuthResult(
                authorized=True,
                reason="Cho phép gỡ ở chế độ khôi phục ngoại tuyến.",
                parent_email=clean_email,
                device_id=cfg.device_id,
                server_unpaired=False,
                offline_recovery=True,
            )
        return UninstallAuthResult(
            authorized=False,
            reason=f"Không thể kết nối máy chủ để xác thực phụ huynh: {exc}",
            parent_email=clean_email,
            device_id=cfg.device_id,
            server_unpaired=False,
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
        )

    server_unpaired = False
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
            )

        del_code = int(del_resp.status_code)
        if del_code != 200:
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
            )
        server_unpaired = True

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
    )
    return UninstallAuthResult(
        authorized=True,
        reason="Đã xác thực phụ huynh và ghi nhận sự kiện gỡ cài đặt.",
        parent_email=clean_email,
        device_id=cfg.device_id,
        server_unpaired=server_unpaired,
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
        "--allow-offline-recovery",
        action="store_true",
        help="Cho phép gỡ khôi phục khi mất kết nối máy chủ",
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
        allow_offline_recovery=bool(args.allow_offline_recovery),
    )
    if result.authorized:
        print(f"[OK] {result.reason}")
        return 0
    print(f"[TU CHOI] {result.reason}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
