"""
OpenGuard Kids - Quản lý phân quyền thư mục Windows ACL qua icacls (F5).
Phân hệ: agent/storage/acl_manager.py (TV1 - Thức).

Tuân thủ:
- F5 (Đặc quyền cục bộ): Thư mục dữ liệu C:\\ProgramData\\OpenGuardKids\\
  được thiết lập ACL bằng icacls sao cho chỉ SYSTEM và Administrators có
  toàn quyền ghi/sửa; tài khoản Standard User của trẻ không thể chỉnh sửa
  hoặc xóa CSDL agent.db hay file cấu hình DPAPI.
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger("OGK-ACLManager")

# SID chuẩn Windows độc lập ngôn ngữ hệ điều hành (Anh/Việt)
SID_SYSTEM: str = "*S-1-5-18"
SID_ADMINISTRATORS: str = "*S-1-5-32-544"
SID_USERS: str = "*S-1-5-32-545"
SID_AUTHENTICATED_USERS: str = "*S-1-5-11"
SID_EVERYONE: str = "*S-1-1-0"


@dataclass(frozen=True)
class AclResult:
    """Kết quả áp dụng phân quyền thư mục bảo vệ cho Agent."""

    applied: bool
    target_dir: str
    command: tuple[str, ...]
    returncode: int
    message: str


def build_icacls_command(
    target_dir: str | Path,
    *,
    allow_users_read: bool = False,
) -> list[str]:
    """Tạo câu lệnh icacls khóa quyền ghi chỉ cho SYSTEM và Admin."""
    target_str = str(target_dir)
    cmd = [
        "icacls",
        target_str,
        "/inheritance:r",
    ]
    if not allow_users_read:
        cmd.extend(
            [
                "/remove:g",
                SID_USERS,
                SID_AUTHENTICATED_USERS,
                SID_EVERYONE,
            ]
        )
    cmd.extend(
        [
            "/grant:r",
            f"{SID_SYSTEM}:(OI)(CI)F",
            f"{SID_ADMINISTRATORS}:(OI)(CI)F",
        ]
    )
    if allow_users_read:
        cmd.append(f"{SID_USERS}:(OI)(CI)R")
    return cmd


def build_icacls_reset_children_command(target_dir: str | Path) -> list[str]:
    """Tạo lệnh đồng bộ kế thừa ACL cho tệp/thư mục con hiện có."""
    return ["icacls", str(Path(target_dir) / "*"), "/reset", "/T"]


def _execute_icacls(
    cmd: list[str],
    target_path: Path,
    runner: Callable[..., Any],
) -> AclResult:
    """Thực thi một câu lệnh icacls và chuẩn hóa kết quả trả về."""
    try:
        proc = runner(
            cmd,
            check=False,
            capture_output=True,
            text=True,
            timeout=15.0,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.warning("Failed to run icacls on %s: %s", target_path, exc)
        return AclResult(
            applied=False,
            target_dir=str(target_path),
            command=tuple(cmd),
            returncode=-1,
            message=str(exc),
        )

    returncode = int(proc.returncode)
    output = (proc.stdout or proc.stderr or "").strip()
    if returncode != 0:
        logger.warning(
            "icacls returned %s for %s: %s", returncode, target_path, output
        )
        return AclResult(
            applied=False,
            target_dir=str(target_path),
            command=tuple(cmd),
            returncode=returncode,
            message=output or f"icacls exited with {returncode}",
        )
    return AclResult(
        applied=True,
        target_dir=str(target_path),
        command=tuple(cmd),
        returncode=0,
        message=output or "ACL applied successfully.",
    )


def apply_directory_acl(
    target_dir: str | Path,
    *,
    allow_users_read: bool = False,
    runner: Callable[..., Any] = subprocess.run,
    os_name: str | None = None,
) -> AclResult:
    """Tạo thư mục đích và áp dụng ACL chỉ cho phép SYSTEM/Admin ghi."""
    target_path = Path(target_dir)
    target_path.mkdir(parents=True, exist_ok=True)
    effective_os = os.name if os_name is None else os_name

    if effective_os != "nt":
        # Trên POSIX (Linux CI), đặt chmod 0700 để mô phỏng cô lập quyền ghi
        os.chmod(target_path, 0o700)
        return AclResult(
            applied=True,
            target_dir=str(target_path),
            command=("chmod", "700", str(target_path)),
            returncode=0,
            message="POSIX chmod 0700 applied on non-Windows host.",
        )

    cmd = build_icacls_command(
        target_path, allow_users_read=allow_users_read
    )
    dir_result = _execute_icacls(cmd, target_path, runner)
    if not dir_result.applied:
        return dir_result

    # Chỉ đồng bộ kế thừa con sau khi thư mục cha đã có (OI)(CI)F để
    # tránh icacls /T tước nhầm ACE của tệp có sẵn (như agent.db).
    if any(target_path.iterdir()):
        reset_cmd = build_icacls_reset_children_command(target_path)
        reset_result = _execute_icacls(reset_cmd, target_path, runner)
        if not reset_result.applied:
            return reset_result

    return dir_result


def _posix_mode(path: Path) -> int:
    """Trả về st_mode của thư mục trên hệ điều hành POSIX."""
    return path.stat().st_mode


def _verify_single_nt_acl(
    target_path: Path,
    runner: Callable[..., Any],
) -> bool:
    """Xác minh một đường dẫn Windows có DACL hợp lệ và không hở Users."""
    try:
        proc = runner(
            ["icacls", str(target_path)],
            check=False,
            capture_output=True,
            text=True,
            timeout=15.0,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False

    if int(proc.returncode) != 0:
        return False

    stdout = str(proc.stdout or "")
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    if not lines:
        return False

    target_prefix = str(target_path).lower()
    dangerous_tokens = frozenset(
        {"f", "m", "w", "wd", "ad", "gw", "ga", "d", "dc", "wdac", "wo"}
    )
    ace_count = 0
    for line in lines:
        lowered = line.lower()
        if lowered.startswith(target_prefix):
            lowered = lowered[len(target_prefix):].strip()
        if ":" not in lowered:
            continue
        ace_count += 1
        principal, perms = lowered.split(":", 1)
        perm_tokens = {
            tok.strip()
            for group in re.findall(r"\(([^)]+)\)", perms)
            for tok in group.split(",")
            if tok.strip()
        }
        if "deny" in perm_tokens:
            continue
        principal_clean = principal.strip()
        principal_short = principal_clean.rsplit("\\", 1)[-1]
        is_user_principal = (
            principal_short in {"users", "authenticated users", "everyone"}
            or "s-1-5-32-545" in principal_clean
            or "s-1-5-11" in principal_clean
            or "s-1-1-0" in principal_clean
        )
        if is_user_principal and (perm_tokens & dangerous_tokens):
            return False

    return ace_count > 0


def verify_directory_acl(
    target_dir: str | Path,
    *,
    runner: Callable[..., Any] = subprocess.run,
    os_name: str | None = None,
) -> bool:
    """Kiểm tra thư mục và tệp nhạy cảm không cấp quyền ghi cho Users."""
    target_path = Path(target_dir)
    if not target_path.exists():
        return False

    effective_os = os.name if os_name is None else os_name
    if effective_os != "nt":
        return (_posix_mode(target_path) & 0o077) == 0

    if not _verify_single_nt_acl(target_path, runner):
        return False

    for name in ("agent.db", "agent.db-wal", "config.json"):
        child_path = target_path / name
        if child_path.exists() and not _verify_single_nt_acl(
            child_path, runner
        ):
            return False
    return True
